#!/usr/bin/env python3
"""One-time anisette V3 provisioning against an anisette-v3-server.

Replicates the client side of the provisioning WebSocket: the server relays
Apple's mid-start/mid-finish provisioning while THIS machine holds the
identity being provisioned. The resulting identifier + adi_pb stay local and
are all Apple ever ties this "device" to; the server only ever derives
one-time passwords from them, on demand, statelessly.

Usage (requires python3 with `websockets`; run from anywhere that can reach
the server -- the box itself, a Mac, or the server host):

    # through an ssh tunnel, then on the client:
    ANISERVER=http://127.0.0.1:6969 python3 anisette-v3-provision.py

Environment:
  ANISERVER   anisette-v3-server base URL. HTTPS, or plain HTTP only on
              loopback -- the derivation request carries the reusable
              identity (default http://127.0.0.1:6969).
  ANISTATE    where to write the identity JSON (default ./gsa-anisette-v3.json)
  ANICI       client info to provision under. MUST be an akd-flavor identity:
              Apple's edge refuses identities provisioned in other contexts
              (the Xcode AuthKit flavor is refused outright; verified
              2026-09-14). Default is a Mac akd identity.
  ANIUA       akd User-Agent used for the provisioning requests.
  ANIEXTRA    JSON object of extra headers (e.g. hardware headers).

The output file is the adapter's identity file (see docs/ICLOUD.md):
adi_identifier and adi_pb are base64, client-info is the provisioning
identity. Copy it to /usr/share/aquatransport/config/gsa-anisette-v3.json.

Before provisioning, read the status note at the head of "Anisette V3" in
docs/ICLOUD.md: since 2026-10-12 Apple has refused at GrandSlam the one-time
passwords anisette-v3-server derives, and a fresh identity does not change
that.
"""
import asyncio, base64, hashlib, json, os, plistlib, urllib.request, urllib.error, uuid
from datetime import datetime, timezone

SERVER = os.environ.get("ANISERVER", "http://127.0.0.1:6969")
STATE = os.environ.get("ANISTATE", "gsa-anisette-v3.json")
CLIENT_INFO = os.environ.get("ANICI",
    "<Mac16,8> <macOS;26.5;25F71> <com.apple.AuthKit/1 (com.apple.akd/1.0)>")
USER_AGENT = os.environ.get("ANIUA", "akd/1.0 CFNetwork/1568.200.51 Darwin/25.5.0")
EXTRA = json.loads(os.environ["ANIEXTRA"]) if os.environ.get("ANIEXTRA") else {}

IDENT = base64.b64decode(json.load(open(STATE))["adi_identifier"]) if os.path.exists(STATE) else os.urandom(16)

from urllib.parse import urlparse
_p = urlparse(SERVER)
# Every other scheme is refused rather than mapped: the WebSocket URL below changes only
# the scheme, so a wss:// or an unsupported scheme would have gone out as plain ws://,
# with the reusable identity in it (PR #5 review).
if _p.scheme == "http":
    if _p.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit("ANISERVER must be HTTPS, or plain HTTP only on loopback "
                         "(the request carries the reusable device identity)")
elif _p.scheme != "https":
    raise SystemExit("ANISERVER must be an https:// URL, or http:// on loopback; "
                     "got %r" % (SERVER,))
# The same server over a WebSocket: only the scheme changes. A textual replace of the
# letters "http" would rewrite them inside a host or a path too -- http://myhttpd:6969
# would become ws://mywsd:6969 -- and the provisioning session would open elsewhere.
WS_SERVER = _p._replace(scheme="wss" if _p.scheme == "https" else "ws").geturl()

def lu(): return hashlib.sha256(IDENT).hexdigest()
def devid(): return str(uuid.UUID(bytes=IDENT)).upper()
def b64(b): return base64.b64encode(b).decode()

def apple_headers():
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return {
        "User-Agent": USER_AGENT,
        "X-Apple-Baa-E": "-10000",
        "X-Apple-I-MD-LU": lu(),
        "X-Mme-Device-Id": devid(),
        "X-Apple-Baa-Avail": "2",
        "X-Mme-Client-Info": CLIENT_INFO,
        "X-Apple-I-Client-Time": now,
        "Accept-Language": "en-US,en;q=0.9",
        "X-Apple-Client-App-Name": "akd",
        "Accept": "*/*",
        # The plist body travels under this content type verbatim; Apple's
        # provisioning endpoints expect the pair, not a plist content type.
        "Content-Type": "application/x-www-form-urlencoded",
        "X-Apple-Baa-UE": "AKAuthenticationError:-7066|com.apple.devicecheck.error.baa:-10000",
        "X-Apple-Host-Baa-E": "-7066",
        **EXTRA,
    }

def http(method, url, body=None, hdrs=None, js=None):
    data = json.dumps(js).encode() if js is not None else body
    req = urllib.request.Request(url, data=data, method=method)
    for k, v in (hdrs or {}).items(): req.add_header(k, v)
    if js is not None: req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=30) as r: return r.status, r.read()
    except urllib.error.HTTPError as e: return e.code, e.read()

def apple_provisioning_url(url):
    """The whitelist the adapter holds these two URLs to (aq_adi_url, in
    src/mac/aquatransport_anisette.inc): HTTPS on gsa.apple.com, no port but 443,
    no credentials, query or fragment, and a path under /grandslam/. The posts
    carry this machine's identity headers, so a lookup naming anything else --
    another host, or plain HTTP -- is not followed, whatever answered it."""
    try:
        p = urlparse(url)
        port = p.port
    except ValueError:
        return False
    return (p.scheme == "https" and p.hostname == "gsa.apple.com" and
            port in (None, 443) and not (p.username or p.password or p.query or p.fragment)
            and p.path.startswith("/grandslam/"))

def plist_post(url, obj):
    body = plistlib.dumps(obj, fmt=plistlib.FMT_XML)
    status, data = http("POST", url, body, apple_headers())
    if status != 200: raise RuntimeError(f"apple {status}: {data[:200]}")
    return plistlib.loads(data)

async def main():
    status, data = http("GET", "https://gsa.apple.com/grandslam/GsService2/lookup", None, apple_headers())
    if status != 200: raise RuntimeError(f"lookup {status}: {data[:200]}")
    urls = plistlib.loads(data)["urls"]
    start_url, end_url = urls["midStartProvisioning"], urls["midFinishProvisioning"]
    for url in (start_url, end_url):
        if not apple_provisioning_url(url):
            raise RuntimeError(f"Apple returned an invalid device provisioning URL: {url!r}")
    print("provisioning urls ok")

    import websockets
    adi_pb = None
    async with websockets.connect(WS_SERVER + "/v3/provisioning_session") as ws:
        while True:
            msg = json.loads(await ws.recv())
            tag = msg.get("result")
            if tag == "GiveIdentifier":
                await ws.send(json.dumps({"identifier": b64(IDENT)}))
            elif tag == "GiveStartProvisioningData":
                r = plist_post(start_url, {"Header": {}, "Request": {}})
                await ws.send(json.dumps({"spim": r["Response"]["spim"]}))
                print("start ok")
            elif tag == "GiveEndProvisioningData":
                r = plist_post(end_url, {"Header": {}, "Request": {"cpim": msg["cpim"]}})
                resp = r["Response"]
                await ws.send(json.dumps({"ptm": resp["ptm"], "tk": resp["tk"],
                                          "rinfo": resp["X-Apple-I-MD-RINFO"]}))
                print("end ok")
            elif tag == "ProvisioningSuccess":
                adi_pb = base64.b64decode(msg["adi_pb"])
                break
            else:
                raise RuntimeError(f"provisioning failed: {msg}")
    if not adi_pb: raise RuntimeError("no adi_pb")

    # Created 0600 in one step: a plain write would expose the identity under
    # the process umask until a later chmod, and a crash between the two would
    # leave it exposed for good.
    fd = os.open(STATE, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    # O_CREAT's mode applies only to files it creates; a pre-existing file
    # keeps its own bits, so tighten explicitly before the identity lands.
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w") as f:
        json.dump({"adi_identifier": b64(IDENT), "adi_pb": b64(adi_pb),
                   "client-info": CLIENT_INFO}, f)
    print(f"identity saved to {STATE}: identifier={IDENT.hex()} adi_pb={len(adi_pb)} bytes")

    status, data = http("POST", SERVER + "/v3/get_headers",
                        js={"identifier": b64(IDENT), "adi_pb": b64(adi_pb)})
    print(f"get_headers: HTTP {status} {data[:160].decode(errors='replace')}")

asyncio.run(main())
