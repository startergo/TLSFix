# Experimental iCloud authentication for OS X

The `aquatransport_gsa.dylib` module translates legacy iCloud password sign-in
into GrandSlam authentication on **OS X 10.7–10.9**. AquaTransport's TLS engine
still supports 10.6; this module does not add iCloud to Snow Leopard.
The authentication adapter is enabled by default.

**Status: GrandSlam sign-in and trusted-device 2FA reached successful account
creation on 10.9.5 with a real account. After adding saved-token device headers,
the native helper's account refresh returned HTTP 200. Read-only Calendar and Contacts
discovery returned HTTP 401 with the saved modern token alone and HTTP 207 with
device headers. The user confirmed both Calendar and Contacts work with the native DAV adapter.
Mail failed with the account-helper fixes alone; the user confirmed it works after
installing the six-field ATOKEN adapter on 2026-09-09. All 63 offline checks passed
for that build, including native MailCore tests with synthetic credentials.**

**2026-09-13 update:** Apple's edge stopped accepting the shared GSAPort anisette
identity, and its password-equivalent exchange began issuing `U`-prefixed
(144-char) MME tokens in place of `E`-prefixed ones. Both required adapter
changes (self-hosted anisette with AKDevice-paired identity; `E`/`U` token
acceptance). With those, a real pane sign-in, saved-token refresh and the Mail
adapter all work end-to-end on 10.9.5: `account refresh completed (HTTP 200)`
repeatedly, no password re-prompt. The pane's setup spinner can outlast the
account creation because Apple's modern responses carry no setup transaction
ID; the account is nevertheless written and functional — close and reopen the
pane. `p402-quota.icloud.com` quota lookups still fail natively (no adapter,
no device authentication) and only affect the storage display.

**2026-11-26 update:** Apple now refuses, at the first step of the exchange, the
device data that `anisette-v3-server` derives (`ec -22410`, whatever the client
identity). The Mac's own generator (*Local Anisette*) is accepted. For most of
that day it looked refused too, with a bare 503 at Apple's edge; that was this
adapter, not Apple. The generator's identity was stored under a key the
GrandSlam envelope did not read, so the request described an Xcode MacBook on
the outside and carried the Mac's own one-time password inside. Fixed the same
day; the comparison is under *Anisette V3*. That evening the account was signed
in again in the pane, on the Mac's own generator, from the password and a code
typed together in one entry: `account refresh completed (HTTP 200)`, and the
account store rewritten fifteen seconds later. Apple now sends the code with its
answer instead of on request, and the code a trusted device can produce by hand
is offered only while that device is offline (*Install and try a sign-in*).

The mock tests pass through the installed AOSKit framework's actual
`AOSRequest` / `CFURLConnection` path. They cannot establish that Apple's current
servers accept this client identity, issue the required tokens, or return an account
settings dictionary that the iCloud preference pane accepts. Offline tests do not
change existing accounts.

## Build

The module needs a compiler that supports Objective-C garbage collection. Mavericks
System Preferences supports GC; loading an incompatible library into a GC process
fails. The ordinary TLS engine and loader continue to use the default compiler.
Apple clang 6.0 on this machine has removed GC; upstream LLVM **3.4.2** works.
`AQUATRANSPORT_GSA_CC` can select a suitable compiler already installed.

To obtain the official compiler used for this port (one-time, about 80 MB):

```sh
curl -fL 'https://releases.llvm.org/3.4.2/clang+llvm-3.4.2-x86_64-apple-darwin10.9.xz' -o /tmp/aquatransport-clang.tar.xz
shasum -a 256 /tmp/aquatransport-clang.tar.xz
# Expected: eec3e0739aa86e8e2f59b104eae36c3d710b7b7b9a68ba202cda1320fa9dd0f5
mkdir -p build/gsa-toolchain
tar -xf /tmp/aquatransport-clang.tar.xz -C build/gsa-toolchain --strip-components=1
./build-macos.sh
./tools/gsa-selftest.sh
```

The archive is linked from the [official LLVM releases page](https://releases.llvm.org/download.html#3.4.2).
It is a development tool and is not included in the installer. After toolchain setup,
builds and the GSA tests require no network. This particular compiler binary runs on
Mavericks; building on earlier systems requires a compatible GC-capable compiler.

The build produces the loader, the TLS engine, and — when the GC compiler and a
10.7-era SDK are present — the GSA and Maps modules and the local Anisette
generator, under `build/stage/usr/share/aquatransport/`. All are i386 and x86_64
and export nothing, except the engine's one symbol, the hook a patched WebKit
resolves by name. Safari's bridge and the Cloud Tabs images (*Safari iCloud sync
on Mavericks*) come off the same toolchain, and of them only the worker's native
bridge exports anything: the two entry points its Python calls, and nothing else.
The build checks GC compatibility for the GSA and Maps x86_64
slices; 32-bit processes use retain/release. The package project and command-line
installer include them all. Existing `.pkg`/DMG binaries are not regenerated by
the build.

## Anisette prerequisite

GrandSlam needs fresh device authentication data as well as SRP. Where it comes
from is decided by the one line in
`/usr/share/aquatransport/config/gsa-anisette-url.txt`:

- `local:` — this Mac's own generator, over a local socket. No server anywhere;
  see [Local Anisette](#local-anisette-the-macs-own-generator) below.
- `exec:/path/to/helper` — a helper on this Mac that prints the JSON dictionary
  below; see [Self-hosted anisette](#self-hosted-anisette-from-a-modern-mac).
- `v3:http(s)://…` — a self-hosted Anisette V3 server; see
  [Anisette V3](#anisette-v3-a-self-contained-client-identity).
- a bare `http(s)://…` URL — a server that answers an unauthenticated GET with
  the JSON dictionary below.

Which of them Apple accepts changes, and costs one request to learn (the
pairing probe, under *Validation*). On 2026-11-26 `local:` was accepted and a
`v3:` identity served by `anisette-v3-server` was not; the bare URL was
accepted as served by a modern Mac, and its `exec:` form was not tried. Each
source has its status under its own heading.

With no file, or an empty one, the adapter asks `+[AOSUtilities
retrieveOTPHeadersForDSID:@"-2"]` from the system's AOSKit first — it returned
**no headers on this machine**, inside and outside the development sandbox, and
the adapter does not attempt to provision or modify it — and then the `local:`
generator. Nothing else is tried: no third-party server is contacted unless an
administrator names one. The shared public provider that once stood in here,
`icloud.podpod123.com`, received the Mac's hardware UUID and saw its address; it
stopped answering around 2026-09-13 and has been removed.

A bare URL must name a server that answers an unauthenticated GET with a JSON
dictionary containing these string values:

```json
{
  "X-Apple-I-MD": "fresh one-time device value",
  "X-Apple-I-MD-M": "machine value",
  "X-Apple-I-MD-LU": "local user identity",
  "X-Apple-I-MD-RINFO": "routing information",
  "X-Mme-Device-Id": "device identity"
}
```

The device identity must remain consistent across requests. The adapter adds the
current time, timezone and locale. It accepts the optional `X-Apple-I-SRL-NO` string,
and the optional `X-MMe-Client-Info` string, retaining the provider's client identity
in both the HTTP headers and GrandSlam client data. Other fields are ignored.
HTTPS is required except for HTTP on loopback. Redirects
are rejected. A server requiring a V3 provisioning handshake needs a separate adapter
that exposes this GET interface; a V3 URL alone is not sufficient.

Passwords, Apple IDs, verification codes, Apple tokens and cookies are never
included in any provider request. A server still sees the connecting IP and
supplies the device identity material. The `local:` generator is the exception on
both counts: the only host it ever talks to is `gsa.apple.com`, and only while
provisioning. [SideStore documents why shared older anisette identities can cause
account locks](https://docs.sidestore.io/docs/advanced/anisette).

### Self-hosted anisette from a modern Mac

A Mac that is itself signed into iCloud can mint properly paired anisette through
its own AOSKit, and `tools/anisette-server.m` serves it over the GET-JSON contract
above. `tools/anisette-host.sh` builds it and installs two launch agents on the
modern Mac: the server, bound to `127.0.0.1:9724`, and a reverse SSH tunnel that
binds the same port on the client's loopback. The client's
`gsa-anisette-url.txt` then holds `http://127.0.0.1:9724/anisette`; plain HTTP on
loopback is what the adapter's URL check permits, and the tunnel provides the
encryption. `anisette-host.sh` also has `status`, `stop` and `uninstall`
subcommands.

**Quick start.** Prerequisites: the modern Mac is signed into iCloud (AOSKit
mints nothing otherwise), and it can `ssh` into the client without a password —
the tunnel dials *out to the client*, so the key lives on the modern Mac and the
client runs sshd. Then:

```sh
# on the modern Mac
tools/anisette-host.sh install <client-ssh-host>
tools/anisette-host.sh status        # expect: agents running, HTTP 200

# on the client
echo http://127.0.0.1:9724/anisette | sudo tee /usr/share/aquatransport/config/gsa-anisette-url.txt
```

**Tried on 2026-11-26: accepted.** Device data minted here was answered with a
challenge every time: from a `Mac16,8` on macOS 26, as minted and with two other
client identities substituted, and twice from the 10.9.5 machine over a reverse
tunnel to it. It was accepted as minted, `macOS;` spelled that way, although
Apple's edge had been dropping that spelling for others since 2026-11-20; so
the pairing of the one-time password with the identity fields is what matters,
and that month's client-identity rules are not worth reproducing here. The
client's own generator is accepted as well (*Local Anisette*) and needs no
second machine; this arrangement is for a client whose AOSKit cannot mint, as
on 2026-09-13.

Sign-in, Mail, Calendar/Contacts, iMessage and iCloud Keychain then draw their
device data from the modern Mac -- on every request, since a saved token is
only accepted when the request carries device data. `anisette-host.sh stop`
suspends both agents and `uninstall` removes them. While the Mac is asleep or
away the adapter has nothing to send, so no request reaches Apple and the
saved tokens are not spent. That dependence on the Mac is the one condition
the client's own generator does not have, and the thing to weigh before
choosing this source.

**Daemon-free variant.** `gsa-anisette-url.txt` also accepts an `exec:` line:
the absolute path of a helper that prints the same JSON dictionary on stdout
and exits. The adapter launches it directly — no shell, no arguments, at most a
64 KiB response, given the HTTP path's 30 seconds and then terminated (SIGTERM,
two seconds' grace, SIGKILL) — so the natural form is a one-line wrapper, e.g.
an `ssh` forced command running `anisette-server --once` on the minting Mac.
Nothing runs resident anywhere; each fetch costs one helper launch. Sign-in,
DAV and Mail draw their device data through the module, so that is the one
bound they see, and with the loopback server replaced by helpers they all keep
working. The engine's own injection is the exception: for the keychain and
escrow hosts, in a process where the module could not arm (*iCloud Keychain*,
below), the C rewriter reads the same `exec:` line under a different bound —
ten seconds from launch for the helper's output, its exit enforced with SIGKILL
at that bound, and ten as the socket timeout for the loopback form, because the
fetch runs on the request's own thread and a stalled helper must not hold every
other request in the process longer than that
(`device_fetch_exec` in `src/mac/aquatransport_rewrite.c`). A wrapper that needs
between ten and thirty seconds therefore works for sign-in, DAV and Mail and
fails in those processes, whose requests then go out without device headers —
or on data cached from an earlier fetch, for up to five minutes after one that
succeeded. Keep the helper under ten seconds, or give such a process a
provider the module can serve. (Read from the code on 2026-12-26; no helper
has been timed.)

### Anisette V3: a self-contained client identity

V1 is closed to new identities: every freshly provisioned V1 pair — including
the `GET /` output of omnisette-server, anisette-v3-server, and SideStore's
own production servers — is refused by Apple's edge with the same bare 503 as
a mismatched pair (verified 2026-09-14). What still works is **V3**: the
client holds its own identity (a 16-byte identifier plus an `adi.pb`
provisioning record), and the server only *derives* one-time passwords from
it, statelessly, over `POST /v3/get_headers`. No other machine's anisette
identity is borrowed, so nothing shared can be revoked underneath you.

**Status on 2026-11-26: refused by Apple.** The identity this section set up on
2026-09-14 still derives headers, and Apple's edge still takes the request, but
the first step of the sign-in exchange is answered `ec -22410` every time, with
the identity as provisioned and with four other client identities, each on the
envelope and in the body together (under *When sign-in fails at its first
step*). The server's maintainer
gives the reason in the project's
[issue #61](https://github.com/Dadoum/anisette-v3-server/issues/61): since
2026-10-12 Apple refuses at GrandSlam the one-time passwords that server
derives. They come from Android's CoreADI libraries, and a request that presents
a Mac may not carry them. Nothing points at the provisioning record: the same
issue has the refusal for every instance of the server, and a user reports a
fresh provisioning through a self-hosted instance failing at Apple's
`finishMachineProvisioning` (`-29003`, "possible environment mismatch"), while
servers running a Mac's own ADI pass. A new identity on the same server is
therefore not worth provisioning until that changes. What Apple accepted that
day, in the same minutes, was device data minted by a Mac's own AOSKit: the
machine's own generator (*Local Anisette*) and the server under
[Self-hosted anisette from a modern Mac](#self-hosted-anisette-from-a-modern-mac).
The rest of this section stands as the record of how such an identity is built.

Pieces:

1. **Server.** [anisette-v3-server](https://github.com/Dadoum/anisette-v3-server)
   built from source (the release Docker image predates the POST endpoint) and
   bound to loopback on any always-on host — a free-tier VM is plenty.
   Setup, as deployed and verified on 2026-09-14:

   Any always-on Linux host works. Oracle Cloud's Always Free tier is one
   option — an Ampere A1 instance, no expiry. Size it **within the current
   allowance: 2 OCPU / 12 GB total across all A1 instances** (1,500 OCPU-hours
   and 9,000 GB-hours per month). Oracle cut this from 4 / 24 in June 2026 by
   editing only its Always Free page, so re-check it before sizing; an
   over-limit instance is shut down or terminated, and this server needs a
   fraction of even one OCPU. The rest of the instance recipe: pick the home
   region deliberately (it is permanent, and A1 capacity varies by region),
   aarch64 or x86_64 Ubuntu, public subnet with a public IPv4, your ssh key
   pasted at creation, and a **budget alert at $1** as the early warning if
   anything drifts off the free allowance. "Out of host capacity" at creation
   is region-dependent: retry other availability domains, try a smaller shape
   first and resize once running, retry off-peak, or loop the launch call via
   the OCI CLI. Build and install:

   ```sh
   sudo apt install -y ldc dub libz-dev libssl-dev gcc ca-certificates git
   git clone https://github.com/Dadoum/anisette-v3-server /opt/anisette-v3
   cd /opt/anisette-v3
   DC=ldc2 dub build -c static --build-mode allAtOnce -b release --compiler=ldc2
   ```

   On first start the server downloads the ADI libraries from Apple's own
   Music APK; nothing to extract by hand. The provisioning exchange goes to
   `gsa.apple.com`, and the chain that host serves ends at **Apple Root CA**,
   Apple's own root of 2006 — not at a DigiCert root as `init.itunes.apple.com`
   and `xp.apple.com` do. Mozilla's bundle, which Ubuntu's `ca-certificates` is
   built from, carries no Apple root at all (checked 2026-12-26), so the server
   has no anchor for that host until the root is added. Add it by name and
   fingerprint, never straight from a connection: a root that
   `update-ca-certificates` installs is trusted for every TLS connection the
   host makes, so a chain fetched unauthenticated — from an airport network, a
   captive portal, anything between the host and Apple — would make that
   attacker's CA a system root here. What is trusted is the fingerprint below,
   which is Apple Root CA's, read from three places that agreed on 2026-12-26:
   the certificate Apple publishes (`https://www.apple.com/appleca/AppleIncRootCertificate.cer`),
   the same certificate in a Mac's
   `/System/Library/Keychains/SystemRootCertificates.keychain`, and the last
   certificate of the chain `gsa.apple.com` serves.

   ```
   B0:B1:73:0E:CB:C7:FF:45:05:14:2C:49:F1:29:5E:6E:DA:6B:CA:ED:7E:2C:68:C5:BE:91:B5:A1:10:01:F0:24
   ```

   Both procedures below run as one subshell that stops at its first failed check, in a
   private directory `mktemp` makes and the subshell removes on exit, and install only a
   file written there: a predictable path under `/tmp`, checked and then installed by
   `sudo`, is one a local user can swap in between (PR #5 review). The fingerprint
   comparison is made by the shell, not by eye.

   Prefer the published copy: `www.apple.com` chains to DigiCert Global Root G2,
   which Ubuntu ships, so `curl` authenticates the download on its own, and the
   fingerprint is a second gate:

   ```sh
   (
   set -e
   d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
   curl -fL https://www.apple.com/appleca/AppleIncRootCertificate.cer -o "$d/AppleRootCA.cer"
   openssl x509 -inform der -in "$d/AppleRootCA.cer" -out "$d/apple-root-ca.crt"
   openssl x509 -in "$d/apple-root-ca.crt" -noout -subject
   # subject=C=US, O=Apple Inc., OU=Apple Certification Authority, CN=Apple Root CA
   [ "$(openssl x509 -in "$d/apple-root-ca.crt" -noout -fingerprint -sha256)" =
     "sha256 Fingerprint=B0:B1:73:0E:CB:C7:FF:45:05:14:2C:49:F1:29:5E:6E:DA:6B:CA:ED:7E:2C:68:C5:BE:91:B5:A1:10:01:F0:24" ] ||
     { echo "not Apple Root CA's fingerprint: stopping before anything is installed"; exit 1; }
   sudo install -m 0644 "$d/apple-root-ca.crt" /usr/local/share/ca-certificates/apple-root-ca.crt
   sudo update-ca-certificates
   )
   ```

   If apple.com is unreachable, the chain `gsa.apple.com` serves carries the same
   certificate as its third certificate. That fetch is authenticated by nothing:
   the fingerprint comparison is the whole of the check, so the chain is written
   to a file and the root is installed only after it matches, and only once the
   served chain has been shown to verify under that root and nothing else:

   ```sh
   (
   set -e
   d=$(mktemp -d); trap 'rm -rf "$d"' EXIT
   echo | openssl s_client -connect gsa.apple.com:443 -servername gsa.apple.com -showcerts 2>/dev/null \
     | sed -n "/BEGIN CERTIFICATE/,/END CERTIFICATE/p" > "$d/chain.pem"
   (cd "$d" && awk '/BEGIN/{n++} n>0{print > ("cert" n ".pem")}' chain.pem)
   [ -f "$d/cert3.pem" ] || { echo "Apple did not send the whole chain (no third certificate): stopping"; exit 1; }
   openssl x509 -in "$d/cert3.pem" -noout -subject
   # subject=C=US, O=Apple Inc., OU=Apple Certification Authority, CN=Apple Root CA
   [ "$(openssl x509 -in "$d/cert3.pem" -noout -fingerprint -sha256)" =
     "sha256 Fingerprint=B0:B1:73:0E:CB:C7:FF:45:05:14:2C:49:F1:29:5E:6E:DA:6B:CA:ED:7E:2C:68:C5:BE:91:B5:A1:10:01:F0:24" ] ||
     { echo "not Apple Root CA's fingerprint: stopping before anything is installed"; exit 1; }
   openssl verify -CAfile "$d/cert3.pem" -untrusted "$d/cert2.pem" "$d/cert1.pem"   # cert1.pem: OK, or the subshell stops here
   sudo install -m 0644 "$d/cert3.pem" /usr/local/share/ca-certificates/apple-root-ca.crt
   sudo update-ca-certificates
   )
   ```

   Apple Root CA is valid until 2035-02-09; nothing in this step changes before
   then. (The 2026-09-14 setup piped the `s_client` output into the store with
   no check at all; that is the form to avoid.)

   The server keeps its provisioning scratch under
   `$XDG_RUNTIME_DIR/anisette-v3/provisioning/`: for each request a directory
   named for the client's identifier holding its `adi.pb` — the provisioning
   record, the half of the identity the client keeps — written before the ADI
   libraries are asked for a one-time password, and removed when the request is
   done, whether or not it succeeded. (Before the project's fix of 2026-07-03 it
   also expected the directory to exist, and every provisioning without it ended
   in `-45054`, the project's issue #52; current source creates it, and since
   2026-11-25 it reads `$RUNTIME_DIRECTORY` ahead of `$XDG_RUNTIME_DIR`.) That
   directory wants to be the service user's own and nobody else's. The unit
   first deployed on 2026-09-14 put it under `/tmp/xdg` and made it 777, which
   let any account on the host read every record as it passed, or plant a
   different one between the write and the read. A private directory is the
   right shape, and systemd's `RuntimeDirectory=` is one: made for the service
   user with mode 0700 before the start, removed at stop, with nothing on it for
   another account. A unit that arranges it:

   ```ini
   [Unit]
   Description=anisette-v3-server
   After=network-online.target

   [Service]
   User=youruser
   WorkingDirectory=/opt/anisette-v3
   RuntimeDirectory=anisette-v3
   RuntimeDirectoryMode=0700
   ExecStart=/opt/anisette-v3/anisette-v3-server --host 127.0.0.1 --port 6969
   Restart=always

   [Install]
   WantedBy=multi-user.target
   ```

   systemd sets `RUNTIME_DIRECTORY=/run/anisette-v3`, so the scratch lands under
   `/run/anisette-v3/anisette-v3/provisioning/`, created by the server itself. A
   build from before 2026-11-25 reads `XDG_RUNTIME_DIR` instead; for one of
   those add `Environment=XDG_RUNTIME_DIR=/run` and
   `ExecStartPre=/bin/mkdir -p /run/anisette-v3/provisioning` to the `[Service]`
   block — run as `youruser`, inside the directory above, so nothing is
   world-writable. This unit has not been run on the 2026-09-14 host (written
   2026-12-26 from the server's source and systemd's documentation); the
   server's own part of it is unchanged.

   An idle-always-free Oracle instance can be reclaimed after days of ~zero
   CPU; a five-minutely crontab that burns a few seconds of CPU prevents that.

   The tunnel in piece 3 is the one place a 10.9 client has to be admitted by
   this host, and it is worth admitting on the narrowest terms that work. The
   10.9 `ssh` is OpenSSH 6.2: it offers `ecdh-sha2-nistp256`, accepts an
   `ecdsa-sha2-nistp256` host key and uses `aes128-ctr`, all still in a current
   sshd's defaults, but it can sign nothing newer than `ssh-rsa`, which OpenSSH
   8.8 stopped accepting by default. On 2026-09-14 four directives were added
   together to the server's main listener — `diffie-hellman-group14-sha1` to
   the key exchange, `ssh-rsa` to the host-key and public-key signature lists,
   and the ctr ciphers — and the tunnel came up; which of them it actually took
   was never isolated. Adding them there lowered the bar for every connection
   to the host, and only one of the four can be narrowed with `Match`: the key
   exchange, host-key and cipher lists are negotiated before the user is known,
   and `sshd` refuses them inside a `Match` block. In order of preference
   (none of the three has been run from here, 2026-12-26):

   - **A key the server already accepts.** Generate the tunnel's key on the
     client as ECDSA (`ssh-keygen -t ecdsa -b 256`), which OpenSSH 6.2 supports
     and a current sshd takes by default; the server then needs no change at
     all. The first thing to try.
   - **`ssh-rsa` for the tunnel account only.** If the key stays RSA, put the
     one relaxation a `Match` block may carry where it applies, and hold the
     account to the tunnel while there. `sshd_config.d/*.conf` is included at
     the top of Ubuntu's `sshd_config`, and a `Match` block ends with its file,
     so nothing below it is touched:

     ```apache
     # /etc/ssh/sshd_config.d/10-anisette-tunnel.conf
     Match User anisette-tunnel
         PubkeyAcceptedAlgorithms +ssh-rsa
         AuthenticationMethods publickey
         PasswordAuthentication no
         AllowTcpForwarding local
         PermitOpen 127.0.0.1:6969
         AllowAgentForwarding no
         X11Forwarding no
         PermitTTY no
     ```

     ```sh
     sudo sshd -t && sudo systemctl reload ssh
     ```

     A dedicated account is worth having for its own sake either way: the one
     authorized key on it, and nothing else.
   - **Only if the connection-level additions prove necessary** — the client
     failing at the key exchange, before any authentication — give them a
     second sshd on its own port with its own configuration file, and leave the
     main listener at its defaults; modern clients keep connecting to that one.
     Of the three, `Ciphers +aes128-ctr,aes192-ctr,aes256-ctr` and
     `ecdh-sha2-nistp256` are already in a current sshd's defaults and add
     nothing; the legacy is `diffie-hellman-group14-sha1` (a SHA-1 key
     exchange) and `ssh-rsa` host-key signatures.

     ```apache
     # /etc/ssh/sshd_config.anisette-tunnel — a second instance, this tunnel only
     Port 2290
     PidFile /run/sshd-anisette-tunnel.pid
     UsePAM yes
     KexAlgorithms +diffie-hellman-group14-sha1
     HostKeyAlgorithms +ssh-rsa
     PubkeyAcceptedAlgorithms +ssh-rsa
     AllowUsers anisette-tunnel
     PasswordAuthentication no
     KbdInteractiveAuthentication no
     AllowTcpForwarding local
     PermitOpen 127.0.0.1:6969
     AllowAgentForwarding no
     X11Forwarding no
     PermitTTY no
     ```

     ```ini
     # /etc/systemd/system/sshd-anisette-tunnel.service
     [Unit]
     Description=sshd for the anisette tunnel (legacy algorithms, this port only)
     After=network-online.target

     [Service]
     ExecStart=/usr/sbin/sshd -D -f /etc/ssh/sshd_config.anisette-tunnel
     Restart=always

     [Install]
     WantedBy=multi-user.target
     ```

     ```sh
     sudo sshd -t -f /etc/ssh/sshd_config.anisette-tunnel && sudo systemctl enable --now sshd-anisette-tunnel
     ```

     The client then dials that port (`-p 2290`) and nothing else changes. The
     2026-09-14 form — all four directives, globally, in
     `/etc/ssh/sshd_config.d/10-legacy-mavericks.conf` — worked, and is what to
     take back off the host in favour of one of the above, if it is still there.

   Verify before moving on — a POST with a dummy identity must reach the
   endpoint (a JSON error reply, not an HTML 405 from a stale build):

   ```sh
   curl -sS -X POST -H "Content-Type: application/json" \
     -d '{"identifier":"","adi_pb":""}' http://127.0.0.1:6969/v3/get_headers
   ```
2. **Identity.** `tools/anisette-v3-provision.py` runs the one-time
   provisioning WebSocket and writes the adapter-ready identity file
   (`adi_identifier`, `adi_pb`, `client-info` — copy it to
   `/usr/share/aquatransport/config/gsa-anisette-v3.json`). The client info it
   provisions under **must be akd-flavored** — an identity provisioned in the
   Xcode AuthKit context is refused outright, while akd-context identities are
   accepted in every service context (`svct` iMessage or iCloud, with or
   without hardware headers; verified 2026-09-14 on 10.9.5). The tool talks to
   the server over HTTPS or loopback HTTP only, the way the adapter does.
3. **Client config.** `gsa-anisette-url.txt` holds
   `v3:http://127.0.0.1:PORT/v3/get_headers`. The adapter posts the identity,
   derives the local-user hash and device UUID from the identifier itself, and
   presents the provisioning client info. The C-side keychain injection speaks
   the same `v3:` form, so keychain traffic rides the same identity. The
   server URL must be loopback on the client — an ssh tunnel from the client
   (`ssh -N -L 9724:127.0.0.1:6969 user@server`) as a launch daemon is the
   durable arrangement; a 10.9 client needs the server's sshd to accept its
   `ssh-rsa` signatures — the least ways to admit it are under piece 1.

Sign-in under a new identity invalidates tokens issued under the old one:
expect one password re-entry after switching, after which sign-in refresh,
Mail, Calendar/Contacts, iMessage and Keychain all run on the client's own
identity. Verified end-to-end on 10.9.5 on 2026-09-14: GrandSlam proof
accepted, account refresh HTTP 200, keyvalueservice HTTP 200, through a
free-tier VM and the box's own identity.

**When sign-in fails at its first step.** Two failures that look like one
appeared on the 10.9.5 machine in November 2026, and the log keeps them apart.

`account refresh completed (HTTP 401)`, again and again from 2026-11-24 04:39,
is the saved credentials being stale: the Apple ID's password had been changed
elsewhere. The account has to be signed in again with the new password, by the
two-attempt flow above.

`GrandSlam init failed (HTTP 200, hsc 200, ec -22410)` is not that. The first
step carries the account name and the device headers, and no password. It was
in the log on 2026-11-23 at 22:49, before the account store was last written
(2026-11-24 01:08) and hours before the first 401; and three sign-ins with the
new password on 2026-11-26 were each refused there: the pane handed the
password over (`credentials decoded (source Basic, …)`), the exchange stopped
at `init`, and the pane reported `AOSErrorDomain error 1000`. The password is
not sent at this step, so a wrong one cannot be what is refused.

The `-22410` is about the device data and not about how the device describes
itself. With the `v3:` identity on that machine, the pairing probe was answered
`-22410` for each of five presentations, each with the client identity on the
envelope and in the body together: the identity as provisioned
(`<Mac16,8> <macOS;26.5;25F71>`, akd's token); the same with `Mac OS X;` in
place of `macOS;`; the pair that restored sign-in for SideStore's users that
week (`<MacBookPro13,3> <Mac OS X;26.6;25F84>` with `akd/1.0 CFNetwork/811.5.4
Darwin/16.7.0`, [SideStore #1745](https://github.com/SideStore/SideStore/issues/1745));
a current one (`<Mac14,15> <Mac OS X;27.0.1;26A434>` with `akd/1.0
CFNetwork/3896.100.1.1.1 Darwin/27.0.0`); and the identity with the user agent
it was provisioned under. The host `gsd.apple.com`, which the server's
maintainer suggested in issue #61, answered with HTTP 403 and no GrandSlam
status. So it is the identity's one-time passwords, as that server derives
them, that Apple refuses (see the status note at the head of this section); no
client identity tried changed the answer, and a fresh identity on that server
is not worth provisioning.

**A bare 503 at the same step is a third thing, and was read wrongly here for
most of a day.** The `local:` generator's requests were dropped at Apple's
edge while a `v3:` identity's were answered with a status, and that was taken
for Apple refusing the generator's device data. It was not: it was this
adapter. The generator's set stored the machine's client identity under
`X-Mme-Client-Info`, with a lower-case `mme`, and the request builders read
`X-MMe-Client-Info`, with a capital one. So the body of the request said
`<MacPro5,1> <Mac OS X;10.9.5;13F1911>` as akd, and its envelope said
`<MacBookPro13,2> <macOS;13.1;22C65>` under Xcode, with a Mojave-era user
agent: one device outside, another's one-time password inside. Wowfunhappy's
adapter, which stores the identity under the other spelling and so sends a
consistent request, was accepted on the same machine in the same minutes; that
is how the difference was found. With the key put right and the generator's
user agent carried on the envelope, the probe's first step with `local:` was
answered with a challenge three times in three. The tests hold it there now:
`gsaprobe`'s `local` mode checks, on the wire, that the body names the identity
once and the envelope carries that same one.

What was accepted, in the same minutes and for the same account: that probe
with `local:`, the machine's own generator; and with device data minted by
another Mac, a `Mac16,8` on macOS 26 -- as minted and with either of the two
substituted client identities above, from that Mac, and twice from the 10.9.5
machine over a reverse tunnel. That server spells its key with the capital,
which is why it passed while `local:` did not. The source is under
[Self-hosted anisette from a modern Mac](#self-hosted-anisette-from-a-modern-mac).
One request tells which of these a machine is seeing, without a password:

```sh
AQUATRANSPORT_DIR=/usr/share/aquatransport/config build/gsa-pairing-probe '<apple id>'
```

It reads `gsa-anisette-url.txt` from the directory it is given, so a candidate
line can be tried from a scratch directory, with an empty `flags.txt` beside
it, and the installed one left alone; that is how the five presentations and
the sources above were compared.

**The identity fields must pair with the one-time password.** AOSKit's OTP is
minted under the current machine's AuthKit provisioning, so the accompanying
fields must come from the same context — exactly the pairing SideStore's
[MacAnisette](https://github.com/SideStore/MacAnisette) uses: client info from
`AKDevice.currentDevice.serverFriendlyDescription`, device ID from
`uniqueDeviceIdentifier`, local user from `localUserUUID`, routing info `0`, and
`AOSUtilities machineSerialNumber` for the optional serial field. A mismatched
pair — for example OTP from one machine paired with a different or hand-written
client identity, as with the legacy local-AOSKit mapping — is rejected by
Apple's edge as a **bare HTTP 503 with an nginx error page and no GrandSlam
status at all**. That response is widely misread as an IP block or an Apple
outage (see SideStore's 2026 sign-in issues); varying the client info, user
agent, IP address or network does not change it. Only a correctly paired, fresh
one-time password is accepted, and such a request is answered with a structured
GrandSlam response even from datacenter IPs.

### Local Anisette: the Mac's own generator

`local:` takes the server out of the picture. The routines that mint device
authentication data are still inside Apple's AOSKit on Mavericks; what the system
no longer does is call them, or hold provisioning for them to answer with. The
`aquatransport-anisette` executable does both, so the Mac presents its own
hardware identity and no other machine is involved. It is
[Wowfunhappy's design](https://github.com/Wowfunhappy/TLSFix), taken from
upstream's work of 2026-09-28 and offered here as one provider beside the two
below.

How it runs:

- The bootstrap registers `org.aquatransport.anisette.plist`, a socket-activated
  job, on Lion and later, unless iCloud support is disabled. Nothing is installed
  under `/Library/LaunchDaemons` or `/Library/LaunchAgents` for it.
- Clients connect to `/var/run/org.aquatransport.anisette.sock`. The broker runs
  as root, takes the caller's identity from the kernel, and execs a fresh worker
  with that user's UID, groups and home directory; only the worker calls Apple's
  code. That is what lets a sandboxed Mail or Calendar use it with no exemption,
  and the broker exits after 30 idle seconds.
- The worker reaches Apple's routines by name, in the loaded framework's own
  symbol table: they are local symbols, which `dlsym` cannot see. A framework that
  lacks them, or does not look as expected, fails closed.
- On first use, when Apple's state says the machine is not provisioned, the worker
  makes exactly one provisioning exchange with `gsa.apple.com`: a lookup, a start
  and a finish, at most three HTTPS requests, no redirects, no retries. After that,
  generating headers is local and makes no request.
- One machine-wide record, `/usr/share/aquatransport/state/anisette.plist`
  (root-owned, mode 0600), holds the hardware UUID, the routing value and the time
  of the last provisioning attempt. An attempt that Apple answered with a failure waits 24
  hours before another. One that got no answer at all is not counted, and the next request
  tries again: a network that is not up yet at login fails that way, and so does the
  generator's own first request when it reaches it before the framework is patched, as it
  can in the second between a package's payload landing and its postinstall (seen
  2026-11-27, when that one request held the machine out of iCloud until its record was
  removed by hand).

Account names, passwords, verification codes and service tokens never cross that
socket.

What to expect when switching to it:

- **It provisions this Mac as itself.** Apple's own state under
  `/Users/Shared/adi` is created or completed, a persistent change to the machine
  that an uninstall leaves alone. Switching identity invalidates tokens issued
  under the old one, so the iCloud pane asks for the password once more.
- **Tried live on 10.9.5 on 2026-11-26: accepted.** The generator did its part
  from the first: it provisioned the Mac with one exchange against
  `gsa.apple.com`, and then minted headers on demand. The first requests
  carrying them were answered with a bare HTTP 503, which looked like Apple's
  edge refusing the pairing, and was for most of a day written down as that.
  It was this adapter: the set stored the machine's client identity under a key
  the GrandSlam envelope did not read, so the envelope described another device
  (*When sign-in fails at its first step*, under *Anisette V3*). With that put
  right, the pairing probe's first step was answered with a challenge, three
  times in three, in the same minutes as a `v3:` identity was refused. The same
  afternoon the preference pane's own helper got through device data and password
  to Apple's request for a code on this generator, and at 23:01 a sign-in in the pane
  completed on it (*Install and try a sign-in*). Upstream's own notes mark their
  November login work "live acceptance remains to be tested". The sources are one line apart, and the pairing probe (under
  Validation) says in one request whether Apple is answering a source.
- **The engine's own injection has no local source.** Where the Objective-C
  module cannot arm in a process making keychain or escrow requests, the engine
  adds the device headers itself, from the provider line -- and it understands
  `exec:`, `v3:` and a URL, not `local:`. The keychain client on the 10.9.5
  machine is `syncdefaultsd`, a Foundation process in which the module does
  arm, so Keychain should ride the module as under upstream's `local:`-only
  build; a process where it cannot would send without device headers. Read
  from the code, not yet seen live.
- **A missing helper is an error, not a fallback.** With `local:` configured and
  the service absent, sign-in stops with "The local Anisette service is
  unavailable". No other source is consulted.
- **The broker also keeps pending verification sessions, for a flow this fork
  does not run.** Upstream's work of 2026-11-30 (merged 2026-12-26) gave the
  broker three more socket operations: an adapter may hand it the challenge a
  `409` left, keyed by account and -- for iMessage -- by the exact request, and
  a replacement authentication process may take it back and complete the sign-in
  with the code alone. Upstream saw Mavericks replace the helper between password
  and code. This fork's adapter keeps the challenge in the process that asked
  (*Integration and authentication details*: the password with the code on the
  end completes a sign-in from any process, which covers the replacement without
  state), so it makes no use of the operations; `tools/pending-state-test.c`
  and `anisette-ipc-test` cover them offline all the same. Porting the hand-off
  into this adapter's flow is a change of its own.
- Install or update, then reboot: the job is registered at boot, and the processes
  that load the GSA module must be restarted to pick up the new build.

## Install and try a sign-in

Install or update the built libraries with:

```sh
sudo ./install-macos.sh install
```

GrandSlam authentication is enabled automatically; no enable flag is needed. An
update preserves the existing Security.framework patch, its original backup, and
configuration files. A source build alone does not update installed libraries.

Quit and reopen System Preferences, then sign in normally. A reboot is not required
for the preference pane's own requests. If an account helper owns the request, that
process must also be restarted to load updated code.

For trusted-device two-factor authentication, the first attempt returns an
authentication failure to the old client, and Apple sends the code: a sign-in request
appears on the trusted devices, and Allow shows it. Read the code, then retry within
five minutes using **your password immediately followed by the six-digit code** -- or
the code by itself, where the pane asks for it that way. Entering the password on its
own again asks Apple for the code again. The password and the code can be given
together the first time as well: read the code off the device before you start and
type the password with it on the end. That needs no second attempt, and it is how the
sign-in of 2026-11-26 was made. Keep the same preference pane/helper process running
between attempts. Pending state stores the
verification session and the length of the password that was submitted, never the
password, and is bounded to 32 accounts per process. Expired entries are removed on the
next attempt. The log's credentials line records the length of the password field, and
never any of it.

An accepted code completes the sign-in. Apple returns a password-equivalent token
with the code it accepts, in the `X-Apple-PE-Token` reply header, and the token the
sign-in then presents to iCloud in place of the password is that one, put into the
session of the exchange that asked for the code. Until 2026-11-26 the adapter instead
ran the password exchange a second time and took the token from that reply's session,
as AltSign does. On the 10.9.5 machine that day Apple accepted the code and answered
the repeated exchange `409` again; the adapter went on to submit the same code a
second time, which spent it (`-21669`), and the pane asked again. A reply that
carries no token still falls back to repeating the exchange (`2fa-code-only` covers
the first, `2fa-rerun` the fallback).

**Password and code together.** Nothing has to be asked for first. When a request
carries six digits on the end of the password and the process making it has no
challenge pending, the adapter asks with the digits off and checks them against the
challenge that comes back, as on any retry. The case is not rare on this pane: the
password typed into it is saved, and iMessage's and FaceTime's agent reads it too. On
the 10.9.5 machine on 2026-11-26 that agent held the challenge and Apple accepted the
code there -- it signed iMessage in -- and forty-one seconds later the pane's helper
was sent the same string with no challenge to match it to, and Apple refused the whole
of it as the password (`-22406`). Every such refusal counts at Apple as a wrong
password. At 23:01 that day the pane's own helper was given the sixteen characters
this way, and the sign-in completed. A password whose own last six characters are digits is still taken as typed,
at the cost of one refused attempt with the shorter string (`2fa-one-step` covers the
first, `password-tail-digits` the second).

Three things about that exchange are worth knowing. Each comes from upstream's
work of 2026-11, and each has an offline case of its own (`tools/gsaprobe.m`, the
`2fa-*` modes):

- Apple has answered `hsc 409` — verification wanted — with no `au` hint at all,
  with the hint only inside the encrypted session, and under a new name. All three
  now take this flow. A hint naming `secondaryAuth`, which is SMS, is still refused
  as unsupported, since there is no adapter for delivering a code that way.
- The code check, `/grandslam/GsService2/validate`, has answered with its `ec` at
  the top level rather than in the usual envelope. It is read in either place, and
  a code counts as accepted only on a numeric `ec` of 0. A refusal there used to
  pass as approval, and the retry then ran a second password exchange on a code
  that had never been accepted.
- The code is not asked for. Apple sends it with an answer that names no method:
  on 2026-11-26 codes were accepted ten and twenty-two seconds after such answers,
  while a request for the prompt, `/auth/verify/trusteddevice`, was answered
  `HTTP 403` every time, with this adapter's headers and with AltSign's. SideStore's
  SideSign stopped asking too, on 2026-10-13. The prompt is requested only where
  Apple names the trusted-device method, as it did in September. A code produced by
  hand still completes the sign-in. On iOS 18 and 26 a trusted device offers **Get
  Verification Code** only while it is offline -- Airplane Mode, and Wi-Fi off as
  well: Settings, the account, *Sign-In & Security*, the pop-up *Account Details
  Unavailable*.

The old pane may show a generic authentication failure rather than instructions for
entering the code. The user completed the two-attempt flow with a real account in
September. On 2026-11-26, on the 10.9.5 machine, an accepted code signed iMessage in by
the token (`iMessage delegate authentication completed (HTTP 200, status 0, delegate
status 0)`), and at 23:01 the pane's own helper completed an iCloud sign-in the same
way, from the password and the code typed together: `verification validation
response (HTTP 200, ec 0)`, `verification token issued`, `verification accepted;
signing in with Apple's password-equivalent token`, then `account refresh completed
(HTTP 200)`. SMS-only
verification (`secondaryAuth`), account recovery, account creation, terms acceptance,
and Game Center are not implemented. The experimental iMessage profile
adapter is described below; its server acceptance is not yet verified. This module does not
guarantee that iCloud services work after account creation.

On Mavericks, a narrow Find My compatibility fix (from upstream) adds a missing
top-level `"positionType": ""` to JSON POST bodies at
`https://p<number>-fmip.icloud.com/fmipservice/findme/<dsprsid>/<hardware-udid>/currentLocation`
(and the unnumbered `fmip.icloud.com` host). It preserves existing values, the
server shard, authentication, and all other JSON fields. It skips streamed,
compressed, malformed, and over-1-MiB bodies. The native CFURLRequest transport
still sends the request; this does not implement Find My registration or other
service operations. Location data is not logged. Like authentication endpoints,
Find My hosts bypass generic redirect/header rules while the adapter is enabled.
This fix shares `disable-icloud-gsa`. Run `bash tools/findmy-selftest.sh` on
Mavericks for its offline request regression tests. Live location delivery still
needs verification with a real device/account; full Find My support is not
implemented.

To turn the capability off, add `disable-icloud-gsa` to
`/usr/share/aquatransport/config/flags.txt`. Remove that line to turn it back on. An already running
exchange finishes unless its caller cancels it. Restart the process to unload the
module and discard pending verification state. Anisette or protocol errors stop the
attempt; the adapter does not silently retry using the submitted password.

## Integration and authentication details

The protocol flow was studied in [Epixx512/GSAPort's Tweak.x](https://github.com/Epixx512/GSAPort/blob/main/Tweak.x).
This is an independent implementation of the relevant exchange, not a vendored copy
of that unlicensed repository. Local anisette discovery was cross-checked against
[AltServer's AOSKit integration](https://github.com/altstoreio/AltStore/blob/marketplace/AltServer/Anisette%20Data/AnisetteDataManager.swift).

The C rewriter loads the separate Foundation module from beside the engine only
when GSA is enabled and a request addresses the Apple authentication or DAV hosts, or
Mail sets up TLS to an iCloud IMAP/SMTP host with legacy MailCore already loaded. It
requires Foundation already present and Darwin 11 or later. There is no Foundation
load from the Security constructor. In particular, installing AquaTransport does not
load it into sshd, loginwindow, or non-networking processes at launch.

The module intercepts HTTPS requests on `setup.icloud.com`, port 443, for:

* `/setup/login_or_create_account`
* `/setup/iosbuddy/loginDelegates`
* `/setup/authenticate/<Apple ID>` (including the literal `$APPLE_ID$` placeholder)
* `/setup/get_account_settings` with a numeric DSID and a modern `E`- or `U`-prefixed MME token

It recognizes preemptive Basic authentication or a plist body containing
`username`/`apple-id` and `password`. It lowercases the account identifier before
the GrandSlam handshake and token exchange; password spelling is preserved.
Existing-account settings requests instead retain their DSID/token, method and
body and receive fresh anisette headers. They never enter the password or 2FA
flow. Older tokens and password-based settings requests retain native behavior.
Requests with streamed bodies, unsupported
credential formats, or different endpoints retain their native behavior. There is
no generic browser-login or `NSURLSession` support claim. With GSA enabled, general
redirect/header rules are bypassed for `gsa.apple.com` and `setup.icloud.com` so
they cannot redirect credentials or overwrite authentication headers.

Calendar and Contacts use a separate streaming `NSURLProtocol` for HTTPS
on `caldav.icloud.com`, `contacts.icloud.com`, and their `p<digits>-` shard hosts.
Native discovery URLs can include an escaped username. Calendar port 8443 and
Contacts port 8843 are mapped to port 443; resource paths and usernames are
preserved. URLs containing passwords and other ports retain native behavior.
It adds device authentication data, cached for 60 seconds per process. The native
client still selects credentials and handles authentication challenges; request
methods, bodies, and DAV response headers are preserved. Response data streams
without the authentication transport's 4 MB cap. Redirects return to the native
client after device headers are removed; cross-origin redirects also lose any
explicit Authorization header. A redirected DAV request must pass the host check
again. General redirect/header rules cannot modify these reserved service hosts.
The same `disable-icloud-gsa` flag disables the sign-in, DAV and Mail adapters.

**iCloud Keychain** (2026-09-13): the keychain parameter and escrow services
(`p<digits>-keyvalueservice.icloud.com`, `p<digits>-escrowproxy.icloud.com`)
carry the same token authentication and are covered by the same streaming
adapter and host reservation. Their client, `syncdefaultsd`, builds requests
inside NSURLSession, which none of the request- or message-construction hooks
observe; the Foundation module is therefore loaded from the TLS peer-name hook
(the entry Mail uses), arming the adapter in time for the KVS client's retries.
Daemons where the module cannot arm get device headers injected directly by
the C rewriter from a loopback-only fetch of the configured anisette provider,
cached one minute. With this, `syncdefaultsd`'s KVS exchanges return HTTP 200
and the pane completes iCloud Keychain enablement; the SOS circle itself then
follows its native approval flow. Find My Mac remains unavailable without a
Recovery HD, and quota display (`p<digits>-quota.icloud.com`) has no adapter.

### iMessage profile authentication

Adapter 9 adds default-on handling for HTTPS POST requests to
`/WebObjects/VCProfileService.woa/wa/authenticateUser` on exactly
`profile.ess.apple.com` and the older `service.ess.apple.com`, port 443. Other
profile operations and the subsequent IDS certificate/registration exchange remain
native. General redirect/header rules bypass these two hosts while GSA is enabled.

Mavericks' `IDSProfileAuthenticationMessage` sends `username` and `password` in
a plist; its base class requests compression. This agrees with the gzip request
documented in [Quarkslab's protocol investigation](https://blog.quarkslab.com/imessage-privacy.html).
The adapter accepts uncompressed or gzip plists, limits both input and decoded
output to 1 MiB, and rejects malformed/compressed streams and unsupported encodings
without submitting the original password. Userinfo, nonstandard ports, query strings
and different paths are outside its scope.

It uses the existing GrandSlam handshake and trusted-device verification flow.
While verification is pending, it returns the native profile authentication error
5000 without contacting the legacy endpoint. Once GrandSlam issues a PET, adapter
10 exchanges it at `https://setup.icloud.com/setup/iosbuddy/loginDelegates`, requesting
only `com.apple.madrid`. It supplies the username/PET, device headers and
`X-Apple-ADSID`. Both the overall and delegate statuses must be numeric zero, and
`service-data` must contain nonempty `profile-id` and `auth-token` strings. Only then
are those server-issued credentials translated into the profile response expected
by Mavericks. Failed or malformed replies never become successful activation.
There is no fallback request to `authenticateUser`, and no token caching/replay.
The existing `disable-icloud-gsa` flag also disables this adapter.

The PET-to-delegate exchange is independently implemented with reference to
[rustpush's historical implementation](https://github.com/OpenBubbles/rustpush/blob/75e453ca691d3631275fe2a4621c6085b5a86567/src/auth.rs).
The legacy Madrid delegate follows the user's
[documented loginDelegates workaround](https://forums.macrumors.com/threads/tutorial-fix-facetime-game-center-login-grinning-squinting-face.2458114/).
The newer `com.apple.private.ids` delegate and its additional device-validation
exchange are not used here.

**Validation status:** On 2026-09-09, original numeric tracing showed HTTP 200 with
profile status 5000 for the password-only attempt, then HTTP 200 with 5068 for the
password-plus-code attempt. Mavericks maps 5068 to registration error 9 (generic
server error). Adapter 9 then successfully obtained a GSA PET in Apple's separate
`IMRemoteURLConnectionAgent` process, but the profile endpoint still returned 5068
when given that PET. Absence of the GSA module in `identityservicesd` itself does
not establish that interception failed: the HTTP request runs in the XPC agent.
Use ASL's `Seq` substring operator to find AquaTransport diagnostics; `C` alone is
case-folded equality, not a contains query.

On 2026-09-13, with self-hosted AKDevice-paired anisette, a real user sign-in
completed the full chain on 10.9.5: GrandSlam SRP challenge accepted, adapter 9's
profile exchange, and adapter 10's Madrid delegate login at
`/setup/iosbuddy/loginDelegates` returning HTTP 200 with overall status 0 and
delegate status 0. The user signed into Messages — the first confirmed Apple-side
acceptance of the PET-to-delegate exchange. Message sending and FaceTime
activation remain separately unverified.

Adapter 10 passes 98 offline checks, including compressed iMessage sign-in, 2FA,
failed delegates, missing credentials, malformed statuses, rejected redirects,
invalid server proofs, decompression limits, endpoint scope and the off flag,
alongside the existing iCloud/DAV/Mail checks. Apple issuing the Madrid delegate
with this PET and successful native iMessage activation still require a user test.
The offline 2FA tests run in one process; they do not verify preservation of pending
verification state across an XPC agent restart. FaceTime uses the same profile
endpoint, but its use of this delegate and repeated authentication are unverified.

### Mail ATOKEN device fields

The supplied Sequoia installer contains a materially newer `atoken.so` than the
earlier Yosemite/Sierra samples. Its mechanism is still named `ATOKEN`. Its
response contains six UTF-8 fields separated by five NUL bytes, without a trailing
NUL: authorization person ID, authentication person ID, token, then three device
fields obtained through SASL callbacks `0x4a05`, `0x4a06`, and `0x4a07`.
The order and separators were verified by executing the extracted plugin's pure
buffer-building routine with six synthetic strings; no account/network calls were
made. The extracted universal plugin's SHA-256 was
`a250098e6401b479a299f2131e172cd5b427038ccb9b2b5a95760ef25851cdc9`.

The corresponding Mail client fields are `machineID`, `oneTimePassword`, and
`clientInfo` in the newer
[MCSaslClient header](https://github.com/w0lfschild/macOS_headers/blob/master/macOS/PrivateFrameworks/MailCore/3445.104.11/MCSaslClient.h)
and [MFAccount interface](https://github.com/w0lfschild/macOS_headers/blob/master/macOS/PrivateFrameworks/Mail/3445.104.11/MFAccount.h).
The adapter maps these to the existing provider's `X-Apple-I-MD-M`, `X-Apple-I-MD`,
and `X-MMe-Client-Info` values, using its existing client identity if the optional
client-info field is absent. This mapping follows the client field order; the
Sequoia caller's client-info implementation was not recovered. The user confirmed
Mail works with this adapter after restarting Mail and testing the installed build.
Sending through SMTP has not been separately confirmed.

The C engine loads the adapter during `SSLSetPeerDomainName`, before taking a TLS
context lock, only for exact iCloud IMAP/SMTP hosts and with legacy MailCore already
present. The adapter replaces `_MCAppleTokenSaslClient initialResponse` in memory.
It preserves native credential retrieval and appends device fields only to an
existing three-field response with an `E`- or `U`-prefixed token and an iCloud account
hostname. IMAP and SMTP hosts under `mail.me.com` and `mail.icloud.com`, including
their `p<digits>-` shards, are recognized. Other accounts and older tokens retain
native behavior. Device data is cached for 60 seconds per Mail process; credentials
are not cached by this adapter. Missing device data fails the local authentication
attempt. Neither Mail.app nor the system SASL plugins are replaced.

All Sequoia archives, extracted resources, analysis files and archive-reader tools
were confined to a hidden, mode-0700 `.noindex` temporary directory with a
`.metadata_never_index` marker. No image was mounted and no application bundle was
extracted or registered with LaunchServices. These temporary files were removed
after inspection; the supplied ISO was retained.

Local inspection of the supplied Yosemite and Sierra 10.12.6 installers found
only the legacy `ATOKEN` mechanism in their token plugins (versions 187 and 192).
Both construct `authorization-ID NUL authentication-ID NUL token`, without
additional device fields. Sierra's MailCore (3273) selects `ATOKEN`; Mail obtains
its token through the system account's `icaAuthToken` accessor. No `ATOKEN2`
implementation was found in the inspected Mail executable, Mail, MailCore,
MailService, MailSupport, libsasl2, or token plugin. This does not establish
whether Sierra can obtain a different credential accepted by the older protocol;
it does not supply a reference for implementing `ATOKEN2` on Mavericks.
Neither image was mounted or installed, and no account authentication was tried.
All temporary installer archives, extracted binaries, disassembly, and archive
reader files were removed after inspection; the original downloads were retained.

### Mail credential trace on Mavericks

Local disassembly and a bounded trace of the running Mail process on 2026-09-09
established the following path:

1. The adapter exchanges the GrandSlam password-equivalent token at
   `/setup/authenticate/<account>` and obtains `tokens.mmeAuthToken`.
2. The subsequent account-settings response passes back to the native helper.
   Earlier service diagnostics established that its returned MME token was
   present and unchanged from the token used for that settings request.
3. AOSKit's `AOSKPersistMailProperties:` copies `tokens.mmeAuthToken` into
   `kAOSMailAuthTokenKey` (`mailAuthToken`), alongside the account's person ID.
4. `MFAosImapAccount appleAuthenticationToken` retrieves that mail property through
   `_AOSAccountRetrieveMailProperties`. The SMTP account delegates to the IMAP
   account for both its person ID and token.
5. MailCore's `_MCAppleTokenSaslClient` constructs the native ATOKEN response.

The configured Mail address alias exists and resolves to the signed-in account's
DSID. Mail is configured for ATOKEN with TLS on port 993. The live trace observed
successful credential-property transactions and non-null ATOKEN responses.
It subsequently observed IMAP's failed-authentication response handler, Mail error
1032, and unsuccessful `executeAuthenticate:` results. Thus the observed failure
occurs after local credential retrieval, at IMAP authentication. This does not
prove that ATOKEN2 is required or that a separately issued Mail token is needed.

One normal Get Mail check was requested for the sole iCloud account; the traces
also observed Mail's own retries. They recorded presence flags, outcome flags,
and numeric error codes only. They did not record account identities, credential
values, server response text, or messages. Both traces exited automatically.
No account was signed out and no system code was changed for this investigation.

A concrete untested difference remains in token issuance: `aq_apple_request`
supplies the adapter/provider client identity to the authenticate exchange.
The original native client identity is restored only on the later settings
request. Whether preserving the native identity during token issuance changes
the credential Apple issues remains unverified. The old working token was not
retained, so its format cannot be compared with the newly issued token.

The exchange uses SRP-6a with the RFC 5054 2048-bit group, SHA-256 and Apple's
`s2k`/`s2k_fo` password transformations. It validates integer bounds, rejects invalid
server public values, verifies the exact-length M2 proof with a constant-time
comparison, and only then decrypts the session data using AES-256-CBC. Group
integers in the session key and proof hashes retain the full 256-byte group width,
matching CoreCrypto's SRP6a_HASH variant. The OTP is included in the GrandSlam
client-data plist, not duplicated in that exchange's HTTP headers. Secret
exponents and C key buffers are cleared when released. Foundation strings/data used
during an attempt are transient, but their storage cannot be guaranteed erased.

The resulting password-equivalent token authenticates with iCloud; the legacy
login-or-create route then fetches account settings using the returned DSID and
`mmeAuthToken`. The delegate route substitutes the token into its original plist.
Response URLs map back to the original request and stale length/encoding/cookie
headers are removed. Requests run on a serial worker queue with cancellation,
30-second per-request limits and a 4 MB response cap. Certificate validation stays
with the configured AquaTransport/system trust path. The module adds no trust bypass.

GSA diagnostics record stage/error codes, the credential transport format, and
whether account case was normalized, without
account names, passwords, device identifiers or tokens. The `debug` flag additionally
writes these codes to AquaTransport's log. Do not enable unrelated OS/framework
credential tracing to diagnose sign-in: AOSKit has its own logging behavior.

## Validation

`tools/gsa-selftest.sh` uses a catch-all mock URL protocol: no Apple request, real
credentials, or network access is needed. Coverage includes independent Python SRP
server vectors for `s2k`, `s2k_fo`, leading-zero salts, short public keys and short
shared secrets; invalid public values and
iteration counts; short/incorrect/repeated proofs; full token conversion; malformed
responses; missing anisette; refused redirects; trusted-device retry; cancellation;
endpoint scoping; conflicting rewrite rules; and
the real AOSKit CFURLConnection path, including Basic authentication with a
mixed-case account and password. Saved-token refresh tests cover native AOSKit,
missing anisette, redirects and exclusion of older tokens. DAV tests cover the native
request path, device headers, unchanged methods and bodies, streamed response
chunks and DAV headers, authentication-challenge replies, cancellation, redirect
header removal, host scoping, native discovery usernames and legacy ports, provider failure and
the disable flag. Mail tests load Mavericks' actual MailCore with a synthetic
account and exercise the C TLS trigger, six-field response, challenge replies,
IMAP/SMTP host scoping, device cache, provider failure, legacy-token preservation,
and both initial and runtime disabling. MailCore is available only to x86_64
non-GC processes on this machine. The remaining suite runs both Intel architectures plus a
64-bit GC-enabled host. The local Anisette generator has its own offline tests,
run by the same script on both architectures: `tools/anisette-state-test.c` for the
machine-wide record and the descriptor a worker inherits; `tools/anisette-service-test.m`
for the helper's provisioning and repair exchange, against synthetic Apple replies and
with Apple's routines replaced; `tools/anisette-ipc-test.m` for the socket client's
framing and error cases, against a fixture server; and `tools/anisette-local-test.m` for
the provider selection: with `local:` configured and nothing listening, the adapter fails
closed on the service's error and makes no request -- and then, with the generator
replaced by the fixture, takes the set the provider itself returns and checks
that each request builder says what the generator said. `tools/gsaprobe.m` has a
`local` mode for the whole sign-in exchange with that set, through the module:
on the wire, the body names the client identity once and the envelope carries
that same one, with the generator's user agent. `tools/gsa-diagnose.m` runs the
configured provider for real, without reading credentials or starting Apple sign-in. Run
it by hand on the machine concerned: with `local:` it makes the provisioning exchange if
the machine is not provisioned yet, and with a server it sends the device identifier as
described above. `tools/gsa-pairing-probe.m` goes one step further and still without a
password: it sends the first step of the sign-in exchange -- the account name and the
device headers -- through the adapter's own exchange code, and prints whether Apple
answered with a challenge, refused it with a status, dropped it at the edge with a
bare 503, or answered with a Status that carries no challenge a proof could be
built from (since 2026-12-26: acceptance requires the salt, server value,
protocol, continuation and iteration count the adapter itself requires); the
HTTP status, hsc and ec are in the system log. `tools/gsa-selftest.sh` builds it
beside `gsa-diagnose`, from the same sources and libraries, and runs neither:
both reach Apple.
Whether Apple then completes a sign-in remains a separate, live validation.

## Safari iCloud sync on Mavericks

Ported from Wowfunhappy's work of 2026-11-25. Safari 7's open tabs, bookmarks, Reading
List and browsing history are bridged to their current iCloud containers. Other devices'
tabs appear in Safari as native devices; local tabs are taken from Safari's own filtered
device list, after its private-browsing checks, and encrypted before upload. Bookmarks and
Reading List go through Safari's bookmark file lock and reload path; history through its
native batch operations.

Refresh is driven by Safari's own events -- tab save and show, bookmark save and reload,
history changes, account changes -- with no polling timer. A per-user worker waits on
notifications and calls into a small native bridge for the cryptographic parts. The worker
is `aquatransport-cloudtabs` in `/usr/share/aquatransport/cloudtabs/`, the stock Python 2.7
of 10.9 running scripts beside it; its job `org.aquatransport.cloudtabs.plist` is
registered in the signed-in user's session by the bootstrap, which Safari and the iCloud
pane run with `--user-features`. Safari's side is `aquatransport_safari.dylib`, loaded
lazily by the engine once Safari's own framework is there to hook.

**To start it:** Safari must be enabled for the current account in iCloud preferences.
An account that is already signed in initializes by switching Safari off and on again
there. The switch starts a setup helper, `aquatransport-cloudtabs-authorize`, which asks
for the Apple ID password in a sheet attached to the pane and never writes outside
`~/Library/Application Support/AquaTransport/CloudTabs` (mode 0700, files 0600). Where
Apple asks for a two-factor code, the sheet asks for it next: Apple sends the code with
its answer, as for the sign-in itself, and the password with the code on the end is
accepted in the first sheet as well -- the helper is built from this adapter's module.
Only scoped service credentials, Safari's service keys, merge state and UI caches are
kept. Adding `disable-safari-cloudtabs` to `flags.txt` turns the whole bridge off.

Three things differ from upstream's version, for whoever merges their tree again:

- **The pane.** The switch is hooked only where `MMBookmarksService` runs. On the 10.9.5
  machine that is the Internet Accounts pane's own service,
  `com.apple.preferences.internetaccounts.remoteservice`, and nowhere else: upstream's
  list of process names has the main pane process and an `icloud` service name, so on
  that machine their hook would never have armed. The Internet Accounts name is in the
  list here, and the lazy-load test runs under all three names.
- **The setup helper's sign-in.** It includes this fork's `aquatransport_gsa.m`, so it
  asks Apple the way this adapter does (above), not the way upstream's does.
- **Removal.** The receipt-driven uninstaller removes the feature's files; its private
  state, which holds credentials, goes with it for every user. The rest of what a user
  keeps under `~/Library/Application Support/AquaTransport` is theirs and stays, where
  upstream's uninstaller deletes the whole folder.

**Validation.** `tools/test-safari.sh` runs every offline check on a 10.9 machine, on
both Intel architectures, on synthetic data: the bookmark file merge and Reading List
fields; the bookmark model, wire format, merge state and publication; history sync; the
record formats and keys; the worker's HTTP framing through this fork's module; the
prompt channel and real AppKit sheets; the per-user job's registration and its gates;
the bridge's late loading into Safari and into the pane; and the native bridge's exports.
It passes on the 10.9.5 machine with this build. What has not been seen yet is a live
sync: tabs, bookmarks or history crossing between the 10.9 machine and another device.
