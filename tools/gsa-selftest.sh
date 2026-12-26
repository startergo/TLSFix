#!/bin/bash
# Offline. Synthetic credentials only; a catch-all NSURLProtocol prevents socket I/O.
set -eu
DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$DIR"
GSA_CC="${AQUATRANSPORT_GSA_CC:-$DIR/build/gsa-toolchain/bin/clang}"
[ -x "$GSA_CC" ] || GSA_CC="${AQUATRANSPORT_GSA_CC:-clang}"
# The probes build fat, and the i386 slice cannot link against the default SDK; the same
# 10.7-era SDK the GSA module itself uses (see build-macos.sh) supplies it.
GSA_SDKROOT="${AQUATRANSPORT_GSA_SDK:-}"
[ -z "$GSA_SDKROOT" ] && for cand in "$HOME/leopard-webkit-build/sdk/MacOSX-SDKs/MacOSX10.9.sdk" \
                                          "$HOME/Downloads/MacOSX10.9.sdk"; do
  [ -d "$cand/usr/lib" ] && GSA_SDKROOT="$cand" && break
done
[ -n "$GSA_SDKROOT" ] || { echo 'no 10.7-era SDK found: set AQUATRANSPORT_GSA_SDK'; exit 1; }

# Every probe is an executable, and linking one needs crt1.10.6.o, which 10.7-era SDKs no
# longer carry (it moved into the toolchain, and this machine's /usr/lib does not have it
# either -- modern clang errors with "library 'crt1.10.6.o' not found", clang 3.4.2 the
# same). The crt objects come from the 10.6 SDK: an explicit AQUATRANSPORT_SDK or SDKROOT
# is honoured only when it actually has them, since SDKROOT is routinely set to the current
# SDK by Xcode build shells and that one carries no crt files at all. The overlay gives
# every build a sysroot with both: everything of the 10.9 SDK by symlink, plus the crt
# files copied in.
# The developer directory's own copy is the fallback, then ~/Downloads, as in build-macos.sh.
CRT_SRC=""
DEV_SDKS="$(unset DEVELOPER_DIR; xcode-select -p 2>/dev/null || true)"
for cand in "${AQUATRANSPORT_SDK:-${SDKROOT:-}}" \
            "$DEV_SDKS/Platforms/MacOSX.platform/Developer/SDKs/MacOSX10.6.sdk" "$DEV_SDKS/SDKs/MacOSX10.6.sdk" \
            "$HOME/Downloads/MacOSX10.6.sdk"; do
  [ -n "$cand" ] && [ -f "$cand/usr/lib/crt1.10.6.o" ] && CRT_SRC="$cand" && break
done
[ -n "$CRT_SRC" ] || { echo "no SDK with crt1.10.6.o found: set AQUATRANSPORT_SDK to the 10.6 SDK"; exit 1; }
GSA_LINKROOT="$DIR/build/gsa-sysroot"
# The overlay is cached by its crt objects, so it is taken down when either SDK it was made
# from is no longer the one this run settled on: an AQUATRANSPORT_GSA_SDK or AQUATRANSPORT_SDK
# that names another SDK would otherwise leave every probe below on the previous one, and
# nothing would say so.
GSA_LINKROOT_ID="gsa=$GSA_SDKROOT crt=$CRT_SRC"
if [ ! -f "$GSA_LINKROOT/.aquatransport-sdks" ] ||
   [ "$(cat "$GSA_LINKROOT/.aquatransport-sdks" 2>/dev/null)" != "$GSA_LINKROOT_ID" ]; then
  rm -rf "$GSA_LINKROOT"
fi
if [ ! -f "$GSA_LINKROOT/usr/lib/crt1.10.6.o" ]; then
  rm -rf "$GSA_LINKROOT"; mkdir -p "$GSA_LINKROOT/usr/lib"
  for f in "$GSA_SDKROOT"/*; do ln -s "$f" "$GSA_LINKROOT/$(basename "$f")"; done
  for f in "$GSA_SDKROOT"/usr/*; do [ "$(basename "$f")" = lib ] || ln -s "$f" "$GSA_LINKROOT/usr/$(basename "$f")"; done
  for f in "$GSA_SDKROOT"/usr/lib/*; do ln -s "$f" "$GSA_LINKROOT/usr/lib/$(basename "$f")"; done
  for f in "$CRT_SRC"/usr/lib/crt*.o "$CRT_SRC"/usr/lib/bundle1.o "$CRT_SRC"/usr/lib/dylib1*.o; do
    [ -f "$f" ] && cp "$f" "$GSA_LINKROOT/usr/lib/"
  done
  printf '%s\n' "$GSA_LINKROOT_ID" > "$GSA_LINKROOT/.aquatransport-sdks"
fi
# An array, and not a string: $GSA_LINKROOT is under this checkout, so a path with a space
# in it would split into two arguments at every use below.
GSA_SDK=(-isysroot "$GSA_LINKROOT")
LIB="$DIR/build/stage/usr/share/aquatransport/aquatransport.dylib"
[ -f "$LIB" ] || { echo 'Run ./build-macos.sh first'; exit 1; }
CONF=$(mktemp -d /tmp/aquatransport-gsa-test.XXXXXX)
trap 'rm -rf "$CONF"' EXIT
: > "$CONF/flags.txt"
printf 'http://127.0.0.1:9/anisette\n' > "$CONF/gsa-anisette-url.txt"
# The `local:` provider gets a configuration of its own: the probes that load the engine keep
# the mock URL above, and the fail-closed case must not fall through to it.
mkdir -p "$CONF/local"
: > "$CONF/local/flags.txt"
printf 'local:\n' > "$CONF/local/gsa-anisette-url.txt"
# These would break the exchange if authentication were subject to generic rules. The `local:`
# configuration carries the same two, so that its provider is tried under them too.
printf '*\nhttps://gsa.apple.com/\nhttps://example.invalid/\n' > "$CONF/redirects.txt"
printf '*\nhttps://setup.icloud.com/\nAuthorization: must-not-replace-token\n\n*\nhttps://profile.ess.apple.com/\nAuthorization: must-not-replace-token\n' > "$CONF/headers.txt"
printf '*\nhttps://gsa.apple.com/\nhttps://example.invalid/\n' > "$CONF/local/redirects.txt"
printf '*\nhttps://setup.icloud.com/\nAuthorization: must-not-replace-token\n\n*\nhttps://profile.ess.apple.com/\nAuthorization: must-not-replace-token\n' > "$CONF/local/headers.txt"
# gsa-vectors.py runs under both pythons; prefer python3, which is what a modern host
# has -- several still ship no unversioned `python` at all.
PY="$(command -v python3 || command -v python)" || { echo "no python found for gsa-vectors"; exit 1; }
"$PY" tools/gsa-vectors.py > build/gsa-vectors.h
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.7 "${GSA_SDK[@]}" -Wno-deprecated-declarations \
    -Ibuild -Ibuild/openssl/include tools/gsacrypto.c build/openssl/lib/libcrypto.a -o build/gsacrypto
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.7 "${GSA_SDK[@]}" -Wno-deprecated-declarations \
    -Ibuild/openssl/include tools/gsaprobe.m build/openssl/lib/libcrypto.a -lz -framework Foundation -o build/gsaprobe
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.7 "${GSA_SDK[@]}" -Wno-deprecated-declarations \
    -Ibuild/openssl/include tools/gsa-diagnose.m src/mac/aquatransport_gsa_crypto.c \
    src/mac/aquatransport_config.c build/openssl/lib/libcrypto.a \
    -framework Foundation -framework IOKit -lz -o build/gsa-diagnose
# The pairing probe (docs/ICLOUD.md): one GrandSlam init for an account, and no password.
# Built here and run by hand, like the diagnose probe above it -- both include the adapter,
# so both need the SRP code, the configuration object and the libraries it links, and both
# reach Apple, which is why neither is run by this suite.
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.7 "${GSA_SDK[@]}" -Wno-deprecated-declarations \
    -Ibuild/openssl/include tools/gsa-pairing-probe.m src/mac/aquatransport_gsa_crypto.c \
    src/mac/aquatransport_config.c build/openssl/lib/libcrypto.a \
    -framework Foundation -framework IOKit -lz -o build/gsa-pairing-probe
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.7 "${GSA_SDK[@]}" tools/davprobe.m -framework Foundation -o build/davprobe
clang -arch x86_64 -mmacosx-version-min=10.7 "${GSA_SDK[@]}" tools/mailprobe.m -framework Foundation -framework Security -o build/mailprobe
# The local Anisette generator, all offline: the machine-wide state file and the descriptor a
# worker inherits; the helper's provisioning and repair exchange, against synthetic Apple
# replies and with Apple's native routines replaced; and the socket client's framing and
# error cases, against a fixture server on a scratch socket.
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.7 "${GSA_SDK[@]}" tools/anisette-state-test.c -o build/anisette-state-test
# The broker's pending-verification store (upstream's, 2026-11-30): its bounds, expiry and
# per-user isolation, checked on its own. This fork's adapter does not hand sessions to it yet.
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.7 "${GSA_SDK[@]}" tools/pending-state-test.c -o build/pending-state-test
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.7 "${GSA_SDK[@]}" -Wno-deprecated-declarations \
    -Ibuild/openssl/include tools/anisette-service-test.m build/openssl/lib/libcrypto.a \
    -framework Foundation -framework IOKit -o build/anisette-service-test
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.7 "${GSA_SDK[@]}" -Wno-deprecated-declarations \
    -Ibuild/openssl/include tools/anisette-ipc-test.m src/mac/aquatransport_gsa_crypto.c \
    src/mac/aquatransport_config.c build/openssl/lib/libcrypto.a -lz -framework Foundation -framework IOKit -o build/anisette-ipc-test
# And the provider selection itself. The socket is compiled to a path nothing listens on, so
# that `local:` fails the same way here whether or not the real service is installed.
clang -arch x86_64 -arch i386 -mmacosx-version-min=10.7 "${GSA_SDK[@]}" -Wno-deprecated-declarations \
    -DAQ_ANISETTE_SOCKET='"/tmp/aquatransport-gsa-selftest-no-service.sock"' \
    -Ibuild/openssl/include tools/anisette-local-test.m src/mac/aquatransport_gsa_crypto.c \
    src/mac/aquatransport_config.c build/openssl/lib/libcrypto.a -lz -framework Foundation -framework IOKit -o build/anisette-local-test
# The Mail adapter tests need Mavericks' own MailCore framework (see docs/ICLOUD.md);
# a host without it -- any non-10.9 build machine -- sets AQUATRANSPORT_SKIP_MAIL=1 to
# run the rest of the suite. The first probe run below loads the engine, which is what
# the rewrite-side tests exercise even without the Mail part.
if [ "${AQUATRANSPORT_SKIP_MAIL:-0}" != 1 ]; then
  for mode in success missing; do
    # Mavericks MailCore is x86_64 and cannot load into a GC process.
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/mailprobe "$mode"
  done
fi
"$GSA_CC" -arch x86_64 -mmacosx-version-min=10.7 "${GSA_SDK[@]}" -fobjc-gc tools/davprobe.m -framework Foundation -o build/davprobe-gc
for a in x86_64 i386; do
    for mode in success auth missing native-calendar native-contacts; do
        AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" arch -"$a" build/davprobe "$mode"
    done
done
for mode in success auth missing native-calendar native-contacts; do
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/davprobe-gc "$mode"
done
for a in x86_64 i386; do
    arch -"$a" build/gsacrypto
    arch -"$a" build/anisette-state-test
    arch -"$a" build/pending-state-test
    AQUATRANSPORT_DIR="$CONF" arch -"$a" build/anisette-service-test
    AQUATRANSPORT_DIR="$CONF" arch -"$a" build/anisette-ipc-test
    AQUATRANSPORT_DIR="$CONF/local" arch -"$a" build/anisette-local-test
    AQUATRANSPORT_DIR="$CONF/local" DYLD_INSERT_LIBRARIES="$LIB" arch -"$a" build/gsaprobe local
    for mode in success bad-proof short-proof malformed redirect missing-anisette password-tail-digits 2fa 2fa-unlabelled 2fa-session-hint 2fa-renamed 2fa-top-level 2fa-refused 2fa-rerun 2fa-code-only 2fa-one-step 2fa-again 2fa-sms aos aos-basic aos-mixed settings settings-missing settings-redirect aos-settings ids-success ids-gzip ids-2fa ids-rejected ids-bad-gzip ids-gzip-limit ids-gzip-trailing ids-bad-proof ids-missing-anisette ids-redirect ids-bad-delegate ids-missing-token ids-missing-profile ids-bad-status-type; do
        AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" arch -"$a" build/gsaprobe "$mode"
    done
done
"$GSA_CC" -arch x86_64 -mmacosx-version-min=10.7 "${GSA_SDK[@]}" -fobjc-gc -Wno-deprecated-declarations \
    -Ibuild/openssl/include tools/gsaprobe.m build/openssl/lib/libcrypto.a -lz -framework Foundation -o build/gsaprobe-gc
for mode in success 2fa 2fa-unlabelled 2fa-session-hint 2fa-renamed 2fa-top-level 2fa-refused 2fa-rerun 2fa-code-only 2fa-one-step 2fa-again 2fa-sms aos aos-basic aos-mixed settings aos-settings ids-gzip ids-2fa ids-rejected ids-bad-gzip; do
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/gsaprobe-gc "$mode"
done
AQUATRANSPORT_DIR="$CONF/local" DYLD_INSERT_LIBRARIES="$LIB" build/gsaprobe-gc local
printf 'disable-icloud-gsa\n' > "$CONF/flags.txt"
[ "${AQUATRANSPORT_SKIP_MAIL:-0}" = 1 ] || \
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/mailprobe disabled
# Remove intentionally conflicting rules to test the ordinary native request.
: > "$CONF/redirects.txt"
: > "$CONF/headers.txt"
for a in x86_64 i386; do
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" arch -"$a" build/gsaprobe disabled
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" arch -"$a" build/gsaprobe ids-disabled
done
AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/gsaprobe-gc disabled
AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/gsaprobe-gc ids-disabled
for a in x86_64 i386; do
    AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" arch -"$a" build/davprobe disabled
done
AQUATRANSPORT_DIR="$CONF" DYLD_INSERT_LIBRARIES="$LIB" build/davprobe-gc disabled
