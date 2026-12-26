#!/bin/bash
# Builds AquaTransport for Mac OS X 10.6 - 10.9.
#
# OpenSSL is vendored. The GSA module also needs a GC-capable compiler;
# see docs/ICLOUD.md. Once the toolchain is present, builds need no network access.
#
# Output: build/stage/usr/share/aquatransport/aquatransport.dylib (fat i386 + x86_64)
#
# install-macos.sh adds a load command naming that dylib to Security.framework, so it is loaded
# into every process that loads Security. Two requirements the build verifies before finishing:
#   * both architectures present -- so it loads in i386 and x86_64 processes alike
#   * no symbols exported, except the engine's one: the URL-rewrite hook a patched WebKit
#     resolves by name. OpenSSL defines the whole SSL_*/EVP_* namespace, which must not be
#     visible to any process it is loaded into

set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
OPENSSL_VERSION="${OPENSSL_VERSION:-3.5.7}"
MIN="${AQUATRANSPORT_MIN_OS:-10.6}"
ARCHS=(x86_64 i386)
# Apple's nm, by path. The verification below needs its -arch, and a binutils install puts a
# different nm first on the PATH -- whose failure there, with its stderr discarded, reads as
# "no exports": a check that passes by saying nothing.
NM=/usr/bin/nm

BUILD="$DIR/build"
mkdir -p "$BUILD"
GSA_CC="${AQUATRANSPORT_GSA_CC:-$BUILD/gsa-toolchain/bin/clang}"
[ -x "$GSA_CC" ] || GSA_CC="${AQUATRANSPORT_GSA_CC:-clang}"
# Clang 3.4 still emits GC write barriers; newer Apple clang cannot. See docs/ICLOUD.md.
# The GSA module is optional: without its toolchain or SDK the build still produces the
# loader and engine, and install-macos.sh and make-pkg.sh stage whatever exists. A
# compiler named by AQUATRANSPORT_GSA_CC is held to strictly, though -- a setting that
# silently falls back to no module at all is worse than the error.
GSA_OK=1
if ! printf '@interface AQGC @end\n@implementation AQGC @end\n' | \
    "$GSA_CC" -x objective-c -fobjc-gc -c -o "$BUILD/gsa-gc-check.o" - 2>/dev/null; then
  if [ -n "${AQUATRANSPORT_GSA_CC:-}" ]; then
    echo "AQUATRANSPORT_GSA_CC is set but cannot compile Objective-C GC (see docs/ICLOUD.md)."
    exit 1
  fi
  echo "==> no GC-capable compiler; building without the GSA module (docs/ICLOUD.md)"
  GSA_OK=0
fi
rm -f "$BUILD/gsa-gc-check.o"
LS_SRC="$BUILD/src/openssl-$OPENSSL_VERSION"
LS_OUT="$BUILD/openssl"
TARBALL="$DIR/deps/openssl-$OPENSSL_VERSION.tar.gz"
OPENSSL_OPTIONS=(no-shared no-tests no-docs no-apps no-legacy no-engine no-atexit
                 AR=/usr/bin/ar RANLIB=/usr/bin/ranlib --with-rand-seed=devrandom)
OPENSSL_CONFIG_ID="version=$OPENSSL_VERSION min=$MIN options=${OPENSSL_OPTIONS[*]} i386=-DBROKEN_CLANG_ATOMICS"
OPENSSL_CONFIG_STAMP="$LS_OUT/.aquatransport-config"

# The i386 slice cannot link against the default SDK: its libSystem.tbd has no i386 members,
# and the link dies on plain libc ("symbol(s) not found for architecture i386" -- _time,
# _vfprintf, _vm_protect). A 10.6-era SDK supplies every slice the deployment target names,
# so the dylib links name one explicitly; compilation keeps the default SDK's headers, which
# sit above the deployment floor. AQUATRANSPORT_SDK overrides, then SDKROOT, then the
# developer directory's own copy, then ~/Downloads.
#
# The choice is validated, not trusted: SDKROOT is often set by Xcode build environments to
# the current SDK, which does not carry i386, and a nonexistent directory would otherwise
# surface later as an opaque clang error. An unusable setting falls back to those copies in
# that order, and only when each is unusable too does the build stop. The probe requires
# both of the architectures the build links -- an i386-only SDK would pass an i386-only check
# and then fail the x86_64 link -- and it scrubs the environment because lipo itself honours
# SDKROOT: a stale exported value makes lipo error out looking for tooling inside it, which
# would fail the check on a perfectly good SDK. For the same reason SDKROOT is dropped once
# the choice is made: the build's later lipo/clang calls must not be steered by it either.
sdk_usable() {
  [ -d "$1" ] || return 1
  local archs
  # Scrub the environment in a subshell rather than with `env -u`: 10.9's env has no
  # -u option, and the probe must work on the machines this builds for, not just
  # the modern one it was written on.
  archs="$( (unset SDKROOT DEVELOPER_DIR; /usr/bin/lipo -info "$1/usr/lib/libSystem.dylib") 2>/dev/null)" || return 1
  grep -qw x86_64 <<<"$archs" && grep -qw i386 <<<"$archs"
}
# Where Xcode keeps its SDKs, found through xcode-select so that it holds wherever Xcode is:
# on a 10.6 machine building with nothing but its own SDK, this is that SDK. Both layouts it
# has used, one per line, and then the copy some machines keep under Downloads: a 10.9
# machine's Xcode ships no 10.6 SDK, and that copy is the one it has to link 10.6 with.
dev_sdks() {
  local dev
  dev="$(unset DEVELOPER_DIR; xcode-select -p 2>/dev/null)" || true
  echo "${dev:+$dev/Platforms/MacOSX.platform/Developer/SDKs/MacOSX10.6.sdk}"
  echo "${dev:+$dev/SDKs/MacOSX10.6.sdk}"
  echo "$HOME/Downloads/MacOSX10.6.sdk"
}

SDK="${AQUATRANSPORT_SDK:-${SDKROOT:-}}"
if ! sdk_usable "$SDK"; then
  [ -n "$SDK" ] && echo "SDK libSystem lacks i386 or x86_64, not using it: $SDK" >&2
  SDK=""
  while IFS= read -r cand; do
    if sdk_usable "$cand"; then SDK="$cand"; break; fi
  done <<EOF
$(dev_sdks)
EOF
fi
sdk_usable "$SDK" || { echo "no 10.6-era SDK with an i386+x86_64 libSystem found: set AQUATRANSPORT_SDK to one"; exit 1; }
unset SDKROOT DEVELOPER_DIR

# The GSA module is Foundation code for 10.7+ -- NSURLConnectionDelegate and friends
# postdate the 10.6 SDK -- so it compiles and links against a newer one: 10.9, the era
# its account flows were validated on. Same validation rules as the engine's SDK, and
# the same optional/strict split as the GC compiler above. An SDK named explicitly is
# validated even when the compiler is missing and the module will not build this run:
# an explicit setting that is silently ignored is worse than the error.
if [ "$GSA_OK" = 1 ] || [ -n "${AQUATRANSPORT_GSA_SDK:-}" ]; then
  GSA_SDK="${AQUATRANSPORT_GSA_SDK:-}"
  [ -z "$GSA_SDK" ] && for cand in "$HOME/leopard-webkit-build/sdk/MacOSX-SDKs/MacOSX10.9.sdk" \
                                     "$HOME/Downloads/MacOSX10.9.sdk"; do
    sdk_usable "$cand" && GSA_SDK="$cand" && break
  done
  if ! sdk_usable "$GSA_SDK"; then
    if [ -n "${AQUATRANSPORT_GSA_SDK:-}" ]; then
      echo "AQUATRANSPORT_GSA_SDK is set but has no i386+x86_64 libSystem."
      exit 1
    fi
    echo "==> no 10.7-era SDK; building without the GSA module (docs/ICLOUD.md)"
    GSA_OK=0
  fi
fi

[ -f "$TARBALL" ] || { echo "missing vendored dependency: $TARBALL"; exit 1; }

# ---- 1. OpenSSL (cached by its complete AquaTransport configuration) -------
#
# 3.5 is the current LTS, supported to 2030-04. The engine needs a TLS library that still
# negotiates TLS 1.0, so that a legacy server stock Secure Transport can reach stays
# reachable through the engine; OpenSSL does at security level 0.
#
# OpenSSL is embedded in dylibs loaded into multithreaded host applications. Their exit()
# handlers run while other host threads may still be inside AquaTransport, so an automatic
# OPENSSL_cleanup would race live TLS work. Process exit reclaims all of these process-lifetime
# allocations; no-atexit is therefore both the safe and the useful ownership model here.
if [ ! -f "$OPENSSL_CONFIG_STAMP" ] ||
   [ "$(cat "$OPENSSL_CONFIG_STAMP" 2>/dev/null)" != "$OPENSSL_CONFIG_ID" ]; then
  # These directories contain only generated dependency output. Keeping an archive configured
  # with the old options would make a source change appear to build while shipping old code.
  rm -rf "$LS_OUT" "$BUILD/ossl-x86_64" "$BUILD/ossl-i386"
fi
if [ ! -f "$LS_OUT/lib/libssl.a" ] || [ ! -f "$LS_OUT/lib/libcrypto.a" ]; then
  echo "==> building OpenSSL $OPENSSL_VERSION (min $MIN)"
  mkdir -p "$BUILD/src"
  [ -d "$LS_SRC" ] || tar xzf "$TARBALL" -C "$BUILD/src"
  for a in "${ARCHS[@]}"; do
    if [ ! -f "$BUILD/ossl-$a/libssl.a" ]; then
      echo "    configure $a"
      mkdir -p "$BUILD/ossl-$a"
      case "$a" in
        x86_64) target=darwin64-x86_64-cc; extra="" ;;
        # i386 has no inline 8-byte atomic, and this era's clang cannot emit the libatomic
        # call either ("cannot compile this atomic library call yet" in threads_pthread.c).
        # BROKEN_CLANG_ATOMICS is OpenSSL's own escape for exactly this; it selects the
        # mutex-backed paths instead.
        i386)   target=darwin-i386-cc;    extra="-DBROKEN_CLANG_ATOMICS" ;;
      esac
      # --with-rand-seed=devrandom keeps the seeding off getentropy(), which is 10.12+ and
      # would bind lazily then kill the process on first use (see the import check below).
      # AR/RANLIB are pinned to Apple's tools: a homebrew binutils install shadows /usr/bin/ar
      # in PATH, and GNU ar writes archives with even-byte member padding that the Apple
      # linker then rejects for 64-bit members ("64-bit mach-o member not 8-byte aligned").
      ( cd "$BUILD/ossl-$a" && perl "$LS_SRC/Configure" "$target" \
          "${OPENSSL_OPTIONS[@]}" \
          -mmacosx-version-min="$MIN" -O2 -fPIC $extra > configure.log 2>&1 )
      echo "    compile $a"
      ( cd "$BUILD/ossl-$a" && make -j4 AR=/usr/bin/ar RANLIB=/usr/bin/ranlib build_libs > build.log 2>&1 )
    fi
  done
  mkdir -p "$LS_OUT/lib" "$LS_OUT/include"
  crypto=(); ssl=()
  for a in "${ARCHS[@]}"; do crypto+=("$BUILD/ossl-$a/libcrypto.a"); ssl+=("$BUILD/ossl-$a/libssl.a"); done
  # lipo, not libtool: libtool -static merges the inputs' member lists and drops the
  # second appearance of every same-named member (both architectures use identical .o
  # names), leaving slices that are missing half their objects. lipo keeps each thin
  # archive intact as a slice.
  lipo -create "${crypto[@]}" -output "$LS_OUT/lib/libcrypto.a"
  lipo -create "${ssl[@]}"    -output "$LS_OUT/lib/libssl.a"
  # Headers: the shipped tree plus the per-arch generated ones (opensslconf.h and friends).
  # They agree across our two targets, so either arch's generated set will do.
  cp -R "$LS_SRC/include/"* "$LS_OUT/include/"
  cp -R "$BUILD/ossl-${ARCHS[0]}/include/"* "$LS_OUT/include/"
  printf '%s\n' "$OPENSSL_CONFIG_ID" > "$OPENSSL_CONFIG_STAMP"
  echo "    OpenSSL ready"
else
  echo "==> OpenSSL $OPENSSL_VERSION already built (cached)"
fi
for a in "${ARCHS[@]}"; do
  grep -q 'define OPENSSL_NO_ATEXIT' "$BUILD/ossl-$a/include/openssl/configuration.h" || {
    echo "FATAL: cached OpenSSL $a was not configured with no-atexit"; exit 1;
  }
done

# ---- 2. the dylib ----------------------------------------------------------
echo "==> building aquatransport.dylib (min $MIN)"
SRCS=("$DIR/src/mac/aquatransport_eap_client.c" "$DIR/src/aquatransport_engine.c" "$DIR/src/mac/aquatransport_hooks_mac.c" "$DIR/src/mac/aquatransport_config.c"
      "$DIR/src/mac/aquatransport_airdrop.c" "$DIR/src/mac/aquatransport_maps.c" "$DIR/src/mac/aquatransport_safari.c" "$DIR/src/mac/aquatransport_rewrite.c" "$DIR/src/mac/aquatransport_trust_mac.c" "$DIR/src/mac/aquatransport_cfhook.c"
      "$DIR/deps/fishhook/fishhook.c")
OBJDIR="$BUILD/obj"; rm -rf "$OBJDIR"; mkdir -p "$OBJDIR"
: > "$BUILD/nothing.exp"
# The engine exports exactly one symbol: the URL-rewrite hook a patched WebKit resolves by name.
# Nothing else -- the OpenSSL namespace stays hidden, checked below.
printf '_WKExternalURLRewrite\n' > "$BUILD/engine.exp"

slices=()
loader_slices=()
gsa_slices=()
maps_slices=()
anisette_slices=()
safari_slices=()
cloudtabs_native_slices=()
cloudtabs_authorize_slices=()
# The bridge the Safari worker's Python calls into exports exactly these two; checked below
# the way the engine's one export is.
printf '_AQCloudTabsNativeCall\n_AQCloudTabsNativeFree\n' > "$BUILD/cloudtabs-native.exp"
if [ "$GSA_OK" = 1 ]; then
  # An executable that needs Lion-era Foundation (NSJSONSerialization and the like) can link
  # against neither SDK: $SDK's Foundation predates those classes, and $GSA_SDK is trimmed and
  # carries no C startup object. So the 10.7-era SDK is given one: a symlink farm of it with
  # the crt objects copied in from $SDK, the overlay tools/gsa-selftest.sh builds for its
  # probes. Only Safari's setup helper links through it; the generator needs nothing newer
  # than $SDK and keeps to it.
  EXEC_SYSROOT="$BUILD/exec-sysroot"
  # The overlay is cached by its crt objects, so it is taken down when either SDK it was made
  # from is no longer the one this run settled on: a checkout pointed at another 10.7-era or
  # 10.6 SDK would otherwise link the setup helper against the previous SDK's headers,
  # libraries and startup objects, and nothing would say so.
  EXEC_SYSROOT_ID="gsa=$GSA_SDK sdk=$SDK"
  if [ ! -f "$EXEC_SYSROOT/.aquatransport-sdks" ] ||
     [ "$(cat "$EXEC_SYSROOT/.aquatransport-sdks" 2>/dev/null)" != "$EXEC_SYSROOT_ID" ]; then
    rm -rf "$EXEC_SYSROOT"
  fi
  if [ ! -f "$EXEC_SYSROOT/usr/lib/crt1.10.6.o" ]; then
    rm -rf "$EXEC_SYSROOT"; mkdir -p "$EXEC_SYSROOT/usr/lib"
    for f in "$GSA_SDK"/*; do ln -s "$f" "$EXEC_SYSROOT/$(basename "$f")"; done
    for f in "$GSA_SDK"/usr/*; do [ "$(basename "$f")" = lib ] || ln -s "$f" "$EXEC_SYSROOT/usr/$(basename "$f")"; done
    # The startup objects are the one thing linked by path rather than symlinked: a symlink
    # here would hand the copy below to the 10.7-era SDK's own file.
    for f in "$GSA_SDK"/usr/lib/*; do
      case "$(basename "$f")" in crt*.o|bundle1.o|dylib1*.o) continue ;; esac
      ln -s "$f" "$EXEC_SYSROOT/usr/lib/$(basename "$f")"
    done
    for f in "$SDK"/usr/lib/crt*.o "$SDK"/usr/lib/bundle1.o "$SDK"/usr/lib/dylib1*.o; do
      [ -f "$f" ] && cp "$f" "$EXEC_SYSROOT/usr/lib/"
    done
    printf '%s\n' "$EXEC_SYSROOT_ID" > "$EXEC_SYSROOT/.aquatransport-sdks"
  fi
fi
for a in "${ARCHS[@]}"; do
  bash "$DIR/tools/build-eap-methods.sh" "$a" "$MIN"
  objs=()
  for src in "${SRCS[@]}"; do
    o="$OBJDIR/$(basename "${src%.c}")-$a.o"
    clang -arch "$a" -mmacosx-version-min="$MIN" -O2 -fPIC -fvisibility=hidden \
      -Wall -Wno-deprecated-declarations -I"$LS_OUT/include" \
      -c "$src" -o "$o"
    objs+=("$o")
  done
  out="$OBJDIR/aquatransport_engine-$a.dylib"
  # Plain -framework, not -lazy_framework: against the 10.6 SDK's stubs the linker actually
  # engages the lazy-load machinery, which wants __dyld_lazy_load -- a dyld feature the 10.6
  # deployment target predates -- and the link dies. Function bindings are lazily resolved
  # by default anyway, so nothing is lost. Nothing is lost off the 10.6 floor either: the
  # current linker ignores -lazy_framework at EVERY deployment target from 10.6 through
  # 15.0 (measured; it warns "deployment target version is too low" even for 15.0) -- the
  # lazy-dylib feature only ever lived in a narrow 10.11-era toolchain/OS window, and dyld
  # has since dropped it. This also matches the previously shipped engine exactly: the
  # linker ignored -lazy_framework for it too and emitted plain load commands -- verified
  # by dlopening both engines in a CoreFoundation-free process on 10.6 and diffing what
  # dyld maps: identical sets. Making the engine resolve Sec*/CF* through dlsym instead
  # would avoid mapping those frameworks until first use, but the loader only dlopens the
  # engine at a process's first Secure Transport call, by which point CoreFoundation is
  # present by construction, so the rework buys nothing observed.
  clang -arch "$a" -mmacosx-version-min="$MIN" -isysroot "$SDK" -dynamiclib -o "$out" \
    -install_name /usr/share/aquatransport/aquatransport_engine.dylib \
    "${objs[@]}" "$BUILD/eap-methods/$a/libaquatransport_eap.a" "$LS_OUT/lib/libssl.a" "$LS_OUT/lib/libcrypto.a" \
    -Wl,-framework,Security -Wl,-framework,CoreFoundation \
    -Wl,-exported_symbols_list,"$BUILD/engine.exp"
  slices+=("$out")

  # The loader is what Security.framework's load command names, so it is mapped into every
  # process on the system. It links nothing but libc: see the header of the source for why
  # the engine must not be reachable through a load command.
  lout="$OBJDIR/aquatransport-$a.dylib"
  clang -arch "$a" -mmacosx-version-min="$MIN" -isysroot "$SDK" -O2 -fPIC -fvisibility=hidden \
    -Wall -Wno-deprecated-declarations -dynamiclib -o "$lout" \
    -install_name /usr/share/aquatransport/aquatransport.dylib \
    "$DIR/src/mac/aquatransport_loader.c" \
    -Wl,-exported_symbols_list,"$BUILD/nothing.exp"
  loader_slices+=("$lout")

  # iCloud begins at 10.7. This separate image supports GC for System Preferences;
  # the engine stays pure C and the loader never maps it during process startup.
  if [ "$GSA_OK" = 1 ]; then
    gobj="$OBJDIR/aquatransport_gsa-$a.o"
    # -isysroot names the 10.7-era SDK for both compilers: the GC toolchain is a stock LLVM
    # drop with no macOS headers of its own, and the modern clang linking the dylib needs the
    # SDK's i386 Foundation, which the default SDK does not carry.
    "$GSA_CC" -arch "$a" -mmacosx-version-min=10.7 -isysroot "$GSA_SDK" -O2 -fPIC -fvisibility=hidden \
      -fobjc-gc -Wall -Wno-deprecated-declarations -I"$LS_OUT/include" \
      -c "$DIR/src/mac/aquatransport_gsa.m" -o "$gobj"
    cobj="$OBJDIR/aquatransport_gsa_crypto-$a.o"
    clang -arch "$a" -mmacosx-version-min=10.7 -isysroot "$GSA_SDK" -O2 -fPIC -fvisibility=hidden \
      -Wall -Wno-deprecated-declarations -I"$LS_OUT/include" \
      -c "$DIR/src/mac/aquatransport_gsa_crypto.c" -o "$cobj"
    gout="$OBJDIR/aquatransport_gsa-$a.dylib"
    clang -arch "$a" -mmacosx-version-min=10.7 -isysroot "$GSA_SDK" -dynamiclib -o "$gout" \
      -install_name /usr/share/aquatransport/aquatransport_gsa.dylib \
      "$gobj" "$cobj" "$OBJDIR/aquatransport_config-$a.o" "$LS_OUT/lib/libcrypto.a" \
      -framework Foundation -framework IOKit -lz -Wl,-exported_symbols_list,"$BUILD/nothing.exp"
    gsa_slices+=("$gout")
    # The local Anisette generator rides along with the GSA module: only that module's
    # `local:` provider talks to it. Retain/release rather than GC, so the system clang
    # builds it. It is an executable, though, which the GSA dylib's SDK cannot link: that
    # one is trimmed and carries no C startup object (crt1). So it takes the engine's
    # split -- compiled against the 10.7-era SDK's headers, as the GSA module is, and
    # linked against $SDK, the only one whose Foundation stub links for i386.
    aobj="$OBJDIR/aquatransport_anisette_service-$a.o"
    clang -arch "$a" -mmacosx-version-min=10.7 -isysroot "$GSA_SDK" -O2 -fvisibility=hidden \
      -Wall -Wno-deprecated-declarations -I"$LS_OUT/include" \
      -c "$DIR/src/mac/aquatransport_anisette_service.m" -o "$aobj"
    aout="$OBJDIR/aquatransport-anisette-$a"
    clang -arch "$a" -mmacosx-version-min=10.7 -isysroot "$SDK" "$aobj" \
      "$LS_OUT/lib/libcrypto.a" -framework Foundation -framework IOKit -lproc \
      -Wl,-exported_symbols_list,"$BUILD/nothing.exp" -o "$aout"
    anisette_slices+=("$aout")
    # The Maps module rides the same GC toolchain and 10.7-era SDK Foundation as GSA.
    mout="$OBJDIR/aquatransport_maps-$a.dylib"
    "$GSA_CC" -arch "$a" -mmacosx-version-min=10.9 -isysroot "$GSA_SDK" -O2 -fPIC -fvisibility=hidden \
      -fobjc-gc -Wall -dynamiclib "$DIR/src/mac/aquatransport_maps.m" \
      -framework Foundation -install_name /usr/share/aquatransport/aquatransport_maps.dylib \
      -Wl,-exported_symbols_list,"$BUILD/nothing.exp" -o "$mout"
    maps_slices+=("$mout")
    # Safari's bridge rides with the GSA module too: its setup helper includes that module's
    # source, and there is nothing for it to sync without an iCloud account. Three images:
    # the module Safari itself loads (GC toolchain and SDK, as Maps); the native bridge the
    # worker's Python calls (two exports, see cloudtabs-native.exp); and the setup helper,
    # an executable, which needs more Foundation than the generator does and so links
    # against the 10.7-era SDK with the startup objects added (EXEC_SYSROOT, above).
    sfout="$OBJDIR/aquatransport_safari-$a.dylib"
    "$GSA_CC" -arch "$a" -mmacosx-version-min=10.7 -isysroot "$GSA_SDK" -O2 -fPIC -fvisibility=hidden \
      -fobjc-gc -Wall -Wno-deprecated-declarations -dynamiclib "$DIR/src/mac/cloudtabs/AQSafariTabs.m" \
      "$OBJDIR/aquatransport_config-$a.o" -framework AppKit \
      -install_name /usr/share/aquatransport/aquatransport_safari.dylib \
      -Wl,-exported_symbols_list,"$BUILD/nothing.exp" -o "$sfout"
    safari_slices+=("$sfout")
    ctobj="$OBJDIR/aquatransport-cloudtabs-authorize-$a.o"
    clang -arch "$a" -mmacosx-version-min=10.7 -isysroot "$GSA_SDK" -O2 -fvisibility=hidden \
      -Wall -Wno-deprecated-declarations -I"$LS_OUT/include" \
      -c "$DIR/src/mac/cloudtabs/authorize.m" -o "$ctobj"
    ctout="$OBJDIR/aquatransport-cloudtabs-authorize-$a"
    clang -arch "$a" -mmacosx-version-min=10.7 -isysroot "$EXEC_SYSROOT" "$ctobj" "$cobj" "$OBJDIR/aquatransport_config-$a.o" \
      "$LS_OUT/lib/libcrypto.a" -framework Foundation -framework AppKit -framework IOKit -lz \
      -Wl,-exported_symbols_list,"$BUILD/nothing.exp" -o "$ctout"
    cloudtabs_authorize_slices+=("$ctout")
    nativeout="$OBJDIR/aquatransport_cloudtabs_native-$a.dylib"
    clang -arch "$a" -mmacosx-version-min=10.7 -isysroot "$GSA_SDK" -O2 -fvisibility=hidden -Wall -Wno-deprecated-declarations \
      -I"$LS_OUT/include" -dynamiclib "$DIR/src/mac/cloudtabs/native.m" "$LS_OUT/lib/libcrypto.a" \
      -framework Foundation -Wl,-exported_symbols_list,"$BUILD/cloudtabs-native.exp" \
      -install_name /usr/share/aquatransport/cloudtabs/aquatransport_cloudtabs_native.dylib -o "$nativeout"
    cloudtabs_native_slices+=("$nativeout")
  fi
  echo "    $a ok"
done

# The stage holds the build's output -- the loader and engine dylibs -- alongside the rule-file
# fixtures selftest.sh reads through AQUATRANSPORT_DIR. install-macos.sh copies the dylibs from
# here; the installer package is assembled separately under packaging/.
ST="$BUILD/stage/usr/share/aquatransport"

# Clear the regenerated files first, keeping only the rule files. Anything left at a path this
# build no longer writes would linger in the stage install-macos.sh copies from, so a binary
# from a retired layout could ship alongside the real one. Clearing everything the build
# regenerates -- rather than a list of names it knows about -- is what keeps that true through a
# rename: a name dropped from the list is exactly the file that would survive.
#
# The rule files are the exception: they are hand-maintained fixtures that selftest.sh reads
# through AQUATRANSPORT_DIR, and nothing regenerates them.
if [ -d "$BUILD/stage" ]; then
  find "$BUILD/stage" -type f ! -name '*.txt' -delete
fi

mkdir -p "$ST"

# Restore the Objective-C GC bit the linker drops. The compile emits __objc_imageinfo
# flags 0x2 (OBJC_IMAGE_SUPPORTS_GC -- loadable by GC and non-GC processes alike), but
# modern ld64 writes the section back as zero, and ld-classic rewrites it to 0x40. A GC
# process such as Mavericks' System Preferences refuses a library without the bit, so it
# is written straight into the x86_64 slice at the section's file offset: the fat header
# gives the slice's base, the section header the offset within it, and byte 4 of the
# 8-byte section is the low flag byte. The i386 slice is left alone -- 32-bit processes
# use retain/release, and the verifier below only demands the bit of x86_64. It is done to
# both GC images: what the linker does to the GSA module's bit it does to the Maps module's.
restore_gc_bit() {
  local base off
  base=$(lipo -detailed_info "$1" | awk '/^architecture x86_64$/{f=1;next} f && /offset /{print $2; exit}')
  off=$(otool -arch x86_64 -l "$1" | awk '/sectname __objc_imageinfo/{f=1} f && /^ *offset /{print $2; exit}')
  [ -n "$base" ] && [ -n "$off" ] || { echo "FATAL: cannot locate __objc_imageinfo in $1"; exit 1; }
  # stderr discarded rather than dd's status=none: 10.9's dd lacks the flag, and its
  # transfer statistics are the only thing this wants silenced.
  printf '\x02' | dd of="$1" bs=1 seek=$((base + off + 4)) conv=notrunc 2>/dev/null
}

lipo -create "${slices[@]}" -output "$ST/aquatransport_engine.dylib"
lipo -create "${loader_slices[@]}" -output "$ST/aquatransport.dylib"
if [ ${#gsa_slices[@]} -gt 0 ]; then
  lipo -create "${gsa_slices[@]}" -output "$ST/aquatransport_gsa.dylib"
  restore_gc_bit "$ST/aquatransport_gsa.dylib"
else
  echo "==> GSA module skipped: no GC toolchain or no 10.7-era SDK (docs/ICLOUD.md)"
fi
if [ ${#maps_slices[@]} -gt 0 ]; then
  lipo -create "${maps_slices[@]}" -output "$ST/aquatransport_maps.dylib"
  restore_gc_bit "$ST/aquatransport_maps.dylib"
fi
if [ ${#anisette_slices[@]} -gt 0 ]; then
  # The generator is an executable and its job definition a data file. The bootstrap
  # registers the job from where it is installed, so no LaunchDaemon or LaunchAgent is
  # installed for it.
  lipo -create "${anisette_slices[@]}" -output "$ST/aquatransport-anisette"
  chmod 0755 "$ST/aquatransport-anisette"
  cp "$DIR/src/mac/org.aquatransport.anisette.plist" "$ST/"
fi
if [ ${#safari_slices[@]} -gt 0 ]; then
  # Safari's bridge is a GC image like Maps, so the linker gets the same repair.
  lipo -create "${safari_slices[@]}" -output "$ST/aquatransport_safari.dylib"
  restore_gc_bit "$ST/aquatransport_safari.dylib"
  # The worker: its Python (the stock 10.9 interpreter runs it), the entry script run.sh is
  # installed as, the per-user job definition, the native bridge and the setup helper. The
  # bootstrap registers the job from where the plist is installed, as for the generator.
  mkdir -p "$ST/cloudtabs"
  lipo -create "${cloudtabs_native_slices[@]}" -output "$ST/cloudtabs/aquatransport_cloudtabs_native.dylib"
  lipo -create "${cloudtabs_authorize_slices[@]}" -output "$ST/cloudtabs/aquatransport-cloudtabs-authorize"
  chmod 0755 "$ST/cloudtabs/aquatransport-cloudtabs-authorize"
  cp "$DIR/src/mac/cloudtabs/"*.py "$ST/cloudtabs/"
  cp "$DIR/src/mac/cloudtabs/run.sh" "$ST/cloudtabs/aquatransport-cloudtabs"
  chmod 0755 "$ST/cloudtabs/aquatransport-cloudtabs"
  cp "$DIR/src/mac/cloudtabs/org.aquatransport.cloudtabs.plist" "$ST/cloudtabs/"
fi

# AirDrop is a separate Mavericks-only image, loaded after the C eligibility gate. It gets
# the SDK chosen above: its bootstrap links an i386 slice, which the default SDK cannot do.
AQUATRANSPORT_SDK="$SDK" bash "$DIR/tools/build-airdrop.sh"


# The URL rewriter is pure C compiled into the dylib above (src/mac/aquatransport_rewrite.c),
# and has no Objective-C dependency. The GSA image is loaded at request time.

# ---- 3. verify the invariants ----------------------------------------------
# Per slice: the architecture is present; nothing is exported beyond the engine's WebKit
# hook (OpenSSL's whole SSL_*/EVP_* namespace must not leak into host processes); and
# nothing is imported that postdates the deployment target. Post-10.6 imports bind lazily, so
# the dylib would load and then crash the process on first use -- checked per slice because
# i386 legitimately imports $UNIX2003 variants x86_64 never has.
#   Added in 10.7:  strndup strnlen getline getdelim memmem arc4random_buf
#   Added in 10.12: getentropy clock_gettime clock_gettime_nsec_np
echo "==> verifying"
for img in aquatransport.dylib aquatransport_engine.dylib aquatransport_gsa.dylib aquatransport_maps.dylib aquatransport-anisette aquatransport_safari.dylib cloudtabs/aquatransport-cloudtabs-authorize; do
# A build without the GC toolchain stages no GSA, Maps or Anisette image at all; verify what exists.
[ -f "$ST/$img" ] || continue
have=$(lipo -info "$ST/$img" | sed 's/.*://')
echo "    $img architectures:$have"
POST106='^_(strndup|strnlen|getline|getdelim|memmem|getentropy|clock_gettime|clock_gettime_nsec_np|arc4random_buf|dispatch_activate|os_unfair_lock_lock)$'
# The engine and loader floor at $MIN; the GSA module, the Anisette generator and Safari's
# bridge and helper floor at 10.7 -- the module's loader gates on Darwin 11+ and the bootstrap
# registers the generator's job on Lion and later -- so what Lion added (strndup, strnlen,
# getline, getdelim, memmem, arc4random_buf) is legal there, and only the newer set is banned.
floor="$MIN"; banned="$POST106"
[ "$img" = aquatransport_gsa.dylib ] || [ "$img" = aquatransport-anisette ] || [ "$img" = aquatransport_safari.dylib ] || [ "$img" = cloudtabs/aquatransport-cloudtabs-authorize ] && {
  floor=10.7
  banned='^_(getentropy|clock_gettime|clock_gettime_nsec_np|dispatch_activate|os_unfair_lock_lock)$'
}
for a in "${ARCHS[@]}"; do
  echo "$have" | grep -qw "$a" || { echo "FATAL: $img missing $a slice; $a processes would go unpatched"; exit 1; }
  exports=$("$NM" -arch "$a" -g "$ST/$img" 2>/dev/null | grep -E " (T|D|B|S) _" | awk '{print $NF}')
  # The one permitted export in any image is the engine's WebKit hook; see engine.exp.
  [ "$img" = aquatransport_engine.dylib ] && exports=$(printf '%s\n' "$exports" | grep -vxF '_WKExternalURLRewrite' || true)
  [ -z "$exports" ] || { echo "FATAL: $img $a exports symbols beyond the WebKit hook (OpenSSL namespace would leak):"
                        echo "$exports" | sed 's/^/      /'; exit 1; }
  bad=$("$NM" -arch "$a" -u "$ST/$img" 2>/dev/null | tr -d ' ' | grep -E "$banned" || true)
  [ -z "$bad" ] || { echo "FATAL: $img $a imports symbols absent on $floor (would crash on first use):"
                     echo "$bad" | sed 's/^/      /'; exit 1; }
done
done
echo "    per slice: present, no exports beyond the WebKit hook, no post-floor imports"
if [ -f "$ST/aquatransport_gsa.dylib" ]; then
  # OS X's Objective-C collector is x86_64 only; i386 uses retain/release.
  otool -arch x86_64 -ov "$ST/aquatransport_gsa.dylib" | grep -q 'OBJC_IMAGE_SUPPORTS_GC' ||
    { echo "FATAL: GSA x86_64 does not support Objective-C garbage collection"; exit 1; }
  echo "    GSA: GC-compatible, deployment target 10.7"
fi
if [ -f "$ST/aquatransport_maps.dylib" ]; then
  otool -arch x86_64 -ov "$ST/aquatransport_maps.dylib" | grep -q 'OBJC_IMAGE_SUPPORTS_GC' ||
    { echo "FATAL: maps module does not support Objective-C garbage collection"; exit 1; }
  echo "    Maps: GC-compatible, deployment target 10.9"
fi
if [ -f "$ST/aquatransport_safari.dylib" ]; then
  otool -arch x86_64 -ov "$ST/aquatransport_safari.dylib" | grep -q 'OBJC_IMAGE_SUPPORTS_GC' ||
    { echo "FATAL: Safari bridge does not support Objective-C garbage collection"; exit 1; }
  echo "    Safari: GC-compatible, deployment target 10.7"
fi
# Every image embedding OpenSSL must inherit the build's process-lifetime ownership. Checking
# the shipped images, rather than only a generated header, also catches a stale or foreign
# archive accidentally linked into one component. OPENSSL_cleanup may remain as unused local
# code; an atexit import is the evidence that automatic process-exit cleanup can be registered.
for img in aquatransport_engine.dylib aquatransport_gsa.dylib aquatransport-anisette cloudtabs/aquatransport-cloudtabs-authorize cloudtabs/aquatransport_cloudtabs_native.dylib; do
  for a in "${ARCHS[@]}"; do
    if "$NM" -arch "$a" -u "$ST/$img" 2>/dev/null | tr -d ' ' | grep -qx '_atexit'; then
      echo "FATAL: $img $a imports atexit; embedded OpenSSL must be built with no-atexit"
      exit 1
    fi
  done
done
echo "    OpenSSL images: no automatic atexit cleanup"
if [ -f "$ST/cloudtabs/aquatransport_cloudtabs_native.dylib" ]; then
  # The one image besides the engine that is allowed an export: the two entry points the
  # worker's Python resolves by name. Nothing else, and nothing post-Lion imported.
  native="$ST/cloudtabs/aquatransport_cloudtabs_native.dylib"
  echo "    $(basename "$native") architectures:$(lipo -info "$native" | sed 's/.*://')"
  for a in "${ARCHS[@]}"; do
    exported=$("$NM" -arch "$a" -g "$native" 2>/dev/null | awk '/ (T|D|B|S) _/ {print $NF}' | sort)
    [ "$exported" = "$(sort "$BUILD/cloudtabs-native.exp")" ] || { echo "FATAL: unexpected native CloudTabs exports ($a):"; printf '%s\n' "$exported" | sed 's/^/      /'; exit 1; }
    bad=$("$NM" -arch "$a" -u "$native" 2>/dev/null | tr -d ' ' | grep -E '^_(getentropy|clock_gettime|clock_gettime_nsec_np|dispatch_activate|os_unfair_lock_lock)$' || true)
    [ -z "$bad" ] || { echo "FATAL: native CloudTabs bridge $a imports symbols absent on 10.7:"; echo "$bad" | sed 's/^/      /'; exit 1; }
  done
  echo "    CloudTabs: two native bridge exports; OpenSSL symbols remain private"
fi

ls -lh "$ST/aquatransport.dylib" "$ST/aquatransport_engine.dylib" | awk '{print "    "$9": "$5}'
# The loader must stay small: its whole purpose is to be harmless to map.
lsz=$(stat -f%z "$ST/aquatransport.dylib")
[ "$lsz" -lt 200000 ] || { echo "FATAL: loader is $lsz bytes; it is meant to be a stub"; exit 1; }
if [ -f "$ST/aquatransport_gsa.dylib" ]; then
  echo "built: loader + TLS engine + iCloud GSA module in $ST"
else
  echo "built: loader + TLS engine in $ST (no GSA module this build)"
fi
