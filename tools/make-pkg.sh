#!/bin/sh
# Rebuilds packaging/DMG Image/AquaTransport.pkg on a 10.6 machine from the freshly built
# dylibs, replicating the original Packages-app output format exactly:
#   - Payload: odc-cpio ("070707"), gzip, uid/gid 0, entry modes as the shipped pkg carries
#   - Scripts: odc-cpio, gzip: insert_dylib + postinstall + preinstall, all 0755 root:wheel
#   - Bom: regenerated with mkbom from the staged tree
#   - PackageInfo: gains the <preinstall> reference; installKBytes recomputed
# Everything else (Distribution, Modern_Root_Certificates.pkg, Resources) is carried over
# from the existing pkg untouched. On success the shipped pkg is replaced atomically, so
# there is no way for the committed artifact to go stale while this reports success.
#
# Root is needed for the staging ownership (chown, mkbom, pax's archive headers). Credentials
# are taken once by sudo itself -- prompted on the terminal when interactive, read from
# stdin when piped (`printf '%s\n' secret | ./tools/make-pkg.sh`) -- and never as an
# argument, where ps(1) and shell history would keep a copy.
set -e
REPO="$(cd "$(dirname "$0")/.." && pwd)"
OLDPKG="$REPO/packaging/DMG Image/AquaTransport.pkg"
W="$(mktemp -d /tmp/aqpkg.XXXXXX)"     # private and unpredictable: root consumes this tree
NEW=""                                 # the beside-the-pkg staging copy, once there is one
# Cleanup on any exit. Nothing in $W is root-owned until the first run_root chown, so the
# plain rm covers the early error paths -- including a rejected password, where sudo cannot
# be re-asked -- and the sudo fallback covers the root-owned case. Each stage is non-fatal:
# under set -e a failed command aborts the trap itself, and the stages after it -- NEW, so a
# failed replace cannot leave a stray .new beside the real pkg for git to pick up -- would
# never run. Verified on 10.6's /bin/sh: a failing command mid-trap skips the rest of it.
trap 'rm -rf "$W" 2>/dev/null || sudo rm -rf "$W" || :; [ -n "$NEW" ] && rm -f "$NEW" || :; :' EXIT

# Ask without a prompt first: an account allowed to run everything without a password never
# needed one, and 10.9's sudo -S -v would read a line from stdin regardless and count an empty
# one as a wrong password. Only when a password is required is it asked for -- on the terminal,
# or on stdin when there is none.
sudo -n -v 2>/dev/null || { if [ -t 0 ]; then sudo -v; else sudo -S -v; fi; }
run_root() { sudo "$@"; }              # failures print their reason and stop the build

STAGE="$REPO/build/stage/usr/share/aquatransport"
[ -f "$STAGE/aquatransport.dylib" ] || { echo "no built dylibs at $STAGE -- run build-macos.sh first"; exit 1; }
[ -f "$OLDPKG" ] || { echo "no existing pkg to carry the distribution from: $OLDPKG"; exit 1; }

# Unpack the existing distribution as the template.
mkdir -p "$W/x"
(cd "$W/x" && xar -xf "$OLDPKG")

# Stage the AquaTransport payload: new dylibs, current default rule files. The GSA and
# Maps modules ride along when the build produced them; a 10.6-only build without the GC
# toolchain ships an installer without them just as cleanly.
R="$W/root/usr/share/aquatransport"
mkdir -p "$R/config"
cp "$STAGE/aquatransport.dylib" "$STAGE/aquatransport_engine.dylib" "$R/"
[ -f "$STAGE/aquatransport_gsa.dylib" ] && cp "$STAGE/aquatransport_gsa.dylib" "$R/"
[ -f "$STAGE/aquatransport_maps.dylib" ] && cp "$STAGE/aquatransport_maps.dylib" "$R/"
[ -f "$STAGE/aquatransport_safari.dylib" ] && cp "$STAGE/aquatransport_safari.dylib" "$R/"
# The local Anisette generator rides with the GSA module, which is what talks to it: the
# executable 0755 and its job definition 0644, as the Packages-app project lays them down.
# Its launchd job is registered by the bootstrap from where the plist is installed, so
# nothing goes under /Library/LaunchDaemons for it. Both or neither: a generator without its
# job definition is a stage that installs but can never be started, so `local:` requests
# would go unanswered with nothing to say why. build-macos.sh stages the pair together, so
# one without the other is a botched stage.
if [ -f "$STAGE/aquatransport-anisette" ] || [ -f "$STAGE/org.aquatransport.anisette.plist" ]; then
    [ -f "$STAGE/aquatransport-anisette" ] && [ -f "$STAGE/org.aquatransport.anisette.plist" ] ||
        { echo "incomplete Anisette stage at $STAGE: the generator and its job definition go together"; exit 1; }
    cp "$STAGE/aquatransport-anisette" "$STAGE/org.aquatransport.anisette.plist" "$R/"
fi
cp "$REPO/packaging/Default Configuration/disabled.txt" \
   "$REPO/packaging/Default Configuration/headers.txt" \
   "$REPO/packaging/Default Configuration/redirects.txt" "$R/config/"
# /usr and /usr/share are the system's own directories, carried only so the BOM can name the
# path, and Installer applies a BOM entry's mode to a directory that is already there: 0755,
# or every install would make them group-writable. (The Packages project records 0775 for
# both, and this script had been mirroring it.) config/ is the one directory an administrator
# edits in, so that alone is root:admin 0775, as install-macos.sh lays it down.
chmod 0755 "$W/root" "$W/root/usr" "$W/root/usr/share" "$R"
chmod 0775 "$R/config"
chmod 0644 "$R/"*.dylib
chmod 0664 "$R/config/"*.txt
[ -f "$R/aquatransport-anisette" ] && chmod 0755 "$R/aquatransport-anisette"
[ -f "$R/org.aquatransport.anisette.plist" ] && chmod 0644 "$R/org.aquatransport.anisette.plist"
# Safari's worker rides with the GSA module too: the Python the stock interpreter runs, the
# entry script, its per-user job definition, the native bridge the Python calls, and the
# setup helper. The job is registered per user by the bootstrap, so again nothing goes under
# /Library/LaunchDaemons. Executables 0755; the rest 0644, as above.
if [ -f "$STAGE/cloudtabs/aquatransport-cloudtabs-authorize" ]; then
    mkdir -p "$R/cloudtabs"
    cp "$STAGE/cloudtabs/aquatransport_cloudtabs_native.dylib" "$R/cloudtabs/"
    cp "$STAGE/cloudtabs/"*.py "$R/cloudtabs/"
    cp "$STAGE/cloudtabs/aquatransport-cloudtabs" "$STAGE/cloudtabs/aquatransport-cloudtabs-authorize" \
       "$STAGE/cloudtabs/org.aquatransport.cloudtabs.plist" "$R/cloudtabs/"
    chmod 0755 "$R/cloudtabs"
    chmod 0644 "$R/cloudtabs/aquatransport_cloudtabs_native.dylib" "$R/cloudtabs/"*.py \
               "$R/cloudtabs/org.aquatransport.cloudtabs.plist"
    chmod 0755 "$R/cloudtabs/aquatransport-cloudtabs" "$R/cloudtabs/aquatransport-cloudtabs-authorize"
    # The worker is a per-user job: this hands its registration to the signed-in user's
    # session (postinstall calls the copy in the Scripts archive) and takes it out again
    # (Uninstall.command calls the copy in the payload, before the receipt removes it).
    cp "$REPO/packaging/safari-worker.sh" "$R/aquatransport-safari-worker"
    chmod 0755 "$R/aquatransport-safari-worker"
fi
# The AirDrop runtime, present only when tools/build-airdrop.sh ran (it is invoked by
# build-macos.sh): the adapter dylib, the socket-activated radio helpers it spawns, and
# the bootstrap LaunchDaemon that starts the whole thing. Modes mirror the Packages-app
# project (packaging/Package/AquaTransport.pkgproj), which this script replicates:
# executables 0755, plists and the maps dylib 0644. The 0644 glob above runs first, so
# the executables staged here keep their mode.
if [ -f "$STAGE/aquatransport_airdrop.dylib" ]; then
    cp "$STAGE/aquatransport_airdrop.dylib" "$STAGE/aquatransport-bootstrap" "$R/"
    mkdir -p "$R/airdrop"
    cp "$STAGE/airdrop/ad_ble_wake" "$STAGE/airdrop/org.aquatransport.airdrop" \
       "$STAGE/airdrop/owl" "$STAGE/airdrop/org.aquatransport.airdrop.plist" "$R/airdrop/"
    # The UI the adapter loads into Finder and the share sheet: a bundle, with its
    # localizations. Directories 0755 and files 0644, set explicitly rather than left to
    # whatever cp -R made of the stage's modes. Only a stage that has it.
    if [ -d "$STAGE/airdrop/AirDropUI.bundle" ]; then
        cp -R "$STAGE/airdrop/AirDropUI.bundle" "$R/airdrop/"
        find "$R/airdrop/AirDropUI.bundle" -type d -exec chmod 0755 {} \;
        find "$R/airdrop/AirDropUI.bundle" -type f -exec chmod 0644 {} \;
    fi
    mkdir -p "$W/root/Library/LaunchDaemons"
    cp "$REPO/build/stage/Library/LaunchDaemons/org.aquatransport.bootstrap.plist" \
       "$W/root/Library/LaunchDaemons/"
    chmod 0755 "$R/aquatransport_airdrop.dylib" "$R/aquatransport-bootstrap" "$R/airdrop"
    chmod 0755 "$R/airdrop/ad_ble_wake" "$R/airdrop/org.aquatransport.airdrop" "$R/airdrop/owl"
    chmod 0644 "$R/airdrop/org.aquatransport.airdrop.plist" \
               "$W/root/Library/LaunchDaemons/org.aquatransport.bootstrap.plist"
    chmod 0755 "$W/root/Library/LaunchDaemons"
fi
run_root chown -R root:wheel "$W/root"
run_root chgrp admin "$R/config" "$R/config/"*.txt

# Payload: pax writes odc-cpio; as root so the headers say root:wheel.
KB=$(( $(cd "$W/root" && du -sk . | cut -f1) ))
(cd "$W/root" && sudo pax -w -x cpio . > "$W/payload.cpio")
gzip -9 < "$W/payload.cpio" > "$W/x/AquaTransport.pkg/Payload"
[ "$(gunzip -c "$W/x/AquaTransport.pkg/Payload" | wc -c)" -eq "$(wc -c < "$W/payload.cpio")" ] \
    || { echo "payload gzip round-trip mismatch"; exit 1; }

# Bom from the same tree.
run_root mkbom "$W/root" "$W/x/AquaTransport.pkg/Bom"

# Scripts archive: the two install scripts plus the helper binary. PackageInfo names the
# scripts without their .sh, the way the Packages app laid them down, so stage them renamed.
mkdir -p "$W/scripts"
cp "$REPO/packaging/insert_dylib" "$W/scripts/"
cp "$REPO/packaging/postinstall.sh" "$W/scripts/postinstall"
cp "$REPO/packaging/preinstall.sh" "$W/scripts/preinstall"
# Only when the payload carries Safari's worker; postinstall looks for it by this name.
[ -f "$R/aquatransport-safari-worker" ] && cp "$REPO/packaging/safari-worker.sh" "$W/scripts/safari-worker.sh"
chmod 0755 "$W/scripts/"*
run_root chown -R root:wheel "$W/scripts"
(cd "$W/scripts" && sudo pax -w -x cpio . > "$W/scripts.cpio")
gzip -9 < "$W/scripts.cpio" > "$W/x/AquaTransport.pkg/Scripts"

# Modern Roots: carry the repo's current postinstall into the distribution. That script is
# the component's entire behaviour -- its payload is empty, and the pems it installs ride
# beside it in the Scripts archive -- so an edit that never gets copied here would ship the
# old rules silently. Layout and modes mirror the Packages-app original (pems 0755).
mkdir -p "$W/mr/trust" "$W/mr/distrust"
cp "$REPO/packaging/Modern Roots/Root Certificates Post Install.sh" "$W/mr/postinstall"
cp "$REPO/packaging/Modern Roots/trust/"*.pem "$W/mr/trust/"
cp "$REPO/packaging/Modern Roots/distrust/"*.pem "$W/mr/distrust/"
chmod 0755 "$W/mr/postinstall" "$W/mr/trust/"*.pem "$W/mr/distrust/"*.pem
run_root chown -R root:wheel "$W/mr"
(cd "$W/mr" && sudo pax -w -x cpio . > "$W/mr.cpio")
gzip -9 < "$W/mr.cpio" > "$W/x/Modern_Root_Certificates.pkg/Scripts"

# PackageInfo: add the preinstall reference, refresh the size estimate. The newline in the
# replacement is a literal backslash-line-continuation, which is how BSD sed spells it.
# Any preinstall reference already there is dropped first: the template is the last build's
# pkg, and without that every run added one more line to the ones before it.
sed -e '/<preinstall file="\.\/preinstall"\/>/d' \
    -e 's|<postinstall file="./postinstall"/>|<postinstall file="./postinstall"/>\
    <preinstall file="./preinstall"/>|' \
    -e "s|installKBytes=\"[0-9]*\"|installKBytes=\"$KB\"|" \
    "$W/x/AquaTransport.pkg/PackageInfo" > "$W/PackageInfo.new"
grep -q "preinstall file" "$W/PackageInfo.new" || { echo "PackageInfo preinstall patch failed"; exit 1; }
grep -q "installKBytes=\"$KB\"" "$W/PackageInfo.new" || { echo "PackageInfo installKBytes patch failed"; exit 1; }
cp "$W/PackageInfo.new" "$W/x/AquaTransport.pkg/PackageInfo"

# Re-archive the distribution, then put it where the repo ships it from -- beside the old
# one first, renamed into place, so no state ever sees a half-written pkg. The staging name
# carries the pid: a fixed name is shared by concurrent rebuilds, and one run's rename can
# then hand the other's still-writing cp the live pkg as its destination.
#
# --compression none is load-bearing: xar's default re-compresses every file it stores, and
# Payload/Scripts are already gzip (that is the pkg payload format), so the default leaves
# them double-compressed in the heap. Leopard-era installers read those two entries raw and
# gunzip them as the cpio's own layer; handed a second gzip stream there they fail with
# BOMCopierFatalError "cpio read error: bad file format" (PKInstallErrorDomain 110). Apple's
# own packaging tools always store Payload/Scripts as application/octet-stream -- the
# Packages-app original this script replicates included, and 10.6 accepts the uncompressed
# heap for Bom/PackageInfo too (verified on 10.6.8, single-variable against the default).
(cd "$W/x" && xar -cf "$W/AquaTransport-new.pkg" --compression none Distribution AquaTransport.pkg Modern_Root_Certificates.pkg Resources)
NEW="$OLDPKG.new.$$"
cp "$W/AquaTransport-new.pkg" "$NEW"
mv -f "$NEW" "$OLDPKG"
NEW=                                   # installed: nothing left for the trap to clean
echo "rebuilt and installed: $OLDPKG ($(stat -f%z "$OLDPKG") bytes)"
