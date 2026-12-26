#!/bin/bash

# THIS INSTALLER WAS BUILT BY THE LLM AND IS INTENDED FOR QUICK TESTING DURING DEVELOPMENT
# IT IS _NOT_ THE RECOMMENDED/OFFICIAL WAY TO INSTALL AQUATRANSPORT USE THE PKG FOR THAT!
#
#
# Installs AquaTransport on Mac OS X 10.6 - 10.9.
#
#   sudo ./install-macos.sh install
#   Remove using packaging/DMG Image/Uninstall.command
#
# Security.framework is given a weak load command naming the library, so every process that
# loads Security loads it too, at launch, before it can complete a handshake. Security is what
# exports SSLHandshake and the rest, so those are exactly the processes that could use Secure
# Transport. The optional Mavericks AirDrop adapter uses a socket-activated radio helper.
#
# The flip side is that a library which crashes in its constructor takes down everything that
# loads Security, loginwindow included. If that happens, boot from another volume or into
# single-user mode (Cmd-S, then `mount -uw /`) and put the original back:
#
#   ln -f /System/Library/Frameworks/Security.framework/Versions/A/Security.original \
#         /System/Library/Frameworks/Security.framework/Versions/A/Security

set -e
DIR="$(cd "$(dirname "$0")" && pwd)"
SRC="$DIR/build/stage/usr/share/aquatransport"
DEFAULTS="$DIR/packaging/Default Configuration"
LIBDIR=/usr/share/aquatransport
CONFDIR="$LIBDIR/config"
DYLIB="$LIBDIR/aquatransport.dylib"
ENGINE="$LIBDIR/aquatransport_engine.dylib"
SEC="${AQ_SECURITY_PATH:-/System/Library/Frameworks/Security.framework/Versions/A/Security}"
BACKUP="$SEC.original"
INSERT="${AQ_INSERT_DYLIB:-/usr/local/bin/insert_dylib}"

case "${1:-}" in install|uninstall) ;; *) sed -n '2,5p' "$0" | sed 's/^# \{0,1\}//'; exit 1 ;; esac
[ "$(id -u)" = 0 ] || { echo "run with sudo"; exit 1; }

case "$1" in
install)
  updating=0
  if [ -e "$BACKUP" ]; then
    # Updating the payload needs no further framework patch. Refuse an inconsistent
    # backup/patch pair before changing anything, retaining the recovery original.
    LC_ALL=C grep -q -a -F "$DYLIB" "$SEC" ||
      { echo "Security backup exists but the AquaTransport load command is missing"; exit 1; }
    updating=1
  fi
  # Require the core payload before replacing any library; the GSA, Maps and Anisette
  # modules are optional, so a build made without its GC toolchain installs the loader and
  # engine alone and a GSA-less build neither fails here nor over an absent third library
  # below. Package installations can supply any of these in LIBDIR instead of the build stage.
  for lib in aquatransport_engine.dylib aquatransport.dylib; do
    [ -f "$SRC/$lib" ] || [ -f "$LIBDIR/$lib" ] ||
      { echo "missing $lib -- run ./build-macos.sh first"; exit 1; }
  done

  # A package install has already put the library in place; a build in this tree supersedes it,
  # by rename rather than in-place write, so a load in progress never sees a partial file.
  # Dependencies go first. Only the loader is named by a load command, so a window in which
  # the loader is present and the engine is not is a window of processes without TLS.
  mkdir -p "$LIBDIR" "$CONFDIR"
  # Stage every replacement first and publish nothing until all of them are ready: a
  # copy or chown that fails under set -e aborts with the install untouched -- the set
  # on disk is still the old, complete one, engine and GSA module alike. Only then does
  # the stale-GSA prune below run, and publication is the final step, because a rename
  # inside one directory is the step that cannot leave a partial file behind.
  staged=""
  for lib in aquatransport_gsa.dylib aquatransport_maps.dylib aquatransport_safari.dylib aquatransport_engine.dylib aquatransport.dylib; do
    if [ -f "$SRC/$lib" ]; then
      cp "$SRC/$lib" "$LIBDIR/$lib.new"
      chown root:wheel "$LIBDIR/$lib.new"; chmod 0644 "$LIBDIR/$lib.new"
      staged="$staged $lib"
    fi
  done
  # The local Anisette generator and its job definition ride with the GSA module -- only that
  # module's `local:` provider talks to it -- and are staged and published the same way. The
  # job definition is installed beside the executable, where the bootstrap finds it.
  if [ -f "$SRC/aquatransport-anisette" ]; then
    cp "$SRC/aquatransport-anisette" "$LIBDIR/aquatransport-anisette.new"
    chown root:wheel "$LIBDIR/aquatransport-anisette.new"; chmod 0755 "$LIBDIR/aquatransport-anisette.new"
    cp "$SRC/org.aquatransport.anisette.plist" "$LIBDIR/org.aquatransport.anisette.plist.new"
    chown root:wheel "$LIBDIR/org.aquatransport.anisette.plist.new"; chmod 0644 "$LIBDIR/org.aquatransport.anisette.plist.new"
    staged="$staged aquatransport-anisette org.aquatransport.anisette.plist"
  fi
  # A complete build without the GSA or Maps module supersedes an install that had one:
  # the rewriter dlopens whatever file it finds beside the engine, so an image left behind
  # would run stale module code against a newer engine. The prune runs after staging
  # succeeded and before the staged core is published, so no process starts in the
  # window between and pairs a stale module with the new engine. Completeness is the
  # marker -- a stage that lacks the engine and loader is a botched build whose install
  # falls back to the already-installed libraries, and those are not this run's to prune.
  anisette_job=0
  if [ -f "$SRC/aquatransport.dylib" ] && [ -f "$SRC/aquatransport_engine.dylib" ]; then
    [ -f "$SRC/aquatransport_gsa.dylib" ] || rm -f "$LIBDIR/aquatransport_gsa.dylib"
    [ -f "$SRC/aquatransport_maps.dylib" ] || rm -f "$LIBDIR/aquatransport_maps.dylib"
    [ -f "$SRC/aquatransport_safari.dylib" ] || rm -f "$LIBDIR/aquatransport_safari.dylib"
    # The generator's socket job goes before its files change, whether or not a replacement
    # is staged: a broker left loaded while its executable is replaced goes on serving the
    # old code until the restart, and a job left registered after its files are gone points
    # at nothing -- and would start the replacement the moment a later install puts it back,
    # before the framework is patched. By label as well as by path, as in the uninstall
    # below, since on 10.9.5 the unload by path left the job loaded (2026-11-27). Where a
    # replacement is staged, the job is laid back down once the files are in place, so
    # `local:` is served by the new broker from the first request (PR #5 review).
    launchctl list org.aquatransport.anisette >/dev/null 2>&1 && anisette_job=1
    launchctl unload "$LIBDIR/org.aquatransport.anisette.plist" 2>/dev/null || true
    launchctl remove org.aquatransport.anisette 2>/dev/null || true
    [ -f "$SRC/aquatransport-anisette" ] || rm -f "$LIBDIR/aquatransport-anisette" "$LIBDIR/org.aquatransport.anisette.plist"
    # Safari's worker likewise: its job lives in the signed-in user's own session, where
    # nothing else would take it out, and a job left there runs on against deleted files
    # for as long as that session lasts. The helper removes the feature's private state
    # too, which holds service credentials nothing left on the machine uses.
    [ -f "$SRC/cloudtabs/aquatransport-cloudtabs-authorize" ] || {
      "$DIR/packaging/safari-worker.sh" unregister
      rm -rf "$LIBDIR/cloudtabs"
    }
  fi
  for lib in $staged; do
    mv -f "$LIBDIR/$lib.new" "$LIBDIR/$lib"
  done
  # The generator's job, laid back down over the new executable when it was loaded before
  # (see the prune above). Socket-activated, so nothing starts until a request comes.
  if [ "$anisette_job" = 1 ] && [ -f "$LIBDIR/org.aquatransport.anisette.plist" ]; then
    launchctl load "$LIBDIR/org.aquatransport.anisette.plist" 2>/dev/null || true
  fi
  # The optional AirDrop radio payload is staged by tools/build-airdrop.sh beside the
  # libraries; its LaunchDaemon is socket-activated, so nothing is loaded here.
  if [ -f "$SRC/aquatransport_airdrop.dylib" ]; then
    install -d -o root -g wheel -m 755 "$LIBDIR/airdrop"
    install -o root -g wheel -m 755 "$SRC/airdrop/ad_ble_wake" "$SRC/airdrop/org.aquatransport.airdrop" "$SRC/airdrop/owl" "$LIBDIR/airdrop/"
    install -o root -g wheel -m 644 "$SRC/airdrop/org.aquatransport.airdrop.plist" "$LIBDIR/airdrop/"
    # The UI the adapter loads into Finder and the share sheet: a bundle, so it carries
    # its localizations. Only a stage that has it -- an older build-airdrop.sh staged none.
    if [ -d "$SRC/airdrop/AirDropUI.bundle" ]; then
      install -d -o root -g wheel -m 755 "$LIBDIR/airdrop/AirDropUI.bundle/Contents/Resources"
      install -o root -g wheel -m 644 "$SRC/airdrop/AirDropUI.bundle/Contents/Info.plist" "$LIBDIR/airdrop/AirDropUI.bundle/Contents/"
      for locale in "$SRC/airdrop/AirDropUI.bundle/Contents/Resources/"*.lproj; do
        locale_dest="$LIBDIR/airdrop/AirDropUI.bundle/Contents/Resources/$(basename "$locale")"
        install -d -o root -g wheel -m 755 "$locale_dest"
        install -o root -g wheel -m 644 "$locale/Localizable.strings" "$locale_dest/"
      done
    fi
    install -o root -g wheel -m 755 "$SRC/aquatransport_airdrop.dylib" "$LIBDIR/"
  fi
  if [ -f "$SRC/aquatransport-bootstrap" ]; then
    install -o root -g wheel -m 755 "$SRC/aquatransport-bootstrap" "$LIBDIR/"
    install -o root -g wheel -m 644 "$DIR/build/stage/Library/LaunchDaemons/org.aquatransport.bootstrap.plist" /Library/LaunchDaemons/
  fi
  # Safari's worker: nothing here is mapped by a running process -- Safari loads its bridge
  # lazily and the worker is started by its per-user job -- so these go in place.
  if [ -f "$SRC/cloudtabs/aquatransport-cloudtabs-authorize" ]; then
    install -d -o root -g wheel -m 755 "$LIBDIR/cloudtabs"
    install -o root -g wheel -m 644 "$SRC/cloudtabs/aquatransport_cloudtabs_native.dylib" "$LIBDIR/cloudtabs/"
    install -o root -g wheel -m 644 "$SRC/cloudtabs/"*.py "$LIBDIR/cloudtabs/"
    install -o root -g wheel -m 644 "$SRC/cloudtabs/org.aquatransport.cloudtabs.plist" "$LIBDIR/cloudtabs/"
    install -o root -g wheel -m 755 "$SRC/cloudtabs/aquatransport-cloudtabs" "$SRC/cloudtabs/aquatransport-cloudtabs-authorize" "$LIBDIR/cloudtabs/"
    "$DIR/packaging/safari-worker.sh" register "$LIBDIR"
  fi
  [ -f "$DYLIB" ] || { echo "no library at $DYLIB -- run ./build-macos.sh first"; exit 1; }
  [ -f "$ENGINE" ] || { echo "no engine at $ENGINE -- run ./build-macos.sh first"; exit 1; }
  # Seed each rule file from the shipped default when it is not already present, so a reinstall
  # keeps a user's edits. flags.txt has no default and starts empty.
  for f in headers.txt redirects.txt disabled.txt; do
    [ -f "$CONFDIR/$f" ] || cp "$DEFAULTS/$f" "$CONFDIR/$f"
  done
  [ -f "$CONFDIR/flags.txt" ] || : > "$CONFDIR/flags.txt"

  # Everything stays world-readable: system.sb grants file-read* under /usr/share only for
  # world-readable files, and because the load command is weak, a sandboxed process that cannot
  # read the library is left unpatched in silence rather than failing. The library directory is
  # root:wheel because the library loads into root daemons.
  chown root:wheel "$LIBDIR" "$DYLIB" "$ENGINE"
  chmod 0755 "$LIBDIR"; chmod 0644 "$DYLIB" "$ENGINE"
  for lib in aquatransport_gsa.dylib aquatransport_maps.dylib aquatransport_safari.dylib aquatransport_airdrop.dylib; do
    if [ -f "$LIBDIR/$lib" ]; then
      chown root:wheel "$LIBDIR/$lib"
      chmod 0644 "$LIBDIR/$lib"
    fi
  done

  # The rule files sit in their own group-writable directory so an admin can edit them in a GUI
  # editor -- whose save replaces the file, needing write on the directory -- without write to the
  # directory that holds the dylibs. root:admin 0775 on the directory and 0664 on the files, still
  # world-readable for the sandbox; the subpath grant reaches this depth under /usr/share.
  chown root:admin "$CONFDIR"; chmod 0775 "$CONFDIR"
  chown root:admin "$CONFDIR"/*; chmod 0664 "$CONFDIR"/*

  if [ "$updating" = 1 ]; then
    echo "Updated. Quit and reopen affected applications, including System Preferences for iCloud."
    exit 0
  fi

  # --strip-codesig: editing the file invalidates Security's signature, and an invalid signature
  # is far worse than none. The kernel validates the pages of a signed library as a signed
  # process maps them and kills the process when they do not match, so every signed application
  # stops launching while unsigned command-line binaries carry on. Nothing is left to validate.
  "$INSERT" --weak --all-yes --strip-codesig "$DYLIB" "$SEC" "$SEC.new" > /dev/null
  chown root:wheel "$SEC.new"; chmod 0755 "$SEC.new"

  # Linked from the original before the rename replaces it, and after the patch has succeeded, so
  # a failed patch leaves nothing behind.
  ln "$SEC" "$BACKUP"
  mv -f "$SEC.new" "$SEC" # rename, so no launch ever sees a half-written framework

  echo "Installed. Restart your computer."
  ;;

uninstall)
  [ -e "$BACKUP" ] || { echo "not installed"; exit 1; }
  ln "$BACKUP" "$SEC.restore"; mv -f "$SEC.restore" "$SEC"; rm -f "$BACKUP"
  # The rule files are the admin's, not the package's: headers.txt and redirects.txt are
  # edited in place and a reinstall seeds defaults only where a file is missing, so deleting
  # them here would quietly revert that tuning on an uninstall/reinstall cycle. Remove what
  # the package owns; keep the config directory when it holds anything, and the directories
  # above it only when they are empty.
  # Safari's worker is a per-user job in the signed-in user's own session; unload it there
  # so it cannot restart against files that are about to go. Its private state holds service
  # credentials, so that goes too, for every real user; the rest of what each user keeps
  # under Application Support/AquaTransport is theirs and stays.
  "$DIR/packaging/safari-worker.sh" unregister
  rm -f "$DYLIB" "$ENGINE" "$LIBDIR/aquatransport_gsa.dylib" "$LIBDIR/aquatransport_maps.dylib" \
        "$LIBDIR/aquatransport_safari.dylib" \
        "$LIBDIR/aquatransport_airdrop.dylib" "$LIBDIR/aquatransport-bootstrap" \
        "$LIBDIR/aquatransport-anisette" "$LIBDIR/org.aquatransport.anisette.plist" \
        "$LIBDIR/aquatransport-safari-worker" \
        "$LIBDIR/insert_dylib" "$LIBDIR/aquatransport.sh" "$LIBDIR/uninstall.sh"
  rm -rf "$LIBDIR/cloudtabs"
  launchctl unload /usr/share/aquatransport/airdrop/org.aquatransport.airdrop.plist 2>/dev/null || true
  # By label as well as by path: on 10.9.5 the unload by path left the generator's job loaded
  # (2026-11-27), and a job left loaded starts the new executable the moment a reinstall puts
  # it back -- which can be before the framework is patched.
  launchctl unload /usr/share/aquatransport/org.aquatransport.anisette.plist 2>/dev/null || true
  launchctl remove org.aquatransport.anisette 2>/dev/null || true
  launchctl unload /Library/LaunchDaemons/org.aquatransport.bootstrap.plist 2>/dev/null || true
  rm -f /Library/LaunchDaemons/org.aquatransport.bootstrap.plist
  rm -rf "$LIBDIR/airdrop"
  # The generator's machine-wide record -- hardware UUID, routing, last provisioning attempt --
  # is runtime state rather than payload, so no receipt lists it. Apple's own provisioning
  # under /Users/Shared/adi is Apple's and is left alone.
  rm -rf "$LIBDIR/state"
  rmdir "$CONFDIR" 2>/dev/null || true
  rmdir "$LIBDIR" 2>/dev/null || true
  echo "Uninstalled. Restart your computer."
  if [ -d "$CONFDIR" ]; then
    echo "Rule files kept at $CONFDIR; delete that directory to discard them."
  fi
  ;;
esac
