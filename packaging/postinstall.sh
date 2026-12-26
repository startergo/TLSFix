#!/bin/bash
set -e

DEST="/usr/share/aquatransport"
SECURITY_BIN="/System/Library/Frameworks/Security.framework/Versions/A/Security"

# Lay the admin's rule files back over the defaults the payload just extracted; preinstall.sh
# lifted them out beforehand. Files the admin never had keep the fresh default. cp -p keeps
# their ownership and permissions, which is the editable-in-place arrangement the package
# ships them with. Runs before the already-installed early exit below, so a reinstall over an
# existing install restores too -- that is the case where it matters most.
CONF="$DEST/config"
KEEP="$DEST/.config-keep"
if [ -d "$KEEP" ]; then
	mkdir -p "$CONF"
	# The directory's contents whole, dotfiles included, and an empty backup is nothing to
	# lay back down rather than a failure: an administrator who removed every rule file
	# has an empty config/ for preinstall.sh to lift out, and the defaults the payload just
	# extracted are then what stays. (`"$KEEP"/*` would hand cp a literal * instead and fail
	# the install over a restore that had nothing to do.)
	if cp -pR "$KEEP"/. "$CONF"/; then
		rm -rf "$KEEP"
	else
		# The backup is the only remaining copy of the admin's files, so it stays: nothing is
		# lost by failing here, and preinstall.sh merges a stranded backup back in on the next
		# install, which is exactly the retry. A restore that failed must not be reported as
		# success -- the system would be running on default rules the admin never chose, and
		# nobody would know until traffic behaved wrong.
		echo "could not restore rule files from $KEEP -- install failed" >&2
		exit 1
	fi
fi

# Safari's worker is a per-user job, so it is handed to the signed-in user's own session;
# the coordinator registers it only where that account has Safari sync set up. This runs
# before the already-installed exit below: an upgrade over an existing install has just
# replaced the worker's files, and the job is what starts the new ones.
if [ -x "./safari-worker.sh" ]; then
	./safari-worker.sh register "$DEST"
fi

if [[ -e "$SECURITY_BIN.original" ]]
then
	# Already installed: an upgrade. The payload has just replaced the generator's executable
	# under a broker that may be running, which would go on serving the old code until the
	# restart; the job is taken down and laid back down, so the next `local:` request starts
	# the new binary. Only where the job is loaded, which means a previous install already
	# patched the framework, so a request arriving now is carried by the engine rather than
	# refused on the stock stack in the second before the patch (2026-11-26). By label as
	# well as by path, since on 10.9.5 the unload by path left this job loaded.
	if launchctl list org.aquatransport.anisette >/dev/null 2>&1 && [ -f "$DEST/org.aquatransport.anisette.plist" ]; then
		launchctl unload "$DEST/org.aquatransport.anisette.plist" >/dev/null 2>&1 || true
		launchctl remove org.aquatransport.anisette >/dev/null 2>&1 || true
		launchctl load "$DEST/org.aquatransport.anisette.plist" >/dev/null 2>&1 || true
	fi
	exit 0
fi

# Write the load command into a copy of Security.
./insert_dylib --weak --all-yes --strip-codesig "/usr/share/aquatransport/aquatransport.dylib" "$SECURITY_BIN" "$SECURITY_BIN.new"
chown root:wheel "$SECURITY_BIN.new"
chmod 0755 "$SECURITY_BIN.new"

# Save the original (hard link), then swap atomically.
ln "$SECURITY_BIN" "$SECURITY_BIN.original"
mv -f "$SECURITY_BIN.new" "$SECURITY_BIN"

update_dyld_shared_cache
