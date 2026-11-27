#!/bin/bash
# Safari's worker is a per-user launchd job, so only the signed-in user's own launchd can
# hold it. 
#   register <libdir>   hand the AquaTransport coordinator to that user's session: it
#                       registers the job when the account has Safari sync set up, and
#                       starts it.
#   unregister <libdir> take the job out of that session, and remove the feature's private
#                       state for every user, since that holds service credentials. The rest
#                       of what a user keeps under Application Support/AquaTransport is
#                       theirs and is left alone.
# The feature is Mavericks-only, and with nobody logged in there is no session to act in.
set -u
mode="${1:-}"; LIBDIR="${2:-/usr/share/aquatransport}"
case "$(uname -r)" in 13.*) ;; *) exit 0 ;; esac
JOB="$LIBDIR/cloudtabs/org.aquatransport.cloudtabs.plist"
STATE="Library/Application Support/AquaTransport/CloudTabs"

# Run a command inside the console user's launchd session: bsexec puts it there, and sudo
# drops it to that user. Nothing to run in when the login window is showing or Finder, the
# session's anchor process, is not up.
in_session() {
	local uid user pid
	uid=$(stat -f %u /dev/console); user=$(stat -f %Su /dev/console)
	[ "$uid" -ge 500 ] && [ "$user" != loginwindow ] || return 1
	pid=$(pgrep -u "$uid" -x Finder | head -1)
	[ -n "$pid" ] || return 1
	launchctl bsexec "$pid" sudo -u "$user" "$@"
}

case "$mode" in
register)
	[ -x "$LIBDIR/aquatransport-bootstrap" ] && [ -x "$LIBDIR/cloudtabs/aquatransport-cloudtabs" ] && [ -f "$JOB" ] || exit 0
	# A failure here is nowhere to stop an install: the job is registered again the next
	# time Safari or the iCloud pane runs the coordinator.
	in_session "$LIBDIR/aquatransport-bootstrap" --user-features || true
	;;
unregister)
	[ -e "$JOB" ] && in_session launchctl unload "$JOB" >/dev/null 2>&1
	# Real accounts only, and only home directories that are somebody's.
	dscl . -list /Users UniqueID | while read -r name uid; do
		[ "${uid:-0}" -ge 500 ] || continue
		home=$(dscl . -read "/Users/$name" NFSHomeDirectory 2>/dev/null | sed 's/^NFSHomeDirectory: //')
		case "$home" in ""|"/"|"/Users"|"/Library"|"/System"|"/private"|"/var") continue ;; esac
		rm -rf -- "$home/$STATE"
	done
	;;
esac
exit 0
