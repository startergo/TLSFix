#!/bin/bash
# Safari's worker is a per-user launchd job, so only the signed-in user's own launchd can
# hold it. 
#   register <libdir>   hand the AquaTransport coordinator to that user's session: it
#                       registers the job when the account has Safari sync set up, and
#                       starts it.
#   unregister <libdir> take the job out of every logged-in session, and remove the
#                       feature's private state for every user, since that holds service
#                       credentials. The rest of what a user keeps under Application
#                       Support/AquaTransport is theirs and is left alone.
# The feature is Mavericks-only, and with nobody logged in there is no session to act in.
set -u
mode="${1:-}"; LIBDIR="${2:-/usr/share/aquatransport}"
case "$(uname -r)" in 13.*) ;; *) exit 0 ;; esac
JOB="$LIBDIR/cloudtabs/org.aquatransport.cloudtabs.plist"
LABEL="org.aquatransport.cloudtabs"
STATE="Library/Application Support/AquaTransport/CloudTabs"

# Run a command inside a user's GUI launchd session: bsexec puts it there, and sudo drops
# it to that user. Finder, the session's anchor process, stands for the session, so there is
# nothing to run in for an account that is not logged in.
in_user_session() {
	local uid="$1" user="$2" pid
	shift 2
	# From here "$@" is the command alone: passed whole, it would carry the uid and the
	# user as well, and sudo would take the uid for the program to run (PR #5 review).
	pid=$(pgrep -u "$uid" -x Finder | head -1)
	[ -n "$pid" ] || return 1
	launchctl bsexec "$pid" sudo -u "$user" "$@"
}

# The same in the signed-in user's session. Nothing to run in when the login window is
# showing.
in_session() {
	local uid user
	uid=$(stat -f %u /dev/console); user=$(stat -f %Su /dev/console)
	[ "$uid" -ge 500 ] && [ "$user" != loginwindow ] || return 1
	in_user_session "$uid" "$user" "$@"
}

case "$mode" in
register)
	[ -x "$LIBDIR/aquatransport-bootstrap" ] && [ -x "$LIBDIR/cloudtabs/aquatransport-cloudtabs" ] && [ -f "$JOB" ] || exit 0
	# An upgrade has just replaced the worker's files under a job that may well be running:
	# the coordinator only loads a job that is missing, and launchctl start leaves a running
	# one alone, so the old process would go on serving the old code until logout. Take the
	# job out first -- which stops the process -- and the coordinator lays it back down and
	# starts it against the new files, or leaves it out where the account no longer has
	# Safari sync set up. By label as well as by path, for the reason the uninstallers give
	# for the generator's job: on 10.9.5 the unload by path left that one loaded.
	in_session launchctl unload "$JOB" >/dev/null 2>&1 || true
	in_session launchctl remove "$LABEL" >/dev/null 2>&1 || true
	# A failure here is nowhere to stop an install: the job is registered again the next
	# time Safari or the iCloud pane runs the coordinator.
	in_session "$LIBDIR/aquatransport-bootstrap" --user-features || true
	;;
unregister)
	# Every account with a GUI session, not only the one at the console: with fast user
	# switching, a job left loaded in another session would go on running -- or be started
	# again by KeepAlive -- while its state and executable are being removed here. Real
	# accounts only, and only home directories that are somebody's.
	dscl . -list /Users UniqueID | while read -r name uid; do
		[ "${uid:-0}" -ge 500 ] || continue
		home=$(dscl . -read "/Users/$name" NFSHomeDirectory 2>/dev/null | sed 's/^NFSHomeDirectory: //')
		case "$home" in ""|"/"|"/Users"|"/Library"|"/System"|"/private"|"/var") continue ;; esac
		[ -e "$JOB" ] && in_user_session "$uid" "$name" launchctl unload "$JOB" >/dev/null 2>&1
		in_user_session "$uid" "$name" launchctl remove "$LABEL" >/dev/null 2>&1
		# Only the account's own directory, and a real one rather than a link: rm -rf follows
		# the links on the way in, so an account could point its Library at another user's
		# tree and have this delete there. The feature's own state directory is always the
		# account's -- the coordinator checks that before it starts the worker -- so nothing
		# legitimate is left behind by this.
		if [ -d "$home/$STATE" ] && [ ! -L "$home/$STATE" ] &&
		   [ "$(stat -f %u "$home/$STATE")" = "$uid" ]
		then
			rm -rf -- "$home/$STATE"
		fi
	done
	;;
esac
exit 0
