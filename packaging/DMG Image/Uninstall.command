#!/bin/bash

clear
printf "You are about to remove AquaTransport from your computer. Your computer will restart automatically once the process is complete. Continue? (yes/no) "
read -r confirmation
if [ "$confirmation" != "y" ] && [ "$confirmation" != "yes" ]
then
	echo "Exiting. No changes have been made."
	exit 1
fi

echo "Please type in your password and press return. No characters will appear as you type."
sudo true || exit 1

sudo launchctl unload /usr/share/aquatransport/airdrop/org.aquatransport.airdrop.plist
# The local Anisette generator's job is socket-activated and exits when idle; unloading
# it here only spares a reboot from carrying a job whose files are about to go.
sudo launchctl unload /usr/share/aquatransport/org.aquatransport.anisette.plist 2>/dev/null || true
# By label as well: on 10.9.5 the unload by path left this job loaded (2026-11-27).
sudo launchctl remove org.aquatransport.anisette 2>/dev/null || true
# Safari's worker is a per-user job in the signed-in user's own session: take it out there,
# and remove the feature's private state, which holds service credentials. The helper that
# does it is part of the payload, so it is still here; the receipt removes it with the rest.
if [ -x /usr/share/aquatransport/aquatransport-safari-worker ]
then
	sudo /usr/share/aquatransport/aquatransport-safari-worker unregister || true
fi
sudo launchctl unload /Library/LaunchDaemons/org.aquatransport.bootstrap.plist
sudo rm -f /Library/LaunchDaemons/org.aquatransport.bootstrap.plist

SECURITY_BIN="/System/Library/Frameworks/Security.framework/Versions/A/Security"
# The framework patch is restored first, unconditionally of anything below: a
# receipt that is missing or already forgotten must not leave the system patched.
# A restore that fails stops the uninstall here, before anything else goes: the
# payload removal and pkgutil --forget below would otherwise leave the framework
# patched with no backup and no receipt to say so.
if [ -e "$SECURITY_BIN.original" ]
then
	if ! sudo mv -f "$SECURITY_BIN.original" "$SECURITY_BIN"
	then
		echo "Could not restore Security.framework from $SECURITY_BIN.original. The uninstall stops here, with /usr/share/aquatransport untouched; put it back by hand before trying again:"
		echo "  sudo mv -f $SECURITY_BIN.original $SECURITY_BIN"
		exit 1
	fi
else
	echo "Note: no Security.framework backup was present; leaving the framework as it is."
fi

# The receipt BOM is the authority on what the package installed, so the removal
# list can never go stale the way a hand-written one did (it once missed the GSA
# module). What the BOM cannot describe stays explicit: this patch above, which
# the postinstall performed rather than shipped, and the config directory, whose
# contents belong to the admin.
PKGID="Wowfunhappy.AquaTransport"
BOM="/var/db/receipts/$PKGID.bom"
if [ ! -f "$BOM" ]
then
	echo "No AquaTransport receipt found; the framework is restored and there is nothing else to remove."
	sudo shutdown -r now || exit 1
	exit 0
fi

# Remove every payload file the BOM records, except the admin's rule files. The
# listing is taken first and checked: inside the removal loop's pipeline lsbom's
# own failure would be masked by the while (lsbom even exits 0 on an unreadable
# BOM), and an empty list would then forget the receipt and reboot over a payload
# still on disk. Every BOM of this package lists its payload, so empty is a failure.
# IFS= keeps a path with spaces intact through the read; -f filters to file
# entries, since the unfiltered listing also names directories like /usr.
LIST="$(mktemp /tmp/aquatransport-uninstall.XXXXXX)" || exit 1
if ! sudo lsbom -f -p f "$BOM" > "$LIST" || [ ! -s "$LIST" ]
then
	rm -f "$LIST"
	echo "Could not list the receipt BOM at $BOM. The framework is restored and the jobs are unloaded, but no payload files have been removed and the receipt is kept; remove /usr/share/aquatransport by hand before trying again."
	exit 1
fi
while IFS= read -r path
do
	case "$path" in
		./usr/share/aquatransport/config/*) continue ;;
	esac
	sudo rm -f "/${path#./}"
done < "$LIST"
rm -f "$LIST"
# The rule files are the admin's, not the package's: a reinstall seeds defaults
# only where a file is missing, so deleting them here would quietly revert that
# tuning. Remove the directories only when they are empty.
sudo rmdir /usr/share/aquatransport/config 2>/dev/null || true
# The local Anisette generator's record -- hardware UUID, routing, last provisioning
# attempt -- is written at run time, so no receipt lists it. Apple's own provisioning
# under /Users/Shared/adi is Apple's and is left alone.
sudo rm -rf /usr/share/aquatransport/state
# The directories the package made, from the leaves up now that its files are gone:
# the BOM lists a parent before its children, so its listing is reversed. rmdir
# leaves alone whatever still has contents -- a kept config/ -- and nothing above
# /usr/share/aquatransport is touched at all.
sudo lsbom -d -p f "$BOM" | tail -r | while IFS= read -r dir
do
	case "$dir" in
		./usr/share/aquatransport*) sudo rmdir "/${dir#./}" 2>/dev/null || true ;;
	esac
done
if [ -d /usr/share/aquatransport/config ]
then
	echo "Rule files kept at /usr/share/aquatransport/config; delete that directory to discard them."
fi

sudo update_dyld_shared_cache

# The Modern Root Certificates package installed no files (its BOM is empty);
# its certificates live in the system keychain and are left in place -- removing
# trusted roots is a decision an admin should make in Keychain Access, not have
# made for them by an uninstaller. Its one file edit, the EV digest list, does
# carry the backup the postinstall took, and that is restored here.
if [ -f /System/Library/Keychains/EVRoots.plist.aquatransport-original ]
then
	sudo mv -f /System/Library/Keychains/EVRoots.plist.aquatransport-original /System/Library/Keychains/EVRoots.plist
	echo "EVRoots.plist restored from the Modern Root Certificates backup."
fi
sudo pkgutil --forget "$PKGID"
sudo pkgutil --forget "Wowfunhappy.AquaTransport.ModernRootCertificates" 2>/dev/null

# The AirDrop radio uses a tun/tap kext some installs added by hand (tuntaposx,
# via Homebrew -- see deps/owl/README.md). Remove it only when it is there.
sudo launchctl unload /Library/LaunchDaemons/net.sf.tuntaposx.tap.plist 2>/dev/null || true
sudo rm -f /Library/LaunchDaemons/net.sf.tuntaposx.tap.plist
sudo rm -rf /Library/Extensions/tap.kext
sudo pkgutil --forget net.sf.tuntaposx.tap 2>/dev/null || true

sudo shutdown -r now
