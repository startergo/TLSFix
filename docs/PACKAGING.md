# Building the installer

How the shipped `AquaTransport.pkg` and the DMG around it are produced. `tools/make-pkg.sh`
rebuilds the pkg from source, and it needs a pkg to start from: the file under
`packaging/DMG Image/` is that template, and it is committed for that reason (861a882), so
a fresh clone can rebuild without the Packages app. Upstream keeps generated installers out
of version control; this fork keeps this one because the script cannot work without it.

## What the artifacts are

```
packaging/DMG Image/          the DMG's source folder
├── AquaTransport.pkg         the installer, and the template the script re-archives
├── Readme.rtf                end-user notes shown in the DMG
└── Uninstall.command         receipt-driven uninstaller

packaging/Package/AquaTransport.pkgproj   Packages-app project (the format authority)
packaging/Default Configuration/          default rule files shipped into config/
packaging/Modern Roots/                   root certificates + their post-install script
packaging/insert_dylib, preinstall.sh, postinstall.sh   the pkg's Scripts archive
packaging/safari-worker.sh   Safari worker job's register/unregister (payload and Scripts)
packaging/tap.pkg           optional tuntaposx tap kext (AirDrop radio dependency)
```

`AquaTransport.pkg` is a distribution-format installer (an xar archive) with three
parts: the `AquaTransport.pkg` component (Payload + Bom + Scripts + PackageInfo),
the `Modern_Root_Certificates.pkg` component (empty payload; its post-install
installs the pem roots and edits `EVRoots.plist`), and the `Distribution` +
`Resources` installer UI.

## Prerequisites

```
./build-macos.sh
```

Everything the pkg can carry is staged under `build/stage/`:

| payload | staged when |
| --- | --- |
| `aquatransport.dylib`, `aquatransport_engine.dylib`, config defaults | always |
| `aquatransport_gsa.dylib`, `aquatransport_maps.dylib` | a GC-capable compiler is available (see [ICLOUD.md](ICLOUD.md)) |
| `aquatransport-anisette`, `org.aquatransport.anisette.plist` | the same, since only the GSA module's `local:` provider talks to it ([ICLOUD.md](ICLOUD.md)) |
| `aquatransport_safari.dylib`, `cloudtabs/` (worker scripts, native bridge, setup helper, job definition) | the same; Safari's worker rides with the GSA module ([ICLOUD.md](ICLOUD.md), *Safari iCloud sync on Mavericks*) |
| `aquatransport_airdrop.dylib`, `aquatransport-bootstrap`, `airdrop/` helpers, `airdrop/AirDropUI.bundle`, the bootstrap LaunchDaemon | `tools/build-airdrop.sh` ran (invoked automatically by `build-macos.sh`) |

Each optional image rides along only when present, the same way
`install-macos.sh` stages whatever exists — a build without the GC toolchain
ships an installer without those modules, cleanly. The script is meant to give each path
the mode the Packages project gives it (executables 0755, the rest 0644); after changing
either, change the other.

## Building the pkg

**Rebuild the shipped pkg: `./tools/make-pkg.sh`** (needs sudo, prompted on the
terminal or piped on stdin: `printf '%s\n' password | ./tools/make-pkg.sh`).

The script unpacks the existing `packaging/DMG Image/AquaTransport.pkg` as a
template, replaces Payload/Bom/Scripts/PackageInfo from `build/stage/`, and
re-archives — replicating the original Packages-app output byte-format: odc-cpio
("070707") payloads, gzip, root:wheel ownership, entry modes, and
`xar --compression none` (load-bearing: Leopard-era installers fail on
double-compressed Payload with `BOMCopierFatalError`). The shipped pkg is
replaced atomically, so a reported success is never a half-written file.

The committed template is a build, not a live artifact: it carries the payload of the
day it was made, and goes on carrying it until the script is run again. Rebuilding after
a change to the payload is therefore part of the change. The one in git is the
2026-12-26 build (993ddc9), and it carries everything the table above lists: the loader,
the engine, the GSA and Maps modules, the local Anisette generator with its job
definition, the Safari bridge with its worker, the Cloud Tabs scripts with the native
bridge, the setup helper and their job definition, the AirDrop payload with its UI
bundle, the bootstrap with its LaunchDaemon plist, and the default rule files — 49
files, 48 of them under `/usr/share/aquatransport`, per the BOM. An installer
assembled from it as-is ships all of that. The next `make-pkg.sh` run rebuilds
it from whatever `build/stage/` holds, so a stage made without the GC toolchain or
without `build-airdrop.sh` yields a pkg without those parts; the listing below shows
which you have.

**Build from scratch: the Packages app.** Open
`packaging/Package/AquaTransport.pkgproj` in [Packages](https://github.com/packagesdev/packages)
and build. The project references `../../build/stage/...` paths directly and is
the authority for layout and file modes; `make-pkg.sh` replicates its output so
the two stay interchangeable. After changing payload layout or modes, change
the pkgproj first, then mirror it in `make-pkg.sh`.

## Verifying a built pkg

```
xar -tf "packaging/DMG Image/AquaTransport.pkg"      # the distribution entries
d=$(mktemp -d) && xar -x -f "packaging/DMG Image/AquaTransport.pkg" -C "$d" AquaTransport.pkg/Payload
gunzip -c "$d/AquaTransport.pkg/Payload" | cpio -it  # the payload listing
```

or after a test install, `sudo lsbom -p fM /var/db/receipts/Wowfunhappy.AquaTransport.bom`
shows every payload path with its mode. The pkg is intentionally unsigned (it
patches `/System`; see [TECHNICAL.md](TECHNICAL.md) for why and what that means
on each OS version).

## The DMG

There is no DMG script; assemble it by hand from the folder:

```
hdiutil create -volname AquaTransport -srcfolder "packaging/DMG Image" \
    -ov -format UDZO AquaTransport.dmg
```

Old target systems (10.6–10.9) read UDZO fine; keep the source folder's layout
(readme visible, `Uninstall.command` beside the pkg) as it ships.

## Install and uninstall (test machines)

```
sudo installer -pkg "packaging/DMG Image/AquaTransport.pkg" -target /
bash "packaging/DMG Image/Uninstall.command"
```

The uninstaller is receipt-BOM-driven: it removes exactly what the pkg laid
down (keeping the admin's rule files) and restores `Security.framework` from
its backup. Around that core it does more than the BOM can describe, and
deliberately leaves one thing alone. It also:

- unloads the launchd jobs before their files go — the AirDrop radio's, the
  bootstrap LaunchDaemon (whose plist is payload and goes with the rest), the
  local Anisette generator's, by path and by label, and Safari's per-user
  worker in every logged-in session. The worker's private state, which holds
  service credentials, is deleted for every user at the same time;
- removes `/usr/share/aquatransport/state`, the generator's runtime record,
  which no receipt lists (Apple's own provisioning under `/Users/Shared/adi` is
  Apple's and is left alone);
- restores `EVRoots.plist` from the backup the Modern Roots postinstall took;
- forgets both receipts, `Wowfunhappy.AquaTransport` and
  `Wowfunhappy.AquaTransport.ModernRootCertificates`;
- takes out the tuntaposx tap kext that some installs added by hand for the
  AirDrop radio — its LaunchDaemon, `/Library/Extensions/tap.kext` and its
  receipt — when it is there, and nothing when it is not.

What it leaves on purpose is the Modern Roots certificates: every trust and
distrust record the postinstall wrote into the system keychains stays put,
trusted by the restored system framework and by anything else on the machine.
Removing trusted roots is a decision for an administrator in Keychain Access,
not one an uninstaller should make. An install that never wrote a receipt
(files copied by hand, or an interrupted pkg install) leaves the uninstaller
nothing to enumerate: it restores the framework, unloads the jobs, removes the
bootstrap plist, says so and restarts — remove `/usr/share/aquatransport`
(`state/` with it), the Safari worker's state under
`~/Library/Application Support/AquaTransport/CloudTabs` and any tap kext by
hand in that case. `sudo ./install-macos.sh uninstall` is the script install's
reverse: it has no receipt to go by and removes its own list — the same kept
rule files, the same `state/`, the same jobs — but it never installed the
roots or the tap kext, so it touches neither, and it refuses outright without
the framework backup.
