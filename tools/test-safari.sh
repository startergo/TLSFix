#!/bin/bash
# Every offline check of Safari syncing on Mavericks, in one place, on synthetic data: nothing
# here reaches Apple, and nothing touches Safari's own files. Wowfunhappy's five scripts cover
# six of the tests and the rest were run by hand; this runs all of them, on a machine with
# Xcode's clang and the stock /usr/bin/python2.7 of 10.9: the binaries are built fat and run
# on both architectures.
# Not run here: bookmark-real-plan-test.m, which takes a real Bookmarks.plist and a plan made
# from a real account's records.
set -eu
DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$DIR"
STAGE="$DIR/build/stage/usr/share/aquatransport"
[ -f "$STAGE/aquatransport_safari.dylib" ] || { echo "Run ./build-macos.sh first: it built no Safari bridge"; exit 1; }
[ -x /usr/bin/python2.7 ] || { echo "needs /usr/bin/python2.7, the stock interpreter of 10.9"; exit 1; }
CFLAGS=(-arch x86_64 -arch i386 -mmacosx-version-min=10.7 -Wall -Wno-deprecated-declarations)
PY=/usr/bin/python2.7
export PYTHONDONTWRITEBYTECODE=1

# The bridge's source, compiled into tests that include it. These two carry their own
# tf_flag, so the configuration object is not linked with them. cloudtabs-snapshot-test is a
# third of the same kind, and tools/test-safari-tabs.sh below builds and runs it, with the
# -fblocks it needs.
for t in bookmark-file-test cloudtabs-sheet-test; do
    clang "${CFLAGS[@]}" "tools/$t.m" -framework AppKit -o "build/$t"
    arch -x86_64 "build/$t"
    arch -i386 "build/$t"
done

# Wowfunhappy's own scripts: the tab store; the lazy loading into Safari and into the iCloud
# pane; the per-user job; and the worker's transport against this fork's sign-in module.
# test-safari-tabs.sh also lays down the runtime the Python tests import from.
bash tools/test-safari-tabs.sh
bash tools/test-cloudtabs-bootstrap.sh
bash tools/test-cloudtabs-preferences.sh
bash tools/test-cloudtabs-transport.sh
bash tools/test-safari-lazy.sh

# The worker's Python: the bookmark model from the source, the rest from that runtime. What
# test-safari-tabs.sh has already run -- bookmark-state, cloudtabs-publish and history-sync
# among them -- is not run a second time here.
for t in bookmark-model-test bookmark-wire-test cloudtabs-setup-test \
         cloudtabs-events-test cloudtabs-prompt-test cloudtabs-routing-test; do
    "$PY" -E -S -B "tools/$t.py"
done
echo "PASS: Safari syncing: every offline check"
