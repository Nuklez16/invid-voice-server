#!/usr/bin/env bash
# Run on disposable Linux hosts with the sibling session_probe example built.
set -euo pipefail
probe=$(realpath "${1:?provide the desktop session_probe path}")
control=$(realpath "${2:?provide invid-control path}")
package=$(realpath "${3:?provide the verified 1.0.0 package directory}")
root=$(mktemp -d)
trap 'rm -rf "$root"' EXIT
export HOME="$root" XDG_RUNTIME_DIR="$root" INVID_TEST_PROTECTED=1
unset GNOME_KEYRING_CONTROL DBUS_SESSION_BUS_ADDRESS
unshare --net bash -ec '
  ip link set lo up
  dbus-run-session -- bash -eu -s "$@"
' _ "$probe" "$control" "$package" <<'TEST'
head -c 32 /dev/urandom | base64 | gnome-keyring-daemon --unlock --components=secrets >/dev/null
node native/control/tests/session.mjs "$1" --native "$2"
node native/control/tests/session.mjs "$1" --legacy "$3"
TEST
