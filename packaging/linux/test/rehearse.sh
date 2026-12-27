#!/bin/sh
# Rehearses the Linux installer with a built package, in a private root
# (bubblewrap): fresh install, reinstall, uninstall, upgrade from a 1.0.0
# server's data, a refused upgrade from an older server, and going back when
# the new server does not start. Needs root and bubblewrap; changes nothing
# on this machine. Node 24 makes the 1.0.0 data. systemd is replaced by a stand-in (./systemctl), so the
# real units, their sandboxing and the update timer are not exercised here.
#   packaging/linux/test/rehearse.sh dist/invid-voice-server-<version>-linux-x64.tar.gz
set -eu
package=$(readlink -f "${1:?usage: rehearse.sh <package.tar.gz>}")
here=$(cd "$(dirname "$0")" && pwd)
repo=$(cd "$here/../../.." && pwd)
[ "$(id -u)" -eq 0 ] || { echo "Run this as root." >&2; exit 1; }
if [ "${INSIDE:-}" != yes ]; then
  # A copy of /etc to write accounts and units into (older bubblewrap has no
  # overlays); everything else that is written is a tmpfs.
  etc=$(mktemp -d "${TMPDIR:-/var/tmp}/invid-rehearse.XXXXXX")
  trap 'rm -rf "$etc"' EXIT
  cp -a /etc/. "$etc"
  # Hosted runner home directories can be private. Give the service account
  # read-only fixture imports outside the checkout, without changing its permissions.
  bwrap --unshare-pid --unshare-net --unshare-ipc --die-with-parent \
    --ro-bind / / --bind "$etc" /etc \
    --tmpfs /opt --tmpfs /var/lib --tmpfs /run --tmpfs /usr/local/bin --tmpfs /tmp --tmpfs /root \
    --proc /proc --dev /dev --ro-bind "$(readlink -f "$(command -v node)")" /opt/node \
    --dir /opt/fixture --ro-bind "$repo/src" /opt/fixture/src \
    --ro-bind "$repo/package.json" /opt/fixture/package.json \
    --ro-bind "$repo/node_modules" /opt/fixture/node_modules \
    --setenv INSIDE yes --setenv PATH "$here:/usr/sbin:/usr/bin:/sbin:/bin" \
    /bin/sh "$here/rehearse.sh" "$package"
  exit
fi

fail() { echo "FAILED: $*" >&2; [ ! -f /run/fake-systemd/journal ] || tail -5 /run/fake-systemd/journal >&2; exit 1; }
unpack() { rm -rf "/tmp/$1"; mkdir "/tmp/$1"; tar -xzf "$package" -C "/tmp/$1" --no-same-owner; echo "/tmp/$1"/*; }
# Ubuntu 22.04 curl cannot negotiate the required hybrid group. Use the
# existing Node 24 fixture client and pin the isolated installation's leaf.
server_info() {
  /opt/node -e '
    const ca = require("node:fs").readFileSync("/var/lib/invid-voice/tls/self-signed.crt");
    const expected = new (require("node:crypto").X509Certificate)(ca);
    require("node:https").get("https://127.0.0.1:9987/api/info", {
      ca, minVersion: "TLSv1.3", ecdhCurve: "X25519MLKEM768",
      signal: AbortSignal.timeout(5000),
      checkServerIdentity: (_, cert) => cert.raw.equals(expected.raw)
        ? undefined : new Error("Unexpected server certificate"),
    }, response => {
      if (response.statusCode !== 200) throw Error("Discovery failed: " + response.statusCode);
      response.pipe(process.stdout);
    });
  '
}
server_id() { server_info | sed -n 's/.*"serverId":"\([^"]*\)".*/\1/p'; }
panel() { curl -fsS --max-time 5 http://127.0.0.1:9988/api/state; }

folder=$(unpack fresh)
version=$(cat "$folder/VERSION")

echo "== fresh install"
"$folder/install.sh" > /tmp/out 2>&1 || { cat /tmp/out; fail "the fresh install"; }
grep -q "Setup code:  [A-Za-z0-9_-]\{12\}$" /tmp/out || { cat /tmp/out; fail "no setup code was shown"; }
grep -q "Web panel:   http://127.0.0.1:9988  (this machine only)$" /tmp/out || { cat /tmp/out; fail "the panel's address was not shown"; }
[ "$(stat -c '%U' /var/lib/invid-voice/panel.json)" = invid-voice ] || fail "the server did not write the panel's address"
[ "$(cat /opt/invid-voice/VERSION)" = "$version" ] || fail "the installed version"
[ "$(ls /opt/invid-voice | LC_ALL=C sort | tr '\n' ' ')" = "VERSION invid-voice panel uninstall.sh " ] || fail "unexpected program files: $(ls /opt/invid-voice)"
[ "$(/usr/local/bin/invid-voice --version)" = "$version" ] || fail "the command on the path"
[ "$(stat -c '%U %a' /var/lib/invid-voice)" = "invid-voice 750" ] || fail "the data folder's owner"
[ "$(stat -c '%U %a' /var/lib/invid-voice/tls/self-signed.key)" = "invid-voice 600" ] || fail "the private key's mode"
first=$(server_id); [ -n "$first" ] || fail "the server does not answer"
panel | grep -q '"setup":true' || fail "the panel does not answer: $(panel)"
[ -f /run/fake-systemd/enabled-invid-voice ] && [ -f /run/fake-systemd/enabled-invid-voice-update.timer ] || fail "units not enabled"
cert=$(sha256sum < /var/lib/invid-voice/tls/self-signed.crt)

echo "== install again over it"
"$folder/install.sh" > /tmp/out 2>&1 || { cat /tmp/out; fail "the reinstall"; }
grep -q "^Pre-upgrade backup: /var/lib/invid-voice-before-upgrade\." /tmp/out || fail "no backup was made"
[ "$(server_id)" = "$first" ] || fail "the server ID changed"
[ "$(sha256sum < /var/lib/invid-voice/tls/self-signed.crt)" = "$cert" ] || fail "the certificate changed"
[ ! -e /opt/invid-voice.old ] && [ ! -e /opt/invid-voice.new ] || fail "installer leftovers"
backup=$(sed -n 's/^Pre-upgrade backup: //p' /tmp/out)
[ "$(stat -c '%a' "$backup")" = 700 ] || fail "the backup is not private"

echo "== a new server that does not start is undone"
broken=$(unpack broken)
printf '#!/bin/sh\ncase "${1:-}" in --version) echo %s ;; upgrade) exit 0 ;; *) echo "cannot start" >&2; exit 1 ;; esac\n' "$version" > "$broken/invid-voice"
if "$broken/install.sh" > /tmp/out 2>&1; then cat /tmp/out; fail "a server that never became ready was accepted"; fi
grep -q "Server health check failed." /tmp/out || { cat /tmp/out; fail "the wrong refusal"; }
[ "$(server_id)" = "$first" ] || fail "the previous server is not running again"
cmp -s /opt/invid-voice/invid-voice "$folder/invid-voice" || fail "the previous program was not put back"
[ "$(sha256sum < /var/lib/invid-voice/tls/self-signed.crt)" = "$cert" ] || fail "the certificate changed in the rollback"
[ ! -e /opt/invid-voice.old ] && [ ! -e /opt/invid-voice.new ] || fail "rollback leftovers"

echo "== uninstall"
/opt/invid-voice/uninstall.sh > /tmp/out 2>&1 || { cat /tmp/out; fail "the uninstall"; }
[ ! -e /opt/invid-voice ] && [ ! -e /usr/local/bin/invid-voice ] && [ ! -e /etc/systemd/system/invid-voice.service ] || fail "program files remain"
[ -f /var/lib/invid-voice/voice.db ] || fail "the data was removed without --purge"
[ -z "$(server_id 2>/dev/null)" ] || fail "the server still runs after uninstall"
"$folder/uninstall.sh" --purge > /dev/null 2>&1
[ ! -e /var/lib/invid-voice ] || fail "--purge left the data"
rm -rf /var/lib/invid-voice-before-upgrade.*

echo "== upgrade from a 1.0.0 server's data"
useradd --system --home-dir /var/lib/invid-voice --shell /usr/sbin/nologin invid-voice
install -d -m 0750 -o invid-voice -g invid-voice /var/lib/invid-voice
# What 1.0.0 leaves: its own store's database and certificate, and a program folder with app/.
cd /opt/fixture
runuser -u invid-voice -- env HOME=/tmp /opt/node --input-type=module -e '
  import { mkdirSync, writeFileSync } from "node:fs";
  const { Store } = await import("./src/store.ts");
  const { makeSelfSigned } = await import("./src/tls.ts");
  const data = "/var/lib/invid-voice";
  const store = new Store(data + "/voice.db");
  store.createChannel({ name: "Kept from 1.0.0", type: "text" });
  store.setSetting("serverName", "Bridge server");
  console.log(store.setting("serverId"));
  store.close();
  mkdirSync(data + "/tls", { mode: 0o700 });
  const pair = await makeSelfSigned([]);
  writeFileSync(data + "/tls/self-signed.crt", pair.cert, { mode: 0o644 });
  writeFileSync(data + "/tls/self-signed.key", pair.key, { mode: 0o600 });
' > /tmp/old-id || fail "making the 1.0.0 data"
old=$(cat /tmp/old-id)
cert=$(sha256sum < /var/lib/invid-voice/tls/self-signed.crt)
mkdir -p /opt/invid-voice/app /opt/invid-voice/node
echo 0.5.4 > /opt/invid-voice/VERSION
if "$folder/install.sh" > /tmp/out 2>&1; then fail "an upgrade from 0.5.4 was accepted"; fi
grep -q "Install Invid Voice Server 1.0.0 before upgrading to the native server." /tmp/out || { cat /tmp/out; fail "the wrong refusal for 0.5.4"; }
[ -d /opt/invid-voice/app ] && [ ! -e /etc/systemd/system/invid-voice.service ] || fail "a refused upgrade changed the machine"
echo 1.0.0 > /opt/invid-voice/VERSION
"$folder/install.sh" > /tmp/out 2>&1 || { cat /tmp/out; fail "the upgrade from 1.0.0"; }
grep -q "Setup code:" /tmp/out && fail "an upgrade showed a setup code"
[ "$(server_id)" = "$old" ] || fail "the server ID changed: $(server_id) is not $old"
[ "$(sha256sum < /var/lib/invid-voice/tls/self-signed.crt)" = "$cert" ] || fail "the certificate changed"
[ ! -e /opt/invid-voice/app ] && [ ! -e /opt/invid-voice/node ] || fail "the 1.0.0 program remains"
server_info | grep -q '"name":"Bridge server"' || fail "the server's name was lost"
kept=$(/opt/node -e 'const { DatabaseSync } = require("node:sqlite"); const db = new DatabaseSync("/var/lib/invid-voice/voice.db", { readOnly: true }); console.log(db.prepare("SELECT count(*) AS n FROM channels WHERE name=?").get("Kept from 1.0.0").n)' 2>/dev/null)
[ "$kept" = 1 ] || fail "a channel was lost"
systemctl stop invid-voice
echo "The Linux installer installed, reinstalled, went back, uninstalled and upgraded 1.0.0 data ($version)"
