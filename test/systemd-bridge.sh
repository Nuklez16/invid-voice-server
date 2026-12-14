#!/bin/bash
# Boot a disposable debootstrap tree. Requires root and systemd-nspawn.
# Inputs are a clean Debian root, verified legacy archive, new archive and signed feed.
set -euo pipefail
[[ $# == 4 && $EUID == 0 ]]
root=$(realpath "$1")
[[ "$root" != / && -f "$root/etc/debian_version" && ! -e "$root/opt/invid-voice" ]]
[[ ! "$root" -ef / && ! -e "$root/etc/systemd/system/bridge-test.service" ]]
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$2" "$tmp/legacy.tar.gz"
echo "9594d3a48f4a118d281ad2961de706bf85679c08419c29b7d6e7becb8c13cfd3  $tmp/legacy.tar.gz" | sha256sum -c -
touch "$tmp/result"
mkdir "$tmp/probe"
cp "$(dirname "$0")/bridge-data.mjs" "$tmp/probe/data.mjs"
chmod 755 "$tmp/probe"
chmod 644 "$tmp/probe/data.mjs"

cp "$3" "$tmp/bridge.tar.gz"
cp "$4" "$tmp/feed.json"
cat >"$tmp/update.mjs" <<'JS'
import { readFileSync } from 'node:fs';
import { runUpdate, readFeed, FEED_URL } from '/opt/invid-voice/app/src/updater.ts';
const feed = readFileSync('/fixtures/feed.json', 'utf8');
const pkg = readFeed(feed).packages['linux-x64'];
if (readFeed(feed).version !== '1.0.0' || !FEED_URL.endsWith('/latest.json')) throw Error('Unexpected upgrade');
const fetchImpl = async url => {
  if (url.startsWith(FEED_URL + '?t=')) return new Response(feed);
  if (url !== pkg.url) throw Error('Unexpected URL');
  const bytes = readFileSync('/fixtures/bridge.tar.gz');
  if (process.argv[2] === 'tamper') bytes[10] ^= 1;
  return new Response(bytes);
};
process.exitCode = await runUpdate({ dataDir:'/var/lib/invid-voice', force:true, fetchImpl });
JS
cat >"$tmp/check.sh" <<'GUEST'
#!/bin/bash
set -euo pipefail
[[ $(systemd-detect-virt --container) == systemd-nspawn ]]
trap 'systemctl poweroff --no-block' EXIT
trap 'echo "Failed at guest line $LINENO" >>/result' ERR
mkdir /run/legacy
tar xzf /fixtures/legacy.tar.gz -C /run/legacy --strip-components=1
bash /run/legacy/install.sh >/dev/null
service=invid-voice
prefix=/opt/invid-voice
data=/var/lib/invid-voice
check() {
  for i in {1..60}; do
    if curl -fsS http://127.0.0.1:9988/api/state 2>/dev/null | grep -Fq "\"version\":\"$1\""; then break; fi
    sleep .2
  done
  curl -fsS http://127.0.0.1:9988/api/state | grep -Fq "\"version\":\"$1\""
  [[ $(cat "$prefix/VERSION") == "$1" ]]
  systemctl is-active --quiet "$service"
  if [[ $1 == 1.0.0 ]]; then
    local pid
    pid=$(systemctl show -p MainPID --value "$service")
    for i in {1..60}; do
      for child in $(cat "/proc/$pid/task/$pid/children"); do
        if [[ $(readlink "/proc/$child/exe") == "$prefix/app/bin/invid-relay" ]]; then return 0; fi
      done
      sleep .2
    done
    return 1
  fi
}
check 0.5.4
cp "$data/tls/self-signed.crt" /run/before.crt
snapshot() { runuser -u invid-voice -- "$prefix/node/bin/node" /fixtures-probe/data.mjs "$@"; }
systemctl stop "$service"
snapshot seed >/run/expected
systemctl start "$service"
check 0.5.4
update() { "$prefix/node/bin/node" /fixtures/update.mjs "$@"; }
if update tamper; then exit 1; fi
check 0.5.4
grep -Fq 'does not match the SHA-256' "$data/update-status.json"
echo 'BRIDGE_TEST tamper rejected' >>/result
# Inject a failure only on the candidate. Keep the packaged service intact.
mkdir -p /run/systemd/system/invid-voice.service.d
cat >/run/systemd/system/invid-voice.service.d/fixture.conf <<'UNIT'
[Service]
Restart=no
ExecStartPost=/bin/sh -c 'if grep -qx 1.0.0 /opt/invid-voice/VERSION; then echo recovery > /var/lib/invid-voice/failed-write; exit 1; fi'
UNIT
systemctl daemon-reload
if update; then exit 1; fi
check 0.5.4
grep -qx recovery /var/lib/invid-voice-before-*/failed-data/failed-write
test ! -e "$data/failed-write"
cmp /run/before.crt "$data/tls/self-signed.crt"
snapshot | cmp - /run/expected
echo 'BRIDGE_TEST rollback succeeded' >>/result
rm /run/systemd/system/invid-voice.service.d/fixture.conf
systemctl daemon-reload
systemctl reset-failed
update
check 1.0.0
[[ $(systemctl show "$service" -p KillMode --value) == mixed ]]
cmp /run/before.crt "$data/tls/self-signed.crt"
snapshot | cmp - /run/expected
systemctl is-active --quiet invid-voice-update.timer
systemctl is-active --quiet invid-voice-update.path
systemctl restart "$service"
check 1.0.0
[[ $(systemctl show "$service" -p KillMode --value) == mixed ]]
snapshot | cmp - /run/expected
systemctl stop "$service"
backups=(/var/lib/invid-voice-before-upgrade.*)
[[ ${#backups[@]} == 2 ]]
for backup in "${backups[@]}"; do
  cmp /run/before.crt "$backup/data/tls/self-signed.crt"
  "$prefix/node/bin/node" /fixtures-probe/data.mjs backup "$backup" | cmp - /run/expected
done
echo 'BRIDGE_TEST both backup digests matched' >>/result
runuser -u invid-voice -- "$prefix/node/bin/node" "$prefix/app/src/upgrade.ts" data "$data"
echo 'BRIDGE_TEST complete' >>/result
GUEST
cat >"$tmp/bridge-test.service" <<'UNIT'
[Unit]
Description=Invid isolated upgrade test
After=multi-user.target
[Service]
Type=oneshot
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=180
ExecStart=/bin/bash /fixtures/check.sh
UNIT
timeout 240 systemd-nspawn -D "$root" --volatile=overlay --private-network --register=no --settings=no \
  --resolv-conf=off --console=pipe --machine="invid-test-$$" --bind-ro="$tmp:/fixtures" --bind-ro="$tmp/probe:/fixtures-probe" --bind="$tmp/result:/result" \
  --bind-ro="$tmp/bridge-test.service:/etc/systemd/system/bridge-test.service" --boot \
  systemd.unit=multi-user.target systemd.wants=bridge-test.service
cat "$tmp/result"
grep -qx 'BRIDGE_TEST complete' "$tmp/result"
