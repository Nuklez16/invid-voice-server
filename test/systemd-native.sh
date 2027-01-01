#!/bin/bash
# Boots a clean Debian root with a private network on a disposable machine.
set -euo pipefail
[[ ( $# == 3 || $# == 4 ) && $EUID == 0 ]]
root=$(realpath "$1")
[[ "$root" != / && ! "$root" -ef / && -f "$root/etc/debian_version" && ! -e "$root/opt/invid-voice" ]]
[[ ! -e "$root/etc/systemd/system/native-rehearsal.service" ]]
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$2" "$3" "$tmp"
bridge="$tmp/invid-voice-server-1.0.0-linux-x64.tar.gz"
printf 'ded7f775a901a2473b352cd34e23292e6a57454c1a5fdff595e116f7bbdc9596  %s\n' "$bridge" | sha256sum --check
install -d -m 755 "$tmp/probe"
install -m 644 "$(dirname "$0")/bridge-data.mjs" "$tmp/probe/data.mjs"
install -m 644 "$(dirname "$0")/windows-feed.py" "$tmp/feed.py"
if [[ $# == 4 ]]; then
  cp "$4" "$tmp/fixture.json"
  # Trust this fixture only in the installed bridge updater's disposable unit.
  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=updates.invid.au \
    -addext 'subjectAltName=DNS:updates.invid.au' -keyout "$tmp/server.key" -out "$tmp/server.pem" 2>/dev/null
fi
touch "$tmp/result"
cat > "$tmp/check.sh" <<'GUEST'
#!/bin/bash
set -euo pipefail
[[ $(systemd-detect-virt --container) == systemd-nspawn ]]
trap 'systemctl poweroff --no-block' EXIT
trap 'echo "Failed at guest line $LINENO" >>/result; journalctl -n 80 -u invid-voice -u invid-voice-update --no-pager >&2' ERR
work=$(mktemp -d)
cd "$work"
signed=no
if [[ -f /fixtures/fixture.json ]]; then
  signed=yes
  cp /fixtures/{server.pem,server.key} "$work"
  printf '127.0.0.1 updates.invid.au\n' >> /etc/hosts
  # Use the same family-neutral lookup as Node in this loopback-only guest.
  [[ $(getent ahosts updates.invid.au | awk '{print $1}' | sort -u) == 127.0.0.1 ]]
  python3 /fixtures/feed.py /fixtures/invid-voice-server-1.14.0-linux-x64.tar.gz /fixtures/fixture.json &
  for i in {1..100}; do
    [[ ! -f ready ]] || break
    sleep .1
  done
  test -f ready
else
  mkdir /run/candidate
  tar xzf /fixtures/invid-voice-server-1.14.0-linux-x64.tar.gz -C /run/candidate --strip-components=1
fi
prefix=/opt/invid-voice
data=/var/lib/invid-voice
service=invid-voice.service
updater=invid-voice-update.service
path=invid-voice-update.path
timer=invid-voice-update.timer
mkdir /run/bridge
(tar xzf /fixtures/invid-voice-server-1.0.0-linux-x64.tar.gz -C /run/bridge --strip-components=1 && bash /run/bridge/install.sh) >/run/bridge-install.log
install -m 755 "$prefix/node/bin/node" /run/fixture-node
if [[ $signed == yes ]]; then
  NODE_EXTRA_CA_CERTS=/fixtures/server.pem /run/fixture-node --input-type=module -e '
    const response = await fetch("https://updates.invid.au/", { redirect: "error", signal: AbortSignal.timeout(5000) });
    if (response.status !== 404) throw Error(`Unexpected fixture response ${response.status}`);
  '
  mkdir -p "/run/systemd/system/$updater.d"
  cat >"/run/systemd/system/$updater.d/fixture.conf" <<'UNIT'
[Service]
Environment=NODE_EXTRA_CA_CERTS=/fixtures/server.pem
UNIT
  systemctl daemon-reload
  systemctl stop "$path"
fi
check() {
  for i in {1..60}; do
    if curl -fsS http://127.0.0.1:9988/api/state 2>/dev/null | grep -Fq "\"version\":\"$1\""; then break; fi
    sleep .2
  done
  curl -fsS http://127.0.0.1:9988/api/state | grep -Fq "\"version\":\"$1\""
  [[ $(cat "$prefix/VERSION") == "$1" ]]
  systemctl is-active --quiet "$service"
  local pid binary
  pid=$(systemctl show -p MainPID --value "$service")
  binary=$(readlink "/proc/$pid/exe")
  if [[ $1 == 1.0.0 ]]; then
    [[ $binary == "$prefix/node/bin/node" ]]
  else
    [[ $binary == "$prefix/invid-voice" && $(cat /run/invid-voice/ready) == "$pid $1" ]]
  fi
}
snapshot() { runuser -u invid-voice -- /run/fixture-node /fixtures-probe/data.mjs "$@"; }
check 1.0.0
cp "$data/tls/self-signed.crt" /run/before.crt
systemctl stop "$service"
snapshot seed >/run/expected
systemctl start "$service"
check 1.0.0

if [[ $signed == yes ]]; then
  if systemctl start "$updater"; then exit 1; fi
  check 1.0.0
  [[ -f requested-feed && -f corrupt ]]
  /run/fixture-node -e 'const {message} = require(process.argv[1]); if (!message.includes("does not match the SHA-256")) throw Error(message)' "$data/update-status.json"
  echo 'NATIVE_TEST tampered package refused' >>/result
fi

# A real unit failure after startup, with the exact verified package left intact.
mkdir -p "/run/systemd/system/$service.d"
cat > /run/fail-native-start <<'FAULT'
#!/bin/bash
set -eu
[[ $(cat /opt/invid-voice/VERSION) == 1.14.0 ]] || exit 0
for i in {1..100}; do
  if [[ -s /run/invid-voice/ready ]]; then
    echo quarantine >/var/lib/invid-voice/failed-write
    exit 1
  fi
  sleep .1
done
exit 2
FAULT
cat >"/run/systemd/system/$service.d/fixture.conf" <<'UNIT'
[Service]
Restart=no
ExecStartPost=/bin/bash /run/fail-native-start
UNIT
systemctl daemon-reload
request() {
  runuser -u invid-voice -- /run/fixture-node -e 'require("node:fs").writeFileSync(process.argv[1], JSON.stringify({auto:true, install:Date.now()}))' "$data/update-request.json"
}
if [[ $signed == yes ]]; then
  touch retry
  request
  if systemctl start "$updater"; then exit 1; fi
  test -f valid
else
  if bash /run/candidate/install.sh; then exit 1; fi
fi
check 1.0.0
[[ ! -e $data/failed-write ]]
grep -qx quarantine /var/lib/invid-voice-before-upgrade.*/failed-data/failed-write
cmp /run/before.crt "$data/tls/self-signed.crt"
snapshot | cmp - /run/expected
echo 'NATIVE_TEST systemd startup failure restored the bridge' >>/result

rm "/run/systemd/system/$service.d/fixture.conf"
systemctl daemon-reload
systemctl reset-failed
if [[ $signed == yes ]]; then
  systemctl start "$path"
  request
  # The path unit runs asynchronously. Check the final updater status before checking readiness.
  for i in {1..240}; do
    if grep -Eq '"state"[[:space:]]*:[[:space:]]*"done"' "$data/update-status.json"; then break; fi
    sleep .25
  done
  /run/fixture-node -e 'const {state, target} = require(process.argv[1]); if (state !== "done" || target !== "1.14.0") throw Error(`${state} ${target}`)' "$data/update-status.json"
  check 1.14.0
else
  bash /run/candidate/install.sh
  check 1.14.0
fi
[[ ! -e $prefix/node && ! -e $prefix/app && ! -e $prefix.old && ! -e $prefix.new ]]
for unit in "$timer" "$path"; do
  systemctl is-enabled --quiet "$unit"
  systemctl is-active --quiet "$unit"
done
[[ $(systemctl show "$service" -p KillMode --value) == mixed ]]
systemctl restart "$service"
check 1.14.0
cmp /run/before.crt "$data/tls/self-signed.crt"
snapshot | cmp - /run/expected
backups=(/var/lib/invid-voice-before-upgrade.*)
[[ ${#backups[@]} == 2 ]]
for backup in "${backups[@]}"; do
  [[ $(stat -c '%a' "$backup") == 700 ]]
  cmp /run/before.crt "$backup/data/tls/self-signed.crt"
  /run/fixture-node /fixtures-probe/data.mjs backup "$backup" | cmp - /run/expected
done
runuser -u invid-voice -- "$prefix/invid-voice" upgrade data "$data"
echo 'NATIVE_TEST complete' >>/result
GUEST
cat > "$tmp/native-rehearsal.service" <<'UNIT'
[Unit]
Description=Invid native upgrade rehearsal
After=multi-user.target
[Service]
Type=oneshot
StandardOutput=journal+console
StandardError=journal+console
TimeoutStartSec=360
ExecStart=/bin/bash /fixtures/check.sh
UNIT
status=0
timeout 420 systemd-nspawn -D "$root" --volatile=overlay --private-network --register=no --settings=no \
  --resolv-conf=off --console=pipe --machine="invid-native-$$" --bind-ro="$tmp:/fixtures" --bind-ro="$tmp/probe:/fixtures-probe" \
  --bind="$tmp/result:/result" --bind-ro="$tmp/native-rehearsal.service:/etc/systemd/system/native-rehearsal.service" --boot \
  systemd.unit=multi-user.target systemd.wants=native-rehearsal.service || status=$?
cat "$tmp/result"
[[ $status == 0 ]]
grep -qx 'NATIVE_TEST complete' "$tmp/result"
