#!/bin/bash
# Run only in a disposable Debian build environment with trusted local archives.
# A private PID, mount and network namespace isolates the real packaged servers.
set -euo pipefail
if [[ ${1:-} != --isolated ]]; then
  exec unshare --pid --fork --mount-proc --mount --net --propagation private \
    bash "$0" --isolated "$(realpath "$1")" "$(realpath "$2")"
fi
[[ $$ == 1 && $# == 3 ]]
ip link set lo up
for dir in /opt /var/lib /run /etc/systemd/system /etc/sysctl.d /usr/local/bin; do
  mount -t tmpfs tmpfs "$dir"
done
mkdir /opt/{invid-voice,bridge,mocks}
tar xzf "$2" -C /opt/invid-voice --strip-components=1
# Preserve the archive modes so a restrictive runner umask cannot hide a regression.
tar xzpf "$3" -C /opt/bridge --strip-components=1
if [[ -n $(find /opt/bridge -perm /022 -print -quit) ]]; then
  echo 'The candidate contains group or world writable paths' >&2
  exit 1
fi
cd /opt
[[ $(cat invid-voice/VERSION) == 0.5.4 && $(cat bridge/VERSION) == 1.0.0 ]]
export PATH=/opt/mocks:/usr/bin:/bin
for cmd in useradd sysctl; do ln -s /bin/false mocks/$cmd; done
# Service management is simulated. The server, relay and installer are real.
cat >mocks/id <<'MOCK'
#!/bin/sh
if [ "$1" = invid-voice ]; then exit 0; fi
exec /usr/bin/id "$@"
MOCK
cat >mocks/runuser <<'MOCK'
#!/bin/sh
shift 3
exec setpriv --reuid=nobody --regid=nogroup --clear-groups "$@"
MOCK
cat >mocks/systemctl <<'MOCK'
#!/bin/bash
set -eu
case "$1" in
  start)
    [[ $2 == invid-voice ]] || exit 0
    install -d -o nobody -g nogroup -m 0750 /run/invid-voice
    export INVID_VOICE_DATA=/var/lib/invid-voice RUNTIME_DIRECTORY=/run/invid-voice INVID_VOICE_RUN=service
    runuser -u invid-voice -- /opt/invid-voice/invid-voice </dev/null >/dev/null 2>&1 9>&- &
    echo $! >/run/pid
    for i in {1..120}; do
      kill -0 "$!" || exit 1
      if curl -fsS http://127.0.0.1:9988/ >/dev/null 2>&1; then
        if [[ -f /run/fail && $(cat /opt/invid-voice/VERSION) == 1.0.0 ]]; then
          runuser -u invid-voice -- /opt/invid-voice/node/bin/node -e '
            const db = new (require("node:sqlite").DatabaseSync)(process.env.INVID_VOICE_DATA + "/voice.db");
            db.exec("CREATE TABLE failed_upgrade_write (id INTEGER)");
            db.close();'
          echo after >"$INVID_VOICE_DATA/after"
          if [[ -e /run/interrupt ]]; then
            # Only the installer in our private PID namespace. Its EXIT handler
            # cannot run, and the candidate has already written to SQLite.
            [[ $PPID -gt 1 && $(cat /proc/"$PPID"/comm) == bash ]] || exit 1
            kill -KILL "$PPID"
          fi
          exit 1
        fi
        exit 0
      fi
      sleep .1
    done
    exit 1 ;;
  stop)
    pid=$(cat /run/pid)
    kill "$pid"
    for i in {1..120}; do
      if ! kill -0 "$pid" 2>/dev/null || grep -q '^State:.*Z' /proc/"$pid"/status; then
        rm -f /run/invid-voice/ready
        exit 0
      fi
      sleep .1
    done
    exit 1 ;;
  is-active) kill -0 "$(cat /run/pid)" ;;
  show) cat /run/pid ;;
  daemon-reload|enable) ;;
  *) exit 1 ;;
esac
MOCK
chmod +x mocks/{systemctl,id,runuser}
data=/var/lib/invid-voice
install -d -o nobody -g nogroup -m 0750 "$data"
cp invid-voice/*.service /etc/systemd/system/
systemctl start invid-voice
cp "$data/tls/self-signed.crt" /run/original.crt
echo before >"$data/before"
touch /run/fail /run/interrupt
status=0
bash bridge/install.sh >/run/install.log 2>&1 || status=$?
[[ $status == 137 && -d invid-voice.old && -f $data/after ]]
systemctl stop invid-voice
# A blind retry must preserve the recovery copy and post-start writes.
if bash bridge/install.sh >/run/retry.log 2>&1; then exit 1; fi
grep -q 'needs recovery' /run/retry.log
snapshots=(/var/lib/invid-voice-before-upgrade.*)
[[ ${#snapshots[@]} == 1 ]]
snapshot=${snapshots[0]}
[[ $(stat -c %a "$snapshot") == 700 && $(cat invid-voice.old/VERSION) == 0.5.4 ]]
cmp "$snapshot/data/tls/self-signed.crt" /run/original.crt
# Rehearse operator recovery with the service stopped. Retain both trees.
mv invid-voice interrupted-program
mv invid-voice.old invid-voice
mv "$data" "$snapshot/interrupted-data"
cp -a "$snapshot/data" "$data"
for unit in invid-voice.service invid-voice-update.{service,path,timer}; do
  if [[ -f $snapshot/$unit ]]; then
    install -m 0644 "$snapshot/$unit" "/etc/systemd/system/$unit"
  else
    rm -f "/etc/systemd/system/$unit"
  fi
done
systemctl daemon-reload
systemctl start invid-voice
grep -qx after "$snapshot/interrupted-data/after"
[[ ! -e $data/after ]]
cmp "$data/tls/self-signed.crt" /run/original.crt
rm /run/interrupt
if bash bridge/install.sh; then exit 1; fi
[[ $(cat invid-voice/VERSION) == 0.5.4 && ! -e $data/after ]]
cmp invid-voice/invid-voice.service /etc/systemd/system/invid-voice.service
cmp "$data/tls/self-signed.crt" /run/original.crt
grep -qx after /var/lib/invid-voice-before-*/failed-data/after
systemctl is-active invid-voice
rm /run/fail
bash bridge/install.sh
[[ $(cat invid-voice/VERSION) == 1.0.0 && ! -e invid-voice.old ]]
systemctl stop invid-voice
cmp "$data/tls/self-signed.crt" /run/original.crt
grep -qx before "$data/before"
invid-voice/node/bin/node invid-voice/app/src/upgrade.ts data "$data"
invid-voice/node/bin/node - "$data/voice.db" "$snapshot/interrupted-data/voice.db" /var/lib/invid-voice-before-*/failed-data/voice.db <<'CHECK'
const { DatabaseSync } = require("node:sqlite");
const assert = require("node:assert/strict");
const [restored, interrupted, failed] = process.argv.slice(2).map(path => new DatabaseSync(path, {readOnly:true}));
const identity = db => db.prepare("SELECT value FROM settings WHERE key='serverId'").get().value;
assert.equal(identity(restored), identity(failed));
const changed = db => db.prepare("SELECT name FROM sqlite_schema WHERE name='failed_upgrade_write'").get();
assert.equal(identity(restored), identity(interrupted));
assert(changed(interrupted));
assert(changed(failed));
assert(!changed(restored));
CHECK
echo "Upgrade and rollback passed"
