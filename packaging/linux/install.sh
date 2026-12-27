#!/bin/sh
# Installs or updates Invid Voice Server on Debian 12 or 13 (x64).
# Run from the unpacked package:  sudo ./install.sh
set -eu

PREFIX=/opt/invid-voice
DATA=/var/lib/invid-voice
SERVICE=invid-voice
here="$(cd "$(dirname "$0")" && pwd)"

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this as root: sudo ./install.sh" >&2
  exit 1
fi
if [ "$(uname -m)" != "x86_64" ]; then
  echo "This package is for x64 machines; this one is $(uname -m)." >&2
  exit 1
fi
if ! command -v systemctl >/dev/null 2>&1; then
  echo "systemd is needed to run the server as a service." >&2
  exit 1
fi

# The parent directories of these paths are administrator controlled.
# Never delete an earlier interrupted transaction or follow a linked root.
exec 9>/run/invid-voice-install.lock
flock -n 9 || { echo "Another installation is running." >&2; exit 1; }
for path in "$PREFIX" "$DATA" "$PREFIX.old" "$PREFIX.new"; do
  [ ! -L "$path" ] || { echo "Refusing linked path: $path" >&2; exit 1; }
done
if [ -e "$PREFIX.old" ] || [ -e "$PREFIX.new" ]; then
  echo "An earlier installation needs recovery. Check $PREFIX.old and $PREFIX.new first." >&2
  exit 1
fi

updating=no
version=$(cat "$here/VERSION")
if [ -e "$PREFIX" ]; then
  # 1.0.0 kept its program in app/; the native server is one program and its panel.
  { [ -d "$PREFIX/app" ] || [ -d "$PREFIX/panel" ]; } && [ -f "$PREFIX/VERSION" ] && [ -f "$DATA/voice.db" ] || {
    echo "Incomplete installation. Restore its data and program files before updating." >&2
    exit 1
  }
  updating=yes
  "$here/invid-voice" upgrade version "$version" "$(cat "$PREFIX/VERSION")"
else
  "$here/invid-voice" upgrade version "$version"
fi
if ! id "$SERVICE" >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin "$SERVICE"
fi

stopped=no
started=no
snapshot=
units="invid-voice.service invid-voice-update.service invid-voice-update.timer invid-voice-update.path"
recover() {
  result=$?
  trap - EXIT HUP INT TERM
  if [ "$started" = yes ]; then
    systemctl stop "$SERVICE" || { echo "Stop failed. Recovery snapshot: $snapshot" >&2; exit 1; }
  fi
  if [ -d "$PREFIX.old" ]; then
    if [ -d "$PREFIX" ]; then mv "$PREFIX" "$PREFIX.new"; fi
    mv "$PREFIX.old" "$PREFIX"
    for unit in $units; do
      if [ -f "$snapshot/$unit" ]; then
        install -m 0644 "$snapshot/$unit" "/etc/systemd/system/$unit"
      else
        rm -f "/etc/systemd/system/$unit"
      fi
    done
    systemctl daemon-reload
  fi
  if [ "$updating" = no ] && [ -d "$PREFIX" ] && [ ! -e "$PREFIX.new" ]; then
    mv "$PREFIX" "$PREFIX.new"
    rm -f /usr/local/bin/invid-voice
    for unit in $units; do rm -f "/etc/systemd/system/$unit"; done
    systemctl daemon-reload
  fi
  if [ "$started" = yes ] && [ -n "$snapshot" ]; then
    # Retain any writes made after startup, even on failed health checks.
    mv "$DATA" "$snapshot/failed-data"
    cp -a "$snapshot/data" "$DATA"
    echo "Review any post-upgrade writes in $snapshot/failed-data before reconciling." >&2
  fi
  if [ "$stopped" = yes ]; then systemctl start "$SERVICE"; fi
  rm -rf "$PREFIX.new"
  exit "$result"
}
trap recover EXIT
trap 'exit 1' HUP INT TERM

install -d -m 0755 "$PREFIX.new"
cp -R "$here/panel" "$here/invid-voice" "$here/uninstall.sh" "$here/VERSION" "$PREFIX.new/"
chmod 0755 "$PREFIX.new/invid-voice" "$PREFIX.new/uninstall.sh"
[ "$("$PREFIX.new/invid-voice" --version)" = "$version" ]

if [ "$updating" = yes ]; then
  systemctl stop "$SERVICE"
  stopped=yes
fi
if [ -d "$DATA" ] && [ -n "$(ls -A "$DATA")" ]; then
  # Run SQLite validation as the service user, never as root.
  runuser -u "$SERVICE" -- "$PREFIX.new/invid-voice" upgrade data "$DATA"
  snapshot=$(mktemp -d /var/lib/invid-voice-before-upgrade.XXXXXXXX)
  chmod 0700 "$snapshot"
  cp -a --reflink=auto "$DATA" "$snapshot/data"
  diff --no-dereference -qr "$DATA" "$snapshot/data"
  for unit in $units; do
    if [ -f "/etc/systemd/system/$unit" ]; then cp "/etc/systemd/system/$unit" "$snapshot/$unit"; fi
  done
  echo "Pre-upgrade backup: $snapshot"
else
  [ "$updating" = no ] || exit 1
  install -d -m 0750 -o "$SERVICE" -g "$SERVICE" "$DATA"
fi

if [ "$updating" = yes ]; then mv "$PREFIX" "$PREFIX.old"; fi
mv "$PREFIX.new" "$PREFIX"
ln -sfn "$PREFIX/invid-voice" /usr/local/bin/invid-voice

install -m 0644 "$here/invid-voice.service" "/etc/systemd/system/$SERVICE.service"
# Updates: a timer and the panel's requests start a root check that installs
# newer signed versions (invid-voice update run).
for unit in invid-voice-update.service invid-voice-update.timer invid-voice-update.path; do
  install -m 0644 "$here/$unit" "/etc/systemd/system/$unit"
done

systemctl daemon-reload
systemctl enable -q "$SERVICE"
started=yes
systemctl start "$SERVICE"
# The listener and panel must have started. The relay must be ready unless
# voice was explicitly disabled. Reject readiness from an earlier process.
attempt=0
while :; do
  pid=$(systemctl show -p MainPID --value "$SERVICE")
  if [ "$pid" != 0 ] && systemctl is-active --quiet "$SERVICE" &&
     [ "$(runuser -u "$SERVICE" -- head -c 100 /run/invid-voice/ready 2>/dev/null || true)" = "$pid $version" ]; then
    break
  fi
  attempt=$((attempt+1))
  [ "$attempt" -lt 30 ] || { echo "Server health check failed." >&2; exit 1; }
  sleep 1
done
# The timer and the request watcher; the update unit itself is left alone,
# as this may be running inside it.
systemctl enable -q invid-voice-update.timer invid-voice-update.path
systemctl start invid-voice-update.timer invid-voice-update.path

trap - EXIT HUP INT TERM
if [ "$updating" = yes ]; then rm -rf "$PREFIX.old"; fi

# Voice is many small UDP packets; the default receive buffer drops them under load.
cat > /etc/sysctl.d/60-invid-voice.conf <<SYSCTL
net.core.rmem_max = 5000000
net.core.wmem_max = 5000000
SYSCTL
sysctl -q --system >/dev/null 2>&1 || true

echo
echo "Invid Voice Server $(cat "$PREFIX/VERSION") is running."
if [ "$updating" = no ]; then
  # The server writes the setup code on first start; give it a moment.
  sleep 2
  # Kept data can have the panel somewhere else than a new server does.
  panel=$(runuser -u "$SERVICE" -- env INVID_VOICE_DATA="$DATA" "$PREFIX/invid-voice" panel-url 2>/dev/null || true)
  [ -n "$panel" ] || panel=http://127.0.0.1:9988
  at=${panel#*://}
  case "$panel" in http://*) reach="  (this machine only)" ;; *) reach= ;; esac
  echo
  echo "  Setup code:  $(runuser -u "$SERVICE" -- env INVID_VOICE_DATA="$DATA" "$PREFIX/invid-voice" setup-code 2>/dev/null || echo "see: journalctl -u $SERVICE")"
  echo "  Web panel:   $panel$reach"
  echo
  echo "From your own computer, reach the panel through SSH:"
  echo "  ssh -L ${at##*:}:$at $(hostname -f 2>/dev/null || hostname)"
  echo "then open ${panel%%://*}://127.0.0.1:${at##*:} and finish setup with the code above."
  echo
  echo "Open these ports in your firewall:"
  echo "  9987/tcp  the app connects here"
  echo "  9987/udp  QUIC for control, text, voice and screen sharing"
fi
echo
echo "Logs: journalctl -u $SERVICE -f"
