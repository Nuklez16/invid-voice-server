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

updating=no
if systemctl list-unit-files "$SERVICE.service" >/dev/null 2>&1 && [ -d "$PREFIX/app" ]; then
  updating=yes
  systemctl stop "$SERVICE" || true
fi

if ! id "$SERVICE" >/dev/null 2>&1; then
  useradd --system --home-dir "$DATA" --shell /usr/sbin/nologin "$SERVICE"
fi
install -d -m 0750 -o "$SERVICE" -g "$SERVICE" "$DATA"

# The program files are replaced whole; everything worth keeping is in $DATA.
rm -rf "$PREFIX.new"
install -d -m 0755 "$PREFIX.new"
cp -R "$here/app" "$here/node" "$here/invid-voice" "$here/uninstall.sh" "$here/VERSION" "$PREFIX.new/"
chmod 0755 "$PREFIX.new/invid-voice" "$PREFIX.new/uninstall.sh" "$PREFIX.new/node/bin/node" "$PREFIX.new/app/bin/livekit-server"
rm -rf "$PREFIX.old"
[ -d "$PREFIX" ] && mv "$PREFIX" "$PREFIX.old"
mv "$PREFIX.new" "$PREFIX"
rm -rf "$PREFIX.old"
ln -sf "$PREFIX/invid-voice" /usr/local/bin/invid-voice

install -m 0644 "$here/invid-voice.service" "/etc/systemd/system/$SERVICE.service"

# Voice is many small UDP packets; the default receive buffer drops them under load.
cat > /etc/sysctl.d/60-invid-voice.conf <<SYSCTL
net.core.rmem_max = 5000000
net.core.wmem_max = 5000000
SYSCTL
sysctl -q --system >/dev/null 2>&1 || true

systemctl daemon-reload
systemctl enable -q "$SERVICE"
systemctl start "$SERVICE"

echo
echo "Invid Voice Server $(cat "$PREFIX/VERSION") is running."
if [ "$updating" = no ]; then
  # The server writes the setup code on first start; give it a moment.
  sleep 2
  echo
  echo "  Setup code:  $(runuser -u "$SERVICE" -- env INVID_VOICE_DATA="$DATA" "$PREFIX/invid-voice" setup-code 2>/dev/null || echo "see: journalctl -u $SERVICE")"
  echo "  Web panel:   http://127.0.0.1:9988  (this machine only)"
  echo
  echo "From your own computer, reach the panel through SSH:"
  echo "  ssh -L 9988:127.0.0.1:9988 $(hostname -f 2>/dev/null || hostname)"
  echo "then open http://127.0.0.1:9988 and finish setup with the code above."
  echo
  echo "Open these ports in your firewall:"
  echo "  9987/tcp  the app connects here"
  echo "  7882/udp  voice and screen sharing"
  echo "  7881/tcp  fallback when UDP is blocked"
fi
echo
echo "Logs: journalctl -u $SERVICE -f"
