#!/bin/sh
# Removes Invid Voice Server. Channels, text history and settings in
# /var/lib/invid-voice are kept unless you pass --purge.
set -eu

if [ "$(id -u)" -ne 0 ]; then
  echo "Run this as root: sudo $0" >&2
  exit 1
fi

systemctl disable -q --now invid-voice-update.timer invid-voice-update.path 2>/dev/null || true
systemctl disable -q --now invid-voice 2>/dev/null || true
rm -f /etc/systemd/system/invid-voice.service /etc/sysctl.d/60-invid-voice.conf /usr/local/bin/invid-voice
rm -f /etc/systemd/system/invid-voice-update.service /etc/systemd/system/invid-voice-update.timer /etc/systemd/system/invid-voice-update.path
systemctl daemon-reload
rm -rf /opt/invid-voice

if [ "${1:-}" = "--purge" ]; then
  rm -rf /var/lib/invid-voice
  userdel invid-voice 2>/dev/null || true
  echo "Invid Voice Server and its data are removed."
else
  echo "Invid Voice Server is removed. Its data is still in /var/lib/invid-voice (remove with --purge)."
fi
