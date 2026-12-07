#!/usr/bin/env bash
# One-time setup of the Pi side, run on the Pi from the repo:  bash pi/install.sh
# - Python venv for node.py (guard.py needs only the standard library)
# - systemd user services mehfooz-node + mehfooz-guard, started at boot
# - desktop launchers on the Pi desktop
set -e
REPO="$(cd "$(dirname "$0")/.." && pwd)"
cd "$REPO"

[ -d .venv ] || python3 -m venv --system-site-packages .venv
.venv/bin/pip install -q -r pi/requirements-pi.txt

[ -f pi/node.env ] || cp pi/node.env.example pi/node.env
[ -f keys/edhoc/node.key ] || echo "WARNING: keys/edhoc/node.key missing - copy it from the laptop (see README)"
mkdir -p data

mkdir -p ~/.config/systemd/user
for u in pi/systemd/*.service; do
  sed "s|@REPO@|$REPO|g" "$u" > ~/.config/systemd/user/"$(basename "$u")"
done
systemctl --user daemon-reload
systemctl --user enable mehfooz-node mehfooz-guard
systemctl --user restart mehfooz-node mehfooz-guard
loginctl enable-linger "$USER" || true

chmod +x pi/*.sh
for f in pi/desktop/*.desktop; do
  out=~/Desktop/"$(basename "$f")"
  sed "s|@REPO@|$REPO|g" "$f" > "$out"
  chmod +x "$out"
  gio set "$out" metadata::trusted true 2>/dev/null || true
done
echo "Pi side installed. Services:"; systemctl --user --no-pager is-active mehfooz-node mehfooz-guard
