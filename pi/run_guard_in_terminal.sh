#!/usr/bin/env bash
# Run the flood guard in THIS terminal so its raw log is visible.
# Stops the background service first and starts it again when you press Ctrl+C.
cd "$(dirname "$0")/.."
systemctl --user stop mehfooz-guard 2>/dev/null
trap 'echo; echo "guard stopped - background service started again"; systemctl --user start mehfooz-guard' EXIT
python3 -u pi/guard.py
