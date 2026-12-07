#!/usr/bin/env bash
# Live log of the truck node service (EDHOC handshakes, every encrypted reading it sends).
journalctl --user -u mehfooz-node -n 20 -f -o cat
