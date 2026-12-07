#!/usr/bin/env bash
# Live log of the truck node service (EDHOC handshakes, every encrypted reading it sends).
# The service writes to data/node.log (see pi/systemd/mehfooz-node.service).
cd "$(dirname "$0")/.."
tail -n 20 -F data/node.log
