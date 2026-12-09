# Raspberry Pi 4 bring-up plan (started 7 Dec 2026)

Goal for this phase: show the **cyber security part** of Mehfooz Cargo working on real hardware before the sensor modules arrive.
Demo target = deck slide "Securing the IoT data in transit" + Req1 + first milestone ("an encrypted packet").

## State on 7 Dec 2026 (checked, not assumed)

| Item | Status |
|---|---|
| Pi 4 | Have 1. Powers on. Not seen on the laptop's Wi-Fi (192.168.1.x), so no network/SSH yet. |
| USB drive | HP 128 GB, exFAT, **plugged into the laptop**, holds data: `Client\`, `FYP CAD FILES\`, `ALL FILES UPDATED\`, two installers. **No OS on it.** |
| microSD | 32 GB, contents unknown. |
| Raspberry Pi Imager | Not installed on the laptop. |
| Server / dashboard / blockchain code | **None exists yet.** Repo has research, decks, CAD, modules list only. |
| Second Pi 4 (hop), Pi Zero 2 W, sensors, router | On the modules list, not bought yet. |

## Done on 7 Dec 2026 (evening)

- USB backed up to `Desktop\USB Backup 07-12-2026\` (906 files, 3.43 GB, every file MD5-checked against the USB: 0 mismatches).
- Raspberry Pi Imager 2.0.8 installed (winget, official package).
- Image `2026-12-05-raspios-trixie-arm64-lite.img.xz` downloaded to `Downloads\pi_os\`, SHA-256 matched the official checksum.
- Flashed to the HP USB with the Imager CLI (exit 0, Imager verify on).
- First-boot config on `bootfs` (copies + originals in `bootfs\` here):
  - `user-data`: hostname `mehfooz-node`, user `mehfooz`, **SSH key login only, no password set**, passwordless sudo, timezone Asia/Karachi, Wi-Fi country PK.
  - `network-config`: `usb0` = 10.55.0.2/24 (USB-C link to the laptop), `eth0` = DHCP.
  - `config.txt`: `dtoverlay=dwc2,dr_mode=peripheral`; `cmdline.txt`: `modules-load=dwc2,g_ncm` (USB gadget networking).
- Laptop: SSH key `~\.ssh\mehfooz_pi`, and `ssh mehfooz-node` shortcut in `~\.ssh\config`.
- Scripts here: `laptop_usb_link.ps1` (gives the laptop 10.55.0.1 on the Pi link, run as admin), `pi_checklist.sh` (Step 3 checks, `--stress` adds a 60 s heat test).
- Not verified yet: the boot itself, Windows picking up the NCM adapter by itself, cloud-init applying the config.

## Boot steps (do in this order)

1. Pi unplugged. **Take out the Lexar microSD** (the Pi tries SD first).
2. USB drive into a **blue** USB 3.0 port on the Pi.
3. USB-C cable from the laptop TB4 port to the Pi (power + network).
4. Wait 3 min (first boot resizes the disk and reboots once).
5. Laptop, admin PowerShell: `laptop_usb_link.ps1`, then `ssh mehfooz-node`.
6. Fallbacks: no adapter in Windows = check Device Manager for an unknown "NCM"/"RNDIS" device. No boot at all (green LED blinks a pattern) = old bootloader, update it with the microSD.

## First boot result (7 Dec 2026, 21:40) - checked over SSH

- Pi 4 Model B Rev 1.2, Debian 13 trixie, kernel 6.18.65+rpt-rpi-v8, booted from USB (`/dev/sda2`, 115 GB), cloud-init done.
- Power: `throttled=0x0` on the laptop TB4 port (also under stress).
- Heat: idle 54-58 C. 60 s 4-core stress: 68 > 73.5 > 75.9 > 77.4 C, still rising. Pi 4 soft-throttles from 80 C, so **passive heatsink alone is not enough for long loads: add a fan**.
- Network: Wi-Fi `wlan0` 192.168.1.114, reachable as `mehfooz-node.local`; `ssh mehfooz-node` from the laptop works.
- **USB-C gadget link failed**: `g_ncm` is not in this kernel. Removed `modules-load=dwc2,g_ncm` from cmdline (backup `cmdline.txt.bak`). Option later: Raspberry Pi's `rpi-usb-gadget` package (installed, 1.0.6).
- Display: monitor through an adapter gives no EDID (max 1024x768). Forced with `video=HDMI-A-1:1920x1080@60` in cmdline; 1080p confirmed live via `wlr-randr --custom-mode`.
- Fixed `/etc/hosts` (still said raspberrypi). Keyboard set to US. SSH password login confirmed off (`sshd -T`).
- Bootloader EEPROM updated to 17 Nov 2026 release (reboot 21:57); 1080p survived reboot; no failed services.

## OS change (7 Dec 2026, later)

The user wants a smooth **desktop** on the Pi that still runs all FYP work. Switched from Lite to
**Raspberry Pi OS 64-bit with Desktop** (Trixie, image `2026-12-07-raspios-trixie-arm64.img.xz`, SHA-256 checked).
`user-data` now also sets desktop auto-login (`do_boot_behaviour B4`), turns on VNC (`do_vnc 0`) and reboots once.
VNC needs a password: run `sudo passwd mehfooz` over SSH first.
Reflash: `Downloads\pi_os\flash.ps1` (admin), then `bash apply_bootfs.sh /e`.
The Lite notes below are kept for history.

## OS choice (first pick, replaced)

**Raspberry Pi OS Lite (64-bit), latest, on the USB drive. Headless, SSH only.**

- Official OS: best support for GPIO, I2C (SHT31) and UART (NEO-6M GPS) when modules arrive.
- Lite: no desktop, more RAM/CPU for crypto timing (Req1 numbers stay clean).
- 64-bit: needed for current Python crypto wheels.
- Not Kali: the Pi 4 is the *truck node*, not the attacker. Attacks run from the laptop (or the second Pi) on our own network.
- Not Ubuntu Server: works, but weaker Pi hardware tooling, no gain for us.
- Use Desktop version instead only if the demo must show on a monitor plugged into the Pi.

## Step 1: Flash the USB (laptop)

1. **Back up the USB first.** Flashing erases all of it. Copy `E:\` to the laptop.
2. Install Raspberry Pi Imager (official, raspberrypi.com/software).
3. Imager: Device = Raspberry Pi 4, OS = Raspberry Pi OS Lite (64-bit), Storage = HP USB Flash Drive (check size = 128 GB, not the laptop disk).
4. OS customisation (gear / "Edit settings"):
   - hostname `mehfooz-node`
   - username + password: you type these yourself
   - Wi-Fi SSID + password + country PK
   - Services: enable SSH (password first, add key later)
5. Write, verify, eject.

## Step 2: Boot the Pi from USB

1. **Take the microSD out.** Pi 4 default boot order tries SD first.
2. USB drive into a **blue USB 3.0 port**.
3. Official 5 V 3 A USB-C supply (weak supply = USB boot fails / random resets).
4. Wait about 2 min on first boot (it resizes and reboots).
5. If it does not boot: bootloader too old. Flash the SD with Imager > Misc utility images > Bootloader > USB Boot, boot once, then go back to step 1.

## Step 3: Checklist on the Pi (run over SSH)

```bash
ssh <user>@mehfooz-node.local
cat /proc/device-tree/model          # Raspberry Pi 4 Model B ...
uname -m                             # aarch64
findmnt /                            # root on /dev/sda2 = booted from USB
vcgencmd measure_temp                # heatsink check, idle should be well under 60 C
vcgencmd get_throttled               # 0x0 = no under-voltage / throttling
free -h ; df -h /
sudo apt update && sudo apt full-upgrade -y
sudo rpi-eeprom-update               # bootloader up to date
sudo apt install -y python3-venv git tcpdump
```

Stress + heat test (proves heatsink, records a number for the report):
```bash
sudo apt install -y stress-ng
stress-ng --cpu 4 --timeout 300s & watch -n5 vcgencmd measure_temp
```

Hardening (this is the security project, so the node itself must be clean):
- SSH keys only, then `PasswordAuthentication no`
- `sudo apt install -y ufw` ; allow only SSH (22/tcp) and CoAP (5683/udp)
- unattended-upgrades on

## Step 4: First encrypted packet (milestone)

One Pi for now, so the laptop plays hop and server.

```
Pi 4 (truck node)  --CoAP+OSCORE/UDP-->  laptop: hop (forwards, sees ciphertext)  -->  laptop: server (decrypts) --> web dashboard
```

- Library: `aiocoap` (Python) has OSCORE; EDHOC support to be checked on install.
- Sensor values are **simulated** until SHT31/GPS arrive. Label them "simulated" in any demo.
- Proof the hop cannot read: Wireshark/tcpdump on the hop shows only ciphertext.

## Step 5: Security demo (all on our own network, our own devices)

| Attack | Expected result | Shows |
|---|---|---|
| Sniff | Hop sees only ciphertext + OSCORE header | Confidentiality |
| Flip one byte | Server rejects (tag fails) | Integrity |
| Replay a captured packet | Server drops it (sequence number window) | Replay protection |
| UDP flood / port scan | Detector on hop raises alert on dashboard | Req2 (first, simple rule; ML later) |

## Step 6: Web dashboard

Small web app on the laptop: live readings, "decrypted OK" / "rejected" counters, attack alerts.
Blockchain hash anchoring (Req3) comes after this works.

## Status 7 Dec 2026 (late)

- Steps 1-6 done: Pi OS Desktop from USB, SSH key only, node.py as a systemd user service, EDHOC + OSCORE end to end, dashboard live.
- `testbed/attack_tests.py`: tamper, replay, plaintext, rogue node, old-session replay all rejected (5/5). Details in `testbed/README.md`.
- **One Pi only (user, 7 Dec 2026).** The hop and the attacker stay on the laptop; the Pi Zero 2 W is dropped. Req1 cipher timing runs on the Pi 4 only.
- Real sensors: parts list in `part_list/build.py` -> Desktop `FYP PART LIST.html/.pdf` (1 electronics bay + 3 sensing compartments, pin plan, power budget).

## Update 9 Dec 2026

> **Update 9 Dec 2026: hardware design change.** Full note: `project-plan/hardware/DESIGN_UPDATES.md` in the code repo.
> - **Decided:** the Peltier coolers run only on a demo button; the 12 V side (coolers, fans, ESP32s) runs on Li-ion cells, off the wall;
>   the Pi 4 runs on its own 10,000 mAh power banks (2, swapped); one ESP32 (Wi-Fi + Bluetooth) per cargo zone reads that zone's sensors and feeds the Pi.
> - **Proposed:** a 3S3P pack (9 high-drain 18650 cells) with a 3S 40 A BMS, 15 A main fuse and 12.6 V charger; the Z1/Z2 ESP32s switch their own cooler;
>   hop and server on two separate laptops with the router as the network; return the two 12 V 10 A supplies and the power strip.
> - **Open:** ESP32 to Pi link (Wi-Fi or wired); power bank swap reboots the Pi; blocking at the hop; driving demo; hop capture tool on a Windows laptop.

For the Pi itself:

- **Power (decided):** 2 x 10,000 mAh power banks that hold a steady 5.1 V at 3 A on USB-C, swapped in turn. A swap reboots the Pi (open: accept it, or use a pass-through bank). Check `vcgencmd get_throttled` = `0x0` on each bank. The 5.1 V 3 A USB-C wall supply stays for desk work.
- **Sensors (decided):** zone sensors move to one ESP32 per zone; the Pi keeps GPS, clock, motion sensor, OLED, LEDs, buzzer, bay lid switch and the outside-air probe.
- **Hop (proposed):** hop and server on two separate laptops, the router as the network. Still one Pi.

## Later

- Req1 timing: AES-CCM vs ChaCha20 vs Ascon on the Pi 4.
- Isolated router for the attack lab (never campus Wi-Fi).
- Fan for the Pi (77.4 C after 60 s stress): armour case is on the parts list.
- microSD: keep as rescue boot card.

## Open questions

- Answered: Desktop OS; USB backed up to `Desktop/USB Backup 07-12-2026`; Pi reaches the laptop over home Wi-Fi.
- ~~Does the Pi have the official 5 V 3 A supply?~~ Answered 9 Dec: on the truck it runs on power banks; the 5.1 V 3 A USB-C supply is for desk work.
- What is on the 32 GB microSD now (is that what the Pi booted from)?
