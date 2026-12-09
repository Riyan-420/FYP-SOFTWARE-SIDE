# Design updates, 9 Dec 2026

Mehfooz Cargo. Changes since the 8 Dec 2026 handoff pack, and the input for the next SRS revision.
Printable version: [Design Updates 9 Dec.pdf](Design%20Updates%209%20Dec.pdf).

**Status tags:** **Decided** = Arsalan said so in the planning chat. **Proposed** = recommended, not yet agreed.
**Open** = nobody has answered yet. Figures marked "estimate" are not measured on our hardware.

## 1. Summary

| # | Topic | Change | Status |
|---|---|---|---|
| 1 | Coolers | Peltiers run only on a demo button, to show a 2 to 3 °C drop. Everything else runs all the time. | Decided |
| 2 | Truck power | The 12 V side (coolers, fans, ESP32s) runs on Li-ion cells, off the wall, for about 2 hours. The Pi has its own source (row 3). | Decided |
| 3 | Pi power | The Pi 4 runs from its own 10,000 mAh power banks, 2 of them, swapped in turn. | Decided |
| 4 | Zone nodes | ESP32 boards with Wi-Fi and Bluetooth feed sensor data to the Pi 4. Arsalan said "3 or 4". One per zone (3) is decided; a 4th as a spare is proposed. | Decided |
| 5 | Zone sensors | Each zone's probes, humidity sensor and door switch move from the Pi to that zone's ESP32. | Decided |
| 6 | 12 V pack | One 3S3P pack (9 high-drain 18650 cells) with a 3S BMS, a 15 A main fuse and a 12.6 V charger. | Proposed |
| 7 | Cooler switching | The Z1 and Z2 ESP32s switch their own cooler, next to its heatsink probe, instead of the Pi. | Proposed |
| 8 | Returns | Return the 2 × 12 V 10 A supplies and the power strip. | Proposed |
| 9 | Hop layout | Pi → router ("the wild") → hop laptop → server laptop, with the hop and the server on two separate laptops. | Proposed |
| 10 | ESP32 to Pi link | Wi-Fi or a wired serial link over the 6-core cable. | Open |
| 11 | Power bank swap | Swapping banks reboots the Pi. Accept the reboot, or buy a bank with pass-through charging. | Open |
| 12 | Blocking at the hop | The hop detects attacks; it does not block them. Arsalan expects the demo to "prevent" attacks, so blocking at the hop would be a new requirement. | Open |
| 13 | Driving demo | A small motor so the truck can move. Mentioned as an assumption, not a decision. | Open |
| 14 | Hop capture tool | The hop uses tcpdump, which needs Linux, but the team rule says the hop runs on a teammate's Windows laptop. Needs a Windows capture tool (for example tshark with Npcap, not tested) or a Linux hop. | Open |

## 2. Power design

### 2.1 Coolers on a demo button (Decided)

Arsalan, 9 Dec: the Peltiers "will only SHOW look the temperature goes down", using a "demo button". This cuts the
power need from about 150 W all the time to short bursts.

| One Peltier at 12 V | Value |
|---|---|
| Current | about 5 A (4.5 to 6 A; datasheet maximum 6.4 A) |
| Power | about 60 W; with its 2 fans, about 65 W per kit |
| Limit | 14.4 V maximum (HB TEC1-12706 datasheet) |
| Rule | The hot-side fan must run whenever the Peltier runs, or the Peltier dies within seconds. |

### 2.2 Two separate power sources on the truck

| Source | Powers | Status |
|---|---|---|
| 10,000 mAh power bank, USB-C 5 V 3 A (2 banks, swapped) | Pi 4 and the parts wired to it: GPS, clock, motion sensor, OLED, LEDs, buzzer, bay lid switch, outside-air probe | Decided |
| 3S3P Li-ion pack, 9 to 12.6 V | 2 Peltier kits, bay fan, and the ESP32s through a 12 V to 5 V buck converter | Proposed |

The power bank must hold a steady 5.1 V at 3 A; many sag, and the Pi then slows itself down. Keeping the Pi on its own
source means a cooler switching on can never reset it.

### 2.3 Energy for 2 hours, without the Pi (estimate)

| Load | Power while on | Time on | Energy |
|---|---|---|---|
| 3 × ESP32 on Wi-Fi | about 1.8 W | 2 h | about 4 Wh |
| Probes and door switches | about 0.1 W | 2 h | about 0.2 Wh |
| Bay exhaust fan | about 2 W | 2 h | about 4 Wh |
| 2 Peltier kits | about 130 W together | 30 min of demos in total (assumption) | about 65 Wh |
| Converter losses | | | about 5 Wh |
| **Total** | | | **about 78 Wh** |

The coolers take about 85 % of the energy. A 3S3P pack of 3000 mAh cells (LG HG2) holds about 100 Wh. With 2500 mAh
cells (Samsung 25R) it holds about 83 Wh, which leaves almost no margin, so 3000 mAh cells are the better buy.

### 2.4 The 12 V pack (Proposed)

1. **3 cells in series (3S):** 12.6 V full, 11.1 V normal, about 9 V empty. Under the Peltier's 14.4 V limit at every
   charge level.
2. **3 groups in parallel (3P):** both coolers draw about 12 A, so each cell gives about 4 A. That needs high-drain
   cells (LG HG2, Molicel P28A, Samsung 25R).
3. **BMS** (battery management system): a guard board on the pack. It cuts charging at 4.2 V per cell, cuts the output
   at about 2.5 to 3 V per cell, cuts it on a short circuit or too much current, and keeps the 3 groups at the same
   charge. On the shopping list: 3S, 40 A, with balancing. The first pick was 25 A; Electrobes lists no 25 A board,
   and the 40 A one costs Rs 280. The connector also changed from XT60 to XT30, because XT60 is out of stock and XT30
   is rated 30 A against our 12 A.
4. **Charging:** a 12.6 V 2 A Li-ion charger into the BMS. The old 12 V supplies cannot do this. Rule: charge first,
   then demo, and never charge unattended. The pack is sized for both coolers at once, so it also covers one at a time.
5. **Build:** spot-welded with nickel strip by a battery shop. Never solder onto the cells.
6. **Cells:** fakes are common. All 9 must be the same model and at the same charge level. A real 18650 weighs 43 to
   48 g.

### 2.5 Wiring map (Proposed)

```
3S3P pack + BMS  <-  12.6 V charger
  -> XT30 -> 15 A main fuse -> DC main switch
      -> 10 A fuse -> MOSFET 1 (ESP32 Z1 pin) -> Peltier Z1 + its 2 fans
      -> 10 A fuse -> MOSFET 2 (ESP32 Z2 pin) -> Peltier Z2 + its 2 fans
      -> 3 A fuse  -> bay exhaust fan
      -> LM2596 buck, set to 5.0 V -> 5V/VIN of ESP32 Z1, Z2, Z3 (over the 6-core zone cables)

Power bank (5 V 3 A, USB-C) -> Pi 4 -> GPS, clock, motion sensor, OLED, LEDs, buzzer, lid switch
```

If the ESP32s talk to the Pi over a wire, the pack ground and the Pi ground must be joined at one point. Over Wi-Fi
they can stay apart.

### 2.6 Parts that change

1. **Return** (Proposed): 2 × 12 V 10 A wall supplies (they cannot charge lithium), and the power strip (a DC switch
   replaces it). This changes the earlier advice to keep them for bench work: they have no job on the truck, and
   returning them pays for most of the Electrobes order.
2. **Keep for desk work:** the Pi's USB-C 5.1 V 3 A supply.
3. **Everything else stays.** The Peltiers, fans, MOSFET modules, 32 V blade fuses and 1.5 mm² wire all work from 9 to
   12.6 V.
4. Full list, prices and shops: [Li-ion Shopping List.pdf](Li-ion%20Shopping%20List.pdf).

## 3. ESP32 zone nodes

### 3.1 The boards (Decided, spare Proposed)

Arsalan, 9 Dec: "3 esp32's they feed sensor and data to r.pi4", then "3 or 4 esp32 with wifi and bluettoth". Proposed:
buy 4 ESP32 WROOM-32 dev boards, one each for Z1, Z2 and Z3, and one spare.

Cost to keep in mind: the ESP32s add a firmware job (C or MicroPython) for whoever builds the sensors, and they do not
change the results for Req1, Req2 or Req3.

| Item | Value |
|---|---|
| Chip voltage | 3.3 V. Its pins are 3.3 V only: never feed 5 V into a GPIO pin. |
| Board input | 5 V on the 5V/VIN pin (or USB at the desk). The board's own regulator makes 3.3 V. |
| Never | 12 V on VIN. The small regulator would burn off about 2 W and overheat. |
| Current | about 100 to 150 mA normal, about 240 mA peak when Wi-Fi transmits (Espressif datasheet). Espressif recommends a supply that can give 500 mA per board. |
| Sensors | DS18B20 (3.0 to 5.5 V) and DHT22 (3.3 to 6 V) run from the board's 3.3 V pin. The door switch goes between a pin and GND, with the internal pull-up on. |

### 3.2 What moves to the ESP32s (Decided for sensors, Proposed for the coolers)

| Part | Before (part list) | Now |
|---|---|---|
| DS18B20 cargo probes (Z1, Z2, Z3) and heatsink probes (Z1, Z2) | all on one Pi pin | each zone's probes on that zone's ESP32 |
| DS18B20 outside-air probe | Pi | stays on the Pi |
| DHT22 × 3 and zone door switches × 3 | Pi | zone ESP32 |
| Bay lid switch, GPS, clock, motion sensor, OLED, LEDs, buzzer | Pi | stay on the Pi |
| MOSFET modules × 2 | switched by the Pi | switched by the ESP32 in Z1 and Z2 (they trigger from 3.3 V). Each cooler is then cut off next to its own heatsink probe. |
| 6-core cable to each zone | separate sensor wires | 5 V and ground, plus data if the link is wired |
| 4.7 kΩ pull-up | 1 for one bus | 1 per ESP32 |

### 3.3 The link to the Pi (Open)

1. **Wi-Fi:** no data wires, and the Pi's power bank stays fully separate. It is a new wireless link, and the panel
   will ask how it is protected.
2. **Wired serial over the 6-core cable:** counts as inside the truck, so it is easier to defend. The two grounds must
   be joined.

## 4. Network and the hop

### 4.1 What the hop is

The hop stands for everything between the truck and our server that we do not control: the mobile network, a
roadside or warehouse gateway, a cloud relay. It holds no keys, so OSCORE keeps the data sealed end to end. There is
only one hop, and it is not on the truck.

Its jobs:

1. Relay every encrypted CoAP packet from the truck (UDP 5683) to the server (UDP 5684), and the answers back.
2. Decode only the header fields OSCORE leaves visible: CoAP type and code, options, message ID, token, OSCORE key ID,
   sequence number, packet size.
3. Log one header line per packet, with no payload. These lines train the ML detector and feed it when it runs.
4. Capture traffic with tcpdump (headers only), to see scans that never reach hop.py.
5. Run the ML detector (Req2): rules layer, then the trained model, then an alert to the dashboard.
6. Raise the simple flood alert (REQ-HOP-4).
7. Serve its view on port 8081, so the dashboard can show that the hop sees only headers and ciphertext.
8. Attack on purpose in the lab (`/tamper`, `/replay`, `/replay_old`), so the server can be seen rejecting them.

### 4.2 Layout (Proposed)

```
[ESP32 Z1, Z2, Z3] -> [Truck Pi 4] -> [Wi-Fi router] -> [Hop laptop] -> [Server laptop]
  read sensors,        gateway:        "the wild",      relay, log,     decrypt, check,
  switch coolers       package,        attacks          ML detector,    store, dashboard,
                       encrypt, guard  travel here      no keys         blockchain
```

1. All devices sit on the router's Wi-Fi, so every packet crosses a real network.
2. The hop and the server run on **two separate laptops**. Today they share one laptop, and the panel can ask how the
   hop is untrusted when it sits on the trusted server's machine.
3. The server then listens on its LAN address instead of 127.0.0.1 (affects REQ-SRV-1 and REQ-SRV-8 in the SRS).
4. A second Raspberry Pi as the hop is slightly more realistic and matches the proposal, but costs a Pi. Two laptops
   cost nothing.

| Rejected for the hop | Why |
|---|---|
| The router itself | A stock router only forwards packets. It cannot run hop.py, log headers, run the detector, capture traffic or serve the 8081 page. |
| An ESP32 | No Linux, no Python, no tcpdump. All hop code would need rewriting in C, and a flood test would measure the ESP32's limits, not the detector. |
| Hop on the server laptop (today) | The "middle" and the "end" are the same machine. |

### 4.3 Attack demo through the hop

Possible, and half of it works in the code today: `attacker/attack_tests.py` runs the first four attacks through the
hop and reports 5 of 5 crypto attacks rejected. Each result shows on the dashboard counters (tampered, replayed,
unprotected, handshakes failed) and on the attack console (port 8095). The attacker should be a third device: a laptop
attacking itself never sends traffic over the network.

| Attack | From | What stops it | Works today |
|---|---|---|---|
| Change a packet (tamper) | hop (`/tamper`) | OSCORE integrity check, server answers 4.01 | Yes |
| Resend an old packet (replay) | hop (`/replay`, `/replay_old`) | OSCORE replay window | Yes |
| Unencrypted fake reading | attacker laptop | server accepts only OSCORE | Yes |
| Fake truck (rogue node) | attacker laptop | EDHOC refuses unknown credentials | Yes |
| Flood aimed at the truck Pi | attacker laptop (`flood.py`) | Pi guard: the kernel drops the attacker | Yes |
| Slow or pulsing flood through the hop | attacker laptop | ML detector at the hop | Needs the Req2 detector |
| Hop drops or delays packets | hop | detector sees gaps; server sees missing sequence numbers | Needs the Req2 detector |
| Network scan | attacker laptop | detector, from the hop's capture | Needs the Req2 detector |

**Limit:** the hop detects; it does not block. Blocking at the hop would be a new requirement (firewall rules on the
hop laptop). (Open)

## 5. Driving demo (Open)

If the truck should move: 2 × 12 V geared DC motors (JGB37-520 type, 30 to 100 RPM, about 3 to 10 W each) on the 12 V
pack, with a motor driver (BTS7960, or a smaller 3 to 4 A driver) that the Pi controls. A Segway or hoverboard motor
is far too big (250 to 350 W at 36 V, about 3 kg). With 8 cm wheels at 60 RPM the truck moves about 15 m per minute.
Weigh the finished truck before choosing the gear ratio.

## 6. Options dropped on 9 Dec

| Earlier recommendation | Replaced by | Why |
|---|---|---|
| Wall power only; the 12 V supplies stand in for the truck's engine | Li-ion on the truck | Arsalan wants the truck to run off the wall. |
| A 1000 VA computer UPS for the whole truck | Li-ion pack | It was sized for coolers running all the time. With coolers only on a demo button, a small battery is enough, and a UPS cannot travel. |
| 12 V 7 Ah lead-acid battery, a 100 W USB-C power bank, or an RC LiPo | 3S3P Li-ion pack | Arsalan asked for Li-ion cells. The lead-acid battery weighs about 2.2 kg; the LiPo needs a balance charger and a fire bag. |
| Geekworm X728 UPS board with 4 cells for the Pi | 2 × 10,000 mAh power banks | Arsalan's choice. Cost: a bank swap reboots the Pi (open item 11). |
| Second Raspberry Pi as the hop | Two separate laptops (hop and server) | Fixes the "same machine as the server" weakness at no cost. A second Pi is still slightly more realistic. |
| Keep the 12 V supplies and power strip for bench work | Return them | See 2.6. |

## 7. Bench tests before the demo

1. Measure the real draw of one cooler kit and of both, with a DC wattmeter. That confirms the pack size.
2. Test the 2 to 3 °C drop: the probe near the cold heatsink drops first, the cargo-air probe later. Tell the panel
   the model cools a little; it does not refrigerate.
3. Run the Pi on each power bank and check for under-voltage with `vcgencmd get_throttled` (`0x0` means no problem).
4. Set the LM2596 to 5.0 V with the multimeter before any ESP32 is connected.
5. Weigh the finished truck before choosing motors, if the driving demo goes ahead.

## 8. What the SRS will need

Edits go into the saved `Mehfooz_SRS_V1.docx` in place, after a backup. Items still open go in as TBD until they are
settled. SRS rules still apply: numbered lists, no time values, no operating system claims, proposed designs only.
The runtimes, speeds and demo times in this note stay out of the SRS.

1. **Hardware interfaces:** add the ESP32 zone nodes, the 12 V Li-ion pack with BMS and fuses, and the Pi on its
   power bank.
2. **Overall description (2.1, 2.4, 2.5) and 3.4:** the three-layer path ESP32 → Pi gateway → hop → server.
3. **Deployment figures (Figures 1, 3, 16) and the ports table:** the hop on its own device, once the layout is chosen.
4. **REQ-SRV-1 and REQ-SRV-8:** server address changes from 127.0.0.1 to its LAN address, if the hop moves to its
   own laptop.
5. **Differences from the proposal, TBD-1 (hop device) and TBD-4 (two or three zones):** update or close them.
6. **Security requirements:** if the ESP32 link is Wi-Fi or Bluetooth, add how that link is protected.
7. **Safety requirements:** battery protection (BMS, main fuse, hot-side fan rule).

## 9. Questions to settle

1. ESP32 to Pi: Wi-Fi or wired over the 6-core cable?
2. Hop: two separate laptops with the router as the network, a second Pi, or keep the single laptop?
3. Power bank swap: accept a Pi reboot at each swap, or buy a bank with pass-through charging?
4. Add blocking at the hop, or keep it detect-only?
5. Do we add the driving demo?
6. Hop capture on a Windows laptop: a Windows capture tool, or run the hop on Linux?

Sources: TEC1-12706 datasheet (HB), Espressif ESP32 datasheet, Electrobes product pages, FYP PART LIST (7 Dec 2026).
