# Maker brief: Pakistani truck-art showpiece with removable compartments

DRAFT 17-10-2026 (text version; the PDF `2_Brief_for_Makers.pdf` is the main document). Items marked **[TBD]** are not decided. Show this to a maker together with reference photos. Roman-Urdu/Urdu version not written yet.

> **Update 9 Dec 2026: hardware design change (for the maker: battery bay and wiring).** Full note: `project-plan/hardware/DESIGN_UPDATES.md` in the code repo.
> - **Decided:** the Peltier coolers run only on a demo button; the 12 V side (coolers, fans, ESP32s) runs on Li-ion cells, off the wall;
>   the Pi 4 runs on its own 10,000 mAh power banks (2, swapped); one ESP32 (Wi-Fi + Bluetooth) per cargo zone reads that zone's sensors and feeds the Pi.
> - **Proposed:** a 3S3P pack (9 high-drain 18650 cells) with a 3S 40 A BMS, 15 A main fuse and 12.6 V charger; the Z1/Z2 ESP32s switch their own cooler;
>   hop and server on two separate laptops with the router as the network; return the two 12 V 10 A supplies and the power strip.
> - **Open:** ESP32 to Pi link (Wi-Fi or wired); power bank swap reboots the Pi; blocking at the hop; driving demo; hop capture tool on a Windows laptop.

## 1. What we want, in one paragraph
A good-looking, solid, rolling model of a Pakistani cargo truck (Bedford/Hino style) in full truck-art finish. The back is a plain, clean cargo body split into **2 compartments by wooden partitions**, with clear acrylic sides. The hood opens and the **battery pack sits inside and lifts out**. We (the students) install and wire all electronics ourselves. **You build the body, frame, compartments and finish.** Quality and looks matter more than price.

## 2. What it is NOT (please do not over-engineer or over-quote)
- Not a working refrigerated truck and not a full-size or road vehicle.
- No fancy interiors. Compartments are plain partitioned spaces; one shelf each at most.
- No suspension, no steering mechanism. It rolls and is driven slowly on a smooth floor.
- Nothing needs to be vacuum-tight. Compartments only need a good gasket seal.

## 3. Size and weight (planning targets)
| Item | Target |
|---|---|
| Length | **5 ft overall** (bumper to tail), fixed |
| Width | **2 ft** including wheels (2.5:1 length to width, close to a real truck's 3:1, with room for the compartments). Never over 3 ft. Maker may adjust by a few inches if their sketch looks better. |
| Height | about **2.5 ft** to the top of the body/roof ornament; cab about 1.6-1.7 ft **[TBD]** |
| Compartments | **2** in the rear body, split by wooden partitions (about 40 cm long x 55 cm wide x 45 cm tall each, to confirm) |
| Weight | as light as the solid frame allows. Target not yet fixed **[TBD]** |
| Doors | must go through a normal doorway; mirrors/horns/roof ornaments **removable** |

Why these proportions: a real Pakistani truck is roughly 3 times as long as it is wide (Bedford TJ about 4.6-6.6 m long and 2.0-2.3 m wide per Wikipedia; Isuzu N-series about 7.4 m long and 2.0 m wide per the maker's spec sheet). Scaled to 5 ft that is about 1.4-1.7 ft wide. We add some width for the compartments and the chunky truck-art look.

## 4. Structure
- A solid frame (welded square tube, or aluminium T-slot profile, or a proven wood-and-metal frame) that does not flex when lifted by two people. Your recommendation welcome.
- Body skin as **flat or lightly curved removable panels** (so a painter can paint them separately and panels can be replaced).
- The whole body should **lift off or open** to reach the frame and wiring.
- Four wheels. We supply the motors **[TBD: or you supply mounts]** (9 Dec 2026: whether the truck drives at all is still open); leave rigid, accessible motor mounts at the rear axle and room for a battery and wiring.

## 4b. Clear acrylic sides (added 16-10-2026)
- Both long sides of the cargo body are **clear acrylic panels** between painted posts and rails, so the compartments, shelf, sensors and wiring are visible from outside. Roof, rear panel, cab and frame stay opaque and painted.
- Thickness and fixing **[TBD with maker]**. Starting point: cast acrylic about 5 mm, screwed in (not glued) so a cracked pane can be replaced. Oversize holes with rubber washers, do not over-tighten.
- Clear acrylic lets heat in, so we accept some loss of cooling for the look. If cooling struggles in testing, make one side opaque or use a double pane.

## 5. Compartments (the important functional part)
- The body is **one long space split into 2 compartments by wooden partition boards**. No separate boxes inside.
- **Partitions:** plywood skins around a foam core (about 20-25 mm) so cold does not leak between compartments. Floor and roof also insulated.
- **Access:** on one long side each compartment's acrylic pane is a **hinged door in a frame with a rubber gasket and a latch**. The other side pane is fixed. **[Maker to propose]**.
- Inside: smooth, easy to clean, one removable shelf board each.
- **Cable-gland holes** for sensor wires (we give positions) and a small vent hole.
- A small fan and heat-sink unit on the far wall of each compartment (we supply it).
- A small **electronics bay** at the front of the cargo body, behind the second partition, for the Raspberry Pi and a network card, with an access hatch. **Update 9 Dec 2026:** each cargo zone also gets one small ESP32 board (about 5.5 x 3 cm) on its junction board. The 9 Dec design has 3 cargo zones (Z1, Z2, Z3); this brief still shows 2 compartments, to be settled.

## 6. Cab, hood and battery
- Hood opens (hinge + prop or gas strut) and stays open.
- Under the hood: the **battery sits inside the engine bay** in a recessed tray with a strap or latch. Pop the hood and **lift the pack straight out by a handle**. Room for a pack of about **[TBD] x [TBD] x [TBD] mm**. We supply connector, fuse and pack. **Update 9 Dec 2026:** the proposed pack is a 3S3P Li-ion pack of 9 x 18650 cells with its protection board (size known once the battery shop builds it), plus a small 10,000 mAh power bank for the Raspberry Pi.
- Cab shows seats/dashboard in simple form. A real-looking windscreen and doors (fixed is OK).

## 7. Finish (this is what makes it look good)
- Authentic Pakistani truck-art: panels, borders, chamak-patti reflective trim, roof ornament, bumper art, hanging chains/pendants **[TBD: theme/colors/poetry text]**.
- Paint and trim must survive handling during demos. Ornaments should be bolted or well fixed and removable for transport.

## 8. Electronics (our job, listed so you leave space)
Raspberry Pi, a network card/module, sensors, wiring, a small heater and cooling modules with fans, a battery and driver board. We need an **access hatch** for the electronics and clear cable routes from the cab to every compartment.

## 9. How we would like to work
1. Review this brief and reference photos. You send a rough sketch and a quote (price and time).
2. **Trial piece first:** one compartment section: foam-core partition, shelf, hinged gasketed acrylic door and cable holes (about 400 x 550 x 450 mm). We pay for it. Good result → we continue.
3. Milestones with photos at each stage (frame, body, compartments, paint). We pay in stages, never everything up front.
4. Final acceptance: frame does not flex when lifted, hood opens and the battery lifts out and back 20 times without effort, compartment doors seal, doors fit, paint is not damaged.

## 10. Questions for every maker
- Have you built something like this before? Can we see it (photo/video, or visit the workshop)?
- Which parts will you make yourself and which will you subcontract, and to whom?
- What is your honest price and time for the trial piece, and for the whole thing?
- What size can your workshop handle?
- Who do we call if something is late or wrong?

## 11. Reference images
- `Older\OLD DATA\3d MODELS\1st Edition\better light Model.png`: our old render. Use it for the **look only** (Bedford shape, painted body, open side). It is **more complex than what we now want** (nine shelves, large equipment racks, roof AC). Simplify as in this brief.
- Add 3-5 real photos of truck-art trucks you like **[TBD]**.
