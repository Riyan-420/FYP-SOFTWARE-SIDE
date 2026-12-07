# Sample raw terminal output (8 Dec 2026)

Captured from DEMO 1: `pi/guard.py` running on the Pi, `attacker/flood.py` on the laptop sending one packet, then 1 s of low-rate, then a 2000 pkt/s CoAP flood for 5 s. Colours removed.

## Pi: `pi/run_guard_in_terminal.sh`
```
== Mehfooz Cargo flood guard (Pi 4) ==
listening   udp/5683 (the truck's CoAP port)
rule        >50 pkts in 1.0s per IP  ->  block 30 s in the kernel (nftables table inet mehfooz_guard)
print       every packet while slow; when flooding 1 in 500 plus a STAT line per second

[01:09:07.589] RX 192.168.1.101:61525  37 B  CoAP mid=0      window   1/50
[01:09:08.522] STAT reached guard      1/s   kernel dropped      0/s (total 0)   cpu    3%   blocked: none
[01:09:08.766] RX 192.168.1.101:61527  37 B  CoAP mid=0      window   1/50
[01:09:08.969] RX 192.168.1.101:61527  37 B  CoAP mid=1      window   2/50
[01:09:09.074] RX 192.168.1.101:61527  37 B  CoAP mid=2      window   3/50
[01:09:09.163] RX 192.168.1.101:61527  37 B  CoAP mid=3      window   4/50
[01:09:09.266] RX 192.168.1.101:61527  37 B  CoAP mid=4      window   5/50
[01:09:09.792] STAT reached guard      7/s   kernel dropped      0/s (total 0)   cpu    6%   blocked: none
[01:09:10.938] RX 192.168.1.101:61529  37 B  CoAP mid=0      window   1/50
[01:09:10.943] RX 192.168.1.101:61529  37 B  CoAP mid=1      window   2/50
[01:09:10.943] RX 192.168.1.101:61529  37 B  CoAP mid=2      window   3/50
[01:09:10.943] RX 192.168.1.101:61529  37 B  CoAP mid=3      window   4/50
[01:09:10.943] RX 192.168.1.101:61529  37 B  CoAP mid=4      window   5/50
[01:09:11.035] !!! FLOOD from 192.168.1.101: 51 packets in 26 ms (~1941 pkt/s) > limit 50 per 1.0 s
[01:09:11.035] >>> sudo nft add element inet mehfooz_guard blocked { 192.168.1.101 timeout 30s }   (69.8 ms, ok)
[01:09:11.035] >>> kernel now drops 192.168.1.101 -> udp/5683 before it reaches this program
[01:09:11.055] STAT reached guard    142/s   kernel dropped     33/s (total 42)   cpu   14%   blocked: 192.168.1.101 (30 s left)
[01:09:12.181] STAT reached guard      0/s   kernel dropped   1960/s (total 2302)   cpu    6%   blocked: 192.168.1.101 (29 s left)
[01:09:13.306] STAT reached guard      0/s   kernel dropped   1957/s (total 4505)   cpu    7%   blocked: 192.168.1.101 (28 s left)
[01:09:14.431] STAT reached guard      0/s   kernel dropped   1966/s (total 6716)   cpu    4%   blocked: 192.168.1.101 (27 s left)
[01:09:15.556] STAT reached guard      0/s   kernel dropped   2035/s (total 9005)   cpu    5%   blocked: 192.168.1.101 (26 s left)
[01:09:16.774] STAT reached guard      0/s   kernel dropped    655/s (total 9778)   cpu    5%   blocked: 192.168.1.101 (24 s left)

guard stopped - background service started again
```

## Laptop: `attacker\flood.py --mode coap_flood --rate 2000 --seconds 5` (end)
```
[01:09:16.527] TX #9500    37 B  44 02 25 1b 6b 33 12 ac b3 63 6d 64 ..  CoAP CON POST /cmd mid=9499  token=6b3312ac

done: 9995 packets, 0.37 MB in 5.0 s (1999 pkt/s average)
```

Note: this run used PRINT_SLOW = 5, so the low-rate packets after the 5th were not printed; it is now 20.
