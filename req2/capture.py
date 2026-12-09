"""Req2 packet capture (plan D4 S2): headers only, lab subnet only, no payload bytes are ever stored.

Mac (needs sudo):   sudo tcpdump -i en0 -n -tt -l -s 96 "src net 192.168.1.0/24 and dst host <hop IP>" > capture.txt
Windows (W1 only):  tshark is parsed by parse_tshark() into the same records (added if D13 picks W1).

parse_tcpdump() turns text lines into records; capture_features() gives the scan features of one window.
"""
import re

IP4 = r"\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}"
LINE = re.compile(rf"^(?P<t>\d+\.\d+) IP (?P<src>{IP4})(?:\.(?P<sport>\d+))? > (?P<dst>{IP4})(?:\.(?P<dport>\d+))?: (?P<rest>.*)$")
CAPTURE_FEATURES = ["cap_pkts", "cap_dst_ports", "cap_syn", "cap_not_coap_port", "cap_icmp", "cap_tcp"]


def parse_tcpdump_line(line):
    m = LINE.match(line.strip())
    if not m:
        return None
    rest = m["rest"]
    if rest.startswith("ICMP"):
        proto = "icmp"
    elif rest.startswith("Flags"):
        proto = "tcp"
    elif rest.startswith("UDP") or m["dport"] == "5683":
        proto = "udp"
    else:
        proto = "other"
    flags = re.match(r"Flags \[([^\]]*)\]", rest)
    return {"t": float(m["t"]), "src_ip": m["src"], "dport": int(m["dport"]) if m["dport"] else None,
            "proto": proto, "syn": bool(flags and flags.group(1) == "S")}


def parse_tcpdump(path):
    out = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            r = parse_tcpdump_line(line)
            if r:
                out.append(r)
    return out


def capture_features(recs):
    """recs: capture records inside one window."""
    return {
        "cap_pkts": len(recs),
        "cap_dst_ports": len({r["dport"] for r in recs if r["dport"] is not None}),
        "cap_syn": sum(r["syn"] for r in recs),
        "cap_not_coap_port": sum(r["dport"] != 5683 for r in recs),
        "cap_icmp": sum(r["proto"] == "icmp" for r in recs),
        "cap_tcp": sum(r["proto"] == "tcp" for r in recs),
    }


if __name__ == "__main__":   # small runnable check
    sample = [
        "1796772411.807035 IP 192.168.1.114.40000 > 192.168.1.117.5683: UDP, length 204",
        "1796772412.100000 IP 192.168.1.50.51234 > 192.168.1.117.22: Flags [S], seq 1, win 65535, length 0",
        "1796772412.200000 IP 192.168.1.50.51235 > 192.168.1.117.80: Flags [S], seq 1, win 65535, length 0",
        "1796772412.300000 IP 192.168.1.50 > 192.168.1.117: ICMP echo request, id 1, seq 1, length 64",
        "garbage line",
    ]
    recs = [r for r in map(parse_tcpdump_line, sample) if r]
    f = capture_features(recs)
    assert len(recs) == 4 and f["cap_syn"] == 2 and f["cap_dst_ports"] == 3 and f["cap_icmp"] == 1, f
    assert f["cap_not_coap_port"] == 3 and recs[0]["proto"] == "udp", f   # the ICMP line has no port
    print("capture parser: OK", f)
