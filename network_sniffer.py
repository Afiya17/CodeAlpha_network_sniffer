"""
╔══════════════════════════════════════════════════════════╗
║         BASIC NETWORK SNIFFER — CodeAlpha Task 1         ║
║              Built with Python & Scapy                   ║
╚══════════════════════════════════════════════════════════╝

Description:
    Captures and analyzes live network packets.
    Displays source/destination IPs, protocols, ports,
    TCP flags, and payload previews in a clean format.

Usage:
    sudo python3 network_sniffer.py                  # Capture 20 packets (default)
    sudo python3 network_sniffer.py -c 50            # Capture 50 packets
    sudo python3 network_sniffer.py -i eth0 -c 30    # Specific interface
    sudo python3 network_sniffer.py --filter "tcp"   # BPF filter

Requirements:
    pip install scapy
    Run with root/sudo privileges for live capture.
"""

import argparse
import datetime
import socket
from collections import defaultdict

from scapy.all import (
    IP, IPv6, TCP, UDP, ICMP, ARP, DNS, Raw,
    sniff, get_if_list
)


# ─── ANSI colour helpers ────────────────────────────────────────────────────

RESET  = "\033[0m"
BOLD   = "\033[1m"
RED    = "\033[91m"
GREEN  = "\033[92m"
YELLOW = "\033[93m"
CYAN   = "\033[96m"
BLUE   = "\033[94m"
MAGENTA= "\033[95m"
GREY   = "\033[90m"

PROTO_COLORS = {
    "TCP":  CYAN,
    "UDP":  GREEN,
    "ICMP": YELLOW,
    "ARP":  MAGENTA,
    "DNS":  BLUE,
    "OTHER": GREY,
}


# ─── Statistics tracker ─────────────────────────────────────────────────────

class SnifferStats:
    def __init__(self):
        self.total        = 0
        self.by_proto     = defaultdict(int)
        self.by_src_ip    = defaultdict(int)
        self.start_time   = datetime.datetime.now()

    def record(self, proto: str, src_ip: str):
        self.total += 1
        self.by_proto[proto] += 1
        self.by_src_ip[src_ip] += 1

    def print_summary(self):
        elapsed = (datetime.datetime.now() - self.start_time).total_seconds()
        print(f"\n{BOLD}{'─'*60}")
        print(f"  CAPTURE SUMMARY")
        print(f"{'─'*60}{RESET}")
        print(f"  Total packets   : {BOLD}{self.total}{RESET}")
        print(f"  Duration        : {elapsed:.1f}s")
        print(f"\n  {BOLD}Protocol breakdown:{RESET}")
        for proto, count in sorted(self.by_proto.items(), key=lambda x: -x[1]):
            bar = "█" * min(count, 30)
            color = PROTO_COLORS.get(proto, GREY)
            print(f"    {color}{proto:<6}{RESET}  {bar} {count}")
        print(f"\n  {BOLD}Top 5 source IPs:{RESET}")
        top_ips = sorted(self.by_src_ip.items(), key=lambda x: -x[1])[:5]
        for ip, count in top_ips:
            print(f"    {CYAN}{ip:<20}{RESET}  {count} packets")
        print(f"{BOLD}{'─'*60}{RESET}\n")


stats = SnifferStats()


# ─── Packet decoder ─────────────────────────────────────────────────────────

def get_protocol(pkt) -> str:
    if pkt.haslayer(DNS):  return "DNS"
    if pkt.haslayer(TCP):  return "TCP"
    if pkt.haslayer(UDP):  return "UDP"
    if pkt.haslayer(ICMP): return "ICMP"
    if pkt.haslayer(ARP):  return "ARP"
    return "OTHER"


def decode_tcp_flags(flags: int) -> str:
    flag_map = {0x01: "FIN", 0x02: "SYN", 0x04: "RST",
                0x08: "PSH", 0x10: "ACK", 0x20: "URG"}
    return " ".join(v for k, v in flag_map.items() if flags & k) or "—"


def safe_payload_preview(pkt, max_bytes: int = 60) -> str:
    if pkt.haslayer(Raw):
        raw = bytes(pkt[Raw].load)
        printable = "".join(
            chr(b) if 32 <= b < 127 else "." for b in raw[:max_bytes]
        )
        return printable + ("…" if len(raw) > max_bytes else "")
    return ""


def reverse_dns(ip: str) -> str:
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        return ip


# ─── Main packet callback ────────────────────────────────────────────────────

def process_packet(pkt):
    proto  = get_protocol(pkt)
    color  = PROTO_COLORS.get(proto, GREY)
    ts     = datetime.datetime.now().strftime("%H:%M:%S.%f")[:-3]

    # ── IP layer ────────────────────────────────────────────────────────────
    if pkt.haslayer(IP):
        src_ip  = pkt[IP].src
        dst_ip  = pkt[IP].dst
        ttl     = pkt[IP].ttl
        pkt_len = pkt[IP].len
    elif pkt.haslayer(IPv6):
        src_ip  = pkt[IPv6].src
        dst_ip  = pkt[IPv6].dst
        ttl     = pkt[IPv6].hlim
        pkt_len = pkt[IPv6].plen
    elif pkt.haslayer(ARP):
        src_ip  = pkt[ARP].psrc
        dst_ip  = pkt[ARP].pdst
        ttl = pkt_len = "—"
    else:
        return   # skip non-IP/ARP frames

    stats.record(proto, str(src_ip))

    # ── Transport details ───────────────────────────────────────────────────
    src_port = dst_port = flags_str = seq = ack = ""
    if pkt.haslayer(TCP):
        src_port  = pkt[TCP].sport
        dst_port  = pkt[TCP].dport
        flags_str = decode_tcp_flags(int(pkt[TCP].flags))
        seq       = pkt[TCP].seq
        ack       = pkt[TCP].ack
    elif pkt.haslayer(UDP):
        src_port = pkt[UDP].sport
        dst_port = pkt[UDP].dport

    # ── DNS query / response ────────────────────────────────────────────────
    dns_info = ""
    if pkt.haslayer(DNS):
        dns = pkt[DNS]
        if dns.qd:
            dns_info = f" DNS-Q: {dns.qd.qname.decode(errors='replace').rstrip('.')}"
        elif dns.an:
            dns_info = f" DNS-R: {dns.an.rrname.decode(errors='replace').rstrip('.')}"

    # ── Payload ─────────────────────────────────────────────────────────────
    payload = safe_payload_preview(pkt)

    # ── Print packet line ───────────────────────────────────────────────────
    port_info = (f":{src_port} → :{dst_port}" if src_port else "")
    flag_info = (f"  [{flags_str}]" if flags_str else "")
    seq_info  = (f"  seq={seq} ack={ack}" if seq else "")

    print(f"{GREY}{ts}{RESET}  "
          f"{color}{BOLD}{proto:<5}{RESET}  "
          f"{CYAN}{src_ip}{RESET} → {CYAN}{dst_ip}{RESET}"
          f"{port_info}"
          f"{flag_info}"
          f"  len={pkt_len} ttl={ttl}"
          f"{seq_info}"
          f"{dns_info}")

    if payload:
        print(f"  {GREY}Payload: {payload}{RESET}")


# ─── Entry point ─────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="CodeAlpha Task 1 — Basic Network Sniffer",
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("-i", "--iface",  default=None,
                        help="Network interface to sniff on (default: auto)")
    parser.add_argument("-c", "--count",  type=int, default=20,
                        help="Number of packets to capture (0 = infinite)")
    parser.add_argument("-f", "--filter", default="ip or arp",
                        help="BPF filter string (e.g. 'tcp', 'udp port 53')")
    parser.add_argument("--list-ifaces",  action="store_true",
                        help="List available network interfaces and exit")
    args = parser.parse_args()

    if args.list_ifaces:
        print("Available interfaces:", ", ".join(get_if_list()))
        return

    print(f"{BOLD}{CYAN}")
    print("╔══════════════════════════════════════════════════════════╗")
    print("║         BASIC NETWORK SNIFFER — CodeAlpha Task 1         ║")
    print("╚══════════════════════════════════════════════════════════╝")
    print(f"{RESET}")
    print(f"  Interface : {args.iface or 'auto-detect'}")
    print(f"  Filter    : {args.filter}")
    print(f"  Packets   : {args.count if args.count else '∞ (press Ctrl+C to stop)'}")
    print(f"  Started   : {datetime.datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print(f"\n{'─'*60}\n")

    try:
        sniff(
            iface=args.iface,
            filter=args.filter,
            prn=process_packet,
            count=args.count,
            store=False,
        )
    except KeyboardInterrupt:
        pass
    except PermissionError:
        print(f"\n{RED}[!] Permission denied. Run with: sudo python3 network_sniffer.py{RESET}")
        return

    stats.print_summary()


if __name__ == "__main__":
    main()
