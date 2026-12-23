#!/usr/bin/env python3

import os
import json
import ipaddress
import threading
from datetime import datetime, timezone
from pathlib import Path

from scapy.all import AsyncSniffer, IP, IPv6, UDP

INTERFACE = "br-ef628e5578b1"
SUBNET = ipaddress.ip_network("172.18.0.0/16")
OUTPUT = Path("dataset/realtime/raw/udp_packet_diagnostics.jsonl")

write_lock = threading.Lock()
packet_count = 0


def process_packet(packet):
    global packet_count

    if UDP not in packet:
        return

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst
        ip_version = 4
    elif IPv6 in packet:
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst
        ip_version = 6
    else:
        return

    if ip_version == 4:
        src_inside = ipaddress.ip_address(src_ip) in SUBNET
        dst_inside = ipaddress.ip_address(dst_ip) in SUBNET
    else:
        src_inside = dst_inside = False

    if src_inside and dst_inside:
        direction = "internal"
    elif src_inside:
        direction = "outgoing"
    elif dst_inside:
        direction = "incoming"
    else:
        direction = "other"

    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "interface": INTERFACE,
        "ip_version": ip_version,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": int(packet[UDP].sport),
        "dst_port": int(packet[UDP].dport),
        "udp_length": int(packet[UDP].len or 0),
        "packet_length": len(packet),
        "direction": direction,
    }

    with write_lock:
        with OUTPUT.open("a") as f:
            f.write(json.dumps(record) + "\n")
        packet_count += 1

        if packet_count % 10 == 0:
            print(f"[UDP] Captured {packet_count} packets", flush=True)


def main():
    if os.geteuid() != 0:
        print("Run with sudo.")
        return

    if not Path("/sys/class/net", INTERFACE).exists():
        print(f"Interface not found: {INTERFACE}")
        return

    OUTPUT.parent.mkdir(parents=True, exist_ok=True)

    print("===== UDP DIAGNOSTIC COLLECTOR =====")
    print(f"Interface: {INTERFACE}")
    print(f"Subnet: {SUBNET}")
    print(f"Output: {OUTPUT}")
    print("Capturing UDP packets. Press Ctrl+C to stop.")

    sniffer = AsyncSniffer(
        iface=INTERFACE,
        filter="udp",
        prn=process_packet,
        store=False,
    )

    try:
        sniffer.start()
        while sniffer.running:
            sniffer.join(timeout=1)
    except KeyboardInterrupt:
        print("\nStopping capture...")
    finally:
        if sniffer.running:
            sniffer.stop()

    print(f"Total UDP packets captured: {packet_count}")
    print(f"Saved to: {OUTPUT}")


if __name__ == "__main__":
    main()
