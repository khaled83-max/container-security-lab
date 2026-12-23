#!/usr/bin/env python3

import csv
import time
import threading
import ipaddress

from datetime import datetime, timezone
from pathlib import Path

from scapy.all import AsyncSniffer, IP, IPv6, TCP, UDP


# --------------------------------------------------
# Configuration
# --------------------------------------------------

INTERFACES = [
    "ens33",
]

OUTPUT_FILE = Path(
    "results/unsw/live_flows.csv"
)

FLOW_TIMEOUT = 30
CLEANUP_INTERVAL = 5


# --------------------------------------------------
# CSV schema
# --------------------------------------------------

FIELDS = [
    "timestamp",
    "flow_start",
    "flow_end",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "proto",
    "dur",
    "spkts",
    "dpkts",
    "sbytes",
    "dbytes",
    "rate",
    "smean",
    "dmean",
    "syn_packets",
    "ack_packets",
    "fin_packets",
    "rst_packets",
]


# --------------------------------------------------
# Global state
# --------------------------------------------------

flows = {}
lock = threading.Lock()


# --------------------------------------------------
# Helpers
# --------------------------------------------------

def get_packet_info(packet):

    if IP in packet:
        src_ip = packet[IP].src
        dst_ip = packet[IP].dst

    elif IPv6 in packet:
        src_ip = packet[IPv6].src
        dst_ip = packet[IPv6].dst

    else:
        return None

    if TCP in packet:
        protocol = "tcp"
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)
        flags = int(packet[TCP].flags)

    elif UDP in packet:
        protocol = "udp"
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)
        flags = 0

    else:
        return None

    return (
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        flags,
        len(packet),
        float(packet.time),
    )


def normalize_flow(src_ip, dst_ip, src_port, dst_port, protocol):

    forward = (
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        protocol,
    )

    reverse = (
        dst_ip,
        dst_port,
        src_ip,
        src_port,
        protocol,
    )

    return forward, reverse


# --------------------------------------------------
# Flow processing
# --------------------------------------------------

def process_packet(packet):

    info = get_packet_info(packet)

    if info is None:
        return

    (
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
        flags,
        packet_size,
        packet_time,
    ) = info

    forward_key, reverse_key = normalize_flow(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        protocol,
    )

    with lock:

        if forward_key in flows:
            key = forward_key
            is_forward = True

        elif reverse_key in flows:
            key = reverse_key
            is_forward = False

        else:
            key = forward_key
            is_forward = True

            flows[key] = {
                "first_seen": packet_time,
                "last_seen": packet_time,

                "spkts": 0,
                "dpkts": 0,

                "sbytes": 0,
                "dbytes": 0,

                "syn_packets": 0,
                "ack_packets": 0,
                "fin_packets": 0,
                "rst_packets": 0,
            }

        flow = flows[key]

        if is_forward:
            flow["spkts"] += 1
            flow["sbytes"] += packet_size
        else:
            flow["dpkts"] += 1
            flow["dbytes"] += packet_size

        flow["last_seen"] = max(
            flow["last_seen"],
            packet_time,
        )

        if flags & 0x02:
            flow["syn_packets"] += 1

        if flags & 0x10:
            flow["ack_packets"] += 1

        if flags & 0x01:
            flow["fin_packets"] += 1

        if flags & 0x04:
            flow["rst_packets"] += 1


# --------------------------------------------------
# Export
# --------------------------------------------------

def export_flow(key, flow):

    src_ip, src_port, dst_ip, dst_port, protocol = key

    duration = max(
        flow["last_seen"] - flow["first_seen"],
        0.0,
    )

    total_packets = flow["spkts"] + flow["dpkts"]
    total_bytes = flow["sbytes"] + flow["dbytes"]

    row = {
        "timestamp": datetime.now(timezone.utc).isoformat(),

        "flow_start": datetime.fromtimestamp(
            flow["first_seen"],
            timezone.utc,
        ).isoformat(),

        "flow_end": datetime.fromtimestamp(
            flow["last_seen"],
            timezone.utc,
        ).isoformat(),

        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "proto": protocol,

        "dur": duration,

        "spkts": flow["spkts"],
        "dpkts": flow["dpkts"],

        "sbytes": flow["sbytes"],
        "dbytes": flow["dbytes"],

        "rate": (
            total_packets / duration
            if duration > 0 else 0.0
        ),

        "smean": (
            flow["sbytes"] / flow["spkts"]
            if flow["spkts"] else 0.0
        ),

        "dmean": (
            flow["dbytes"] / flow["dpkts"]
            if flow["dpkts"] else 0.0
        ),

        "syn_packets": flow["syn_packets"],
        "ack_packets": flow["ack_packets"],
        "fin_packets": flow["fin_packets"],
        "rst_packets": flow["rst_packets"],
    }

    OUTPUT_FILE.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    file_exists = (
        OUTPUT_FILE.exists()
        and OUTPUT_FILE.stat().st_size > 0
    )

    with OUTPUT_FILE.open(
        "a",
        newline="",
        encoding="utf-8",
    ) as file:

        writer = csv.DictWriter(
            file,
            fieldnames=FIELDS,
        )

        if not file_exists:
            writer.writeheader()

        writer.writerow(row)

    print(
        f"[FLOW] {src_ip}:{src_port} -> "
        f"{dst_ip}:{dst_port} "
        f"proto={protocol} "
        f"packets={total_packets} "
        f"bytes={total_bytes} "
        f"duration={duration:.3f}s"
    )


# --------------------------------------------------
# Expiration
# --------------------------------------------------

def cleanup_flows():

    now = time.time()

    expired = []

    with lock:

        for key, flow in list(flows.items()):

            if now - flow["last_seen"] >= FLOW_TIMEOUT:

                expired.append((key, flow))
                del flows[key]

    for key, flow in expired:
        export_flow(key, flow)


# --------------------------------------------------
# Main
# --------------------------------------------------

def main():

    import os

    if os.geteuid() != 0:
        print("ERROR: Run with sudo.")
        return

    sniffers = []

    print("===== UNSW FLOW COLLECTOR =====")

    for interface in INTERFACES:

        try:

            sniffer = AsyncSniffer(
                iface=interface,
                prn=process_packet,
                store=False,
                filter="tcp or udp",
            )

            sniffer.start()
            sniffers.append(sniffer)

            print(f"[OK] Capturing on {interface}")

        except Exception as error:

            print(
                f"[ERROR] {interface}: {error}"
            )

    if not sniffers:
        print("No interfaces available.")
        return

    print(f"\nFlow timeout: {FLOW_TIMEOUT}s")
    print(f"Output: {OUTPUT_FILE}")
    print("Press CTRL+C to stop.\n")

    try:

        while True:

            time.sleep(CLEANUP_INTERVAL)
            cleanup_flows()

    except KeyboardInterrupt:

        print("\nStopping capture...")

    finally:

        for sniffer in sniffers:

            try:
                sniffer.stop()
            except Exception:
                pass

        with lock:

            remaining = list(flows.items())
            flows.clear()

        for key, flow in remaining:
            export_flow(key, flow)

        print("Collector stopped.")


if __name__ == "__main__":
    main()
