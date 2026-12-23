
#!/usr/bin/env python3

import os
import csv
import time
import threading
import ipaddress

from datetime import datetime, timezone
from pathlib import Path

from scapy.all import (
    AsyncSniffer,
    IP,
    IPv6,
    TCP,
    UDP,
    ICMP,
    get_if_addr,
)


# --------------------------------------------------
# Configuration
# --------------------------------------------------

VULNLAB_SUBNET = ipaddress.ip_network("172.18.0.0/16")

INTERFACES = {
    "ens33": {
        "source": "ubuntu_vm",
        "output": "dataset/realtime/features/ubuntu_network_features_benign_2.csv",
        "direction": "local_ip",
    },

    "docker0": {
        "source": "docker_bridge",
        "output": "dataset/realtime/features/docker_network_features_benign_2.csv",
        "direction": "local_ip",
    },

    "br-ef628e5578b1": {
        "source": "vulnlab_bridge",
        "output": "dataset/realtime/features/vulnlab_network_features_benign_2.csv",
        "direction": "subnet",
        "subnet": VULNLAB_SUBNET,
    },
}

WINDOW_SECONDS = 10


# --------------------------------------------------
# CSV fields
# --------------------------------------------------

FIELDS = [
    "timestamp",
    "window_start",
    "window_end",
    "source",
    "interface",
    "total_packets",
    "total_bytes",
    "tcp_packets",
    "udp_packets",
    "icmp_packets",
    "icmpv6_packets",
    "other_packets",
    "incoming_packets",
    "outgoing_packets",
    "internal_packets",
    "other_direction_packets",
    "unique_src_ips",
    "unique_dst_ips",
    "unique_observed_dst_ports",
    "syn_packets",
    "rst_packets",
    "fin_packets",
]


# --------------------------------------------------
# Feature counters
# --------------------------------------------------

def new_stats():
    return {
        "total_packets": 0,
        "total_bytes": 0,

        "tcp_packets": 0,
        "udp_packets": 0,
        "icmp_packets": 0,
        "icmpv6_packets": 0,
        "other_packets": 0,

        "incoming_packets": 0,
        "outgoing_packets": 0,
        "internal_packets": 0,
        "other_direction_packets": 0,

        "src_ips": set(),
        "dst_ips": set(),
        "dst_ports": set(),

        "syn_packets": 0,
        "rst_packets": 0,
        "fin_packets": 0,
    }


stats = {
    interface: new_stats()
    for interface in INTERFACES
}

locks = {
    interface: threading.Lock()
    for interface in INTERFACES
}

local_ips = {}


# --------------------------------------------------
# Direction classification
# --------------------------------------------------

def classify_direction(src_ip, dst_ip, interface):

    config = INTERFACES[interface]

    if not src_ip or not dst_ip:
        return "other"

    if config["direction"] == "subnet":

        subnet = config["subnet"]

        src_inside = (
            ipaddress.ip_address(src_ip) in subnet
        )

        dst_inside = (
            ipaddress.ip_address(dst_ip) in subnet
        )

        if src_inside and dst_inside:
            return "internal"

        elif src_inside and not dst_inside:
            return "outgoing"

        elif dst_inside and not src_inside:
            return "incoming"

        return "other"

    local_ip = local_ips.get(interface)

    if src_ip == local_ip:
        return "outgoing"

    elif dst_ip == local_ip:
        return "incoming"

    return "other"


# --------------------------------------------------
# Packet processing
# --------------------------------------------------

def process_packet(packet, interface):

    with locks[interface]:

        data = stats[interface]

        data["total_packets"] += 1
        data["total_bytes"] += len(packet)

        src_ip = None
        dst_ip = None

        if IP in packet:

            src_ip = packet[IP].src
            dst_ip = packet[IP].dst

        elif IPv6 in packet:

            src_ip = packet[IPv6].src
            dst_ip = packet[IPv6].dst

        if src_ip:
            data["src_ips"].add(src_ip)

        if dst_ip:
            data["dst_ips"].add(dst_ip)

        direction = classify_direction(
            src_ip,
            dst_ip,
            interface
        )

        if direction == "incoming":
            data["incoming_packets"] += 1

        elif direction == "outgoing":
            data["outgoing_packets"] += 1

        elif direction == "internal":
            data["internal_packets"] += 1

        else:
            data["other_direction_packets"] += 1

        # Protocol classification
        if TCP in packet:

            data["tcp_packets"] += 1

            tcp = packet[TCP]

            data["dst_ports"].add(int(tcp.dport))

            flags = int(tcp.flags)

            if flags & 0x02:
                data["syn_packets"] += 1

            if flags & 0x04:
                data["rst_packets"] += 1

            if flags & 0x01:
                data["fin_packets"] += 1

        elif UDP in packet:

            data["udp_packets"] += 1

            data["dst_ports"].add(
                int(packet[UDP].dport)
            )

        elif ICMP in packet:

            data["icmp_packets"] += 1

        elif IPv6 in packet and packet[IPv6].nh == 58:

            data["icmpv6_packets"] += 1

        else:

            data["other_packets"] += 1


# --------------------------------------------------
# CSV output
# --------------------------------------------------

def write_window(interface, window_start, window_end):

    with locks[interface]:

        snapshot = stats[interface]
        stats[interface] = new_stats()

    config = INTERFACES[interface]

    output_path = Path(config["output"])

    output_path.parent.mkdir(
        parents=True,
        exist_ok=True
    )

    row = {
        "timestamp": datetime.now(timezone.utc).isoformat(),

        "window_start": window_start,
        "window_end": window_end,

        "source": config["source"],
        "interface": interface,

        "total_packets": snapshot["total_packets"],
        "total_bytes": snapshot["total_bytes"],

        "tcp_packets": snapshot["tcp_packets"],
        "udp_packets": snapshot["udp_packets"],
        "icmp_packets": snapshot["icmp_packets"],
        "icmpv6_packets": snapshot["icmpv6_packets"],
        "other_packets": snapshot["other_packets"],

        "incoming_packets": snapshot["incoming_packets"],
        "outgoing_packets": snapshot["outgoing_packets"],
        "internal_packets": snapshot["internal_packets"],
        "other_direction_packets": snapshot["other_direction_packets"],

        "unique_src_ips": len(snapshot["src_ips"]),
        "unique_dst_ips": len(snapshot["dst_ips"]),
        "unique_observed_dst_ports": len(snapshot["dst_ports"]),

        "syn_packets": snapshot["syn_packets"],
        "rst_packets": snapshot["rst_packets"],
        "fin_packets": snapshot["fin_packets"],
    }

    file_exists = (
        output_path.exists()
        and output_path.stat().st_size > 0
    )

    if file_exists:
        with output_path.open("r", newline="") as existing_file:
            existing_fields = next(csv.reader(existing_file), [])

        if existing_fields != FIELDS:
            raise ValueError(
                f"CSV schema mismatch in {output_path}. "
                "Use a new output file or migrate the old CSV first."
            )

    with output_path.open("a", newline="") as csvfile:

        writer = csv.DictWriter(
            csvfile,
            fieldnames=FIELDS
        )

        if not file_exists:
            writer.writeheader()

        writer.writerow(row)

    print(
        f"[{interface}] "
        f"packets={row['total_packets']} "
        f"bytes={row['total_bytes']} "
        f"TCP={row['tcp_packets']} "
        f"UDP={row['udp_packets']} "
        f"in={row['incoming_packets']} "
        f"out={row['outgoing_packets']} "
        f"internal={row['internal_packets']} "
        f"other={row['other_direction_packets']}"
    )


# --------------------------------------------------
# Main
# --------------------------------------------------

def main():

    if os.geteuid() != 0:

        print("ERROR: Run this script with sudo.")
        return

    print("===== UBUNTU REAL-TIME NETWORK COLLECTOR =====")

    sniffers = []
    active_interfaces = []

    for interface, config in INTERFACES.items():

        try:

            if config["direction"] == "local_ip":

                local_ips[interface] = get_if_addr(
                    interface
                )

                print(
                    f"Interface: {interface} | "
                    f"IP: {local_ips[interface]}"
                )

            else:

                print(
                    f"Interface: {interface} | "
                    f"Subnet: {config['subnet']}"
                )

            sniffer = AsyncSniffer(
                iface=interface,

                prn=lambda packet, iface=interface:
                    process_packet(packet, iface),

                store=False,
            )

            sniffer.start()

            sniffers.append(sniffer)
            active_interfaces.append(interface)

            print(
                f"[OK] Capturing on {interface}"
            )

        except Exception as error:

            print(
                f"[ERROR] Could not start "
                f"{interface}: {error}"
            )

    if not sniffers:

        print("No interfaces could be monitored.")
        return

    print(
        f"\nFeature window: {WINDOW_SECONDS} seconds"
    )

    print(
        "Active interfaces:",
        ", ".join(active_interfaces)
    )

    print("Press CTRL+C to stop.\n")

    window_start = datetime.now(
        timezone.utc
    ).isoformat()

    try:

        while True:

            time.sleep(WINDOW_SECONDS)

            window_end = datetime.now(
                timezone.utc
            ).isoformat()

            for interface in active_interfaces:

                write_window(
                    interface,
                    window_start,
                    window_end
                )

            window_start = window_end

    except KeyboardInterrupt:

        print("\nStopping capture...")

    finally:

        for sniffer in sniffers:

            try:
                sniffer.stop()

            except Exception:
                pass

        window_end = datetime.now(
            timezone.utc
        ).isoformat()

        for interface in active_interfaces:

            write_window(
                interface,
                window_start,
                window_end
            )

        print(
            "Collector stopped. CSV files saved."
        )


if __name__ == "__main__":

    main()
