#!/usr/bin/env python3

import csv
import os
import time
import threading
import statistics
from collections import deque

from datetime import datetime, timezone
from pathlib import Path

from scapy.all import AsyncSniffer, IP, IPv6, TCP, UDP


# --------------------------------------------------
# Configuration
# --------------------------------------------------

INTERFACES = ["ens33"]

OUTPUT_FILE = Path("results/unsw/live_flows_v3_zero_dst_fixed.csv")

FLOW_TIMEOUT = 30
CLEANUP_INTERVAL = 5
MAX_TCP_SEQ_RANGES = 4096


# --------------------------------------------------
# CSV schema
# --------------------------------------------------

FIELDS = [
    "timestamp", "flow_start", "flow_end",
    "src_ip", "dst_ip", "src_port", "dst_port",
    "proto", "service", "state",

    "dur", "spkts", "dpkts", "sbytes", "dbytes",
    "rate", "smean", "dmean", "sload", "dload",

    "sttl", "dttl",
    "sloss", "dloss",
    "sinpkt", "dinpkt", "sjit", "djit",

    "swin", "dwin", "stcpb", "dtcpb",
    "tcprtt", "synack", "ackdat",

    "trans_depth", "response_body_len",
    "ct_srv_src", "ct_state_ttl", "ct_dst_ltm",
    "ct_src_dport_ltm", "ct_dst_sport_ltm",
    "ct_dst_src_ltm", "is_ftp_login", "ct_ftp_cmd",
    "ct_flw_http_mthd", "ct_src_ltm", "ct_srv_dst",
    "is_sm_ips_ports",

    "syn_packets", "ack_packets",
    "fin_packets", "rst_packets",
]


# --------------------------------------------------
# Global state
# --------------------------------------------------

flows = {}
lock = threading.Lock()

# Previous 99 finalized flows; current flow completes a 100-flow window.
connection_history = deque(maxlen=99)


# --------------------------------------------------
# Helpers
# --------------------------------------------------

def now_iso():
    return datetime.now(timezone.utc).isoformat()


def get_service(src_port, dst_port, protocol):
    ports = {src_port, dst_port}

    if protocol == "udp":
        if 53 in ports:
            return "dns"
        if 161 in ports:
            return "snmp"
        if 1812 in ports or 1813 in ports:
            return "radius"
        return "-"

    mapping = {
        20: "ftp-data",
        21: "ftp",
        22: "ssh",
        25: "smtp",
        53: "dns",
        80: "http",
        110: "pop3",
        161: "snmp",
    }

    for port, service in mapping.items():
        if port in ports:
            return service

    # HTTPS is deliberately mapped to "-":
    # the trained UNSW encoder has no "https" category.
    return "-"


def get_packet_info(packet):

    if IP in packet:
        ip = packet[IP]
        src_ip = ip.src
        dst_ip = ip.dst
        ttl = int(ip.ttl)

    elif IPv6 in packet:
        ip = packet[IPv6]
        src_ip = ip.src
        dst_ip = ip.dst
        ttl = int(ip.hlim)

    else:
        return None

    if TCP in packet:
        tcp = packet[TCP]

        protocol = "tcp"
        src_port = int(tcp.sport)
        dst_port = int(tcp.dport)
        flags = int(tcp.flags)

        tcp_window = int(tcp.window)
        tcp_seq = int(tcp.seq)
        tcp_ack = int(tcp.ack)
        raw_payload = bytes(tcp.payload)

        # Calculate actual TCP payload length from the declared IP length.
        # This excludes Ethernet padding exposed by Scapy.
        if tcp.dataofs is None:
            declared_payload_len = 0

        else:
            tcp_header_len = int(tcp.dataofs) * 4

            if IP in packet:
                ip_header_len = int(ip.ihl) * 4
                declared_ip_len = ip.len

                if declared_ip_len is None:
                    declared_payload_len = 0
                else:
                    declared_payload_len = (
                        int(declared_ip_len)
                        - ip_header_len
                        - tcp_header_len
                    )

            else:
                declared_ip_len = ip.plen

                if declared_ip_len is None:
                    declared_payload_len = 0
                else:
                    extension_header_len = (
                        len(bytes(ip.payload)) - len(bytes(tcp))
                    )

                    declared_payload_len = (
                        int(declared_ip_len)
                        - extension_header_len
                        - tcp_header_len
                    )

        payload_len = max(
            0,
            min(len(raw_payload), declared_payload_len)
        )
        payload = raw_payload[:payload_len]

    elif UDP in packet:
        udp = packet[UDP]

        protocol = "udp"
        src_port = int(udp.sport)
        dst_port = int(udp.dport)
        flags = 0

        tcp_window = None
        tcp_seq = None
        tcp_ack = None
        payload_len = 0

    else:
        return None

    return {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "proto": protocol,
        "flags": flags,
        "size": len(packet),
        "time": float(packet.time),
        "ttl": ttl,
        "window": tcp_window,
        "seq": tcp_seq,
        "ack": tcp_ack,
        "payload_len": payload_len,
        "payload": payload if protocol == "tcp" else b"",
    }


def normalize_flow(src_ip, dst_ip, src_port, dst_port, protocol):

    forward = (
        src_ip, src_port,
        dst_ip, dst_port,
        protocol,
    )

    reverse = (
        dst_ip, dst_port,
        src_ip, src_port,
        protocol,
    )

    return forward, reverse


def create_flow(packet_info):

    src_ip = packet_info["src_ip"]
    dst_ip = packet_info["dst_ip"]
    src_port = packet_info["src_port"]
    dst_port = packet_info["dst_port"]
    protocol = packet_info["proto"]

    service = get_service(src_port, dst_port, protocol)

    historical_features = calculate_connection_features(
        src_ip,
        dst_ip,
        src_port,
        dst_port,
        service,
    )

    return {
        "first_seen": packet_info["time"],
        "last_seen": packet_info["time"],

        "spkts": 0,
        "dpkts": 0,
        "sbytes": 0,
        "dbytes": 0,

        "src_timestamps": [],
        "dst_timestamps": [],

        "src_ttls": [],
        "dst_ttls": [],

        "swin": None,
        "dwin": None,

        "stcpb": None,
        "dtcpb": None,

        "src_seq_ranges": deque(maxlen=MAX_TCP_SEQ_RANGES),
        "dst_seq_ranges": deque(maxlen=MAX_TCP_SEQ_RANGES),
        "sloss": 0,
        "dloss": 0,

        "first_syn": None,
        "first_syn_direction": None,
        "first_syn_seq": None,
        "synack_seq": None,
        "synack_time": None,
        "final_ack_time": None,

        "syn_packets": 0,
        "ack_packets": 0,
        "fin_packets": 0,
        "rst_packets": 0,

        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "proto": protocol,
        "service": service,

        # Application-layer TCP stream tracking.
        "app_buffers": {
            "src": bytearray(),
            "dst": bytearray(),
        },
        "app_next_seq": {
            "src": None,
            "dst": None,
        },
        "app_pending_segments": {
            "src": [],
            "dst": [],
        },

        # HTTP observations.
        "http_request_count": 0,
        "http_method_count": 0,
        "http_response_body_lengths": [],
        "http_response_unframed": False,

        # FTP observations.
        "ftp_command_count": 0,
        "ftp_user_seen": False,
        "ftp_pass_seen": False,
        "ftp_login_success": False,

        "historical_features": historical_features,
    }


# --------------------------------------------------
# TCP retransmission approximation
# --------------------------------------------------

def record_tcp_sequence(flow, is_forward, info):

    if info["proto"] != "tcp":
        return

    payload_len = info["payload_len"]
    flags = info["flags"]

    # SYN and FIN each consume one sequence number.
    sequence_length = payload_len
    if flags & 0x02:
        sequence_length += 1
    if flags & 0x01:
        sequence_length += 1

    if sequence_length <= 0:
        return

    MOD = 1 << 32
    HALF_MOD = 1 << 31

    start = info["seq"] % MOD
    end = (start + sequence_length) % MOD

    ranges_key = (
        "src_seq_ranges" if is_forward
        else "dst_seq_ranges"
    )

    loss_key = "sloss" if is_forward else "dloss"

    ranges = flow[ranges_key]

    # Compare sequence ranges using signed modular distance.
    # This handles ranges crossing the 32-bit wraparound boundary.
    retransmission = False

    for previous_start, previous_end in ranges:
        previous_length = (previous_end - previous_start) % MOD

        if previous_length == 0 or previous_length >= HALF_MOD:
            continue

        start_offset = (start - previous_start) % MOD

        if start_offset < previous_length:
            retransmission = True
            break

        if start_offset >= HALF_MOD:
            previous_offset = (previous_start - start) % MOD
            if previous_offset < sequence_length:
                retransmission = True
                break

    if retransmission:
        flow[loss_key] += 1

    ranges.append((start, end))


# --------------------------------------------------
# TCP application stream reassembly
# --------------------------------------------------

def reassemble_tcp_payload(flow, direction, info):
    """
    Return newly contiguous TCP payload bytes.

    Handles ordinary retransmissions, overlapping segments,
    and out-of-order segments within a bounded pending queue.
    """

    payload = info["payload"]

    if not payload:
        return b""

    sequence = info["seq"]

    # TCP SYN consumes one sequence number before payload.
    if info["flags"] & 0x02:
        sequence += 1

    next_seq = flow["app_next_seq"][direction]

    if next_seq is None:
        flow["app_next_seq"][direction] = sequence + len(payload)
        return payload

    # Entire segment has already been received.
    if sequence + len(payload) <= next_seq:
        return b""

    # Trim bytes already received.
    if sequence < next_seq:
        overlap = next_seq - sequence
        payload = payload[overlap:]
        sequence = next_seq

    if not payload:
        return b""

    # Buffer segments arriving ahead of a missing sequence range.
    if sequence > next_seq:
        pending = flow["app_pending_segments"][direction]

        if len(pending) < 64 and sum(len(p[1]) for p in pending) < 262144:
            pending.append((sequence, payload))
            pending.sort(key=lambda item: item[0])

        return b""

    output = bytearray(payload)
    next_seq += len(payload)

    pending = flow["app_pending_segments"][direction]

    # Drain any segments that now connect to the contiguous stream.
    while pending:
        pending.sort(key=lambda item: item[0])
        pending_seq, pending_payload = pending[0]

        if pending_seq > next_seq:
            break

        pending.pop(0)

        overlap = next_seq - pending_seq

        if overlap >= len(pending_payload):
            continue

        new_bytes = pending_payload[overlap:]
        output.extend(new_bytes)
        next_seq += len(new_bytes)

    flow["app_next_seq"][direction] = next_seq

    return bytes(output)


# --------------------------------------------------
# HTTP request parsing
# --------------------------------------------------

HTTP_METHODS = {
    b"GET", b"POST", b"PUT", b"DELETE",
    b"HEAD", b"OPTIONS", b"PATCH", b"TRACE", b"CONNECT",
}


def parse_http_requests(flow, direction):
    """
    Parse complete HTTP/1.x requests from a reassembled TCP stream.
    Incomplete requests remain buffered for subsequent packets.
    """

    if flow.get("service") != "http":
        return

    buffer = flow["app_buffers"][direction]

    while buffer:
        header_end = buffer.find(b"\r\n\r\n")

        if header_end == -1:
            if len(buffer) > 65536:
                buffer.clear()
            break

        header = bytes(buffer[:header_end])
        lines = header.split(b"\r\n")

        if not lines:
            break

        parts = lines[0].split(b" ")

        if (
            len(parts) != 3
            or parts[0] not in HTTP_METHODS
            or not parts[2].startswith(b"HTTP/1.")
        ):
            # Not a recognizable HTTP request.
            break

        headers = {}

        for line in lines[1:]:
            if b":" in line:
                key, value = line.split(b":", 1)
                headers[key.strip().lower()] = value.strip()

        try:
            body_length = int(headers.get(b"content-length", b"0"))
        except ValueError:
            break

        if body_length < 0 or body_length > 1048576:
            break

        total_length = header_end + 4 + body_length

        if len(buffer) < total_length:
            break

        flow["http_request_count"] += 1

        if parts[0] in {b"GET", b"POST"}:
            flow["http_method_count"] += 1

        del buffer[:total_length]


def parse_chunked_body(buffer, body_start):
    """Return (decoded_body_length, bytes_consumed), or None if incomplete."""

    cursor = body_start
    body_length = 0

    while True:
        line_end = buffer.find(b"\r\n", cursor)

        if line_end == -1:
            return None

        size_text = bytes(buffer[cursor:line_end]).split(b";", 1)[0].strip()

        try:
            chunk_size = int(size_text, 16)
        except ValueError:
            return None

        cursor = line_end + 2

        if chunk_size == 0:
            if buffer[cursor:cursor + 2] == b"\r\n":
                return body_length, cursor + 2 - body_start

            trailer_end = buffer.find(b"\r\n\r\n", cursor)

            if trailer_end == -1:
                return None

            return body_length, trailer_end + 4 - body_start

        chunk_end = cursor + chunk_size

        if len(buffer) < chunk_end + 2:
            return None

        if buffer[chunk_end:chunk_end + 2] != b"\r\n":
            return None

        body_length += chunk_size
        cursor = chunk_end + 2


def parse_http_responses(flow, direction):
    """Parse complete, length-framed HTTP responses from the reverse stream."""

    if flow.get("service") != "http" or direction != "dst":
        return

    if flow["http_response_unframed"]:
        return

    buffer = flow["app_buffers"][direction]

    while buffer:
        header_end = buffer.find(b"\r\n\r\n")

        if header_end == -1:
            if len(buffer) > 65536:
                flow["http_response_body_lengths"].append(None)
                flow["http_response_unframed"] = True
                buffer.clear()
            break

        header = bytes(buffer[:header_end])
        lines = header.split(b"\r\n")

        if not lines:
            break

        parts = lines[0].split(b" ", 2)

        if (
            len(parts) < 2
            or not parts[0].startswith(b"HTTP/1.")
            or not parts[1].isdigit()
        ):
            break

        status = int(parts[1])
        headers = {}

        for line in lines[1:]:
            if b":" in line:
                key, value = line.split(b":", 1)
                headers[key.strip().lower()] = value.strip().lower()

        body_start = header_end + 4

        # These response types do not carry a response body.
        if 100 <= status < 200 or status in (204, 304):
            flow["http_response_body_lengths"].append(0)
            del buffer[:body_start]
            continue

        transfer_encoding = headers.get(b"transfer-encoding", b"")

        if b"chunked" in transfer_encoding:
            result = parse_chunked_body(buffer, body_start)

            if result is None:
                break

            body_length, consumed = result
            flow["http_response_body_lengths"].append(body_length)
            del buffer[:body_start + consumed]
            continue

        if b"content-length" in headers:
            try:
                body_length = int(headers[b"content-length"])
            except ValueError:
                flow["http_response_body_lengths"].append(None)
                flow["http_response_unframed"] = True
                buffer.clear()
                break

            if body_length < 0 or body_length > 1048576:
                flow["http_response_body_lengths"].append(None)
                flow["http_response_unframed"] = True
                buffer.clear()
                break

            total_length = body_start + body_length

            if len(buffer) < total_length:
                break

            flow["http_response_body_lengths"].append(body_length)
            del buffer[:total_length]
            continue

        # No reliable body boundary is available from these headers.
        flow["http_response_body_lengths"].append(None)
        flow["http_response_unframed"] = True
        buffer.clear()
        break


# --------------------------------------------------
# FTP control-channel parsing
# --------------------------------------------------

FTP_COMMANDS = {
    b"USER", b"PASS", b"ACCT", b"CWD", b"CDUP",
    b"SMNT", b"QUIT", b"REIN", b"PORT", b"PASV",
    b"TYPE", b"STRU", b"MODE", b"RETR", b"STOR",
    b"STOU", b"APPE", b"ALLO", b"REST", b"RNFR",
    b"RNTO", b"ABOR", b"DELE", b"RMD", b"MKD",
    b"PWD", b"LIST", b"NLST", b"SITE", b"SYST",
    b"STAT", b"HELP", b"NOOP", b"FEAT", b"OPTS",
    b"AUTH", b"PBSZ", b"PROT", b"CCC",
}


def parse_ftp_control(flow, direction):
    """Parse complete FTP control-channel lines."""

    if flow.get("service") != "ftp":
        return

    buffer = flow["app_buffers"][direction]

    while buffer:
        line_end = buffer.find(b"\r\n")

        if line_end == -1:
            if len(buffer) > 65536:
                buffer.clear()
            break

        line = bytes(buffer[:line_end]).strip()
        del buffer[:line_end + 2]

        if not line:
            continue

        if direction == "src":
            # Client-to-server FTP command.
            parts = line.split(None, 1)
            command = parts[0].upper()

            if command not in FTP_COMMANDS:
                continue

            flow["ftp_command_count"] += 1

            if command == b"USER":
                flow["ftp_user_seen"] = True
                flow["ftp_pass_seen"] = False
                flow["ftp_login_success"] = False

            elif command == b"PASS":
                if flow["ftp_user_seen"]:
                    flow["ftp_pass_seen"] = True
                    flow["ftp_login_success"] = False

        else:
            # Server-to-client FTP response.
            if len(line) < 3 or not line[:3].isdigit():
                continue

            code = int(line[:3])

            if code == 230:
                if flow["ftp_user_seen"] and flow["ftp_pass_seen"]:
                    flow["ftp_login_success"] = True

            elif code == 530:
                flow["ftp_login_success"] = False


# --------------------------------------------------
# Packet processing
# --------------------------------------------------

def process_packet(packet):

    info = get_packet_info(packet)

    if info is None:
        return

    forward_key, reverse_key = normalize_flow(
        info["src_ip"],
        info["dst_ip"],
        info["src_port"],
        info["dst_port"],
        info["proto"],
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
            flows[key] = create_flow(info)

        flow = flows[key]

        if is_forward:
            flow["spkts"] += 1
            flow["sbytes"] += info["size"]
            flow["src_timestamps"].append(info["time"])
            flow["src_ttls"].append(info["ttl"])

            if info["window"] is not None and flow["swin"] is None:
                flow["swin"] = info["window"]

            if info["seq"] is not None and flow["stcpb"] is None:
                flow["stcpb"] = info["seq"]

        else:
            flow["dpkts"] += 1
            flow["dbytes"] += info["size"]
            flow["dst_timestamps"].append(info["time"])
            flow["dst_ttls"].append(info["ttl"])

            if info["window"] is not None and flow["dwin"] is None:
                flow["dwin"] = info["window"]

            if info["seq"] is not None and flow["dtcpb"] is None:
                flow["dtcpb"] = info["seq"]

        flow["last_seen"] = max(
            flow["last_seen"],
            info["time"],
        )

        flags = info["flags"]

        direction = "src" if is_forward else "dst"

        if flags & 0x02:
            flow["syn_packets"] += 1

            if not (flags & 0x10):
                if flow["first_syn"] is None:
                    flow["first_syn"] = info["time"]
                    flow["first_syn_direction"] = direction
                    flow["first_syn_seq"] = info["seq"]

            elif flow["first_syn"] is not None:
                expected_ack = (
                    (flow["first_syn_seq"] + 1) & 0xFFFFFFFF
                    if flow["first_syn_seq"] is not None
                    else None
                )

                if (
                    direction != flow["first_syn_direction"]
                    and flow["synack_time"] is None
                    and info["time"] >= flow["first_syn"]
                    and expected_ack is not None
                    and info["ack"] == expected_ack
                ):
                    flow["synack_time"] = info["time"]
                    flow["synack_seq"] = info["seq"]

        if flags & 0x10:
            flow["ack_packets"] += 1

            if (
                flow["synack_time"] is not None
                and direction == flow["first_syn_direction"]
                and flow["final_ack_time"] is None
                and not (flags & 0x02)
                and info["time"] >= flow["synack_time"]
                and flow["synack_seq"] is not None
                and flow["first_syn_seq"] is not None
                and info["ack"] == (
                    (flow["synack_seq"] + 1) & 0xFFFFFFFF
                )
                and info["seq"] == (
                    (flow["first_syn_seq"] + 1) & 0xFFFFFFFF
                )
            ):
                flow["final_ack_time"] = info["time"]

        if flags & 0x01:
            flow["fin_packets"] += 1

        if flags & 0x04:
            flow["rst_packets"] += 1

        record_tcp_sequence(flow, is_forward, info)

        # Reassemble TCP payload for application-layer inspection.
        if info["proto"] == "tcp":
            app_data = reassemble_tcp_payload(flow, direction, info)

            if app_data:
                app_buffer = flow["app_buffers"][direction]

                max_buffer_size = 1024 * 1024
                available = max_buffer_size - len(app_buffer)

                if available > 0:
                    app_buffer.extend(app_data[:available])

                    if flow.get("service") == "http":
                        if direction == "src":
                            parse_http_requests(flow, direction)
                        else:
                            parse_http_responses(flow, direction)

                    elif flow.get("service") == "ftp":
                        parse_ftp_control(flow, direction)


# --------------------------------------------------
# Timing features
# --------------------------------------------------

def timing_features(timestamps):

    timestamps = sorted(timestamps)

    if len(timestamps) < 2:
        return None, None

    intervals = [
        timestamps[i] - timestamps[i - 1]
        for i in range(1, len(timestamps))
    ]

    mean_interval = statistics.mean(intervals)

    if len(intervals) < 2:
        jitter = None
    else:
        differences = [
            abs(intervals[i] - intervals[i - 1])
            for i in range(1, len(intervals))
        ]
        jitter = statistics.mean(differences)

    return mean_interval, jitter


def mean_or_none(values):

    return statistics.mean(values) if values else None


# --------------------------------------------------
# State approximation
# --------------------------------------------------

def identify_state(flow):

    if flow["proto"] == "udp":
        return "INT"

    if flow["rst_packets"]:
        return "RST"

    if flow["fin_packets"]:
        return "FIN"

    if flow["syn_packets"] >= 2 and flow["ack_packets"]:
        return "CON"

    if flow["syn_packets"]:
        return "REQ"

    return "INT"


def calculate_ct_state_ttl(state, sttl, dttl):

    if sttl is None or dttl is None:
        return None

    if (
        state == "FIN"
        and sttl in [62, 63, 254, 255]
        and dttl in [252, 253]
    ):
        return 1

    if (
        state == "INT"
        and sttl in [0, 62, 254]
        and dttl == 0
    ):
        return 2

    if (
        state == "CON"
        and sttl in [62, 254]
        and dttl in [60, 252, 253]
    ):
        return 3

    if (
        state == "ACC"
        and sttl == 254
        and dttl == 252
    ):
        return 4

    if (
        state == "CLO"
        and sttl == 254
        and dttl == 252
    ):
        return 5

    if (
        state == "REQ"
        and sttl == 254
        and dttl == 0
    ):
        return 6

    return 0


# --------------------------------------------------
# Historical connection features
# --------------------------------------------------

def calculate_connection_features(
    src_ip, dst_ip, src_port, dst_port, service
):
    current = {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "service": service,
    }

    window = (list(connection_history) + [current])[-100:]

    features = {
        "ct_srv_src": sum(
            x["service"] == service and x["src_ip"] == src_ip
            for x in window
        ),
        "ct_srv_dst": sum(
            x["service"] == service and x["dst_ip"] == dst_ip
            for x in window
        ),
        "ct_dst_ltm": sum(x["dst_ip"] == dst_ip for x in window),
        "ct_src_ltm": sum(x["src_ip"] == src_ip for x in window),
        "ct_src_dport_ltm": sum(
            x["src_ip"] == src_ip and x["dst_port"] == dst_port
            for x in window
        ),
        "ct_dst_sport_ltm": sum(
            x["dst_ip"] == dst_ip and x["src_port"] == src_port
            for x in window
        ),
        "ct_dst_src_ltm": sum(
            x["src_ip"] == src_ip and x["dst_ip"] == dst_ip
            for x in window
        ),
    }

    connection_history.append(current)
    return features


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

    sinpkt, sjit = timing_features(flow["src_timestamps"])
    dinpkt, djit = timing_features(flow["dst_timestamps"])

    synack = None
    ackdat = None
    tcprtt = None

    if (
        flow["first_syn"] is not None
        and flow["synack_time"] is not None
    ):
        synack = (
            flow["synack_time"] - flow["first_syn"]
        )

    if (
        flow["synack_time"] is not None
        and flow["final_ack_time"] is not None
    ):
        ackdat = (
            flow["final_ack_time"] - flow["synack_time"]
        )

    if synack is not None and ackdat is not None:
        tcprtt = synack + ackdat

    service = get_service(
        src_port,
        dst_port,
        protocol,
    )

    state = identify_state(flow)
    sttl = mean_or_none(flow["src_ttls"])
    dttl = mean_or_none(flow["dst_ttls"])

    # UNSW-NB15 convention: no observed destination packets
    # are represented by zero destination TTL.
    if dttl is None and flow["dpkts"] == 0:
        dttl = 0

    ct_state_ttl = calculate_ct_state_ttl(
        state,
        sttl,
        dttl,
    )

    row = {
        "timestamp": now_iso(),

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
        "service": service,
        "state": state,

        "dur": duration,

        "spkts": flow["spkts"],
        "dpkts": flow["dpkts"],
        "sbytes": flow["sbytes"],
        "dbytes": flow["dbytes"],

        "rate": (
            total_packets / duration
            if duration > 0 else None
        ),

        "smean": (
            flow["sbytes"] / flow["spkts"]
            if flow["spkts"] else None
        ),

        "dmean": (
            flow["dbytes"] / flow["dpkts"]
            if flow["dpkts"] else 0
        ),

        "sload": (
            flow["sbytes"] * 8 / duration
            if duration > 0 else None
        ),

        "dload": (
            flow["dbytes"] * 8 / duration
            if duration > 0 else None
        ),

        "sttl": sttl,
        "dttl": dttl,

        "sloss": flow["sloss"] if protocol == "tcp" else 0,
        "dloss": flow["dloss"] if protocol == "tcp" else 0,

        "sinpkt": sinpkt,
        "dinpkt": dinpkt,
        "sjit": sjit,
        "djit": djit,

        "swin": flow["swin"] if protocol == "tcp" else 0,
        "dwin": flow["dwin"] if protocol == "tcp" else 0,
        "stcpb": flow["stcpb"] if protocol == "tcp" else 0,
        "dtcpb": flow["dtcpb"] if protocol == "tcp" else 0,

        "tcprtt": tcprtt if protocol == "tcp" else 0,
        "synack": synack if protocol == "tcp" else 0,
        "ackdat": ackdat if protocol == "tcp" else 0,

        # HTTP application-layer features.
        "trans_depth": (
            flow["http_request_count"]
            if service == "http" else 0
        ),

        "response_body_len": (
            sum(flow["http_response_body_lengths"])
            if (
                service == "http"
                and flow["http_response_body_lengths"]
                and all(
                    value is not None
                    for value in flow["http_response_body_lengths"]
                )
            )
            else (None if service == "http" else 0)
        ),

        "ct_state_ttl": ct_state_ttl,

        # Non-applicable application features use zero, as in UNSW-NB15.
        "is_ftp_login": (
            int(flow["ftp_login_success"])
            if service == "ftp" else 0
        ),

        "ct_ftp_cmd": (
            flow["ftp_command_count"]
            if service == "ftp" else 0
        ),

        "ct_flw_http_mthd": (
            flow["http_method_count"]
            if service == "http" else 0
        ),
        **flow["historical_features"],

        "is_sm_ips_ports": int(
            src_ip == dst_ip and src_port == dst_port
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

    if file_exists:
        with OUTPUT_FILE.open(
            "r",
            newline="",
            encoding="utf-8",
        ) as existing_file:

            existing_header = next(
                csv.reader(existing_file),
                [],
            )

        if existing_header != FIELDS:
            raise RuntimeError(
                "CSV header mismatch. Refusing to append."
            )

    with OUTPUT_FILE.open(
        "a",
        newline="",
        encoding="utf-8",
    ) as output:

        writer = csv.DictWriter(
            output,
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

    if os.geteuid() != 0:
        print("ERROR: Run with sudo.")
        return

    sniffers = []

    print("===== UNSW FLOW COLLECTOR V2 =====")
    print(f"Output: {OUTPUT_FILE}")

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
            print(f"[ERROR] {interface}: {error}")

    if not sniffers:
        print("No interfaces available.")
        return

    print(f"Flow timeout: {FLOW_TIMEOUT}s")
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
