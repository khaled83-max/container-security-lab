#!/usr/bin/env python3

import argparse
import csv
import heapq
import itertools
import json
import math
import os
import socket
import struct
import subprocess
import time
import threading
import statistics
import random
from collections import Counter, OrderedDict, deque
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from ipaddress import ip_address, ip_network
from pathlib import Path
from uuid import uuid4

from scapy.all import AsyncSniffer, IP, IPv6, TCP, UDP
from scapy.interfaces import resolve_iface

if __package__:
    from . import raw_capture
else:
    import raw_capture


# --------------------------------------------------
# Configuration
# --------------------------------------------------

COLLECTOR_VERSION = "V3"
SCHEMA_VERSION = "3.2"  # Legacy Scapy API. The live CLI uses raw_capture.SCHEMA_VERSION.
CAPTURE_FILTER = "tcp or udp"

FLOW_TIMEOUT = 30
CLEANUP_INTERVAL = 1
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

    # Diagnostics only; the model selects its 42 named inputs.
    "handshake_status", "handshake_complete", "capture_incomplete",
    "tcp_payload_bytes_src", "tcp_payload_bytes_dst",
    "http_request_seen", "http_response_seen", "http_parse_status",
    "orphan_response", "direction_source", "direction_confidence",
    "sttl_min", "sttl_max", "dttl_min", "dttl_max", "ttl_variation_seen",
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
        "truncated": (
            (getattr(packet, "wirelen", None) or 0) > len(packet)
            or (protocol == "tcp" and declared_payload_len > payload_len)
        ),
    }


def extract_packet_info(packet, timestamp=None):
    if isinstance(packet, bytes):
        return raw_capture.decode_frame(packet, time.time() if timestamp is None else timestamp)
    return get_packet_info(packet)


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


@dataclass(slots=True)
class DirectionStats:
    count: int = 0
    first: float = 0.0
    last: float = 0.0
    interval: float = 0.0
    mean_interval: float = 0.0
    mean_jitter: float = 0.0
    ttl: int = 0
    minimum: int = 0
    maximum: int = 0

    def add(self, stamp, ttl):
        if not self.count:
            self.first = stamp
            self.ttl = self.minimum = self.maximum = ttl
        else:
            delta = stamp - self.last
            self.mean_interval += (delta - self.mean_interval) / self.count
            if self.count > 1:
                change = abs(delta - self.interval)
                self.mean_jitter += (change - self.mean_jitter) / (self.count - 1)
            self.interval = delta
            self.minimum = min(self.minimum, ttl)
            self.maximum = max(self.maximum, ttl)
        self.last = stamp
        self.count += 1

    def timing(self):
        return self.mean_interval * 1000.0, self.mean_jitter * 1000.0


def create_flow(packet_info):

    src_ip = packet_info["src_ip"]
    dst_ip = packet_info["dst_ip"]
    src_port = packet_info["src_port"]
    dst_port = packet_info["dst_port"]
    protocol = packet_info["proto"]

    service = get_service(src_port, dst_port, protocol)

    flow = {
        "first_seen": packet_info["time"],
        "last_seen": packet_info["time"],
        "first_flags": packet_info["flags"],
        "reset_stage": None,
        "closed_at": None,
        "fin_directions": 0,
        "truncated": False,

        "spkts": 0,
        "dpkts": 0,
        "sbytes": 0,
        "dbytes": 0,

        "src_stats": DirectionStats(),
        "dst_stats": DirectionStats(),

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
        "tcp_payload_bytes_src": 0,
        "tcp_payload_bytes_dst": 0,
        "buffered": 0,
        "payload_truncated": False,

        # HTTP observations.
        "http_request_seen": False,
        "http_response_seen": False,
        "http_parse_error": False,
        "http_request_count": 0,
        "http_method_count": 0,
        "http_response_count": 0,
        "http_body_total": 0,
        "http_response_unframed": False,

        # FTP observations.
        "ftp_command_count": 0,
        "ftp_user_seen": False,
        "ftp_pass_seen": False,
        "ftp_login_success": False,

    }
    if protocol == "tcp" and service in ("http", "ftp"):
        flow["app_buffers"] = {"src": bytearray(), "dst": bytearray()}
        flow["app_next_seq"] = {"src": None, "dst": None}
        flow["app_pending_segments"] = {"src": [], "dst": []}
    return flow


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

        if len(pending) < 64 and sum(len(p[1]) for p in pending) + len(payload) <= 262144:
            pending.append((sequence, payload))
            pending.sort(key=lambda item: item[0])
        else:
            flow["payload_truncated"] = flow["truncated"] = True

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
                flow["http_parse_error"] = True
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
            flow["http_parse_error"] = True
            break

        flow["http_request_seen"] = True
        headers = {}

        for line in lines[1:]:
            if b":" in line:
                key, value = line.split(b":", 1)
                headers[key.strip().lower()] = value.strip()

        try:
            body_length = int(headers.get(b"content-length", b"0"))
        except ValueError:
            flow["http_parse_error"] = True
            break

        if body_length < 0 or body_length > 1048576:
            flow["http_parse_error"] = True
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

        if chunk_size < 0:
            return None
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
        if buffer.startswith(b"HTTP/1."):
            flow["http_response_seen"] = True
        header_end = buffer.find(b"\r\n\r\n")

        if header_end == -1:
            if len(buffer) > 65536:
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
            or len(parts[1]) != 3
            or not parts[1].isdigit()
        ):
            flow["http_parse_error"] = True
            break

        status = int(parts[1])
        headers = {}

        for line in lines[1:]:
            if b":" in line:
                key, value = line.split(b":", 1)
                headers[key.strip().lower()] = value.strip().lower()

        body_start = header_end + 4

        # An interim response does not complete the outstanding request.
        if 100 <= status < 200:
            del buffer[:body_start]
            continue
        if status in (204, 304):
            flow["http_response_count"] += 1
            del buffer[:body_start]
            continue

        transfer_encoding = headers.get(b"transfer-encoding", b"")

        if transfer_encoding and transfer_encoding != b"chunked":
            flow["http_parse_error"] = True
            break

        if transfer_encoding == b"chunked":
            result = parse_chunked_body(buffer, body_start)

            if result is None:
                break

            body_length, consumed = result
            flow["http_response_count"] += 1
            flow["http_body_total"] += body_length
            del buffer[:body_start + consumed]
            continue

        if b"content-length" in headers:
            try:
                body_length = int(headers[b"content-length"])
            except ValueError:
                flow["http_response_unframed"] = True
                buffer.clear()
                break

            if body_length < 0 or body_length > 1048576:
                flow["http_response_unframed"] = True
                buffer.clear()
                break

            total_length = body_start + body_length

            if len(buffer) < total_length:
                break

            flow["http_response_count"] += 1
            flow["http_body_total"] += body_length
            del buffer[:total_length]
            continue

        # No reliable body boundary is available from these headers.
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

def process_packet(packet, engine=None):
    """Use an explicit FlowEngine for 3.3; standalone Scapy callers retain 3.2 orientation."""
    info = extract_packet_info(packet)
    if info is not None:
        if engine is None:
            process_packet_info(info)
        else:
            engine.accept(info)


def process_packet_info(info, engine=None):

    forward_key, reverse_key = normalize_flow(
        info["src_ip"],
        info["dst_ip"],
        info["src_port"],
        info["dst_port"],
        info["proto"],
    )

    with lock:

        if engine is not None:
            flow, is_forward = engine.lookup(info, forward_key, reverse_key)
        elif forward_key in flows:
            key = forward_key
            is_forward = True

        elif reverse_key in flows:
            key = reverse_key
            is_forward = False

        else:
            key = forward_key
            is_forward = True
            flows[key] = create_flow(info)

        if engine is None:
            flow = flows[key]
        flow["truncated"] |= info["truncated"]

        if is_forward:
            flow["spkts"] += 1
            flow["sbytes"] += info["size"]
            flow["src_stats"].add(info["time"], info["ttl"])

            if info["window"] is not None and flow["swin"] is None:
                flow["swin"] = info["window"]

            if info["seq"] is not None and flow["stcpb"] is None:
                flow["stcpb"] = info["seq"]

        else:
            flow["dpkts"] += 1
            flow["dbytes"] += info["size"]
            flow["dst_stats"].add(info["time"], info["ttl"])

            if info["window"] is not None and flow["dwin"] is None:
                flow["dwin"] = info["window"]

            if info["seq"] is not None and flow["dtcpb"] is None:
                flow["dtcpb"] = info["seq"]

        flow["last_seen"] = max(
            flow["last_seen"],
            info["time"],
        )

        flags = info["flags"]
        if flags & 0x05 and flow["closed_at"] is None:
            flow["closed_at"] = info["time"]

        direction = "src" if is_forward else "dst"

        if flags & 0x02:
            flow["syn_packets"] += 1

            if not (flags & 0x10) and not (flags & 0x04):
                if flow["first_syn"] is None:
                    flow["first_syn"] = info["time"]
                    flow["first_syn_direction"] = direction
                    flow["first_syn_seq"] = info["seq"]

            elif flow["first_syn"] is not None and not (flags & 0x04) and not flow["reset_stage"]:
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
                and not (flags & 0x06)  # Neither SYN-ACK nor RST-ACK completes setup.
                and not flow["reset_stage"]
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
            flow["fin_directions"] |= 1 if is_forward else 2

        if flags & 0x04:
            flow["rst_packets"] += 1
            if (flow["first_syn"] is not None and flow["final_ack_time"] is None
                    and flow["reset_stage"] is None):
                if flow["synack_time"] is not None:
                    flow["reset_stage"] = "reset_after_synack"
                elif direction != flow["first_syn_direction"]:
                    flow["reset_stage"] = "reset_before_synack"

        record_tcp_sequence(flow, is_forward, info)

        # Reassemble TCP payload for application-layer inspection.
        if info["proto"] == "tcp":
            # Observed bytes, including retransmissions, excluding Ethernet padding.
            flow[f"tcp_payload_bytes_{direction}"] += info["payload_len"]
            if not info["payload_len"] or "app_buffers" not in flow or flow["payload_truncated"]:
                return
            # Reserve space before reassembly; pending segments count toward the same cap.
            if engine and engine.buffered + info["payload_len"] > engine.args.max_payload_bytes:
                engine.truncate(flow)
                return
            app_data = reassemble_tcp_payload(flow, direction, info)

            if app_data:
                app_buffer = flow["app_buffers"][direction]

                max_buffer_size = 1024 * 1024
                available = max_buffer_size - len(app_buffer)
                if len(app_data) > available:
                    flow["payload_truncated"] = flow["truncated"] = True

                if available > 0:
                    app_buffer.extend(app_data[:available])

                    if flow.get("service") == "http":
                        if direction == "src":
                            parse_http_requests(flow, direction)
                        else:
                            parse_http_responses(flow, direction)

                    elif flow.get("service") == "ftp":
                        parse_ftp_control(flow, direction)
            if engine:
                if flow["payload_truncated"]:
                    engine.truncate(flow)
                else:
                    used = sum(map(len, flow["app_buffers"].values())) + sum(
                        len(data) for segments in flow["app_pending_segments"].values()
                        for _, data in segments)
                    engine.buffered += used - flow["buffered"]
                    flow["buffered"] = used
                    engine.counters["peak_payload_bytes"] = max(
                        engine.counters["peak_payload_bytes"], engine.buffered)


# --------------------------------------------------
# Timing features
# --------------------------------------------------

def timing_features(timestamps):

    timestamps = sorted(timestamps)

    if len(timestamps) < 2:
        return 0.0, 0.0

    intervals = [
        timestamps[i] - timestamps[i - 1]
        for i in range(1, len(timestamps))
    ]

    mean_interval = statistics.mean(intervals) * 1000.0

    if len(intervals) < 2:
        jitter = 0.0
    else:
        # Mean absolute interval change (ms): approximation pending Argus/PCAP validation.
        differences = [
            abs(intervals[i] - intervals[i - 1])
            for i in range(1, len(intervals))
        ]
        jitter = statistics.mean(differences) * 1000.0

    return mean_interval, jitter


# --------------------------------------------------
# State approximation
# --------------------------------------------------

def identify_state(flow):

    if flow["proto"] == "udp":
        # Approximation: the nine rare normal UNSW UDP REQ cases map to INT.
        return "CON" if flow["spkts"] and flow["dpkts"] else "INT"

    if flow["rst_packets"]:
        return "RST"

    if flow["fin_packets"]:
        return "FIN"

    if flow["final_ack_time"] is not None:
        return "CON"

    if flow["syn_packets"]:
        return "REQ"

    # ACK-only midstream captures lack a verified handshake, even if bidirectional.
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
    src_ip, dst_ip, src_port, dst_port, service, history=None, *, commit=True
):
    if history is None:
        history = connection_history
    current = {
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "service": service,
    }

    window = [*history, current]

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

    if commit:
        history.append(current)
    return features


# --------------------------------------------------
# Export
# --------------------------------------------------

def traffic_features(duration, spkts, dpkts, sbytes, dbytes):
    # With no elapsed time, rates and loads are defined as zero.
    def load(size, count):
        if duration <= 0 or count <= 0:
            return 0.0
        return 8 * (size - size // count) / duration

    def mean_size(size, count):
        return (2 * size + count) // (2 * count) if count > 0 else 0

    total = spkts + dpkts
    return {
        "rate": (total - 1) / duration if duration > 0 and total > 1 else 0.0,
        "sload": load(sbytes, spkts),
        "dload": load(dbytes, dpkts),
        "smean": mean_size(sbytes, spkts),
        "dmean": mean_size(dbytes, dpkts),
    }


def handshake_features(flow):
    """Return status and (SYN-ACK, final ACK, complete setup) in seconds."""
    if flow["proto"] != "tcp":
        return "non_tcp", 0.0, 0.0, 0.0
    if flow["first_syn"] is None:
        return "midstream", None, None, None
    synack = None
    if flow["synack_time"] is not None:
        synack = flow["synack_time"] - flow["first_syn"]
    if flow["final_ack_time"] is not None:
        ackdat = flow["final_ack_time"] - flow["synack_time"]
        return "complete", synack, ackdat, synack + ackdat
    if flow["reset_stage"] == "reset_after_synack":
        # Local convention: keep the observed first leg, no completed setup RTT.
        return "reset_after_synack", synack, 0.0, 0.0
    if flow["reset_stage"] == "reset_before_synack":
        return "reset_before_synack", 0.0, 0.0, 0.0
    if not flow["dpkts"] and flow["syn_packets"] == flow["spkts"]:
        return "unanswered", 0.0, 0.0, 0.0
    return "unknown", synack, None, None


def http_features(flow):
    if flow["service"] != "http":
        return "not_applicable", 0
    if flow["http_parse_error"] or flow["http_response_unframed"]:
        return "parse_error", None
    if (flow["truncated"] or any(flow["app_pending_segments"].values())
            or any(flow["app_buffers"].values())):
        return "incomplete_body", None
    count = flow["http_response_count"]
    if not count and not flow["http_request_seen"] and not flow["http_response_seen"]:
        return "no_http_transaction", 0
    if not count or count < flow["http_request_count"]:
        return "incomplete_body", None
    total = flow["http_body_total"]
    return ("parsed_complete" if total else "parsed_zero_body"), total


def flow_row(key, flow, *, defer_history=False):

    src_ip, src_port, dst_ip, dst_port, protocol = key

    duration = max(
        flow["last_seen"] - flow["first_seen"],
        0.0,
    )

    src, dst = flow["src_stats"], flow["dst_stats"]
    sinpkt, sjit = src.timing()
    dinpkt, djit = dst.timing()

    status, synack, ackdat, tcprtt = handshake_features(flow)
    http_status, body_length = http_features(flow)
    first = flow["first_flags"]
    first_synack = (first & 0x12) == 0x12
    orphan = bool(first & 0x04 or first_synack) and flow["first_syn"] is None
    if flow.get("port_direction"):
        source, confidence = "server_port", "medium"
    elif first & 0x04 or not (first & 0x02):
        source, confidence = "first_packet_fallback", "low"
    elif first_synack:
        source, confidence = "tcp_synack", "medium"
    else:
        source, confidence = "tcp_syn", "high"

    service = get_service(
        src_port,
        dst_port,
        protocol,
    )

    state = identify_state(flow)
    # First observed TTL per direction; keep variation visible without averaging.
    sttl, dttl = src.ttl, dst.ttl
    smin, smax = src.minimum, src.maximum
    dmin, dmax = dst.minimum, dst.maximum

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

        **traffic_features(
            duration, flow["spkts"], flow["dpkts"], flow["sbytes"], flow["dbytes"]
        ),

        "sttl": sttl,
        "dttl": dttl,
        "sttl_min": smin, "sttl_max": smax,
        "dttl_min": dmin, "dttl_max": dmax,
        "ttl_variation_seen": smin != smax or dmin != dmax,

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

        "tcprtt": tcprtt,
        "synack": synack,
        "ackdat": ackdat,
        "handshake_status": status,
        "handshake_complete": status == "complete",
        "orphan_response": orphan,
        "direction_source": source,
        "direction_confidence": confidence,
        "capture_incomplete": (
            orphan or status in ("midstream", "unknown") or flow["truncated"]
            or http_status == "incomplete_body" or any(flow.get("app_pending_segments", {}).values())
        ),

        # HTTP application-layer features.
        "trans_depth": (
            flow["http_request_count"]
            if service == "http" else 0
        ),

        "tcp_payload_bytes_src": flow["tcp_payload_bytes_src"],
        "tcp_payload_bytes_dst": flow["tcp_payload_bytes_dst"],
        "http_request_seen": flow["http_request_seen"],
        "http_response_seen": flow["http_response_seen"],
        "http_parse_status": http_status,
        "response_body_len": body_length,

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

        "is_sm_ips_ports": int(
            src_ip == dst_ip and src_port == dst_port
        ),

        "syn_packets": flow["syn_packets"],
        "ack_packets": flow["ack_packets"],
        "fin_packets": flow["fin_packets"],
        "rst_packets": flow["rst_packets"],
    }

    if not defer_history:
        row.update(calculate_connection_features(
            src_ip, dst_ip, src_port, dst_port, service, commit=False))
    if not flow["spkts"]:
        row.update(dict.fromkeys(("swin", "stcpb"), 0))
    if not flow["dpkts"]:
        # Structural absence only; preserve missing timings on partial handshakes.
        row.update(dict.fromkeys((
            "dbytes", "dttl", "dload", "dloss", "dinpkt", "djit",
            "dwin", "dtcpb", "dmean",
        ), 0))
    return row


def export_flow(key, flow, writer, counters, reason):
    write_row(flow_row(key, flow, defer_history=True), writer, counters, reason, connection_history)


def write_row(row, writer, counters, reason, history, quiet=False):
    src_ip, dst_ip = row["src_ip"], row["dst_ip"]
    src_port, dst_port, protocol = row["src_port"], row["dst_port"], row["proto"]
    row.update(calculate_connection_features(
        src_ip, dst_ip, src_port, dst_port, row["service"], history))
    writer.writerow(row)
    counters["flows"] += 1
    counters[reason] += 1
    counters["packets_exported"] += row["spkts"] + row["dpkts"]
    counters["orphan_response_flows"] += int(row["orphan_response"])
    counters["incomplete_tcp_flows"] += int(protocol == "tcp" and row["capture_incomplete"])

    if quiet:
        return
    print(
        f"[FLOW] {src_ip}:{src_port} -> "
        f"{dst_ip}:{dst_port} "
        f"proto={protocol} "
        f"packets={row['spkts'] + row['dpkts']} "
        f"duration={row['dur']:.3f}s"
    )


# --------------------------------------------------
# Expiration
# --------------------------------------------------

def cleanup_flows(timeout, writer, counters):

    now = time.time()
    expired = []

    with lock:

        for key, flow in list(flows.items()):

            if now - flow["last_seen"] >= timeout:
                expired.append((key, flow))
                del flows[key]

    for key, flow in sorted(expired, key=lambda pair: pair[1]["last_seen"]):
        export_flow(key, flow, writer, counters, "flows_expired")


SERVER_PORTS = {20, 21, 22, 25, 53, 80, 110, 143, 443, 465, 587, 993, 995}
LIVE_FIELDS = FIELDS + ["export_reason", "export_delay"]


class FlowEngine:
    """Single consumer. OrderedDict is in last-packet order, oldest first."""

    def __init__(self, args, writer, counters):
        self.args = args
        self.writer = writer
        self.counters = counters
        self.active = OrderedDict()
        self.history = deque(maxlen=99)
        self.pending = []
        self.recently_closed = OrderedDict()
        self.release_through = float("-inf")
        self.order = itertools.count()
        self.buffered = 0
        self.last_stamp = 0.0
        self.delays = []
        self.rng = random.Random(42)

    def receive(self, stamp, frame):
        try:
            info = raw_capture.decode_frame(frame, stamp)
        except (ValueError, struct.error):
            self.counters["packet_decode_errors"] += 1
            return
        if info is None:
            reason = "unsupported"
        else:
            reason = endpoint_filter(info["src_ip"], info["dst_ip"],
                                     frame[:6] == b"\xff" * 6, self.args)
        if reason:
            self.counters["excluded"] += 1
            self.counters[f"excluded_{reason}"] += 1
            return
        self.accept(info)

    def accept(self, info):
        if info["time"] < self.last_stamp:
            self.counters["timestamp_regressions"] += 1
            info = dict(info, time=self.last_stamp)
        self.last_stamp = info["time"]
        self.counters["accepted"] += 1
        process_packet_info(info, self)
        self.release()

    def truncate(self, flow):
        self.counters["payload_truncations"] += 1
        flow["truncated"] = flow["payload_truncated"] = True
        self.buffered -= flow["buffered"]
        flow["buffered"] = 0
        for group in ("app_buffers", "app_pending_segments"):
            for buf in flow[group].values():
                buf.clear()

    def expiry(self, flow, now):
        if now - flow["first_seen"] >= self.args.active_timeout:
            return "flows_active_expired"
        idle = self.args.udp_timeout if flow["proto"] == "udp" else self.args.flow_timeout
        if now - flow["last_seen"] >= idle:
            return "flows_expired"
        return None

    def lookup(self, info, forward, reverse):
        key = forward if forward in self.active else reverse
        flow = self.active.get(key)
        flags, stamp = info["flags"], info["time"]
        if flow is not None:
            reason = self.expiry(flow, stamp)
            closed = flow["closed_at"]
            if (not reason and closed is not None and flags & 0x17 == 0x02
                    and info["seq"] != flow["first_syn_seq"]
                    and (flow["rst_packets"] or stamp - closed >= self.args.tcp_close_grace)):
                reason = "flows_reused"
            if reason:
                self.finalize(key, reason)
            else:
                self.active.move_to_end(key)
                return flow, key == forward

        if len(self.active) >= self.args.max_active_flows:
            self.finalize(next(iter(self.active)), "flows_evicted")
        # Only new TCP generations pay for the bounded reuse cache. Never
        # reopen a CSV row, or count a retransmitted SYN as a new reuse.
        if self.recently_closed and info["proto"] == "tcp":
            previous = self.recently_closed.pop(forward, None)
            if previous is None:
                previous = self.recently_closed.pop(reverse, None)
            if (previous and flags & 0x17 == 0x02 and info["seq"] != previous[1]
                    and stamp - previous[0] < self.args.flow_timeout):
                self.counters["flows_reused"] += 1
                self.counters["flows_reused_after_export"] += 1
        # SYN-ACK identifies the responder. Otherwise trust ports only for a
        # known service paired with an unprivileged, non-service port.
        port_hint = False
        key = forward
        if info["proto"] == "tcp":
            if flags & 0x12 == 0x12:
                key = reverse
            elif not flags & 0x02:
                sp, dp = info["src_port"], info["dst_port"]
                if sp in SERVER_PORTS and dp >= 1024:
                    key, port_hint = reverse, True
                elif dp in SERVER_PORTS and sp >= 1024:
                    port_hint = True
        src, sport, dst, dport, _ = key
        flow = create_flow(dict(info, src_ip=src, dst_ip=dst, src_port=sport, dst_port=dport))
        flow["port_direction"] = port_hint
        self.active[key] = flow
        return flow, key == forward

    def finalize(self, key, reason):
        flow = self.active.pop(key)
        if flow["rst_packets"] or flow["fin_directions"] == 3:
            if reason == "flows_expired":
                self.recently_closed[key] = (flow["last_seen"], flow["first_syn_seq"])
                if len(self.recently_closed) > self.args.max_active_flows:
                    self.recently_closed.popitem(last=False)
            # A quiet open connection must not hold a reset for 30 seconds.
            self.release_through = max(self.release_through, flow["last_seen"])
        self.buffered -= flow["buffered"]
        if reason == "flows_evicted":
            flow["truncated"] = True
        row = flow_row(key, flow, defer_history=True)
        heapq.heappush(self.pending, (flow["last_seen"], next(self.order), reason, row))

    def release(self):
        # A finalized UDP flow may precede TCP idle expiry. Hold compact rows
        # until no active flow can end earlier, even across cleanup batches.
        while self.pending:
            if self.active:
                oldest = next(iter(self.active))
                if self.active[oldest]["last_seen"] < self.pending[0][0]:
                    if self.pending[0][0] <= self.release_through:
                        self.counters["history_order_bypasses"] += 1
                    elif len(self.pending) <= self.args.max_active_flows:
                        break
                    else:
                        self.finalize(oldest, "flows_evicted")
                        continue
            end, _, reason, row = heapq.heappop(self.pending)
            delay = max(0.0, time.time() - end)
            row.update(timestamp=now_iso(), export_reason=reason, export_delay=delay)
            write_row(row, self.writer, self.counters, reason, self.history, self.args.quiet)
            # Exact for the first 8192 exports; bounded uniform reservoir thereafter.
            if len(self.delays) < 8192:
                self.delays.append(delay)
            else:
                index = self.rng.randrange(self.counters["flows"])
                if index < len(self.delays):
                    self.delays[index] = delay

    def cleanup(self, now):
        for key, flow in list(self.active.items()):
            reason = self.expiry(flow, now)
            # Check the terminal state only on cleanup, leaving SYN reuse
            # and packet processing independent of the cleanup cadence.
            if (not reason and (flow["rst_packets"] or flow["fin_directions"] == 3)
                    and now - flow["last_seen"] >= self.args.tcp_close_grace):
                reason = "flows_expired"
            if reason:
                self.finalize(key, reason)
        self.release()
        self.writer.flush()

    def finish(self):
        for key in list(self.active):
            self.finalize(key, "flows_shutdown_flushed")
        self.release()
        self.writer.flush()
        self.delays.sort()
        self.counters["export_delay_samples"] = len(self.delays)
        if self.delays:
            for pct in (50, 95, 99):
                i = (len(self.delays) - 1) * pct / 100
                a, b = self.delays[int(i)], self.delays[math.ceil(i)]
                self.counters[f"export_delay_p{pct}"] = a + (b - a) * (i - int(i))


# --------------------------------------------------
# Main
# --------------------------------------------------

def docker_bridge(network):
    result = subprocess.run(
        ["docker", "network", "inspect", "--", network],
        capture_output=True, text=True, check=True,
    )
    info, = json.loads(result.stdout)
    if info["Driver"] != "bridge":
        raise ValueError(f"{network} is not a Docker bridge network")
    return (info.get("Options") or {}).get(
        "com.docker.network.bridge.name"
    ) or f"br-{info['Id'][:12]}"


def parse_args(argv=None):
    parser = argparse.ArgumentParser(description="UNSW V3 flow collector")
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--interface")
    source.add_argument("--docker-network")
    parser.add_argument("--output", type=Path, required=True, help="Fresh CSV path")
    parser.add_argument("--ip-family", choices=("both", "ipv4", "ipv6"), default="both")
    parser.add_argument("--include-cidr", action="append", type=ip_network, default=[],
                        help="Include if either endpoint matches any supplied subnet")
    parser.add_argument("--exclude-multicast", action="store_true",
                        help="Exclude multicast and broadcast destinations")
    parser.add_argument("--flow-timeout", type=float, default=FLOW_TIMEOUT)
    parser.add_argument("--udp-timeout", type=float, default=15)
    parser.add_argument("--active-timeout", type=float, default=120)
    parser.add_argument("--tcp-close-grace", type=float, default=2.0)
    parser.add_argument("--socket-rcvbuf", type=int, default=16 * 1024**2)
    parser.add_argument("--no-promisc", dest="promisc", action="store_false",
                        help="Skip socket promiscuous membership (may miss bridge unicast)")
    parser.add_argument("--packet-queue-size", type=int, default=50000)
    parser.add_argument("--max-active-flows", type=int, default=10000)
    parser.add_argument("--max-payload-bytes", type=int, default=64 * 1024**2,
                        help="Global retained application payload cap (default 64 MiB)")
    parser.add_argument("--quiet", action="store_true")
    parser.add_argument("--cleanup-interval", type=float, default=CLEANUP_INTERVAL)
    parser.add_argument("--run-id", default=uuid4().hex)
    args = parser.parse_args(argv)
    if not all(math.isfinite(t) and t > 0 for t in (
            args.flow_timeout, args.udp_timeout, args.active_timeout, args.cleanup_interval)):
        parser.error("Timeout and cleanup interval must be finite and positive")
    if not math.isfinite(args.tcp_close_grace) or args.tcp_close_grace < 0:
        parser.error("Close grace must be finite and nonnegative")
    if min(args.socket_rcvbuf, args.packet_queue_size, args.max_active_flows, args.max_payload_bytes) < 1:
        parser.error("Resource limits must be positive")
    if args.docker_network:
        try:
            args.interface = docker_bridge(args.docker_network)
        except (OSError, ValueError, subprocess.CalledProcessError) as exc:
            parser.error(f"Cannot resolve Docker network: {exc}")
    return args


def exclusion_reason(packet, args):
    if IP in packet:
        ip = packet[IP]
    elif IPv6 in packet:
        ip = packet[IPv6]
    else:
        return "unsupported"
    if TCP not in packet and UDP not in packet:
        return "unsupported"
    return endpoint_filter(ip.src, ip.dst, packet.dst == "ff:ff:ff:ff:ff:ff", args)


def endpoint_filter(src_ip, dst_ip, broadcast, args):
    family = "ipv6" if ":" in src_ip else "ipv4"
    if args.ip_family not in ("both", family):
        return "ip_family"
    if not args.include_cidr and not args.exclude_multicast:
        return None
    src, dst = ip_address(src_ip), ip_address(dst_ip)
    if args.exclude_multicast:
        if dst.is_multicast:
            return "multicast"
        if (broadcast or dst_ip == "255.255.255.255"
                or any(net.version == 4 and net.prefixlen < 31 and dst == net.broadcast_address
                       for net in args.include_cidr)):
            return "broadcast"
    if args.include_cidr and not any(src in net or dst in net for net in args.include_cidr):
        return "cidr"
    return None


def packet_statistics(raw_socket):
    """Linux tpacket_stats: each read resets the counters."""
    if getattr(raw_socket, "family", None) != getattr(socket, "AF_PACKET", -1):
        return None
    try:
        # SOL_PACKET = 263, PACKET_STATISTICS = 6 (linux/if_packet.h).
        data = raw_socket.getsockopt(263, 6, 12)
        _, drops = struct.unpack_from("=II", data)
        return drops
    except (AttributeError, OSError, struct.error):
        return None


def capture_summary(counters):
    counters = Counter(counters)
    drops = counters.get("kernel_capture_drops")
    return {
        # Preserve the schema 3.1 summary, including per-filter counts.
        "counters": {k: v for k, v in counters.items()
                     if k in ("packets", "accepted", "excluded", "flows") or k.startswith("excluded_")},
        "packets_received": counters["packets"],
        "packets_accepted": counters["accepted"],
        "packets_filtered": counters["excluded"],
        "packet_decode_errors": counters["packet_decode_errors"],
        "kernel_capture_drops": drops,
        "capture_statistics_available": drops is not None,
        "orphan_response_flows": counters["orphan_response_flows"],
        "incomplete_tcp_flows": counters["incomplete_tcp_flows"],
        "flows_expired": counters["flows_expired"],
        "flows_shutdown_flushed": counters["flows_shutdown_flushed"],
        "flows_exported": counters["flows"],
        "packets_exported": counters["packets_exported"],
        "packet_accounting_reconciled": counters["accepted"] == counters["packets_exported"],
    }


def live_summary(counters):
    return {
        "capture_engine": "af_packet",
        "history_policy": ("closed_priority_export_100" if counters.get("history_order_bypasses")
                           else "export_end_time_100"),
        "socket_rcvbuf_requested": counters.get("socket_rcvbuf_requested"),
        "socket_rcvbuf_actual": counters.get("socket_rcvbuf_actual"),
        "bpf_attached": counters.get("bpf_attached", False),
        "promiscuous_enabled": counters.get("promiscuous_enabled", False),
        "promiscuous_error": counters.get("promiscuous_error"),
        "timestamp_source": "SO_TIMESTAMPNS" if counters.get("kernel_timestamps") else "time.time",
        **{name: counters.get(name, 0) for name in (
            "queue_drops", "peak_queue_depth", "flows_evicted", "flows_active_expired",
            "flows_reused", "flows_reused_after_export", "history_order_bypasses",
            "payload_truncations", "peak_payload_bytes",
            "timestamp_regressions", "export_delay_samples", "rcvbuf_set_errors")},
        **{f"export_delay_p{p}": counters.get(f"export_delay_p{p}") for p in (50, 95, 99)},
    }


@contextmanager
def capture_files(args, counters, *, live=False):
    fields = LIVE_FIELDS if live else FIELDS
    schema = raw_capture.SCHEMA_VERSION if live else SCHEMA_VERSION
    path = args.output
    sidecar = Path(f"{path}.manifest.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    # Never resume a prior run, even if its schema is compatible.
    if path.exists():
        with path.open(newline="", encoding="utf-8") as existing:
            if next(csv.reader(existing), []) != fields:
                raise ValueError("CSV header mismatch. Refusing to append.")
    if sidecar.exists():
        if json.loads(sidecar.read_text(encoding="utf-8")).get("schema_version") != schema:
            raise ValueError("Manifest schema version mismatch. Refusing to append.")
        raise FileExistsError(f"Manifest already exists: {sidecar}")

    manifest = {
        **vars(args), "output": str(path), "include_cidr": list(map(str, args.include_cidr)),
        "collector_version": COLLECTOR_VERSION, "schema_version": schema,
        "capture_filter": CAPTURE_FILTER, "capture_start": now_iso(), "capture_end": None,
        **capture_summary(counters),
    }
    if live:
        manifest.update(live_summary(counters))
    with path.open("x", newline="", encoding="utf-8", buffering=131072) as output, sidecar.open(
        "x", encoding="utf-8"
    ) as metadata:
        writer = csv.DictWriter(output, fieldnames=fields)
        writer.flush = output.flush
        writer.writeheader()
        output.flush()
        json.dump(manifest, metadata, indent=2)
        metadata.flush()
        try:
            yield writer
        finally:
            output.flush()
            manifest["capture_end"] = now_iso()
            manifest.update(capture_summary(counters))
            if live:
                manifest.update(live_summary(counters))
            metadata.seek(0)
            json.dump(manifest, metadata, indent=2)
            metadata.truncate()


def run_live():
    args = parse_args()
    counters = Counter(packets=0, accepted=0, excluded=0, flows=0)
    with capture_files(args, counters, live=True) as writer:
        engine = FlowEngine(args, writer, counters)
        raw_capture.run(engine, packet_statistics)
    print(f"Collector {COLLECTOR_VERSION} schema {raw_capture.SCHEMA_VERSION}: {args.output}")
    print(json.dumps({**capture_summary(counters), **live_summary(counters)}, indent=2))


def main():
    """Compatibility entry point for existing Scapy integrations (schema 3.2)."""
    args = parse_args()
    if os.geteuid() != 0:
        raise SystemExit("Run the collector with sudo.")
    counters = Counter(packets=0, accepted=0, excluded=0, flows=0)

    def receive(packet):
        counters["packets"] += 1
        try:
            reason = exclusion_reason(packet, args)
            if not reason:
                info = get_packet_info(packet)
                if info is None:
                    counters["packet_decode_errors"] += 1
                    return
        except (AttributeError, IndexError, TypeError, ValueError, struct.error):
            counters["packet_decode_errors"] += 1
            return
        if reason:
            counters["excluded"] += 1
            counters[f"excluded_{reason}"] += 1
            return
        counters["accepted"] += 1
        process_packet_info(info)

    print(f"===== UNSW FLOW COLLECTOR {COLLECTOR_VERSION} =====")
    print(f"Output: {args.output} | Run: {args.run_id}")
    with capture_files(args, counters) as writer, ExitStack() as resources:
        stats_socket = None

        def listen(iface, **kwargs):
            # Scapy closes its socket before join returns. A duplicate descriptor
            # keeps the same socket's drop counters available through shutdown.
            nonlocal stats_socket
            listener = resolve_iface(iface).l2listen()(iface=iface, **kwargs)
            raw = getattr(listener, "ins", None)
            if getattr(raw, "family", None) == getattr(socket, "AF_PACKET", -1):
                try:
                    stats_socket = resources.enter_context(raw.dup())
                except (AttributeError, OSError):
                    pass
            return listener

        sniffer = AsyncSniffer(
            iface=args.interface, L2socket=listen, prn=receive, store=False, filter=CAPTURE_FILTER,
            started_callback=lambda: print(f"Capturing on {args.interface}. Press CTRL+C to stop."),
        )
        sniffer.start()
        try:
            while True:
                sniffer.join(timeout=args.cleanup_interval)
                if not sniffer.running:
                    raise RuntimeError("Capture stopped unexpectedly")
                cleanup_flows(args.flow_timeout, writer, counters)
                writer.flush()
        except KeyboardInterrupt:
            print("\nStopping capture...")
        finally:
            if sniffer.running:
                sniffer.stop()
            drops = packet_statistics(stats_socket)
            if drops is not None:
                counters["kernel_capture_drops"] = drops
            with lock:
                remaining = list(flows.items())
                flows.clear()
            for key, flow in sorted(remaining, key=lambda pair: pair[1]["last_seen"]):
                export_flow(key, flow, writer, counters, "flows_shutdown_flushed")
    print(f"Collector stopped. {dict(counters)}")


if __name__ == "__main__":
    run_live()
