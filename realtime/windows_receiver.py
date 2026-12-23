
import socket
import json
import csv
import os

# ================= CONFIGURATION =================

HOST = "192.168.136.149"
PORT = 5055

ALLOWED_SENDER = "192.168.136.1"
MAX_MESSAGE_SIZE = 1024 * 1024  # 1 MB

FEATURES_FILE = "dataset/realtime/features/windows_network_features_v3.csv"
RAW_FILE = "dataset/realtime/raw/windows_network_raw_v3.jsonl"

os.makedirs(os.path.dirname(FEATURES_FILE), exist_ok=True)
os.makedirs(os.path.dirname(RAW_FILE), exist_ok=True)

# ================= CSV SCHEMA =================

FIELDS = [
    "timestamp",
    "window_seconds",
    "source",
    "interface",
    "packet_count",
    "bytes",
    "tcp_packets",
    "udp_packets",
    "icmp_packets",
    "icmpv6_packets",
    "other_packets",
    "incoming_packets",
    "outgoing_packets",
    "other_direction_packets",
    "unique_source_ips",
    "unique_destination_ips",
    "unique_destination_ports",
    "unique_outgoing_destination_ports",
    "unique_incoming_destination_ports",
    "syn_packets",
    "rst_packets",
    "fin_packets",
]

# ================= VALIDATION =================

REQUIRED_FIELDS = FIELDS

def validate_record(record):
    if not isinstance(record, dict):
        raise ValueError("Expected a JSON object")

    missing = [
        field for field in REQUIRED_FIELDS
        if field not in record
    ]

    if missing:
        raise ValueError(f"Missing fields: {missing}")

    if record["source"] != "windows_host":
        raise ValueError("Invalid source")

    if record["interface"] not in ("Wi-Fi", "VMnet8"):
        raise ValueError("Invalid interface")

    numeric_fields = [
        field for field in FIELDS
        if field not in (
            "timestamp",
            "source",
            "interface",
        )
    ]

    for field in numeric_fields:
        value = record[field]

        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise ValueError(f"Invalid numeric field: {field}")

        if value < 0:
            raise ValueError(f"Negative value: {field}")

# ================= DATA STORAGE =================

def save_record(record):
    validate_record(record)

    clean_record = {
        field: record[field]
        for field in FIELDS
    }

    # Save raw JSON record.
    with open(RAW_FILE, "a", encoding="utf-8") as f:
        f.write(json.dumps(clean_record) + "\n")

    # Save structured CSV record.
    file_exists = os.path.exists(FEATURES_FILE)

    with open(
        FEATURES_FILE,
        "a",
        newline="",
        encoding="utf-8"
    ) as f:

        writer = csv.DictWriter(
            f,
            fieldnames=FIELDS
        )

        if not file_exists or os.path.getsize(FEATURES_FILE) == 0:
            writer.writeheader()

        writer.writerow(clean_record)

    print(
        f"[RECEIVED] "
        f"interface={record['interface']} "
        f"packets={record['packet_count']} "
        f"outgoing_ports={record['unique_outgoing_destination_ports']} "
        f"incoming_ports={record['unique_incoming_destination_ports']}"
    )

# ================= MESSAGE HANDLING =================

def receive_record(connection):
    connection.settimeout(5)

    data = bytearray()

    while b"\n" not in data:
        chunk = connection.recv(4096)

        if not chunk:
            break

        data.extend(chunk)

        if len(data) > MAX_MESSAGE_SIZE:
            raise ValueError("Message exceeds maximum allowed size")

    if not data:
        return None

    if b"\n" not in data:
        raise ValueError("Incomplete JSON message")

    message = bytes(data).split(b"\n", 1)[0]

    record = json.loads(message.decode("utf-8"))

    validate_record(record)

    return record

# ================= MAIN SERVER =================

def main():
    server = socket.socket(
        socket.AF_INET,
        socket.SOCK_STREAM
    )

    server.setsockopt(
        socket.SOL_SOCKET,
        socket.SO_REUSEADDR,
        1
    )

    try:
        server.bind((HOST, PORT))
        server.listen(10)

        print(
            f"Windows network receiver listening on {HOST}:{PORT}"
        )
        print(f"Accepting sender: {ALLOWED_SENDER}")
        print("Press Ctrl+C to stop.")

        while True:
            connection, address = server.accept()

            with connection:

                if address[0] != ALLOWED_SENDER:
                    print(
                        f"[REJECTED] Unexpected sender: {address[0]}"
                    )
                    continue

                try:
                    record = receive_record(connection)

                    if record is not None:
                        save_record(record)

                except (
                    ValueError,
                    json.JSONDecodeError,
                    UnicodeDecodeError,
                    socket.timeout,
                ) as error:

                    print(f"[ERROR] {error}")

                except OSError as error:
                    print(f"[CONNECTION ERROR] {error}")

    except KeyboardInterrupt:
        print("\nStopping Windows network receiver...")

    finally:
        server.close()
        print("Receiver stopped.")

if __name__ == "__main__":
    main()
