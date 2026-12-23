"""Linux Ethernet capture. Only the consumer decodes frames or touches flows."""
import queue
import socket
import struct
import threading
import time
from contextlib import closing


SCHEMA_VERSION = "3.3"
ETH_P_ALL = 3
SOL_PACKET = getattr(socket, "SOL_PACKET", 263)
PACKET_ADD_MEMBERSHIP = 1
PACKET_MR_PROMISC = 1
SO_TIMESTAMPNS = getattr(socket, "SO_TIMESTAMPNS", 35)


def decode_frame(frame, timestamp):
    """Return normalized TCP/UDP fields; skip unsupported protocols/fragments."""
    ether_type, = struct.unpack_from("!H", frame, 12)
    pos = 14
    while ether_type in (0x8100, 0x88A8):
        ether_type, = struct.unpack_from("!H", frame, pos + 2)
        pos += 4
    if ether_type == 0x0800:
        version, _, size, _, frag, ttl, proto, _, src, dst = struct.unpack_from(
            "!BBHHHBBH4s4s", frame, pos)
        header = (version & 15) * 4
        if version >> 4 != 4 or header < 20 or size < header:
            raise ValueError("invalid IPv4 header")
        if frag & 0x3FFF:
            return None
        end = pos + size
        pos += header
        family = socket.AF_INET
    elif ether_type == 0x86DD:
        version, size, proto, ttl, src, dst = struct.unpack_from("!IHBB16s16s", frame, pos)
        if version >> 28 != 6:
            raise ValueError("invalid IPv6 header")
        pos += 40
        end = pos + size
        family = socket.AF_INET6
        while proto in (0, 43, 60, 51):
            kind = proto
            proto, length = struct.unpack_from("!BB", frame, pos)
            pos += (length + 2) * 4 if kind == 51 else (length + 1) * 8
            if pos > end:
                raise ValueError("invalid IPv6 extension")
    else:
        return None

    if proto == 6:
        sport, dport, seq, ack, control, window = struct.unpack_from("!HHIIHH", frame, pos)
        header = (control >> 12) * 4
        if header < 20 or pos + header > min(end, len(frame)):
            raise ValueError("invalid TCP header")
        flags = control & 0x1FF
        payload = frame[pos + header:end]  # Exclude link-layer padding.
    elif proto == 17:
        sport, dport, length, _ = struct.unpack_from("!HHHH", frame, pos)
        if length < 8 or pos + length > end:
            raise ValueError("invalid UDP length")
        flags, seq, ack, window, payload = 0, None, None, None, b""
    else:
        return None

    return dict(src_ip=socket.inet_ntop(family, src), dst_ip=socket.inet_ntop(family, dst),
                src_port=sport, dst_port=dport, proto="tcp" if proto == 6 else "udp",
                flags=flags, size=len(frame), time=timestamp, ttl=ttl, window=window,
                seq=seq, ack=ack, payload_len=len(payload), payload=payload,
                truncated=end > len(frame))


def configure_socket(sock, args, counters, packet_statistics):
    counters["socket_rcvbuf_requested"] = args.socket_rcvbuf
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, args.socket_rcvbuf)
    except OSError:
        counters["rcvbuf_set_errors"] += 1
    counters["socket_rcvbuf_actual"] = sock.getsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF)
    try:
        # libpcap compiles a socket filter once. No Scapy packet dissection.
        from scapy.arch.linux import attach_filter
        from scapy.error import Scapy_Exception
        try:
            attach_filter(sock, "tcp or udp", args.interface)
            counters["bpf_attached"] = True
        except (OSError, Scapy_Exception, ImportError):
            counters["bpf_attached"] = False
    except ImportError:
        counters["bpf_attached"] = False
    if struct.calcsize("@ll") == 16:
        try:
            sock.setsockopt(socket.SOL_SOCKET, SO_TIMESTAMPNS, 1)
            counters["kernel_timestamps"] = True
        except OSError:
            pass
    # Protocol zero on creation prevents reception on unrelated interfaces.
    sock.bind((args.interface, ETH_P_ALL))
    counters["promiscuous_enabled"] = False
    if args.promisc:
        try:
            # Linux packet_mreq. Closing this socket releases its membership.
            index = socket.if_nametoindex(args.interface)
            request = struct.pack("=iHH8s", index, PACKET_MR_PROMISC, 0, b"")
            sock.setsockopt(SOL_PACKET, PACKET_ADD_MEMBERSHIP, request)
            counters["promiscuous_enabled"] = True
        except OSError as exc:
            counters["promiscuous_error"] = str(exc)
    packet_statistics(sock)  # Discard startup drops; Linux resets on read.
    sock.settimeout(0.2)


class FrameQueue(queue.Queue):
    """Sample the high-water mark while the queue mutex is already held."""
    peak = 0

    def _put(self, item):
        super()._put(item)
        self.peak = max(self.peak, self._qsize())


def read_frames(sock, frames, stop, counters):
    kernel_time = counters.get("kernel_timestamps", False)
    while not stop.is_set():
        try:
            if kernel_time:
                data, ancillary, _, _ = sock.recvmsg(131072, socket.CMSG_SPACE(16))
                stamp = time.time()
                for level, kind, value in ancillary:
                    if level == socket.SOL_SOCKET and kind == SO_TIMESTAMPNS:
                        sec, ns = struct.unpack_from("@ll", value)
                        stamp = sec + ns * 1e-9
                        break
            else:
                data, _ = sock.recvfrom(131072)
                stamp = time.time()
        except TimeoutError:
            continue
        counters["packets"] += 1
        try:
            frames.put_nowait((stamp, data))
        except queue.Full:
            counters["queue_drops"] += 1


def consume_frames(frames, done, engine):
    interval = min(engine.args.cleanup_interval, engine.args.flow_timeout,
                   engine.args.udp_timeout, engine.args.active_timeout)
    next_cleanup = time.monotonic() + interval
    while not done.is_set() or not frames.empty():
        try:
            stamp, data = frames.get(timeout=min(interval, .1))
        except queue.Empty:
            stamp = time.time()
        else:
            try:
                engine.receive(stamp, data)
            finally:
                frames.task_done()
        if time.monotonic() >= next_cleanup:
            # Use packet time while backlogged, not the consumer's wall clock.
            engine.cleanup(stamp)
            next_cleanup = time.monotonic() + interval
    engine.finish()


def run(engine, packet_statistics):
    args, counters = engine.args, engine.counters
    frames = FrameQueue(args.packet_queue_size)
    stop, done = threading.Event(), threading.Event()
    errors = []

    def guarded(func, *params):
        try:
            func(*params)
        except BaseException as exc:
            errors.append(exc)
        finally:
            stop.set()

    with closing(socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0)) as sock:
        configure_socket(sock, args, counters, packet_statistics)
        reader = threading.Thread(target=guarded, args=(read_frames, sock, frames, stop, counters))
        worker = threading.Thread(target=guarded, args=(consume_frames, frames, done, engine))
        worker.start()
        reader.start()
        try:
            if not stop.is_set():
                print(f"Capturing on {args.interface}. Press CTRL+C to stop.", flush=True)
            stop.wait()
        except KeyboardInterrupt:
            pass
        finally:
            stop.set()
            reader.join()
            done.set()
            drops = packet_statistics(sock)
            if drops is not None:
                counters["kernel_capture_drops"] = drops
            counters["peak_queue_depth"] = frames.peak
            worker.join()
    if errors:
        raise errors[0]
