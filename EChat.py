import argparse
import threading
import struct
import sys
import time
import zlib

ETHERTYPE = 0x88B5  
MAGIC = b"ECHAT"
VERSION = 1
HEADER = struct.Struct("!5sBQI")  
TRAILER = struct.Struct("!I")     
MAX_MESSAGE = 1400


def mac_bytes(value: str) -> bytes:
    try:
        raw = bytes.fromhex(value.replace(":", "").replace("-", ""))
    except ValueError as exc:
        raise argparse.ArgumentTypeError("MAC must look like 02:11:22:33:44:55") from exc
    if len(raw) != 6:
        raise argparse.ArgumentTypeError("MAC address must contain 6 octets")
    return raw


def mac_text(raw: bytes) -> str:
    return ":".join(f"{b:02x}" for b in raw)


def make_frame(dst: bytes, src: bytes, message: str) -> bytes:
    payload = message.encode("utf-8")
    if not payload or len(payload) > MAX_MESSAGE:
        raise ValueError(f"message must encode to 1–{MAX_MESSAGE} bytes")
    header = HEADER.pack(MAGIC, VERSION, int(time.time() * 1000), len(payload))
    body = header + payload
    return dst + src + struct.pack("!H", ETHERTYPE) + body + TRAILER.pack(zlib.crc32(body))


def parse_frame(frame: bytes):
    if len(frame) < 14 + HEADER.size + TRAILER.size:
        return None
    dst, src = frame[:6], frame[6:12]
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype != ETHERTYPE:
        return None
    offset = 14
    magic, version, sent_ms, size = HEADER.unpack_from(frame, offset)
    if magic != MAGIC or version != VERSION or size < 1 or size > MAX_MESSAGE:
        return None
    end = offset + HEADER.size + size
    if len(frame) < end + TRAILER.size:
        return None
    payload = frame[offset + HEADER.size:end]
    expected = TRAILER.unpack_from(frame, end)[0]
    if zlib.crc32(frame[offset:end]) != expected:
        return None
    try:
        message = payload.decode("utf-8")
    except UnicodeDecodeError:
        return None
    return dst, src, sent_ms, message


def open_socket(interface: str):
    try:
        from scapy.all import conf, get_if_hwaddr, get_if_list  # type: ignore
    except ImportError as exc:
        install = "py -m pip install scapy" if sys.platform == "win32" else "python3 -m pip install scapy"
        raise RuntimeError(f"Scapy missing. Install it with: {install}") from exc
    try:
        src = mac_bytes(get_if_hwaddr(interface))
    except Exception as exc:
        choices = ", ".join(get_if_list())
        raise RuntimeError(f"Cannot find interface {interface!r}. Scapy interfaces: {choices}") from exc
    try:
        sock = conf.L2socket(iface=interface, type=ETHERTYPE)
    except Exception as exc:
        if sys.platform == "win32":
            hint = "Install Npcap in WinPcap API-compatible mode and run as Administrator."
        else:
            hint = "Run as root or grant CAP_NET_RAW; verify the interface exists in this network namespace."
        raise RuntimeError(f"Could not open Layer-2 socket. {hint}") from exc
    return sock, src


def receive(sock, own_mac: bytes):
    print(f"Listening for EtherType 0x{ETHERTYPE:04x}; own MAC {mac_text(own_mac)}. Ctrl+C to stop.")
    while True:
        frame = sock.recv()
        parsed = parse_frame(bytes(frame))
        if not parsed:
            continue
        _dst, src, sent_ms, message = parsed
        stamp = time.strftime("%H:%M:%S", time.localtime(sent_ms / 1000))
        print(f"\n[{stamp}] {mac_text(src)}: {message}\n> ", end="", flush=True)


def chat(sock, src: bytes, dst: bytes):
    print(f"Two-way chat: {mac_text(src)} <-> {mac_text(dst)}. Type /quit to stop.")
    receiver = threading.Thread(target=receive, args=(sock, src), daemon=True)
    receiver.start()
    while True:
        try:
            message = input()
        except EOFError:
            return
        if message.strip() == "/quit":
            return
        if not message:
            continue
        sock.send(make_frame(dst, src, message))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--iface", required=True, help="Scapy interface name, e.g. \"Ethernet 2\"")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--listen", action="store_true", help="listen for messages")
    group.add_argument("--chat", type=mac_bytes, help="send to peer MAC and receive replies (full duplex)")
    group.add_argument("--peer", type=mac_bytes, help="peer MAC address for sending")
    args = parser.parse_args()
    sock, own_mac = open_socket(args.iface)
    try:
        if args.listen:
            receive(sock, own_mac)
        elif args.chat:
            chat(sock, own_mac, args.chat)
        else:
            print(f"Sending to {mac_text(args.peer)} from {mac_text(own_mac)}. Type /quit to stop.")
            while True:
                try:
                    message = input("> ")
                except EOFError:
                    break
                if message.strip() == "/quit":
                    break
                if message:
                    sock.send(make_frame(args.peer, own_mac, message))
    except KeyboardInterrupt:
        print("\nStopped.")
    finally:
        sock.close()


if __name__ == "__main__":
    main()
