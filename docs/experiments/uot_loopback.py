"""Exercise the existing server on loopback. No production endpoints or credentials."""

import argparse
import hashlib
import socket
import ssl
import struct
import subprocess
import tempfile
import time
from contextlib import ExitStack, contextmanager
from pathlib import Path

HOST = "127.0.0.1"
PASSWORD = "uot-local-test"
UOT = b"sp.v2.udp-over-tcp.arpa"


@contextmanager
def server(binary, capacity):
    with socket.socket() as probe:
        probe.bind((HOST, 0))
        addr = probe.getsockname()
    command = [binary, "-l", f"{HOST}:{addr[1]}", "-p", PASSWORD,
               "--max-streams", str(capacity), "--drain-timeout", "2"]
    with tempfile.TemporaryDirectory() as tmp:
        log = Path(tmp) / "server.log"
        with log.open("w") as output:
            process = subprocess.Popen(command, stdout=output, stderr=output)
            try:
                for _ in range(250):
                    if process.poll() is not None:
                        raise RuntimeError(log.read_text()[-500:])
                    if "Listening on" in log.read_text():
                        break
                    time.sleep(0.02)
                else:
                    raise TimeoutError("server startup")
                yield addr
            finally:
                if process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=4)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait()


def frame(command, sid, data=b""):
    return struct.pack(">BIH", command, sid, len(data)) + data


def read_frame(conn):
    def take(count):
        data = b""
        while len(data) < count:
            chunk = conn.recv(count - len(data))
            if not chunk:
                raise EOFError("unexpected TLS EOF")
            data += chunk
        return data

    command, sid, length = struct.unpack(">BIH", take(7))
    return command, sid, take(length)


def endpoint(sock):
    return b"\x01" + socket.inet_aton(HOST) + struct.pack("!H", sock.getsockname()[1])


def open_tcp(conn, sid, target, stack):
    conn.sendall(frame(1, sid) + frame(2, sid, endpoint(target)))
    command, stream, data = read_frame(conn)
    assert (command, stream) == (7, sid)
    if data:
        assert data == b"server stream limit reached", data
        return 0
    peer = stack.enter_context(target.accept()[0])
    peer.sendall(b"OK")
    assert read_frame(conn) == (2, sid, b"OK")
    return 1


def run(binary, capacity, idle):
    with server(binary, capacity) as addr, ExitStack() as stack:
        udp = stack.enter_context(socket.socket(socket.AF_INET, socket.SOCK_DGRAM))
        udp.bind((HOST, 0))
        udp.settimeout(4)
        tcp = stack.enter_context(socket.socket())
        tcp.bind((HOST, 0))
        tcp.listen()
        tcp.settimeout(4)
        # The local server generates its own certificate at startup.
        tls = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        tls.check_hostname = False
        tls.verify_mode = ssl.CERT_NONE
        sessions = []
        for _ in range(19):
            raw = stack.enter_context(socket.create_connection(addr, timeout=4))
            conn = stack.enter_context(tls.wrap_socket(raw, server_hostname="localhost"))
            conn.sendall(hashlib.sha256(PASSWORD.encode()).digest() + b"\0\0" + frame(4, 0, b"v=2"))
            assert read_frame(conn)[0] == 10
            sessions.append(conn)

        peers = []
        header = bytes([3, len(UOT)]) + UOT + b"\0\0\x01" + endpoint(udp)
        for i in range(240):
            conn, sid = sessions[i // 15], i % 15 + 1
            payload = struct.pack("!H", i)
            conn.sendall(frame(1, sid) + frame(2, sid, header + b"\0\2" + payload))
            assert read_frame(conn) == (7, sid, b"")
            packet, peer = udp.recvfrom(512)
            assert packet == payload
            peers.append(peer)
        assert len(set(peers)) == 240
        time.sleep(idle)
        accepted = sum(open_tcp(sessions[16 + i // 16], i % 16 + 1, tcp, stack)
                       for i in range(32))
        assert accepted == min(32, capacity - 240), accepted
        for conn in sessions[:10]:
            conn.sendall(frame(3, 1))
        # Only a test scheduling margin, not a protocol deadline.
        time.sleep(0.25)
        extra = sum(open_tcp(sessions[18], i + 1, tcp, stack) for i in range(16))
        assert extra == min(16, capacity - 240 - accepted + 10), extra
        udp.sendto(b"late", peers[-1])
        assert read_frame(sessions[15]) == (2, 15, b"\0\4late")
        sessions[15].sendall(frame(2, 15, b"\0\2up"))
        assert udp.recvfrom(512) == (b"up", peers[-1])
        print(f"{capacity=} {idle=} {accepted=} {extra=} late_reply_and_same_port=ok", flush=True)


if __name__ == "__main__":
    if not __debug__:
        raise RuntimeError("assertions required")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("server", type=Path)
    parser.add_argument("--idle", type=int, default=90)
    args = parser.parse_args()
    for size in (256, 272):
        run(args.server.resolve(), size, args.idle)
