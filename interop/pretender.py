"""Stands in for `peer` of docs/endpoint.md without speaking QUIC, to see whether run.py finds it out.

python pretender.py LIE server|client ...    with the arguments of `peer`

LIE is `nothing` (the client reports success and transfers nothing), `handshake` (as many bytes come as a handshake
takes, and no data), `one-line` (the bytes come, but over one line only), `three-lines` (the bytes come over all three
lines in about equal parts, and the server always answers to the first address from which it heard a line),
`one-line-later` (as `three-lines`, then it says that it sends early data and fetches all again over one line), `crash`
(the client breaks down over a certificate that it has to refuse), `late` (it ends as after a refusal, but only once
the connection would have timed out) or `silent` (the server never says that it listens).
"""
import os
import socket
import sys
import threading
import time

DATAGRAM = 1200


def serve(lie):
    own = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    own.bind(("127.0.0.1", 0))
    if lie != "silent":
        print("listening 127.0.0.1:%d" % own.getsockname()[1], flush=True)

    def answer():
        first = {}
        while True:
            try:
                count, source = own.recvfrom(DATAGRAM)
            except OSError:
                continue
            if count[:1] >= b"\x80":  # What only looks like early data.
                continue
            if b":" in count:
                count, line = count.split(b":")
                source = first.setdefault(line, source)
            for _ in range(int(count)):
                own.sendto(bytes(DATAGRAM), source)

    threading.Thread(target=answer, daemon=True).start()
    sys.stdin.read()
    os._exit(0)


def fetch(lie, address, name, root, streams, size, *more):
    options = [more[i:i + 2] for i in range(0, len(more), 2)]
    total = int(streams) * int(size) * int(dict(option for option in options if len(option) == 2).get("--times", 1))
    host, port = address.rsplit(":", 1)
    wrong = name != "localhost" or root.endswith("stranger.der")
    if lie == "crash" and wrong:
        raise IndexError("index out of bounds")
    if lie == "late" and wrong:
        time.sleep(4)
    if lie == "handshake":
        line = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        line.settimeout(0.5)
        line.sendto(b"8", (host, int(port)))
        try:
            for _ in range(8):
                line.recv(DATAGRAM)
        except socket.timeout:
            pass  # The case with losses.
    if lie == "one-line":
        for local in [option[1] for option in options if option[0] == "--local"]:
            other = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            other.bind((local.rsplit(":", 1)[0], 0))
            other.sendto(b"0", (host, int(port)))
        line = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        line.settimeout(0.5)
        came = 0
        while came <= total:
            line.sendto(b"16", (host, int(port)))
            try:
                for _ in range(16):
                    came += len(line.recv(DATAGRAM))
            except socket.timeout:
                break  # A line that was cut stays dead.
    if lie in ("three-lines", "one-line-later"):
        lines = ["127.0.0.1", *(option[1].rsplit(":", 1)[0] for option in options if len(option) == 2 and option[0] == "--local")]
        came, lock, stop = 0, threading.Lock(), threading.Event()

        def line(at, local):
            nonlocal came
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind((local, 0))
            sock.settimeout(0.2)
            request = f"16:{at}".encode()
            while not stop.is_set():
                sock.settimeout(0.2)
                sock.sendto(request, (host, int(port)))
                for _ in range(16):
                    try:
                        data = sock.recv(DATAGRAM)
                    except (socket.timeout, OSError):
                        break
                    sock.settimeout(0.05)
                    with lock:
                        came += len(data)
                        if came > total:
                            stop.set()
                            break
            sock.close()

        threads = [threading.Thread(target=line, args=(at, local), daemon=True) for at, local in enumerate(lines)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
    if lie == "one-line-later":
        time.sleep(0.2)  # For what is still under way on the three lines.
        line = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        line.settimeout(0.5)
        for _ in range(2):  # The head of a 0-RTT packet of version 1, and nothing behind it.
            line.sendto(bytes([0xd0, 0, 0, 0, 1, 0, 0, 0]), (host, int(port)))
        came = 0
        while came <= total:
            line.sendto(b"16", (host, int(port)))
            for _ in range(16):
                try:
                    came += len(line.recv(DATAGRAM))
                except socket.timeout:
                    break
    if wrong:
        sys.exit("wrong certificate")
    print(f"ok {total} 1")


if __name__ == "__main__":
    _, lie, role, *arguments = sys.argv
    serve(lie) if role == "server" else fetch(lie, *arguments)
