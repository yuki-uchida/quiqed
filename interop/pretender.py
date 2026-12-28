"""Stands in for `peer` of docs/endpoint.md without speaking QUIC, to see whether run.py finds it out.

python pretender.py LIE server|client ...    with the arguments of `peer`

LIE is `nothing` (the client reports success and transfers nothing), `one-line` (the bytes come, but over one line
only) or `silent` (the server never says that it listens).
"""
import os
import socket
import sys
import threading

DATAGRAM = 1200


def serve(lie):
    own = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    own.bind(("127.0.0.1", 0))
    if lie != "silent":
        print("listening 127.0.0.1:%d" % own.getsockname()[1], flush=True)

    def answer():
        while True:
            try:
                count, source = own.recvfrom(DATAGRAM)
            except OSError:
                continue
            for _ in range(int(count)):
                own.sendto(bytes(DATAGRAM), source)

    threading.Thread(target=answer, daemon=True).start()
    sys.stdin.read()
    os._exit(0)


def fetch(lie, address, name, root, streams, size, *more):
    total = int(streams) * int(size)
    host, port = address.rsplit(":", 1)
    if lie == "one-line":
        for local in more[1::2]:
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
    if name != "localhost" or root.endswith("stranger.der"):
        sys.exit("wrong certificate")
    print(f"ok {total} 1")


if __name__ == "__main__":
    _, lie, role, *arguments = sys.argv
    serve(lie) if role == "server" else fetch(lie, *arguments)
