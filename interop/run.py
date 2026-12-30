"""Lets the programs `peer` of docs/endpoint.md talk to each other: every client with every server.

python interop/run.py [--servers rattle,blood,quinn,noq] [--clients rattle,blood,quinn,noq] [--only CASE,...]
python interop/run.py --mutate    succeeds when programs that only pretend (interop/pretender.py) are found out

Prints a table of the cases and ends with 1 if one failed. Between the two programs stands a relay. It counts
what the server sends, and in some cases it loses, delays and reorders datagrams or cuts a line.
"""
import argparse
import heapq
import random
import selectors
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from toolchain import EXE, RATTLE_BUILD, ROOT, WORK, build_blood

TIMEOUT = 60
START = 10
# A refusal answers a certificate at once. One that comes later is a connection that timed out.
REFUSAL = 10
# More than a handshake takes, so that the count of the relay shows whether the data came.
SMALL = 100_000
# Those that can use several paths. Quinn cannot.
MULTIPLE = ["rattle", "blood", "noq"]
# Those with the TLS of rustls, whose suites and groups can be set.
RUSTLS = ["quinn", "noq"]
SUITES = ["AES_128_GCM", "AES_256_GCM", "CHACHA20"]
GROUPS = ["X25519MLKEM768", "X25519", "secp256r1", "secp384r1"]
# Where the client's second and third line start.
OTHER_ADDRESSES = ["127.0.0.2", "127.0.0.3"]
# Seconds of data that wait in front of a line of limited rate; what comes on top of them is lost.
QUEUE = 0.05


def build(name, folder):
    """The command that starts the program."""
    exe = folder / f"{name}.exe"
    if name == "blood":
        done = build_blood("quiqed.peer.main", exe)
    else:
        command, cwd = {"rattle": ([*RATTLE_BUILD, ROOT / "rattle/peer.rt", exe, "-O3"], ROOT),
                        "quinn": (["cargo", "build", "--locked"], ROOT / "interop/quinn"),
                        "noq": (["cargo", "build", "--locked"], ROOT / "interop/noq")}[name]
        done = subprocess.run([str(c) for c in command], cwd=cwd, capture_output=True, encoding="utf-8", errors="replace")
    if done.returncode:
        sys.exit(f"{name} does not build\n{done.stdout[-3000:]}{done.stderr[-3000:]}")
    if name in ("quinn", "noq"):
        shutil.copy(ROOT / f"interop/{name}/target/debug/quiqed-peer-{name}{EXE}", exe)
    return [str(exe)]


def certificates(folder):
    """A root, an intermediate and a server for each kind of key, as DER, all for `localhost`."""
    def openssl(*args):
        done = subprocess.run(["openssl", *map(str, args)], cwd=folder, capture_output=True, text=True)
        if done.returncode:
            sys.exit(f"openssl {' '.join(map(str, args))}\n{done.stderr}")

    def certificate(name, kind, issuer, extensions):
        openssl("genpkey", *kind, "-out", f"{name}.pem")
        openssl("pkcs8", "-topk8", "-nocrypt", "-in", f"{name}.pem", "-outform", "DER", "-out", f"{name}.key.der")
        (folder / f"{name}.ext").write_text("\n".join(extensions) + "\n")
        openssl("req", "-new", "-key", f"{name}.pem", "-subj", f"/CN={name}", "-out", f"{name}.csr")
        signer = ["-signkey", f"{name}.pem"] if issuer is None else ["-CA", f"{issuer}.crt", "-CAkey", f"{issuer}.pem", "-CAcreateserial"]
        openssl("x509", "-req", "-in", f"{name}.csr", *signer, "-days", 3650, "-extfile", f"{name}.ext", "-out", f"{name}.crt")
        openssl("x509", "-in", f"{name}.crt", "-outform", "DER", "-out", f"{name}.der")

    p256 = ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-256"]
    authority = ["basicConstraints=critical,CA:TRUE", "keyUsage=critical,keyCertSign,cRLSign", "subjectKeyIdentifier=hash"]
    server = ["basicConstraints=critical,CA:FALSE", "keyUsage=critical,digitalSignature", "extendedKeyUsage=serverAuth",
              "subjectAltName=DNS:localhost,IP:127.0.0.1", "authorityKeyIdentifier=keyid"]
    certificate("root", p256, None, authority)
    certificate("stranger", p256, None, authority)
    certificate("intermediate", p256, "root", [*authority, "authorityKeyIdentifier=keyid"])
    for name, kind in {
        "p256": p256,
        "p384": ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"],
        "ed25519": ["-algorithm", "ED25519"],
        "rsa": ["-algorithm", "RSA", "-pkeyopt", "rsa_keygen_bits:2048"],
    }.items():
        certificate(name, kind, "root", server)
    certificate("chained", p256, "intermediate", server)


def packets(data):
    """The types of the packets of version 1 in a datagram with long headers (RFC 9000, section 17.2)."""
    def number(at):
        size = 1 << (data[at] >> 6)
        return int.from_bytes(data[at:at + size], "big") & (1 << 8 * size - 2) - 1, at + size

    found, at = [], 0
    try:
        while data[at] >> 7 and data[at + 1:at + 5] == b"\0\0\0\1":
            found.append(("Initial", "0-RTT", "Handshake", "Retry")[data[at] >> 4 & 3])
            if found[-1] == "Retry":
                break
            behind = at + 6 + data[at + 5]
            behind += 1 + data[behind]
            if found[-1] == "Initial":
                token, behind = number(behind)
                behind += token
            length, behind = number(behind)
            at = behind + length
    except IndexError:
        pass
    return found


class Relay:
    """Forwards datagrams between the clients and one server. Every client address is a line of its own."""

    def __init__(self, server, loss=0.0, delay=0.0, jitter=0.0, cut_after=None, rate=None, mtu=None, mtu_after=0, spare=False):
        self.server, self.loss, self.delay, self.jitter = server, loss, delay, jitter
        # Whether the datagrams of the server with an Initial packet all arrive.
        self.spare = spare
        # Bytes a second that a line takes in each direction, and when its queue is empty again.
        self.rate, self.free = rate, {}
        # After so many bytes towards the clients, the busiest line is cut.
        self.cut_after = cut_after
        self.cut = None
        # After so many bytes, datagrams longer than `mtu` are lost. How many those were, and how many of the
        # others are longer than what fits everywhere.
        self.mtu, self.mtu_after = mtu, mtu_after
        self.too_long = self.long = 0
        self.bytes = Counter()
        # Datagrams of the server with a Retry packet, and of the clients with early data.
        self.retries = self.early = 0
        self.lines = {}
        self.waiting = []
        self.random = random.Random(1)
        self.selector = selectors.DefaultSelector()
        self.front = self.open()
        self.front.bind(("127.0.0.1", 0))
        self.address = "127.0.0.1:%d" % self.front.getsockname()[1]
        self.running = True
        self.thread = threading.Thread(target=self.run, daemon=True)
        self.thread.start()

    def open(self):
        opened = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        opened.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 22)
        opened.setblocking(False)
        self.selector.register(opened, selectors.EVENT_READ)
        return opened

    def forward(self, via, to, data):
        if self.mtu and sum(self.bytes.values()) >= self.mtu_after:
            if len(data) > self.mtu:
                self.too_long += 1
                return
            self.long += len(data) > 1200
        if self.random.random() < self.loss and not (self.spare and via is self.front and "Initial" in packets(data)):
            return
        now = time.perf_counter()
        if self.rate:
            start = max(now, self.free.get((via, to), now))
            if start - now > QUEUE:
                return
            now = self.free[via, to] = start + len(data) / self.rate
        at = now + self.delay + self.random.random() * self.jitter
        heapq.heappush(self.waiting, (at, self.random.random(), via, to, data))

    def receive(self, opened):
        for _ in range(64):
            try:
                data, source = opened.recvfrom(65536)
            except BlockingIOError:
                return
            except ConnectionResetError:  # Windows: nobody listens where an earlier datagram went.
                continue
            if opened is self.front:
                if source not in self.lines:
                    self.lines[source] = self.open()
                    self.lines[source].bind(("127.0.0.1", 0))
                self.early += "0-RTT" in packets(data)
                if source != self.cut:
                    self.forward(self.lines[source], self.server, data)
                continue
            client = next(address for address, line in self.lines.items() if line is opened)
            if client == self.cut:
                continue
            self.bytes[client] += len(data)
            self.retries += "Retry" in packets(data)
            self.forward(self.front, client, data)
            if self.cut is None and self.cut_after and sum(self.bytes.values()) >= self.cut_after:
                self.cut = self.bytes.most_common(1)[0][0]
                self.at_cut = Counter(self.bytes)

    def run(self):
        while self.running:
            now = time.perf_counter()
            while self.waiting and self.waiting[0][0] <= now:
                _, _, via, to, data = heapq.heappop(self.waiting)
                try:
                    via.sendto(data, to)
                except OSError:
                    pass
            pause = max(0.0, self.waiting[0][0] - now) if self.waiting else 0.05
            for key, _ in self.selector.select(min(pause, 0.05)):
                self.receive(key.fileobj)

    def close(self):
        self.running = False
        self.thread.join()
        for opened in [self.front, *self.lines.values()]:
            opened.close()
        self.selector.close()


class Server:
    def __init__(self, program, *args):
        self.process = subprocess.Popen([*program, "server", "127.0.0.1:0", *map(str, args)], stdin=subprocess.PIPE,
                                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        limit = threading.Timer(START, self.process.kill)
        limit.start()
        first = self.process.stdout.readline().split()
        limit.cancel()
        if len(first) != 2 or first[0] != "listening":
            self.process.kill()
            raise RuntimeError("the server does not start: " + self.process.communicate()[1][-500:])
        self.address = first[1]

    def close(self):
        try:
            # It takes a tenth of a second, but on a very busy computer two took more than 10 s.
            _, errors = self.process.communicate(timeout=TIMEOUT)
        except subprocess.TimeoutExpired:
            state = "goes on" if self.process.poll() is None else "is gone, but its output stays open"
            self.process.kill()
            self.process.communicate()
            raise RuntimeError(f"{TIMEOUT} s after its input ended the server {state}")
        if self.process.returncode:
            raise RuntimeError(f"the server ended with {self.process.returncode}: {errors[-500:]}")


def client(program, line, *args, streams=1, size=SMALL, times=1, name="localhost", root="root.der", limit=TIMEOUT, folder):
    before = sum(line.bytes.values())
    try:
        again = ["--times", str(times)] if times > 1 else []
        done = subprocess.run([*program, "client", line.address, name, folder / root, str(streams), str(size), *again, *args],
                              capture_output=True, text=True, timeout=limit)
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"the client is not done after {limit} s")
    total = times * streams * size
    if done.returncode == 0 and done.stdout.split()[:2] != ["ok", str(total)]:
        raise RuntimeError(f"the client printed {done.stdout!r}")
    carried = sum(line.bytes.values()) - before
    if done.returncode == 0 and carried <= total:
        raise RuntimeError(f"the client reports {total} bytes, but the server sent {carried}")
    return done


def works(done):
    if done.returncode:
        raise RuntimeError(f"the client ended with {done.returncode}: {done.stderr.strip()[-500:]}")
    return done.stdout.split()[2] + " ms"


def refuses(done):
    if done.returncode == 0:
        raise RuntimeError("the client accepted the server")
    # One line and 1 is how a program refuses. A crash looks different.
    if done.returncode != 1 or len(done.stderr.strip().splitlines()) != 1:
        raise RuntimeError(f"the client ended with {done.returncode} instead of refusing: {done.stderr.strip()[-500:]}")


# A case gets the two programs, their names and the folder of the certificates, and gives a remark or
# raises. `plain` makes one from a function that needs no more than a running server.

def plain(function, certificate="p256", relay=None, server_args=()):
    def case(server_program, client_program, folder):
        chain = folder / "chained.der", folder / "intermediate.der"
        files = ",".join(map(str, chain)) if certificate == "chained" else folder / f"{certificate}.der"
        server = Server(server_program, files, folder / f"{certificate}.key.der", *server_args)
        line = None
        try:
            host, port = server.address.rsplit(":", 1)
            line = Relay((host, int(port)), **relay or {})
            return function(client_program, line, folder)
        finally:
            if line:
                line.close()
            server.close()
    return case


def transfer(streams, size, *args):
    return lambda program, line, folder: works(client(program, line, *args, streams=streams, size=size, folder=folder))


def refusal(**wrong):
    def run(program, line, folder):
        refuses(client(program, line, limit=REFUSAL, folder=folder, **wrong))
        # The server goes on for others.
        return works(client(program, line, folder=folder))
    return run


def narrow(again):
    """The server looks for the longest datagrams that get through. `again` if that has to find some."""
    def run(program, line, folder):
        remark = works(client(program, line, size=10_000_000, folder=folder))
        if not line.too_long or again and line.long < 1000:
            raise RuntimeError(f"{line.too_long} datagrams were too long, {line.long} others longer than 1200 bytes")
        return remark
    return run


def asked_back(program, line, folder):
    """The server accepts only clients that have come back with the token of its Retry packet."""
    remark = works(client(program, line, folder=folder))
    if not line.retries:
        raise RuntimeError("the server sent no Retry packet")
    return remark


def comes_back(option):
    """Three connections, the second and the third with the ticket of the one before."""
    def run(program, line, folder):
        remark = works(client(program, line, option, times=3, folder=folder))
        if option != "--resume" and line.early < 2:
            raise RuntimeError(f"{line.early} datagrams of the client had early data")
        return remark
    return run


def early_and_lossy(**relay):
    return plain(comes_back("--early"), relay=dict(loss=0.03, delay=0.005, jitter=0.005, **relay), server_args=["--retry", "--early"])


def has_addresses():
    """Whether this computer has more of 127.0.0.0/8 than 127.0.0.1. macOS has not, unless someone adds them."""
    for address in OTHER_ADDRESSES:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as tried:
            try:
                tried.bind((address, 0))
            except OSError:
                return False
    return True


def three_lines(program, line, folder):
    # Without other addresses the port alone tells the lines apart.
    second, third = (f"{address}:0" for address in (OTHER_ADDRESSES if has_addresses() else ["127.0.0.1"] * 2))
    remark = works(client(program, line, "--local", second, "--local", third, size=6_000_000, folder=folder))
    if len(line.bytes) < 3 or min(line.bytes.values()) < 50_000:
        raise RuntimeError(f"not all lines were used: {dict(line.bytes)}")
    if line.cut_after and line.cut is None:
        raise RuntimeError("the line was never cut")
    return remark


CASES = {
    "one stream": plain(transfer(1, 10_000_000)),
    "many streams": plain(transfer(300, 10_000)),
    "empty": plain(transfer(3, 0)),
    "losses": plain(transfer(2, 200_000), relay=dict(loss=0.03, delay=0.005, jitter=0.005)),
    "1300 bytes": plain(narrow(True), relay=dict(delay=0.002, mtu=1300)),
    # Quinn looks again only a minute after a line has become narrower.
    "narrower": plain(narrow(False), relay=dict(delay=0.002, mtu=1300, mtu_after=3_000_000)),
    "Retry": plain(asked_back, server_args=["--retry"]),
    "Resumption": plain(comes_back("--resume")),
    "0-RTT": plain(comes_back("--early"), server_args=["--early"]),
    "0-RTT and losses": early_and_lossy(),
    "Retry and losses": plain(asked_back, relay=dict(loss=0.03, delay=0.005, jitter=0.005), server_args=["--retry"]),
    "P-384": plain(transfer(1, SMALL), "p384"),
    "Ed25519": plain(transfer(1, SMALL), "ed25519"),
    "RSA": plain(transfer(1, SMALL), "rsa"),
    "chain": plain(transfer(1, SMALL), "chained"),
    "wrong name": plain(refusal(name="example.org")),
    "wrong root": plain(refusal(root="stranger.der")),
}
# Lines of limited rate: over lines that take any amount, one of them alone may well carry everything.
THREE = dict(delay=0.002, rate=3_000_000)
MULTIPATH = {
    "three paths": plain(three_lines, relay=THREE, server_args=["--paths", 4]),
    "a path cut": plain(three_lines, relay=dict(THREE, cut_after=2_000_000), server_args=["--paths", 4]),
}


def forced(server, option, value):
    """A small transfer where rustls offers or accepts nothing else. A server that has it chooses by its own order."""
    if server in RUSTLS:
        return plain(transfer(1, SMALL), server_args=[option, value])
    return plain(transfer(1, SMALL, option, value))


def cases(server, client_):
    for name, case in CASES.items():
        # Quinn 0.11.12 and noq 1.7.0 now and then never send a lost ServerHello again after they took early data.
        if name == "0-RTT and losses" and server in RUSTLS:
            case = early_and_lossy(spare=True)
        yield name, case
    # A server with rustls refuses early data only with a ticket whose age is wrong, which a client with rustls
    # does not send.
    if server not in RUSTLS or client_ not in RUSTLS:
        option = "--early" if server in RUSTLS else "--early-refused"
        yield "0-RTT refused", plain(comes_back("--early-refused"), server_args=[option])
    if server in MULTIPLE and client_ in MULTIPLE:
        # The client of noq has one socket for all lines, so that only the address tells them apart.
        if client_ != "noq" or has_addresses():
            yield from MULTIPATH.items()
        else:
            print(f"skip  {client_:6} -> {server:6}  {', '.join(MULTIPATH)}: needs the addresses {' and '.join(OTHER_ADDRESSES)}")
    if "quinn" in (server, client_):
        for value in SUITES:
            yield value, forced(server, "--suite", value)
        for value in GROUPS:
            yield value, forced(server, "--group", value)


def pretend(folder):
    """What the runner believes of programs that only pretend."""
    global START, REFUSAL
    certificates(folder)
    both = {**CASES, **MULTIPATH}
    # What a lie is, the cases that find it out, and why they have to.
    lies = [("nothing", list(both), "but the server sent 0"),
            ("handshake", [name for name in CASES if name != "empty"], "but the server sent"),
            ("one-line", ["Retry"], "sent no Retry packet"),
            ("one-line", ["0-RTT"], "0 datagrams of the client had early data"),
            ("one-line", ["three paths"], "not all lines were used"),
            ("one-line", ["a path cut"], "but the server sent"),
            ("crash", ["wrong name", "wrong root"], "instead of refusing")]
    # These are found out by a limit. Only for them it is short: on a busy computer, the others may need
    # longer to start.
    waits = [("late", ["wrong name", "wrong root"], "is not done after"),
             ("silent", ["empty"], "the server does not start")]

    def told(lie, name, reason):
        program = [sys.executable, str(ROOT / "interop/pretender.py"), lie]
        try:
            both[name](program, program, folder)
            return False, "believed"
        except RuntimeError as error:
            return reason in str(error), str(error).strip()

    believed = False
    with ThreadPoolExecutor(4) as pool:
        for limits, group in ((START, REFUSAL), lies), ((3, 2), waits):
            START, REFUSAL = limits
            jobs = [(lie, name, reason) for lie, names, reason in group for name in names]
            for (lie, name, _), (noticed, why) in zip(jobs, pool.map(lambda job: told(*job), jobs)):
                believed |= not noticed
                print(f"{'noticed' if noticed else 'NOT NOTICED'}  {lie}: {name:12} {why}")
    return believed


def main():
    present = [name for name, path in {"rattle": "rattle/peer.rt", "blood": "blood/peer/main.blood", "quinn": "interop/quinn",
                                             "noq": "interop/noq"}.items()
               if (ROOT / path).exists()]
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--servers", default=",".join(present))
    parser.add_argument("--clients", default=",".join(present))
    parser.add_argument("--only", help="names of cases")
    parser.add_argument("--mutate", action="store_true")
    options = parser.parse_args()
    servers, clients = options.servers.split(","), options.clients.split(",")
    WORK.mkdir(exist_ok=True)
    if options.mutate:
        with tempfile.TemporaryDirectory(dir=WORK) as folder:
            sys.exit(pretend(Path(folder)))
    failed = []
    with tempfile.TemporaryDirectory(dir=WORK) as folder, ThreadPoolExecutor(4) as pool:
        folder = Path(folder)
        names = sorted({*servers, *clients})
        made = pool.submit(certificates, folder)
        programs = dict(zip(names, pool.map(lambda name: build(name, folder), names)))
        made.result()
        jobs = [(server, client_, name, pool.submit(case, programs[server], programs[client_], folder))
                for server in servers for client_ in clients for name, case in cases(server, client_)
                if options.only is None or name in options.only.split(",")]
        for server, client_, name, job in jobs:
            try:
                print(f"ok    {client_:6} -> {server:6}  {name:16} {job.result()}")
            except Exception as error:
                failed.append(f"FAIL  {client_:6} -> {server:6}  {name:16} {error}")
    if not jobs:
        sys.exit("no such case")
    # At the end, which is what verify.py shows of a long output.
    print(*failed, sep="\n", end="\n" * bool(failed))
    sys.exit(bool(failed))


if __name__ == "__main__":
    main()
