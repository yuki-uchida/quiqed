"""Prove rattle/proved, and keep the engine's files equal to the proven source.

python rattle/prove.py            compare the derived files and prove the package
python rattle/prove.py --write    write the derived files, then prove
python rattle/prove.py --mutate   succeed only if the prover refuses every planted mistake
python rattle/prove.py --mutate seen mtu   the same with the mistakes in these sources only

Proofs run on Linux, in the WSL distribution `quiqed`. Exit status 3: there is no prover on this
computer. A prover that is there and does not finish its work is a failure.
"""
import argparse
import difflib
import io
import re
import subprocess
import sys
import tarfile
import time
from pathlib import Path

HERE = Path(__file__).resolve().parent
PACKAGE = HERE / "proved"
# A source of the package -> the file below rattle/ that is made from it.
DERIVED = {"src/core.rt": "engine/core.rt", "src/packet.rt": "engine/packet.rt",
           "src/ranges.rt": "engine/ranges.rt",
           "src/frames.rt": "engine/frames.rt", "src/path_frames.rt": "engine/path_frames.rt",
           "src/stream.rt": "engine/stream.rt", "src/seen.rt": "engine/seen.rt",
           "src/mtu.rt": "engine/mtu.rt", "src/params.rt": "engine/params.rt", "src/der.rt": "tls/der.rt",
           "src/messages.rt": "tls/messages.rt",
           "src/field25519.rt": "crypto/field25519.rt"}
# A file the package needs as it is -> where it is below rattle/.
USED = {"src/crypto/hash.rt": "crypto/hash.rt", "src/crypto/constant_time.rt": "crypto/constant_time.rt"}
DISTRIBUTION = "quiqed"
RATTLE = "/opt/rattle/rattle-x86_64-linux"
NOT_CHECKED = 3
TIME_LIMIT = 1200

# (file of the package, text that occurs once in it, the mistake put in its place)
MUTATIONS = [
    ("src/core.rt", "} else if n < 16384 {", "} else if n <= 16384 {"),
    ("src/core.rt", "(input[0] & 63) as u64", "(input[0] & 127) as u64"),
    ("src/core.rt", "if input.len() < width {", "if input.len() + 1 < width {"),
    ("src/core.rt", "} else if n <= MAX_VARINT {", "} else if n < MAX_VARINT {"),
    ("src/core.rt", "(tag as u8) << 6;", "(tag as u8) << 5;"),
    ("src/packet.rt", "if num_unacked <= 128 {", "if num_unacked <= 129 {"),
    ("src/packet.rt", "|| out.len() < pn_len {", "|| out.len() + 1 < pn_len {"),
    ("src/packet.rt", "bytes.len() > 4 {", "bytes.len() > 5 {"),
    ("src/packet.rt", "&& candidate <= expected - pn_hwin", "&& candidate < expected - pn_hwin"),
    ("src/packet.rt", "if candidate > expected + pn_hwin &&", "if candidate >= expected + pn_hwin &&"),
    ("src/packet.rt", "candidate < (1u64 << 62) - pn_win", "candidate <= (1u64 << 62) - pn_win"),
    ("src/packet.rt", "if truncated > pn_mask {", "if truncated >= pn_mask {"),
    ("src/packet.rt", "if length > (datagram.len() - pn_offset) as u64 {", "if length > datagram.len() as u64 {"),
    ("src/packet.rt", "if pn_offset >= datagram.len() {", "if pn_offset > datagram.len() {"),
    ("src/packet.rt", "if dcid_len > MAX_CID_LEN {", "if dcid_len > MAX_CID_LEN + 1 {"),
    ("src/packet.rt", "pn_len > self.packet_end - self.pn_offset {", "pn_len > self.packet_end - self.pn_offset + 1 {"),
    ("src/packet.rt", "if rest.len() < RETRY_TAG_LEN {", "if rest.len() + 1 < RETRY_TAG_LEN {"),
    ("src/frames.rt", "if first_range > largest {", "if first_range > largest + 1 {"),
    ("src/frames.rt", "if cid_len < 1 || cid_len > 20 {", "if cid_len < 1 || cid_len > 21 {"),
    ("src/frames.rt", "take_slice(input, &mut at, 16)?;", "take_slice(input, &mut at, 8)?;"),
    ("src/frames.rt", "if len > (input.len() - *at) as u64 {", "if len > input.len() as u64 {"),
    ("src/frames.rt", "Ok((Frame::Datagram(data), input.len()))", "Ok((Frame::Datagram(data), input.len() + 1))"),
    ("src/path_frames.rt", "if *at >= input.len() {", "if *at > input.len() {"),
    ("src/stream.rt", "if len > (input.len() - at) as u64 {", "if len > input.len() as u64 {"),
    ("src/mtu.rt", "self.bound = size - 1;", "self.bound = size - 253;"),
    ("src/mtu.rt", "(bound - self.size + 1) / 2", "(bound - self.size + 1) / 3"),
    ("src/mtu.rt", "if bound - self.size < STEP {", "if bound < self.size {"),
    ("src/mtu.rt", "self.size = size;", "self.size = self.bound;"),
    ("src/mtu.rt", "if self.gone + 1 == GONE {", "if self.gone == GONE {"),
    ("src/params.rt", "const MAX_STREAMS: u64 = 1u64 << 60;", "const MAX_STREAMS: u64 = 1u64 << 61;"),
    ("src/params.rt", "if value < 1200 {", "if value < 1199 {"),
    ("src/params.rt", "if value > 20 {", "if value > 21 {"),
    ("src/params.rt", "if value >= MAX_ACK_DELAY {", "if value > MAX_ACK_DELAY {"),
    ("src/params.rt", "if value < 2 {", "if value < 1 {"),
    ("src/params.rt", "if end - start > 20 {", "if end - start > 21 {"),
    ("src/params.rt", "if value.len() < 41", "if value.len() < 24"),
    ("src/params.rt", "|| value[24] == 0", "|| value[24] == 21"),
    ("src/params.rt", "|| value[24] > 20", "|| value[24] > 21"),
    ("src/params.rt", "input[at + 25..token_at]", "input[at + 42..token_at]"),
    ("src/params.rt", "|| id == 0x0d || id == 0x10) {", "|| id == 0x0d) {"),
    ("src/params.rt", "if len > (input.len() - at) as u64 {", "if len > input.len() as u64 {"),
    ("src/der.rt", "if data.len() < 2 || data[0] == 0", "if data.len() < 1 || data[0] == 0"),
    ("src/der.rt", "data.len() - start < count ||", "data.len() - start + 1 < count ||"),
    ("src/der.rt", "if data.len() - start < len {", "if data.len() < len {"),
    ("src/der.rt", "self.rest = &data[start + len..];", "self.rest = &data[start..];"),
    ("src/der.rt", "(value.len() > 1 &&", "(value.len() > 0 &&"),
    ("src/der.rt", "if unused > 7 ||", "if unused > 8 ||"),
    ("src/messages.rt", "if len > self.rest.len() {", "if len > self.rest.len() + 1 {"),
    ("src/messages.rt", "if len < min {", "if len + 1 < min {"),
    ("src/messages.rt", "seen.resize(1024, 0);", "seen.resize(1023, 0);"),
    ("src/messages.rt", "random.copy_from_slice(reader.take(32)?);", "random.copy_from_slice(reader.take(31)?);"),
    ("src/stream.rt", "header[0] = 14 + frame.fin as u8;", "header[0] = 12 + frame.fin as u8;"),
    ("src/stream.rt", "used += encode(frame.offset,", "used += encode(frame.id,"),
    ("src/stream.rt", "fin: flags & 1 != 0,", "fin: flags & 2 != 0,"),
    ("src/ranges.rt", "if self.ranges[mid].1 < n {", "if self.ranges[mid].1 <= n {"),
    ("src/ranges.rt", "if n < end => start <= n,", "if n <= end => start <= n,"),
    ("src/ranges.rt", "low <= start && end <= high,", "end <= high,"),
    ("src/ranges.rt", "low <= start && end <= high,", "low <= start && end < high,"),
    ("src/ranges.rt", "self.ranges[drop - 1].1;", "self.ranges[drop - 1].0;"),
    ("src/ranges.rt", "self.ranges[to].0 <= end {", "self.ranges[to].0 < end {"),
    ("src/ranges.rt", "high = high.max(b);", "high = high.max(end);"),
    ("src/ranges.rt", "let right = end < b;", "let right = end <= b;"),
    ("src/ranges.rt", "} else if b <= start {", "} else if b < start {"),
    ("src/ranges.rt", "known += overlap(a, b, start, end);", "known += overlap(a, b, start, start);"),
    ("src/ranges.rt", "end - start - known\n", "end - start - known.min(1)\n"),
    ("src/ranges.rt", "removed += overlap(a, b, start, end);", "removed += overlap(a, b, start, end).min(1);"),
    ("src/seen.rt", "const KEPT: u64 = 26_000_000;", "const KEPT: u64 = 25_999_999;"),
    ("src/claims.rt", "again ≤ made_again + 5000000)", "again ≤ made_again + 5998000)"),  # beyond what is remembered: seen
    ("src/seen.rt", "while parts.len() < PARTS {", "while parts.len() <= PARTS {"),
    ("src/seen.rt", "self.parts[id[0] as usize]", "self.parts[id[1] as usize]"),
    ("src/seen.rt", "if part[at].0 <= now {", "if part[at].0 < now {"),
    ("src/seen.rt", "part.swap_remove(at);", "part.truncate(at);"),
    ("src/seen.rt", "if part.len() >= MOST {", "if part.len() > MOST {"),
    ("src/seen.rt", "if a[i] != b[i] {", "if a[i] > b[i] {"),
    ("src/field25519.rt", "else { 19 * b[j] };", "else { 18 * b[j] };"),
    ("src/field25519.rt", "wide[i + 1] += wide[i] >> 51;", "wide[i + 1] += wide[i] >> 52;"),
    ("src/field25519.rt", "a[0] += 19 * over;", "a[0] += 18 * over;"),
    ("src/field25519.rt", "[4 * (LOW - 18), ", "[4 * (LOW - 19), "),
]

# Attributes and clauses that only the prover reads.
ATTRIBUTE = re.compile(r"#!?\[(total|never_panics|unconfined)\]$")
CLAUSE = re.compile(r"(requires|ensures|panics_only_if|ghost|prove!)(?!\w)")


def derive(name, text):
    """The source `text` without its contracts and ghost code, and nothing else changed."""
    out = [f"// Made from rattle/proved/{name} by rattle/prove.py. Edit that file, not this one."]
    depth, contract = 0, False
    for line in text.splitlines():
        code = line.strip()
        clause = CLAUSE.match(code)
        if depth or clause:
            depth += code.count("{") - code.count("}")
            contract = contract or bool(clause) and clause[1] != "prove!"
        elif not ATTRIBUTE.match(code):
            # Clauses stand between a signature and its `{`, which goes back to the signature.
            if contract and code == "{":
                out[-1] += " {"
            else:
                out.append(line)
            contract = False
    return "\n".join(out) + "\n"


def compare(write):
    same = True
    for source, target in DERIVED.items():
        made = derive(source, (PACKAGE / source).read_text(encoding="utf-8"))
        file = HERE / target
        if write:
            file.write_text(made, encoding="utf-8")
        found = file.read_text(encoding="utf-8")
        if found == made:
            print(f"rattle/{target} is made from rattle/proved/{source}")
        else:
            same = False
            print(f"rattle/{target} differs from what rattle/proved/{source} makes (--write writes it):")
            sys.stdout.writelines(difflib.unified_diff(found.splitlines(True), made.splitlines(True),
                                                       f"rattle/{target}", "derived", n=2))
    return same


def wsl(script, data=b""):
    """The exit status of the script and what it printed."""
    command = ["wsl.exe", "-d", DISTRIBUTION, "--exec", "bash", "-c", script]
    try:
        done = subprocess.run(command, input=data, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                              timeout=TIME_LIMIT)
    except subprocess.TimeoutExpired:
        return 1, f"not finished after {TIME_LIMIT} s"
    # wsl.exe writes its own errors in UTF-16.
    encoding = "utf-16-le" if b"\0" in done.stdout else "utf-8"
    return done.returncode, done.stdout.decode(encoding, "replace").strip()


def missing():
    """Why this computer has no prover, or None if it has one."""
    try:
        status, out = wsl(f"test -x {RATTLE}/cargo-rattle")
    except OSError as error:
        return str(error)
    return None if status == 0 else out or f"no {RATTLE}/cargo-rattle"


def prove(mutation=None):
    """Return whether the package, with `mutation` planted, is proved, and what the prover said."""
    archive = io.BytesIO()
    with tarfile.open(fileobj=archive, mode="w") as tar:
        for path in sorted(PACKAGE.rglob("*")):
            name = path.relative_to(PACKAGE).as_posix()
            if not path.is_file() or name.startswith("target/"):
                continue
            text = path.read_text(encoding="utf-8")
            if mutation and name == mutation[0]:
                text = text.replace(mutation[1], mutation[2])
            data = text.encode("utf-8")
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, io.BytesIO(data))
        for name, source in USED.items():
            tar.add(HERE / source, arcname=name)
    # A folder of its own for each run, so that no earlier result is taken over.
    status, out = wsl(f'export PATH={RATTLE}:/usr/bin:/bin; d=$(mktemp -d) && cd "$d" && tar -xf - && '
                      'cargo-rattle prove; s=$?; cd /; rm -rf "$d"; exit $s', archive.getvalue())
    return status == 0 and "Proved `proved`" in out, out


def refusal(mutation):
    """The line that shows why the prover refused the mistake, or None if it did not."""
    proved, out = prove(mutation)
    # A goal left open or a proof that no longer fits. A source that does not parse shows neither.
    if proved or not re.search(r"goals that|--> proofs/", out):
        return None, out
    shown = re.search(r"values at this goal: .*|goal [\w-]+, line \d+|--> proofs/\S+", out)
    return shown[0] if shown else "refused", out


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--write", action="store_true")
    group.add_argument("--mutate", nargs="*", metavar="NAME")
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    mutate = args.mutate is not None
    planted = [m for m in MUTATIONS if mutate and (not args.mutate or Path(m[0]).stem in args.mutate)]
    if mutate:
        unknown = set(args.mutate) - {Path(m[0]).stem for m in MUTATIONS}
        if unknown:
            sys.exit(f"no mistakes for {', '.join(sorted(unknown))}")
        for name, old, _ in planted:
            found = (PACKAGE / name).read_text(encoding="utf-8").count(old)
            if found != 1:
                sys.exit(f"rattle/proved/{name} contains {found} times: {old}")
    same = mutate or compare(args.write)
    absent = missing()
    if absent:
        print(f"{absent}\nNOT CHECKED: the proofs need the WSL distribution `{DISTRIBUTION}` with Rattle in {RATTLE}. "
              "Nothing was proved.")
        sys.exit(NOT_CHECKED if same else 1)
    sys.exit(check(planted) or not same)


def check(planted):
    """Prove the package, and that each planted mistake is refused. Return whether it failed."""
    start = time.perf_counter()
    proved, out = prove()
    if not proved:
        print(out)
        sys.exit("the proof of rattle/proved failed")
    print(f"proved rattle/proved in {time.perf_counter() - start:.0f} s", flush=True)
    missed = False
    # One at a time: several provers at once have stopped the WSL service.
    for mutation in planted:
        name, old, new = mutation
        shown, out = refusal(mutation)
        missed |= shown is None
        print(f"{'refused' if shown else 'NOT REFUSED'} {name}: {old!r} -> {new!r}")
        print(f"    {shown}" if shown else out, flush=True)
    return missed


if __name__ == "__main__":
    main()
