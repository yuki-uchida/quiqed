"""Run every check of the repository. Independent checks run at the same time."""
import concurrent.futures
import subprocess
import sys
import time

from toolchain import ANTT, BLOOD, ROOT, WORK


class Skipped(Exception):
    """The check needs something that this computer does not have."""


def run(*command, cwd=ROOT, skipped=None):
    """Returns the lines in which a check that passed says what it left out."""
    done = subprocess.run([str(c) for c in command], cwd=cwd,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=1800)
    output = done.stdout.decode("utf-8", "replace")
    if skipped and done.returncode == skipped:
        raise Skipped(output.strip().splitlines()[-1])
    if done.returncode:
        raise RuntimeError(output[-2000:])
    return [line for line in output.splitlines() if line.startswith("skip ")]


CHECKS = {
    # The longest first: started late, it would run on alone at the end.
    "Blood comparison finds planted mistakes": lambda: run(sys.executable, "interop/compare_engines.py", "--mutate"),
    "Rattle modules": lambda: run(sys.executable, "rattle/check.py"),
    "contracts of the Rattle code": lambda: run(sys.executable, "rattle/prove.py", skipped=3),
    "Rattle answers of the specifications": lambda: run(sys.executable, "spec/check.py", "rattle", "--only", "hash,numbers,aead,curve,rsa,mlkem,tls,x509,handshake"),
    "Blood answers of the specifications": lambda: run(sys.executable, "spec/check.py", "blood", "--only", "hash,numbers,aead,curve,rsa,mlkem,tls,x509,handshake"),
    "Lyren proofs and answers of the specifications": lambda: run(sys.executable, "lyren/check.py", skipped=3),
    "ML-KEM of the handshake questions": lambda: run(sys.executable, "spec/fips203.py"),
    "Rattle and Blood answer changed handshakes alike": lambda: run(
        sys.executable, "spec/check.py", "rattle", "blood", "--random-handshake", "8000"),
    "Rattle and Blood give the same answers": lambda: run(sys.executable, "spec/check.py", "rattle", "blood", "--random", "4000"),
    "Rattle and Blood give the same answers on random certificates": lambda: run(sys.executable, "spec/check.py", "rattle", "blood", "--random-x509", "12000"),
    "Blood tests": lambda: run(BLOOD, "test", "--release", cwd=ROOT / "blood"),
    "AnTT proofs": lambda: run(ANTT, "check", "proof", "--no-cache"),
    "receive model matches Rattle": lambda: run(sys.executable, "proof/check_receive.py"),
    "receive check finds a broken set": lambda: run(sys.executable, "proof/check_receive.py", "--mutate"),
    "send model matches Rattle": lambda: run(sys.executable, "proof/check_send.py"),
    "send check finds a broken buffer": lambda: run(sys.executable, "proof/check_send.py", "--mutate"),
    "packet number window matches Rattle": lambda: run(sys.executable, "proof/check_window.py"),
    "window check finds a broken window": lambda: run(sys.executable, "proof/check_window.py", "--mutate"),
    "flow control matches Rattle": lambda: run(sys.executable, "proof/check_credit.py"),
    "flow control check finds a broken limit": lambda: run(sys.executable, "proof/check_credit.py", "--mutate"),
    "congestion accounting matches Rattle": lambda: run(sys.executable, "proof/check_flight.py"),
    "congestion check finds a broken count": lambda: run(sys.executable, "proof/check_flight.py", "--mutate"),
    "nonces match Rattle": lambda: run(sys.executable, "proof/check_nonce.py"),
    "nonce check finds a reused number": lambda: run(sys.executable, "proof/check_nonce.py", "--mutate"),
    "Blood port matches Rattle": lambda: run(sys.executable, "interop/compare_engines.py"),
    "interoperability runner finds out programs that pretend": lambda: run(sys.executable, "interop/run.py", "--mutate"),
    "Rattle talks to Rattle": lambda: run(sys.executable, "interop/run.py", "--servers", "rattle", "--clients", "rattle"),
    "Quinn talks to the Rattle server": lambda: run(sys.executable, "interop/run.py", "--servers", "rattle", "--clients", "quinn"),
    "the Rattle client talks to Quinn": lambda: run(sys.executable, "interop/run.py", "--servers", "quinn", "--clients", "rattle"),
    "the Blood server with the Blood, Rattle and Quinn clients": lambda: run(
        sys.executable, "interop/run.py", "--servers", "blood", "--clients", "blood,rattle,quinn"),
    "the Blood client with the Rattle and Quinn servers": lambda: run(
        sys.executable, "interop/run.py", "--servers", "rattle,quinn", "--clients", "blood"),
    "noq, with several paths, talks to our servers": lambda: run(
        sys.executable, "interop/run.py", "--servers", "rattle,blood", "--clients", "noq"),
    "our clients, with several paths, talk to noq": lambda: run(
        sys.executable, "interop/run.py", "--servers", "noq", "--clients", "rattle,blood"),
    "performance charts belong to the log": lambda: run(sys.executable, "bench/bench.py", "check"),
    "multipath tables belong to their log": lambda: run(sys.executable, "bench/multipath.py", "check"),
    "performance report from the logs and from made-up histories": lambda: run(sys.executable, "bench/check_report.py"),
    "simulated networks for congestion control": lambda: run(sys.executable, "bench/congestion.py", "--check"),
    "tokens of a made-up session are counted right": lambda: run(sys.executable, "usage/check.py"),
    "documents in both languages": lambda: run(sys.executable, "docs/check.py"),
}


def timed(check):
    start = time.perf_counter()
    try:
        return None, check(), time.perf_counter() - start
    except Exception as error:
        return error, [], time.perf_counter() - start


def main():
    WORK.mkdir(exist_ok=True)
    failed = False
    with concurrent.futures.ThreadPoolExecutor(6) as pool:
        for name, (error, left_out, seconds) in zip(CHECKS, pool.map(timed, CHECKS.values())):
            skipped = isinstance(error, Skipped)
            print(f"{'skip' if skipped else 'FAIL' if error else 'ok':4} {seconds:5.1f}s  {name}")
            if error:
                failed |= not skipped
                print(error)
            for line in left_out:
                print(f"      {line}")
    sys.exit(failed)


if __name__ == "__main__":
    main()
