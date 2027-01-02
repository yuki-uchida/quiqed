# The plan for a pure Rattle version and a pure Blood version

[日本語](plan.ja.md)

The goal is to maintain two QUIC libraries with Multipath and the same features, one written only in Rattle and one only in Blood. TLS 1.3 and the cryptography are written here too. There are two so that each language, with the methods it is good at, finds mistakes that the other cannot find.

## Roles

| Method | Language | What it shows | What it does not show |
|---|---|---|---|
| Proof of contracts (`requires`, `ensures`) | Rattle | One function of the real code keeps its promise on every input | A promise nobody wrote down. Procedures across several functions or both ends |
| Theorem proving (AnTT) | for Rattle | The model of a procedure does not break, however often and in whatever order it runs | Differences between the model and the code |
| Model checking | Blood | Every order of events at a small size. If a procedure can break, the shortest example comes out | Mistakes that appear only at larger sizes |
| Deterministic simulation | Blood | What happens when both whole ends run over a network with delay, loss and failures. The same number always replays the same run | The results of numbers that were not tried |
| Property-based testing | Blood | Random input that breaks a property, made small | Input that was not tried |
| Questions from the specifications (`spec/`) | both | The answers agree with the specifications and with public data | Cases that the data does not have |
| Interoperability (`interop/`) | both | The two versions, and Quinn and noq by other people, can talk to each other. Multiple paths with noq, and on demand with picoquic | Mistakes that all of them make |

A mistake found in one version is fixed in both, and the input is added to `spec/` or to the interoperability tests. A port copies mistakes too, so the result of one version is never the right answer for the other. TLS is written twice from the specifications, without looking at the other version.

The [skill model-first](../.agents/skills/model-first/SKILL.md) says in which order a new feature uses these methods.

## When it is done

1. A client and a server built with only the Rattle compiler, and a client and a server built with only the Blood compiler, complete the handshake, send and receive on streams, and close, in every combination with themselves, each other and an unchanged Quinn.
2. In the four combinations of Rattle and Blood, one of two paths fails during a transfer and everything still arrives without gaps or duplicates.
3. The cryptography agrees with the answers of Wycheproof and the RFCs, TLS with RFC 8448, and packet protection with appendix A of RFC 9001.
4. In Blood, model checking of paths, the handshake, Retry, key updates and connection IDs, the simulation of both ends, and the property tests of reading and writing pass. Each of them finds planted mistakes.
5. In Rattle, the contracts of the chosen modules pass the check of the compiler. The theorems in AnTT still pass. With planted mistakes, neither passes.

## Steps

Every piece of work is small enough that a machine can tell when it is finished. Pieces with the same number go on at the same time.

| Step | Work | How we know it is finished |
|---|---|---|
| 0 | Arrange the folders, common questions | `verify.py` |
| 1 | Rattle: AES and GCM (without instructions of the CPU) | `spec/check.py rattle` |
| 1 | Blood: all cryptography | `spec/check.py blood`, and both agree on random input |
| 1 | Blood: model checking of opening, losing and reopening paths, and a comparison with the engine | It finds versions with planted mistakes |
| 1 | Rattle: the first proofs of contracts, and a tool that makes the source for Rust from the source with contracts | `cargo-rattle prove` passes and refuses wrong versions |
| 1 | Rattle: TLS 1.3 | RFC 8448, handshakes with itself and with rustls |
| 2 | Blood: TLS 1.3 | the same |
| 2 | Rattle, Blood: endpoint and UDP | Transfers with itself |
| 3 | The table of interoperability | Conditions 1 and 2 |
| 3 | Blood: simulation of both ends, the remaining models | Condition 4 |
| 3 | Rattle: more proofs of contracts | Condition 5 |

## Where it stands

As of 2026-12-29 all conditions are met. They are part of `python verify.py` and checked again at every change.

| Condition | How it is checked |
|---|---|
| 1, 2 | `python interop/run.py`: 16 combinations of the two versions, Quinn and noq, and a path that fails during a transfer (the 9 without Quinn). `--mutate` tests whether it sees through programs that only pretend to succeed |
| 3 | `python spec/check.py rattle blood`. It also compares the answers of the two versions to the same random input |
| 4 | `blood test --release` in `blood/`. The models are in `blood/model/`, the simulation of both ends in `blood/simulation/`. Every model has a test that a version without one of the rules breaks and that the example is found. `python interop/compare_engines.py` compares line by line whether the engines of the two versions do the same |
| 5 | `python rattle/prove.py` and `antt check proof`. `python rattle/prove.py --mutate` plants mistakes and takes about an hour, so it is not part of `verify.py` and runs when `rattle/proved/` or the proofs change. For only the changed part, add names, as in `--mutate seen`. On 2026-12-29 it refused all 65 of that time and the 7 of `seen` that were added later. There are 78 now |

In November 2026 the specification of multiple paths became [RFC 10069](https://www.rfc-editor.org/rfc/rfc10069.html). We compared it with draft-21, on which the implementation is based, and found no difference in the numbers of frames and errors, the form of the frames, the nonce or the limits. Only the IANA section of the draft was not compared. The section numbers are the same too, so comments in the source that name draft-21 can be read as sections of the RFC.

## What comes next

From top to bottom.

1. Speed. The method is in the [skill](../.agents/skills/tune-performance/SKILL.md), the log in [bench/](../bench/README.md).
2. ECN, one of the [missing features](../README.md#missing-features). It waits because Blood has no way yet to read the marks of received packets on Windows. That needs `WSARecvMsg`, which can only be called through a function pointer that `WSAIoctl` returns. Both versions have the same features, so it is not added to the Rattle version alone.
3. Checking on other systems than Windows x86-64, Linux x86-64 and macOS, and building the Rattle version for macOS with Rattle itself once it has a compiler for it. Only `random`, `segments` and `wait` in `rattle/net/` and `blood/net/segments` depend on the OS.
4. An audit of the cryptography by experts. Until then it is not for production.
