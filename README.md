# quiqed

**QUIC, written once in Rattle and once in Blood, so that each implementation checks the other.**

[日本語](README.ja.md)

quiqed (QUIC + Q.E.D.) is a pair of QUIC libraries with the same features, one in pure [Rattle](https://github.com/rattle-foundation/rattle) and one in pure [Blood](https://github.com/anomalyco/blood). Both come with Multipath QUIC and with TLS 1.3 and cryptography of their own.

> [!WARNING]
> This is a research project. Do not use it in production. The cryptography has not been audited, and everything has been tested only on Windows x86-64 and, with rustc in place of Rattle, on one Mac with Apple silicon.

## Highlights

- **Multipath QUIC** ([RFC 10069](https://www.rfc-editor.org/rfc/rfc10069.html)): one connection uses several networks at once and can go on when one of them fails. [Two cases](docs/verification.md#model-checking-and-simulation) right after a path was closed are the exception.
- **Pure implementations, no dependencies**: each library uses only the standard library of its language. To call Windows or macOS directly, Rattle needs three small files for each and Blood one. Other QUIC libraries are used only to test and measure against.
- **Sans-I/O**: the connection, TLS and cryptography own no socket, no clock and no source of random numbers. The caller passes these in. A small UDP driver is included.
- **Proofs in Rattle**: contracts on running code are proved by the compiler, and models of the protocol are proved in AnTT.
- **Model checking in Blood**: small models are searched through every order of events, and both ends run in a deterministic simulation that replays any failure from its number.
- **One set of questions for every language**: [`spec/`](spec/README.md) asks both libraries the same questions, with answers taken from the specifications. A third language needs one program to join.

## Why two?

A proof, a model checker and a second implementation each find mistakes that the others miss. Some that this project found:

- Both libraries judged more than 200,000 random certificate chains. Comparing the answers exposed 22 differences, all fixed. Two mistakes that both libraries shared came to light only by reading the RFC.
- The model checker found that a connection could die if a network failed right after another path had been closed. The design was changed in both languages.

The connection engine in Blood is a port of the one in Rattle, so the two can share mistakes there. TLS and cryptography were written separately from the same design. [docs/languages.md](docs/languages.md) compares the two languages, from build times to the mistakes each one exposed.

## Status

| | Rattle | Blood |
|---|---|---|
| Connections: multiple paths, streams, datagrams, loss recovery, congestion control (NewReno), MTU discovery | yes | yes |
| TLS 1.3 with session resumption and 0-RTT | yes | yes |
| Cryptography: AES-GCM, ChaCha20-Poly1305, X25519, P-256, P-384, X25519MLKEM768, Ed25519, ECDSA, RSA | yes | yes |
| Endpoint with Retry, UDP driver | yes | yes |
| ECN, client certificates, sending stateless resets and `NEW_TOKEN`, and [other features](#missing-features) | no | no |

Both libraries exchange data with each other and with [Quinn](https://github.com/quinn-rs/quinn) and [noq](https://github.com/n0-computer/noq) in all 16 combinations of client and server. That includes 3% packet loss and, where both ends support multiple paths, cutting the busiest network in the middle of a transfer.

What the proofs cover, and what they do not:

- Proved on the running Rattle code, for every input: variable-length integers, packet numbers and range sets do what their definitions say. Reading packet headers, frames, transport parameters, TLS messages and DER never crashes or leaves the input. The search for the datagram size keeps to its limits. The record of seen ClientHellos refuses a second one for 26 seconds. Addition, subtraction and multiplication in the field of Curve25519 are right.
- Proved on models in AnTT: receiving, sending, flow control, congestion accounting, and that no nonce is used twice. The proofs are about the models. A copy of their rules in Python, written by hand, is compared with the code on the same inputs.
- **Not proved**: the connection as a whole, timers, the TLS handshake and most of the cryptography. Tests, simulation and model checking cover these.

[docs/verification.md](docs/verification.md) lists every property and its limits.

### Missing features

At least one other QUIC library has each of these features, but quiqed does not. Most of them come from a specification. Some, such as detailed statistics, are only about what a library offers its users. Rattle and Blood lack the same ones. The list comes from reading 24 RFCs, 12 drafts and the sources of 11 libraries (Quinn, noq, s2n-quic, quiche, msquic, ngtcp2, quic-go, picoquic, neqo, aioquic and lsquic) as of 2026-12-30. Most of what the specifications describe here is optional. The last row of the second table is not. No library was checked for all of the features.

| Feature | Specification | For example in |
|---|---|---|
| ECN: marking, reporting, validation and the reaction to congestion | RFC 9000 13.4 | Quinn, msquic, quic-go |
| CUBIC | RFC 9438 | Quinn, s2n-quic, msquic |
| BBR | draft-ietf-ccwg-bbr | noq, quiche, picoquic |
| Choosing the congestion control | RFC 9002 7 | Quinn, msquic, neqo |
| Receive windows that grow by themselves. Ours keep the size they start with, 1 MiB by default | RFC 9000 4.2 | quiche, quic-go, msquic |
| Moving a connection to another local address without multiple paths. A server does follow a client whose address changes | RFC 9000 9 | Quinn, quiche, quic-go |
| `NEW_TOKEN`: sending it, keeping it and using it for the next connection | RFC 9000 8.1.3 | Quinn, quic-go, neqo |
| Sending stateless resets. Those that arrive are understood | RFC 9000 10.3 | Quinn, quic-go, msquic |
| Client certificates | RFC 8446 4.3.2 | s2n-quic, msquic, picoquic |
| Several certificates on a server, chosen by the name the client asks for | RFC 8446 4.4.2.2 | lsquic, Quinn (with rustls) |
| Keys for the application from the TLS session (exporters) | RFC 8446 7.5 | Quinn, neqo, msquic |
| qlog | draft-ietf-quic-qlog-main-schema | Quinn, quiche, ngtcp2 |
| Writing the TLS secrets to a file, to read captured packets | draft-ietf-tls-keylogfile | quiche, msquic, picoquic |
| HTTP/3 with QPACK, and WebTransport on top | RFC 9114, RFC 9204, draft-ietf-webtrans-http3 | neqo, picoquic, aioquic |

Smaller ones, by area:

| Area | Missing |
|---|---|
| Versions | QUIC version 2 (RFC 9369), compatible version negotiation (RFC 9368) |
| Connection IDs | replacing our own after some time, another way to generate them, routable ones for load balancers (draft), empty ones on our side |
| Paths | the preferred address of a server, raising the limit of paths during a connection, sending `PATHS_BLOCKED`, telling the peer its address (draft) |
| Streams | `RESET_STREAM_AT` (draft), reading out of order, changing windows and the number of streams during a connection |
| Datagrams | hearing whether one arrived or was lost, priorities, an expiry time |
| Loss recovery | HyStart++ (RFC 9406), control of the ACK frequency (draft), restoring the window when a packet that counted as lost arrives after all, starting with the RTT and window of an earlier connection, setting the initial window, sending handshake data again early, proportional rate reduction |
| TLS | OCSP stapling, verifying certificates in the application, reading the certificates of the peer (a client finds them only in the session it gets for resumption), certificate compression (RFC 8879), Encrypted Client Hello (RFC 9849), several ticket keys at once, a key update on request |
| Protection and operation | skipping packet numbers, padding that hides sizes, a PING on request, DSCP, an event when the address of the peer changes, detailed statistics |
| Of little use to most | the spin bit, greasing (RFC 9287, reserved transport parameters), P-521, Ed448, AES-CCM, timestamps (draft) |
| Rules that the specifications require | obeying `disable_active_migration` of the peer, validating the old path after the address of the peer changed, validating a path again with 1200 bytes if the first try was smaller (all RFC 9000), closing with `KEY_UPDATE_ERROR` (RFC 9001) |

## Performance

Changes made for speed are measured in the same rounds as Quinn, noq and s2n-quic, and the results are kept in a [log](bench/log.jsonl).

![Bar charts of the speed of five libraries, with the values of the table below](bench/log-latest.svg)

<!-- bench: python bench/bench.py draw -->
| Median and range | Rattle | Blood | Quinn | noq | s2n-quic |
|---|---:|---:|---:|---:|---:|
| Large transfer (MiB/s) | 211<br>202–214 | 181<br>173–197 | 142<br>134–148 | 121<br>116–135 | 106<br>95.1–111 |
| Large transfer, efficiency (MiB per CPU second) | 121<br>114–134 | 101<br>98.2–106 | 71.1<br>65.3–72.7 | 58.9<br>56.6–74.0 | 43.8<br>39.6–48.3 |
| Small requests (per second, 1,000 bytes each) | 127,960<br>110,743–133,334 | 82,862<br>79,166–91,213 | 19,799<br>18,307–21,630 | 20,813<br>17,459–21,556 | 38,748<br>30,810–40,229 |
| New connections (per second, one after another) | 731<br>604–774 | 502<br>470–587 | 309<br>283–351 | 335<br>292–360 | 394<br>343–411 |

Measured on 2026-12-30, Intel Core i7-10700F. In three quarters of the samples other programs used 17% of the CPU or less.
<!-- /bench -->

These numbers come from one Windows computer talking to itself, not from a real network. The libraries also choose different ciphers: Rattle and Blood use ChaCha20-Poly1305, the others AES-GCM with instructions of the CPU. In "Small requests" all streams are on one connection. Rattle and Blood handle them in one thread, while the programs for the other three start a Tokio task for each stream, as is usual there. The numbers contain this difference in use too. In this measurement the computer was busier than usual. The large transfer was at least a quarter slower with every library than in the calmer last measurement of 2026-12-29, and Quinn made only 309 new connections per second instead of about 400. So the lead of Rattle there looks larger than it is ([more](bench/README.md#windows-and-macos)).

**On a Mac the picture is different.** Rattle and Blood are also more than five times as fast as Quinn in small requests. But in the large transfer they are about a tenth slower than Quinn, and in new connections Rattle reaches about three quarters of its speed and Blood about 70%. [bench/README.md](bench/README.md#windows-and-macos) has both systems side by side, and what the differences come from.

![The speed of Rattle and Blood beside Quinn over time, with a list of the changes](bench/log-history.svg)

### Other libraries, release by release

quiqed is not for production, so the same measurements also follow the releases of the libraries that are. They are meant as one input for choosing among them. [bench/README.md](bench/README.md) has the method, the licenses and the differences in features.

![Bar charts of the speed of Quinn, noq and s2n-quic by release](bench/releases.svg)

## Try it

### Windows

You need Windows x86-64 and Python 3.10 or newer. The tests also need Rust (MSVC) and `openssl` on the PATH. The one that comes with Git for Windows, in `Git\usr\bin`, will do.

```powershell
.\setup.ps1                                                  # puts Rattle, AnTT and Blood into .tools, changes no PATH
python interop/run.py --servers rattle --clients blood       # the Blood client talks to the Rattle server
python spec/check.py rattle blood                            # the questions from the specifications
python verify.py                                             # every check, about 5 minutes
```

`rattle/prove.py` proves the contracts. It needs Linux, which `setup_prover.ps1` sets up in WSL. `verify.py` skips the proofs without it.

### Mac

You need a Mac with Apple silicon, the command line tools of Xcode, and Python 3.10 or newer or [uv](https://docs.astral.sh/uv/). `setup.sh` also gets Rust and OpenSSL if they are missing or too old.

```sh
./setup.sh                                                             # puts everything into .tools, changes no PATH
.tools/python/bin/python interop/run.py --servers rattle --clients blood
.tools/python/bin/python verify.py                                     # every check, about 2 minutes
```

Rattle has no compiler for macOS yet, so rustc builds the Rattle version there ([`rattle/rustc.py`](rattle/rustc.py)), with the files of `rattle/for_macos/` in place of those that call Windows. Four things are missing on a Mac:

- The contracts are not proved.
- Datagrams go out one by one, because macOS has no public call that sends several.
- `bench/bench.py` measures as on Windows, with a log of its own, but `bench/hotspots.py` does not run.
- The client of noq is not tested with several paths, unless `127.0.0.2` and `127.0.0.3` exist (`sudo ifconfig lo0 alias 127.0.0.2`, and the same for the other).

### Use in a program

[`rattle/peer.rt`](rattle/peer.rt) and [`blood/peer/`](blood/peer/main.blood) are complete clients and servers and show how to use the libraries.

## Layout

```text
rattle/    the Rattle library: engine/ connections, tls/, crypto/, net/ UDP, proved/ sources with contracts
blood/     the Blood library: the same folders, plus model/ model checking and simulation/ both ends
spec/      questions made from the specifications, asked of both
proof/     proofs in AnTT, and their comparison with the running code
interop/   the libraries against each other, Quinn and noq, and the two engines line by line
bench/     speed beside other QUIC libraries, with its log and charts
usage/     tokens that the AI models used for each PR
docs/      plan and design
```

[decisions.tsv](decisions.tsv) is the log of the decisions made on the way.

## How it was made

AI models (Claude, GPT, Gemini and DeepSeek) wrote almost all of the code. The maintainer set the goals and design rules and decided what to accept. The checks above exist because nobody, human or AI, should have to be trusted without them.

## License

quiqed is offered under the [MIT license](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), as you choose. The maintainer licenses all rights they hold. In some countries, parts written by AI may not be protected by copyright.

A few parts come from others, such as the S-box circuit of AES and some test data. They are listed in [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). quiqed is not affiliated with the other projects named here.
