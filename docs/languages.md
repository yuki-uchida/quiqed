# How Rattle and Blood differ

[日本語](languages.ja.md)

What we learned from writing the same QUIC library in two languages.

Keep one thing in mind when comparing. TLS and cryptography were written separately from the same design, without looking at each other's source. The connection engine (`engine/`) in Blood is a port of the one in Rattle. So in the engine both versions can share a mistake, and the way it is written leans towards Rattle.

## Build time

The time from an edit to a finished executable, in ms (median of 5, `interop/bench_engines.py`). The program is the connection engine with its comparison trace, not the whole library. It had about 17,000 lines in each language when this was measured.

| | Rattle | Blood |
|---|---:|---:|
| First build (measured once) | 466 | 8,455 |
| No change | 227 | 674 |
| One edit in a module that few others use | 209 | 764 |
| One edit in the connection engine | 234 | 1,100 |
| One edit in a module that everything uses | 252 | 1,135 |

Incremental compilation works in Blood: after an edit, a build takes between a seventh and an eleventh of the first one. Rattle compiles everything every time and is still more than three times as fast.

## Speed of the libraries

[bench/](../bench/README.md) measures it under the same conditions at every change.

## Standard library and language features

| | Rattle | Blood |
|---|---|---|
| How correctness is checked | Contracts on the running code are proved. Models of the protocol are proved in AnTT | Model checking, deterministic simulation, property tests |
| Direct calls to the OS | Three files (`random`, `segments` and `wait` in `net/`), with `unsafe`. The standard library has no random numbers from the OS, no waiting for several sockets at once, no setting to send datagrams in batches, and no ECN marks | One file (`net/segments`), for the setting to send datagrams in batches and for the ECN marks. It reaches functions of Windows through pointers, so a program that uses it has to provide `std.Unsafe` and have `ffi: Ffi {}` in its own package. The standard library has random numbers and waiting for several sockets |
| Overwriting used keys | The type does it by itself in `Drop` | Nothing runs when a value is dropped, so the owner calls it |

## How mistakes were found

All of these are in the [log of decisions](../decisions.tsv).

- Both versions judged more than 200,000 random certificate chains, and we fixed the 22 differences between their answers. A mistake in one version shows up beside the other. Two mistakes that both versions made were found by reading the RFC.
- For key updates, we read the two separately written versions side by side. The difference between them revealed a misreading of RFC 9001 section 6.1.
- Model checking in Blood found a hole in the design: the connection ended if another network failed right after a path had been closed. We fixed both versions.
- In the other direction, we planted the same mistake in both versions, and the common questions of that time found none of them. We then added questions whose answers are made from the specifications.
