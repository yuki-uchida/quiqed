# How correctness is checked

[日本語](verification.ja.md)

What was checked, by which method, and how far. The [plan](plan.md) says which method is for what.

## Proofs

For models written in AnTT, we proved that these properties hold whatever happens, in any order.

| Model | What is proved |
|---|---|
| [Receive](../proof/src/Receive.antt) | The packet numbers received on one path do not affect another path. The same packet is always recognized as a duplicate from the second time on |
| [Window](../proof/src/Window.antt) | Forgetting old numbers never makes a packet count twice. A new packet inside the window is not refused |
| [Send](../proof/src/Send.antt) | However sending, loss, abandoned paths and late ACKs overlap on three paths, unacknowledged data is always either "to be sent" or "in flight". Nothing counts as acknowledged that did not arrive. The application gets it exactly once |
| [Credit](../proof/src/Credit.antt) | Even if messages about a limit are lost or reordered, the sender never exceeds the limit of the receiver. An old message never lowers a limit |
| [Flight](../proof/src/Flight.antt) | The bytes in flight always equal the sum of the recorded packets. Every packet is settled exactly once. The congestion window, whether NewReno or CUBIC widens and reduces it, never falls below its minimum, and sending never stays stuck. The model does not cover BBR, whose window also shrinks on an ACK |
| [Nonce](../proof/src/Nonce.antt) | In whatever order paths open, are abandoned, keys are updated and messages of the peer arrive, nothing is encrypted twice with the same key, path and number. The ID of a closed path is never used again, and the paths open at once never exceed the limit |

The proofs in this table are about models and not about the Rattle code itself. `proof/check_*.py` gives the same input to a copy of the model's rules, written by hand in Python, and to that part of the Rattle code, and checks that the results are the same. This does not find mistakes in copying, or differences in parts that are not compared. We confirm each time that it tells code with planted mistakes apart. Reading and writing packets, timers and TLS are not covered by the proofs in this table.

Flight describes the windows of NewReno and CUBIC. It does not cover that of [SCReAM](design.md#scream), which can also shrink on an ACK and lets more than one window be in flight. Tests cover these rules. The counting of the bytes in flight is the same code for all algorithms.

### Contracts on the code

For the following modules, contracts are written on the running code itself and proved by the Rattle compiler. This includes that the code finishes without a panic on any input. The sources with contracts are in [rattle/proved/](../rattle/proved/), and the files in `rattle/engine/`, `rattle/tls/` and `rattle/crypto/` are made from them by removing only the contracts. The parts that walk through the frames of a packet and through the contents of a certificate are not proved. The acknowledged and lost ranges of a send buffer are not in one of the range sets proved here but in a map of their own, which only tests and the comparison with the model Send check.

| Module | What is proved |
|---|---|
| Variable-length integers | They are read and written as RFC 9000 section 16 says. What is written reads back as the same value. Every length of encoding can be read |
| Packet numbers | A shortened number always turns back into the original one, within the range of RFC 9000 A.3 |
| Range sets | Adding and removing give the union and the difference of the sets. The numbers of newly added and of removed elements are right. The question whether a whole range is contained is answered with yes exactly when it is. The intervals are always in order, never overlap and never touch |
| Packet headers | The positions are in order and never point outside the datagram. A connection ID has at most 20 bytes |
| Reading frames, transport parameters, TLS messages and the DER of certificates | No bytes make them panic. A frame always takes at least 1 byte and returns only what is inside the input. Accepted parameters are in the ranges of RFC 9000. Every DER element that is read leaves less to read |
| Search for the datagram size | The size in use is always between the minimum and the maximum. It grows only when a packet of the probed size was acknowledged. When it shrinks, it goes back to the minimum. The next probe is larger than the current size, never exceeds the maximum, and is the middle of the remaining range unless it is the maximum |
| The record of ClientHellos for 0-RTT | After a server took early data with a ClientHello, it refuses that ClientHello for 26 seconds, however many others come between. It takes early data only if the connection was made within 10 seconds after the ClientHello was sent, and the ClientHello was complete within 5 seconds from there. So it never takes the data of one ClientHello twice. This assumes that the clock does not go back and that these two checks work as described, which tests confirm. A new ClientHello is refused only if one set of the record is full of entries that must still be remembered. One set never has more than 512 entries |
| Field arithmetic of Curve25519 | Addition, subtraction and multiplication are right modulo 2^255 - 19 and never overflow on the way |

The proofs can only be checked on Linux, so this runs inside WSL 1 (`setup_prover.ps1`).

## Model checking and simulation

In Blood, the protocol is written as small models, and every possible order of events is searched. Some of these orders, such as the short ones, also run through the real code, which must give the same result as the model. `blood test --release` in `blood/` runs them together with the other tests. Without `--release` the results are the same and it takes several times as long.

| Subject | What is checked |
|---|---|
| [Paths](../blood/model/paths_tests.blood) | In whatever order paths are opened, closed, reopened and lost, no closed ID is used again, the limit is kept and the last path is not closed. If at least one network is alive, both ends agree in the end. There are two exceptions: two paths are closed one after the other and the remaining network fails right after that; or the server closes the path on a living network and the other networks fail before the message about it arrives. In both cases the connection may be unable to go on. Searched with up to 4 path IDs and 1 frame in flight at a time. Safety was also searched by hand with 2 frames in flight |
| [Handshake](../blood/model/handshake_tests.blood) | Even with an attacker in the middle, the two ends never finish with different ideas of what they agreed on. Without interference the handshake always finishes |
| [Retry](../blood/model/retry_tests.blood) | An attacker cannot validate an address that they cannot read. Old tokens do not pass either. Even if an attacker in the middle swaps the Retry, the two ends never finish a handshake with different views. Searched with up to 2 Retries and 1 connection at a time. Whether the server accepts a token is checked case by case in [tests of the real code](../blood/net/endpoint_tests.blood) |
| [0-RTT](../blood/model/early_tests.blood) | Even if an attacker sends a recorded ClientHello and its early data again, at any time, the server does not take the data twice. If the network loses or reorders them, the request still arrives, or the client hears that it was refused. Searched with 2 connections |
| [ECN feedback](../blood/model/ecn_tests.blood) | A CE that the peer reports signals congestion once, also when ACKs are repeated or reordered. Once packets are marked, marking ends after a timeout with no report, and after an ACK without counts that acknowledges marked packets for the first time. This is very small: 2 marked packets and 3 events. The search runs the real code of the rules, with made-up packets and ACKs, and leaves out ACK ranges and the window |
| [Key updates](../blood/model/keys_tests.blood) | With two paths, in whatever order packets arrive, are lost and keys are updated, a packet that arrives is opened with the right key, no key and nonce are used twice, and no update comes too early. The exception is a packet that was sent before the peer updated twice. It cannot be opened and is dropped |
| [Connection IDs](../blood/model/cids_tests.blood) | In whatever order IDs are issued, used and retired, nothing is sent to a retired ID, every ID that may be used reaches the connection, and no more are issued than the limit allows. A request to retire is always followed |
| [Datagram size](../blood/model/mtu_tests.blood) | In whatever order probes, answers, losses and changes of the path happen, the search always settles on a size that the path carries. A size that never arrived is not used, and up to two losses do not make it miss a size that the path carries. It does not shrink while large datagrams arrive. There is no separate model: the real code itself is searched |
| [Simulation of both ends](../blood/simulation/) | Over a network with delay, loss, reordering, failing links and changing sizes, all data arrives, without gaps or duplicates. Some use the TLS of the Blood version, and some have 2 or 3 clients that come to and leave one server. A failure can be replayed from its number |
| [Properties of reading and writing](../blood/engine/frames_tests.blood) | What is written reads back the same. Random or damaged input neither crashes nor counts as longer than it is. Received numbers, buffers, ACKs and loss recovery each agree with a simple model that was written separately |

## Interoperability

A program that uses only the Rattle version ([peer.rt](../rattle/peer.rt)), one that uses only the Blood version ([peer/](../blood/peer/main.blood)), and programs on Quinn and noq, which other people wrote (both with TLS from rustls), talk to each other over real UDP (`python interop/run.py`). All 16 combinations are checked with a large transfer, 300 streams, 3% loss, the kinds of certificates, and the refusal of certificates with a wrong name or issuer. The cipher suites and key exchanges are tried one by one with Quinn as the partner. The 9 combinations of Rattle, Blood and noq, which support multiple paths, also use 3 paths at once, in cases such as a line that is cut in the middle of a transfer, losses, lines of different speed and delay, and a new port. Everything must still arrive without gaps or duplicates. picoquic can be named as a further partner; [multipath.md](multipath.md) has the cases and what came out with it.

Here the TLS of both versions meets TLS that other people wrote, but only rustls, inside Quinn and noq, and, when picoquic is named, picotls. The cryptography on its own is compared with public test data and between the two versions. The tests of the Blood version also compare SHA-2, HMAC, HKDF, AES-GCM, ChaCha20-Poly1305 and Ed25519 signatures with `std.crypto` from the standard library of Blood. Nothing is compared with an external library.

## Comparing the two versions

The connection engine of the Blood version is a port of `rattle/engine/`. `interop/compare_engines.py` runs the same connections through both and checks that the logs of packets, timers and events do not differ in a single line. There are 84 connections with a correct peer, a table that tests the rules of the specification one by one, and 600 connections into which random packets are mixed. In the table, it also checks that each broken rule closes the connection with the error that the specification asks for, or is ignored where the specification says so.
