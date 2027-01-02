# Multipath QUIC beside other libraries

[日本語](multipath.ja.md)

Which implementations of [RFC 10069](https://www.rfc-editor.org/rfc/rfc10069.html) Rattle and Blood were tested with, what happened, and how fast a transfer over several lines is. Everything on this page ran on one Windows computer. The lines are simulated: between client and server stands the relay of [interop/run.py](../interop/run.py), which gives each path a rate, a delay and losses of its own.

## Partners

| Library | Version | Multipath | Tested |
|---|---|---|---|
| Rattle, Blood | this repository | RFC 10069 | yes |
| [noq](https://github.com/n0-computer/noq) | as [interop/noq/](../interop/noq/Cargo.toml) pins it | RFC 10069 | yes |
| [picoquic](https://github.com/private-octopus/picoquic) | commit `216d1e5`, with [picotls](https://github.com/h2o/picotls) `599baf2` | RFC 10069 | yes, with the program [interop/picoquic/peer.c](../interop/picoquic/peer.c) |
| [xquic](https://github.com/alibaba/xquic) | its main branch on 2026-12-31 | draft 10 of the specification | no: its source has other code points than RFC 10069, so it cannot agree on several paths with the others |

[Quinn](https://github.com/quinn-rs/quinn) has no multipath. A search of the code of quiche, tquic, quic-go, ngtcp2, lsquic, msquic, mvfst, neqo and aioquic on 2026-12-31 found no code points of RFC 10069 in any of them. None of these was run.

## Cases with several paths

The client has three addresses, and the server offers four paths. The server sends 6 MB (2 MB with 0-RTT and to a server with one path), and the client compares every byte. Unless the table says otherwise, a line takes 24 Mbit/s with a round trip of 4 ms.

| Case | What the relay or the server does | What also has to hold |
|---|---|---|
| three paths | nothing more | each line carried data |
| a path cut | after 2 MB it cuts the line that carried the most | the line was cut |
| first path cut | after 2 MB it cuts the line of the handshake | the line was cut |
| paths and losses | 3% loss and up to 2 ms of jitter | each line carried data |
| unequal paths | one line has a round trip of 80 ms, one takes 8 Mbit/s | each line carried data |
| path rebinding | after 2 MB the busiest line gets a new port, as behind a NAT | data arrives at the new port |
| paths and Retry | the server answers the first attempt with Retry | a Retry was sent |
| paths and 0-RTT | three connections, the second and third with 0-RTT | early data was sent, and each line carried data after it |
| server with one path | the server offers only one path | the other lines carried no data |

## Results

`python interop/run.py --servers rattle,blood,noq,picoquic --clients rattle,blood,noq,picoquic` on 2027-01-03. Each cell has the cases with several paths that passed, and then the other cases of [verification.md](verification.md#interoperability) that passed. The number of other cases differs a little, because not every pair can do every one.

| Server \ client | Rattle | Blood | noq | picoquic |
|---|---|---|---|---|
| Rattle | 9/9, 18/18 | 9/9, 18/18 | 9/9, 18/18 | 9/9, 18/18 |
| Blood | 9/9, 18/18 | 9/9, 18/18 | 9/9, 18/18 | 9/9, 18/18 |
| noq | 9/9, 18/18 | 9/9, 18/18 | 9/9, 17/17 | 9/9, 17/17 |
| picoquic | 9/9, 18/18 | 9/9, 16/18 | 9/9, 17/17 | 7/9, 16/17 |

Of the 428 cases 423 passed, and so did all 108 cases with several paths that had Rattle or Blood at either end.

## What failed

All five failures had picoquic as the server: 0-RTT with losses and Retry with losses with the Blood client, and a narrower line and both cuts with its own client. An earlier run on 2026-12-31 also had five, among them losses with the Rattle client. Whether they happen depends on chance, so the cases were run again many times with that server. Retry with losses was not among them. The cases with losses had 20 seconds for each attempt, the others 60.

| Case | Client | Failed again |
|---|---|---|
| losses | Rattle | 7/60 |
| losses | Blood | 5/60 |
| losses | noq | 0/60 |
| losses | picoquic | 0/30 |
| 0-RTT and losses | Rattle | 2/60 |
| 0-RTT and losses | Blood | 20/60 |
| 0-RTT and losses | noq | 1/60 |
| 0-RTT and losses | picoquic | 0/30 |
| paths and losses | Rattle | 3/60 |
| paths and losses | Blood | 8/60 |
| paths and losses | noq | 0/60 |
| paths and losses | picoquic | 0/12 |
| narrower | picoquic | 14/21 |
| a path cut | picoquic | 16/21 |
| first path cut | picoquic | 16/21 |

**With losses, the handshake stalls, and our clients have a part in it.** In the log of picoquic, the server sent its Handshake data again once, that was lost too, and then it only acknowledged the PING that our client sent about every 60 ms. By RFC 9002 (appendix A.8) a client stops that timer once the server has acknowledged one of its Handshake packets and nothing of its own is under way. Ours does not. In a trial build that stops it, Rattle failed in 2 of these 180 attempts instead of 12, and Blood in none instead of 33. In one of the two that were left, data was already flowing. Its cause is open. The correction is not in the libraries yet and is listed in [todo/medium.md](todo/medium.md). With a Rattle server instead of picoquic, the Blood client did not fail in 180 attempts.

**With picoquic at both ends**, the connection ended with an idle timeout after a cut or when the line got narrower. This comes from how picoquic sends several packets in one batch. If the congestion window or the flow control stops a batch after its first packet, the next waking is set to the idle timeout and not to the timer for a retransmission (`picoquic_prepare_packet_ready_fast` and `picoquic_prepare_packet_ex` in `sender.c`). If those packets are lost, no acknowledgement wakes the server either, and it stays silent until the connection ends. With batches switched off in the server (`do_not_use_gso`), the same three cases did not fail in 21 attempts each. We keep the default of picoquic, which has them on. With Rattle at either end both cuts passed 12 times out of 12.

## Not tested

- Real networks, and two computers.
- macOS. On Linux the program on picoquic has not been built.
- IPv6.
- A client that sends more than its requests, so both directions at once.
- Closing a path on purpose, and backup paths.

## Speed over several lines

`python bench/multipath.py measure` sends one stream from the server to the client, both of the same library, and keeps the result in [bench/multipath.jsonl](../bench/multipath.jsonl). Here a line takes 24 Mbit/s with a round trip of 20 ms, and its queue holds 50 ms.

Each configuration ran five times in rotating order. Cells show the median and range of successful transfers. ✗ counts failures out of attempts. Throughput divides content bytes by elapsed client time including connection setup. Line shares use UDP payload bytes counted by the relay, including retransmissions and excluding arrivals on a line after the cut.

One line carries 9 MB and three equal lines carry 27 MB. For 20 MB over unequal lines the second has a 100 ms round trip and the third takes 8 Mbit/s. For 15 MB with loss each line drops 1% in each direction. In the cut case the relay cuts the first line after counting 9 MB across all lines during a 27 MB transfer. Setup accounts for different shares of these transfers.

What the numbers say:

- **Three equal lines** together take 9 MB/s. Rattle, Blood and picoquic reached 8.2 to 8.4 MB/s, almost three times what they had over one line, and used the lines evenly. noq reached 5.1 MB/s and sent 56% over the first line.
- **Unequal lines** take 7 MB/s. picoquic was the fastest with 6.3 MB/s. Rattle and Blood reached 5.3 to 5.6 MB/s. They sent a smaller share over the line with the long round trip than picoquic did.
- **With 1% loss** the congestion control decides much. Compare NewReno with NewReno: Rattle and Blood had about 2.0 MB/s, picoquic 1.7. With CUBIC, Rattle and Blood had 2.3 to 2.4 MB/s and noq 1.1, with 77% of it over the first line.
- **When the first line is cut**, every transfer with Rattle or Blood finished. noq failed 2 of 5 times and picoquic 4 of 5. In noq we traced such failures: almost nothing went over the other two lines at first, so its server gave them up after the 2 seconds of silence that our test program sets, and after the cut no path was left. picoquic ended with the idle timeout [described above](#what-failed).
- **Processor time** was measured in short transfers, so its ranges are wide and mostly overlap. Do not rank the libraries by it.

These are simulated lines on one computer and five transfers each. They do not say how fast a library is on a real network.

<!-- multipath: python bench/multipath.py measure -->

**Content a second (MB/s)**

| Network | Rattle | Blood | noq | picoquic | Rattle, CUBIC | Blood, CUBIC |
|---|---:|---:|---:|---:|---:|---:|
| One line | 2.85<br>2.85–2.85 | 2.85<br>2.85–2.85 | 2.77<br>2.76–2.79 | 2.84<br>2.82–2.84 | 2.85<br>2.85–2.85 | 2.85<br>2.85–2.85 |
| Three equal lines | 8.37<br>8.25–8.38 | 8.33<br>8.26–8.34 | 5.14<br>5.01–5.16 | 8.40<br>8.37–8.49 | 8.23<br>7.53–8.27 | 8.21<br>7.85–8.24 |
| Three unequal lines | 5.38<br>5.32–5.68 | 5.60<br>5.30–5.70 | 4.82<br>4.81–4.84 | 6.25<br>6.07–6.27 | 5.30<br>5.27–5.33 | 5.29<br>5.18–5.36 |
| Three lines with 1% loss | 2.00<br>1.90–2.07 | 2.05<br>2.02–2.10 | 1.11<br>0.99–1.19 | 1.67<br>1.61–1.85 | 2.41<br>2.26–2.50 | 2.26<br>2.21–2.53 |
| Three lines, the first is cut after a third | 6.18<br>6.12–6.26 | 6.28<br>6.22–6.30 | 3.37<br>2.71–3.38<br>✗ 2/5 | 5.51<br>5.51–5.51<br>✗ 4/5 | 6.16<br>6.15–6.18 | 6.14<br>6.09–6.17 |

**Processor time of both ends (seconds per GB)**

| Network | Rattle | Blood | noq | picoquic | Rattle, CUBIC | Blood, CUBIC |
|---|---:|---:|---:|---:|---:|---:|
| One line | 34.7<br>29.5–50.3 | 43.4<br>41.7–67.7 | 55.6<br>29.5–74.7 | 81.6<br>62.5–93.8 | 33.0<br>24.3–39.9 | 48.6<br>31.2–78.1 |
| Three equal lines | 32.4<br>23.1–38.8 | 34.7<br>33.6–48.0 | 39.9<br>30.7–48.6 | 34.1<br>33.6–42.8 | 23.1<br>13.3–39.4 | 38.8<br>27.2–39.4 |
| Three unequal lines | 27.3<br>20.3–36.7 | 47.7<br>42.2–72.7 | 42.2<br>29.7–71.9 | 40.6<br>31.2–46.9 | 27.3<br>18.0–32.0 | 51.6<br>45.3–59.4 |
| Three lines with 1% loss | 33.3<br>25.0–39.6 | 39.6<br>32.3–41.7 | 40.6<br>32.3–50.0 | 119.8<br>102.1–128.1 | 30.2<br>24.0–35.4 | 35.4<br>30.2–47.9 |
| Three lines, the first is cut after a third | 22.0<br>19.7–27.8 | 37.0<br>33.0–39.9 | 38.2<br>33.6–41.7<br>✗ 2/5 | 51.5<br>51.5–51.5<br>✗ 4/5 | 24.3<br>19.7–27.8 | 31.8<br>30.1–37.6 |

**Sent by the server, as a multiple of the content**

| Network | Rattle | Blood | noq | picoquic | Rattle, CUBIC | Blood, CUBIC |
|---|---:|---:|---:|---:|---:|---:|
| One line | 1.049<br>1.049–1.049 | 1.049<br>1.049–1.050 | 1.059<br>1.058–1.059 | 1.031<br>1.027–1.035 | 1.059<br>1.059–1.060 | 1.059<br>1.059–1.060 |
| Three equal lines | 1.035<br>1.034–1.038 | 1.034<br>1.034–1.036 | 1.037<br>1.037–1.041 | 1.029<br>1.028–1.032 | 1.043<br>1.040–1.046 | 1.041<br>1.038–1.043 |
| Three unequal lines | 1.063<br>1.063–1.065 | 1.064<br>1.056–1.065 | 1.070<br>1.067–1.070 | 1.034<br>1.033–1.047 | 1.088<br>1.086–1.103 | 1.084<br>1.080–1.108 |
| Three lines with 1% loss | 1.037<br>1.036–1.037 | 1.037<br>1.036–1.048 | 1.037<br>1.035–1.042 | 1.040<br>1.040–1.042 | 1.037<br>1.036–1.037 | 1.037<br>1.036–1.038 |
| Three lines, the first is cut after a third | 1.039<br>1.036–1.040 | 1.039<br>1.037–1.041 | 1.052<br>1.049–1.054<br>✗ 2/5 | 1.035<br>1.035–1.035<br>✗ 4/5 | 1.048<br>1.042–1.050 | 1.045<br>1.042–1.052 |

**Share of each line in what the server sent**

| Network | Rattle | Blood | noq | picoquic | Rattle, CUBIC | Blood, CUBIC |
|---|---:|---:|---:|---:|---:|---:|
| Three equal lines | 34% / 33% / 33% | 34% / 33% / 33% | 56% / 22% / 22% | 33% / 33% / 33% | 33% / 33% / 33% | 33% / 33% / 33% |
| Three unequal lines | 51% / 32% / 17% | 50% / 34% / 16% | 57% / 32% / 11% | 43% / 42% / 15% | 51% / 32% / 16% | 52% / 32% / 17% |
| Three lines with 1% loss | 34% / 36% / 34% | 32% / 33% / 33% | 77% / 13% / 10% | 36% / 31% / 32% | 35% / 32% / 34% | 36% / 32% / 34% |
| Three lines, the first is cut after a third | 11% / 45% / 45% | 11% / 45% / 45% | 12% / 57% / 31%<br>✗ 2/5 | 11% / 45% / 45%<br>✗ 4/5 | 11% / 45% / 45% | 11% / 45% / 45% |

Measured on 2027-01-02, Intel Core i7-10700F, commit d5c2191. noq 1.7.0, picoquic 216d1e5. In three quarters of the samples other programs used 22% of the CPU or less, and the relay at most 44% of one core.

<!-- /multipath -->
