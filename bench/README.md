# The record of speed

[日本語](README.ja.md) · [Performance report](https://yuki-uchida.github.io/quiqed/)

`bench.py` measures the Rattle and Blood versions beside Quinn, noq and s2n-quic. The results, and what was changed at that time, go into `log.jsonl` as one line each, and the charts and tables are made from it. Lines are never rewritten. On a Mac the same commands, with `.tools/python/bin/python`, use `mac.jsonl` and `mac-releases.jsonl` instead, because only what one computer measured can be compared over time.

```powershell
python bench/bench.py measure --before HEAD    # measures the working tree and the version of HEAD in turn with the other three
python bench/bench.py log rattle "変更の説明" "The change in English"    # adds the current result to the log and redraws the charts and tables
python bench/bench.py log rattle "変更の説明" "The change in English" --reverted    # also keeps changes that did not help and were taken back
python bench/bench.py releases --keep          # measures only the other three, release by release, and adds that to its log
python bench/bench.py check                    # whether the charts and tables belong to the log (verify.py checks it too)
```

## What is measured

Every program is the `peer` of [docs/endpoint.md](../docs/endpoint.md), with the same use, the same way to make the data and the same way to check it. Server and client are separate processes of the same library that talk over UDP inside one computer. The client checks every byte that arrives, and the measurement fails if one is wrong.

| | What happens |
|---|---|
| Large transfer | Received on one stream. We look at the speed and at the CPU time that both sides used (efficiency) |
| Small requests | One connection opens stream after stream, each for a response of 1,000 bytes |
| New connections | Connect, receive 1,000 bytes, close. One after another, and the certificate is checked again each time |

- The amount is chosen for each library so that one run takes about 0.6 seconds (the medians in the log are between 0.15 and 0.76 seconds). Each is measured 5 times, taking turns in changing order, and the median and the range are given.
- On a Mac the amount is adjusted 4 times before the samples, not once, and the order of the programs is mixed in each round. A program there is slow at first: Quinn made 426 connections per second in runs of 20 connections, and 2,809 in runs of 2,400. It also seems to matter which program ran before. Without these two rules a version compared with itself seemed to be 7.5% slower, and with only the first one 4.3% faster. With both, the largest difference in three comparisons (one of them is in the log) was 3.0%, and all ranges overlapped. It was in the new connections of Rattle, where each run has one of two speeds that are about 3% apart.
- "Effect" is written only if the ranges of the 5 runs before and the 5 runs after do not overlap. If they do, it says "No measurable difference".
- In the chart over time, Quinn in the same rounds is 100%. This way the points of one computer can be compared even if its load was different on that day. Between different computers this does not work, as the next section shows.
- The other libraries are built with `--release` and thin LTO and keep their default settings, except for the one in the next point. Every library makes its datagrams as large as the path allows.
- "New connections" measures the first connection to a peer about which nothing is remembered. By default rustls, which the three others use, remembers the connection before, and from the second one on they get cheaper. Quinn and noq resume with the earlier key and skip the check of the certificate. s2n-quic does not resume, but sends only the key exchange that was used before. So the clients of the three are kept from remembering earlier connections. One comparison before this was decided showed that remembering lowers the CPU time of the client for each connection from 2.2 ms to 1.8 ms with Quinn, and from 1.5 ms to 1.0 ms with s2n-quic (this comparison is not in the log).
- The servers keep their defaults, so Quinn and noq send two tickets for each connection that are never used, and the Rattle and Blood versions send one. s2n-quic makes tickets but drops the state of TLS before it sends them, so it sends none.
- Each keeps its default cipher suite. A pair of Quinn or noq uses AES-256-GCM, a pair of s2n-quic AES-128-GCM, and the Rattle and Blood versions ChaCha20-Poly1305. The key exchange is X25519MLKEM768 for all. So the differences include those between the ciphers.
- If other programs used more than 30% of the CPU during a sample, the whole round is measured again, whatever its speeds were. After about 5 minutes of such rounds it goes on without that. If they still used more than 30% in more than a quarter of the samples, the result cannot be added to the log. `--busy` adds it anyway.
- This is not the speed over a real network. `rattle/path_times.py` shows how the library does on networks with delay and loss, and [Congestion control](#congestion-control) below how its algorithms compare there.

## Several paths

`bench/multipath.py` measures a transfer over several simulated lines, beside noq and picoquic. [docs/multipath.md](../docs/multipath.md) says how, and has the numbers.

## Congestion control

`congestion.py` compares the algorithms of congestion control that the library offers. It does not use the network of the computer. `rattle/engine/congestion_times.rt` lets real connections of the Rattle engine talk over a simulated link, with a clock that only counts. So the same commit gives the same numbers on every computer, and a busy one does no harm.

```powershell
python bench/congestion.py                       # tables of all algorithms
python bench/congestion.py --only newreno        # only these, separated by commas
python bench/congestion.py --seed 100            # with other seeds, to see what chance does
python bench/congestion.py --json result.json    # everything in one file, for a report
python bench/congestion.py --check               # checks the simulation itself (verify.py does it too)
```

A server sends data to its client as fast as the algorithm lets it. On the way is one queue, which sends at the rate of the link and drops what does not fit into its buffer. With two transfers both go through the same queue. The networks are in the table `SCENARIOS` of `congestion.py`: a usual link, one with a buffer that is much too large and one with a very small one, a long and fast one, random loss, a rate that drops and comes back, two transfers of the same algorithm, one beside NewReno, and frames of real-time video.

| | What it says |
|---|---|
| `goodput` | The data that arrived, as a share of what the link can carry. Headers take 3%, so 97% is a full link |
| `queue_p50`, `queue_p95` | How long packets wait in the queue. Whoever uses the same link waits as long |
| `lost` | The share of the packets that were dropped, with those lost at random |
| `fairness`, `fair_after` | Two of the same: how equal their shares are (Jain's index, 100% is equal, 50% means that one gets nothing), and the time from the start of the second one to the end of the first two seconds with an index of 95% or more. If there are none, the time up to the end counts |
| `share` | The share of the algorithm beside NewReno. 50% is fair, more takes from NewReno |
| `frame_p95` | How long 95 of 100 frames take at most to arrive |

- The start of a transfer is measured on its own ("The first two seconds"). In the other networks the first seconds do not count.
- Several seeds are run and taken together, 12 with two transfers and 4 with one. A seed decides which packets get lost at random, when the second transfer starts, and what the engine and the algorithms choose at random.
- As in a real program, a side is asked for packets only when one has arrived for it, one of its timers has run out or its application has written something. Asked at other moments, the pacer would let smaller bursts go than it does in reality.
- Every run stops with an error if the sender ever waits for flow control or for data in a transfer, if a wrong byte arrives, if a packet waits longer than the buffer allows, or if bytes are missing between what was sent, dropped and received. `--check` also compares speed and queue delay with what can be computed in advance for a sender with a fixed window, looks whether one of two transfers gains from the order in which they are simulated, and runs everything twice.

The same version always gives the same numbers, but any change to the engine can change what chance does. So a small difference between two versions says nothing. The table shows how far a number may be off by chance: two standard deviations, in the network where it is largest, in the unit of the number. It comes from 24 other seeds with one transfer and 36 with two, each run on its own, on 2026-12-31. BBRv2 moves most. The performance report uses the same values (`CHANCE` in `report.py`).

| | NewReno and CUBIC | SCReAM and BBRv1 | BBRv2 | BBRv3 |
|---|---|---|---|---|
| `goodput` | 0.9 with random loss, elsewhere 0.1 | 1 with random loss, elsewhere 0.2 | 12 with 1% loss, 7 with the shallow buffer, elsewhere 1.2 | 4.5 with random loss, elsewhere 0.6 |
| `queue_p50` | 0.7 | 0.9 | 1.1 | 1.7 |
| `queue_p95` | 0.7 | 1.5 | 70 when the rate drops, elsewhere 2.5 | 8 with 1% loss, elsewhere 1 |
| `lost` | 0.3 with random loss, elsewhere 0.1 | 0.2 | 0.2 | 0.2 |
| `fairness` | 1.4 | 1 | 4.4 | 0.6 |
| `fair_after` | 3.2 | 2.9 | 9.2 | 3.3 |
| `share` | 2.8 | 0.8 | 6.1 | 1.9 |
| `frame_p95` | 0.7 | 0.7 | 4 | 0.7 |

Delays change in steps of one datagram, up to 1.9 ms on the slowest link. So `queue_p95` and `frame_p95` have at least 0.7, also where the seeds showed less.

Both versions have this error, so a difference between them has to be about 1.4 times as large to mean something.

What it does not show:

- It is a simulation. There is no other traffic than what is said above, acknowledgements are never lost or delayed by a queue, the delay does not vary, and both computers take no time and wake up exactly when they want to.
- The pacer and the detection of loss are those of the library. The numbers say how an algorithm does in quiqed, not everywhere.
- Every datagram has at most 1,200 bytes. An algorithm that grows by one datagram per round trip grows faster with larger ones.
- Only the Rattle version runs. `interop/compare_engines.py` checks that the Blood version behaves the same.

## Windows and macOS

The two systems do not give the same picture. Below is the newest measurement of each, with Quinn in the same rounds as 100%.

![Bar charts of the speed of the five libraries on a Mac](mac-latest.svg)

<!-- systems: python bench/bench.py draw -->
| Median, and beside Quinn | System | Rattle | Blood | Quinn | noq | s2n-quic |
|---|---|---:|---:|---:|---:|---:|
| Large transfer (MiB/s) | Windows | 284<br>145% | 241<br>123% | 195<br>100% | 172<br>88% | 145<br>74% |
|  | macOS | 350<br>89% | 350<br>89% | 394<br>100% | 380<br>96% | 343<br>87% |
| Large transfer, efficiency (MiB per CPU second) | Windows | 168<br>184% | 142<br>155% | 91.6<br>100% | 86.9<br>95% | 66.2<br>72% |
|  | macOS | 200<br>143% | 200<br>144% | 139<br>100% | 138<br>99% | 173<br>124% |
| Small requests (per second, 1,000 bytes each) | Windows | 159,236<br>814% | 104,895<br>537% | 19,551<br>100% | 19,740<br>101% | 44,620<br>228% |
|  | macOS | 199,740<br>656% | 185,353<br>609% | 30,456<br>100% | 35,406<br>116% | 84,269<br>277% |
| New connections (per second, one after another) | Windows | 954<br>233% | 873<br>213% | 410<br>100% | 421<br>103% | 460<br>112% |
|  | macOS | 2,103<br>77% | 1,986<br>72% | 2,740<br>100% | 2,615<br>95% | 3,345<br>122% |

Measured on 2026-12-30, Intel Core i7-10700F. In three quarters of the samples other programs used 12% of the CPU or less.

Measured on 2026-12-30, Apple M6. In three quarters of the samples other programs used 5% of the CPU or less.
<!-- /systems -->

What is the same:

- **Small requests.** Rattle and Blood handle five to eight times as many as Quinn, and s2n-quic two to almost three times as many.
- **Efficiency.** Rattle and Blood need the least processor time for a large transfer.

What is not:

- **Large transfer: the lead of Rattle and Blood is gone.** Windows takes a run of datagrams with one call, which made Rattle 171% and Blood 76% faster (number 4 in the log). macOS has no public call for that, so every library sends its datagrams one by one. There, system calls take 75% of the processor time of Quinn, 81% of that of s2n-quic, and half of that of Rattle and Blood. A build of Quinn that uses a private call of Apple for several datagrams (`fast-apple-datapath`, off by default) went from 394 to 520 MiB/s.
- **New connections: Rattle and Blood fall behind.** In the first measurement on the Mac they reached 43% and 30% of Quinn. From the Windows computer to the Mac, the processor time for one connection had fallen to about a half with them, but to between a sixth and an eighth with the other three. Much of that time went into P-256 and X25519, and in Blood also into 64 system calls for random bytes, because macOS gives at most 256 bytes per call. Several changes on 2026-12-30 made these cheaper, and SHA-2 and ML-KEM too (see the chart of the changes on the Mac). A gap remains. In processor time for one connection Rattle is now about a twentieth behind Quinn, and Blood about an eighth. The rest is that Quinn does more of the work of client and server at the same time: with it both together use more than one processor. The amount matters as well: a run on the Mac makes many more connections, and a program there is slow at first (see below). The other three also use aws-lc, whose source turns on its fast assembly for X25519 and ML-KEM only on systems such as Linux and macOS, not on Windows. We did not test how much that explains.

What to keep in mind:

- On the Mac, rustc builds the Rattle version, without the vectors that stable Rust does not have. With them the large transfer went from 345 to 376 MiB/s, still behind Quinn. New connections stayed the same.
- The Mac did more work in each run, because the amount follows the time. Before the changes to new connections, with exactly the amounts of the Windows run, Rattle / Blood came to 106% / 108% in the large transfer, 543% / 514% in small requests and 82% / 57% in new connections. The numbers move, but the picture is the same: near Quinn, far ahead, behind.
- Windows was busier than usual in numbers 11 to 15 of the log. In number 14 Quinn made only 309 new connections per second, but 426 to 435 on the calm computer of numbers 16 to 19. So the 236% of Rattle in number 14 is too high. Beside the version before the changes of numbers 11 to 14, the first three together made new connections 29% faster with Rattle and 55% faster with Blood on the same computer. On GitHub's windows-2022 all four gave +25% and +43%. The measurements of several changes together are not in the log.
- Of the changes of numbers 15 to 18, the one to ECDSA helped new connections most on Windows (Rattle +12%, Blood +34%). Taking back the reuse of the key of HMAC (number 19), which was within the noise on the Mac, cost 2% and 1% on Windows, just outside the ranges. Putting it in again (number 20) made no measurable difference there: Rattle was 2% faster, but the ranges overlap, and Blood stayed the same. So this effect is about as small as the noise on Windows too. The higher shares in number 20 come from Quinn, which was slower in that run (410 connections per second instead of 434).
- The two computers differ in more than the system. The ratios contain the processors too.

So a change for speed has to be measured on both systems. The trials with other builds and amounts are not in the log.

## The other libraries, release by release

We also follow whether the other three get faster from release to release. `releases.json` lists the versions that are measured, `releases.jsonl` holds the results.

Every version is built as the same `peer` program with the same settings and measured in turn in the same rounds. In brackets is the difference from the version in the row above, only if the ranges of the 5 runs do not overlap. The packages whose names end in `-proto` and `-udp` decide the speed of Quinn and noq, so their versions are those of that time too. Other packages, such as the cryptography (aws-lc-rs), have today's versions as far as the old release accepts them. So the differences come from changes in the library itself.

![Bar charts of the speed of Quinn, noq and s2n-quic by release, with the values of the table below](releases.svg)

<!-- releases: python bench/bench.py releases --keep -->
| Library | Version | Released | Large transfer (MiB/s) | Large transfer, efficiency (MiB per CPU second) | Small requests (per second, 1,000 bytes each) | New connections (per second, one after another) |
|---|---|---|---:|---:|---:|---:|
| Quinn | 0.11.6 | 2024-11-13 | 202<br>197–206 | 99.2<br>90.8–119 | 26,598<br>25,661–28,554 | 427<br>425–430 |
| Quinn | 0.11.9 | 2025-08-27 | 204<br>199–206 | 100<br>90.3–113 | 26,427<br>23,655–27,581 | 429<br>421–430 |
| Quinn | 0.11.12 | 2026-09-30 | 200<br>194–200 | 84.9<br>79.8–105 | 21,972<br>21,031–23,811 | 428<br>406–431 |
| noq | 1.0.0 | 2026-06-15 | 178<br>164–189 | 86.1<br>73.0–93.2 | 19,334<br>17,965–20,040 | 402<br>396–405 |
| noq | 1.3.0 | 2026-09-09 | 199<br>184–202 | 91.5<br>86.2–97.5 | 18,688<br>17,208–21,039 | 399<br>330–408 |
| noq | 1.7.0 | 2026-12-09 | 190<br>178–199 | 87.3<br>78.7–97.9 | 19,564<br>15,735–19,918 | 421 (+5%)<br>413–424 |
| s2n-quic | 1.50.0 | 2024-11-12 | 144<br>141–151 | 56.5<br>54.9–63.0 | 42,295<br>30,361–44,345 | 447<br>442–451 |
| s2n-quic | 1.64.0 | 2025-08-25 | 147<br>146–150 | 59.3<br>55.0–61.2 | 42,775<br>38,452–44,623 | 456<br>439–465 |
| s2n-quic | 1.94.0 | 2026-12-23 | 147<br>146–150 | 66.9<br>57.0–70.7 | 41,847<br>41,380–44,620 | 457<br>452–463 |

Measured on 2026-12-29, Intel Core i7-10700F. In three quarters of the samples other programs used 13% of the CPU or less.
<!-- /releases -->

The same on the Mac. On both systems s2n-quic is the slowest of the three in the large transfer and the fastest in the other two, and Quinn and noq are close to each other. But for a large transfer s2n-quic uses the most processor time on Windows, and the least on the Mac:

![Bar charts of the speed of Quinn, noq and s2n-quic by release, on a Mac](mac-releases.svg)

What else matters when choosing among them, checked on 2026-12-29 in the source of the newest version of each.

| | Quinn 0.11.12 | noq 1.7.0 | s2n-quic 1.94.0 |
|---|---|---|---|
| License | MIT or Apache-2.0 | MIT or Apache-2.0 | Apache-2.0 |
| Multiple paths (MPQUIC) | no | yes | no |
| Required Rust | 1.85 | 1.89 | 1.95 |

Seen while running them: after a server of Quinn 0.11.12 or noq 1.7.0 took early data and the first half of its `ServerHello` was lost, it may not send that part again, and the connection times out after 30 seconds. With a relay that dropped 3% of the datagrams, and 3 connections at a time on a busy computer, this happened in 6 of 180 tries with noq and in 1 of 80 with Quinn. s2n-quic was not tried.

Do not decide by these numbers alone. Everything was measured inside one computer for each system, and how datagrams are sent and received in batches differs between systems. Compare again under conditions close to the system and network that you will use.

## The log of changes

The percentages are the values of Rattle / Blood, with Quinn in the same rounds as 100%. This is the log of Windows. The changes measured on the Mac are listed in the chart below the table.

<!-- bench: python bench/bench.py draw -->
| Number | Measured | Version | Library | Change | Effect | Large transfer | Large transfer, efficiency | Small requests | New connections |
|---:|---|---|---|---|---|---:|---:|---:|---:|
| 1 | 2026-12-29 | 4a8fd8d | both | The version that the measurements start with (compared with itself, to see the error of the method) | No measurable difference | 21% / 37% | 19% / 41% | 216% / 324% | 138% / 100% |
| 2 | 2026-12-29 | 9082780 | both | The client offers ChaCha20 first | Large transfer Rattle +47% Blood +15%; Small requests Rattle +52% Blood +11% | 36% / 43% | 33% / 51% | 230% / 249% | 151% / 102% |
| 3 | 2026-12-29 | 38c43d6 | Rattle | Compute ChaCha20 eight blocks at a time with SIMD | Large transfer +17%; Small requests +14% | 41% / 42% | 37% / 52% | 238% / 223% | 168% / 106% |
| 4 | 2026-12-29 | b307b43 | both | Send datagrams of the same size in one call (USO) | Large transfer Rattle +171% Blood +76%; Small requests Rattle +114% Blood +13% | 116% / 85% | 112% / 100% | 796% / 400% | 152% / 100% |
| 5 | 2026-12-29 | 08ca5cd | Blood | Copy stream data in blocks instead of byte by byte | Large transfer +25% | 121% / 105% | 152% / 132% | 725% / 453% | 153% / 101% |
| 6 | 2026-12-29 | 7e984a2 | both | Read the sockets first and wait only when they are empty; Rattle drops its reader threads | No measurable difference | 125% / 109% | 172% / 130% | 694% / 492% | 151% / 100% |
| 7 | 2026-12-29 | d54977e | Blood | Compact the receive buffer only after half of it was read | No measurable difference | 121% / 108% | 161% / 131% | 760% / 495% | 153% / 99% |
| 8 | 2026-12-29 | 1fab257 | both | Widen the socket buffers to 4 MiB | No measurable difference | 124% / 112% | 157% / 125% | 713% / 489% | 153% / 101% |
| 9 | 2026-12-29 | d89a109 | both | Search for the datagram size that the path carries, and grow from 1,200 to 1,452 bytes | New connections Blood -3% | 141% / 122% | 199% / 155% | 796% / 527% | 149% / 97% |
| 10 | 2026-12-29 | 2541f13 | both | Send and accept 0-RTT | No measurable difference | 141% / 126% | 185% / 159% | 791% / 528% | 155% / 103% |
| 11 | 2026-12-30 | c91ed72 | both | Divide by the prime of P-256 with one multiplication per step; Blood makes code for the lengths of the curves | New connections Blood +18% | 143% / 120% | 185% / 144% | 708% / 506% | 159% / 119% |
| 12 | 2026-12-30 | ccf2ef0 | both | Know multiples of the base points of P-256 and the like in advance, and double with 8 multiplications, not 14 | No measurable difference | 147% / 129% | 176% / 139% | 629% / 397% | 163% / 114% |
| 13 | 2026-12-30 | df5ab4b | both | Compute public keys of X25519 from multiples of the base point known in advance | No measurable difference | 150% / 130% | 196% / 169% | 709% / 494% | 157% / 153% |
| 14 | 2026-12-30 | 5b8c84e | Blood | Compute the random bytes of peer from one key of the system, not from 16 KiB drawn for each connection | No measurable difference | 149% / 128% | 170% / 142% | 646% / 419% | 236% / 162% |
| 15 | 2026-12-30 | 1e1449d | both | Make each message word of SHA-256 and SHA-512 in the round that needs it | No measurable difference | 147% / 126% | 186% / 154% | 769% / 536% | 204% / 155% |
| 16 | 2026-12-30 | 848f671 | both | Compute the multiplications of X25519 without calls | New connections Blood +4% | 140% / 123% | 168% / 142% | 806% / 555% | 196% / 154% |
| 17 | 2026-12-30 | 2a2aed0 | both | Compute ML-KEM in 32 bits, several at a time; move 8 bytes at a time through Keccak | New connections Rattle +3% | 140% / 122% | 170% / 137% | 813% / 525% | 201% / 157% |
| 18 | 2026-12-30 | 61785b3 | both | Verify ECDSA with both multiplications in one; numbers of a fixed length for the curves in Blood | New connections Rattle +12% Blood +34% | 141% / 123% | 171% / 145% | 794% / 526% | 228% / 215% |
| 19 | 2026-12-30 | 6203b6d | both | Take back hashing the key of HMAC once, whose effect is within the noise | New connections Rattle -2% Blood -1% | 142% / 123% | 171% / 139% | 804% / 515% | 220% / 209% |
| 20 | 2026-12-30 | 3c2ddc7 | both | Hash the key of HMAC once again, because it is faster on Windows | No measurable difference | 145% / 123% | 184% / 155% | 814% / 537% | 233% / 213% |
<!-- /bench -->

![The speed of Rattle and Blood beside Quinn over time on a Mac, with a list of the changes](mac-history.svg)

## The history of CI

What GitHub's computers measure does not go into the logs above. It goes into the branch [`performance-data`](https://github.com/yuki-uchida/quiqed/tree/performance-data), because `main` takes changes only by PR. The [performance report](https://yuki-uchida.github.io/quiqed/) is made from it and from the logs. [The skill performance-report](../.agents/skills/performance-report/SKILL.md) says how, and what may be concluded.

Each run of `.github/workflows/bench.yml` on `main` adds one line of JSON to the file of its year, such as `2027.jsonl`. Lines are never changed. If two runs end at the same time, the second one adds its line to what the first one left. The order is that of `number`, not that of the lines, and of several lines with the same `run` the last value of each key counts.

| Key | Content |
|---|---|
| `run`, `number` | The ID of the run, which its address ends with, and its number |
| `bench` | As in `log.jsonl`: `measured`, `machine`, `others_load`, `rounds_given_up`, `revision`, `before`, `versions`. In place of the samples `medians`: for each kind of work and program the median of the 20 rounds. Do not compare these speeds between runs. Missing if the measurement failed |
| `congestion` | What `congestion.py --json` wrote, unchanged. Missing if nothing that decides its numbers changed since the last ones, or if it failed |

The single samples stay with the run for 90 days, as the artifact `measured-bench`. In the branch they would make every clone larger.
