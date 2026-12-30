---
name: tune-performance
description: How to measure the speed of the Rattle and Blood versions of quiqed beside Quinn and other libraries, make them faster one change at a time, and keep every change and result in the log and the charts. Also follows whether Quinn, noq and s2n-quic get faster from release to release. Use it to measure, compare or improve speed, to update the performance charts of the README, for changes to cryptography, TLS, the connection engine or UDP that affect speed, and to update the versions of the compared libraries.
---

[日本語](SKILL.ja.md)

# Measure speed, improve it, keep a record

The tool is `bench/bench.py`. [bench/README.md](../../../bench/README.md) says what is measured and how to read it. Earlier changes and results are in `bench/log.jsonl`, for the Mac in `bench/mac.jsonl`, and in the table and the chart made from them. Read both before you start, and do not repeat what was tried and taken back.

## Steps

1. **Choose one goal.** Take the kind of work (large transfer, small requests, new connections) that is furthest behind Quinn.
2. **Measure where the time goes.** Do not fix by guessing. "Finding the place" below says how. Something that takes a tenth of the time makes the whole only a tenth faster when it is gone.
3. **Change one thing.** One commit for each change.
4. **Measure together with the version before.** `python bench/bench.py measure --before HEAD`, or `--before HEAD~1` if the change is committed already.
5. **Keep it or take it back.**
   - Keep it if the goal got better without overlap with the range before, and nothing else got worse. Or if the speed is the same and the code got shorter.
   - Otherwise take it back completely. "It should help" is no reason to keep it.
6. **Add it to the log in both cases.** `python bench/bench.py log {rattle|blood|both} "変更の説明" "The change in English" [--reverted]`. The description, in about 30 characters of Japanese and the same in English, says what was changed and how ("compute ChaCha20 eight blocks at a time with SIMD", not "speedup").
7. **Let the checks below pass, and put the change, the log and the redrawn charts and tables into one commit.**
8. **See whether the same idea helps the other language.** Both are maintained with the same features, so do not stop after improving one. If the language makes it impossible, write the reason into `docs/design.md` and `docs/design.ja.md`.

After taking back three changes in a row, stop that kind of idea, go back to 2 and measure again.

## When to believe a number

- Windows and macOS have a log each, `bench/log.jsonl` and `bench/mac.jsonl`, and `log` takes the one of the system it runs on. A change can help on one and not on the other ("Windows and macOS" in [bench/README.md](../../../bench/README.md#windows-and-macos)). Say on which one you measured, and do not conclude from one to the other.
- `measure` repeats the rounds in which others used more than 30% of the computer, for up to about 5 minutes. If it still says `TOO BUSY`, measure again later (`log` refuses it too). Wait for builds and proofs that you started. Do not stop the processes of other people or other sessions.
- Do not compare with absolute values of another day. Compare only before and after in the same rounds, and the ratio to Quinn in the same rounds.
- After a change to the way of measuring (`KINDS`, `arguments`, what `peer` does), the points no longer connect to the earlier ones. Measure the version before in the new way as well, and add a line that says the way of measuring changed.
- Do not slow down the other side, such as `interop/quinn`, to look faster. The others are built with `--release` and keep their default settings.

## Finding the place

- `python bench/hotspots.py {rattle|blood} [bulk|requests|connections]` shows the functions that take the time, for the server and for the client. `blood profile --sample` does not work on Windows. `hotspots.py` runs only on Windows. On a Mac, `sample <process> 1` shows the functions of a process that runs.
- To make one function faster, write a small program in `.work/` that calls only this function tens of thousands of times, make it faster there, and then bring it into the repository. Whether it stays is always decided by `measure`.
- "processor per GiB" in the output of `measure` shows whether the server or the client is the limit. If one side used 1 second of CPU in a transfer of 1 second, that side is the limit.

## What is not traded for speed

- No branches, table lookups or divisions that depend on secret values. The time of the cryptography would leak the key.
- No builds without the checks for ranges and overflow at run time (`--unchecked` in Rattle).
- Modules with proofs (`rattle/proved/`) change only in ways that can still be proved. `python rattle/prove.py`.
- Both versions behave the same. If `python interop/compare_engines.py` differs in one line, one of them is wrong.

The checks are `python verify.py`. After changes to the cryptography also look at `python spec/check.py rattle blood`, after changes to paths or retransmission at `python rattle/path_times.py`, and after changes to congestion control or the pacer at `python bench/congestion.py`.

## Following the releases of the other libraries

We also follow whether the others get faster from release to release. When you look at performance again, check whether there are new releases, and if there are, do this.

1. Add the version and its release date to `bench/releases.json`. For Quinn and noq, also write the versions of `-proto` and `-udp`, which decide most of the speed, into `with` (the newest from before the release date of that version). The build stops if they are missing. For each library keep the version of about two years ago, of about one year ago and the current one. Versions in between may go. The numbers of removed versions stay in `releases.jsonl`.
2. Raise the version in `interop/<name>/` too, and check with `python interop/run.py` that they can talk to each other.
3. `python bench/bench.py releases --keep` measures all versions in the same rounds and redraws the charts and tables.
4. Add it to the log of changes as well with `python bench/bench.py measure` and `python bench/bench.py log quinn "Quinnを0.11.13に上げる" "Update Quinn to 0.11.13"`. Quinn is the 100%, so raising it moves the ratios of Rattle and Blood. The log should show why.
5. Check the table of licenses, multiple paths and the required Rust in `bench/README.md` and `bench/README.ja.md` against the source of the new version, and correct it.

"Faster" and "slower" may be written only if they were measured in the same rounds and the ranges do not overlap. If someone asks which one to choose, do not answer with speed alone. Give them this table too, and say that everything was measured inside one computer for each system. How far the libraries are apart differs between Windows and macOS, so ask which system it is for.

## Adding libraries or kinds of work

- A library: write the `peer` of `docs/endpoint.md` in `interop/<name>/`, and add it to `OTHERS` in `bench.py` and `NAMES` in `chart.py`. Check the contents and size the read buffer (64 KiB) like the others.
- A kind of work: add it to `KINDS` and `arguments` in `bench.py` and to `KINDS` and `PANELS` in `chart.py`. Old entries of the log do not have the value, so the line in the chart starts in the middle. `draw` works again only after `releases --keep` has run on both systems.
- Both show up in the [performance report](../performance-report/SKILL.md) too. See there what else it needs.

## CI

`.github/workflows/bench.yml` measures before and after a change on GitHub's Windows computers and shows the result on the page of the run. GitHub's computers differ from run to run, so these numbers do not go into `log.jsonl`, the README or the charts. Look only at the difference between before and after in the same run. The [performance report](../performance-report/SKILL.md) shows these ratios over time.

It runs on `windows-2022`. On `windows-latest` (2025), updates of Windows and Defender ran during the measurement and used 61% of the computer. On `windows-2022`, in 7 runs, others used at most 2% in three quarters of the samples. The updates can come there too ([report to GitHub](https://github.com/actions/runner-images/issues/15542)), and then `measure` repeats the rounds.

Small differences mean nothing there, even when no other program runs. On one kind of GitHub's processors, the same program answered either about 130,000 or about 155,000 small requests per second, depending on the start, and with 5 rounds the same code once differed by 14.6%. So GitHub measures 20 rounds. Then, even on the worst processor seen, 95 of 100 comparisons of the same code stay within about 3% for bulk data, 12% for requests and 1% for new connections (with 5 rounds 7%, 19% and 1%; estimated from 3 runs on 3 kinds of processors). If a difference is not clearly larger, measure on the development computer.

It runs when a change of the code or of the measurement reaches `main` and once a week, and can be started by hand.
