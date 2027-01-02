---
name: performance-report
description: How the performance report of quiqed, https://yuki-uchida.github.io/quiqed/, is made, checked and kept going, what may be concluded from it, and what to do when a run of the workflows bench or report fails. Use it to show a new kind of measurement, library, algorithm or metric in the report, to change the page, and to read or repair what CI measured.
---

[日本語](SKILL.ja.md)

# The performance report

Publishing performance reports all the time is one of the things this project is for. https://yuki-uchida.github.io/quiqed/ has to be there, be right and be up to date. If a workflow or the page breaks, repair that before other work.

## How it is made

| Part | What it does |
|---|---|
| `.github/workflows/bench.yml` | Runs when the code or the way of measuring changes on `main`, every Monday, and by hand. Measures (`bench/bench.py`), runs the simulation of congestion control (`bench/congestion.py`) if `rattle/engine/` or the simulation changed since its last numbers, adds one line to the history, and calls `report.yml` |
| `.github/workflows/report.yml` | Builds the page from the newest `main` and the history, and publishes it. Also runs alone when `bench/` changes on `main`, and by hand |
| `bench/report.py` | `record` adds a run to the history, `build` writes the page in both languages |
| `bench/chart.py` | Draws the panels, for the page and for the charts of the README |
| `bench/compare.py` | Writes `features.html` and `interop.html` beside the report. Run by itself, it takes the newest public results of the QUIC interop runner into `bench/interop-runner.json` |
| `bench/features.json` | What 11 libraries and quiqed have, judged by hand from their sources, with the commits and one line of source for each |
| The branch `performance-data` | The history of CI. [bench/README.md](../../../bench/README.md#the-history-of-ci) has the format |

- The development computers come from the logs in `bench/`. They are added by hand with the change that they are about, as [tune-performance](../tune-performance/SKILL.md) says.
- The section on several paths shows the newest line of `bench/multipath.jsonl`. `python bench/multipath.py measure` adds one by hand, and [docs/multipath.md](../../../docs/multipath.md) says what it measures.
- The jobs that measure cannot write. Only the job `record` writes to the repository, and only on `main`.
- The history is only added to. Never force a push to `performance-data`, and do not merge it into `main`.

## Checking it

```sh
python bench/check_report.py                 # builds the page from the logs and from made-up histories (verify.py does it too)
python bench/check_report.py .work/report    # the same, and leaves the pages of the made-up histories there
python bench/report.py build .work/page      # the page as CI would make it now, with the real history
gh workflow run bench.yml --ref BRANCH       # measures on a branch and builds the page, but records and publishes nothing
```

After every change to the page, look at it yourself: both languages, wide and as narrow as a phone, light and dark, and with `many-entries`, the largest of the made-up histories. Never add made-up numbers to a log or to the history.

## Adding something

- **A library or a kind of work**: as [tune-performance](../tune-performance/SKILL.md#adding-libraries-or-kinds-of-work) says. The page takes both from `NAMES` and `PANELS` in `chart.py`. For a kind of work, also find out how far the same code differs from itself on GitHub, and add that to `NOISE` in `report.py`. Until then none of its changes is marked.
- **An algorithm, a scenario or a metric of the congestion control**: `bench/congestion.py` names them in what it writes, and the page takes them from there. Give an algorithm its name and colour by adding both at the end of `ALGORITHMS` and `COLOURS` in `report.py`. Without a colour it is gray. Its changes get a verdict only when it is in `CHANCE`. Before that, measure with other seeds how far chance moves its numbers (`bench/congestion.py --seed`), put that into the table in [bench/README.md](../../../bench/README.md#congestion-control) and into `CHANCE`, where a network that differs much gets a value of its own. Do the same again after a large change to an algorithm. If the simulation uses something outside `rattle/engine/`, add it to `SIMULATED`.
- **Another kind of measurement**: let `bench.yml` write its result as JSON into `measured/`, let `entry_of` in `report.py` put it into the line under a key of its own, and show it in a section of its own. The page must still build when older lines do not have the key. Add that case to `check_report.py`.
- Every text of the page stands in `TEXT` in both languages.
- **A feature of quiqed, or a test that comes close to a case of the interop runner**: change `quiqed` in `bench/features.json` or the table `TESTS` in `bench/compare.py` in the same PR. To compare another feature or library, read its source; a mark without a line of source fails `bench/check_report.py`. Those two files are not updated by CI.

## What may be concluded

- **From the development computers**: what [tune-performance](../tune-performance/SKILL.md#when-to-believe-a-number) allows. Compare within one system.
- **From CI**: only ratios within one run. GitHub's computers differ from run to run, so never write down a speed from there or compare speeds of two runs. Even the ratio to Quinn moves with the processor.
- **A mark in CI** means that a change is more than twice as large as what 95 of 100 comparisons of the same code stay within (3% for large transfers, 12% for small requests, 1% for new connections, so marked from 6%, 24% and 2%). It is a reason to measure on a development computer, not a proof. No mark does not mean that nothing changed.
- **From the congestion control**: the same commit gives the same numbers everywhere. But any change of the engine also changes what chance does, so a small difference between two commits means nothing. The page says "better" or "worse" only if a change is more than twice what about 95 of 100 comparisons stay within by chance. That depends on the algorithm and the network, and is large for BBRv2: with 1% loss, 15 percentage points more or less data may be chance. Without a verdict, do not call a change better or worse. It is a simulation of a few networks, not a statement about every network.

## When a run fails

`gh run list --workflow bench.yml` and `gh run view ID --log-failed` show what happened.

- **`measure` fails**: nothing of that measurement is recorded, and the page keeps the older ones. If it is a mistake of the code or of `bench.py`, correct it. If it was the computer, start the run again with `gh run rerun ID --failed`.
- **`congestion` fails**: the page keeps the numbers from before. The next run tries again by itself, also if it changes nothing, because it compares with the last numbers.
- **`TOO BUSY`**: the run is recorded, but the page says so, marks nothing in it and leaves it out of the charts. `gh run rerun ID` measures again. The page shows the last result of a run.
- **`record` fails**: the result is still in the artifacts `measured-bench` and `measured-congestion` of the run, for 90 days. `gh run rerun ID --failed` records it.
- **`report` is cancelled**: a later run was waiting too, and its page has everything. Nothing to do.
- **`deploy` fails**: in the settings of the repository, Pages has to have "GitHub Actions" as its source, and the environment `github-pages` has to allow `main`. Then `gh workflow run report.yml` publishes the page.
- **No run on Monday**: GitHub switches a schedule off when nothing happened in a repository for 60 days. `gh workflow enable bench.yml` switches it on again.
