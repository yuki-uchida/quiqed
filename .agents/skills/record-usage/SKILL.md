---
name: record-usage
description: Records how many tokens each AI provider read and wrote for a PR and how much of the input came from the cache, as a comment on the PR and as usage/<PR>.json. Use it for every PR of quiqed just before the merge, and when asked about the tokens, the cache hit rate or the use of a PR, or for a chart of them.
---

[日本語](SKILL.ja.md)

# Record the tokens of a PR

Run this when nothing is left to fix in the PR, just before the merge, in the T3 Code session that worked on it.

```sh
python usage/usage.py <number>
git add usage/<number>.json
git commit -m "Record the tokens of #<number>"
git push
```

The script writes `usage/<number>.json` and shows the same numbers in a comment on the PR. It counts what this session and its sub-agents used since the last record of this session, for any PR. Running it again for the same PR adds only what is new and changes the comment. What a record on any branch of this computer holds is never counted twice.

- **Several sessions worked on one PR**: run it in each of them, one after the other, and bring the file that the one before pushed into the branch first. The numbers add up in it.
- **The session did something else before this PR**: leave that out with `--since 2026-12-30T01:30Z`.
- **Look without writing**: `--dry-run`.
- **An older PR, or another session on the same computer**: `--thread <T3 Code thread> --since <time> --until <time>`.
- **The session does not run in T3 Code, or its computer cannot be reached**: there are no numbers. Say so in the PR and merge without them. Never write numbers by hand or estimate them.

A sub-agent runs it only if its task says that it brings a PR of its own into main. The session that started it counts all others.

## What is counted

- Claude and Codex: every request, from the files that Claude Code and Codex keep on this computer, so the turn that is still running is included.
- All other providers, and sessions whose files are gone: every finished turn, from the database of T3 Code. A turn that still runs is not included, and the script says so. If the work for the PR was in that turn, run the script for the same number in the next turn, and commit the file with the next PR.
- Not counted: what is used after the record, such as the merge itself. It goes to the next PR of the same session. Also not counted: the short requests that Claude Code makes on its own, such as for titles. T3 Code knows them only without model and cache.

## The format

One file for each PR, so that PRs that are open at the same time do not conflict. A chart reads all of `usage/*.json`.

| Field | What it is |
|---|---|
| `pr`, `from`, `until` | Number of the PR, and the time that the numbers cover |
| `sessions` | T3 Code threads that worked on it, and the times (start and end) that are recorded for each. The next record starts after the last one |
| `usage[].provider`, `usage[].model` | One row for each provider and model. What went through OpenCode has the provider behind it, such as `opendesign` or `opencode-go` |
| `usage[].input` | Everything that was read, with what came from the cache |
| `usage[].cache_read` | The part of `input` that came from the cache. The hit rate is `cache_read / input` |
| `usage[].cache_write` | The part of `input` that was written to the cache. 0 also if the provider does not say |
| `usage[].output` | Everything that was written, with the reasoning |
| `usage[].reasoning` | The part of `output` that was reasoning |
| `usage[].incomplete_turns` | Turns for which the provider did not give all numbers. The real use is higher |

Providers cut text into tokens differently. Compare hit rates between them, but not token counts. When you report or draw the numbers, keep the providers apart, and never give only a sum over all of them.

After a change to `usage/usage.py`, run `python usage/check.py`. If an update of T3 Code changes its database, correct the queries in `usage/usage.py` and never the database.
