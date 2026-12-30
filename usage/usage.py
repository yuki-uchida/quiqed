"""python usage/usage.py <PR>: add the tokens that this T3 Code session and its sub-agents used since their last record to
usage/<PR>.json, and show the file in a comment on the PR. .agents/skills/record-usage/SKILL.md says when, and what counts."""
import argparse
import json
import os
import sqlite3
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
HOME = Path.home()
MARK = "<!-- written by usage/usage.py -->"
COUNTS = "input", "cache_read", "cache_write", "output", "reasoning", "incomplete_turns"


def moment(text):
    """The form in which T3 Code, Claude Code and Codex write a time, so that times compare as text."""
    at = datetime.fromisoformat(text.replace("Z", "+00:00")).astimezone(timezone.utc)
    return at.strftime("%Y-%m-%dT%H:%M:%S.") + f"{at.microsecond // 1000:03}Z"


def lines(files, *words):
    """The entries with one of the words. The files can have hundreds of MB, so the other lines are not parsed."""
    for file in files:
        with file.open(encoding="utf-8") as text:
            for line in text:
                if any(word in line for word in words):
                    yield json.loads(line)


def claude(session):
    """Every request of a Claude Code session and of the sub-agents inside it."""
    projects, requests = HOME / ".claude/projects", {}
    for entry in lines([*projects.glob(f"*/{session}.jsonl"), *projects.glob(f"*/{session}/subagents/**/*.jsonl")], '"usage"'):
        message = entry.get("message") or {}
        usage = message.get("usage")
        if entry["type"] != "assistant" or not usage:
            continue
        read, written = usage.get("cache_read_input_tokens") or 0, usage.get("cache_creation_input_tokens") or 0
        thought = (usage.get("output_tokens_details") or {}).get("thinking_tokens") or 0
        # A request has several lines. The first time decides to which record it belongs, the last numbers are the final ones.
        first = requests.get(message["id"], [entry["timestamp"]])[0]
        requests[message["id"]] = first, message["model"], (
            usage["input_tokens"] + read + written, read, written, usage["output_tokens"], thought, 0)
    yield from requests.values()


def codex(session):
    """Every request of a Codex session."""
    model = total = None
    files = [file for folder in ("sessions", "archived_sessions") for file in (HOME / ".codex" / folder).glob(f"**/rollout-*{session}.jsonl")]
    for entry in lines(files, '"turn_context"', '"token_count"'):
        payload = entry["payload"]
        if entry["type"] == "turn_context":
            model = payload["model"]
        # The same numbers are written again when only the limits of the account changed.
        elif payload.get("type") == "token_count" and payload["info"] and payload["info"]["total_token_usage"] != total:
            total, usage = payload["info"]["total_token_usage"], payload["info"]["last_token_usage"]
            yield entry["timestamp"], model, (usage["input_tokens"], usage["cached_input_tokens"], usage.get("cache_write_input_tokens", 0),
                                              usage["output_tokens"], usage["reasoning_output_tokens"], 0)


def turns(db, provider_thread):
    """What T3 Code wrote down for every finished turn, for all other providers and for sessions whose files are gone."""
    for finished, text in db.execute(
            "select completed_at, payload_json from orchestration_v2_projection_provider_turns where provider_thread_id = ?", (provider_thread,)):
        turn = json.loads(text)
        usage = turn.get("turnTokenUsage")
        if turn["status"] == "running":
            print(f"not counted: a turn that still runs since {turn['startedAt']}. T3 Code gives its numbers when it ends", file=sys.stderr)
        elif usage and finished:
            counts = [usage.get(name) or 0 for name in (
                "inputTokens", "cachedInputTokens", "cacheCreationTokens", "outputTokens", "reasoningTokens")]
            models = usage.get("models") or [turn.get("model") or "unknown"]
            yield finished, ", ".join(models), (*counts, int(usage["usageStatus"] != "complete"))


def served_by(driver, instance, model):
    """Provider and model. OpenCode and the ACP registry are only the way to a provider: OpenCode names it before the first slash of
    the model, and for the ACP registry it is the instance in T3 Code."""
    if driver == "opencode" and "/" in model:
        return tuple(model.split("/", 1))
    return {"claudeAgent": "claude", "acpRegistry": instance}.get(driver, driver), model


def requests_of(db, thread, known, recorded, seen):
    """(time, provider, model, counts) of everything that the thread and its sub-agents used outside of the known times.
    A record of a thread holds its sub-agents too, so the times of a thread are known for them as well."""
    known = known + recorded.get(thread, [])
    for provider_thread, driver, instance, text in db.execute(
            "select provider_thread_id, driver, provider_instance_id, payload_json from orchestration_v2_projection_provider_threads "
            "where thread_id = ?", (thread,)).fetchall():
        session = (json.loads(text).get("nativeThreadRef") or {}).get("nativeId") or provider_thread
        read = {"claudeAgent": claude, "codex": codex}.get(driver)
        found = list(read(session)) if read and session not in seen else []
        if session not in seen:
            for time, model, counts in found or turns(db, provider_thread):
                if not any(start <= time <= end for start, end in known):
                    yield time, *served_by(driver, instance, model), counts
        if found:
            seen.add(session)
    for (child,) in db.execute("select distinct child_thread_id from orchestration_v2_projection_subagents "
                               "where thread_id = ? and child_thread_id is not null", (thread,)).fetchall():
        yield from requests_of(db, child, known, recorded, seen)


def add(entry, db, thread, since, until, recorded):
    """Adds what is new to the entry of a PR. Without since, that is everything after the last record of the thread. False if there is nothing new."""
    known, above = [], [thread]
    while above:
        known += recorded.get(above[0], [])
        above = db.execute("select thread_id from orchestration_v2_projection_subagents where child_thread_id = ?", above[:1]).fetchone()
    since = since or max((end for _, end in recorded.get(thread, [])), default="")
    usage = {(row["provider"], row["model"]): row for row in entry["usage"]}
    times = []
    for time, provider, model, counts in requests_of(db, thread, known, recorded, set()):
        if since < time <= until and any(counts):
            times.append(time)
            row = usage.setdefault((provider, model), {"provider": provider, "model": model, **dict.fromkeys(COUNTS, 0)})
            for name, count in zip(COUNTS, counts):
                row[name] += count
    if times:
        entry["from"], entry["until"] = min([*times, entry.get("from", until)]), max(until, entry.get("until", until))
        entry.setdefault("sessions", {}).setdefault(thread, []).append([since or min(times), until])
        entry["usage"] = sorted(usage.values(), key=lambda row: -row["input"])
    return bool(times)


def records():
    """The times that are recorded for each session, on any branch: its last PR may not be merged yet."""
    folders = git("cat-file", "--batch-check", input=git("for-each-ref", "--format=%(refname):usage", "refs/heads", "refs/remotes"))
    trees = {line.split()[0] for line in folders.splitlines() if not line.endswith(" missing")}
    files = {line.split()[2] for tree in trees for line in git("ls-tree", tree).splitlines() if line.endswith(".json")}
    texts = [git("cat-file", "blob", file) for file in files] + [file.read_text(encoding="utf-8") for file in (ROOT / "usage").glob("*.json")]
    recorded = {}
    for text in texts:
        for thread, times in json.loads(text)["sessions"].items():
            recorded.setdefault(thread, []).extend(times)
    return recorded


def table(entry):
    """A sum for each provider, but none over all of them: each cuts text into tokens in its own way."""
    providers = {}
    for row in entry["usage"]:
        providers.setdefault(row["provider"], []).append(row)
    sums = {name: {count: sum(row[count] for row in rows) for count in COUNTS} for name, rows in providers.items()}
    rows = []
    for name in sorted(providers, key=lambda name: -sums[name]["input"]):
        used = [row for row in providers[name] if row["input"] + row["output"]]
        rows += used if len(used) < 2 else [*used, {"provider": f"**{name}**", "model": "**all models**", **sums[name]}]
    text = [MARK, "**Tokens used for this PR**", "", "| Provider | Model | Input | From the cache | Hit rate | Output |", "|---|---|--:|--:|--:|--:|"]
    for row in rows:
        rate = f"{row['cache_read'] / row['input']:.1%}" if row["input"] else ""
        text.append(f"| {row['provider']} | {row['model']} | {row['input']:,} | {row['cache_read']:,} | {rate} | {row['output']:,} |")
    start, end = (entry[name][:16].replace("T", " ") for name in ("from", "until"))
    text += ["", f"What the sessions working on this PR and their sub-agents used between {start} and {end} UTC. "
                 f"The hit rate is the part of the input that came from the cache. Kept in `usage/{entry['pr']}.json`."]
    if missing := ", ".join(f"{name} {counts['incomplete_turns']}" for name, counts in sums.items() if counts["incomplete_turns"]):
        text.append(f"Turns for which the provider did not give all numbers: {missing}. The real use is higher.")
    return "\n".join(text)


def git(*command, input=None):
    return subprocess.run(["git", *command], cwd=ROOT, input=input, capture_output=True, encoding="utf-8", check=True).stdout


def gh(*command):
    done = subprocess.run(["gh", *command], cwd=ROOT, stdout=subprocess.PIPE, encoding="utf-8")
    if done.returncode:
        sys.exit("gh failed")
    return done.stdout


def main():
    sys.stdout.reconfigure(encoding="utf-8")
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("pr", type=int, help="number of the PR")
    parser.add_argument("--thread", default=os.environ.get("T3CODE_THREAD_ID"), help="another T3 Code thread than the one this runs in")
    parser.add_argument("--since", type=moment, help="leave out what the thread did before, such as 2026-12-30T01:30Z")
    now = moment(datetime.now(timezone.utc).isoformat())
    parser.add_argument("--until", type=moment, default=now, help="leave out what the thread did after")
    parser.add_argument("--dry-run", action="store_true", help="only print the comment")
    options = parser.parse_args()
    state = HOME / ".t3/userdata/statev2.sqlite"
    if not options.thread or not state.exists():
        sys.exit("this works only in a session of T3 Code, on the computer where it runs")

    # First, because it fails if there is no such PR.
    comments = json.loads(gh("pr", "view", str(options.pr), "--json", "comments"))["comments"]
    file = ROOT / "usage" / f"{options.pr}.json"
    entry = json.loads(file.read_text(encoding="utf-8")) if file.exists() else {"pr": options.pr, "usage": []}
    db = sqlite3.connect(state.as_uri() + "?mode=ro", uri=True)
    new = add(entry, db, options.thread, options.since, min(options.until, now), records())
    if not entry["usage"]:
        sys.exit("nothing to record: there are no new numbers since the last record of this thread")
    text = table(entry)
    print(text)
    if options.dry_run:
        return
    if new:
        file.write_text(json.dumps(entry, indent=2) + "\n", encoding="utf-8", newline="\n")
    ours = [comment["url"].rsplit("-", 1)[1] for comment in comments if comment["viewerDidAuthor"] and comment["body"].startswith(MARK)]
    if ours:
        gh("api", "-X", "PATCH", f"repos/{{owner}}/{{repo}}/issues/comments/{ours[0]}", "-f", f"body={text}")
    else:
        gh("pr", "comment", str(options.pr), "--body", text)


if __name__ == "__main__":
    main()
