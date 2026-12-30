"""python usage/check.py: usage.py counts a made-up session right, and nothing twice."""
import json
import sqlite3
import tempfile
from pathlib import Path

import usage

T = "2026-01-01T00:{:02}:00.000Z".format


def write(home, name, *entries):
    file = home / name
    file.parent.mkdir(parents=True, exist_ok=True)
    file.write_text("".join(json.dumps(entry) + "\n" for entry in entries), encoding="utf-8")


def claude(minute, request, model, new, read, written, output):
    return {"type": "assistant", "timestamp": T(minute), "message": {"id": request, "model": model, "usage": {
        "input_tokens": new, "cache_read_input_tokens": read, "cache_creation_input_tokens": written, "output_tokens": output,
        "output_tokens_details": {"thinking_tokens": 1}}}}


def codex(minute, total, new, read, output):
    return {"type": "event_msg", "timestamp": T(minute), "payload": {"type": "token_count", "info": {
        "total_token_usage": {"total_tokens": total},
        "last_token_usage": {"input_tokens": new + read, "cached_input_tokens": read, "output_tokens": output, "reasoning_output_tokens": 2}}}}


def turn(status, numbers=None, state="complete"):
    return {"status": status, "startedAt": T(1), "turnTokenUsage": numbers and {
        **dict(zip(("inputTokens", "cachedInputTokens", "cacheCreationTokens", "outputTokens", "reasoningTokens"), numbers)),
        "models": ["opendesign/seek"], "usageStatus": state}}


def database():
    """main (Claude) started a Codex and an OpenCode thread, and a sub-agent inside Claude Code."""
    db = sqlite3.connect(":memory:")
    db.executescript("""
        create table orchestration_v2_projection_provider_threads (provider_thread_id, thread_id, driver, provider_instance_id, payload_json);
        create table orchestration_v2_projection_provider_turns (provider_thread_id, completed_at, payload_json);
        create table orchestration_v2_projection_subagents (thread_id, child_thread_id);""")
    for thread, driver in (("main", "claudeAgent"), ("helper", "codex"), ("other", "opencode")):
        db.execute("insert into orchestration_v2_projection_provider_threads values (?, ?, ?, ?, ?)",
                   ("p-" + thread, thread, driver, driver, json.dumps({"nativeThreadRef": {"nativeId": "n-" + thread}})))
    # T3 Code also counts the turns of Claude Code. They must not come on top of its own files.
    for thread, finished, payload in (("main", T(5), turn("completed", (999, 0, 0, 999, 0))), ("other", T(4), turn("completed", (50, 40, 0, 5, 1))),
                                      ("other", T(6), turn("failed", (10, 0, 0, 1, 0), "partial")), ("other", None, turn("running"))):
        db.execute("insert into orchestration_v2_projection_provider_turns values (?, ?, ?)", ("p-" + thread, finished, json.dumps(payload)))
    for child in ("inside", "helper", "other"):
        db.execute("insert into orchestration_v2_projection_subagents values ('main', ?)", (child,))
    return db


def rows(entry):
    return {row["model"]: tuple(row[name] for name in usage.COUNTS) for row in entry["usage"]}


def main():
    with tempfile.TemporaryDirectory() as folder:
        home = usage.HOME = Path(folder)
        write(home, ".claude/projects/x/n-main.jsonl", {"type": "user"}, claude(1, "a", "opus", 1, 0, 10, 3), claude(2, "a", "opus", 1, 0, 10, 7),
              claude(5, "b", "opus", 1, 10, 5, 2), claude(8, "c", "opus", 2, 15, 0, 4))
        write(home, ".claude/projects/x/n-main/subagents/agent-1.jsonl", claude(3, "d", "haiku", 4, 0, 0, 1))
        write(home, ".codex/sessions/2026/01/01/rollout-n-helper.jsonl", {"type": "turn_context", "payload": {"model": "astra"}},
              codex(2, 100, 10, 90, 5), codex(3, 100, 10, 90, 5), codex(7, 220, 20, 100, 6))
        db = database()

        first = {"pr": 1, "usage": []}
        assert usage.add(first, db, "main", None, T(6), {})
        assert rows(first) == {"astra": (100, 90, 0, 5, 2, 0), "seek": (60, 40, 0, 6, 1, 1), "opus": (27, 10, 15, 9, 2, 0),
                               "haiku": (4, 0, 0, 1, 1, 0)}, rows(first)
        assert (first["from"], first["until"], first["sessions"]) == (T(1), T(6), {"main": [[T(1), T(6)]]}), first

        # The next PR of the same session gets only what came after, and so does a second record of the same PR.
        recorded = json.loads(json.dumps(first["sessions"]))
        second = {"pr": 2, "usage": []}
        assert usage.add(second, db, "main", None, T(9), recorded)
        assert rows(second) == {"astra": (120, 100, 0, 6, 2, 0), "opus": (17, 15, 0, 4, 1, 0)}, rows(second)
        assert usage.add(first, db, "main", None, T(9), recorded)
        assert rows(first)["astra"] == (220, 190, 0, 11, 4, 0) and first["from"] == T(1) and first["until"] == T(9), first
        assert not usage.add(first, db, "main", None, T(9), first["sessions"])

        # One line of request "a" was written before this record and one after it. It belongs to the record before.
        third = {"pr": 3, "usage": []}
        assert usage.add(third, db, "main", None, T(9), {"main": [[T(0), T(1)]]})
        assert rows(third)["opus"] == (33, 25, 5, 6, 2, 0), rows(third)

        # Work from before the last record can still be added, but only what no record holds.
        assert usage.add({"pr": 4, "usage": []}, db, "main", T(0), T(5), {"main": [[T(6), T(9)]]})
        assert not usage.add({"pr": 4, "usage": []}, db, "main", T(0), T(5), {"main": [[T(1), T(9)]]})
        # A sub-agent that records a PR of its own is not counted twice, whether it or the session that started it is first.
        fifth = {"pr": 5, "usage": []}
        assert usage.add(fifth, db, "main", None, T(9), {"helper": [[T(1), T(9)]]})
        assert "astra" not in rows(fifth) and "seek" in rows(fifth)
        sixth = {"pr": 6, "usage": []}
        assert usage.add(sixth, db, "helper", None, T(9), recorded)
        assert rows(sixth) == {"astra": (120, 100, 0, 6, 2, 0)}, rows(sixth)
        sixth = {"pr": 6, "usage": []}
        assert usage.add(sixth, db, "helper", None, T(9), {"main": [[T(4), T(6)]]})
        assert rows(sixth) == {"astra": (220, 190, 0, 11, 4, 0)}, rows(sixth)

        assert "| **claude** | **all models** | 48 | 25 | 52.1% | 14 |" in usage.table(first), usage.table(first)
        assert "| opendesign | seek | 60 | 40 | 66.7% | 6 |" in usage.table(first) and "all numbers: opendesign 1." in usage.table(first)
        assert usage.table(first).count("**all models**") == 1
    assert usage.served_by("opencode", "opencode", "fireworks/a/b") == ("fireworks", "a/b")
    assert usage.served_by("opencode", "opencode", "unknown") == ("opencode", "unknown")
    assert usage.served_by("acpRegistry", "harness", "unknown") == ("harness", "unknown")
    assert usage.moment("2026-01-01T09:01+09:00") == usage.moment("2026-01-01T00:01Z") == T(1)
    print("usage.py counts the made-up session right")


if __name__ == "__main__":
    main()
