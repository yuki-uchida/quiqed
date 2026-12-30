---
name: model-first
description: How to add a feature to quiqed whose correctness depends on the order of events. First a small model in Blood that searches the design for holes, then the code of both versions, then a proof in AnTT of the few properties that must hold without a bound. Use it before writing code for a new feature, or for a change to a procedure, in which packets, losses, timers or both ends interact, and when asked where a model or a proof is needed.
---

[日本語](SKILL.ja.md)

# Model first, then code, then proof

A hole in the design is cheapest to fix before there is code in two languages. The model checker shows the steps that lead to it, so it comes first. A proof has no bound on the number of steps, but has to be written again when the design changes, so it comes last. What each method shows and does not show is in the [plan](../../../docs/plan.md#roles).

## Does it need a model?

- **Yes**, if what can go wrong depends on an order: packets that are lost, late or repeated, timers, an attacker who sends again, or two ends that must agree. If a file in `blood/model/` already covers the procedure, extend that one.
- **No**, if one function decides it alone, such as reading a frame or computing a range. Write a contract in `rattle/proved/` or a property test in Blood instead.
- **No**, if it is about speed. Use the skill [tune-performance](../tune-performance/SKILL.md).

## Steps

1. **Write down the design.** Say in `docs/` what must always hold, and what must happen in the end. Take both from the RFC, not from code that is already there: a model of the code only repeats its mistakes.
2. **Model it in Blood**, in `blood/model/<name>_tests.blood`. [early_tests.blood](../../../blood/model/early_tests.blood) is a short example.
   - Say at the top what is left out, and whether that could hide a mistake.
   - Keep it small: one or two connections, few packets, and the order of deadlines instead of real times, unless the lengths themselves can be wrong, as in the example.
   - Check that it gets on, not only that nothing bad happens. Many mistakes with timers leave a connection waiting forever.
   - Plant one mistake for each property, and require that the search reports that property, as `caught` in [mtu_tests.blood](../../../blood/model/mtu_tests.blood) does. A property that no mistake breaks shows nothing.
3. **Fix the design until the search finds nothing.** Change the document and the model together. Then add the model, its bounds and every hole that stays on purpose to [docs/verification.md](../../../docs/verification.md#model-checking-and-simulation).
4. **Write the code of both versions.** The [plan](../../../docs/plan.md#roles) says what may be ported and what is written twice from the specifications.
5. **Compare the code with the model.** A model that is right says nothing about the code.
   - Blood: run the steps of the model through the real code in `blood/model/<name>_conform_tests.blood`, and compare the state after each one. [handshake_conform_tests.blood](../../../blood/model/handshake_conform_tests.blood) does it with `try_conform`.
   - Rattle, connection engine: let the new procedure occur in `rattle/engine/trace_connection.rt` and `blood/trace/connection.blood`, or in `trace_peer.rt` and `peer.blood` there. `interop/compare_engines.py` compares the two. Add a mistake in the Blood code to its `MISTAKES`.
   - Rattle, TLS: add questions to `spec/handshake.py`, which both versions answer.
   - Rattle, endpoint: add the same case to `rattle/net_endpoint_check.rt` and `blood/net/endpoint_tests.blood`.
6. **Prove in AnTT only what needs it**: a property whose failure is a security hole or loses data, and for which the bounds of the search are not enough. Often there is none. Put the model into `proof/src/` and list it in `proof/src/Lib.antt`. Compare it with the Rattle code in a `proof/check_<name>.py`, and add that script to `verify.py`, once without and once with `--mutate`.
7. **Say how far it goes.** Add what steps 5 and 6 checked to [docs/verification.md](../../../docs/verification.md). Write "proved" only for a proof in AnTT or a contract in `rattle/proved/`, not for what the model checker searched.

Steps 1 to 3 can be a PR of their own.

## Code that is there already

For a procedure that has code but no model, start at step 1 too, and leave the code closed until the model is written. Where the two differ in step 5, the RFC decides which one is wrong. If the mistake is known from the past, plant it in the model first: a model that does not find it leaves out too much.
