# To do: medium

[日本語](medium.ja.md)

## The client goes on probing after the server acknowledged a Handshake packet

- Kind: bug (reproduced)
- Where: `pto_deadline` in `rattle/engine/connection_send.rt` and the same place in `blood/engine/connection_send.blood`
- What happens: While the handshake is not complete, the client sets its PTO even if nothing of it waits for an answer and the server has already acknowledged one of its Handshake packets. RFC 9002 appendix A.8 stops the timer then. The client sends a PING about every 60 ms. A picoquic server (`216d1e5`) whose Handshake data was lost twice then only acknowledges them, and the connection never starts. With 3% loss, 12 of 180 attempts with Rattle and 33 of 180 with Blood failed ([multipath.md](../multipath.md#what-failed)).
- Next step: Extend the model in `blood/model/handshake_tests.blood` by this rule first, as the skill `model-first` asks. Then return no deadline once `largest_acked` of the Handshake space is set. A trial build with that lowered the failures to 2 and 0. Repeat the cases with losses of `interop/run.py` with the picoquic server.
- Recorded: 2027-01-02
