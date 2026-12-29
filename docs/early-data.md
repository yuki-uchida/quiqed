# Design of 0-RTT

[日本語](early-data.ja.md)

A client sends data from its first packet on to a server that it was connected to before, without waiting for the handshake (RFC 9001 4.6, RFC 8446 2.3, 4.2.10, 8). This builds on [session resumption](tls.md#session-resumption). Rattle and Blood both have it, with the same behavior.

This document was settled first, and the two versions were written from it separately.

## The dangers, and what is taken on

0-RTT data has two weaknesses that other data does not have.

- **Replay.** Someone who watched on the way can send the same packets to the server again. RFC 8446 8 requires that a single server takes the same data at most once.
- **No forward secrecy.** If the ticket key leaks, past 0-RTT data can be read too.

So neither side uses it without choosing it explicitly. The library makes sure that a server does not take the same `ClientHello` twice. A client may still send the data again as ordinary data, so it is up to the application to send nothing in 0-RTT that does harm when it arrives twice.

## Usage

```rust
// Client
ClientConfig { early: true, session: Some((session, age)), .. }
let handle = endpoint.connect(..);          // Streams can be opened and written at once, without waiting for Event::Connected
Event::EarlyRefused                         // The server refused. All streams that were opened are gone. Start again from the beginning

// Server
Tickets { key, now, early: Some(start) }    // No 0-RTT is taken with tickets made before start (milliseconds since 1970)
Event::Early                                // Data starts to arrive, before Connected
conn.replayable(id)                         // This stream arrived in 0-RTT. It may be a replay
```

- A `Session` has `early: Some(EarlySession { alpn, params })` only if the server allowed 0-RTT. `alpn` is what the earlier connection settled on, and `params` are the "remembered parameters" that the next section defines.
- Make `Tickets::now` from a clock that is never set back (the time at the start plus how long the program has run since). If the clock goes back, a `ClientHello` that was taken some time ago looks new again.
- Set `Tickets::early` to the time at which the `Endpoint` was made. Only the `Endpoint` has the record of what was taken, so for tickets given out before then nobody knows whether they were used in the previous run. If several servers share the same `key`, set it to `None`.

## Remembered parameters

RFC 9000 7.4.1, RFC 9221 3 and RFC 10069 2.1 define them. `early::remembered(encoded)` makes them: the parameters of the server with the following set back to 0 or to "none", written by `params::encode`.

`original_destination_connection_id`, `stateless_reset_token`, `ack_delay_exponent` (its default), `max_ack_delay` (its default), `initial_source_connection_id`, `retry_source_connection_id`, `preferred_address`, `initial_max_path_id`.

Nothing is made from parameters that cannot be read. A server that cannot read its own parameters does not allow 0-RTT. A client that cannot read the peer's parameters sets `Session::early` to `None`.

`params::decode` drops unknown parameters. Multipath is not remembered, so 0-RTT packets are always on path 0, and no path ID goes into their nonce.

## TLS

**Tickets.** A server that allows 0-RTT adds `early_data` (`0xffffffff`) to `NewSessionTicket`, and 32 bytes to the end of the content of the ticket.

```text
terms   = SHA-256( length of ALPN (1) || ALPN || remembered parameters )
content = the present form || terms (only when 0-RTT is allowed)
```

The length of the content tells whether there are terms. The suite fixes the length of the PSK, so there is no ambiguity. The version of the form stays 1.

**Client**

- It offers 0-RTT only when all of the following hold. If one does not, it offers the resumption alone.
  - `early` is true, the `Session` can be offered, and there is a `Session::early`.
  - Among the cipher suites it lists is `Session::suite` itself (the same hash is not enough).
  - Among the ALPN protocols it lists is `EarlySession::alpn`.
- It puts an empty `early_data` (42) into the `ClientHello`, right before `pre_shared_key`.
- The keys are made from `Derive-Secret(early secret, "c e traffic", ClientHello)`, for the AEAD of `Session::suite`. `ClientHello` is all of it, including the binder.
- A `HelloRetryRequest` counts as a refusal. The client drops the keys and leaves `early_data` out of the second `ClientHello`.
- For `early_data` in `EncryptedExtensions`: `unsupported_extension` if it was not offered (or after a `HelloRetryRequest`), `decode_error` if it is not empty, and `illegal_parameter` if the connection is not resumed or the chosen suite or ALPN differs from the `Session`.
- Without `early_data` there, it was refused. The resumption goes on as it is.
- It does not send `EndOfEarlyData` (RFC 9001 8.3).

**Server**

- It may take 0-RTT only when all of the following hold. If one does not, it leaves `early_data` out of `EncryptedExtensions` and only resumes.
  - There is a `Tickets::early`, and the ticket was made at that time or later.
  - The `ClientHello` has `early_data`, and no `HelloRetryRequest` was sent (after one, it stays `None` even when the second `ClientHello` comes).
  - The first ticket is the one that was resumed, its binder is right, and the suite of the ticket is the suite that was chosen.
  - The terms in the ticket equal the terms made from the present ALPN and parameters. 0-RTT is refused not only when a limit was lowered but also when one was raised. This costs one ordinary resumption, and a single comparison is enough in return.
  - The age that the peer says the ticket has (`obfuscated_ticket_age - age_add`, modulo 2^32) is within 10 seconds of the age measured here (RFC 8446 8.3).
- When they hold, it stops before it makes the `ServerHello`, and becomes `Early::Asked(id)`. `id` is the first 32 bytes of the binder that was checked. A call of `decide_early(first)` takes the 0-RTT if `first` is true and refuses it if not, and makes the rest.
- An `early_data` that is not empty in the first `ClientHello` is `decode_error`. An `early_data` in the second `ClientHello` is `illegal_parameter` (4.1.2).

## The Crypto trait

```rust
pub enum Level { Initial, ZeroRtt, Handshake, OneRtt }  // ZeroRtt: the client only seals, the server only opens

pub enum Early {
    None,              // Not offered
    Offered,           // Client: waits for the answer
    Asked([u8; 32]),   // Server: asks whether this came before. Does not go on until decide_early
    Accepted,
    Refused,
}

fn early(&self) -> Early;
fn decide_early(&mut self, first: bool) -> Result<(), u64>; // Fails as read does. Does nothing unless Asked
fn early_params(&self) -> Option<Vec<u8>>;              // Client: EarlySession::params
```

An implementation without 0-RTT returns `None`, does nothing, and returns `None`.

## The connection

**Client**

- If it is `Offered` when the connection is made, `early_params` go into `remembered` and are used for the limits of streams and the size of DATAGRAMs. If they cannot be read, this is treated as `None`. `peer_params` stay empty until the handshake is complete, as before.
- Packets of path 0 are sent as `ZeroRtt` while it is `Offered`. They have type 1 of the long header, and connection IDs chosen as for `Initial`. They hold only `PADDING`, `PING`, frames of streams and flow control, and `DATAGRAM`, and no `ACK` (RFC 9000 12.5, 17.2.3).
- They are sent only after all of the `ClientHello` has been sent once. Before that the server could not make the keys and would drop them.
- 0-RTT packets do not count towards the number of packets before a key update (`key_update_after`).
- The PTO does not run until the handshake is confirmed, the same as for 1-RTT now (RFC 9002 6.2.1).
- After a Retry, the 0-RTT data that was sent is sent again with new packet numbers, as for `Initial` (RFC 9000 17.2.3).
- When the handshake is complete, the `ZeroRtt` keys are dropped, and `Early` decides what follows.
  - `Accepted`: the new parameters are used. The limits of streams are raised, also for those that are open. If any of the seven of 7.4.1 or `max_datagram_frame_size` is smaller than the remembered one, the connection closes with `PROTOCOL_VIOLATION`.
  - `Refused`: the 0-RTT packets that were sent are taken out of congestion control, `Streams` is made anew, waiting DATAGRAMs are dropped, events of streams and DATAGRAMs that have not been read yet are dropped too, and `Event::EarlyRefused` is given before `Event::Connected`. Packet numbers do not go back.
- After a refusal by `HelloRetryRequest`, too, `Streams` is made anew only when the handshake is complete. No 0-RTT is sent until then. This way the application is told in one place only.
- An ACK, after a refusal, for a number that was sent as 0-RTT is `PROTOCOL_VIOLATION` (RFC 9001 4.6.2). The next packet number at the time of the refusal is remembered, and an ACK that contains a smaller number is refused.

**Server**

- `receive` stops at the point where it becomes `Asked` and keeps the rest of the same datagram. `answer_early(now, first)` calls `decide_early` and processes the rest. If more than 5 seconds have passed since the connection was made (exactly 5 seconds is still in time), it refuses even when `first` is true. If there is no answer by the next `receive` or `transmit`, that counts as `answer_early(now, false)`, so that a forgotten answer does not block the connection.
- Once it is `Accepted`, the peer's parameters are used at once and `Event::Early` is given. The binder protects the whole `ClientHello`, so they have not been altered.
- While it is `Accepted`, it sends in 1-RTT even before the handshake is complete. Otherwise the first answer would come in the second round trip, as in an ordinary connection, and 0-RTT would be pointless. The limit of three times the received bytes, until the address is validated, still applies.
- `ZeroRtt` packets can be opened only from `Accepted` until the handshake is complete. Before and after that there is no key, so any that arrive are dropped. The client sends the data again in 1-RTT.
- Frames that may not be in a `ZeroRtt` packet (`ACK`, `CRYPTO`, `HANDSHAKE_DONE`, `NEW_TOKEN`, `PATH_RESPONSE`, `RETIRE_CONNECTION_ID`, the multipath frames) are `PROTOCOL_VIOLATION`.
- All streams that the client opened before the handshake was complete count as 0-RTT. Their number is remembered for each direction, and `replayable(id)` answers from it. DATAGRAMs have no mark. Treat all that had arrived by the time `Event::Connected` is taken out as possible copies.

## The endpoint

The `Endpoint` remembers each `id` it took in `Seen`, and calls `answer_early` whenever a connection becomes `Asked`. The application does nothing.

```rust
pub struct Seen { .. }
impl Seen {
    pub fn first(&mut self, id: &[u8; 32], now: u64) -> bool;   // If it is new, remembers it and returns true
}
```

- Each is remembered for 26 seconds. The age of the ticket is checked against `Tickets::now` from when the connection was made, so the same `ClientHello` passes only on connections made within a window of 20 seconds. It takes at most 5 more seconds to arrive in whole, so it can be taken only within a window of 25 seconds, and during all of that a copy is certain to be refused.
- So read `Tickets::now` right before `accept`. If it is read earlier and `accept` comes late, the window grows by that much, and the same data may be taken twice. The endpoint cannot see `Tickets::now`, so this is up to the application.
- Without the limit of 5 seconds (`answer_early` above) this does not hold. An attacker could send only the first half of a `ClientHello` ahead, pass the check of the age, and send the rest after the record of the ClientHello is gone. The same data would then be delivered again.
- The first byte of `id` divides them into 256 parts, with at most 512 in each. A full part forgets nothing and returns false. That only refuses 0-RTT, and the connection still works.

## How it is checked

| What | Where |
|---|---|
| That `Seen` does not return true twice for the same `id` within 26 seconds, and does not exceed the limit of a part. That, together with the check of the age and the limit of 5 seconds, the same `ClientHello` is not taken twice | The proofs of Rattle (`rattle/proved/src/seen.rt`, the combined claim is `taken_twice` in `claims.rt`) |
| That with real TLS the same `ClientHello` is taken only once, however it is split, delayed and repeated | `rattle/tls_handshake_check.rt`, `blood/simulation/tls_tests.blood` |
| That with any combination of acceptance, refusal, `HelloRetryRequest`, Retry, loss, reordering and replay no data is missing or delivered twice, and the connection always settles | Model checking and simulation in Blood |
| The keys of 0-RTT | The values of RFC 8448 4 (`spec/tls.py`) |
| Combinations of extensions, and the boundaries of the conditions for taking 0-RTT | `spec/handshake.py` (the same questions to both versions) |
| That the connection behaves the same in both versions | `interop/compare_engines.py` |
| Real programs with each other | `0-RTT` in `interop/run.py`. In both directions with Quinn and noq, also with a server that refuses |
| That a server does not deliver a stream twice when the same sequence of datagrams is sent again | `rattle/net_endpoint_check.rt`, `blood/net/endpoint_tests.blood` |
