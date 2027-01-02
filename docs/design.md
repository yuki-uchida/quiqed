# Design of the connection engine

[日本語](design.ja.md)

The structure of `rattle/engine/` and `blood/engine/`, and what they do where the specifications leave the choice to the implementation. The overall plan is in [plan.md](plan.md), TLS in [tls.md](tls.md), and the way to UDP in [endpoint.md](endpoint.md).

## Structure

```text
connection.rt    the state of a connection, its configuration, opening and closing paths, events
connection_send.rt     packet assembly, timers, closing
connection_receive.rt  receiving packets, handling frames
acks.rt          received packet numbers and when to send an ACK (per packet number space)
cids.rt          issuing and replacing connection IDs (per path)
streams.rt       the set of streams, their IDs, flow control
buffers.rt       keeping and resending sent data, reordering received data
recovery.rt      RTT, loss detection, congestion control
recovery/        The algorithms of the congestion control, delivery rate
ecn.rt           whether the packets of a path are marked with ECN
mtu.rt           the search for the size of datagrams that a path carries
params.rt        transport parameters
path_frames.rt   the frames of MPQUIC (RFC 10069)
encode.rt        writing the frames of QUIC v1
ranges.rt        sets of ranges of packet numbers
crypto.rt        the boundary to TLS (a trait)
early.rt         what 0-RTT takes over from an earlier connection
retry.rt         Retry packets and their tokens
seen.rt          the record of ClientHellos that brought early data
packet / frames / stream / core    the reading and writing that existed before
```

The engine has no I/O and no clock. Only `Connection` in `connection.rt` holds the state of a connection. The caller passes in received data, the current time and random numbers, and gets the data to send and the next time. The boundary to TLS is a trait (`crypto.rt`), so another TLS can be connected as well as our own.

## Common rules

- Times and durations are microseconds in a `u64`. The caller chooses the origin.
- Ranges are `[start, end)`. Sets of packet numbers are a `RangeSet`, a sorted list. The acknowledged and lost offsets of a send buffer are in a map instead, because there can be very many and each one goes in and out on its own.
- No value from the peer causes a panic. An allocation in proportion to a length is made only after the length has been checked against a limit.
- The source stays within what both Rattle's `#![dialect(Rust)]` and rustc compile. It uses no external crates, no `unsafe` and no async code.
- Checks are in `<module>_check.rt` and print `<module> ok` at the end.

## Signatures between the modules

```rust
// ranges.rt (implemented)
impl RangeSet { new, is_empty, len, get, first, last, contains, insert, remove, keep_highest }

// buffers.rt
pub struct Chunk { pub offset: u64, pub len: usize, pub fin: bool }
impl SendBuffer {
    pub fn new() -> Self;
    pub fn write(&mut self, data: &[u8]);
    pub fn finish(&mut self);
    pub fn poll(&mut self, max: usize, limit: u64) -> Option<Chunk>; // resends first, new data only below limit
    pub fn copy(&self, offset: u64, out: &mut [u8]);
    pub fn acked(&mut self, chunk: &Chunk);
    pub fn lost(&mut self, chunk: &Chunk);
    pub fn pending(&self, limit: u64) -> bool;
    pub fn end(&self) -> u64;       // end of what was written
    pub fn sent(&self) -> u64;      // end of what was sent at least once
    pub fn buffered(&self) -> usize; // bytes kept because they are not acknowledged
    pub fn done(&self) -> bool;     // all acknowledged, including the FIN
}
impl RecvBuffer {
    pub fn new() -> Self;
    pub fn insert(&mut self, offset: u64, data: &[u8], fin: bool) -> Result<u64, StreamError>; // growth of the highest offset
    pub fn reset(&mut self, final_size: u64) -> Result<u64, StreamError>;
    pub fn read(&mut self, out: &mut [u8]) -> usize;
    pub fn trim(&mut self, room: usize); // gives back empty room beyond this
    pub fn discard(&mut self);      // frees what nobody will read
    pub fn allocated(&self) -> usize; // bytes of memory held
    pub fn readable(&self) -> usize;
    pub fn offset(&self) -> u64;    // read up to here
    pub fn highest(&self) -> u64;
    pub fn finished(&self) -> bool; // all read, including the FIN
}

// recovery.rt
impl Rtt { new(initial), update(latest, ack_delay), restart(latest, ack_delay), pto(max_ack_delay) -> u64 }
pub enum Algorithm { NewReno, Cubic, Scream, Bbr1, Bbr2, Bbr3 }  // ALL, name(), from_name(name)
impl Congestion { new(algorithm, mtu), resize(mtu), on_sent(bytes, now) -> Stamp, on_acked, on_ack(now, rtt), on_lost(packet, now), on_congestion(sent_at, now), on_persistent, forget, idle, slow_start() -> bool, limit() -> u64, available() -> u64, pace(rtt) -> u64 }
impl Pacer { new(mtu), resize(mtu), on_sent, credit(now, pace, rtt) -> u64, ready_at(pace, rtt) -> u64 }
pub struct Sent<T> { pub pn: u64, pub time: u64, pub bytes: u64, pub eliciting: bool, pub stamp: Stamp, pub payload: T }
impl SentPackets<T> {
    pub fn new(packet_threshold: u64) -> Self;
    pub fn next_pn(&self) -> Option<u64>;
    pub fn record(&mut self, packet: Sent<T>);
    pub fn omit_due(&self) -> bool;
    pub fn omit(&mut self, random: u64);            // leaves the next number unused and chooses another one
    pub fn ack(&mut self, ranges: &RangeSet) -> Result<Vec<Sent<T>>, Unsent>; // an ACK of a number left unused is refused
    pub fn detect_lost(&mut self, now: u64, rtt: &Rtt) -> Vec<Sent<T>>;
    pub fn loss_time(&self) -> Option<u64>;
    pub fn take_all(&mut self) -> Vec<Sent<T>>;
}

// acks.rt: the receiving side of one packet number space
impl Received {
    pub fn new(at_once: bool) -> Self;              // Initial and Handshake are always answered at once
    pub fn is_new(&self, pn: u64) -> bool;
    pub fn largest(&self) -> Option<u64>;
    pub fn record(&mut self, pn: u64, eliciting: bool, now: u64, max_ack_delay: u64);
    pub fn pending(&self) -> bool;                  // an ACK goes along if there is something else to send
    pub fn deadline(&self) -> Option<u64>;          // an ACK is sent by this time
    pub fn write(&mut self, out: &mut Vec<u8>, limit: usize, path: Option<u32>, now: u64, exponent: u64) -> Option<u64>;
    pub fn confirmed(&mut self, largest: u64);      // the peer has an ACK that covers up to largest
}

// cids.rt: the connection IDs of one path
impl LocalIds {                                     // IDs given to the peer
    pub fn new(first: Option<Vec<u8>>) -> Self;
    pub fn set_limit(&mut self, limit: u64);
    pub fn next(&self) -> u64;                      // the sequence number of the ID that is issued next
    pub fn missing(&self) -> u64;                   // how many more can be issued
    pub fn unsent(&self) -> bool;
    pub fn issue(&mut self, id: Vec<u8>, token: [u8; 16]);
    pub fn write(&mut self, out: &mut Vec<u8>, limit: usize, path: Option<u32>) -> Option<u64>;
    pub fn lost(&mut self, sequence: u64);
    pub fn retire(&mut self, sequence: u64, used: &[u8]) -> Result<Option<Vec<u8>>, u64>;
}
impl RemoteIds {                                    // IDs received from the peer
    pub fn new(first: Option<Vec<u8>>, limit: u64) -> Self;
    pub fn replace_first(&mut self, id: Vec<u8>, token: Option<[u8; 16]>);
    pub fn add(&mut self, sequence: u64, retire_prior_to: u64, id: &[u8], token: &[u8]) -> Result<(), u64>;
    pub fn current(&self) -> Option<&[u8]>;
    pub fn switch(&mut self, keep: bool) -> bool;   // changes to another ID and retires the current one, or keeps it for the address before
    pub fn before(&self) -> Option<&[u8]>;          // the one that was kept, otherwise the current one
    pub fn release(&mut self);                      // retires the one that was kept
    pub fn is_reset(&self, token: &[u8]) -> bool;
    pub fn tokens(&self, out: &mut Vec<[u8; 16]>); // adds those that is_reset knows
    pub fn retiring(&self) -> bool;                 // the peer still has to be told of retired IDs
    pub fn write_retire(&mut self, out: &mut Vec<u8>, limit: usize, path: Option<u32>) -> Option<u64>;
    pub fn lost_retire(&mut self, sequence: u64);
}

// crypto.rt (implemented): the boundary to TLS. Level, Side, Opened, the trait Crypto

// streams.rt
pub enum Dir { Bi, Uni }
pub enum StreamEvent { Opened(Dir), Available(Dir), Readable(u64), Writable(u64), Stopped { id: u64, code: u64 }, Finished(u64) }
impl Streams {
    pub fn new(side: Side, local: &Params, send_window: u64) -> Self;
    pub fn set_peer(&mut self, peer: &Params);
    // For the application
    pub fn open(&mut self, dir: Dir) -> Option<u64>;
    pub fn accept(&mut self, dir: Dir) -> Option<u64>;
    pub fn write(&mut self, id: u64, data: &[u8]) -> Result<usize, WriteError>;
    pub fn finish(&mut self, id: u64) -> Result<(), WriteError>;
    pub fn reset(&mut self, id: u64, code: u64) -> Result<(), WriteError>;
    pub fn set_priority(&mut self, id: u64, priority: i32) -> Result<(), WriteError>;
    pub fn read(&mut self, id: u64, out: &mut [u8]) -> Result<Read, ReadError>;
    pub fn stop(&mut self, id: u64, code: u64) -> Result<(), ReadError>;
    pub fn readable(&self, id: u64) -> usize;           // bytes that can be read now
    pub fn allocated(&self) -> usize;                   // bytes of memory that received data holds
    pub fn stop_code(&self, id: u64) -> Option<u64>;    // the reason in the STOP_SENDING of the peer
    pub fn event(&mut self) -> Option<StreamEvent>;
    // For the packets
    pub fn on_frame(&mut self, frame: &Frame<'_>) -> Result<bool, u64>; // Err is a transport error code
    pub fn pending(&self) -> bool;
    pub fn fill(&mut self, out: &mut Vec<u8>, limit: usize, sent: &mut Vec<StreamRecord>);
    pub fn acked(&mut self, record: &StreamRecord);
    pub fn lost(&mut self, record: &StreamRecord);
}

// connection.rt
pub enum Event { Early, EarlyRefused, Connected, Closed(Reason), Drained, Stream(StreamEvent), DatagramReceived, DatagramsUnblocked,
                 CidIssued(Vec<u8>), CidRetired(Vec<u8>), PathAvailable, PathOpened(u32), PathClosed { path: u32, code: u64 } }
pub enum Reason { Local(Close), Peer(Close), TimedOut, Reset, VersionMismatch }  // Closed comes once, when the end is certain; Drained once, when the state may be dropped
impl<C: Crypto> Connection<C> {
    pub fn client(config: Config, crypto: C, ids: Ids, route: u32, now: u64) -> Self;
    pub fn server(config: Config, crypto: C, ids: Ids, route: u32, now: u64) -> Self;
    pub fn receive(&mut self, now: u64, route: u32, datagram: &mut [u8]);
    pub fn transmit(&mut self, now: u64, out: &mut Vec<u8>) -> Option<u32>; // one datagram and the route it goes to
    pub fn timeout(&self) -> Option<u64>;
    pub fn on_timeout(&mut self, now: u64);
    pub fn event(&mut self) -> Option<Event>;
    pub fn streams(&mut self) -> &mut Streams;
    // When the send queue is full, true drops the oldest first and false returns Err(Full).
    // Each datagram takes 64 bytes more than it holds of `datagram_buffer`
    pub fn send_datagram(&mut self, data: Vec<u8>, drop_oldest: bool) -> Result<(), DatagramError>;
    pub fn receive_datagram(&mut self) -> Option<Vec<u8>>;
    pub fn max_datagram(&self) -> Option<usize>;
    pub fn close(&mut self, now: u64, code: u64, reason: &[u8]);
    pub fn open_path(&mut self, now: u64, route: u32) -> Result<u32, PathError>;
    pub fn abandon_path(&mut self, now: u64, path: u32, code: u64) -> Result<(), PathError>;
    pub fn set_path_status(&mut self, path: u32, backup: bool) -> Result<(), PathError>;
    pub fn paths(&self) -> Vec<PathStats>;
    pub fn uses_route(&self, route: u32) -> bool;   // if false, the number may be used again for another address
    pub fn stats(&self) -> Stats;
}
```

A lost control frame does not come back as the frame itself. It puts back the state "the latest value has to be sent again". So old limits and cancelled states are never resent. `StreamRecord` and the records of the connection only say which state was sent.

## Paths

A path is identified by `PathId: u32`. The 4-tuple is passed as `Route: u32`, a number that the caller assigns. Each path has its own packet numbers, received packet numbers, `SentPackets`, `Rtt`, `Congestion` and connection IDs. Streams and DATAGRAM frames belong to no path. Lost stream data goes back to the `SendBuffer` and is resent on any path with room. The same happens when a path is closed.

The implementation started from draft-21, which became [RFC 10069](https://www.rfc-editor.org/rfc/rfc10069.html) with no change to numbers, formats or rules. Where the specification leaves the choice to the implementation, these are the rules.

| Item | Rule |
|---|---|
| Negotiation | `Config.max_paths` is the number of paths in use at once. Only when it is 2 or more is `initial_max_path_id = max_paths` sent, which allows one path ID more than the number in use (the spare). Multipath is used only when both sides send it and the connection IDs of both are not empty. `MAX_PATH_ID` goes up by one each time a path has been put away, so there are never more than `max_paths + 1` paths, counting those that are being put away |
| Paths at once | The client has at most as many paths that are not closed as the smaller of its own `max_paths` and the first limit of the peer (2 if that is less than 2). `open_path` beyond that gives `Unavailable`. A path that has begun to close does not count, so the next one can be opened with the spare ID right after a close. The limit of the peer counts too, so that the spare of the peer is left. With another implementation that allows only two IDs, both are used. When the client is another implementation that uses the spare as a path, the server accepts it. An application that was refused learns from `PathAvailable` that it can try again. The event comes when either side has closed a path and made room, and when a new path ID is ready on both sides (`PathClosed` is too late, as it comes when the state is dropped) |
| Connection IDs | Path 0 gets as many as the `active_connection_id_limit` of the peer allows, at most 4. Every other path ID up to the limit of both sides gets 2, given ahead with `PATH_NEW_CONNECTION_ID`. The client gets `PathAvailable` when both sides have given connection IDs for an unused path ID |
| Opening | Only the client can call `open_path`. It sends a `PATH_CHALLENGE`, padded to 1200 bytes, on the new path, and no data until the answer comes. When the server receives an authentic packet for an unused path ID, it creates the path and validates it too. Path IDs need not be opened in order. A path ID that was closed is never used again. The anti-amplification limit of 3 times is counted per path. The `PATH_CHALLENGE` is sent again every PTO until it is answered (RFC 9000 13.3). Each one carries 8 new random bytes. The answer to any of the last 8 counts, because on a link whose round trip is longer than the PTO the answer to an earlier one comes late. If no answer comes within 3 PTOs (the PTO here is the larger of the longest among the open paths and the initial one of a new path, RFC 9000 8.2.4), the client closes the path with `PATH_UNSTABLE_OR_POOR`. If no other path answers, it goes on sending and does not close. This link may be the first to work again, and there may be no path ID left for another path. The idle timeout limits how long this goes on |
| Acknowledgements | Once multipath is negotiated, path 0 uses `PATH_ACK` too. ACKs go back on the path on which the packets came. This keeps the RTT stable, without the slowness of another path in it. The ACK of a suspect path is sent on another path as well. When a path is dead in one direction only, the ACK gets through only on another path. When both links were dead and one is back, it gets through only on the one that is back. The ACK of a closed path goes on another path |
| Scheduling | Among the validated paths with room in the congestion window, the one with the lowest RTT is used. A path that either side has marked `BACKUP` is used only when no other path can be. Frames about the whole connection or about other paths go into the packet before streams, so that a long transfer does not hold them up. Stream data and DATAGRAM frames go on a slow path only when more is waiting than the faster paths can deliver before it. The bytes that wait to be sent for the first time or again (at least a whole send window while a writer waits for room) have to reach the sum of what each faster path can send in the time by which its RTT is shorter (window × difference ÷ RTT). For an algorithm that sets its own rate, what it sends in a round trip takes the place of the window if that is less. A path that cannot carry data, one whose PTO has expired without an answer, and one whose size is too small for the first DATAGRAM waiting do not count as faster paths. If a path that is too small counted, neither path would send, and the DATAGRAM would stay in the queue |
| Taking over | This applies when no stream data and no DATAGRAM waits to be sent. The fastest path is the one with the lowest RTT among those that can carry data and whose PTO has not expired. If two are equal, it is the one that can send first, and a path with a full congestion window comes last. It takes the content of packets that wait for an answer on paths with a larger RTT, if a copy sent now should be answered sooner, and sends it again, oldest first on each path. Only packets that carry stream data or frames about streams (`RESET_STREAM`, `STOP_SENDING`, limits of flow control) and still have something that would be resent on loss are eligible. Data of a reset stream and data already acknowledged through another copy do not count and are no reason to wake up. The path takes only as much as its congestion window and pacing let it send now. Packing again can change the length of the headers and leave a few bytes over, which become ordinary waiting data. While pacing holds the path back it takes nothing. It wakes when it can send and decides with the estimates of that moment. Data that was taken over can go on any path. If it were taken during the wait, a slow path with a similar round trip would send it again at once, the fast path would take it again, and so on. Until it is taken it is ordinary data of the slow path and can be resent on any path when it is lost. While the congestion window of the fastest path is full, the next fastest does not take over either, because the scheduling rule above does not send what is left to the faster path. The cost is that taking over waits for the PTO of the fastest path when that path goes silent with a full window. The record of the original packet is kept, so a late ACK is valid, and a loss does not send the data a third time. The congestion window of the slow path is not reduced. The estimate at the time of sending is sometimes wrong (the RTT of an unused path, the speed during slow start, losses on the slow path), and without this rule everything would wait for a few packets |
| Judging silence | When another usable path exists, the PTO does not count from the last packet sent. It counts from when the answers stopped: the later of when the packet that has waited longest was sent and when the last ACK arrived. By RFC 9002, steady traffic would keep putting the PTO off, and a dead link would go unnoticed until the congestion window is full |
| Measuring the RTT again | While data is being sent, a path not measured for 1 second or more is sent a PING, and the RTT is set from that result alone. Otherwise a path that fell out of use with the RTT of a busy moment would not be chosen even after it is free again. The RTT starts afresh only from an answer to a packet sent 1 second or more after the last measurement, so one old answer that comes late does not decide it. This is not done on backup paths |
| Change of address | When the address of the peer changes, the server goes on at the new one and validates it. If the old one was validated, it asks that one too, at most three times and as far apart as under "Opening" (RFC 9000 9.3.3). If somebody only copied a packet to another address, the peer answers from the old one and the path returns there. The old address keeps the old connection ID and the new one gets a new one, if the peer has given a spare (9.5). A path other than path 0 has only one spare. If its address changes again while the old one is still asked, the new address sees the same connection ID as the one before, which 9.5 allows while the peer goes on with its connection ID too, as after a NAT rebinding. While the anti-amplification limit does not allow 1200 bytes, the `PATH_CHALLENGE` is smaller. The answer to a small one lifts the limit, and another one with 1200 bytes follows (8.2.1). If that is not answered, the path goes back to the old address |
| Suspect paths | A path whose PTO expires while another usable path exists carries no new data until it is answered. The content of its unanswered packets goes back at once to what has to be resent. The records of the packets are kept, so a late ACK is valid too. The path goes on sending only PING and ACK, and returns to normal when a packet sent after the suspicion is answered. A late answer to something sent before that neither restores the path nor stops the probes. The last usable path is never made suspect and keeps being probed with data. When a silent path returns, the content that remains on other silent paths is taken back at once too |
| Probe interval | With 2 or more paths, doubling the PTO never makes the gap longer than 1 second (or the PTO itself if that is more than 1 second). So whichever link returns first is noticed within about 1 second |
| Keep-alive | `keep_alive` is counted per path, and each usable path sends its PING. Without it, a waiting path that is dead is noticed only when it is used next. A path that is suspect before it is needed is not chosen to switch to |
| Closing by itself | When another usable path exists, the client closes a path with `PATH_UNSTABLE_OR_POOR` after no answer for as long as the idle timeout, counted from when it became suspect (or from its last answer after that). The silence of a path that was asked nothing does not count. The server never closes a path by itself and keeps validating. If both sides closed paths, then with two links that are each dead in one direction, each side could close the path that the other uses, and the connection would end (the model in `blood/model/`, with one frame in flight at a time, confirms that no order of events leads there when only one side does it) |
| How a path closes | `PATH_ABANDON` goes on another path. After the `PATH_ABANDON` of the peer arrives, the path still receives for 3 PTOs. The content of packets that wait for an answer goes to other paths after 1 PTO of silence, so that closing a path on a dead link is no slower than leaving it open. If the one of the peer never comes, the path is removed 3 PTOs after our own `PATH_ABANDON` is acknowledged. After the period the state of the path is dropped, also in the packet protection, and its connection IDs are given back with `CidRetired`. The protection keeps only the closed IDs, as ranges, and refuses to seal anything on them. When a path begins to close, the doubled PTOs of the remaining paths are reset. A path that was silent may now have to carry the data and does not inherit that wait. If there is no other validated path, `abandon_path` returns `LastPath`. If the peer closes the last path, the connection closes |
| Closing the connection | `CONNECTION_CLOSE` is sent on all open paths, so that the peer gets it even if one of them is dead |
| Pacing | Each path is held to 5/4 of a window per RTT. At most 20 ms' worth goes out at once (10 to 256 packets). RFC 9002 7.7 recommends no more than the initial window (10 packets). It is more here because a wait on Windows ends only at a tick of 15.6 ms, and with less the window could not be used up. In exchange, links with shallow buffers are slower (1.93 seconds, against 1.67 seconds with at most 10 packets, for a simulated transfer of 4 MB with a round trip of 40 ms and a buffer of 32 kB). A fast path that is only waiting for pacing still counts as a faster path in the scheduling rule, so the wait alone moves no data to a slow path |
| Datagram size | Each path starts at 1200 bytes and searches for whether it can go up to `max_mtu` (RFC 8899, RFC 9000 14.3). Once the handshake is confirmed and data is waiting, it sends one PING padded to the size in question. When the ACK arrives, it sends at that size from then on. It asks for the largest first and, if that fails, for the middle of the range that is left. It stops when less than 20 bytes are left and starts again from the largest 10 minutes later. A size is not given up until it has been lost 3 times. The packet that asks does not use the congestion window, its loss is not taken as congestion, and it does not start the PTO. Without an answer for 3 PTOs it counts as lost. RFC 8899 5.1.1 asks to wait at least 1 second, which QUIC does not need because it measures the RTT. When the size grows, the initial value and the minimum of the congestion window (2 datagrams) grow with it. RFC 8899 3 says not to increase the window, but this follows RFC 9002 7.2, because with a window of less than one datagram nothing could ever be sent again. Backup paths are asked too, because the smallest path sets the limit for DATAGRAM frames. When the size that a path carries becomes smaller later, only the large packets vanish, silently. When 6 large packets are lost and no large one arrives in between, or when the PTO expires 2 times in a row, the path goes back to 1200 bytes and searches again. The same happens when the address of the path changes. With a socket whose datagrams are cut on the way, an arrival proves nothing, and cutting is not allowed either (RFC 9000 14), so the engine does not search by default. Whoever provides a socket that does not let datagrams be cut raises `max_mtu` |
| Congestion control | Every path has its own, with the algorithm of `Config::congestion` ([Congestion control](#congestion-control)). Paths that share a bottleneck can take more bandwidth than a single connection would |

Two of the rules above, scheduling and taking over, gave these results in `python rattle/path_times.py` (simulated links, 60 random networks with 2 or 3 paths). "Before" is without the rule that makes slow paths wait (78aca6e). Transfer times are relative to the best path alone, which is 100 (the mean is the geometric mean).

| Measured | Mean, before→after | Median | 90% | Longest |
|---|---|---|---|---|
| Transfer of 20 kB | 168→113 | 160→100 | 431→183 | 3040→550 |
| Transfer of 200 kB | 118→95 | 100→96 | 231→128 | 2475→152 |
| Transfer of 2 MB | 91→84 | 87→83 | 130→117 | 397→238 |
| 200 kB, 1 path goes silent on the way | 193→173 | 163→136 | 600→562 | 2879→2619 |
| 2 MB, 1 path goes silent on the way | 159→151 | 129→128 | 592→576 | 4165→4332 |

| A frame every 33 ms | Mean time to arrive, before→after (ms) | 95% (ms) | Bytes sent (frames are 100) |
|---|---|---|---|
| 40% of the widest path | 78→68 | 126→104 | 100→101 |
| 80% of the widest path | 209→186 | 329→268 | 96→98 |
| 80% of all paths together | 530→479 | 836→756 | 92→96 |

When a path goes silent, the bad cases have hardly changed. They depend on the time it takes to notice the silent path, which these two rules do not shorten.

The spare path ID is there so that a path can be opened on a link that works even if another link fails right after a close. `MAX_PATH_ID` goes up only after the state of the closed path is dropped, and a frame has to arrive on another path for that. There is one spare, so these two cases remain (confirmed with `blood/model/`).

- When the remaining link fails while 2 paths are still being put away, no new path can be opened. This happens when the application closes 2 in a row.
- When the server closes the path on a link that works and another link fails before the `PATH_ABANDON` arrives, the client goes on using that path and ends with the idle timeout.

There is one more case of waiting. If the server uses up the anti-amplification limit of 3 times on a path before it has validated it, and the address of the client changes in that time, the server can send nothing on that path. It goes on when the client sends something there. If the client has nothing to send and does not use `keep_alive`, the path keeps waiting for as long as other paths hold the connection.

No timer runs for what cannot be sent. If a path has no connection ID of the peer left, its ACKs and probes, and the ACKs of closed paths that only it could carry, wait until the peer gives another ID, and then go at once. A `NEW_CONNECTION_ID` that leaves none is not an error, because a correct peer may repeat one for an ID that is already used up. Handshake packets belong to path 0, so when that is closed before `HANDSHAKE_DONE` arrives, their timers end with it.

There are 2 differences from draft-21. `PATHS_BLOCKED` and `PATH_CIDS_BLOCKED` are received and checked but never sent. A frame with a path ID too large to read is answered with `FRAME_ENCODING_ERROR`, where the draft has `PROTOCOL_VIOLATION`.

The resending of "suspect paths" together with "a late ACK" is part of what is proved: in `proof/src/Send.antt`, `lose`, `abandon` and `acknowledge` may happen in any order.

### Rules that do not depend on the number of paths

These are the rules where RFC 9001 and 9002 leave the choice to the implementation, or where following them as written gets stuck.

- When the Initial or Handshake space has no packet that waits for an answer, one packet may go even if the congestion window is full. If the first answers of the server are lost one after another, the window fills with packets that the peer cannot read, and the one that is needed could not be sent.
- Packets that fail to decrypt are counted over the whole connection. After more than 2 to the power of 36 of them it closes with `AEAD_LIMIT_REACHED`. The lowest limit among the ciphers of TLS 1.3 is used for every cipher.
- A packet with padding but nothing that asks for an ACK, such as an answer to a `PATH_CHALLENGE`, does not count as in flight. RFC 9002 2 counts it. The peer need not acknowledge it, so it would later count as lost and shrink the window although nothing was lost.
- Now and then a packet number of a path stays unused, and an ACK that contains one closes the connection with `PROTOCOL_VIOLATION` (RFC 9000 21.4). A random number from TLS chooses the next one. The distance is on average as many packets as are in flight, and at least 64, so that a flight has about one and the ACK that a peer sends at once when it sees a gap stays rare. The last 16 are remembered. If all 16 lie among packets that are still tracked, no other is left out until some are settled, so none is forgotten while an ACK of it could still count for something. Loss detection does not count them as packets. There is no upper limit for the congestion window: a limit would also slow down honest peers on fast, long networks.
- After a key update, the previous keys are kept until the next update. RFC 9001 recommends dropping them after about 3 PTOs. A packet is accepted with the new keys only if its number is higher than any seen so far. If a packet with the previous keys has a number above one that already had the current keys, the connection closes with `KEY_UPDATE_ERROR` (RFC 9001 6.4).
- The next update may start once an ACK for a packet sent with the current keys has arrived on any one path. The ACK of a path that is being closed counts too, that of a path whose record is gone does not. The specification recommends waiting 3 times the largest PTO after that ACK (Multipath extension 2.5, SHOULD). There is no wait because an update comes by default about every 8.4 million packets, and 3 PTOs pass in that time. With a small `key_update_after`, old packets of a slow path may be dropped unopened. They count as lost and are sent again.
- When a stream is reset or stopped, its unread bytes give their flow control window back and are freed at once. Of what still comes for it, only the offsets and the final size are checked and counted. A stream that was read to its end keeps no buffer either.
- A receive buffer that was read keeps at most the connection window divided by the number of streams open at that time, or a few times what still waits in it. So a stream alone does not allocate again and again, and streams that wait for their next bytes do not hold a whole window each.
- In both queues of DATAGRAM frames, each one counts with 64 bytes more than its data. That stands for its place in the queue and its allocation, so `datagram_buffer` bounds the memory also when they are short or empty. `max_datagram` is never more than `datagram_buffer` less these 64 bytes, because a larger one would wait for room for ever. An incoming one that can never fit is dropped, and those that wait stay.

## Congestion control

`Config::congestion` chooses the algorithm of all paths of a connection. Rattle keeps it in `engine/recovery/`, Blood in `engine/congestion.blood` and beside it.

| Name | Specification | How it works |
|---|---|---|
| `newreno` (default) | RFC 9002 section 7 | Halves the window after a loss, then widens it by one datagram per round trip |
| `cubic` | RFC 9438 | Reduces the window to 7/10 after a loss, returns along a cubic curve of time to where it was, stays near it and then looks for more. On short paths it is as fast as Reno |
| `scream` | draft-ietf-ccwg-rfc8298bis-screamv2-03 | Narrows the window by up to half when the queue delay gets above 30 ms, and to 70% after a loss ([SCReAM](#scream)) |
| `bbr1` | [draft-cardwell-iccrg-bbr-congestion-control-00](https://datatracker.ietf.org/doc/html/draft-cardwell-iccrg-bbr-congestion-control-00) | Sends at the rate that the path was seen to deliver, and keeps at most about twice as much in flight as fills it. A loss alone does not make it slower |
| `bbr2` | draft-cardwell-iccrg-bbr-congestion-control-02 | Like `bbr1`, but it also learns limits from losses: a lower rate for a while, and how much may be in flight. See [BBR versions 2 and 3](#bbr-versions-2-and-3) |
| `bbr3` | draft-ietf-ccwg-bbr-07 | The version after `bbr2`. See [BBR versions 2 and 3](#bbr-versions-2-and-3) |

`Congestion` keeps what all algorithms need: the bytes in flight, the recovery period, the smallest window of 2 datagrams and the search for the first threshold (slow start). What an algorithm does with that is in its `Control`. `available` says how much may go, and `pace` which window the pacer spreads over a round trip. The engine tells it of:

| Call | When |
|---|---|
| `on_sent` | A packet leaves. The packet keeps the `Stamp` that comes back until it is acknowledged or lost |
| `on_acked`, then `on_ack` | For each packet of an ACK, then once for the whole ACK, after the losses that it shows |
| `on_lost`, `on_congestion` | For each lost packet. A lost question for the datagram size is not reported |
| `on_ecn` | A checked rise of the CE count that the peer reports. It works as the first `on_congestion` of a recovery, with no lost packet, and `bbr2` or `bbr3` starts or marks its loss round on every rise. In Startup, Refill and Up, `bbr3` lowers nothing at the end of a round, so a CE alone does not slow it down there ([ECN](ecn.md#what-a-ce-does)) |
| `on_persistent` | Persistent congestion (RFC 9002 7.6) |
| `idle` | The window of the path is open, but there is nothing to send. When the peer's flow control or the send window holds data back, this counts only for a path with nothing on its way ([the reason](#bbr-version-1)) |

The pacer sends 5/4 of the window per round trip. An algorithm with a rate of its own gives it another window, `Congestion::pace`, with which that rate comes out.

NewReno and CUBIC widen the window only while it is in use. An ACK does so when what is in flight, plus 3 datagrams, reaches the window, or half of it in slow start. While the pacer holds a path back, what waits for it counts as in flight (RFC 9002 7.8): the stream data that the peer's flow control allows, and datagrams. So behind a receive window that is smaller than the path, the congestion window grows to about that size, and in slow start to twice that. With such a receive window and random losses together, transfers in simulations were up to 4% slower on average than when every wait for the pacer counted.

An ACK that only repeats what is known changes nothing.

The stamps give the delivery rate of each path (draft-ietf-ccwg-bbr-07 section 4.1), which `PathStats::delivery_rate` shows: the bytes that arrived, over the time that sending or acknowledging them took, whichever is longer. A measurement shorter than the lowest RTT is dropped.

What CUBIC does where RFC 9438 leaves a choice or needs one in integers:

- The curve counts in microseconds and bytes. The time K to its plateau is found by halving an interval over the curve itself, once after each loss, so K and the curve never disagree. After 260 seconds the curve ends, 7 million datagrams above its plateau.
- The window follows once per ACK, not once per packet, and an ACK that shows a loss does not widen it. It never shrinks because the estimate for Reno is below it.
- Time counts only up to an ACK that finds the window in use, and not while nothing is in flight (section 5.8). For the same reason the reduction starts from the window and not from the bytes in flight (section 4.6).
- Fast convergence is always on, because an endpoint cannot know whether it is alone on the path (section 4.7).
- After persistent congestion the threshold of the last loss stays. The curve then starts at its plateau (section 4.8).
- Left out: HyStart++ (RFC 9406), which section 4.10 recommends, so slow start ends only with a loss or a CE mark, as with NewReno. It would have to follow the rounds and the lowest RTT of each, and all algorithms could use it. Also left out is restoring the window after a loss that was none (section 4.9, optional). A CE mark reduces the window as a loss does ([ECN](ecn.md)).

To add an algorithm, extend `Algorithm` and `Control` in both languages. The comparison of the two versions and `--congestion` of the test programs then cover it as well.

### SCReAM

SCReAM is for real-time traffic such as video in datagrams, where the delay counts more than the last bit of the rate. Only the network congestion control of the draft is here. The control of the media rate belongs to the encoder of the application. It can aim for `window * 1_000_000 / rtt * 5 / 6` bytes per second, with `window` and `rtt` from `PathStats`: that is the target of the draft (section 4.4) without the corrections for the queue and the frame sizes of the encoder. The headers of the packets are part of it.

QUIC reports no arrival times, so the queue delay is the RTT less the lowest RTT. Every ACK for something new counts, with the time since its newest packet was sent. The RTT of RFC 9002 5.1 would be missing for many ACKs when data goes both ways, because the newest number that they name had only an ACK in it. That has its price:

- A queue on the way back counts too, and so does the time by which the peer delays its ACKs (25 ms at most by default). The first can slow the sender down although the way there is free. The second alone stays below the 30 ms from which the window shrinks, but adds to a queue.
- A longer route looks like a queue. The window shrinks, down to the smallest if the route is much more than 30 ms longer, until the lowest RTT is measured anew.

It is measured anew as in section 4.5.1: when the lowest queue delay of each round trip stays above 15 ms on average, half the window goes out for 5 round trips, at least 200 ms, and then the lowest RTT counts from there. A transfer that keeps its own queue all the time comes to this too, every few hundred round trips. On paths with a very short RTT the queue does not empty completely in that time, so the lowest RTT, and with it the delay, can come out about 10 ms too high.

Where the draft leaves a choice or contradicts itself, and where we differ:

| Subject | Here |
|---|---|
| First window | That of RFC 9002 (10 datagrams) instead of 3,000 bytes, because the handshake needs it. There is no slow start: the window grows by one datagram and 2% per round trip, so a large transfer on a long path takes long to get up to speed |
| Smallest window | 3,000 bytes, but at least 2 datagrams. After persistent congestion 2 datagrams (RFC 9002 7.6) |
| Bytes in flight | Up to 3 times the window, so that a large frame leaves at once. RFC 9002 7 would stop at the window. The draft goes down to 1.5 times only with its optional reaction to jitter (`REDUCE_JITTER`), which is off there by default and left out here |
| Losses | Found by the rules of RFC 9002 instead of by a window of time for reordering. One flight counts once. If the last reduction is less than a round trip ago, the next one waits |
| Reductions | At most one per smoothed RTT, as in the code of the draft. Its text also names 25 ms |
| A falling queue delay | Compared with the average before its last update. Compared with that of the last ACK, as the code says, the rule would hold for a single ACK only |
| After half the window | The rate comes back, not the window: with the shorter RTT the old window would fill the queue at once |
| Pacing | 1.25 times the window per round trip, which is the same as 1.5 times the target of the draft, and at least 75 kbit/s. It is not relaxed near the highest rate of the encoder, which the library does not know |

Left out: L4S and SCReAM's own reaction to ECN, as a CE mark reduces the window like a loss ([ECN](ecn.md)); the target delay that rises beside other flows (section 4.5.4), so that SCReAM gets little of a link whose buffer a loss-based transfer keeps full; ignoring rare losses (4.5.2), so that losses that have nothing to do with congestion slow it down; and the smaller reductions when the target is already low (4.5.3), which would cancel nearly every reduction of a transfer that always has data.

### BBR version 1

The module `bbr1` follows the draft with all four states. These are the rules where the draft leaves the choice, does not fit QUIC, or is not followed.

- The delivery rate comes from the newer draft-ietf-ccwg-bbr-07 (section 4.1), as for all algorithms.
- The bandwidth is the highest rate of the last 10 rounds, kept exactly with one number for each round. The gains are in thousandths. For 2/ln 2, 2.886 is used, rounded up so that the rate still doubles in each round.
- As in the newer draft (section 4.1.1.3.1), the peer's flow control counts as a limit of the path, but only while some of the data that it holds back is still on its way. Once all of that has arrived, only datagrams, control frames and what other streams have still go, and their low rates would replace the bandwidth that BBR has measured. The same holds for the send window. If neither counted, Startup would not end behind such a window. When it is larger than what the path and its buffer hold, but smaller than the window of BBR in Startup, BBR would fill the buffer all the time and go on losing packets. The price is that BBR knows only the speed of such a window. When the peer allows more later, it finds the rest in steps of a quarter, one in 8 rounds. In simulations with windows of 1 MiB, a program that writes after `step` of `net/udp` was never slower than in a Startup without an end. One that writes before each answer was, by up to about 2%.
- The phase in which ProbeBW begins comes from the time in microseconds, not from a random number. So both versions choose alike.
- A recovery begins with the first loss and ends when a packet arrives that was sent after it. QUIC sends lost data in new packets, so there is no moment at which all is repaired. During the first round trip only as much is sent as arrives. If something sent since then is lost as well, the window grows again by what arrives, less what is lost.
- Persistent congestion takes the place of the retransmission timeout. The window falls to 2 datagrams, the smallest of RFC 9002, where the draft says 1. It then grows by what arrives, and the window from before does not come back at once. What arrived with the ACK that tells of the loss does not count. As soon as something more arrives it has 4 datagrams, the smallest window outside a recovery. The bandwidth stays known. The lowest round trip is measured anew, because the route may have changed.
- The lowest round trip is measured without taking off the delay that the peer reports for its ACK. A peer could report anything, and the lowest of many has hardly any.
- The send quantum of the draft counts only in the size of the window. What may go at once is decided by the pacer that all algorithms share, up to 20 ms' worth, while the draft has 1 ms on fast paths. After ProbeRTT, a burst can therefore leave a queue that stays until the next ProbeRTT. With a small buffer and several transfers, more is lost.
- Known weaknesses of version 1 are left as they are. It takes far more than its share beside NewReno when the buffer is small, and it loses many packets when several transfers share a small buffer. So it is not the default.

### BBR versions 2 and 3

Both versions are one module, `bbr.rt` and `bbr.blood`, which follows the drafts function by function. They differ in the following points:

| | `bbr2` | `bbr3` |
|---|---|---|
| Startup ends without growth | The highest rate so far shows it | The rate of the newest ACK shows it |
| Startup ends by loss | With 3 gaps in a round. It sets no limit | With 6 lost packets in a round. What was in flight becomes a limit |
| Drain | Until the queue is empty | At most 3 rounds |
| The search for more (Up) ends | After one round trip, with 1.25 times in flight what the path holds | When the rate has stopped growing |
| Window during the search | Twice what the path holds | 2.25 times |
| After a search that lost too much | Nothing special | The next one stops as soon as it reaches the limit. If that goes well, another one follows at once |
| Too much loss is noticed | When a packet is lost, and when one is acknowledged | Only when a packet is lost |
| A round for losses starts | One after the other. With the first loss only in Startup | With the first loss |
| The loss that ended a search | Also lowers the rate of the round that follows | Has no other effect |
| Least in flight for 200 ms, to find a lower round trip | Every 5 seconds | Every 10 seconds. No more than half of what the path held by the old round trip |
| After a loss | For a round, only as much is sent as arrives | The window stays |
| ACKs for many packets widen the window | Always for 10 rounds | In Startup for one round, later for 10 |

Left out:

- **A model of ECN and L4S.** A CE mark is handled like the first loss of a recovery, with no lost packet ([ECN](ecn.md)). `bbr2` then holds the window down for a while; `bbr2` and `bbr3` also start or mark a loss round, which lowers their short-term rate and limit at its end. Neither does that in Startup, Refill and Up, so there a CE alone does not slow `bbr3` down.
- **The size of a burst** (`send_quantum`, `offload_budget`). The `Pacer` decides that for all algorithms. It saves up as much as 20 ms of the rate, at least 10 datagrams, because Windows wakes a program only every 15.6 ms. The drafts want about 1 ms. A buffer smaller than such a burst loses packets.
- **Taking a reaction back after a loss that was none.** The engine forgets a lost packet, so it does not notice when that packet is acknowledged after all.

Where the drafts leave a choice, or do not work as written:

- What they call fast recovery is the recovery period of RFC 9002, which lasts one round trip. A retransmission timeout is persistent congestion. The window is then one datagram more than what is in flight, but at least the 2 datagrams of RFC 9002. It stays so until the next ACK, and the old window comes back only with a packet that was sent afterwards, even if ProbeRTT ends earlier.
- After persistent congestion BBR also measures the lowest round trip anew, which the drafts do not ask for. RFC 9002 (5.2) advises it, because the route may have changed. On a longer route, the old value would keep the window too small for seconds.
- The wait of 2 to 3 seconds between two searches is random in the drafts. Here it comes from the time and the bytes delivered so far. Paths differ in that, the two languages do not.
- A search also starts after as many rounds as datagrams are in flight, as NewReno would have grown by then. At least 4 count, or a very short path would do nothing but search.
- What is in flight counts as having reached the limit when no whole datagram fits below it any more, before the ACK is taken off. Otherwise it never reaches it.
- The rate never falls below one datagram per round trip, and a search without a measurement does not push out the highest rate. A path could otherwise stop for good.
- Version 3's draft ends Startup by loss only while fast recovery goes on. Here recovery ends with the same ACK as the round of the losses, so that round alone counts.
- Version 2's draft never says when the packets of a search have all been answered (`ACKS_PROBE_STOPPING` has no end), and forgets `bw_probe_samples` only after too much loss. Both versions follow version 3: the first round after the search ends it.
- The draft of version 2 has a limit `bw_hi` that never gets a value, so that `inflight_hi` could never rise. It is left out, as in version 3.

What follows from the rules of the drafts:

- Only in Startup and during a search does BBR wait until more than 2% are lost. At other times a single lost packet lowers the rate and the window for a while, to what arrived in that round and by at most 30%. The next search lifts that again.
- On a path that holds fewer than 50 datagrams, one lost packet is already more than 2%, so random losses slow BBR down more there.
- On a very short path, version 2 can stay in its search until the next time that it looks for a lower round trip, up to 5 seconds. The search ends only with more than 6 datagrams in flight, the smallest window and 2 more, and the window there is hardly larger.
- Version 2 has no time limit for Drain. When the route has become longer, it sends at about 40 to 45% of the link there until it measures the round trip anew. That took 0.9 to 2.4 seconds in simulations, and 0.4 seconds with version 3.
- Low rates do not count while the application limits what is sent. An application that sends more in DATAGRAM frames than the path carries, but less than the path once carried, therefore keeps losing much of it: BBR goes on believing the old rate.

## Cryptography

The `.rt` files in `rattle/crypto/` compile with both Rattle and rustc. Neither language uses the AES instructions of the CPU, and AES is computed with logical operations, without table lookups. There is no table-based AES, because its timing leaks the key. ChaCha20 computes 8 blocks at once with the vectors of `lanes.rt`. Stable rustc has no vectors, so for tests the array version in `rattle/for_rustc/` takes its place.

- No secret value decides a branch or an array index, and none is divided. Choices use the masks of `constant_time.rt`, and tables are read in full every time.
- The top of each file says what is secret. Functions used only for verification do not run in constant time.
- Expanded keys for traffic, and the intermediate values listed in [the design of TLS](tls.md), are overwritten after use.
- There is no separate function per kind. The size or the curve is an argument. The one exception is the prime of P-256, which every handshake with the usual certificates needs thousands of times: `mul` in `montgomery.rt` divides by it in a way of its own. One multiplication serves all other numbers, up to P-521 and RSA.
- Multiples of the base points of the curves are known in advance, so that signing and making a key hardly double. Rattle computes them when a curve is first used, which happens once in a program. In Blood the compiler computes them. It allows 64 MiB of memory for each constant, which is not enough for all those of P-384, so Blood does without them there.
- Verifying an ECDSA signature multiplies two points by two numbers. Both are public, so one run doubles for both of them, and digits that are 0 cost nothing. The time of `signed_digits`, `plus_public`, `odd_multiples` and `multiply_public` (`times_public` in Blood) depends on their numbers. Only verification and the tables of the base points use them, never signing or key exchange.
- Blood has no lengths as parameters of types. So its numbers for P-256 and P-384 have a type each in `fixed.blood`, and `montgomery.blood` serves RSA, where the length is known only at run time.
- The loops of ML-KEM that several numbers can share a vector for use additions and multiplications without the check for overflow, because the check keeps the compiler from using vectors. A comment at each place says why nothing can overflow.

Correctness is checked with the public data of Wycheproof, agreement of both versions on random input, and the laws of arithmetic at the borders where carries occur (`rattle/crypto/*_check.rt`). That timing does not leak keys rests only on the coding rules above. There is no test for it.
