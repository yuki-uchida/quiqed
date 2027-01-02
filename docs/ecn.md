# Explicit congestion notification

[日本語](ecn.ja.md)

With ECN (RFC 9000 13.4) a router that is congested can mark a packet instead of dropping it. The receiver counts the marks and reports the counts in its ACKs. This page says what quiqed does with them. Rattle and Blood follow the same rules. The other sources are RFC 9000 Appendix A.4 and RFC 9002 7.1.

The codepoints are the two low bits of the IP traffic class: Not-ECT, ECT(0), ECT(1) and CE (congestion experienced).

## What is sent

- The library marks with ECT(0) only. It never sends ECT(1) or CE itself.
- Marks are set only by a program that calls `transmit_ecn`. `transmit` sends everything as Not-ECT.
- Only 1-RTT packets that ask for an ACK are marked, and only when they are not coalesced behind another packet.
- Some packets are never marked: probes of the datagram size, path validation on a route that the path does not use, and CONNECTION_CLOSE.

## What is counted and reported

- The socket gives the codepoint of each datagram, and the program passes it to `receive_ecn`. `receive` treats a datagram as not marked.
- The engine counts ECT(0), ECT(1) and CE once for each packet that it accepts, in the packet number space of the packet. Coalesced packets count one by one. A repeated packet does not count again.
- Once a count is above zero, the ACK and PATH_ACK frames of that space carry the counts. An ACK with counts that does not fit in the packet waits for the next packet. It never goes without them.
- A packet that asks for an ACK and arrived with CE is acknowledged without delay.
- The engine goes on counting and reporting after it has stopped marking what it sends.

## When marking stops

Marking is tried and checked for each path by itself.

- Until the peer reports an ECT(0) or CE, at most 10 packets are marked.
- If packets were marked and a probe timer expires before any such report, marking stops. A path that drops marked packets can then make progress.
- A change of the route of a path stops marking, so that reports about the old route are not applied to the new one.
- Only an ACK that raises the largest acknowledged number is checked. Reordered and repeated ACKs are ignored.
- Marking stops if such an ACK has no counts although it acknowledges marked packets for the first time.
- Marking stops if the counts are wrong: ECT(0) or CE went down, ECT(1) is above zero, ECT(0) plus CE is more than the packets that were marked, or the two grew by less than the number of marked packets that are now acknowledged.

Stopping does not close the connection.

## What a CE does

A checked ACK that raises the CE count tells the congestion control of the path once for each rise. It passes the time at which the newest packet that the peer has acknowledged on this path was sent. That packet can come from an earlier ACK, because an ACK-only packet is not recorded. No packet counts as lost. For `newreno`, `cubic`, `scream` and `bbr1`, the call is the same as the first loss of a recovery, and a rise for packets that were sent before the last reduction changes nothing. `bbr2` and `bbr3` also start or mark a loss round on every rise, as the first lost packet of a round does, even when the packet was sent before the last reduction.

Neither lowers its short-term rate and limit for a round that ends in Startup, Refill or Up. There a CE alone does not slow `bbr3` down, as one lost packet alone does not. `bbr2` still holds the window down for a while, as `bbr1` does.

| Algorithm | Reaction |
|---|---|
| `newreno` | Halves the window |
| `cubic` | Reduces the window to 7/10 |
| `scream` | Reduces as after a loss |
| `bbr1` | For a while, sends about as much as arrives, as after a loss |
| `bbr2` | Like `bbr1`, and starts or marks the loss round as the first lost packet does |
| `bbr3` | Starts or marks the loss round as the first lost packet does; at its end, outside the states above, lowers the short-term rate and limit as after a loss |

## What is left out

- Marking does not start again after it has stopped, also not on the new route after a change of the route.
- There is no L4S and no use of ECT(1).
- The algorithms have no reaction of their own to ECN. A CE is handled as above.
- So a CE alone does not slow `bbr3` down in Startup, Refill and Up.

## Sockets

`segments` in `net/` reads and sets the codepoints ([design of the endpoint](endpoint.md)). A datagram goes without its mark only if the system refuses the mark. If the send buffer is full, the datagram is lost like any other. Windows does not let a program send CE. On macOS a socket for both IPv4 and IPv6 reports no marks for IPv4 traffic.

The tests send every codepoint over loopback with IPv4 and IPv6, and check in a transfer that marking goes on after the first 10 packets. They pass on Windows, on Ubuntu 24.04 and on macOS 27 with Apple silicon. WSL 1 removes the marks, so they fail there.
