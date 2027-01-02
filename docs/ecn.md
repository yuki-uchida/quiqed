# Explicit congestion notification

RFC 9000 §13.4 and Appendix A.4, RFC 9002 §7.1. A socket reports the two low bits of the IP traffic class for each datagram. Count ECT(0), ECT(1) and CE once per accepted QUIC packet in its packet number space, including coalesced packets. Keep reporting cumulative counts even when local marking stops.

Send ECT(0) only on standalone, ack-eliciting 1-RTT packets on the current route. Test at most ten before positive feedback. Other packets and the original transmit API use Not-ECT. A probe timeout with no feedback stops testing, so a path dropping marked packets can make progress. Stop marking on route change to avoid attributing old feedback to a new route.

Only an ACK advancing the largest acknowledged number validates feedback. Its ECT(0) and CE increments together must cover newly acknowledged marked packets. Counts must not decrease, exceed what was sent, or report ECT(1). Missing feedback for newly acknowledged marked packets or invalid counts stop marking without closing the connection. A validated CE increase signals congestion once. Duplicate or reordered ACKs must never repeat that signal.
