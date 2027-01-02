# Design of the endpoint and UDP

[日本語](endpoint.ja.md)

The common design of `rattle/net/` and `blood/net/`. It puts many connections, several sockets and real UDP on top of the engine for one connection (`engine/`). As in the [design of TLS](tls.md), names and meanings are settled here, and each side is written without looking at the source of the other.

| Module | What it does |
|---|---|
| `endpoint` | Routes arriving datagrams to connections by connection ID, and gathers what to send and the next time. It has no I/O, no clock and no random numbers |
| `udp` | Connects sockets and the clock to `endpoint`. One thread runs all connections |
| `segments` | Sends a run of datagrams of the same size with one call and has the OS cut it (`UDP_SEND_MSG_SIZE` of Windows). It also enlarges the buffers of the socket, and reads and sets the [ECN](ecn.md) marks of datagrams. On another OS they go out one by one. Blood has the options of Windows, Linux and macOS in one file, and Rattle needs another file in this place for Windows and Unix |
| `wait` | Waits until something arrives at any of several sockets (`WSAPoll`, on Linux and macOS `poll`). Only Rattle has it. Blood uses `std.sys.Poll` of its standard library |
| `random` | Gives random numbers of the OS, for keys and connection IDs. Only Rattle has it (`ProcessPrng`, on Linux and macOS `getentropy`). Rattle has no way to write conditions for the OS, so another OS needs another file in this place. Those for Linux and macOS are in `rattle/for_unix/`. Blood uses `std.sys.Random` of its standard library |

`endpoint` is separate so that the simulation in Blood and the comparison tests can run both ends as a whole without a real network.

## `endpoint`

Shown the way Rattle writes it. Blood has the same names and meanings in its own usual style.

```rust
pub struct Address { pub ip: [u8; 16], pub port: u16 }          // IPv4 has the form ::ffff:a.b.c.d
pub struct Handle(pub u64);                                      // the number of a connection, never used again

impl<C: Crypto> Endpoint<C> {
    pub fn new(server: Option<Config>) -> Endpoint<C>;           // with None it accepts no connections

    // Client. Settles what TLS is given before the TLS is made. Both are new random numbers
    pub fn prepare(config: &Config, local: Vec<u8>, original: Vec<u8>) -> Start;
    pub fn connect(&mut self, config: Config, start: Start, crypto: C, socket: u32, peer: Address, now: u64) -> Handle;

    // Server. Takes connection attempts one at a time, then makes a TLS and accepts, refuses or ignores each
    pub fn incoming(&mut self, local: Vec<u8>) -> Option<Attempt>;  // local is a new connection ID for our own use
    pub fn accept(&mut self, attempt: Attempt, crypto: C, now: u64) -> Handle;
    pub fn refuse(&mut self, attempt: Attempt, crypto: C, now: u64); // answers CONNECTION_REFUSED once and remembers nothing
    pub fn retry(&mut self, attempt: Attempt, now: u64) -> Option<Attempt>; // answers with a Retry and remembers nothing. Gives the attempt back if it cannot

    pub fn receive(&mut self, now: u64, socket: u32, peer: Address, datagram: &mut [u8]);
    pub fn transmit(&mut self, now: u64, out: &mut Vec<u8>) -> Option<(u32, Address)>;  // from which socket, to where
    pub fn receive_ecn(&mut self, now: u64, socket: u32, peer: Address, datagram: &mut [u8], ecn: u8);  // ecn: the two ECN bits
    pub fn transmit_ecn(&mut self, now: u64, out: &mut Vec<u8>) -> Option<(u32, Address, u8)>;        // also gives the bits to send with
    pub fn timeout(&self) -> Option<u64>;
    pub fn on_timeout(&mut self, now: u64);
    pub fn event(&mut self) -> Option<(Handle, Event)>;          // Event is that of the engine
    pub fn connection(&mut self, handle: Handle) -> Option<&mut Connection<C>>; // None after Drained
    pub fn open_path(&mut self, now: u64, handle: Handle, socket: u32, peer: Address) -> Result<u32, PathError>;
    pub fn len(&self) -> usize;                                  // how many connections it remembers
    pub max_mtu: usize,                                          // `Config::max_mtu` of connections made from now on is at least this. 0 at first
    pub token_key: Option<[u8; 32]>,                             // the key that protects the tokens of Retry packets. Put random bytes here. None at first
}
pub struct Start { pub params: Vec<u8>, pub original: Vec<u8>, /* ... */ }
pub struct Attempt { pub params: Vec<u8>, pub original: Vec<u8>, pub peer: Address, pub validated: bool, /* ... */ }
```

- `receive` and `transmit` are the same calls without [ECN](ecn.md): what arrives counts as not marked, and nothing is sent marked. `udp` uses `receive_ecn` and `transmit_ecn`.
- `params` are our own transport parameters, to be given to TLS. `original` is the connection ID from which the Initial keys are made. In an attempt that comes back after a Retry, it is the connection ID that the Retry named.
- Routing uses only the destination connection ID, never the source address. For each connection, the first `local` and, on a server, the `original` that the client chose are destinations too, because the client goes on sending to `original` until it has heard an answer. After that, `Event::CidIssued` and `CidRetired` add and remove connection IDs. `event` does not pass these two on.
- A short header is never looked up by `original`. `original` is chosen by a peer that is not known, who could take the ID of another connection seen on the wire and append to it. Looking that up would let them take the packets of that connection.
- A short header does not say how long its connection ID is, so all `local` of one endpoint have the same length. `local` has 1 to 20 bytes and `original` 8 to 20 bytes (RFC 9000 7.2). An empty `local` is refused, as it cannot tell connections apart.
- `endpoint` assigns the route number `Route` to a pair of (socket, address of the peer). It uses a number again only after `uses_route` says that it is free.
- A datagram with an unknown connection ID becomes an attempt if there is a server configuration, it has 1200 bytes or more and it is a well-formed Initial of v1. With a server configuration, a long header whose version is neither v1 nor 0 and 1200 bytes or more, the answer is Version Negotiation (RFC 9000 6, RFC 8999). A packet with version 0 is itself Version Negotiation, and if it were answered, two servers would answer each other for ever. Everything else is dropped.
- An attempt that was taken but neither accepted nor refused is forgotten after the `max_idle_timeout` of the server (30 seconds if that is 0).
- An attempt has not been decrypted and checked yet, so it may be damaged or forged and name the wrong connection ID of the peer. If `accept` cannot decrypt any of the stored datagrams, it ends the connection without sending anything and gives `Closed(Reason::Local)` (with code 0) and `Drained`. The next Initial of the client becomes a new attempt. `refuse` also answers nothing if nothing could be decrypted.
- `retry` checks that the peer can receive at its address (RFC 9000 8.1.2). The server remembers nothing and puts all it needs into the token, which the peer carries. The token holds the deadline, the IP address and port of the peer, and the first `original`. It is not hidden, only protected against changes with HMAC-SHA256 under `token_key`. The HMAC also covers the connection ID that the Retry named, so the token is not valid in a packet to another connection ID.
- In an attempt that comes back with a valid token, `validated` is true. Once accepted, it has no anti-amplification limit from the start. `retry` can no longer be used and gives the attempt back as it is, because a client accepts no second Retry (RFC 9000 17.2.5.2).
- If the token is older than 15 seconds or comes from another address, `validated` is false. `accept` then answers `INVALID_TOKEN` (0xb) and ends the connection (RFC 9000 8.1.2), because the client could do nothing else while it waits. A token that is not ours counts as no token.
- `token_key` protects the content of no connection. If it becomes known, the only effect is that attempts with a forged address get through, so `Endpoint.wipe` in Blood, which overwrites the keys of all connections, does not erase it either.
- Answers that turn a client away (`refuse`, and `INVALID_TOKEN` for a token that cannot be used) are made with the Initial keys alone, and TLS is given nothing. Otherwise the server would compute a signature each time the same packet with a forged address is sent again.
- `timeout` gives 0 while there may be something left to send.
- `open_path` returns `PathError::Unknown` if there is no connection for `handle` (also after `Drained`), and `Unavailable` if there is one but it cannot open a path now. If the server sent `disable_active_migration`, another `socket` towards the address of the handshake is `Unavailable` too (RFC 9000 18.2). The engine knows only route numbers, so whoever uses it without `endpoint` has to check this.
- For a datagram that leads to no connection, the last 16 bytes are looked up among the stateless reset tokens before anything else is done with it (RFC 9000 10.3.1). One of fewer than 21 bytes cannot be a reset and is not looked up. It is a reset only if the connection found has the same (socket, address of the peer) as a path. This is the only place where the source address decides about a connection, and it does not count towards the anti-amplification limit.
- That lookup finds the connection without going through the others, but its time may tell how the stored keys begin. So a token is stored as its HMAC-SHA256 under a random key, which the endpoint takes from the TLS of the first connection that has a token. Without that key, the time tells nothing about a token. The connection that was found then compares the token itself, always in the same time.
- Whenever a connection has done something, the endpoint compares the tokens it has in use with the stored ones, so new, retired and changed connection IDs, migrations and closed paths need no event of their own. A server with a fixed key may use a connection ID again after a connection has ended, and with it the token. So if two connections have the same token, the newer one is found, also after the older one is gone. If the newer one ends first, the older one is not found by this token until its own tokens change.
- At most 1,024 attempts wait to be accepted, each with at most 64 datagrams and 64 KiB. Further datagrams of the same attempt are stored until it is accepted.
- A connection that keeps sending does not make the others wait. `transmit` takes the connections in turn.
- Only connections whose time has come are run. The work for one datagram is not to grow with the number of connections.
- No datagram from the peer, whatever it holds, stops the endpoint.

These do not exist yet.

- Sending stateless resets ourselves (this is optional, RFC 9000 10.3). The limit on the number of accepted connections is up to the application, which looks at `len`.
- Giving a token for the next connection with `NEW_TOKEN` (RFC 9000 8.1.3). One that arrives is read and dropped.
- Link-local addresses of IPv6. `Address` has no scope ID.

### What the engine does

- `Connection::receive_reset(now, datagram) -> bool`: if a datagram has 21 bytes or more and ends with the token of a connection ID in use, it gives `Closed(Reason::Reset)` and enters the draining period. `reset_tokens` lists these tokens for `endpoint`. `receive` makes the same comparison, whatever the form of the header, when the first packet is not for this connection or cannot be decrypted (RFC 9000 10.3, 10.3.1).
- If a client receives a Retry before it has processed any packet of the peer, and the tag (RFC 9001 5.8) is right, it makes new Initial keys from the connection ID named there and sends all it had sent again from the beginning, with the token. Packet numbers go on (RFC 9000 17.2.5.3). It ignores a second Retry, an empty token, a token longer than 1,000 bytes and a Retry that keeps the connection ID the client chose. If the server does not confirm the connection ID of the Retry in its transport parameters, the connection ends (RFC 9000 7.3).
- 0-RTT is described in [early-data.md](early-data.md). A client can open streams and write right after `connect`. If early data is refused, it gets `Event::EarlyRefused` and starts again from the beginning. A server gets `Event::Early` before `Connected` and tells with `replayable` which streams may be a replay.
- If a client receives Version Negotiation before it has processed any packet of the peer, the connection IDs are the reverse of those it sent and v1 is not in the list, it gives `Closed(Reason::VersionMismatch)` and `Drained` at once and ends. It sends nothing (RFC 9000 6.2, 17.2.1).

## `udp`

```rust
impl<C: Crypto> Driver<C> {
    pub fn new(endpoint: Endpoint<C>) -> Driver<C>;
    pub fn bind(&mut self, address: &str) -> io::Result<u32>;    // the number of the socket. "127.0.0.1:0" takes a free port
    pub fn local_address(&self, socket: u32) -> io::Result<Address>;
    pub fn now(&self) -> u64;                                    // microseconds since the Driver was made
    pub fn step(&mut self, until: u64) -> io::Result<()>;        // waits until something arrives, a timer is due or until comes, then handles what arrived and what is to be sent. It does not wait while there are unread events
    pub fn endpoint(&mut self) -> &mut Endpoint<C>;
}
```

- One thread waits for several sockets and uses no CPU while it waits. `step` sends what it can, then reads all sockets, and has the OS wait only when nothing has arrived, because asking whether something arrived takes longer than reading.
- On Windows a wait ends only at a tick of the clock (15.6 ms), on average 12 ms after `until` or a timer (measured, the same in both languages). Rarely it ends early (by 3.8 ms at most), and `step` then waits for the rest. Pacing allows for this and sends 20 ms' worth at a time (with less than a tick the window could not be used up). Compared with code that wakes on time by sleeping in short steps, there was no difference in speed on a link of 100 Mbps with a round trip of 20 ms. That would only add work, so this stays as it is.
- Datagrams of the same size (1200 bytes or more) from the same socket to the same destination, with the same ECN bits, that `transmit_ecn` returns in a row go to `segments` together, up to 65,507 bytes. Only the last one may be shorter. The order does not change, and short datagrams with only an acknowledgement are sent without waiting.
- Each socket requests 4 MiB for each buffer. Linux limits the requests to `net.core.wmem_max` and `net.core.rmem_max`. The 64 KiB that Windows gives by default hold only one run, and if the next arrives before that is read, it is dropped.
- If every socket could be set not to let datagrams be cut on their way (DF), `bind` sets `max_mtu` to 1452, and connections search for the size that a path carries. 1452 is what one Ethernet frame holds over IPv6. If even one socket could not, there is no search. If a socket that is added later could not, only connections made after that do not search.
- If the OS refuses a run, the datagrams are sent again one by one. When a datagram that asks for a size too large for the link is at the front, those behind it are refused with it.
- If a socket fails, `step` still reads the other sockets, handles the timers and sends before it returns the error. The failed socket is not read any more and is no longer waited for, so the same error is returned only once. To go on with the paths that are left, call `step` again.
- `WSAECONNRESET`, which Windows returns after a send to a port where nobody listens, is not treated as an error. A datagram that could not be sent counts as lost.

## The program for the interoperability tests

Each language has one program with the same usage (`rattle/peer.rt`, `blood/peer/`). The same program on Quinn and rustls is in `interop/quinn/`, where `--suite` and `--group` narrow the cipher suite and the key exchange to one. `interop/noq/` builds the same source with noq, a fork of Quinn with multiple paths. `interop/picoquic/` is the same program in C on [picoquic](https://github.com/private-octopus/picoquic), without `--suite`, `--group`, `--congestion` and the server's `--early-refused`, and its client's `--early-refused` does not state a wrong age; [build.py](../interop/picoquic/build.py) there fetches picoquic, picotls and, on Windows, OpenSSL at fixed commits, and `python interop/run.py` runs it only when it is named. `python interop/run.py` runs all combinations and prints a table. It puts a relay in between and also counts how much the server really sent, so a program that only claims success does not pass. The relay cannot tell whether the content is QUIC. The combinations with other implementations check that. The exchange is that of `hq-interop` in the QUIC Interop Runner, and the ALPN is `hq-interop`. For each bidirectional stream the client sends `GET /size` and a newline and finishes, and the server returns that much data and finishes. Byte `i` of the data is `i` modulo 251.

```text
peer server 127.0.0.1:0 CERTIFICATE.der[,ISSUER.der...] KEY.der [--paths N] [--congestion NAME] [--retry] [--early | --early-refused]
    First writes one line, `listening 127.0.0.1:PORT`. Ends when its standard input closes. Gives tickets for resumption
    N is `Config::max_paths`, 1 if absent. NAME is an algorithm of [design.md](design.md#congestion-control), for the client too. With --retry it accepts only a peer that came back with the token of a Retry
    With --early it accepts 0-RTT. With --early-refused it gives tickets that allow 0-RTT and refuses the 0-RTT that arrives (it sets `Tickets::early` to a later time)
peer client 127.0.0.1:PORT NAME ROOT.der STREAMS SIZE [--local ADDRESS]... [--times N] [--congestion NAME] [--resume | --early | --early-refused]
    Receives SIZE bytes on each of STREAMS streams. If all of the content is right, writes `ok total-bytes milliseconds` and ends with 0
    Each --local opens a path from a socket at that address as well. max_paths is 1 + the number of --local
    With --times it repeats the exchange on new connections, N times in a row. Bytes and milliseconds are the totals
    With --resume too, it resumes from the second time on with the ticket of the connection before. It fails if the server does not resume
    --early sends the requests from the second time on as 0-RTT. It fails if the server does not accept 0-RTT. The clock of the tickets is not set back
    --early-refused states the age of the ticket 1 hour too high and sends 0-RTT. It fails unless the server refuses the 0-RTT, resumes, and answers the repeated requests
```

On failure it writes the reason in one line to standard error and ends with 1. Any other ending counts as a crash, not as a refusal.
