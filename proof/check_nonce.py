"""Compare the Rattle connection engine against the AnTT Nonce model.

The AnTT model in proof/src/Nonce.antt follows the life of path IDs and
packet numbers for one end of a multipath connection. It keeps prepared,
localMax, peerMax, the pending IDs, the open paths (next number and abandoned
flag), the key phase, and two ghost lists: started and sealed. The theorems
proved there say that no path and number is sealed twice, that a path ID is
started at most once and path 0 never, that a closed path stays closed, that
an abandoned path is never sealed again, and that open plus pending paths
never exceed the initial localMax plus one.

PROVED: the five theorems in proof/src/Nonce.antt, for every start and every
finite event list, against the model. NOT PROVED: the Rattle code is only
tested against the model; it is not proved equal to the model or to the AnTT
definitions. The model starts once multipath is negotiated: the negotiated
limits, each the sender's max_paths, are its initial localMax and peerMax, and path 0 is open
with number 0. The driver wraps FakeCrypto to record every successful seal
(level, path, packet number, key phase and the cumulative key-update count);
only 1-RTT seals of the client end are compared. The model adds the condition
that a start needs p <= prepared (the real client is never notified of a
pending ID above prepared, and the server has no local CID for one), and it
does not model the u32::MAX saturation of local_max_path_id or packet numbers.
A number that the engine leaves unused counts as sealed in the model. So the model
seals all that the code seals and these numbers, and what is proved for the
larger set holds for the smaller one.

The driver builds two Connections (client max_paths = 4, server max_paths = 2)
with a small network of four lossy, jittering, duplicating links.
Deterministic pseudo-random
operations make application calls (open_path, abandon_path, set_path_status,
stream data, datagrams, migrate, close), take links down and up, and deliver
hand-made 1-RTT frames from the server for closed, pending and never used path
IDs and MAX_PATH_ID raises. After every engine call batch the driver prints
the client's new 1-RTT seals and its prepared, local_max_path_id,
peer_max_path_id, pending IDs and open IDs (next number, abandoned flag), all
sorted.

The Python side searches for a sequence of model events that turns the old
model state into each printed state: prepare, peerFrame, raise, start, seal,
update, abandon and finish. Seals come from the recorded list in order and
must match the model's next number and phase. A difference no sequence
explains is refused. The five theorems are asserted directly on the complete
record (started, sealed and state history).

`--mutate` breaks the temporary copy of the Rattle files (not the repository
copy) in five ways, one after the other: (a) unused_path also creates an entry
for a closed ID, (b) skip does not use up a number, (c) every packet is sealed
with path 0, (d) finalize_path raises the limit by two, (e) the close packet
does not take a number. It succeeds only if the comparison detects all five.
The mutation mode uses a shorter deterministic run (45 runs of 55 operations)
to stay within the time limit; the comparison and the model checks are the same.
"""
from __future__ import annotations

import os
import re
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
WORK = ROOT / ".work"
sys.path.insert(0, str(ROOT))
from toolchain import RATTLE_BUILD  # noqa: E402

SRC = ROOT / "rattle/engine"

def modules(roots: tuple[str, ...]) -> tuple[str, ...]:
    """The files of the engine that the driver needs: `roots`, and all that they name with `super::`."""
    found: set[str] = set()
    waiting = list(roots)
    while waiting:
        name = waiting.pop()
        if name in found:
            continue
        found.add(name)
        path = SRC / f"{name}.rt"
        if not path.is_file():
            raise SystemExit(f"missing Rattle module: {path}")
        text = re.sub(r"//.*", "", path.read_text(encoding="utf-8"))
        for one, several in re.findall(r"\bsuper::(?:(\w+)|\{([^}]*)\})", text):
            waiting.extend([one] if one else re.findall(r"\w+", several))
    return tuple(f"{name}.rt" for name in sorted(found))


MODULES = modules(("connection", "connection_receive", "connection_send", "fake_crypto"))

RUNS = 280
OPS = 80
INITIAL_LIMIT = 4          # client max_paths = 4
PEER_INITIAL_LIMIT = 2     # server max_paths = 2
MAX_VARINT = (1 << 62) - 1
SEED = 0x2026_1230
MUL = 6364136223846793005
INC = 1442695040888963407
MASK = (1 << 64) - 1

# Snapshot tags printed by the driver.
TAG_HANDSHAKE = 0
TAG_OPEN = 1
TAG_ABANDON = 2
TAG_STATUS = 3
TAG_STREAM = 4
TAG_DATAGRAM = 5
TAG_MIGRATE = 6
TAG_LINK_DOWN = 7
TAG_LINK_UP = 8
TAG_PEER_CLOSED = 9
TAG_PEER_PENDING = 10
TAG_PEER_NEVER = 11
TAG_PEER_ABANDON = 12
TAG_RAISE = 13
TAG_CLOSE = 14
TAG_SETTLE = 15
TAG_PEER_FRAME_NONE = 16
PUMP_OFFSET = 100

DRIVER_TEMPLATE = r'''#![dialect(Rust)]
__MODULES__

use crate::connection::{Config, Connection, Ids, PathError, State};
use crate::crypto::{Crypto, Early, Level, Opened, Side};
use crate::fake_crypto::FakeCrypto;
use crate::streams::Dir;

const RUNS: u64 = __RUNS__;
const OPS: u64 = __OPS__;
const NO_PATH: u32 = 4294967295;
const MAX_PN_SENTINEL: u64 = 0;
const TAG_HANDSHAKE: u64 = 0;
const TAG_OPEN: u64 = 1;
const TAG_ABANDON: u64 = 2;
const TAG_STATUS: u64 = 3;
const TAG_STREAM: u64 = 4;
const TAG_DATAGRAM: u64 = 5;
const TAG_MIGRATE: u64 = 6;
const TAG_LINK_DOWN: u64 = 7;
const TAG_LINK_UP: u64 = 8;
const TAG_PEER_CLOSED: u64 = 9;
const TAG_PEER_PENDING: u64 = 10;
const TAG_PEER_NEVER: u64 = 11;
const TAG_PEER_ABANDON: u64 = 12;
const TAG_RAISE: u64 = 13;
const TAG_CLOSE: u64 = 14;
const TAG_SETTLE: u64 = 15;
const TAG_PEER_FRAME_NONE: u64 = 16;
const PUMP_OFFSET: u64 = 100;

pub struct SealRec {
    pub level: u64,
    pub path: u32,
    pub pn: u64,
    pub key_phase: bool,
    pub phase: u64,
}

pub struct RecCrypto {
    pub inner: FakeCrypto,
    pub log: Vec<SealRec>,
    pub phase: u64,
    pub printed: usize,
}

impl RecCrypto {
    fn new(inner: FakeCrypto) -> Self {
        Self {
            inner: inner,
            log: Vec::new(),
            phase: 0,
            printed: 0,
        }
    }
}

fn level_num(level: Level) -> u64 {
    match level {
        Level::Initial => 0,
        Level::Handshake => 1,
        Level::OneRtt => 2,
        Level::ZeroRtt => 3,
    }
}

impl Crypto for RecCrypto {
    fn read(&mut self, level: Level, data: &[u8]) -> Result<(), u64> {
        self.inner.read(level, data)
    }
    fn write(&mut self) -> Option<(Level, Vec<u8>)> {
        self.inner.write()
    }
    fn handshaking(&self) -> bool {
        self.inner.handshaking()
    }
    fn peer_params(&self) -> Option<Vec<u8>> {
        self.inner.peer_params()
    }
    fn early(&self) -> Early {
        self.inner.early()
    }
    fn decide_early(&mut self, first: bool) -> Result<(), u64> {
        self.inner.decide_early(first)
    }
    fn early_params(&self) -> Option<Vec<u8>> {
        self.inner.early_params()
    }
    fn ready(&self, level: Level) -> bool {
        self.inner.ready(level)
    }
    fn retry_tag(signed: &[u8]) -> Option<[u8; 16]> {
        FakeCrypto::retry_tag(signed)
    }
    fn token_mac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
        FakeCrypto::token_mac(key, data)
    }
    fn restart(&mut self, dcid: &[u8]) {
        self.inner.restart(dcid);
    }
    fn discard(&mut self, level: Level) {
        self.inner.discard(level)
    }
    fn key_phase(&self) -> bool {
        self.inner.key_phase()
    }
    fn update_keys(&mut self) {
        self.phase += 1;
        self.inner.update_keys();
    }
    fn forget_path(&mut self, path: u32) {
        self.inner.forget_path(path);
    }
    fn seal(
        &mut self,
        level: Level,
        path: Option<u32>,
        pn: u64,
        pn_offset: usize,
        packet: &mut Vec<u8>,
    ) -> bool {
        let kp = self.inner.key_phase();
        let ok = self.inner.seal(level, path, pn, pn_offset, packet);
        if ok {
            let p = match path {
                Some(id) => id,
                None => 0u32,
            };
            self.log.push(SealRec {
                level: level_num(level),
                path: p,
                pn: pn,
                key_phase: kp,
                phase: self.phase,
            });
        }
        ok
    }
    fn open(
        &mut self,
        level: Level,
        path: Option<u32>,
        largest: Option<u64>,
        pn_offset: usize,
        packet: &mut [u8],
    ) -> Option<Opened> {
        self.inner.open(level, path, largest, pn_offset, packet)
    }
    fn random(&mut self, out: &mut [u8]) {
        self.inner.random(out)
    }
}

pub struct Rng {
    pub s: u64,
}

impl Rng {
    fn new(seed: u64) -> Self {
        Self {
            s: seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407),
        }
    }
    fn next(&mut self) -> u64 {
        self.s = self.s.wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.s >> 11
    }
    fn range(&mut self, n: u64) -> u64 {
        if n == 0 { 0 } else { self.next() % n }
    }
}

pub struct Pair {
    pub client: Connection<RecCrypto>,
    pub server: Connection<RecCrypto>,
}

pub struct Flight {
    pub at: u64,
    pub to_server: bool,
    pub route: u32,
    pub data: Vec<u8>,
}

pub struct Net {
    pub rng: Rng,
    pub delay: [u64; 4],
    pub jitter: u64,
    pub loss: u64,
    pub dup: u64,
    pub on: [bool; 4],
    pub flights: Vec<Flight>,
}

impl Net {
    fn new(seed: u64) -> Self {
        Self {
            rng: Rng::new(seed ^ 0x51ed),
            delay: [6_000, 17_000, 33_000, 52_000],
            jitter: 6_000,
            loss: 14,
            dup: 9,
            on: [true, true, true, true],
            flights: Vec::new(),
        }
    }
    fn set_on(&mut self, route: u32, value: bool) {
        if route < 4 {
            self.on[route as usize] = value;
        }
    }
    fn send(&mut self, now: u64, from_server: bool, route: u32, data: &[u8]) {
        if route >= 4 || !self.on[route as usize] {
            return;
        }
        if self.rng.range(1000) < self.loss {
            return;
        }
        let extra = if self.jitter > 0 { self.rng.range(self.jitter + 1) } else { 0 };
        let at = now.saturating_add(self.delay[route as usize]).saturating_add(extra);
        let to_server = !from_server;
        self.flights.push(Flight {
            at: at, to_server: to_server, route: route, data: data.to_vec(),
        });
        if self.rng.range(1000) < self.dup {
            let late = 1 + self.rng.range(18_000);
            self.flights.push(Flight {
                at: at.saturating_add(late), to_server: to_server,
                route: route, data: data.to_vec(),
            });
        }
    }
}

fn settle(p: &mut Pair, net: &mut Net, now: &mut u64, duration: u64) {
    let until = now.saturating_add(duration);
    let mut buf: Vec<u8> = Vec::new();
    let mut guard = 0u64;
    loop {
        guard += 1;
        assert!(guard < 4000, "network did not settle");
        loop {
            let mut best = 0usize;
            let mut found = false;
            let mut bt = 0u64;
            let mut i = 0usize;
            while i < net.flights.len() {
                if net.flights[i].at <= *now {
                    if !found || net.flights[i].at < bt {
                        found = true;
                        bt = net.flights[i].at;
                        best = i;
                    }
                }
                i += 1;
            }
            if !found {
                break;
            }
            let f = net.flights.remove(best);
            let mut data = f.data;
            if f.to_server {
                p.server.receive(*now, f.route, &mut data);
            } else {
                p.client.receive(*now, f.route, &mut data);
            }
        }
        match p.client.timeout() {
            Some(d) => if d <= *now { p.client.on_timeout(*now); },
            None => {}
        }
        match p.server.timeout() {
            Some(d) => if d <= *now { p.server.on_timeout(*now); },
            None => {}
        }
        for side in 0..2 {
            let is_server = side == 1;
            let mut calls = 0u64;
            loop {
                let result = if is_server {
                    p.server.transmit(*now, &mut buf)
                } else {
                    p.client.transmit(*now, &mut buf)
                };
                match result {
                    Some(route) => {
                        net.send(*now, is_server, route, &buf);
                        calls += 1;
                        if calls >= 64 {
                            break;
                        }
                    }
                    None => break,
                }
            }
        }
        let mut t = until;
        let mut i = 0usize;
        while i < net.flights.len() {
            if net.flights[i].at < t {
                t = net.flights[i].at;
            }
            i += 1;
        }
        match p.client.timeout() {
            Some(d) => if d > *now && d < t { t = d; },
            None => {}
        }
        match p.server.timeout() {
            Some(d) => if d > *now && d < t { t = d; },
            None => {}
        }
        if t <= *now {
            if until > *now {
                *now = until;
            } else {
                break;
            }
        } else {
            *now = t;
        }
        if *now >= until {
            break;
        }
    }
}

fn cid(seed: u8, len: usize) -> Vec<u8> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < len {
        out.push(seed.wrapping_mul(31).wrapping_add(i as u8).wrapping_add(1));
        i += 1;
    }
    out
}

fn make_pair(seed: u64, key_after: u64) -> Pair {
    let mut cc = Config::new();
    cc.max_paths = 4;
    cc.mtu = 1400;
    cc.key_update_after = key_after;
    cc.initial_rtt = 30_000;
    cc.params.max_idle_timeout = 600_000;
    cc.params.max_datagram_frame_size = 1200;
    cc.params.active_connection_id_limit = 4;
    let mut sc = cc.clone();
    sc.max_paths = 2;
    sc.params.max_idle_timeout = 600_000;
    let client_ids = Ids {
        local: cid(1, 8),
        original: cid(2, 8),
        retry: None,
        peer: None,
    };
    let server_ids = Ids {
        local: cid(3, 8),
        original: cid(2, 8),
        retry: None,
        peer: Some(cid(1, 8)),
    };
    let cp = cc.params_for(Side::Client, &client_ids);
    let sp = sc.params_for(Side::Server, &server_ids);
    let cl = RecCrypto::new(FakeCrypto::new(
        Side::Client, crate::params::encode(&cp), &client_ids.original, seed,
    ));
    let sl = RecCrypto::new(FakeCrypto::new(
        Side::Server, crate::params::encode(&sp), &server_ids.original, seed,
    ));
    Pair {
        client: Connection::client(cc, cl, client_ids, 0, 0),
        server: Connection::server(sc, sl, server_ids, 0, 0),
    }
}

fn make_net(seed: u64) -> Net {
    Net::new(seed)
}

fn snapshot(run: u64, tag: u64, p: &mut Pair) {
    let prep = p.client.prepared;
    let lmax = p.client.local_max_path_id;
    let pmax = p.client.peer_max_path_id;
    print!("S {} {} {} {} {} {}", run, tag, prep, lmax, pmax, p.client.pending.len());
    for (id, _) in &p.client.pending {
        print!(" {}", *id);
    }
    print!(" {}", p.client.paths.len());
    for (id, path) in &p.client.paths {
        let next = match path.space.sent.next_pn() {
            Some(n) => n,
            None => MAX_PN_SENTINEL,
        };
        let ab = if path.abandon_code.is_some() { 1 } else { 0 };
        print!(" {} {} {}", *id, next, ab);
    }
    let start = p.client.tls.printed;
    let end = p.client.tls.log.len();
    let mut count = 0u64;
    let mut i = start;
    while i < end {
        let rec = &p.client.tls.log[i];
        if rec.level == 2 {
            count += 1;
        }
        i += 1;
    }
    print!(" {}", count);
    let mut i = start;
    while i < end {
        let rec = &p.client.tls.log[i];
        if rec.level == 2 {
            let kp = if rec.key_phase { 1 } else { 0 };
            print!(" {} {} {} {}", rec.phase, rec.path, rec.pn, kp);
        }
        i += 1;
    }
    p.client.tls.printed = end;
    println!("");
}

fn track(p: &Pair, seen: &mut Vec<u32>, closed: &mut Vec<u32>) {
    for (id, _) in &p.client.paths {
        let mut found = false;
        let mut i = 0;
        while i < seen.len() {
            if seen[i] == *id {
                found = true;
            }
            i += 1;
        }
        if !found {
            seen.push(*id);
        }
    }
    let mut i = 0;
    while i < seen.len() {
        let id = seen[i];
        if !p.client.paths.contains_key(&id) {
            let mut was_closed = false;
            let mut j = 0;
            while j < closed.len() {
                if closed[j] == id {
                    was_closed = true;
                }
                j += 1;
            }
            if !was_closed {
                closed.push(id);
            }
        }
        i += 1;
    }
}

fn craft_frame(p: &mut Pair, now: u64, route: u32, payload: &[u8]) {
    let sentinel = p.client.paths.get(&0).map_or(route, |path| path.route);
    let mut buf: Vec<u8> = vec![0u8; 1300];
    {
        let srv = &mut p.server;
        let pn;
        let dcid: Vec<u8>;
        let kp = srv.tls.key_phase();
        match srv.paths.get_mut(&0) {
            Some(path) => {
                pn = match path.space.sent.next_pn() {
                    Some(n) => n,
                    None => return,
                };
                path.space.sent.skip();
                dcid = match path.remote_ids.current() {
                    Some(id) => id.to_vec(),
                    None => return,
                };
            }
            None => return,
        }
        let params = packet::HeaderParams {
            kind: packet::PacketType::Short,
            dcid: &dcid,
            scid: &[],
            token: &[],
            spin: false,
            key_phase: kp,
        };
        let mut writer = match packet::begin(&mut buf, &params, pn, 4, payload.len(), 16) {
            Ok(w) => w,
            Err(_) => return,
        };
        if writer.write(payload).is_err() {
            return;
        }
        let pn_offset = writer.pn_offset();
        let end = writer.finish();
        buf.truncate(end - 16);
        if !srv.tls.seal(Level::OneRtt, Some(0), pn, pn_offset, &mut buf) {
            return;
        }
    }
    let mut data = buf;
    p.client.receive(now, sentinel, &mut data);
}

fn rng_pick(r: &mut Rng, n: usize) -> usize {
    if n == 0 {
        0
    } else {
        (r.range(n as u64)) as usize
    }
}

fn main() {
    let seed_base: u64 = __SEED__;
    let mut run = 0u64;
    while run < RUNS {
        let run_seed = seed_base.wrapping_add(run.wrapping_mul(0x9e3779b97f4a7c15));
        let key_after = 2 + (run % 4);
        let mut p = make_pair(run_seed, key_after);
        let mut net = make_net(run_seed);
        let mut rng = Rng::new(run_seed ^ 0xabcd);
        let mut now = 0u64;
        // Handshake to multipath negotiated state.
        settle(&mut p, &mut net, &mut now, 2_000_000);
        snapshot(run, 0, &mut p);
        let mut seen: Vec<u32> = Vec::new();
        let mut closed: Vec<u32> = Vec::new();
        track(&p, &mut seen, &mut closed);

        let mut stream_id: Option<u64> = None;
        let mut closed_done = false;
        let mut op = 0u64;
        while op < OPS {
            let mut code = (rng.next() % 16) as u64;
            // Forced prefixes that guarantee rare situations in some runs.
            if run % 5 == 0 && op == 0 {
                code = 1;
            } else if run % 5 == 0 && op == 3 {
                code = 1;
            } else if run % 5 == 0 && op == 6 {
                code = 1;
            } else if run % 5 == 0 && op == 8 {
                code = 2;
            } else if run % 5 == 0 && op == 12 {
                code = 13;
            } else if run % 5 == 0 && op == 16 {
                code = 1;
            } else if run % 5 == 0 && op == 18 {
                code = 12;
            } else if run % 7 == 0 && op == 5 {
                code = 13;
            } else if run % 7 == 0 && op == 7 {
                code = 11;
            } else if run % 9 == 0 && op == 9 {
                code = 9;
            } else if run % 9 == 0 && op == 11 {
                code = 10;
            } else if run % 9 == 0 && op == 13 {
                code = 11;
            } else if run % 11 == 3 && op == 22 {
                code = 14;
            }

            if code == 1 {
                let route = rng.range(4) as u32;
                let result = p.client.open_path(now, route);
                let _ = result;
                snapshot(run, TAG_OPEN, &mut p);
            } else if code == 2 {
                let ids: Vec<u32> = p.client.paths.keys().copied().collect();
                let mut target = 0u32;
                if !ids.is_empty() {
                    target = ids[rng_pick(&mut rng, ids.len())];
                }
                let result = p.client.abandon_path(now, target, 0x10);
                let _ = result;
                snapshot(run, TAG_ABANDON, &mut p);
            } else if code == 3 {
                let ids: Vec<u32> = p.client.paths.keys().copied().collect();
                let mut target = 0u32;
                if !ids.is_empty() {
                    target = ids[rng_pick(&mut rng, ids.len())];
                }
                let backup = rng.range(2) == 0;
                let result = p.client.set_path_status(target, backup);
                let _ = result;
                snapshot(run, TAG_STATUS, &mut p);
            } else if code == 4 {
                let data: Vec<u8> = vec![
                    (rng.next() & 0xff) as u8,
                    (rng.next() & 0xff) as u8,
                    (rng.next() & 0xff) as u8,
                    (rng.next() & 0xff) as u8,
                ];
                let id = match stream_id {
                    Some(s) => s,
                    None => {
                        let opened = p.client.streams().open(Dir::Bi);
                        match opened {
                            Some(s) => {
                                stream_id = Some(s);
                                s
                            }
                            None => 0,
                        }
                    }
                };
                if stream_id.is_some() {
                    let _ = p.client.streams().write(id, &data);
                    if rng.range(8) == 0 {
                        let _ = p.client.streams().finish(id);
                        stream_id = None;
                    }
                }
                snapshot(run, TAG_STREAM, &mut p);
            } else if code == 5 {
                let len = 1 + rng.range(24) as usize;
                let mut data: Vec<u8> = Vec::new();
                let mut i = 0;
                while i < len {
                    data.push((rng.next() & 0xff) as u8);
                    i += 1;
                }
                let _ = p.client.send_datagram(data, true);
                snapshot(run, TAG_DATAGRAM, &mut p);
            } else if code == 6 {
                let ids: Vec<u32> = p.client.paths.keys().copied().collect();
                let mut target = 0u32;
                if !ids.is_empty() {
                    target = ids[rng_pick(&mut rng, ids.len())];
                }
                let new_route = rng.range(4) as u32;
                let received = rng.range(2000) + 100;
                p.client.migrate(now, target, new_route, received);
                snapshot(run, TAG_MIGRATE, &mut p);
            } else if code == 7 {
                let route = rng.range(4) as u32;
                net.set_on(route, false);
                snapshot(run, TAG_LINK_DOWN, &mut p);
            } else if code == 8 {
                let route = rng.range(4) as u32;
                net.set_on(route, true);
                snapshot(run, TAG_LINK_UP, &mut p);
            } else if code == 9 {
                if !closed.is_empty() {
                    let target = closed[rng_pick(&mut rng, closed.len())];
                    let seq = 1000 + rng.range(1000);
                    let id = [
                        0x51u8, (seq & 0xff) as u8, 0x52, ((seq >> 8) & 0xff) as u8,
                        0x53, 0x54, 0x55, 0x56,
                    ];
                    let token = [0x77u8; 16];
                    let mut payload: Vec<u8> = Vec::new();
                    let ok = encode::new_connection_id(
                        &mut payload, 1100, Some(target), seq, 0, &id, &token,
                    );
                    if ok {
                        let route = p.client.paths.get(&0).map_or(0, |x| x.route);
                        craft_frame(&mut p, now, route, &payload);
                    }
                    snapshot(run, TAG_PEER_CLOSED, &mut p);
                } else {
                    snapshot(run, TAG_PEER_FRAME_NONE, &mut p);
                }
            } else if code == 10 {
                let ids: Vec<u32> = p.client.pending.keys().copied().collect();
                if !ids.is_empty() {
                    let target = ids[rng_pick(&mut rng, ids.len())];
                    let seq = 2000 + rng.range(1000);
                    let id = [
                        0x61u8, (seq & 0xff) as u8, 0x62, ((seq >> 8) & 0xff) as u8,
                        0x63, 0x64, 0x65, 0x66,
                    ];
                    let token = [0x88u8; 16];
                    let mut payload: Vec<u8> = Vec::new();
                    let ok = encode::new_connection_id(
                        &mut payload, 1100, Some(target), seq, 0, &id, &token,
                    );
                    if ok {
                        let route = p.client.paths.get(&0).map_or(0, |x| x.route);
                        craft_frame(&mut p, now, route, &payload);
                    }
                    snapshot(run, TAG_PEER_PENDING, &mut p);
                } else {
                    snapshot(run, TAG_PEER_FRAME_NONE, &mut p);
                }
            } else if code == 11 {
                let mut candidates: Vec<u32> = Vec::new();
                let prepared = p.client.prepared;
                let lmax = p.client.local_max_path_id;
                let mut id = prepared + 1;
                while id <= lmax {
                    if !p.client.pending.contains_key(&id)
                        && !p.client.paths.contains_key(&id)
                    {
                        candidates.push(id);
                    }
                    id += 1;
                }
                if !candidates.is_empty() {
                    let target = candidates[rng_pick(&mut rng, candidates.len())];
                    let seq = 3000 + rng.range(1000);
                    let idb = [
                        0x71u8, (seq & 0xff) as u8, 0x72, ((seq >> 8) & 0xff) as u8,
                        0x73, 0x74, 0x75, 0x76,
                    ];
                    let token = [0x99u8; 16];
                    let mut payload: Vec<u8> = Vec::new();
                    let ok = encode::new_connection_id(
                        &mut payload, 1100, Some(target), seq, 0, &idb, &token,
                    );
                    if ok {
                        let route = p.client.paths.get(&0).map_or(0, |x| x.route);
                        craft_frame(&mut p, now, route, &payload);
                    }
                    snapshot(run, TAG_PEER_NEVER, &mut p);
                } else {
                    snapshot(run, TAG_PEER_FRAME_NONE, &mut p);
                }
            } else if code == 12 {
                let prepared = p.client.prepared;
                let mut ids: Vec<u32> = Vec::new();
                for (id, _) in &p.client.pending {
                    if *id <= prepared {
                        ids.push(*id);
                    }
                }
                if !ids.is_empty() {
                    let target = ids[rng_pick(&mut rng, ids.len())];
                    let mut payload: Vec<u8> = Vec::new();
                    let ok = encode::numbers(
                        &mut payload, 200, &[0x3e75u64, target as u64, 0u64],
                    );
                    if ok {
                        let route = p.client.paths.get(&0).map_or(0, |x| x.route);
                        craft_frame(&mut p, now, route, &payload);
                    }
                    snapshot(run, TAG_PEER_ABANDON, &mut p);
                } else {
                    snapshot(run, TAG_PEER_FRAME_NONE, &mut p);
                }
            } else if code == 13 {
                let value = p.client.peer_max_path_id + 1 + (rng.range(3) as u32);
                let value = if value > 14 { 14 } else { value };
                let mut payload: Vec<u8> = Vec::new();
                let ok = encode::numbers(
                    &mut payload, 200, &[0x3e7au64, value as u64],
                );
                if ok {
                    let route = p.client.paths.get(&0).map_or(0, |x| x.route);
                    craft_frame(&mut p, now, route, &payload);
                }
                snapshot(run, TAG_RAISE, &mut p);
            } else if code == 14 {
                if !closed_done
                    && p.client.paths.len() >= 2
                    && run % 11 == 3
                {
                    p.client.close(now, 0, b"bye");
                    closed_done = true;
                    snapshot(run, TAG_CLOSE, &mut p);
                } else {
                    snapshot(run, TAG_SETTLE, &mut p);
                }
            } else {
                snapshot(run, TAG_SETTLE, &mut p);
            }

            // Network activity after every operation.
            let duration = 60_000 + rng.range(440_000);
            settle(&mut p, &mut net, &mut now, duration);
            snapshot(run, code + PUMP_OFFSET, &mut p);
            track(&p, &mut seen, &mut closed);

            if closed_done {
                // Let the close go out and the remaining close paths drain.
                let _ = stream_id;
                break;
            }
            op += 1;
        }
        run += 1;
    }
    println!("done");
}
'''

class CheckError(Exception):
    pass

class SetupError(Exception):
    pass


def instrument_sources(files: dict[str, str]) -> None:
    """Add counters for non-eliciting (ACK-only) seals and off-route responses, and the numbers left unused."""
    cs = files["connection_send.rt"]
    old = "            } else {\n                s.sent.skip();\n                s.non_eliciting = s.non_eliciting.saturating_add(1);\n            }\n"
    new = "            } else {\n                println!(\"A {}\", pn);\n                s.sent.skip();\n                s.non_eliciting = s.non_eliciting.saturating_add(1);\n            }\n"
    if cs.count(old) != 1:
        raise SetupError("instrumentation target (record_sent skip) not found once")
    cs = cs.replace(old, new)
    old2 = "        self.record_sent(id, now, built, false);\n        Some(route)\n"
    new2 = "        self.record_sent(id, now, built, false);\n        if answer.is_some() {\n            println!(\"P {}\", path);\n        }\n        Some(route)\n"
    if cs.count(old2) != 1:
        raise SetupError("instrumentation target (transmit_off_route) not found once")
    cs = cs.replace(old2, new2)
    old3 = "            self.space_mut(id)?.sent.omit(u64::from_be_bytes(random));\n"
    new3 = ("            let unused = self.space(id)?.sent.next_pn()?;\n" + old3 +
            "            if self.side == Side::Client && self.space(id)?.sent.next_pn()? > unused {\n"
            "                println!(\"O {} {}\", Self::path_id(id), unused);\n            }\n")
    if cs.count(old3) != 1:
        raise SetupError("instrumentation target (start_packet omit) not found once")
    cs = cs.replace(old3, new3)
    files["connection_send.rt"] = cs


def mutate_sources(files: dict[str, str], number: int) -> str:
    """Apply one mutation to the temporary copy; return its label."""
    if number == 1:
        cs = files["connection_send.rt"]
        old = "        if path > self.prepared && !self.pending.contains_key(&path) {\n"
        new = "        if !self.pending.contains_key(&path) {\n"
        if cs.count(old) != 1:
            raise SetupError("mutation (a) target unused_path not found once")
        files["connection_send.rt"] = cs.replace(old, new)
        return "unused_path creates an entry for a closed ID"
    if number == 2:
        rc = files["recovery.rt"]
        old = "    pub fn skip(&mut self) {\n        assert!(self.next_pn().is_some());\n        self.next += 1;\n    }\n"
        new = "    pub fn skip(&mut self) {\n        assert!(self.next_pn().is_some());\n    }\n"
        if rc.count(old) != 1:
            raise SetupError("mutation (b) target skip not found once")
        files["recovery.rt"] = rc.replace(old, new)
        return "skip does not use up a number"
    if number == 3:
        cs = files["connection_send.rt"]
        old = "Some(Self::path_id(id))"
        if cs.count(old) == 0:
            raise SetupError("mutation (c) target crypto_path not found")
        files["connection_send.rt"] = cs.replace(old, "Some(0u32)")
        return "every packet is sealed with path 0"
    if number == 4:
        cs = files["connection_send.rt"]
        old = "            self.local_max_path_id += 1;\n"
        new = "            self.local_max_path_id += 2;\n"
        if cs.count(old) != 1:
            raise SetupError("mutation (d) target finalize_path not found once")
        files["connection_send.rt"] = cs.replace(old, new)
        return "finalize_path raises the limit by two"
    if number == 5:
        cs = files["connection_send.rt"]
        old = "        if let Some(s) = self.space_mut(id) {\n            s.sent.skip();\n        }\n"
        new = "        if let Some(s) = self.space_mut(id) {\n            let _ = s.non_eliciting;\n        }\n"
        if cs.count(old) != 1:
            raise SetupError("mutation (e) target build_close_packet skip not found once")
        files["connection_send.rt"] = cs.replace(old, new)
        return "the close packet does not take a number"
    raise SetupError(f"unknown mutation {number}")


def driver_source(runs: int, ops: int) -> str:
    return (DRIVER_TEMPLATE
            .replace("__RUNS__", str(runs))
            .replace("__OPS__", str(ops))
            .replace("__SEED__", str(SEED))
            .replace("__MODULES__", "\n".join(f"mod {Path(name).stem};" for name in MODULES)))


# ---------------------------------------------------------------------------
# Python transcription of proof/src/Nonce.antt, written from the brief's text.

class Model:
    __slots__ = ("prepared", "local_max", "peer_max", "pending", "open",
                 "phase", "started", "sealed")

    def __init__(self, limit: int, peer_limit: int) -> None:
        self.prepared = 0
        self.local_max = limit
        self.peer_max = peer_limit
        self.pending: set[int] = set()
        self.open: dict[int, list] = {0: [0, False]}
        self.phase = 0
        self.started: list[int] = []
        self.sealed: list[tuple[int, int, int]] = []

    def copy(self) -> "Model":
        m = Model.__new__(Model)
        m.prepared = self.prepared
        m.local_max = self.local_max
        m.peer_max = self.peer_max
        m.pending = set(self.pending)
        m.open = {k: [v[0], v[1]] for k, v in self.open.items()}
        m.phase = self.phase
        m.started = list(self.started)
        m.sealed = list(self.sealed)
        return m

    def summary(self):
        return (self.prepared, self.local_max, self.peer_max,
                tuple(sorted(self.pending)),
                tuple(sorted((p, self.open[p][0], self.open[p][1])
                             for p in self.open)))

    def summary_with_phase(self):
        return self.summary() + (self.phase,)


def step_event(m: Model, kind: str, arg: int | None = None) -> None:
    """One model event, refusing an event with no effect only where noted by caller."""
    if kind == "prepare":
        if m.prepared < m.local_max and m.prepared < m.peer_max:
            nid = m.prepared + 1
            if nid not in m.pending:
                m.pending.add(nid)
            m.prepared += 1
    elif kind == "peerFrame":
        p = int(arg)
        if p > m.local_max:
            pass
        elif p > m.prepared and p not in m.pending:
            m.pending.add(p)
    elif kind == "raise":
        m.peer_max = max(m.peer_max, int(arg))
    elif kind == "start":
        p = int(arg)
        if p in m.pending and p <= m.prepared:
            m.pending.remove(p)
            m.open[p] = [0, False]
            m.started.append(p)
    elif kind == "seal":
        p = int(arg)
        if p in m.open and not m.open[p][1]:
            n = m.open[p][0]
            m.sealed.append((m.phase, p, n))
            m.open[p][0] = n + 1
    elif kind == "update":
        m.phase += 1
    elif kind == "abandon":
        p = int(arg)
        if p in m.open:
            m.open[p][1] = True
    elif kind == "finish":
        p = int(arg)
        if p in m.open and m.open[p][1]:
            del m.open[p]
            m.local_max += 1
    else:
        raise CheckError(f"unknown model event {kind}")


def count_path(m: Model, p: int) -> int:
    return sum(1 for (_, q, _) in m.sealed if q == p)


def parse_snapshot(line: str):
    parts = line.split()
    if parts[0] != "S":
        raise CheckError("bad snapshot line")
    vals = [int(x) for x in parts[1:]]
    if len(vals) < 8:
        raise CheckError("short snapshot")
    run, tag, prep, lmax, pmax, npend = vals[:6]
    at = 6
    if at + npend + 1 > len(vals):
        raise CheckError("truncated pending list")
    pending = tuple(vals[at:at + npend])
    at += npend
    nopen = vals[at]
    at += 1
    if at + 3 * nopen + 1 > len(vals):
        raise CheckError("truncated open list")
    open_map = {}
    for _ in range(nopen):
        pid, nxt, ab = vals[at:at + 3]
        if pid in open_map:
            raise CheckError("duplicate open path in snapshot")
        open_map[pid] = (nxt, bool(ab))
        at += 3
    nseal = vals[at]
    at += 1
    if at + 4 * nseal != len(vals):
        raise CheckError("bad seal list length")
    seals = []
    for _ in range(nseal):
        phase, path, pn, kp = vals[at:at + 4]
        seals.append((phase, path, pn, bool(kp)))
        at += 4
    if pending != tuple(sorted(pending)):
        raise CheckError("pending IDs not sorted")
    if list(open_map.keys()) != sorted(open_map.keys()):
        raise CheckError("open IDs not sorted")
    return {
        "run": run, "tag": tag, "prepared": prep, "local_max": lmax,
        "peer_max": pmax, "pending": set(pending), "open": open_map,
        "seals": seals,
    }


def add_unused(seals, unused, phase: int) -> None:
    """Put the numbers left unused among the seals, each before the packet that got the next number."""
    for path, pn in unused:
        after = [i for i, (_, p, n, _) in enumerate(seals) if p == path and n > pn]
        at = after[0] if after else len(seals)
        near = seals[at] if after else seals[-1] if seals else (phase, 0, 0, False)
        seals.insert(at, (near[0], path, pn, near[3]))


def explain(old: Model, snap, check_phase: bool = True):
    """Find a model event sequence from old to snap; return (events, new model)."""
    # Quick identical-state path.
    same = (old.prepared == snap["prepared"] and old.local_max == snap["local_max"]
            and old.peer_max == snap["peer_max"]
            and old.pending == snap["pending"]
            and {p: (v[0], v[1]) for p, v in old.open.items()} == snap["open"])
    if same and not snap["seals"]:
        return [], old

    if snap["prepared"] < old.prepared:
        raise CheckError("prepared went backwards")
    if snap["local_max"] < old.local_max:
        raise CheckError("local maximum went backwards")
    if snap["peer_max"] < old.peer_max:
        raise CheckError("peer maximum went backwards")

    k_prep = snap["prepared"] - old.prepared
    k_finish = snap["local_max"] - old.local_max
    old_open = set(old.open)
    new_open = set(snap["open"])
    removed_open = old_open - new_open
    added_open = new_open - old_open
    transient = (old.pending - snap["pending"]) - added_open
    if k_finish != len(removed_open) + len(transient):
        raise CheckError(
            f"localMax grew by {k_finish} but only {len(removed_open)} open "
            f"and {len(transient)} pending paths could have finished")
    if len(transient) and (transient & old_open):
        raise CheckError("a path is both open and transient")

    abandon_needed = set()
    for p in removed_open:
        if not old.open[p][1]:
            abandon_needed.add(p)
    for p in transient:
        abandon_needed.add(p)
    for p in added_open:
        if snap["open"][p][1]:
            abandon_needed.add(p)
    for p in (old_open & new_open):
        if not old.open[p][1] and snap["open"][p][1]:
            abandon_needed.add(p)
        if old.open[p][1] and not snap["open"][p][1]:
            raise CheckError("abandoned flag went back to false")

    peer_frames = sorted(p for p in (snap["pending"] - old.pending)
                         if p > snap["prepared"])
    starts = sorted(added_open | transient)
    finishes = sorted(removed_open | transient)
    raises = [snap["peer_max"]] if snap["peer_max"] > old.peer_max else []
    seals = snap["seals"]

    # Structural actions as immutable tuples.
    actions = []
    for val in raises:
        actions.append(("raise", val))
    for _ in range(k_prep):
        actions.append(("prepare", None))
    for p in peer_frames:
        actions.append(("peerFrame", p))
    for p in starts:
        actions.append(("start", p))
    for p in abandon_needed:
        actions.append(("abandon", p))
    for p in finishes:
        actions.append(("finish", p))

    dead = set()
    full = (1 << len(actions)) - 1

    def key(m: Model, used: int, seal_i: int):
        return (m.summary_with_phase(), used, seal_i)

    def dfs(m: Model, used: int, seal_i: int):
        k = key(m, used, seal_i)
        if k in dead:
            return None
        # If all structural actions and seals are applied, compare.
        if used == full and seal_i == len(seals):
            if (m.prepared == snap["prepared"]
                    and m.local_max == snap["local_max"]
                    and m.peer_max == snap["peer_max"]
                    and m.pending == snap["pending"]
                    and {p: (v[0], v[1]) for p, v in m.open.items()} == snap["open"]):
                return [], m
            dead.add(k)
            return None

        # Try the next seal first when it is ready (keeps seal order).
        if seal_i < len(seals):
            phase, path, pn, _kp = seals[seal_i]
            if m.phase > phase:
                dead.add(k)
                return None
            if (m.phase <= phase and path in m.open
                    and not m.open[path][1] and m.open[path][0] == pn):
                m2 = m.copy()
                evs = []
                while m2.phase < phase:
                    step_event(m2, "update")
                    evs.append(("update", None))
                if m2.open[path][0] == pn and not m2.open[path][1]:
                    step_event(m2, "seal", path)
                    evs.append(("seal", path))
                    res = dfs(m2, used, seal_i + 1)
                    if res is not None:
                        return evs + res[0], res[1]
            # If phase == phase but path not ready, structural actions may help.
            if m.phase > phase:
                dead.add(k)
                return None

        # Try structural actions that are applicable now.
        for idx, (kind, arg) in enumerate(actions):
            if used & (1 << idx):
                continue
            m2 = m.copy()
            before = m2.summary_with_phase()
            step_event(m2, kind, arg)
            if m2.summary_with_phase() == before:
                continue
            res = dfs(m2, used | (1 << idx), seal_i)
            if res is not None:
                return [(kind, arg)] + res[0], res[1]

        dead.add(k)
        return None

    res = dfs(old.copy(), 0, 0)
    if res is None:
        raise CheckError(
            f"snapshot tag {snap['tag']}: no sequence of model events explains "
            f"old={old.summary()} phase={old.phase} new=(prepared={snap['prepared']}, "
            f"localMax={snap['local_max']}, peerMax={snap['peer_max']}, "
            f"pending={sorted(snap['pending'])}, open={snap['open']}, "
            f"seals={snap['seals']})")
    return res


def build_and_run(mutate: int = 0, runs: int = RUNS, ops: int = OPS):
    if not Path(RATTLE_BUILD[-1]).is_file():
        raise SetupError(f"Rattle build not found: {RATTLE_BUILD[-1]}")
    files = {}
    for name in MODULES:
        path = SRC / name
        if not path.is_file():
            raise SetupError(f"missing Rattle module: {path}")
        for file in [path, *path.with_suffix("").glob("*.rt")]:
            files[file.relative_to(SRC).as_posix()] = file.read_text(encoding="utf-8")
    instrument_sources(files)
    label = ""
    if mutate:
        label = mutate_sources(files, mutate)
    WORK.mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="nonce-check-", dir=WORK) as temp:
        root = Path(temp)
        for name, text in files.items():
            root.joinpath(name).parent.mkdir(exist_ok=True)
            root.joinpath(name).write_text(text, encoding="utf-8", newline="\n")
        root.joinpath("driver.rt").write_text(driver_source(runs, ops),
                                              encoding="utf-8", newline="\n")
        try:
            built = subprocess.run(
                [*RATTLE_BUILD, "driver.rt", "out.exe"], cwd=root,
                capture_output=True, text=True, encoding="utf-8", errors="replace",
                timeout=45)
        except subprocess.TimeoutExpired as exc:
            raise SetupError("Rattle build timed out") from exc
        if built.returncode:
            raise SetupError(
                f"Rattle build failed ({built.returncode}):\n"
                f"{built.stdout[-2000:]}{built.stderr[-2000:]}")
        exe = root / "out.exe"
        if not exe.is_file():
            raise SetupError("Rattle build produced no executable")
        try:
            result = subprocess.run(
                [str(exe)], cwd=root, capture_output=True, text=True,
                encoding="utf-8", errors="replace", timeout=30)
        except subprocess.TimeoutExpired as exc:
            raise CheckError("driver timed out") from exc
        if result.returncode:
            raise CheckError(
                f"driver exited {result.returncode}:\n"
                f"{result.stdout[-2000:]}{result.stderr[-2000:]}")
    return result.stdout, label


def check_output(stdout: str, strict: bool = True):
    lines = stdout.splitlines()
    if not lines or lines[-1] != "done":
        raise CheckError("driver output did not end with done")
    events_count: Counter = Counter()
    situations: Counter = Counter()
    histories = 0
    ack_only = 0
    off_route = 0
    unused: list[tuple[int, int]] = []

    current_run = -1
    initial: Model | None = None
    model: Model | None = None
    closed_good: set[int] = set()
    ever_open: set[int] = set()
    silent_counts: dict[int, int] = {}
    run_ever_open: set[int] = set()
    states_seen = 0

    def record_state(m: Model) -> None:
        nonlocal states_seen
        states_seen += 1
        # Theorem 5: open + pending at most initial localMax + 1.
        if len(m.open) + len(m.pending) > INITIAL_LIMIT + 1:
            raise CheckError(
                f"paths bound broken: open={sorted(m.open)} pending={sorted(m.pending)}")
        # Theorem 1: no repeated path and packet number in sealed.
        if len(m.sealed) != len(set((p, n) for (_, p, n) in m.sealed)):
            raise CheckError("a path and packet number was sealed twice")
        # Theorem 2: started IDs unique and path 0 never started.
        if len(m.started) != len(set(m.started)) or 0 in m.started:
            raise CheckError("a path ID was started twice or path 0 was started")
        # Theorem 3: closed paths never come back.
        for p in list(ever_open - set(m.open)):
            closed_good.add(p)
        for p in closed_good:
            if p in m.open or p in m.pending:
                raise CheckError(f"closed path {p} came back")
        # Theorem 4: silence after abandon.
        for p in list(ever_open):
            is_silent = ((p in m.open and m.open[p][1])
                         or (p in ever_open and p not in m.open))
            if is_silent:
                if p not in silent_counts:
                    silent_counts[p] = count_path(m, p)
                elif count_path(m, p) != silent_counts[p]:
                    raise CheckError(f"sealed entry added for silent path {p}")
            elif p in silent_counts:
                # Silent may only stay silent in this model; a wake-up costs a seal.
                if count_path(m, p) != silent_counts[p]:
                    raise CheckError(f"silent path {p} gained a seal")

    def start_run(run: int) -> None:
        nonlocal current_run, initial, model, closed_good, ever_open, silent_counts, run_ever_open
        current_run = run
        initial = Model(INITIAL_LIMIT, PEER_INITIAL_LIMIT)
        model = initial.copy()
        closed_good = set()
        ever_open = {0}
        silent_counts = {}
        run_ever_open = {0}
        record_state(model)

    def apply_event(kind: str, arg) -> None:
        nonlocal model
        m = model
        # Special checks before applying.
        if kind == "seal":
            p = int(arg)
            if p not in m.open or m.open[p][1]:
                raise CheckError("model seal on a path not open and active")
        if kind == "start":
            p = int(arg)
            if any(q < p for q in m.pending):
                situations["opened_out_of_order"] += 1
            if p in ever_open:
                raise CheckError("path started twice")
        if kind == "update":
            if len(m.open) >= 2:
                situations["key_update_several_open_paths"] += 1
        step_event(m, kind, arg)
        events_count[kind] += 1
        if kind == "start":
            ever_open.add(int(arg))
            run_ever_open.add(int(arg))
            if len(run_ever_open) >= 4:
                situations["run_used_four_paths"] += 1
        if kind == "finish":
            pass
        record_state(m)

    for line in lines[:-1]:
        if line.startswith("A "):
            ack_only += 1
            continue
        if line.startswith("P "):
            off_route += 1
            continue
        if line.startswith("O "):
            path, pn = map(int, line.split()[1:])
            unused.append((path, pn))
            continue
        if not line.startswith("S "):
            raise CheckError(f"unexpected driver line: {line[:80]!r}")
        snap = parse_snapshot(line)
        run = snap["run"]
        if run != current_run:
            if model is not None:
                histories += 1
            start_run(run)
        add_unused(snap["seals"], unused, model.phase)
        situations["number_left_unused"] += len(unused)
        unused = []
        tag = snap["tag"]
        if tag == TAG_HANDSHAKE:
            if model.summary() != Model(INITIAL_LIMIT, PEER_INITIAL_LIMIT).summary():
                raise CheckError("handshake snapshot is not the first of its run")
        # Count operation situations by tag.
        base_tag = tag % PUMP_OFFSET if tag < PUMP_OFFSET else tag - PUMP_OFFSET
        # (tags 0..15 are direct; pump tags are 100..115)
        direct_tag = tag if tag < PUMP_OFFSET else tag - PUMP_OFFSET
        if direct_tag == TAG_PEER_CLOSED and tag < PUMP_OFFSET:
            situations["peer_frame_closed"] += 1
        if direct_tag == TAG_PEER_PENDING and tag < PUMP_OFFSET:
            situations["peer_frame_pending"] += 1
        if direct_tag == TAG_PEER_NEVER and tag < PUMP_OFFSET:
            situations["peer_frame_never_used"] += 1
        if direct_tag == TAG_PEER_ABANDON and tag < PUMP_OFFSET:
            situations["peer_abandon_frame"] += 1
        if direct_tag == TAG_ABANDON and tag < PUMP_OFFSET:
            situations["local_abandon_call"] += 1
        if tag == TAG_CLOSE + PUMP_OFFSET:
            distinct = {s[1] for s in snap["seals"]}
            if len(distinct) >= 2:
                situations["close_on_several_paths"] += 1
        events, new_model = explain(model, snap)
        for kind, arg in events:
            if kind == "peerFrame" and direct_tag == TAG_PEER_NEVER and tag < PUMP_OFFSET:
                situations["peer_never_created_pending"] += 1
            if kind == "abandon" and direct_tag == TAG_PEER_ABANDON and tag < PUMP_OFFSET:
                situations["peer_abandon_abandon_event"] += 1
            apply_event(kind, arg)
        # explain returned a model built separately; replay yields the same state.
        if model.summary() != new_model.summary() or model.phase != new_model.phase:
            raise CheckError("replayed model disagrees with explained model")
        model = new_model
        # Ensure our record_state bookkeeping saw the model already; it did per event.
        if not events:
            record_state(model)
    if model is not None:
        histories += 1

    events_count["ack_only_packets"] = ack_only
    situations["ack_only_packets"] = ack_only
    situations["path_response_other_route"] = off_route
    situations["peer_responded_other_route"] = off_route
    events_count["snapshots"] = states_seen
    events_count["runs"] = histories

    # Required situations.
    required = ("peer_frame_closed", "peer_frame_pending", "peer_frame_never_used",
                "peer_never_created_pending", "opened_out_of_order",
                "local_abandon_call", "peer_abandon_frame", "peer_abandon_abandon_event",
                "close_on_several_paths", "ack_only_packets",
                "path_response_other_route", "key_update_several_open_paths",
                "run_used_four_paths", "number_left_unused")
    if strict:
        missing = [k for k in required if situations[k] == 0]
        if missing:
            raise CheckError("required situation did not happen: " + ", ".join(missing))
        for kind in ("prepare", "peerFrame", "raise", "start", "seal", "update",
                     "abandon", "finish"):
            if events_count[kind] < 100:
                raise CheckError(f"model event {kind} occurred only {events_count[kind]} times")
    return events_count, situations


def print_counts(events_count: Counter, situations: Counter) -> None:
    print("model event counts:")
    for key in ("prepare", "peerFrame", "raise", "start", "seal", "update",
                "abandon", "finish", "snapshots", "runs"):
        print(f"  {key}: {events_count[key]}")
    print("situation counts:")
    for key in ("peer_frame_closed", "peer_frame_pending", "peer_frame_never_used",
                "peer_never_created_pending", "opened_out_of_order",
                "local_abandon_call", "peer_abandon_frame",
                "peer_abandon_abandon_event", "close_on_several_paths",
                "ack_only_packets", "path_response_other_route",
                "key_update_several_open_paths", "run_used_four_paths", "number_left_unused"):
        print(f"  {key}: {situations[key]}")


MUT_RUNS = 45
MUT_OPS = 55


def run_check(mutate: int = 0, runs: int = RUNS, ops: int = OPS,
              strict: bool = True):
    stdout, label = build_and_run(mutate, runs, ops)
    events_count, situations = check_output(stdout, strict)
    return events_count, situations, label


def main() -> int:
    args = sys.argv[1:]
    if args not in ([], ["--mutate"]):
        print("usage: check_nonce.py [--mutate]", file=sys.stderr)
        return 2
    if args == ["--mutate"]:
        for number in range(1, 6):
            try:
                run_check(number, runs=MUT_RUNS, ops=MUT_OPS, strict=False)
            except SetupError as exc:
                print(f"check_nonce setup failed: {exc}", file=sys.stderr)
                return 1
            except CheckError as exc:
                print(f"mutation {number} detected: {exc}")
            else:
                print(f"mutation {number} was not detected", file=sys.stderr)
                return 1
        return 0
    try:
        events_count, situations, _ = run_check(0)
    except SetupError as exc:
        print(f"check_nonce setup failed: {exc}", file=sys.stderr)
        return 1
    except CheckError as exc:
        print(f"check_nonce failed: {exc}", file=sys.stderr)
        return 1
    print("nonce model matches Rattle connection engine")
    print_counts(events_count, situations)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
