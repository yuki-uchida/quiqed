# Design of TLS 1.3 and packet protection

[日本語](tls.ja.md)

The common design of `rattle/tls/` and `blood/tls/`. The names of types and functions are settled here. What is inside them is written from the specifications, separately for each version and without a look at the source of the other. A misreading in one then shows when it talks to the other, or in the questions that both are asked.

This covers TLS 1.3 over QUIC only. There is no record layer, no TLS 1.2 and no client certificate. 0-RTT is described in [early-data.md](early-data.md).

| Item | What is supported |
|---|---|
| Cipher suites | `TLS_AES_128_GCM_SHA256`, `TLS_AES_256_GCM_SHA384`, `TLS_CHACHA20_POLY1305_SHA256` |
| Key exchange | `X25519MLKEM768`, `x25519`, `secp256r1`, `secp384r1`. A client sends shares for the first two from the start, and for the others when a `HelloRetryRequest` asks for them |
| Signatures | `ecdsa_secp256r1_sha256`, `ecdsa_secp384r1_sha384`, `ed25519`, `rsa_pss_rsae_sha256/384/512`. In certificates only, also `rsa_pkcs1_sha256/384/512` |
| Extensions | `server_name`, `supported_groups`, `signature_algorithms`, `application_layer_protocol_negotiation`, `supported_versions`, `key_share`, `cookie`, `quic_transport_parameters`. A client also sends `signature_algorithms_cert`, and lists the signatures that are for certificates only there and nowhere else. A server has a single certificate chain to choose from, so it reads this extension and does not use it. For [resumption](#session-resumption), `psk_key_exchange_modes` and `pre_shared_key` |
| Certificates | Either by following the chain to a trusted certificate, or by naming the SHA-256 of the server's own certificate (under the same conditions as `serverCertificateHashes` of WebTransport) |

## Modules

The lower a module stands, the less it depends on others. None of them has I/O, a clock or random numbers of its own. The caller passes these in.

| Module | What it does |
|---|---|
| `session` | Puts the handshake and the protection together and implements the trait `Crypto` of `engine/crypto` |
| `client`, `server` | The steps of the handshake. They take messages, and give the messages to answer with and the new secrets |
| `resumption` | Sealing tickets, and reading and writing `pre_shared_key` |
| `messages` | Reading and writing handshake messages |
| `protection` | Protection of packets and headers, key updates, the nonce for each path |
| `retry` | The integrity tag of Retry packets and the HMAC of their tokens |
| `schedule` | Derivation of the secrets |
| `x509` | Reads certificates and decides whether to trust them |
| `signature` | Public and private keys, signing and verifying |
| `der` | Reading DER |

## Function signatures

They are shown as Rattle writes them. Blood has the same names and meanings in its own usual form (`fails`, `Option`, lengths as `u64`).

```rust
// signature. The numbers of TLS are constants here
pub trait Random { fn fill(&mut self, out: &mut [u8]); }        // Bytes nobody can guess
impl PublicKey {
    pub fn from_spki(der: &[u8]) -> Option<PublicKey>;          // SubjectPublicKeyInfo
    pub fn verify(&self, scheme: u16, message: &[u8], signature: &[u8]) -> bool; // scheme is a number of TLS. False if it does not fit the key. rsa_pkcs1 passes too, so for CertificateVerify it has to be refused before the call
    pub fn verify_ecdsa(&self, alg: Alg, message: &[u8], signature: &[u8]) -> bool; // Because signatures of certificates name no curve
}
impl SigningKey {
    pub fn from_pkcs8(der: &[u8]) -> Option<SigningKey>;        // P-256, P-384, Ed25519, RSA (2048 to 4096 bits)
    pub fn schemes(&self) -> &'static [u16];                    // The signatures it can make, the preferred first
    pub fn sign<R: Random>(&self, scheme: u16, message: &[u8], random: &mut R) -> Option<Vec<u8>>;
    pub fn public_key(&self) -> PublicKey;                      // To see whether a certificate belongs to this key
}

// x509
pub enum Trust { Roots(Vec<Vec<u8>>), Fingerprints(Vec<[u8; 32]>) }
pub enum Name { Dns(Vec<u8>), Ip(Vec<u8>) }                     // Ip has 4 or 16 bytes
pub fn verify_server(trust: &Trust, name: &Name, now: u64, chain: &[Vec<u8>]) -> Result<PublicKey, u8>; // Err is an alert of TLS

// schedule
pub enum Suite { Aes128GcmSha256, Aes256GcmSha384, ChaCha20Poly1305Sha256 }  // code(), from_code(), hash(), key_len()
pub struct Secret(Digest);                       // Overwritten when it is dropped. new(), as_slice(). Blood keeps a plain Digest
pub struct Secrets { pub client: Secret, pub server: Secret }
pub fn expand_label(alg: Alg, secret: &[u8], label: &[u8], context: &[u8], out: &mut [u8]) -> bool;
pub fn initial(dcid: &[u8]) -> Secrets;
impl Schedule {
    pub fn new(alg: Alg) -> Schedule;
    pub fn handshake(&mut self, shared: &[u8], transcript: &Digest) -> Secrets;
    pub fn application(&mut self, transcript: &Digest) -> Secrets;
    // Resumption
    pub fn resuming(alg: Alg, psk: &[u8]) -> Schedule;
    pub fn binder(&self, transcript: &Digest) -> Digest;        // Only right after resuming. The finished of "res binder"
    pub fn early(&self, transcript: &[u8]) -> Secret;           // Only right after resuming. "c e traffic"
    pub fn resumption(&self, transcript: &Digest) -> Secret;    // Only after application. "res master"
}
pub fn ticket_secret(alg: Alg, resumption: &Secret, nonce: &[u8]) -> Secret; // "resumption"
pub fn finished(alg: Alg, secret: &Secret, transcript: &Digest) -> Digest;
pub fn next(alg: Alg, secret: &Secret) -> Secret;               // "quic ku"

// protection. It has the keys of both directions for each level
impl Protection {
    pub fn new(side: Side, dcid: &[u8]) -> Protection;          // With the Initial keys only
    pub fn install(&mut self, level: Level, suite: Suite, secrets: &Secrets);
    // The rest mean the same as the functions of Crypto with the same names
    pub fn ready(&self, level: Level) -> bool;
    pub fn discard(&mut self, level: Level);
    pub fn key_phase(&self) -> bool;
    pub fn update_keys(&mut self);
    pub fn forget_path(&mut self, path: u32);
    pub fn seal(&mut self, level: Level, path: Option<u32>, pn: u64, pn_offset: usize, packet: &mut Vec<u8>) -> bool;
    pub fn open(&mut self, level: Level, path: Option<u32>, largest: Option<u64>, pn_offset: usize, packet: &mut [u8]) -> Option<Opened>;
}

// session
pub struct ClientConfig { pub trust: Trust, pub name: Name, pub alpn: Vec<Vec<u8>>, pub now: u64,
    pub session: Option<(Session, u64)>,                        // One of an earlier connection, and the milliseconds since it came
    pub early: bool }                                           // Whether to send 0-RTT
pub struct ServerConfig { pub chain: Vec<Vec<u8>>, pub key: SigningKey, pub alpn: Vec<Vec<u8>>,
    pub tickets: Option<Tickets> }                              // Without them it takes no resumption and gives out no tickets
pub struct Session { pub suite: Suite, pub secret: Box<Secret>, pub ticket: Vec<u8>, pub age_add: u32, pub lifetime: u32, pub chain: Vec<Vec<u8>>,
    pub early: Option<EarlySession> }                           // Only if the server allowed 0-RTT
pub struct EarlySession { pub alpn: Vec<u8>, pub params: Vec<u8> }
pub struct Tickets { pub key: [u8; 32], pub now: u64,           // The key that seals the tickets, and milliseconds since 1970
    pub early: Option<u64> }                                    // To take 0-RTT, the time from which it is taken
impl<R: Random> Tls<R> {                                        // Implements Crypto
    pub fn client(config: &ClientConfig, params: Vec<u8>, dcid: &[u8], random: R) -> Tls<R>;
    pub fn server(config: &ServerConfig, params: Vec<u8>, dcid: &[u8], random: R) -> Tls<R>;
    // client_with and server_with narrow the cipher suites and key exchanges with Choices
    pub fn alpn(&self) -> Option<&[u8]>;                        // The one that was settled on
    pub fn server_name(&self) -> Option<&[u8]>;                 // On a server: the name the peer asked for
    pub fn resumed(&self) -> bool;                              // Whether the key of an earlier connection stood in for the certificate. False until the handshake is complete
    pub fn session(&mut self) -> Option<Session>;               // On a client: those that came, one at a time, the oldest first
}
```

## Session resumption

From the second connection on, both sides can authenticate each other with a key made from an earlier connection (the PSK), without sending a certificate and a signature (RFC 8446 2.2, 4.2.9 to 4.2.11, 4.6.1). A resumption always includes a key exchange too (`psk_dhe_ke` only), so a leaked ticket key does not make the content of past traffic readable.

**Client**

- It always sends `psk_key_exchange_modes` (`psk_dhe_ke` only), also without a `Session`. Otherwise the server gives it no ticket.
- It offers a `Session` only when all of the following hold. If one does not, it does a full handshake and says nothing about it.
  - The time since it came is at most `lifetime` seconds, and at most 7 days.
  - The ticket is not empty and has at most 16 KiB.
  - Among the cipher suites it lists is one with the same hash as `suite`.
  - `chain` passes `verify_server` with the present `trust`, `name` and `now`. So once the certificate has expired, or the trust or the name has been changed, resumption is no longer possible either.
- It offers only one. `pre_shared_key` is the last extension, and `obfuscated_ticket_age` is the milliseconds since the ticket came plus `age_add` (modulo 2^32).
- If the suite that a `HelloRetryRequest` chose has another hash, `pre_shared_key` is left out of the second `ClientHello`. If the hash is the same, it stays, the age is not changed, and only the binder is computed again (4.1.2). A cookie that was asked for goes before `pre_shared_key`.
- For `pre_shared_key` in `ServerHello`: `unsupported_extension` if it was not offered, `decode_error` if it is not 2 bytes, and `illegal_parameter` if the number is not 0 or the hash of the suite differs from that of `suite`. `key_share` is needed here too. If the number is right and `key_share` is missing, it is `illegal_parameter` (4.2.11).
- After a resumption only `Finished` may follow `EncryptedExtensions`. Both `CertificateRequest` and `Certificate` are `unexpected_message` (4.3.2).
- It makes a `Session` of each of the first 32 tickets that come. Each `Session` has a copy of the certificates, and the limit keeps that work bounded whatever the server sends. Later tickets are read, checked for their form and dropped. `chain` is the one verified in this connection or, in a resumed connection, taken over from the session that was offered. None is made, and none counted, if `lifetime` is 0 or the ticket is over 16 KiB (its length field has 16 bits, and a `ClientHello` has at most 64 KiB). When more than 4 wait to be read, the oldest are dropped.
- Take a `Session` out before the connection ends (before `Drained`). It is not promised to be there afterwards. Blood overwrites and drops them at `Drained`.
- The same `Session` should be used only once, because an observer can otherwise tell that it is the same client (C.4). Keeping to this is up to the application.

**Server**

- It checks the form of what is offered even without `tickets`: `missing_extension` if there is no `psk_key_exchange_modes`, `illegal_parameter` if the numbers of identities and binders differ.
- From a peer that allows `psk_dhe_ke`, it uses the first of the first four identities for which all of this holds: its own key opens it, it was made no more than one day ago, and it has the same hash as the chosen suite. If there is none, it does a full handshake. How the suite, the key exchange and ALPN are chosen does not change with resumption.
- It checks the binder once it is settled that a `ServerHello` will be the answer, and before it computes the key exchange. If the binder does not match, it is `decrypt_error` (4.2.11). When the answer is a `HelloRetryRequest`, the binder is not checked.
- With a `pre_shared_key`, `signature_algorithms` is not needed if the connection is resumed (9.2). Once it is settled that it is not resumed, and before the key exchange is computed, it is `missing_extension` if the extension is missing and `handshake_failure` if nothing in it fits. When the answer is a `HelloRetryRequest`, this is not decided yet.
- After a resumption it sends `Finished` right after `EncryptedExtensions`, and no certificate.
- When the client's `Finished` is right, it sends one `NewSessionTicket` in 1-RTT to a peer that allows `psk_dhe_ke`, also in a resumed connection. `ticket_lifetime` is 86,400 seconds, `ticket_nonce` is one byte 0, and the only extension is `early_data`, when it allows [0-RTT](early-data.md). Random bytes are drawn twice, in this order: 16 bytes for `salt`, then 4 bytes for `ticket_age_add` (big-endian).

**Tickets** have the same form in both versions. Servers of different versions that stand side by side can resume each other's sessions if they share the key.

```text
ticket  = salt (16 random bytes) || ChaCha20-Poly1305(key, nonce, no additional data, content)
secret  = HKDF-Extract(SHA-256, salt, key of Tickets)
key     = HKDF-Expand-Label(secret, "ticket key", "", 32)
nonce   = HKDF-Expand-Label(secret, "ticket iv", "", 12)
content = 1 (version of the form, 1 byte) || number of the suite (2) || time it was made (8, now of Tickets) || ticket_age_add (4) || PSK (length of the hash)
          || terms of early data (32, only when 0-RTT is allowed)
```

- Each ticket has a key of its own, so there is no practical limit to how many can be given out under one key.
- Whoever knows the `key` of `Tickets` can take the PSK out of a ticket and pose as the server. Guard it like the private key of the certificate, and replace it now and then. After a replacement, the earlier tickets lead to a full handshake.
- If the clock was set back and a ticket seems to be made in the future, it is treated as just made.
- Set `now` of `Tickets` to the present time for every call of `Tls::server`, and call `accept` right after. If the same value stays in use, tickets do not expire, and a replay of 0-RTT cannot be told apart either.

## Decisions

- Failures are given as the QUIC error code `0x100 + alert`. Only what RFC 9001 defines as `PROTOCOL_VIOLATION` (0x0a) is given with that code: a `legacy_session_id` that is not empty (8.4), data of the previous level left over when the keys move on to the next (4.1.3), a `CertificateRequest` after the handshake (4.4), and a `NewSessionTicket` whose `early_data` is not `0xffffffff` (4.6.1). Neither the peer nor the application is told more about which check failed than the alert says.
- The `missing_extension` for a `pre_shared_key` without `psk_key_exchange_modes` was decided here, because RFC 8446 4.2.9 does not say which alert it is. A hello whose `legacy_version` is 0x0300 or lower is `protocol_version` (D.5 of the same RFC).
- After a failure the connection counts as still in its handshake (`handshaking()` is true). ALPN, the peer's parameters and the name are not given out either, because nothing is established about a peer that failed.
- A host name in `server_name` is `illegal_parameter` unless it is visible ASCII only (0x21 to 0x7e). Names of unknown types are skipped, and two of the same type are `illegal_parameter` (RFC 6066 3).
- ALPN is always used. If nothing matches, it is `no_application_protocol` (RFC 9001 8.1).
- If a client's ALPN or parameters cannot be written into a `ClientHello` (an empty list, an empty name, a name over 255 bytes, or a list or parameters over 16 KiB), it sends nothing, and the application is told as soon as the connection is made that it closed with `internal_error`. They are never dropped silently.
- A message has at most 64 KiB. The header tells the length, so a longer one is refused before it is collected. An ordinary certificate chain fits in 16 KiB.
- The cookie of a `HelloRetryRequest` is always returned if the second `ClientHello` that carries it fits in 64 KiB. If it does not fit, it is refused with `illegal_parameter`.
- The cipher suite is the first in the client's order that the server can use too. Which one is fast is better known to the client, which may be the side without AES instructions. rustls and OpenSSL do the same by default. Our client lists ChaCha20 first. Our AES does not use the AES instructions of the CPU, so encrypting a packet of 1,200 bytes with ChaCha20 takes about 40% of the time of AES-128-GCM.
- If the peer can use `X25519MLKEM768`, the server chooses it even when no share for it was sent, and asks for one with a `HelloRetryRequest`. Being ready for quantum computers is worth more than one round trip. Among the other key exchanges, one whose share was sent is preferred. The connection keeps the state, so there is no cookie. Of the first `ClientHello` that is a SHA-256 of what the second one has to repeat, not the message.
- The packet keys that are already there stay usable after the handshake has failed, so that `CONNECTION_CLOSE` can be sent.
- Whether the server's certificate and private key belong together is not checked here. If they do not, the client refuses with `decrypt_error`.
- A TLS `KeyUpdate` is `unexpected_message`. Keys are updated the way QUIC does it.
- The name constraints of a CA (RFC 5280 4.2.1.10) are compared for DNS names, IP addresses and directory names. For directory names, only permitted subtrees are compared, as bytes and from the first RDN on. If there is an excluded subtree for them, every certificate with a directory name is refused. The rules that treat different string types or upper and lower case as equal are not implemented, so this may refuse too much but never permits too much. For kinds of names that are not compared, such as e-mail addresses, a constraint on that kind refuses the whole certificate. Without a `subjectAltName`, an `emailAddress` in the `subject` is treated the same way. A constraint on DNS names that starts with a dot, such as `.example.com`, is refused, because the RFC allows that form for URIs only. OpenSSL accepts it.
- What the specifications alone do not settle about certificates, and what is easy to get wrong:
  - Of the extensions marked critical, only `basicConstraints`, `keyUsage`, `extendedKeyUsage`, `subjectAltName` and `nameConstraints` are read. `certificatePolicies` is refused too if it is critical (RFC 5280 4.2.1.4).
  - If there is an `extendedKeyUsage`, it must have `serverAuth`, in every certificate including the trusted root.
  - A certificate with `issuerUniqueID` or `subjectUniqueID` is refused.
  - A certificate that writes out a value that DER leaves out (such as `FALSE` for `critical` or `cA`) is refused. Serial numbers that are negative or 0 are accepted (RFC 5280 4.1.2.2).
  - RSA keys have 2048 to 4096 bits, also those in certificates. Larger ones only add to the work that a stranger can ask for, and public CAs do not use them.
  - Only the signatures that the TLS client asks for are accepted (ECDSA with SHA-256 or SHA-384, Ed25519, RSA). The parameters of RSA and those of the hash may be NULL or left out (RFC 4055).
  - A name in `subjectAltName` that cannot be read (such as one with an underscore) matches no name. The other names can still be used. If a CA has a constraint on that kind of name, the whole certificate is refused.
  - One dot at the end of the name that is looked for is ignored. It is not sent in `server_name` either (RFC 6066 3).
  - The alert for a refusal may differ between the two versions.
- An RSA private key signs once when it is loaded, and is refused if it is broken. This prevents a server with a broken key from starting up and then failing every handshake.
- A `CertificateRequest` during the handshake is answered with an empty certificate.
- Secrets that are no longer needed are overwritten before they are dropped. For both versions it was checked once, by reading the memory of an optimized program from outside, that the packet protection keys and the certificate key that were looked for were not left on the heap by a connection that had ended (AES-128-GCM, a P-256 certificate). So that no copy of a secret stays on the heap when a connection is dropped, Rattle keeps the secrets that outlive a move (the seed of Ed25519, the key schedule and the secrets of the handshake) behind a `Box` or `Vec`, where `Drop` overwrites the real place, and Blood overwrites the TLS secrets of a connection in place before it removes the slot. Neither language guarantees that optimization keeps these writes, so this is not a promise.
  - Overwritten: the packet protection keys, IVs, header keys, the present and next secrets and the previous generation, at a key update, when a level is discarded and when the connection is given up (including the round keys of AES, the table or key of GHASH and the key of ChaCha20). What the handshake holds, however it ends (complete, failed or abandoned): the secrets of the key schedule at each stage, and for HKDF and HMAC also the padded key and the hash states made from it. The private keys of the key exchange, copies of the certificate's private key, the nonces of signatures, and the seeds, secret polynomials and message of ML-KEM. The certificate key that a server holds for each connection, once it has signed. For resumption, the PSK that was offered, the content and PSK of a ticket that was opened, the resumption master secret, and the ticket key that a server holds for each connection.
  - Not overwritten: intermediate values that X25519, Ed25519, the NIST curves and RSA put on the stack (what remains in structs and Vecs is overwritten). Copies left on the stack each time a value is moved. Working space that the cryptographic functions put on the stack (such as the block state of ChaCha, the one-time key of Poly1305 and the message schedule of SHA). What the caller holds (the bytes a key is loaded from, the state of the random number generator).
  - In Rattle, the types that hold secrets overwrite themselves in `Drop`. Blood runs nothing when a value is dropped, so the owner makes the call. When a connection ends (at `Drained`), the engine calls `wipe` of `Crypto`. For attempts that were refused and connections that ended without authentication, the endpoint calls it. The application has to call `Endpoint.wipe` when it drops an endpoint with connections that have not ended (`Driver.close` does call it), and `SigningKey.wipe` for private keys of its own (such as `key` of `ServerConfig`). Without the call they remain. When the handshake completes or fails, at a key update and when a level is discarded, what is used up there is overwritten without any call.
- After a key update the previous key is kept until the next update (the same as in "Rules that do not depend on the number of paths" of the [design](design.md)). RFC 9001 6.5 recommends dropping it within 3 PTOs of the update (SHOULD). This layer has no clock, and the only harm left is that old packets that arrive late are accepted for longer, so it does not follow this.
- The first key update of the peer is accepted even if no packet under the current key has been received. From the second on, one is accepted only after a packet under the current key has arrived (RFC 9001 6.1). A packet that no key may open is still decrypted before it is dropped (9.5).
- If a packet is authentic under the previous keys but has a number at or above the lowest one that arrived with the current keys on its path, `Opened::stale` is true, and the connection engine closes with `KEY_UPDATE_ERROR` (RFC 9001 6.4). Once there are previous keys, a packet that no key opens is decrypted twice whatever its key phase bit is, so that the time does not tell that hidden bit (9.5).
