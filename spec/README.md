# Questions made from the specifications

[日本語](README.ja.md)

Rattle and Blood get the same questions, and their answers are compared with those of the specifications. The result of one language is never the right answer for the other, because a port copies mistakes too.

```powershell
python spec/wycheproof.py            # puts the public test data into .tools/wycheproof
python spec/limbo.py                 # puts the public certificate chains into .tools/x509-limbo
python spec/check.py rattle blood    # compares with the answers of the specifications
python spec/check.py rattle --only aead,hash
python spec/check.py rattle blood lyren --only numbers   # Lyren has only this group so far
python spec/check.py rattle blood --random 2000   # compares the two answers to random input with each other
python spec/check.py rattle blood --random-x509 3000 --seed 5   # the same with random certificate chains
python spec/check.py rattle blood --random-handshake 8000 --seed 5   # the same with handshakes changed in one place
```

`random_x509.py` makes certificate chains that both should accept, changes 0 to 3 places and signs them again. The signatures are right, so what was changed decides the answer. If the answers differ, it shows what was changed and writes the whole question into `.work/`. The same seed and number always give the same chain. The RSA key `chains/random-rsa.der` was made with `openssl genpkey`.

`handshake.py` makes the questions about the handshake itself. Python plays the peer as RFC 8446 describes it, signs the messages that are really sent and computes Finished. So a changed place is refused by the rule that forbids it, and not because a signature no longer fits. The expected answer is the state at the end. The alert is expected only where the text of the RFC fixes it. Questions that the text leaves open only compare the two languages. Both languages must also write the same bytes (what is written at the same level in a row is joined before it is compared). Differences between alerts that the text does not fix are counted and shown. `--random-handshake` changes one place of a correct exchange (a byte, a length, an extension removed, cut, doubled or moved, the order of messages) and compares. If the change is in ServerHello or later, the messages are signed again.

The bytes that our side writes are also worked out in Python from the question alone, and compared: ClientHello, the second one after HelloRetryRequest, Finished of the client, and HelloRetryRequest, ServerHello, EncryptedExtensions, Certificate, CertificateVerify and Finished of the server. They follow RFC 8446 and RFC 9001, the [design of TLS](../docs/tls.md) for what those leave open, and draft-ietf-tls-ecdhe-mlkem for the hybrid key exchange. What has no fixed order, such as the extensions, is compared item by item. Signatures of keys that sign differently each time (ECDSA, RSA-PSS) are verified. Differences are shown in lines that start with `written:`. ML-KEM-768 is in `fips203.py`, and `python spec/fips203.py` compares it with the test data of Wycheproof.

Each language has one answering program (`rattle/answer.rt`, `blood/answer/`, `lyren/answer.lyr`). One line of its standard input is one question, and it answers with one line of standard output. Another language can be checked with the same questions once it has such a program.

- A line is words with spaces between them. The first word is the kind of question, the others are its arguments.
- Bytes are lower-case hex, and an empty sequence is written `-`. Numbers are decimal.
- The answer is the value (bytes), `ok` for success without a value, `no` for a refusal, or `?` for an unknown question. If an argument with a fixed length has another length, the answer is `no`.

| Kind | Arguments | Answer |
|---|---|---|
| **hash** | | |
| `hash` | `sha256`, `sha384` or `sha512`, data | the hash |
| `hmac` | hash, key, data | the authentication code |
| `hkdf` | hash, input key material, salt, info, length | the key |
| **numbers** | | |
| `varint-read` | bytes | the variable-length integer at their start and its length, as two words, or `no` if the bytes end before it does |
| `varint-write` | number | its shortest form, `no` from 2^62 on |
| `pn-read` | largest packet number that arrived (`-` if none), the 1 to 4 bytes of a packet number | the whole packet number (RFC 9000 appendix A.3). `no` for any other count of bytes |
| `pn-write` | packet number, largest acknowledged one (`-` if none) | the bytes for the packet, as few as RFC 9000 section 17.1 allows. `no` if 4 are too few or the number is 2^62 or more. Not asked where [the RFC contradicts itself](../lyren/README.md#what-it-found) |
| **aead** | | |
| `seal` | `aes128gcm`, `aes256gcm` or `chacha20poly1305`, key, nonce, additional data, plaintext | ciphertext and tag |
| `open` | cipher (as for `seal`), key, nonce, additional data, ciphertext and tag | the plaintext or `no` |
| `mask` | `aes128`, `aes256` or `chacha20`, key, 16 bytes | the 5 bytes of header protection (RFC 9001 section 5.4) |
| **curve** | | |
| `x25519-public` | private key | public key |
| `x25519` | private key, public key of the peer | the shared secret. `no` if it is all zeros |
| `ed25519-sign` | private key, message | signature |
| `ed25519-verify` | public key, message, signature | `ok` or `no` |
| `ecdh-public` | `p256` or `p384`, private key | the uncompressed public key |
| `ecdh` | curve, private key, public key of the peer | the shared secret. `no` for compressed keys and points that are not on the curve |
| `ecdsa-sign` | curve, hash, private key, message, the nonce `k` | r and s one after the other, or `no` if the private key or `k` is out of range, or r or s is 0 |
| `ecdsa-verify` | curve, hash, public key, message, r and s one after the other | `ok` or `no` |
| **rsa** | | |
| `rsa-pkcs1-verify` | hash, n, e, message, signature | `ok` or `no` |
| `rsa-pss-verify` | the same. The salt is as long as the hash | `ok` or `no` |
| **mlkem** | | |
| `mlkem768-public` | seed of 64 bytes (d and z) | public key |
| `mlkem768-encaps` | public key, 32 random bytes | ciphertext and shared secret one after the other. `no` for a wrong public key |
| `mlkem768-decaps` | seed of 64 bytes, ciphertext | the shared secret. `no` for a ciphertext of another length |
| **tls** | | |
| `tls-expand` | hash, secret, label, context, length | HKDF-Expand-Label (RFC 8446 section 7.1). The label is the bytes before `tls13 ` is put in front |
| `tls-secrets` | hash, secret of the key exchange, hash up to ServerHello, hash up to Finished of the server | the four secrets without a PSK, one after the other: handshake of client and server, application of client and server |
| `tls-finished` | hash, handshake secret of the sender, hash up to that point | `verify_data` of Finished |
| `tls-psk` | hash, PSK, secret of the key exchange, hash up to ServerHello, hash up to Finished of the server, hash up to Finished of the client | the same four secrets as `tls-secrets`, then the resumption master secret |
| `tls-binder` | hash, PSK, hash up to the binders | the binder of a resumption (`res binder`) |
| `tls-ticket-secret` | hash, resumption master secret, `ticket_nonce` | the PSK of that ticket |
| `tls-early` | hash, PSK, hash of the whole `ClientHello` | the secret that protects early data (`c e traffic`) |
| `tls-early-params` | QUIC parameters of the server | the [parameters remembered for early data](../docs/early-data.md#remembered-parameters). `no` if they cannot be read |
| `tls-early-terms` | ALPN, QUIC parameters of the server | the [terms of early data](../docs/early-data.md#tls) that go into the ticket (32 bytes). `no` if the parameters cannot be read |
| `ticket-seal` | ticket key (32 bytes), salt (16 bytes), number of the cipher suite (4 hex digits), time of making, `ticket_age_add` (both decimal), PSK, and the terms (32 bytes) only if early data is allowed | the [ticket](../docs/tls.md#session-resumption) |
| `ticket-open` | ticket key, ticket | the 4 words `suite time ticket_age_add PSK`. If the ticket allows early data, the terms are the fifth. The form is that of the arguments of `ticket-seal`. `no` if it does not open |
| `quic-initial` | the connection ID that the client chose first | the Initial secrets of client and server one after the other |
| `quic-keys` | cipher (as for `seal`), hash, secret. The hash is the one that belongs to the cipher in the cipher suites of TLS. The same holds for `quic-seal` and `quic-open` | key, IV and header protection key one after the other |
| `quic-next` | hash, secret | the secret after a key update |
| `quic-seal` | cipher, hash, secret, path ID (`-` without multipath), packet number, position of the number, header and plaintext | the protected packet |
| `quic-open` | cipher, hash, secret, path ID, largest number received (`-` if none), position of the number, protected packet | the packet without protection (and without the tag) or `no`. A short packet whose key phase bit is 1 belongs to the next keys, so the answer is `no` |
| **x509** | | |
| `x509` | time (seconds since 1970), `dns` or `ip`, name (the bytes of a DNS name, or an address of 4 or 16 bytes), trusted certificates, certificate chain of the peer | `ok` if it can be trusted as the certificate of the server, else `no`. Certificates are DER, with `,` between several. The chain of the peer starts with its own |
| `x509-pinned` | time, SHA-256 of the trusted certificates (`,` between them), certificate chain of the peer | `ok` if it can be trusted under the conditions of `serverCertificateHashes`, else `no` |
| **handshake** | | |
| `handshake-client` | seed, trusted certificates, name of the server (bytes of a DNS name), time, ALPN, QUIC parameters, cipher suites, key exchanges, what arrives… | see below |
| `handshake-server` | seed, certificate chain, private key (PKCS #8), ALPN, QUIC parameters, cipher suites, key exchanges, what arrives… | see below |
| `resume-client` | the same as `handshake-client` up to the key exchanges, the 6 parts of a `Session` (cipher suite, PSK, ticket, `age_add`, `lifetime`, certificate chain), milliseconds since it arrived, what arrives… | see below |
| `resume-server` | the same as `handshake-server` up to the key exchanges, ticket key, time (milliseconds), what arrives… | see below |
| `early-client` | the same as `resume-client` up to the certificate chain, the 2 parts of an `EarlySession` (ALPN and parameters, both `-` for a `Session` that does not allow early data), milliseconds since it arrived, what arrives… | see below |
| `early-server` | the same as `resume-server` up to the time, the time since when it takes early data (milliseconds, `-` if it takes none), what arrives… | see below |

### handshake

- Certificate chains and ALPN names have `,` between them. Cipher suites and key exchanges are the numbers of TLS (4 hex digits) with `,` between them.
- What arrives is a list of words `level:bytes` in order. Level 0 is Initial, 1 is Handshake, 2 is 1-RTT.
- The answer lists what is written before anything arrives, then what is written for each thing that arrives, as words `level:bytes` with `/` between the groups. After the last `/` come 5 words: the state, the ALPN, the parameters of the peer, the name of the server, and the first packet, with `no` for what is missing. The state is `done`, `waiting`, or after a refusal the error number (hex: `0x100 + alert`, or `a`). After a refusal the rest is not handed over.
- The answers of `resume-client` and `resume-server` have one more word after the first packet: `yes` if the session was resumed, else `no` (also if it is not finished or was refused). The client then lists the `Session`s that arrived, oldest first, one word each: `suite:PSK:ticket:age_add:lifetime:certificate chain` (numbers are decimal). After a refusal it lists none.
- `early-client` is a client that decided to send early data (`ClientConfig::early` is true). The answers of `early-client` and `early-server` have one more word after the one about resumption, which says what became of the early data: `none`, `offered`, `asked`, `accepted` or `refused`. After a refusal it is `none`. A `Session` has `:ALPN:parameters` at its end, or `:-:-` if it does not allow early data.
- For these two, the following words may be among what arrives.
  - `e:` to a client protects a first packet with the keys of early data. The answer is `e:packet`, or `e:-` if there are no keys.
  - `e:packet` to a server opens it with the keys of early data. The answer is `e:` and the packet without protection (and without the tag), or `e:-` if it does not open.
  - `a:01` to a server calls `decide_early(true)`, and `a:00` calls `decide_early(false)`.
- A server that gets to `Early::Asked` answers `a:ID` once, before what it writes.
- The first packet of early data is `d3 00000001 08 0707070707070707 08 0909090909090909 4024 01020304 000102…0f` (long header of type 1, number 0x01020304, 16 bytes of content), protected.
- The first packet is given only if the state is `done`. It is `43 0707070707070707 01020304 000102…0f` (short header, connection ID of 8 bytes, number 0x01020304, 16 bytes of content), protected with the 1-RTT keys.

Random bytes come from the seed as follows. Block n (from 0) is 32 bytes: SHA-256(the 8 bytes of the seed ‖ the 8 bytes of n), both big-endian. Each time random bytes are asked for, they start with the next block. What goes beyond 32 bytes comes from the blocks that follow, and what is left over is thrown away. To write the same bytes, both languages have to ask in the same order for the same lengths.

| Who asks | Order |
|---|---|
| Key of a key exchange | X25519MLKEM768: d and z of ML-KEM (32 bytes each), then the private key of X25519 (32 bytes). x25519: the private key of 32 bytes. secp256r1 and secp384r1: the private key (32 and 48 bytes), drawn again if it is out of range |
| ClientHello of the client | The keys of the key exchanges in the order of their shares, then random (32 bytes) |
| After HelloRetryRequest | Only the key of the key exchange that was asked for |
| Reply of the server | The key of its own key exchange (X25519MLKEM768: first 32 bytes for the encapsulation, then the private key of X25519), random of ServerHello (32 bytes), signature of CertificateVerify (32 bytes for ECDSA, the salt for RSA-PSS, none for Ed25519). There is no signature after a resumption |
| Ticket of the server | salt (16 bytes), `ticket_age_add` (4 bytes) |
