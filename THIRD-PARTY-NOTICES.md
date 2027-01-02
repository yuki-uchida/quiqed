# Third-party notices

quiqed itself is offered under the [MIT license](LICENSE-MIT) or the [Apache License 2.0](LICENSE-APACHE), as you choose.
The parts below come from others and stay under their own terms.

## The S-box circuit of AES

In `blood/crypto/aes.blood` and `rattle/crypto/aes.rt`. The circuit is by Joan Boyar and René Peralta
([IACR ePrint 2011/332](https://eprint.iacr.org/2011/332)). Its lines agree with those of `src/symcipher/aes_ct.c` in
[BearSSL](https://www.bearssl.org/), in Blood including the comments, so the notice of BearSSL applies:

> Copyright (c) 2016 Thomas Pornin <pornin@bolet.org>
>
> Permission is hereby granted, free of charge, to any person obtaining
> a copy of this software and associated documentation files (the
> "Software"), to deal in the Software without restriction, including
> without limitation the rights to use, copy, modify, merge, publish,
> distribute, sublicense, and/or sell copies of the Software, and to
> permit persons to whom the Software is furnished to do so, subject to
> the following conditions:
>
> The above copyright notice and this permission notice shall be
> included in all copies or substantial portions of the Software.
>
> THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
> EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
> MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
> NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS
> BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN
> ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN
> CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
> SOFTWARE.

## Wycheproof

A few keys and signatures of [Wycheproof](https://github.com/C2SP/wycheproof), rewritten as constants of Rattle and Blood, are in
`blood/crypto/rsa_tests.blood`, `rattle/crypto/rsa_check.rt`, `rattle/tls_signature_check.rt` and `rattle/tls_x509_check.rt`.
They are under the [Apache License 2.0](LICENSE-APACHE). `spec/wycheproof.py` downloads the complete vectors, which are not part of
this repository.

## x509-limbo

Two certificate chains of [x509-limbo](https://github.com/C2SP/x509-limbo), rewritten as constants, are in
`rattle/tls_x509_check.rt`. x509-limbo is under the [Apache License 2.0](LICENSE-APACHE). `spec/limbo.py` downloads the complete
collection, which is not part of this repository.

## Specifications

Constants, test values, tables and short quotations in the source, the tests and `spec/` come from RFCs, whose text belongs to the
IETF Trust and the authors of each document ([terms](https://trustee.ietf.org/license-info)), and from publications of NIST. Each place
names its document.

## Names

`interop/` and `bench/` build Quinn, noq, s2n-quic and rustls from crates.io to test and measure against them. No source of theirs is in
this repository. quiqed is not affiliated with those projects, nor with the projects of Rattle, Blood and Lyren.
