# The Lyren version

[日本語](README.ja.md)

The start of a third implementation, in [Lyren](https://github.com/lyren-lang/lyren). So far it has only variable-length integers and packet numbers. It is no QUIC library yet, and nothing else in quiqed uses it.

It is here to find mistakes that the other two share. So it is written from RFC 9000 alone, without looking at the source of the Rattle and Blood versions. Keep it that way for each new part.

| File | What it has |
|---|---|
| [varint.lyr](varint.lyr) | Variable-length integers (RFC 9000 section 16) |
| [packet_number.lyr](packet_number.lyr) | Shortening and restoring packet numbers (RFC 9000 section 17.1 and appendix A) |
| [big_endian.lyr](big_endian.lyr) | Numbers as bytes, which both use |
| [answer.lyr](answer.lyr) | Answers the [questions from the specifications](../spec/README.md) |
| [check.py](check.py) | Checks the proofs, refuses planted mistakes and asks the questions |

```sh
./setup.sh                                                                     # also builds the Lyren compiler in .tools/lyren
.tools/python/bin/python lyren/check.py
.tools/python/bin/python spec/check.py rattle blood lyren --only numbers       # all three languages
```

## What the compiler proves

It proves this each time it checks or builds the code, on the Mac and on Linux, for every input:

- Nothing is read outside of the input.
- A variable-length integer that was read is below 2^62 and took 1 to 8 bytes.
- The window chosen for a distance is more than twice as large, and no window of fewer bytes is.
- The number chosen for an expected number, a window and a number put together from the packet differs from the last one by nothing or by one window. It lies in the window around the expected number, except where that would leave the range from 0 to 2^62.

Not proved: everything around these two choices, such as the distance and the expected number that go in, and that as many bytes are written or read as the window stands for. Also not proved: that bytes are put together in the right order, and that reading gives back what was written. The questions from the specifications test all of this.

Lyren is a pre-alpha version, and mistakes in its prover are still being found. So its proofs count only together with the questions, and `setup.sh` takes one fixed commit. Lyren has no compiler that runs on Windows, so the check is skipped there.

## What it found

RFC 9000 contradicts itself on the length of a packet number. Section 17.1 demands a window of more than twice the distance to the acknowledged number, while the calculation in appendix A.2 is content with exactly twice. They differ only at the distances 128, 32,768, 8,388,608 and 2,147,483,648. There the Rattle and Blood versions follow A.2, and this one follows 17.1 and writes one byte more, or refuses at the last distance. The receiver restores the number either way, so the shared questions leave these distances out.
