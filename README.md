# Megascon-Hash-function
a hash function family submitted to the Next-GenerationCommercial Cryptography (NGCC) program

## Revision of December 2026

The specification, the reference and optimized implementations and all known-answer
test vectors have been updated. The digests of all versions change with this revision.

Specification (Section 2):

- Bit and byte ordering are now stated explicitly: bits are numbered from the least
  significant bit of each byte, and the word `x_{i,j}` is the little-endian integer formed
  by the bytes `8(4i+j)` to `8(4i+j)+7` of the state. For a message made of whole bytes,
  the padding `M || 1 || 0^*` appends the byte `0x01`.
- Domain separation (Section 2.5): the initial state `IV` is zero except the word `x_{7,3}`,
  a 64-bit constant encoding the version, the mode, the number of rounds, the digest size
  and the rate. It replaces the 4-bit domain encoding of the previous revision.
- In `F-SPONGE`, the last block is marked by the constant `1` (`x_{7,3} ^= 1`).
- The derivation of the round constants is part of Section 2.4.4, with their values in a table.
- The number of squeezing iterations of `SPONGE` is `ceil(l/r) - 1`.

Implementations:

- Both implementations follow the revised specification. Through the NGCC interface, the
  last bits of a message whose length is not a multiple of 8 are stored in the high-order
  bits of its last byte; they are moved to the low-order bits before padding. The last bits
  of an XOF output whose length is not a multiple of 8 are returned in the same way.
- Reference implementation: the padded buffer is released on every path and a failed
  allocation is reported; `digest_len_bits` is validated (exact length for the fixed-length
  versions, non-negative for the XOFs); no output is written beyond the requested length;
  the state is read and written byte by byte, independently of the platform endianness.
- Optimized implementation: MEGASCON-384-XOF and MEGASCON-512-XOF now agree with the
  reference implementation for outputs longer than one rate block (the squeezing phase used
  20 rounds instead of 15, and MEGASCON-512-XOF squeezed 160 bytes per block instead of 128);
  MEGASCON-1024 validates the digest length like the other versions; error paths no longer
  print to `stdout`.

Test vectors: all files in `Test Vector/` have been regenerated with the reference
implementation; the optimized implementation produces identical files.
