# Benchmark

> The rule is written before the numbers.

![open](../badges/open.svg) Settles the zstd level and segment size in the [container](container.md), then stays as the record of why.

## Why zstd is the starting point

Published by Dovecot, 128 788 real messages, 7.99 GB:

| | Stored | Time |
| --- | ---: | ---: |
| **zstd** | 3.41 GB | 0:34 |
| bzip2 | 3.41 GB | 7:08 |
| gzip | 3.44 GB | 2:30 |
| lz4 | 4.76 GB | 0:23 |

It has a [specification](../../references/crypto/rfc8878.txt), several decoders, and nobody has published the same test for brotli or xz on mail. So we run it.

## Inputs

| Corpus | For | Caution |
| --- | --- | --- |
| Enron, with attachments | Reproducible by anyone | Old; fetched, not committed; check its licence |
| Generated modern mail | HTML, images, invitations, many languages | Shapes, not real entropy |
| Volunteers' own mailboxes | Reality | Run at home. Only totals per size class leave the machine |

## Candidates

zstd 3 · 9 · 19 — brotli 5 · 11 — xz 6 — deflate 6. Segments of 16, 64 and 256 KiB. Always one message at a time, after padding.

## Measured

Bytes on disk after padding and 4 KiB blocks · encode and decode, median and 99th percentile · peak memory · time to the last kilobyte of a 50 MiB message.

## The rule

1. zstd stays unless another is **≥ 10% smaller** in total and decodes in **≤ 2×** the time at the 99th percentile.
2. The level is the lowest within **2%** of level 19's total.
3. 64 KiB segments stay unless another size is **≥ 5%** better on disk or **≥ 2×** on partial reads.
4. Bodies are split into independent frames only if that last kilobyte takes **> 100 ms** at the 99th percentile.
5. A tie keeps what's written here.

## The implementation

| | | Because |
| --- | --- | --- |
| **BEN.1** | The reference C library writes; an unrelated Rust decoder reads everything back in tests | Agreement of two is what thirty years needs |
| **BEN.2** | Every write is decompressed and compared before it's acknowledged | Costs little at mail rates |
| **BEN.3** | A set of files from every release is opened by every later one | UPG.6 |
| **BEN.4** | Decoding is bounded in window, size and ratio, and no context is shared between accounts | A message is hostile input, and reused contexts have leaked |

---
<small>Standards: [zstd](../../references/crypto/rfc8878.txt), [updated](../../references/crypto/rfc9659.txt) · Source: Dovecot, *mail_compress* documentation</small>
