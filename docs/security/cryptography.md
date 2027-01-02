# Cryptography

> One choice per job, named by a number, replaceable by adding the next.

## In use

| Job | Choice | Against a quantum computer |
| --- | --- | --- |
| Encrypt at rest | AES-256-GCM | Holds |
| Derive keys | HKDF-SHA-256 from 256-bit keys | Holds |
| Hash | SHA-256 | Holds |
| Authenticate app passwords | HMAC-SHA-256 over 160 random bits | Holds |
| Seal from the relay | HPKE: MLKEM1024-P384 · HKDF-SHA384 · AES-256-GCM | Holds, by ML-KEM |
| Key exchange, our own hops | SecP384r1MLKEM1024 or X25519MLKEM768 | Holds, by ML-KEM |
| Key exchange, clients | The same, or X25519 | Only if the client offers it; counted |
| TLS encryption | AES-256-GCM | Holds |
| Relay–drain identity | Ed25519, pinned | Must be replaced before one exists |
| Server certificates | ECDSA P-256 or P-384 | The same, with the web's CAs |
| DKIM | RSA-2048 **and** Ed25519 | The same; signatures only matter for days |
| A key a person's passphrase protects | Argon2id | Holds |

## Rules

| | | Because |
| --- | --- | --- |
| **CRY.1** | AES-256 is the only bulk cipher we choose. No ChaCha20, no AES-128, except where a peer or protocol fixes it: QUIC's Initial packets, and port 25 | One primitive to watch |
| **CRY.2** | Suites are whole and numbered. Nothing negotiates parts, and no config picks one | Combinations are where downgrades hide |
| **CRY.3** | Confidentiality is post-quantum now; signatures follow the ecosystem | Recorded traffic can wait for the computer. A forged signature can't be back-dated |
| **CRY.4** | Hybrid, never ML-KEM alone | It's young |
| **CRY.5** | A retired suite is never written again, but always readable | |
| **CRY.6** | A retired suite that is *broken* has its files rewritten under a new one, by [a procedure](../storage/journal.md#resealing) built and tested before it's needed | Thirty years make this likely |
| **CRY.7** | Randomness comes from the kernel | |
| **CRY.8** | Secrets are compared in constant time, and never appear in an error | |
| **CRY.9** | One maintained library does it all in production; an unrelated one checks it in tests | |

## Limits we stay under

| | Limit | Ours |
| --- | --- | --- |
| Segments in one file | 2³² by the nonce | 2²⁰, 64 GiB |
| Repeats of a file key | none allowed | 256-bit random salt |
| Two keys opening one file | GCM alone allows it | The commitment doesn't |

> [!NOTE]
> HPKE's post-quantum suites are a [draft](../../references/crypto/draft-ietf-hpke-pq-05.txt). Only relayed mail uses them, as suite 2, for days at most, so following a change costs one release. Nothing permanent depends on a draft.

---
<small>Standards: [AES](../../references/crypto/fips-197.pdf) · [GCM](../../references/crypto/sp800-38d.pdf) · [ML-KEM](../../references/crypto/fips-203.pdf) · [HPKE as published](../../references/crypto/rfc9180.txt) · [HMAC](../../references/crypto/rfc2104.txt) · [Argon2](../../references/crypto/rfc9106.txt) · [Hybrid TLS](../../references/tls/rfc10024.txt), [design](../../references/tls/rfc9954.txt) · [Ed25519 DKIM](../../references/mail-auth/rfc8463.txt) · [PQC for engineers](../../references/crypto/rfc9958.txt)</small>
