# Relay and drain

> A public mail server that can't read what it holds, and a private one that fetches from it.

![The relay on a public host takes SMTP and alias requests and keeps only sealed messages; the drain at the private site dials it over a QUIC link with pinned keys, receives the sealed messages, and delivers them to the mail server.](../diagrams/architecture.svg)

For a mail server at home, behind NAT, sometimes offline. The relay takes mail for weeks without it, and never sends any. One relay and one drain per instance; no clustering.

> [!NOTE]
> These pages describe the relay and drain as they ship, sealing with [age](https://age-encryption.org). The shared [container](../storage/container.md) replaces that format.

| | |
| --- | --- |
| **Set up** | [Deploy](deploy.md) · [Settings](relay-config.md) · [Commands](edge-commands.md) · [DNS](dns.md) · [Upgrade](edge-upgrade.md) |
| **Use** | [Aliases](relay-aliases.md) |
| **Understand** | [Sealing and keys](edge-sealing.md) · [Security](relay-security.md) · [Drain](drain.md) |

## One message

![The relay offers the sealed message to the drain at the end of DATA; the drain fsyncs it and answers durable, and only then does the sender get 250. Without a drain, the relay fsyncs it to its spool.](../diagrams/message-flow.svg)

## Guarantees

| | | Because |
| --- | --- | --- |
| **REL.1** | `250` only once the sealed message is fsynced, file and directory: in the drain's custody, or, when the drain doesn't take it within `link.handoff_timeout`, indexed in the relay's spool | A crash before then leaves nothing, and the sender retries |
| **REL.2** | Plaintext never touches the relay's disk, and usually nothing does. It's sealed as it streams in and held in memory until the drain has it | Envelope and authentication results are inside the seal too |
| **REL.3** | The relay deletes a message only when the drain answers `durable`. A broken link, or no answer within `link.timeout`, and it's offered again; the drain knows a repeat | Always on disk somewhere |
| **REL.4** | Every refusal happens in the SMTP session. Nothing accepted is bounced or dropped for age | The sender's own server reports it |
| **REL.5** | Plaintext mail, addresses and alias notes never reach the relay's disk or any log; recipients are logged as keyed hashes | |
| **REL.6** | It protects itself with temporary refusals, never by dropping accepted mail | |

On disk outside the seal: a random id, the size, the arrival time to the minute, and the ledger number. Which recipient or sending domain a message is for is counted in memory only.

## Checks, at the earliest stage that can make them

| Stage | Checks | Results |
| --- | --- | --- |
| Connect | PROXY header, from `proxy_protocol.trusted` only; `max_concurrency`; `per_source` sessions and rate (an IPv4 address or IPv6 /64); talking before the greeting, which waits `banner_delay` | accept, `421`, `554` |
| Any command | A bare CR or LF, or data behind STARTTLS, also ends the session. AUTH; parameters of extensions that aren't offered | `500`, `554`, `502`, `555` |
| EHLO | Syntax. Starts over, as STARTTLS does, a message in progress included | continue |
| MAIL | TLS 1.2 or later, unless `tls.exempt`; declared size against `max_message_size` and the spool; a sender domain with a null MX | `530`, `552`, `452`, `550`, `451` |
| RCPT | Directory, class, state, alias limits; `max_recipients`; repeated unknown recipients slow, then cut off the source. `postmaster` always exists, with or without a domain | `250`, `450`, `452`, `550`, `421` |
| DATA, BDAT | Line endings: a bare CR or LF is refused and the session closed, against SMTP smuggling, as is DATA after BDAT. Size; NUL bytes; a header line that is neither a field nor a continuation; more than 100 `Received`; SPF, DKIM, DMARC, ARC; forwarder authentication; spool limits | `250`, `451`, `452`, `503`, `550`, `552`, `554` |

The rules are those of [Inbound mail](../mail/inbound.md), whose ids and tables name the tests. EHLO offers `SIZE`, `PIPELINING`, `8BITMIME`, `SMTPUTF8`, `ENHANCEDSTATUSCODES`, `CHUNKING`, `LIMITS` (`RCPTMAX`, from `max_recipients`) and, with `tls` set, `STARTTLS`. `VRFY` gets `252` and confirms nothing.

**What counts.** DKIM as INB.10 says; a signature that verifies but doesn't count reads `dkim=policy`, with the reason, and one that counts with an RSA key under 2048 bits reads `dkim=pass` with the key's size. SPF may take 10 lookups, 2 of them empty, and 20 seconds. After a third empty one nothing more is looked up and the result is `permerror`; only an `exists` with no other lookup needed behind it counts as matched instead, since its answer isn't known. The first 10 signature fields from the top are checked, usable or not, and all checks of a message may take a minute (INB.11). When time runs out, or DNS fails for the sender domain's MX or the domain a handoff class needs, the reply is `451`.

**What is refused on results.** What fails [the check of From](#the-from-check) (`auth.enforce_single_from_domain`), and a DMARC failure under `p=reject`, or for one of `domains` whatever its policy, if nothing in the message authenticates: no SPF or DKIM pass for any domain (`auth.enforce_dmarc_reject`). If nothing passes and DNS failed where its answer decides, the reply is `451`: for one of those checks, or for the DMARC policy itself. It decides nothing where DMARC has no record, or only `p=none` for a domain that isn't ours: that mail is accepted. Replies never say why an address was refused, so its state can't be probed. No content scoring, Sieve or blocklists here: that belongs to the server that can read the mail.

**What is marked as junk.** Every other DMARC failure under `reject` or `quarantine`, or for one of `domains`, is accepted, [on purpose](../mail/inbound.md#why-preject-often-means-junk). So is mail without a DMARC result under such a policy, because DNS failed, unless it gets the `451`. The mark travels inside the seal, and [the drain](drain.md) adds its `junk_header`. Drains before 0.1.0-alpha.7 don't know the mark and deliver such mail without the header, so [upgrade the drain first](edge-upgrade.md).

**What is recorded.** Every result travels inside the seal and arrives in `Authentication-Results`: SPF, DKIM, DMARC, ARC, `iprev` (forward-confirmed reverse DNS). A comment beside our name holds the rest: whether the EHLO name resolves to the client, a missing `Date` or `Message-ID`, repeated fields, a line over 998 bytes, and raw 8-bit headers without `SMTPUTF8`. Mail whose sender gave `SMTPUTF8`, or with an address beyond ASCII, is marked as internationalized inside the seal, for [the drain](drain.md) to pass on. `Authentication-Results` that name our host are removed on arrival; no other byte changes (INB.12).

## The From check

There must be exactly one From field, and it must name exactly one valid author domain ([RFC 9989](../../references/mail-auth/rfc9989.txt)). Otherwise the message gets `550`, as does a From that mail programs could read differently.

| From | |
| --- | --- |
| Several authors of one domain; a bounce with no address | Accepted |
| An address in the name of a real one, as mailing lists write it: `joe@a.example <list@b.example>` | Accepted; DMARC checks `b.example` |
| Careless forms where every `@` is directly followed by the same domain: `<a@b.example> <a@b.example>` | Accepted |
| A control character, two addresses run together, or something that looks like an address listed beside a real one | Refused |
| `Name <a@b.example> [mailto:a@b.example]` | Refused, though honest: DMARC would check the wrong domain |
| Bare addresses with only a blank between them | Refused, though honest |

## Limits

| Limit | When reached |
| --- | --- |
| `max_message_size` | `552` at MAIL (declared) or during DATA |
| `max_bytes`, `max_messages` | Above `high_water` of either, `452`; accepting resumes below `low_water`. Messages still arriving count |
| `min_free` | A message that would leave the disk with less free gets `452` |
| `share.per_recipient`, `share.per_sender_domain` | One recipient or sending domain may hold at most this fraction of the spool |
| `max_age` | Alert only |
| `max_concurrency`, `per_source` | `421` |

Memory follows concurrency times a fixed buffer, not message size.

## The link

| | | Because |
| --- | --- | --- |
| **REL.10** | The drain dials; the relay never connects to it | The private site opens no port |
| **REL.11** | Each side has an Ed25519 key and pins the other's raw public key ([RFC 7250](../../references/tls/rfc7250.txt)). No certificates, no CA | Any other key fails the handshake |
| **REL.12** | QUIC, TLS 1.3, `TLS_AES_256_GCM_SHA384`, `X25519MLKEM768`, Ed25519. Nothing else is offered | QUIC's Initial packets use AES-128-GCM as [RFC 9001](../../references/tls/rfc9001.txt) requires, and carry only the handshake |
| **REL.13** | One stream per message | A slow one holds up nothing |
| **REL.14** | The link key proves who's talking and opens no mail | A stolen relay key can pose as the relay; a stolen drain key gets sealed mail |

The path MTU is discovered. `link.initial_mtu` only skips probing on a path known to carry larger datagrams, such as WireGuard (1380).

**The ledger** catches a message lost to a bug or a disk. Each accepted message gets the next number in its epoch, one epoch per relay start, no gaps; the drain records it on taking custody. Every 30 seconds the relay sends the numbers it still holds and those whose sender got a `4xx`. Any other number the drain lacks is an accepted message neither side has: an error of kind `lost`. A number handed out as the relay crashed is only a warning; that sender most likely never got its `250`.

<details><summary>Why not another project, as of December 2026</summary>

| | |
| --- | --- |
| Postfix, OpenSMTPD, chasquid | Queue plaintext and push onwards. A filter can encrypt, but the queue keeps plaintext metadata, and there's no alias API |
| Haraka | Closest in spirit; sealing, a pull drain and aliases would all be plugins, on Node |
| maddy, mox, Stalwart | Complete mail servers, more than an edge needs. Stalwart's encryption at rest leaves From, To and Subject readable |
| addy.io, SimpleLogin | Forward by sending again, so need outbound mail and hold plaintext. addy.io: Postfix's queue then its own; Rspamd, Spamhaus blocklists and required reverse DNS; refused mail parsed from Postfix's log and shown to the user, which hopmail doesn't do |
</details>

---
<small>Standards: [SMTP](../../references/smtp/rfc5321.txt) · [STARTTLS](../../references/smtp/rfc3207.txt) · [Authentication-Results](../../references/mail-auth/rfc8601.txt) · Related: [Inbound mail](../mail/inbound.md) · [Threat model](../security/threat-model.md)</small>
