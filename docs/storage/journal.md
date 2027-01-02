# Journal

> Messages never change. Everything about them does, and that lives here.

![Checkpoints and segments chained by hash; the index replays them; they name objects by id and commitment.](../diagrams/journal.svg)

Each account has one; so does the server, for state that belongs to nobody. Commits go into **segments**; now and then the whole state goes into a **checkpoint**.

## Invariants

| | | Because |
| --- | --- | --- |
| **JRN.1** | A commit takes effect when all its frames are fsynced in both copies, and is acknowledged only then | Whole or absent |
| **JRN.2** | Commits are numbered from 1 with no gaps, below 2⁶³ | One counter serves IMAP, JMAP and DAV |
| **JRN.3** | Any failed write or fsync ends the segment, as a crash does. A new one starts, with a new salt. A frame number is never sealed twice | It would reuse a nonce |
| **JRN.4** | Every segment and checkpoint carries the chain hash up to it | Missing, reordered or swapped parts show |
| **JRN.5** | The two copies are byte for byte the same. On start, the longest valid chain found across both is the truth, and the lesser copy is rewritten from it before anything is served | They may differ after a crash or damage |
| **JRN.6** | Bytes after that chain are an interrupted write if neither copy continues it; otherwise they're damage, and alert | An acknowledged commit is never mistaken for a torn one |
| **JRN.7** | A record names an object by id **and** commitment | A swapped file is caught |
| **JRN.8** | A removal leaves a tombstone for at least 90 days, and longer than its file exists | Clients away on holiday sync instead of starting over |
| **JRN.9** | Object files, old segments and old checkpoints are deleted 7 days or more after what replaced them | A backup may take that long |
| **JRN.10** | An object no journal names is reported and kept | If the journal is what's damaged, it's all there is |
| **JRN.11** | The server's journal records every account's position and chain hash hourly | One account can't be rolled back alone for longer |

## Segment, byte by byte

The [container's](container.md) 96-byte header with purpose `2`, then frames, numbered from 0:

```
frame i = u32 n ‖ AES-256-GCM(seal_key, nonce(i, final), plaintext, associated data = u32 n)
          n = bytes of ciphertext and tag, at most 16 MiB
plaintext = u32 length ‖ CBOR ‖ zeros up to a multiple of 256
```

| Frame | Holds |
| --- | --- |
| 0 | [Head](schema.md#journal): account, segment number, writer's term, key epoch, chain hash so far |
| 1 … | Commits. A large one spans frames, all but its last marked `more` |
| Last, `final = 1` | Tail: last commit and chain hash. Then the container's SHA-256 trailer |

A segment ended by a crash has no tail or trailer. `chain(0)` is 32 zero bytes; `chain(k) = SHA-256(chain(k−1) ‖ the CBOR of commit k)`, its frames' CBOR joined.

A **checkpoint** is a container with purpose `7`. Its body is one commit's worth of records that rebuild the state, with its commit number, chain hash, and the oldest commit whose tombstones are all still there.

## Resealing

For a broken suite or a stolen key: write new object files, then a checkpoint **at the same commit number** with the old chain hash and the new commitments, then delete the old files as JRN.9 allows. Clients notice nothing.

## What has to be here

If the index were rebuilt without any of these, clients would notice. [Schema](schema.md#records).

| | |
| --- | --- |
| **Mailboxes** | Id · name · parent · role · subscription · sort order · rights · `UIDVALIDITY` · next UID |
| **Messages** | Object · thread · when it was received · mailboxes, with a UID and a `\Deleted` mark in each · keywords · the commit that last changed it |
| **Calendars, address books** | Id · name · colour · rights · each resource's name, tag and schedule tag · each person's own colour, alarms and visibility on shared ones |
| **Birthdays** | The contacts this person [hides](../calendar/generated.md#hiding-one), by UID |
| **Scheduling, sending, rules** | Invitations already sent or processed · identities · outbox · Sieve scripts |
| **Memory** | Tombstones · edge ids delivered and write ids seen in the last days · incarnation |
| **Server** | Accounts · groups · app passwords · provider grants, sealed again · push subscriptions · edges' deployment checks · every account's position |

## Tokens clients hold

| Protocol | Token | Made from |
| --- | --- | --- |
| IMAP | `HIGHESTMODSEQ`, `MODSEQ` | Commit number |
| JMAP | `state` | Incarnation and commit number |
| DAV | `sync-token`, `CTag` | Incarnation and commit number |

**Incarnation** is random, set when the volume is created and again on every restore. A token from another incarnation, or from a commit that hasn't happened, makes that client start over, and the second case alerts: it means the volume went back in time. So does a token older than the checkpoint's oldest complete commit: JMAP can't calculate changes, DAV refuses the token, and IMAP is told every UID that's gone.

---
<small>Standards: [CONDSTORE and QRESYNC](../../references/imap/rfc7162.txt) · [JMAP](../../references/jmap/rfc8620.txt) · [DAV sync](../../references/webdav/rfc6578.txt) · [CTag](../../references/webdav/caldav-ctag.txt) · Related: [Index](index.md) · [Upgrades](../architecture/upgrades.md)</small>
