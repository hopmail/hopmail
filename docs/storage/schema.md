# Schema

> Every field inside the seal, so a stranger can write a reader.

![open](../badges/open.svg) Frozen with [container](container.md) version 1. Until then fields may move; afterwards they're only added, and a number is never reused.

[CDDL](../../references/crypto/rfc8610.txt), encoded as deterministic [CBOR](../../references/crypto/rfc8949.txt). An `id` is 16 random bytes, in lower-case hex wherever it names a file. A `time` is milliseconds since 1970 in UTC. The server's own account id is 16 zero bytes, also in the files that belong to no one account. A file whose name isn't an id still has a random one inside.

```cddl
id = bstr .size 16   hash = bstr .size 32   key = bstr .size 32   time = int   commit = 1..9223372036854775807
```

## Metadata

At the start of every [container](container.md) except a journal.

```cddl
metadata = {
  0: 1,             ; schema version
  1: id,            ; this file
  2: id,            ; account
  3: type,
  4: 0 / 1,         ; body as is / one zstd frame
  5: uint,          ; body bytes, stored
  6: uint,          ; body bytes, original
  7: hash,          ; SHA-256 of the original body
  8: time,          ; received, or made
  ? 9: uint,        ; generation: keyring and recovery only
  ? 10: [commit, hash, commit],  ; checkpoint: commit, chain hash, oldest complete commit
  ? 16: tstr,       ; edge id
  ? 17: [tstr, [+ tstr]],        ; envelope sender, recipients
  ? 18: tstr,       ; Authentication-Results, as the edge gave it
  ? 19: { * tstr => tstr },      ; TLS facts
  * uint => any
}
type = 1 / 2 / 3 / 4 / 16 / 17 / 18
```

Types 1 to 4 are in files with purpose object, and 16, 17 and 18 in those with their own. 9 is required in 16 and 17, 10 in 18, and each is an error elsewhere.

| Type | Body |
| --- | --- |
| 1 | A message, the exact bytes received or sent. Also every upload, whatever it holds and whichever protocol it came by: what it's for isn't known yet. Record 14 has the protocol |
| 2 | A calendar object, [iCalendar](../calendar/model.md) |
| 3 | A contact, [vCard](../contacts/model.md) |
| 4 | An attachment or photo. The text of a 2 or 3 names it as `urn:uuid:` and its id |
| 16 · 17 · 18 | Keyring · recovery · checkpoint, below |

## Keys

```cddl
keyring  = { 0: id, 1: [* [id, id, uint, key, 0 / 1, time]] }
         ; root key id; key id, account, epoch, key, retired / current, made
recovery = { 0: [+ [id, key]] }
         ; root key id, root key
```

In a keyring every key id is there once, every epoch once per account, counted from 1, and only an account's highest epoch may be current. `recovery` holds two root keys while one replaces the other.

| Purpose | Opened by |
| --- | --- |
| Object, journal, checkpoint, index | The account key whose id is in the header |
| Keyring | The root key |
| Recovery | The recovery key |

Root and recovery keys have as id the first 16 bytes of `SHA-256("hopmail key" ‖ key)`. Written down, they are `HOPROOT1-` or `HOPRECOVERY1-`, then the key and the first 4 bytes of the SHA-256 of the key alone, together in [Base32](../../references/message/rfc4648.txt) without padding, in groups of four split by `-`.

[App passwords](../identity/app-passwords.md) are hashed with `HKDF-SHA256(a key of the server's own account, no salt, "hopmail app passwords")`. What's hashed is `hop_<id>_<secret>`.

## Journal

```cddl
head  = { 0: 1, 1: id, 2: id, 3: uint, 4: uint, 5: uint, 6: hash, 7: commit, 8: time }
        ; schema, file, account, segment, writer's term, key epoch, chain hash so far, first commit, started
entry = { 0: commit, 1: time, ? 2: bstr, 3: [* record], ? 4: true }
        ; number, when, the client's write id, changes, more frames follow
tail  = { 0: commit, 1: hash }
checkpoint = { 0: uint, 1: uint, 2: uint, 3: [* record] }
        ; highest writer's term so far, key epoch, first segment after it, the state
```

Every frame of a commit repeats its 0, 1 and 2, and the changes are those of all its frames, in order. A segment's key epoch, and a checkpoint's, is that of the key it's sealed under. Neither it nor the term is ever lower than before (KEY.9, UPG.2). A field that isn't here is an error.

## Records

```cddl
record = [kind, bstr, { * uint => any }] / [kind, bstr, null]   ; kind, key, whole new value / tombstone
```

Fields are numbered in the value's map. Names, addresses and keywords are text; what is or isn't so is `true` or `false`; numbers are unsigned, and times are a `time`; a list is an array. One with a `?` may be missing; any other number is an error. A record has to fit in one frame, so what one write can make as long as it likes is split: a part has at most 1,000 answers, or 1,000 of each thing removed. Parts count from 0. In a key a commit is 8 bytes and a part 4, big-endian.

| | Kind | Key | Value holds |
| ---: | --- | --- | --- |
| 1 | Mailbox | id | 0 name, ?1 parent, ?2 role, 3 subscribed, 4 sort order, 5 `UIDVALIDITY`, 6 next UID, 7 commit that last changed it, 8 commit that made it, 9 last commit that may have changed its counts |
| 2 | Message | id | 0 object, 1 size, 2 thread, 3 received, 4 places: `[mailbox, UID, \Deleted mark]` each, 5 keywords, 6 whether it was parsed, 7 commit that last changed it, 9 object's commitment, 10 commit that made it, 11 thread keys, ?12 `[edge's name, internationalized]` |
| 3 · 4 | Calendar · address book | id | Name, colour, order, rights, defaults |
| 5 | Resource in one | collection id ‖ name | Object id and commitment, tag, schedule tag |
| 6 | Own view of a shared one | collection id | Colour, visibility, alarms |
| 7 | Scheduling | hash of UID and party | Last sequence and time, sent and received |
| 8 · 9 · 10 | Identity · outbox entry · Sieve script | id | |
| 11 | Seen | write id (16 bytes) ‖ part, or hash of a delivery (32) | 0 when, ?1 `[commit, answers]` to a write |
| 12 | Volume | empty | 0 incarnation, 1 term of the latest holder |
| 13 | [Hidden birthday](../calendar/generated.md#hiding-one) | card's UID | That this person hides it |
| 14 | Object no message needs | id | 0 commitment, 1 size, 2 protocol, ?3 `[when, write id]` of its upload, ?4 since when nothing can use it: its file may be gone already |
| 15 | Removal | commit ‖ part | 0 when, 1 messages: `[id, commit that made it, thread]` each, 2 mailboxes: `[id, commit that made it, UIDVALIDITY]` each, 3 places: `[mailbox, UID]` each |
| 32 | Account | id | 0 name, 1 addresses, 2 suspended, 3 made |
| 33 | Group | id | |
| 34 | App password | its id, as text | 0 account, 1 HMAC, 2 id of the key it's made from, 3 name, 4 protocols, 5 made, ?6 last use, ?7 its network |
| 35 · 36 | Provider grant · push subscription | id | |
| 37 | Account position | account id | 0 commit, 1 chain hash |
| 38 | [Edge](../mail/inbound.md) | name | Its deployment check: 0 how it stands (1 waiting, 2 passed, 3 failed), 1 since when, ?2 its token while it waits |

Roles count from 1: inbox, archive, drafts, junk, sent, trash. So do protocols: mail, sending, calendars, contacts. A thread key is the first 8 bytes of `SHA-256(subject without its prefixes ‖ 0 ‖ message id)`, one for each id the message has or names, at most 200; messages that share one share a thread. The hash of a delivery is over the edge, the edge id, the recipient and the SHA-256 of the message, the first three each after its length in 8 bytes.

A write is answered change by change: null for what was removed, `[id, fields 0 to 7]` for a message, the same and `[messages, marked deleted, unseen, bytes, emails, unread emails, threads, unread threads]` for a mailbox, or why it was refused, from 1: not found, no such mailbox, no such object, changed, exists, has children, not empty, no mailbox, loop, inbox, over limit, abandoned.

![open](../badges/open.svg) Each other value's field numbers are added here by the change that first writes them.

---
<small>Related: [Container](container.md) · [Journal](journal.md) · [Keys](keys.md) · [Backup](backup.md)</small>
