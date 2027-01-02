# Backup

> hopmail notices damage. Only a backup repairs it.

> [!CAUTION]
> There is one copy of every message. Without a backup, a damaged file is a lost message.

```mermaid
flowchart LR
  v[(Volume)] -->|1 · snapshot, or in the order of BAK.2| b[(Backup<br>ciphertext)]
  r[Root key] -->|2 · somewhere else| k[(Secret store)]
  o[Recovery key] -->|3 · offline| s([Safe])
```

## Invariants

| | | Because |
| --- | --- | --- |
| **BAK.1** | Any file tool works, on the running server. Everything is already encrypted | Nothing to export, nothing to decrypt |
| **BAK.2** | Copy journals, then objects, then `keyring`, `recovery`, `FORMAT` and `SPEC/`, within 7 days; or take one filesystem snapshot | What's copied later must cover what was copied earlier: objects the journals name, keys that open both. JRN.9 keeps deleted objects around long enough |
| **BAK.3** | The root key is backed up elsewhere, never beside the data | KEY.1 |
| **BAK.4** | Each closed file can be checked without any key, by its trailer. A journal segment without one is open, or was cut by a crash | The backup host needn't be trusted |
| **BAK.5** | A scrub reads every file at least monthly and alerts on the first bad one | While a good copy still exists |
| **BAK.6** | One damaged file can be put back alone; it must match the commitment the journal names | Repair can't become substitution |
| **BAK.7** | A whole restore is a command, not a copy: it sets a new incarnation, and each `UIDVALIDITY` to the greater of the old one plus 1 and the time in seconds | Old tokens would otherwise hide changes |

## Reading it without hopmail

The volume says what it is:

```
FORMAT              plain text: `#` comments, then a name, a space and a version a line:
                    hopmail-volume 1, container 1, schema 1. All three, and no other
SPEC/               the storage pages as shipped, and every standard they cite
recovery{,.2}       root key, sealed to the recovery key
keyring{,.2}        account keys, sealed to the root key
lock
accounts/<account id>/        the server's own is all zeros
  objects/<xx>/<object id>    xx: the id's first byte
  journal/<segment>.seg       numbered from 1, in decimal without leading zeros
  journal/<commit>.ckp        numbered by its commit, the same way
  journal.2/                  the second copy
index/              delete freely
```

A server that finds another line in `FORMAT`, or misses one, doesn't open the volume (UPG.5). Nothing vouches for the file itself. Every other file says its own version, so a reader can go on, and says what's wrong.

With the recovery key, those pages, and any AES, HKDF, CBOR and zstd library, every message, event and contact can be extracted. A standalone reader, sharing no code with the server, does exactly that in every release's tests.

## Restoring

| | |
| --- | --- |
| **One file** | Put it back under its name. A closed file older than its damage is in some older backup; if none verifies, that object is lost, and hopmail can be told so |
| **Everything** | Stop the store. Copy the backup to an empty volume. Put the root key in the mount, or have the recovery key yield it. Run the restore command, which verifies everything before setting a new incarnation. Start |
| **What's lost** | Whatever arrived or changed after the backup. A relay or MTA that still holds mail delivers it again |

## Rehearse

| Every | Do |
| --- | --- |
| Release | Restore a backup elsewhere and let hopmail verify it |
| Year | Recover the root key from the recovery key |

---
<small>Related: [Keys](keys.md) · [Journal](journal.md) · [Observing](../operate/observe.md)</small>
