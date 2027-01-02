# Sealing and keys, relay and drain

> The relay seals to keys it doesn't hold. Any one of them opens a message.

```mermaid
flowchart LR
  r[Relay] -->|seals to every recipient| m[[Sealed message]]
  d[Drain key] -->|opens| m
  k[Recovery key<br>offline] -->|opens| m
```

> [!NOTE]
> As shipped: [age](https://age-encryption.org) with post-quantum hybrid recipients (ML-KEM-768 with X25519, `age1pq1…`, stanza `mlkem768x25519`). The [container](../storage/container.md) replaces it, with [stronger parameters](../security/cryptography.md) and no compatibility: [empty the spool and custody first](edge-upgrade.md#to-the-shared-container).

| | |
| --- | --- |
| **Sealed** | The whole message as received; the envelope, connection facts, TLS details, authentication results, forwarder verdict |
| **To whom** | Every key in `seal.recipients`: the drain's and an offline recovery key |
| **Off switch** | `seal.none = true` stores plaintext, for those who trust the relay's disk |
| **Stored fields** | Every target and alias note in the relay's `state.redb`, sealed to the same keys |

## Pinning

| | | Because |
| --- | --- | --- |
| **DRN.10** | `drain.expect_stanzas` is how many recipients a message must have, or a list of counts during a rotation. Any other count is refused, alerted on and kept in custody. Targets and notes are checked the same way | A compromised relay's cheapest attack is adding its own key |
| **DRN.11** | Counting, not comparing fingerprints | age stanzas don't say which key they're for, by design |
| **DRN.12** | When the relay's recipients change, the drain seals stored fields again, only to its own `seal_recipients`. It refuses a set whose count `expect_stanzas` doesn't accept, or that holds none of its keys | A relay that named the keys could name its own |

During a rotation a relay could add its key to mail sealed to the smaller set: keep the window short.

## Rotate

1. **Drain:** add the new private key to `identities` beside the old, list both counts in `expect_stanzas` (e.g. `[2, 3]`), set `seal_recipients` to the new set, restart.
2. **Relay:** set `seal.recipients` to the new set, restart. New mail uses it; stored fields are sealed again over the link. Until they all are, it warns (`kind="seal"`) every 5 minutes.
3. **Wait** until the relay logs `every stored target and note is sealed to the current seal.recipients`, and both `hopmail_relay_spool_oldest_seconds` and `hopmail_drain_custody_oldest_seconds` are shorter than the time since step 2. Messages still held were sealed to the old set.
4. **Drain:** remove the old key from `identities`, set `expect_stanzas` to the new count.

## Lost keys

| Lost | Then |
| --- | --- |
| **Drain** | Make a new one, and [rotate](#rotate) with the recovery key standing in for the old one in `identities` until step 4 |
| **Recovery** | Nothing stops. Make a new one and rotate now |
| **Both** | Mail held on either side, every target and every note are gone. Make new keys, and set the targets again |
| **Link**, either side | Make a new one, give its public key to the other side, restart both. No mail was sealed to it |
| **Directory** | Restore it from its backup. Without it the relay won't open `state.redb`: start a new one and make every alias again |

A **stolen** drain or recovery key opens every sealed file its holder can copy: rotate, and expect old backups to stay readable. Replace a stolen link key at once.

## Take a message out of custody

Move `custody/<id>.hop` elsewhere and restart the drain; it forgets each one whose file is gone and logs it as `lost`. The copy stays sealed.

To deliver it after all, copy it whole into `data_dir/return/`, readable and deletable by the drain, and restart. It goes to all its recipients, also any that had it before. One that doesn't open, or isn't the message its name says, stays there as `<id>.taking` until you rename or remove it.

## Recover by hand

The recovery key opens any `data_dir/spool/<id>.hop` on the relay or `data_dir/custody/<id>.hop` on the drain, with an `age` that knows `mlkem768x25519` (Go age 1.3.0 or later):

```sh
age -d -i recovery.key <id>.hop > frame
```

| The frame, in order | |
| --- | --- |
| `HOPMAIL1` | Start, and version |
| The message | Exactly as received |
| Metadata | JSON |
| Its length | u32, big-endian |
| `HOPMEND1` | End |

Split it from the end: the length sits just before `HOPMEND1`. In the metadata's `recipients`, `target` is set only when it's `default_target`; an alias's or owner's is in `sealed_target` and the note in `note`, each base64 of another such frame, whose message is the address, or the note as JSON.

<details><summary>Oddities</summary>

Files in either `tmp/` are unfinished writes, deleted at startup. `age-inspect` before 1.4.0 calls these files' post-quantum status unknown: the age crate adds a random `*-grease` stanza to each, which wraps no key, and which pinning skips.
</details>

---
<small>Standards: [ML-KEM](../../references/crypto/fips-203.pdf) · Related: [Drain](drain.md) · [Commands](edge-commands.md)</small>
