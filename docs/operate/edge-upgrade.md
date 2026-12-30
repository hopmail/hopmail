# Upgrading the relay and drain

> Drain first, then relay. Going back differs for each.

```mermaid
flowchart LR
  n[Read the notes] --> b[Back up] --> d[Drain] --> r[Relay] --> w[Watch an hour]
```

1. Read the release notes for config, `data_dir` and API changes.
2. Back up the relay's `data_dir`. The drain's needs none for this: see below.
3. Upgrade the drain, then the relay.
4. Watch [the signals](observe.md#relay-and-drain) for an hour, and `hopmail_relay_messages_accepted_total` for the first message.

| | | Because |
| --- | --- | --- |
| **STB.1** | A drain opens what an older or newer relay seals: the frame is versioned, and unknown metadata is ignored | The two are upgraded apart |
| **STB.2** | Each database records its `schema_version` and migrates forward on start; one a newer version touched is refused | Going back needs the steps below |

## Back out

If the release notes call `data_dir` compatible, put the old binary back and restart. Otherwise:

**The relay** can use its backup, once it holds no mail.

1. With the drain up, wait until `hopmail_relay_spool_messages` is 0, then stop the relay. Senders retry.
2. Restore the old binary and the `data_dir` backup, and start. Aliases and changes made since the backup are gone.

**The drain** can't. Its database must match the mail it holds now.

1. Stop the relay; senders retry. Wait until `hopmail_drain_custody_messages` is 0, or as low as it gets, and stop the drain.
2. Set its `data_dir` aside whole. Make a new one, owned by the drain.
3. Copy any `custody/*.hop` left in the old one to `return/` in the new one.
4. Start the old binary, then the relay. The drain [receives those again](edge-sealing.md#take-a-message-out-of-custody), and delivers each to all its recipients, also any that had it before.

> [!CAUTION]
> - Never restore the drain's `custody.redb` from a backup. The drain deletes files that database doesn't know, and mail taken since would be among them.
> - Never copy spool files between relays' data directories. At startup the relay deletes any without an index row, as the leftover of an interrupted write.

## To the shared container

The release that replaces age with the [container](../storage/container.md) reads nothing sealed before it. First let the spool and custody empty, with the old versions. Keep the old recovery key as long as any file sealed to it exists, backups included.

---
<small>Related: [Drain](drain.md) · [Sealing and keys](edge-sealing.md) · [Stabilization](stabilization.md) · [Upgrades of hopmail-server](../architecture/upgrades.md)</small>
