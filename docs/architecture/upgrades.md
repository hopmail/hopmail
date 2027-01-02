# Upgrades

> Two versions run for a moment. Only one ever writes.

![The new store replays read-only beside the old one, the old one closes its segments and exits, the new one takes the lock with a higher term, and front ends retry what they held.](../diagrams/handover.svg)

## Invariants

| | | Because |
| --- | --- | --- |
| **UPG.1** | A store writes only while it holds the volume's exclusive lock, for the life of its process. It lets go only by exiting | The kernel releases it; no timeout to get wrong, no late write |
| **UPG.2** | Each holder writes a higher **term** into every journal segment. A lower term after a higher one is damage, and alerts | Proves there was one writer |
| **UPG.3** | The store refuses a network filesystem | Locks and `fsync` there mean less |
| **UPG.4** | A new version first writes the old formats. Newer formats are turned on by a separate command, once | Until then, going back is just running the old binary |
| **UPG.5** | A store refuses a volume whose formats are newer than it knows | Never guess |
| **UPG.6** | Formats are only ever added. Every version reads every format ever released, tested against files kept from each release | Thirty years |

## Where the new store runs

| | Pause | Needs |
| --- | --- | --- |
| Same node | Moments | A volume two local processes can open |
| Another node | Until the volume moves | Storage that attaches to one node at a time, and enforces it |
| Node lost | Until someone or something reattaches it | The same guarantee: force-detaching from a node that still runs risks two writers |

Front ends hold writes during the pause and answer with a temporary failure if it runs long. Their own upgrade closes long-lived connections politely, and clients reconnect.

> [!WARNING]
> UPG.1 is only as good as the storage layer. If it lets two nodes attach one volume for writing, nothing in hopmail can prevent damage; UPG.2 detects it afterwards.

---
<small>Related: [Journal](../storage/journal.md) · [Deploy](../operate/deploy.md)</small>
