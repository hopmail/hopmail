# Flows

> Durable first, then acknowledged, then everything else.

## Receiving

![The edge delivers over LMTP; the store has the message parsed, seals and fsyncs it, commits the journal, and only then answers 250.](../diagrams/inbound-flow.svg)

| | | Because |
| --- | --- | --- |
| **FLO.1** | Success is reported only after the object and its journal commit are both fsynced | A crash loses nothing acknowledged |
| **FLO.2** | Each recipient is committed and answered separately | One full mailbox never costs another |
| **FLO.3** | A repeated delivery is recognised by edge, edge id, recipient **and** message hash, and answered `250` | The edge delivers at least once, and queue ids get reused |
| **FLO.4** | If `parse` fails on a message, it's stored anyway, unparsed and flagged | Strange mail is still mail |
| **FLO.5** | Indexing, push and scheduling come after the answer, and can be redone | They're derived |

## Changing

| | | Because |
| --- | --- | --- |
| **FLO.6** | A change is one journal commit, whole or absent | No half-moved message |
| **FLO.7** | JMAP, IMAP and DAV edits go through the same commit, with one counter | Clients on different protocols agree |
| **FLO.8** | A write names the version it read when its protocol allows, and a stale one is refused | Lost updates are silent |
| **FLO.9** | A front end may retry any write: each carries an id the store remembers for a day | Handover and network loss |

## Sending

```mermaid
flowchart LR
  c([Client]) -->|JMAP or :465| s[store]
  s -->|may this account<br>use this From?| s
  s -->|DKIM × 2, seal to outbox| v[(volume)]
  v --> e[egress] -->|SMTP, mutual TLS| m[[Outbound MTA]]
  m -->|delivery reports| s
```

| | | Because |
| --- | --- | --- |
| **FLO.10** | The sender address, envelope and header, must belong to the account | DMARC passes for anything we sign |
| **FLO.11** | A submission is accepted once it's in the outbox, and leaves it once the MTA answers `2xx` | Same promise as receiving |
| **FLO.12** | An undo window, when the client asks for one, is held in the outbox | JMAP allows cancelling |

---
<small>Standards: [LMTP](../../references/smtp/rfc2033.txt) · [JMAP Mail](../../references/jmap/rfc8621.txt) · [Future release](../../references/smtp/rfc4865.txt) · Related: [Journal](../storage/journal.md) · [Outbound](../mail/outbound.md)</small>
