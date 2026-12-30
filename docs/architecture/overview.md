# Overview

> Few parts, one of which holds the keys.

![The whole system.](../diagrams/system.svg)

## Principles

| | | Because |
| --- | --- | --- |
| **ARC.1** | Files are the truth. Every database can be deleted and rebuilt | Software dies before data does |
| **ARC.2** | Standards at every boundary; our own formats only where none fits, with a public spec | Anyone can replace us |
| **ARC.3** | No part trusts its position. Being behind a proxy, on a private network or in the same cluster grants nothing | Networks get flattened |
| **ARC.4** | Every hop between parts is mutually authenticated, on one host or many | Follows from ARC.3 |
| **ARC.5** | Everything stored or sent between parts carries a version | So does what we're sure won't change |
| **ARC.6** | The strongest widely deployed cryptography is the floor, with no fallback setting | Fallbacks are what attackers ask for |
| **ARC.7** | Accepted data is never dropped, bounced or silently altered | A `250` is a promise |
| **ARC.8** | A setting exists only if real deployments differ on it | Every option is a combination to test |

## Parts

| Part | Does | Can be replaced by |
| --- | --- | --- |
| **hopmail-server** | Mail, calendars, contacts, sign-in, search | – |
| **[hopmail-relay](../operate/relay.md)** ![may](../badges/may.svg) | Public MX that can't read what it holds; aliases | Any MTA with a client certificate |
| **[hopmail-drain](../operate/drain.md)** ![may](../badges/may.svg) | Fetches from the relay, delivers over LMTP | Comes with the relay |
| **[Outbound MTA](../mail/outbound.md)** | Queues and retries outgoing mail | Any MTA that enforces the same policy |
| **Identity provider** | Decides who people are | Any OpenID Connect provider |
| **[Web](../apps/web.md)**, **[Android](../apps/android.md)** ![may](../badges/may.svg) | Calendars and contacts | Any JMAP or DAV client |

## Scale

| | Designed for | Consequence |
| --- | --- | --- |
| Accounts | A household to a few hundred people | One store, no sharding |
| Data | A few TB, millions of objects | One file per object |
| Availability | Upgrades nobody notices; node loss needs a person or an orchestrator | [One writer, handed over](upgrades.md) |
| Copies | One, plus backups | Damage is detected here and [repaired from backup](../storage/backup.md) |

## What we rely on

| Trusted from the host | Not trusted |
| --- | --- |
| Root certificates, kept current by the OS | Its DNS resolver: [ours](../security/network.md) validates |
| The clock. Wrong time breaks certificates, tokens and DKIM; hardened hosts use NTS | File timestamps: never read, never meaningful |
| The kernel, and `fsync` on a local filesystem | Forwarded headers and addresses, as identity |

## Not doing

Webmail · POP3 · S/MIME and PGP on the server · active-active stores · hosting for strangers.

---
<small>Next: [Processes](processes.md) · [Threat model](../security/threat-model.md) · [Decisions](../decisions.md)</small>
