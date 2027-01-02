# Processes

> One binary, many small processes. Whatever parses hostile bytes holds nothing worth stealing.

![The supervisor starts front ends, the store and two helpers. Only the store touches keys and the volume.](../diagrams/processes.svg)

## Roles

| Role | Reads | Holds | If taken over |
| --- | --- | --- | --- |
| `jmap` `imap` `dav` `submission` | Clients | Its TLS key; sessions passing through it | Accounts that sign in through it, while it lasts; any app password sent to it; it can lie about the certificate that came along |
| `lmtp` | The inbound edge, and reports from the outbound MTA | Its TLS key | Can forge inbound mail |
| `store` | Only the other roles | Every storage and signing key | Everything |
| `parse` | One object at a time | Nothing | Can lie about that object |
| `egress` | Nothing it can read: it carries bytes | Nothing | Can cut off or delay the provider, push services and the MTA |

## Invariants

| | | Because |
| --- | --- | --- |
| **ARC.10** | Only the store reads the volume or a storage key | One place to audit |
| **ARC.11** | The store verifies the credential itself, then returns a session for one account and one protocol. A front end can't name an account | A front end is assumed hostile |
| **ARC.12** | The store never parses message, calendar or contact content. `parse` does, starting clean for each account | Parsers are where memory and logic bugs live |
| **ARC.13** | The store opens no socket to the outside. `egress` connects only to names from the config or a push subscription, and checks the address it actually reached: never a private one unless configured | Stops request forgery |
| **ARC.18** | TLS to the provider and the MTA ends in the store, through `egress`. So do hopmail's client credentials there | Whoever ends that TLS can say who anyone is |
| **ARC.14** | Each role is confined before it reads input: its own files, its own system calls, no new processes, no core dumps | Contains what gets through |
| **ARC.15** | Roles on one host talk over sockets handed down at start; on several hosts, over TLS 1.3 with each peer's name pinned | A certificate from the right CA isn't enough |
| **ARC.16** | A crash ends that process only, and logs where, never what | Messages in a panic leak |
| **ARC.17** | Front ends keep no state that outlives a connection | Any number can run |

> [!IMPORTANT]
> A front end sees the plaintext of the sessions it serves. Separation limits **whose** mail a bug exposes and for **how long**; it isn't end-to-end encryption.

---
<small>Standards: [TLS 1.3](../../references/tls/rfc9846.txt) · [Service identity](../../references/tls/rfc9525.txt) · Related: [Upgrades](upgrades.md) · [Network](../security/network.md)</small>
