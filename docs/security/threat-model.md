# Threat model

> What each attacker gets, and what we don't claim.

![Seven attackers and what stops each.](../diagrams/threats.svg)

## Attackers

| | Who | Gets | Doesn't get |
| --- | --- | --- | --- |
| **THR.1** | Someone on the network | Host names, timing, sizes | Content; a weaker connection |
| **THR.2** | Anyone who can send mail | To be read by a parser with no keys, no network and no disk | A calendar entry, reply or alarm nobody accepted |
| **THR.3** | The ingress | Host names, addresses, the power to cut off | Any credential or content |
| **THR.4** | One front end | Accounts using it, while it lasts; app passwords sent to it, and to lie about which certificate came with them | Other accounts, storage keys, the volume |
| **THR.5** | The relay | Mail as it arrives; can drop, delay or forge | Mail already sealed; the private network |
| **THR.6** | A copy of the volume or a backup | Counts and padded sizes | Anything inside |
| **THR.7** | Write access to the volume | To destroy, or put back an older state: of the volume, or of one account for up to an hour | Undetected edits, swaps or removals inside what's there |
| **THR.8** | A lost or stolen device | What's on it, until revoked | Other devices' access |
| **THR.9** | The identity provider | To sign in as anyone it vouches for | Old mail sealed to the relay's recipients |
| **THR.12** | The outbound MTA | Outgoing mail not yet sent; can drop or delay it | The signing keys; a say in what inbound mail is trusted |
| **THR.10** | Root on the running server | **Everything** | – |
| **THR.11** | A quantum computer, later, with recorded traffic | Traffic with peers that offered only classical key exchange | The volume, relayed mail, traffic with modern clients |

## Attacks

| | Attack | Answer |
| --- | --- | --- |
| **THR.20** | Strip or downgrade TLS | Clients: no cleartext port, TLS 1.3 only. Servers: STARTTLS required inbound; MTA-STS and DANE [published](../operate/dns.md) and [enforced](../mail/outbound.md) |
| **THR.21** | Offer a weaker sign-in method | A short fixed list, only inside TLS, nothing negotiated down |
| **THR.22** | Guess passwords | None are chosen by people; [160 random bits](../identity/app-passwords.md) |
| **THR.23** | Replay a stolen token | Five minutes, and [an hour](../identity/revocation.md) for a connection it opened; one audience, one client, its protocols only; bound to a key where the provider can |
| **THR.24** | Spoof a proxy header | Identity is [never read from one](../identity/certificates.md) by default |
| **THR.25** | Smuggle a second message or command | Bare CR or LF is refused; buffers are dropped at STARTTLS |
| **THR.26** | Forge a sender | [DMARC enforced](../mail/inbound.md); exactly one `From`; our own result headers can't be planted |
| **THR.27** | Fake or alter an invitation | [Organizer must match](../calendar/scheduling.md) an authenticated sender |
| **THR.28** | Fill the disk, memory or CPU | Limits per source, account and object, all below what the host has |
| **THR.29** | Poison DNS | [Validated here](network.md), over an authenticated channel |
| **THR.30** | Learn content from size or timing | Separate compression, padding, no deduplication |
| **THR.31** | Make the server fetch an address | Only [`egress`](../architecture/processes.md) can, and not private ones |
| **THR.32** | Slip into a dependency | [Reviewed, few, pinned](supply-chain.md) |

## Not claimed

> [!WARNING]
> - **Not end-to-end.** The running server reads mail to serve, search and filter it.
> - **Rollback** by someone who can write to the volume looks like a crash. It's noticed when a client holds a newer token (JRN.11 narrows it), and can bring back a revoked app password.
> - **An old client looking up its settings over plain HTTP** can be sent to the wrong server.
> - **DMARC vouches for a domain,** not the person writing from it.
> - **What a device or a removed group member already synced** can't be taken back.

---
<small>Reporting a vulnerability: [SECURITY.md](../../SECURITY.md) · Related: [Processes](../architecture/processes.md) · [Cryptography](cryptography.md)</small>
