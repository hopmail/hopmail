# Network

> TLS ends inside hopmail, and hopmail asks DNS itself.

```mermaid
flowchart LR
  c([Client]) -->|TLS| i{{Ingress<br>reads SNI only}} -->|same TLS| f[Front end]
  s([Mail server]) -->|:25 STARTTLS| r[Relay or MTA]
  f <-->|mutual TLS or inherited socket| t[Store]
  t --> e[egress] -->|DoT or DoQ| d([Resolvers])
```

## Ports

| Port | | TLS | Client certificate |
| ---: | --- | --- | --- |
| 443 | JMAP, CalDAV, CardDAV, web | 1.3 | On its own host name |
| 993 | IMAP | 1.3 | On its own host name |
| 465 | Submission | 1.3 | On its own host name |
| 25 | Relay only | STARTTLS, 1.2 or later | Never asked |
| private | LMTP · between roles · to the MTA | 1.3 | Always, name pinned |
| private | Metrics and health | None: bind it privately | – |

No 143, 587, 110, or plain 80.

## TLS

| | | Because |
| --- | --- | --- |
| **NET.1** | TLS 1.3 only, with `TLS_AES_256_GCM_SHA384`. The one exception is port 25: 1.2 with ephemeral keys and AES-GCM, counted | Refusing a sender there means losing mail |
| **NET.2** | Post-quantum hybrid groups first; between our own parts, nothing else | CRY.3 |
| **NET.3** | No early data | Replays |
| **NET.4** | Peers are checked by name; public ones against the host's roots, private ones against a configured CA | A valid certificate for someone else is still someone else |
| **NET.5** | Certificates and trust files reload when they change. The one exception is the CA [the drain](../operate/drain.md) checks the mail server against: it's read at the start | Short-lived ones must be painless |
| **NET.6** | hopmail warns when a certificate it uses expires within 14 days, or a third of its life if shorter. The same CA is the exception | |
| **NET.7** | The client address from a proxy is used for rate limits and logs only, and only from listed proxies | It's a hint |

> [!NOTE]
> Routing on SNI works because names travel in clear. Don't publish Encrypted Client Hello keys for these names unless the ingress can open them.

## DNS

| | | Because |
| --- | --- | --- |
| **NET.10** | One resolver, in hopmail, for every lookup by every part | One place to be right |
| **NET.11** | DoT or DoQ to resolvers given by address and certificate name. Never plain DNS, never the host's settings | The host's may be wrong or watched |
| **NET.12** | DNSSEC is validated here. "Bogus" is a failure, not "unsigned" | An encrypted path to a lying resolver is still a lie |
| **NET.13** | Root trust anchors ship with releases and follow automated rollover | |
| **NET.14** | Private names, such as a cluster's, go only to servers configured for that suffix, which must be authenticated too or be on the same host | They can't be validated |
| **NET.15** | When DNS fails, mail is deferred, never accepted on a guess | Senders retry |

---
<small>Standards: [TLS 1.3](../../references/tls/rfc9846.txt) · [TLS practice](../../references/tls/rfc9325.txt), [update](../../references/tls/rfc10015.txt) · [1.0 and 1.1 gone](../../references/tls/rfc8996.txt) · [1.2 frozen](../../references/tls/rfc9851.txt) · [1.3 for new protocols](../../references/tls/rfc9852.txt) · [Extensions](../../references/tls/rfc6066.txt) · [ALPN](../../references/tls/rfc7301.txt) · [X.509](../../references/tls/rfc5280.txt) · [Names](../../references/tls/rfc9525.txt) · [Raw keys](../../references/tls/rfc7250.txt) · [QUIC](../../references/tls/rfc9000.txt), [with TLS](../../references/tls/rfc9001.txt), [recovery](../../references/tls/rfc9002.txt) · [DoT](../../references/dns/rfc7858.txt), [profiles](../../references/dns/rfc8310.txt) · [DoQ](../../references/dns/rfc9250.txt) · DNSSEC: [overview](../../references/dns/rfc9364.txt), [4033](../../references/dns/rfc4033.txt), [4034](../../references/dns/rfc4034.txt), [4035](../../references/dns/rfc4035.txt), [algorithms](../../references/dns/rfc9904.txt), [no SHA-1](../../references/dns/rfc9905.txt), [root anchors](../../references/dns/rfc9718.txt) · [Cleartext obsolete](../../references/smtp/rfc8314.txt)</small>
