# Decisions

> What we chose, the best case against it, and what would change our mind.

## Shape

| | Chosen | Best case against | Would change if |
| --- | --- | --- | --- |
| **DEC.1** | One binary, [separate processes](architecture/processes.md) | More moving parts than one process | A sandbox inside one process became as strong |
| **DEC.2** | One copy, [one writer](architecture/upgrades.md) | A lost node is an outage, a bad disk a restore | Most users ran several nodes |
| **DEC.3** | The [edge](architecture/overview.md) is replaceable, given a client certificate | The certificate is a hurdle for a first install | – |
| **DEC.4** | No webmail | People expect it | – It renders hostile HTML beside a session |
| **DEC.5** | TOML, one file per program | No types or reuse | Deployments needed computed config; they can generate TOML |

## Storage

| | Chosen | Best case against | Would change if |
| --- | --- | --- | --- |
| **DEC.10** | [Our own container](storage/container.md) | Home-made formats go wrong. Tink's streaming format is near-identical and reviewed | The outside review says so before it's frozen. Tink's has no key commitment and doesn't say what it is |
| **DEC.11** | One file per object | Millions of inodes; slow to back up | Measurement at 10 million files. Packs could wrap objects unchanged |
| **DEC.12** | No built-in parity | One flipped bit costs a message | Users without backups proved common; a sidecar could add it |
| **DEC.13** | AES-256-GCM, segmented | A repeated nonce is fatal; GCM-SIV forgives | – A fresh key per file removes the risk. NIST's wide-block GCM may become suite 2 |
| **DEC.14** | Symmetric keys only | A new root key needs the recovery key in hand | – It's rare, and should be a ceremony |
| **DEC.15** | [Journal](storage/journal.md) of our own, not a database file | It's a small database engine | A database format came with a standard and several implementations |
| **DEC.16** | iCalendar and vCard at rest | JSCalendar and JSContact are cleaner | They'd aged as well. Properties only they have are [carried across](calendar/model.md) |
| **DEC.17** | zstd | brotli may be denser on text | The [benchmark's rule](storage/benchmark.md) says so |

## Identity

| | Chosen | Best case against | Would change if |
| --- | --- | --- | --- |
| **DEC.20** | [TLS ends in hopmail](identity/certificates.md) | The ingress can't filter HTTP | IMAP and SMTP gained a standard way to forward a certificate |
| **DEC.21** | The provider is asked again every 15 minutes | hopmail holds a long-lived grant per person | Providers agreed on pushing revocation reliably |
| **DEC.22** | App passwords survive a provider outage for 24 hours | So does a disabled user, if the attacker causes it | – `suspend` works at once |
| **DEC.23** | XOAUTH2 beside OAUTHBEARER | It's not a standard | Thunderbird spoke the standard one |
| **DEC.24** | No SCIM | People who never signed in are unknown | Providers implemented one profile of it |
| **DEC.26** | A connection opened with a token lasts [an hour at most](identity/revocation.md), and that isn't a setting | A stolen token's connection may outlive its 5 minutes | – A knob here is mostly a way to get it wrong |
| **DEC.25** | Certificates bind app passwords, on their own host names | [RFC 8314](../references/smtp/rfc8314.txt) says not to ask for one that isn't enough alone | Clients spoke SASL `EXTERNAL` |

## Mail

| | Chosen | Best case against | Would change if |
| --- | --- | --- | --- |
| **DEC.30** | Our own forged result headers [are removed](mail/inbound.md) | It breaks "byte for byte" | – [RFC 8601](../references/mail-auth/rfc8601.txt) requires it |
| **DEC.31** | hopmail signs, [another MTA sends](mail/outbound.md) | One more thing to run | A small Rust MTA enforced DANE and MTA-STS as well |
| **DEC.32** | Spam scoring is a [plug-in](mail/filtering.md) | Out of the box, spam gets through | – |
| **DEC.34** | A DMARC failure under `reject`, or for our own domains, is [refused](mail/inbound.md) only when nothing in the message authenticates. Otherwise Junk | Some forgeries reach Junk instead of being refused | – [RFC 9989](../references/mail-auth/rfc9989.txt) forbids refusing on the policy alone; it loses list mail |
| **DEC.33** | IMAP4rev1 beside rev2 | Two dialects | Apple Mail documented rev2 |

<small>Numbers are never reused. A reversed decision stays, struck through, with the one that replaced it.</small>
