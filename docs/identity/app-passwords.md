# App passwords

> For clients that can't sign in properly. One per device, made by us, never by a person.

```mermaid
sequenceDiagram
  actor P as Person
  participant W as Web
  participant S as Store
  participant I as Provider
  P->>W: "Add my phone", mail and calendars
  W->>I: sign in again, now
  I-->>S: identity, long-lived grant
  S-->>P: password, shown once
  Note over P,S: or a profile that already holds it
  P->>S: first use
  S-->>P: notice: new device, protocol, network
```

## Format

```
hop_<id>_<secret>_<check>      base32, lower case, no 0 1 8 9
     60 bits  160 bits  30 bits
```

| Part | For |
| --- | --- |
| `hop_` | Secret scanners |
| id | Finding it without searching; safe to show and log |
| secret | 160 bits from the kernel |
| check | Truncated SHA-256 of the rest; rejects typos before any lookup |

## Invariants

| | | Because |
| --- | --- | --- |
| **PWD.1** | Nobody can choose one. No interface accepts it | A fast hash is safe only for random secrets |
| **PWD.2** | Only HMAC-SHA-256 of it is stored, under a key in the keyring, and compared in constant time | 160 bits can't be searched; slow hashes would only slow us |
| **PWD.3** | It's shown once | |
| **PWD.4** | Made only in the web app, [after really signing in again](sign-in.md). A [local account's](#local-accounts) are made with the server's command line | A borrowed session can't plant one. Whoever can run that command can already act as the server |
| **PWD.5** | It names its protocols: mail, sending, calendars, contacts. Default: what the device asked for | A calendar's password can't read mail |
| **PWD.6** | It never administers, makes other passwords, or changes sign-in | |
| **PWD.7** | It works only while its owner's [grant at the provider](revocation.md) does. A local account's works until it's revoked or the account is suspended | The provider stays the source of truth, where there is one |
| **PWD.8** | Revoking it closes its open connections | IMAP connections last for days |
| **PWD.9** | Wrong guesses slow down that id and that network, never the account, and the right secret is never delayed for its id | Locking people out is an attack too |
| **PWD.15** | Slowing a network needs its real address, so behind a proxy it's off, with a warning, until the proxy is [listed](../security/network.md) | Otherwise one guesser slows everyone |
| **PWD.10** | The owner sees each one's name, protocols, last use and coarse network | People recognise their own devices |
| **PWD.11** | It's accepted only by `PLAIN` or HTTP Basic, inside TLS | |

## Wrong guesses

| | Password id | Network |
| --- | --- | --- |
| Free | 5 | 20: it may be a whole office |
| Each one after | 1 s, doubling up to 64 s | the same |
| Forgotten after | 15 minutes without another | the same |

The longer wait counts. They're kept in memory only, at most 10,000 ids and networks: then the one that's been quiet longest makes room.

## Local accounts

An administrator makes one on the server itself. It belongs to no provider, so there's no sign-in to repeat and no grant to lose: its app passwords are all it has.

## Binding to a certificate

![may](../badges/may.svg) Recommended wherever the client can present one. [Certificates](certificates.md) says how.

| Bound to | Survives renewal | Use |
| --- | --- | --- |
| **Name + issuer** | Yes | Default. The CA could impersonate the device |
| **Public key** | Only with the same key | Strict. No CA needs trusting |
| Nothing | – | Anyone who copies the password has it |

| | | Because |
| --- | --- | --- |
| **PWD.12** | A bound password without its certificate fails like a wrong one | An attacker learns nothing |
| **PWD.13** | Binding is by presenting: open the enrolment page from the device, on the [certificate host name](certificates.md), and confirm what it shows | Typed fingerprints are wrong ones |
| **PWD.14** | A binding can be tightened, never loosened or removed. Make a new password instead | Otherwise it's the attacker's first step |

> [!WARNING]
> Apple's Mail, Calendar and Contacts profiles have [no field](../../references/discovery/apple-caldav.yaml) for a client certificate. Expect unbound passwords there; a per-app VPN is the only binding Apple offers.

---
<small>Standards: [PLAIN](../../references/identity/rfc4616.txt) · [Basic](../../references/http/rfc7617.txt) · [HMAC](../../references/crypto/rfc2104.txt) · [NIST 800-63B](../../references/identity/sp800-63b.pdf) · Related: [Sign-in](sign-in.md) · [Revocation](revocation.md)</small>
