# Outbound

> hopmail decides who may send and signs it. A dedicated MTA gets it there.

![A client submits; hopmail checks the sender, cleans headers, signs twice and seals the outbox; Postfix queues, asks a policy service about MTA-STS, validates DANE, and delivers.](../diagrams/outbound.svg)

## Invariants

| | | Because |
| --- | --- | --- |
| **OUT.1** | Submission is JMAP, or SMTP on 465. Always signed in, always TLS | |
| **OUT.2** | `From`, `Sender` and the envelope must be the account's own, or a [group's](../identity/groups.md) it may send as | Anything we sign passes DMARC |
| **OUT.3** | Signed twice, RSA-2048 and Ed25519, with separate keys and selectors | Not everyone verifies Ed25519; RSA won't last |
| **OUT.4** | Signed: every field that carries meaning, with `From`, `To`, `Cc`, `Subject`, `Date`, `Reply-To` and `Message-ID` listed once more than they appear. No `l=` | Nobody can add a second one |
| **OUT.5** | Signing keys stay in the store. The MTA never holds one | A stolen MTA can send, but not as us tomorrow |
| **OUT.6** | Removed before signing: `Bcc`, client address and host name, `User-Agent`, `X-Mailer`, and any result or trace header the client wrote | They're about the person, not the message |
| **OUT.7** | Missing `Date` and `Message-ID` are added; the id's right side is the domain | Never a host name |
| **OUT.8** | Mail between accounts here never leaves the store | |
| **OUT.9** | Limits per account on recipients and rate; passing one alerts | The first sign of a stolen password |
| **OUT.10** | No marketing tools: one-click unsubscribe, lists and tracking belong to programs that send for them. Their headers pass through, signed | |

## DKIM keys

```mermaid
stateDiagram-v2
  direction LR
  Published: Published<br>DNS only
  Retired: Retired<br>DNS only
  [*] --> Published
  Published --> Signing: 2 days, and seen in DNS from outside
  Signing --> Retired: 180 days
  Retired --> [*]: 14 days, then the record is emptied
```

| | | Because |
| --- | --- | --- |
| **OUT.20** | hopmail signs with a key only after finding it in DNS | A missing record fails every message |
| **OUT.21** | It makes the next pair and says what to publish; publishing is yours, or your DNS tool's | It has no DNS credentials |

## DMARC

`p=none`, read reports for a month, `quarantine` for as long, then `reject`. Alignment is strict: `adkim=s; aspf=s`. SPF lists only the MTA.

> [!WARNING]
> [RFC 9989](../../references/mail-auth/rfc9989.txt) cautions against `p=reject` where people post to mailing lists: lists that alter messages break the signature, and their subscribers' servers refuse it. Use a separate domain for lists, or stay at `quarantine`.

## What the MTA must do

| | | Because |
| --- | --- | --- |
| **OUT.30** | Take mail only from hopmail's certificate | Otherwise it's an open relay |
| **OUT.31** | Enforce DANE and MTA-STS, with DNSSEC validated on its own host | Opportunistic TLS stops nobody active |
| **OUT.32** | Queue for days, on disk, and report failures back over LMTP | OUT.33 |
| **OUT.33** | hopmail matches a report to its message by envelope id, updates the client's status, and files it. Only reports from the MTA's own certificate are matched; any other is ordinary mail | Forged bounces |
| **OUT.34** | Report TLS results to domains that ask | They learn of attacks from us |
| **OUT.35** | Over LMTP it may deliver reports and nothing else ([INB.32](inbound.md)) | A stolen MTA can't plant mail with trusted results |

## Recommended: Postfix

| | DANE | MTA-STS | TLS reports | |
| --- | --- | --- | --- | --- |
| **Postfix** 3.11 or later | Built in | Policy service | Library and collector | 25 years of careful code; parts kept apart |
| Stalwart | Built in | Built in | Built in | A whole mail server, for its MTA |
| Exim | Built in | Add-on | Not checked | Several remote flaws over the years |

<details><summary>Starting configuration</summary>

![open](../badges/open.svg) From Postfix's and the policy service's documentation. **Not yet run by us.**

```ini
# main.cf: sending
smtp_dns_support_level = dnssec
smtp_tls_security_level = dane
smtp_tls_policy_maps = socketmap:inet:127.0.0.1:8642:QUERYwithTLSRPT
smtp_tls_mandatory_protocols = >=TLSv1.2
smtp_tlsrpt_enable = yes
smtp_tlsrpt_socket_name = run/tlsrpt/tlsrpt.sock
# main.cf: only hopmail may hand it mail
smtpd_tls_chain_files = /etc/postfix/mta.pem
smtpd_tls_CAfile = /etc/postfix/internal-ca.pem
smtpd_tls_fingerprint_digest = sha256
relay_clientcerts = lmdb:/etc/postfix/hopmail-key
smtpd_relay_restrictions = permit_tls_clientcerts, reject
smtpd_recipient_restrictions = $smtpd_relay_restrictions
mydestination =
enable_long_queue_ids = yes
# master.cf: one private listener, no port 25
10465 inet n - n - - smtpd
  -o smtpd_tls_wrappermode=yes
  -o smtpd_tls_req_ccert=yes
  -o smtpd_tls_mandatory_protocols=>=TLSv1.3
```

- **Policy service:** postfix-tlspol. It needs the validating resolver too.
- **Resolver:** Unbound on loopback, validating, forwarding over DNS over TLS. Postfix believes what its resolver says about DNSSEC, so it must be local.
- **Own domains** are routed to hopmail over LMTP, for reports.
</details>

---
<small>Standards: [Submission](../../references/smtp/rfc6409.txt) · [AUTH](../../references/smtp/rfc4954.txt) · [Implicit TLS](../../references/smtp/rfc8314.txt) · [Delayed sending](../../references/smtp/rfc4865.txt) · [Delivery reports](../../references/smtp/rfc3461.txt), [format](../../references/message/rfc3464.txt), [internationalized](../../references/message/rfc6533.txt) · [DKIM](../../references/mail-auth/rfc6376.txt), [Ed25519](../../references/mail-auth/rfc8463.txt) · [MTA-STS](../../references/mail-auth/rfc8461.txt) · [DANE](../../references/mail-auth/rfc7672.txt) · [TLS-RPT](../../references/mail-auth/rfc8460.txt) · [Unsubscribe](../../references/message/rfc8058.txt), [List fields](../../references/message/rfc2369.txt), [List-Id](../../references/message/rfc2919.txt) · [Expires](../../references/message/rfc10080.txt) · Records: [DNS](../operate/dns.md)</small>
