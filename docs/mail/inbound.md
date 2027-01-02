# Inbound

> Accept what's reasonable, mark what's strange, refuse what can't be honest.

![Connection, TLS, recipient, message and authentication checks run in order; each can refuse in the session. What passes is stored raw with its verdicts beside it, then filtered.](../diagrams/inbound-checks.svg)

The policy for whatever answers port 25. What the relay does, and its settings: [Relay](../operate/relay.md).

## Rules

| | | Because |
| --- | --- | --- |
| **INB.1** | A refusal happens in the session. After `250` nothing bounces | A later bounce goes to whoever was forged |
| **INB.2** | `4xx` when we can't tell, `5xx` when we can | DNS trouble isn't the sender's fault |
| **INB.3** | A warning never changes the message. It becomes a header or stored fact that filters and people can use | |
| **INB.4** | The reply doesn't say why an address was refused | Addresses can be probed |
| **INB.5** | Unknown parameters and unoffered extensions are refused, not ignored | The sender asked for something it won't get |

## Connection and envelope

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Check | |
| --- | --- | --- |
| ![reject](../badges/reject.svg) | Talks before the greeting · bare CR or LF · data left in the buffer at STARTTLS · mixing `BDAT` and `DATA` | `5xx`, close |
| ![reject](../badges/reject.svg) | No TLS, or below 1.2 · `AUTH` | `530`, `502` |
| ![reject](../badges/reject.svg) | Unknown recipient. `postmaster` always exists | `550` |
| ![reject](../badges/reject.svg) | A sender domain that says it takes no mail (null MX) | `550 5.7.27` |
| ![reject](../badges/reject.svg) | Over the size, recipient or source limits | `552`, `452`, `421` |
| ![warn](../badges/warn.svg) | Reverse DNS that doesn't match · `EHLO` name that doesn't resolve, or is an address | Recorded |
| ![accept](../badges/accept.svg) | The empty sender · TLS 1.2, counted · internationalized addresses, kept marked all the way to the store | |

Offered: `SIZE` `PIPELINING` `8BITMIME` `CHUNKING` `SMTPUTF8` `ENHANCEDSTATUSCODES` `LIMITS`. `REQUIRETLS` only where every hop to the store honours it. Not `BINARYMIME`, `DSN` or `VRFY`.

## Message

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Check | Because |
| --- | --- | --- |
| ![reject](../badges/reject.svg) | Not exactly one `From` field, or addresses from several domains in it | DMARC judges one domain, the reader sees another |
| ![reject](../badges/reject.svg) | NUL bytes, or a header section that isn't one | Programs disagree on what it says |
| ![reject](../badges/reject.svg) | More than 100 `Received` fields | A loop. The standard asks for no lower a limit |
| ![warn](../badges/warn.svg) | No `Date` or `Message-ID` · other fields repeated that may appear once · lines over 998 bytes · raw 8-bit in headers without `SMTPUTF8` | Broken, but often genuine |
| ![accept](../badges/accept.svg) | Unknown fields, odd MIME, any character set | [FLO.4](../architecture/flows.md) |

## Authentication

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Result | Then |
| --- | --- | --- |
| ![reject](../badges/reject.svg) | DMARC fails under `reject`, or for one of our own domains whatever its policy, and nothing in the message authenticates: no SPF or DKIM pass for any domain | `550` |
| ![warn](../badges/warn.svg) | DMARC fails otherwise, under `reject` or `quarantine`, or for one of our own domains whatever its policy · DNS gives no result under such a policy, but something authenticates | Junk, unless a trusted forwarder vouches through ARC |
| ![warn](../badges/warn.svg) | DMARC fails under policy `none`, except for our own domains, or is absent · SPF fails alone | Recorded; SPF alone breaks on forwarding |
| ![warn](../badges/warn.svg) | DKIM key under 2048 bits | Counts, recorded |
| ![accept](../badges/accept.svg) | One aligned pass | |
| 4xx | DNS fails where the answer decides | [NET.15](../security/network.md) |

| | | Because |
| --- | --- | --- |
| **INB.10** | A DKIM signature counts only with SHA-256, an RSA key of 1024 bits or more or Ed25519, `From` covered, and no `l=` | The rest prove too little |
| **INB.11** | Bounded: 10 SPF lookups, 2 empty ones, 10 signatures, and a time limit on the whole. An SPF `exists` that is the last lookup may count as matched | Each lookup is work a sender can order |
| **INB.12** | Results naming our host are removed on arrival, then ours is added on top. No other byte changes | Otherwise a sender could write its own verdict ([DEC.30](../decisions.md)) |
| **INB.13** | ARC only ever rescues from Junk, and only from sealers the server's policy lists | Anyone can seal |
| **INB.14** | Reports are read, not sent | Sending them would make the edge a sender |
| **INB.15** | `p=reject` alone never refuses a message ([DEC.34](../decisions.md)) | [RFC 9989](../../references/mail-auth/rfc9989.txt) § 7.4 forbids it: refusing list mail gets people unsubscribed |

### Why `p=reject` often means Junk

A domain's `reject` asks us to refuse mail that fails DMARC. We don't always, on purpose:

| | |
| --- | --- |
| **The standard** | [RFC 9989](../../references/mail-auth/rfc9989.txt) § 7.4: receivers must not refuse on that policy alone, and without other knowledge treat it as `quarantine` |
| **Our other knowledge** | Whether *anything* in the message authenticates. Honest forwarded and list mail nearly always passes SPF or DKIM for the forwarder; crude forgeries pass nothing, and are refused |
| **The cost** | A forger who authenticates their own domain while showing another's reaches Junk, not `550` |
| **What limits it** | Junk [before any script](filtering.md), the failure recorded with the message, never [trusted by a calendar](../calendar/scheduling.md) |

## Bring your own MTA

![must](../badges/must.svg)

| | It must | Because |
| --- | --- | --- |
| **INB.20** | Speak LMTP over TLS 1.3 with a client certificate whose name is configured. Any other is told to try later | [ARC.4](../architecture/overview.md). A mistyped name shouldn't bounce mail |
| **INB.21** | Refuse unknown recipients itself, by asking or by a list | INB.1 |
| **INB.22** | Remove forged results in its name, the one in its certificate, and add its own on top: all in one field, with the DMARC policy it applied | We read only the topmost result. If it isn't the edge's own, there is none. A failure that doesn't say its policy is only recorded |
| **INB.23** | Give each message a stable id: ours, or its queue id in the topmost `Received`. A repeat is the same edge, id **and** message hash | [FLO.3](../architecture/flows.md). Queue ids get reused; on Postfix, set `enable_long_queue_ids = yes` |
| **INB.24** | Offer `SMTPUTF8` and `8BITMIME`, and change nothing else | Signatures |
| **INB.25** | Pass a deployment check: a message with a planted result, sent through it, arrives without it, and with one result in the edge's name at most. Until then its results count for nothing, and while nobody can say whether it passed, mail is told to try later | A misconfigured edge would vouch for forgeries |

What a client on the LMTP port may do depends on its certificate's name:

| | Name | May |
| --- | --- | --- |
| **INB.30** | Inbound edge | Deliver mail, and have its results believed once INB.25 has passed |
| **INB.31** | The drain | The same, and mark mail as junk, for a [disabled alias](../operate/relay-aliases.md) or because the relay [flagged it over DMARC](../operate/relay.md#checks-at-the-earliest-stage-that-can-make-them), by its usual `junk_header` among the fields it puts on top. That mark from anyone else, or further down, is ignored. A sender's own at the very top of its message reads the same as the drain's, and sends that message to Junk. Its certificate has the relay's `hostname`, since the results are in that name |
| **INB.32** | Outbound MTA | Deliver [delivery reports](outbound.md), nothing else |

Everything else a message says about itself, spam scores included, is the sender talking.

---
<small>SMTP: [5321](../../references/smtp/rfc5321.txt), [its revision](../../references/smtp/draft-ietf-emailcore-rfc5321bis-45.txt), [guidance](../../references/smtp/draft-ietf-emailcore-as-31.txt) · [STARTTLS](../../references/smtp/rfc3207.txt) · [SIZE](../../references/smtp/rfc1870.txt) · [PIPELINING](../../references/smtp/rfc2920.txt) · [8BITMIME](../../references/smtp/rfc6152.txt) · [CHUNKING](../../references/smtp/rfc3030.txt) · [LIMITS](../../references/smtp/rfc9422.txt) · [REQUIRETLS](../../references/smtp/rfc8689.txt) · status codes [2034](../../references/smtp/rfc2034.txt), [3463](../../references/smtp/rfc3463.txt), [5248](../../references/smtp/rfc5248.txt), [7504](../../references/smtp/rfc7504.txt), [7372](../../references/mail-auth/rfc7372.txt) · [Null MX](../../references/smtp/rfc7505.txt) · [LMTP](../../references/smtp/rfc2033.txt) · [Received types](../../references/smtp/rfc3848.txt) · [PROXY protocol](https://raw.githubusercontent.com/haproxy/haproxy/v3.2.0/doc/proxy-protocol.txt), RFC 5321 § 6.3 on loops</small>

<small>Format: [5322](../../references/message/rfc5322.txt), [its revision](../../references/message/draft-ietf-emailcore-rfc5322bis-12.txt) · [Groups in From](../../references/message/rfc6854.txt) · internationalized [overview](../../references/smtp/rfc6530.txt), [SMTP](../../references/smtp/rfc6531.txt), [headers](../../references/message/rfc6532.txt), [authentication](../../references/mail-auth/rfc8616.txt) · Authentication: [SPF](../../references/mail-auth/rfc7208.txt) · [DKIM](../../references/mail-auth/rfc6376.txt), [algorithms](../../references/mail-auth/rfc8301.txt), [Ed25519](../../references/mail-auth/rfc8463.txt) · [DMARC](../../references/mail-auth/rfc9989.txt), [aggregate](../../references/mail-auth/rfc9990.txt) and [failure](../../references/mail-auth/rfc9991.txt) reports, [their](../../references/mail-auth/rfc6591.txt) [format](../../references/mail-auth/rfc5965.txt) · [Results header](../../references/mail-auth/rfc8601.txt) · [ARC](../../references/mail-auth/rfc8617.txt) · Watched: [DKIM2](../../references/mail-auth/draft-ietf-dkim-dkim2-spec-12.txt)</small>
