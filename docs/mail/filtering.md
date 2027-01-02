# Filtering

> A score is advice. A person's own rules decide.

```mermaid
flowchart LR
  m([Stored message]) --> a[Scorer<br>optional] -->|score| n[Normalised<br>0–10] --> s[Sieve<br>in the parse role] --> k{Files it}
  k --> i[Inbox] & j[Junk] & f[Folder]
  j <-->|moved by a person| t[Training] --> a
```

## Invariants

| | | Because |
| --- | --- | --- |
| **FIL.1** | Filtering never refuses or deletes. At worst a message is in Junk for 30 days | It was accepted ([ARC.7](../architecture/overview.md)) |
| **FIL.2** | A scorer that's down, slow or absent gives 0, "not tested", and mail flows on | Losing mail to a filter is worse than spam |
| **FIL.3** | The scorer gets one message and no key, over an authenticated connection | It reads mail, so it's as trusted as the server |
| **FIL.4** | Scripts run in `parse`, with limits on steps, memory and actions. A failing script files to the inbox and tells its owner | People paste scripts from the web |
| **FIL.5** | [Failed DMARC](inbound.md) that wasn't refused, and mail for a disabled alias, goes to Junk before any script. A script may ask for the results and choose otherwise | Forgery isn't a matter of taste, but mistakes are |
| **FIL.6** | A sender someone wrote to or keeps in contacts isn't junk by score alone, if DMARC passes | The most painful mistake |
| **FIL.7** | Only a person moving mail to or from Junk trains the scorer, for that account only | One person's spam is another's newsletter; shared training leaks |

## Choosing a scorer

| | For | Against |
| --- | --- | --- |
| **Rspamd** ![should](../badges/should.svg) | Fast, maintained, scores over HTTP with TLS, learns per user | C and Lua; wants Redis; its blocklists are asked about your mail |
| None ![may](../badges/may.svg) | DMARC, Sieve and FIL.6 alone. Fine for addresses few know | Spam from well-run domains |
| SpamAssassin | Known everywhere | Slow; much the same job |
| A built-in model | No other program, no lookups | Ours to train and defend for decades |

The adapter is small: bytes and envelope in, a number out. Swapping the scorer changes nothing a script sees.

## What scripts see

| `spamtest` | Rspamd says | By default |
| ---: | --- | --- |
| 0 | Nothing: not tested | Inbox |
| 1 | No action, score at or below zero | Inbox |
| 2–5 | No action | Inbox |
| 6–9 | Add header, rewrite subject | Junk |
| 10 | Reject | Junk |

"Greylist" and "soft reject" can't be honoured after acceptance; they count by score.

## Sieve

| &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | Extensions |
| --- | --- |
| ![must](../badges/must.svg) | Base · `fileinto` · `imap4flags` · `spamtest`, `spamtestplus` |
| ![should](../badges/should.svg) | `variables` · `relational` · `mailbox` · `duplicate` · `vacation` |
| ![may](../badges/may.svg) | `mime`, tests only · `fcc` |

| | | Because |
| --- | --- | --- |
| **FIL.10** | `reject` and `ereject` file to Junk and say so | We've already answered `250` ([INB.1](inbound.md)) |
| **FIL.11** | `redirect` is off unless an admin allows it for the account | Stolen accounts forward quietly |
| **FIL.12** | `vacation` answers a person once a week at most, only when DMARC passes and they wrote to you directly, never a list, a robot or an empty sender | Loops and backscatter |
| **FIL.13** | One script is active. Simple rules made in an app are kept in it as Sieve | One truth, portable |

---
<small>Standards: [Sieve](../../references/sieve/rfc5228.txt) · [Flags](../../references/sieve/rfc5232.txt) · [Spamtest](../../references/sieve/rfc5235.txt) · [Reject](../../references/sieve/rfc5429.txt) · [Variables](../../references/sieve/rfc5229.txt) · [Vacation](../../references/sieve/rfc5230.txt), [automatic replies](../../references/message/rfc3834.txt) · [Relational](../../references/sieve/rfc5231.txt) · [Mailbox](../../references/sieve/rfc5490.txt) · [Duplicate](../../references/sieve/rfc7352.txt) · [MIME tests](../../references/sieve/rfc5703.txt) · [Fcc](../../references/sieve/rfc8580.txt) · [Managed over JMAP](../../references/jmap/rfc9661.txt)</small>
