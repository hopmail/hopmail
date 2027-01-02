# Search

> Find it by what you remember, in any language, without leaving a readable copy.

```mermaid
flowchart LR
  o[(Sealed object)] --> s[store] -->|bytes| p[parse<br>no key, no network] -->|words, fields| s
  s -->|sealed segments| i[(Index)]
  q([Query]) --> s
  s --> r[Matches<br>and snippets]
```

## What you can ask

| Remembering | JMAP | IMAP |
| --- | --- | --- |
| Words anywhere, subject and names first | `text` | `TEXT` |
| Words in the message | `body` | `BODY` |
| Who, about what | `from` `to` `cc` `bcc` `subject` | `FROM` `TO` `CC` `BCC` `SUBJECT` |
| Any header | `header` | `HEADER` |
| When | `before` `after` | `BEFORE` `SINCE` `ON`, and the `SENT…` forms |
| How big, with a file | `minSize` `maxSize` `hasAttachment` | `LARGER` `SMALLER` |
| Where, in what state | `inMailbox` `hasKeyword` and thread forms | the mailbox · flags · `KEYWORD` |
| Words inside a PDF or document, or a file's name | `text` `body` | `TEXT` `BODY` |
| All, any, none of these | `AND` `OR` `NOT` | the same |

Snippets with the match marked: JMAP only. In quotes means the exact phrase; the last word also matches as a beginning, for typing.

Calendars and contacts are searched the same way, through their own [JMAP](access.md) queries.

## Invariants

| | | Because |
| --- | --- | --- |
| **SEA.1** | Every [index rule](../storage/index.md) holds: sealed, disposable, rebuilt rather than repaired | It's the mailbox in another order |
| **SEA.2** | One index per account, under that account's key. A shared mailbox is searched as itself | Timing in a common index tells about others |
| **SEA.3** | A forwarded message is part of the body, with its subject and people. Text is taken from attachments only by `parse`, with limits on time, memory, depth and expansion. Failing means "not searchable", noted on the message | Document formats are the worst input there is |
| **SEA.4** | A scanned image isn't read. No text recognition, no outside service | |
| **SEA.5** | Words are matched after folding case, accents and width, and splitting by Unicode's rules; languages written without spaces are cut into overlapping pairs. Punctuation inside a word splits it too; vowel signs stay | Nobody chooses a language first, and mail mixes them. `2024` finds `report_2024.pdf` |
| **SEA.6** | Stemming only adds matches, ranked lower | "Post" and "posting", without losing exact ones |
| **SEA.7** | IMAP's substring search is answered from the index, then checked against the message | The standard means substrings; words alone would miss some |
| **SEA.8** | A new message is searchable within seconds. While an index rebuilds, the answer says it's partial where the protocol can | Silence looks like "not found" |
| **SEA.9** | Queries aren't logged | |

## Size and speed

| | Target |
| --- | --- |
| Index, against the mail it covers | Under 15% |
| First page, 1 million messages | 200 ms, 99th percentile |
| Rebuild, 100 000 messages | Minutes, in the background, others unaffected |

![open](../badges/open.svg) Targets, not measurements. The engine is chosen by them, by [IDX.4](../storage/index.md), and by surviving a power cut.

---
<small>Standards: [JMAP Mail](../../references/jmap/rfc8621.txt) · [IMAP SEARCH](../../references/imap/rfc9051.txt), [ESEARCH](../../references/imap/rfc4731.txt) · Related: [Access](access.md) · [Processes](../architecture/processes.md)</small>
