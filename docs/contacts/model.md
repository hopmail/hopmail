# Contacts

> One vCard per person, in a format older than most phones.

```mermaid
flowchart LR
  a([CardDAV clients]) <-->|vCard 4, or 3 if asked| v[(vCard 4<br>the truth)]
  v <-->|lossless conversion<br>JSPROP carries the rest| j[JSContact 2.0<br>made when asked for] <--> m([JMAP clients])
  v -.-> i[(Index:<br>names, addresses, numbers)]
```

## Invariants

| | | Because |
| --- | --- | --- |
| **CON.1** | A contact is one vCard 4 text, in a [sealed file](../storage/container.md) | As for [calendars](../calendar/model.md) |
| **CON.2** | JSContact is converted on demand, never stored, and nothing is lost either way | A client must not erase what it doesn't understand |
| **CON.3** | Properties we don't know are kept, with their group labels | Apple's custom labels depend on them |
| **CON.4** | A JMAP edit changes only what it names | CON.3 |
| **CON.5** | Every stored card has a UID. One that arrives without gets one, once, and it never changes | Sync and groups refer to it |
| **CON.6** | hopmail never merges, corrects or completes a card by itself | It's a person's memory of someone |
| **CON.7** | No link in a card is ever fetched by the server | A card can be sent by anyone |
| **CON.8** | Birthdays, notes and photos never leave the account except by sharing it or exporting it | |

## vCard 3

CardDAV servers must take version 3, and Apple's Contacts writes it.

| | |
| --- | --- |
| Written | Converted to version 4. Since we changed the text, no `ETag` is returned, and the client reads it again |
| Read | Version 4 by default, 3 to clients that ask for it |
| Kept through both | Custom labels, unknown properties, birthdays without a year, inline photos |
| ![open](../badges/open.svg) | Apple's own spellings (its marker year for unknown years, group cards, photo cropping, instant messaging) need cards captured from real devices, then a test for each |

## Groups and lists

| | |
| --- | --- |
| Stored as | A card of kind `group`, whose members are UIDs |
| A member is deleted | The reference stays and is ignored; restoring the card restores membership |
| Apple's version 3 groups | Read and written as the same thing ![open](../badges/open.svg) |
| Not the same as | A [provider group](../identity/groups.md), which is people who sign in |

## Photos

| | |
| --- | --- |
| Stored | As sealed objects of their own; one copy per card. The text names one as `urn:uuid:` and [its id](../storage/schema.md), which must be the account's own |
| Size | 1 MiB and 1024 pixels a side. Larger ones are refused, not shrunk: clients can resize, and we don't decode images |
| Type | JPEG, PNG, WebP, by content rather than name |
| Served | In its place: the photo itself to CardDAV, an address of ours to JMAP. Turned back on saving |

## Our own properties

Named `<domain>:…` and carried in `JSPROP`; the only one is [hiding a birthday](../calendar/generated.md#hiding-one). ![open](../badges/open.svg) The domain isn't chosen: it must be the project's for good, and settled before the first card is written.

## Duplicates

Suggested, never applied. A suggestion needs a shared address or number; a similar name alone isn't enough. Merging is one change that keeps every value, and can be undone while the old cards' [tombstones](../storage/journal.md) last.

## Sharing

| | |
| --- | --- |
| Group address books | Belong to a [group account](../identity/groups.md), and appear in each member's list, as [shared calendars](../calendar/shared.md) do |
| Between people | By address book: read, or read and write; only the owner shares further |
| Everyone on the server | A read-only directory ![may](../badges/may.svg), names and addresses only |
| Apple Contacts | Known to handle several address books poorly ![open](../badges/open.svg) |

## Used by

[Known senders](../calendar/scheduling.md) for invitations · address completion · [birthdays](../calendar/generated.md) · [search](../mail/search.md).

---
<small>Standards: [vCard 4](../../references/contacts/rfc6350.txt), [encoding](../../references/calendar/rfc6868.txt), [additions for JSContact](../../references/contacts/rfc9554.txt), [address book additions](../../references/contacts/rfc6715.txt) · [JSContact](../../references/contacts/rfc9553.txt), [2.0](../../references/contacts/rfc9982.txt), [conversion](../../references/contacts/rfc9555.txt), [profiles](../../references/contacts/rfc10050.txt) · [CardDAV](../../references/contacts/rfc6352.txt) · [JMAP Contacts](../../references/jmap/rfc9610.txt), [Sharing](../../references/jmap/rfc9670.txt) · [Discovery](../../references/webdav/rfc6764.txt)</small>
