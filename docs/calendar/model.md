# Calendar model

> One iCalendar text per event. Everything else is a view of it.

![CalDAV clients read and write the stored iCalendar as is; JMAP clients see JSCalendar converted from it; occurrences live only in the index.](../diagrams/calendar-model.svg)

## Invariants

| | | Because |
| --- | --- | --- |
| **CAL.1** | An event, with its exceptions, is one iCalendar object with one UID, in a [sealed file](../storage/container.md) | A format that has already lasted decades |
| **CAL.2** | JSCalendar is converted on demand and never stored | Two truths drift |
| **CAL.3** | Conversion loses nothing. What iCalendar can't say is carried in `JSPROP`; what JSCalendar can't say, in its iCalendar component property | A client must not erase what it doesn't understand |
| **CAL.4** | Properties, parameters and components we don't know are kept and returned, on every protocol | Other people's extensions are data too |
| **CAL.5** | A JMAP edit changes only the properties it names; the rest of the text stays as it was | CAL.4, for clients that see less |
| **CAL.6** | Text that isn't valid iCalendar is refused, and never repaired silently. If we change what a DAV client sent, no `ETag` comes back, so it reads again | Guessing at a time is worse than an error |
| **CAL.7** | Both protocols commit through [one journal](../storage/journal.md), and each collection reports its changes from it | A phone and a browser agree |

## Time

| | | Because |
| --- | --- | --- |
| **CAL.10** | An event is stored as local time and zone, never as UTC worked out beforehand | "9:00 in Toronto" stays 9:00 when the law changes |
| **CAL.11** | A zone with an IANA name follows the IANA rules, even if the event carries its own copy | The copy was right the day it was written |
| **CAL.12** | A zone without an IANA name is matched to one through the known vendor names. Failing that its own definition is used, and kept | Some clients invent names |
| **CAL.13** | Zone rules ship with hopmail, not the host. New rules rebuild occurrences, never the stored text | The host may be stale |
| **CAL.14** | A rule change that moves an upcoming occurrence in UTC updates its alarms and free/busy | Otherwise alarms ring an hour off |
| **CAL.15** | An IANA name that is renamed keeps working under the old one | Names outlive cities' spelling |
| **CAL.16** | Floating times stay floating | "Take the pill at 8" follows the person |

> [!NOTE]
> Definitions are sent with events unless the client asks for them by reference.

## Limits

| | Limit | Beyond it |
| --- | --- | --- |
| Occurrences | 10 000 per query, and only inside the range asked for | An error naming the limit, never a short answer that looks whole |
| Repetition | Rules may be endless. Repeats faster than hourly are stored but not expanded | Shown once, marked |
| Object | 1 MiB without attachments; 1 000 attendees | Refused, and announced beforehand where the protocol can |
| Work | Time and memory per expansion | That event is marked unexpandable; the others still show |

Non-Gregorian rules (lunar birthdays, Hebrew holidays) are expanded, not just kept.

## Kinds of data

| | &nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp;&nbsp; | |
| --- | --- | --- |
| Events | ![must](../badges/must.svg) | JMAP and CalDAV |
| Alarms | ![must](../badges/must.svg) | Per person. On a shared event, yours never reach others. Dismissing one dismisses it everywhere |
| Availability | ![should](../badges/should.svg) | Working hours, counted in free/busy |
| Attachments | ![should](../badges/should.svg) | Stored as sealed objects of their own. The text names one as `urn:uuid:` and [its id](../storage/schema.md); clients see an address of ours instead, turned back when they save. Only the account's own objects can be named. **Links are never fetched by the server** |
| Tasks | ![should](../badges/should.svg) | CalDAV only: JMAP for Calendars leaves them out |
| Journals | ![may](../badges/may.svg) | Kept and synced, no interface |
| Conference links, colours, images, relations | ![should](../badges/should.svg) | Kept, and shown where a client can |

## Sync

| | |
| --- | --- |
| Finding it | `_caldavs._tcp`, then `/.well-known/caldav`, then the signed-in person's own principal |
| Changes | DAV `sync-token`, or `CTag` for clients that only know that; JMAP `state` |
| Conflicts | A write names the version it read, or is refused |
| Resource names | The client's, kept for good; it never becomes a file name |

---
<small>Standards: [iCalendar](../../references/calendar/rfc5545.txt), [new properties](../../references/calendar/rfc7986.txt), [richer events](../../references/calendar/rfc9073.txt), [alarms](../../references/calendar/rfc9074.txt), [relations](../../references/calendar/rfc9253.txt), [tasks](../../references/calendar/rfc10051.txt), [other calendars' rules](../../references/calendar/rfc7529.txt), [parameter encoding](../../references/calendar/rfc6868.txt), [availability](../../references/calendar/rfc7953.txt) · [JSCalendar 2.0](../../references/calendar/draft-ietf-calext-jscalendarbis-25.txt), [as published](../../references/calendar/rfc8984.txt), [conversion](../../references/calendar/draft-ietf-calext-jscalendar-icalendar-33.txt) · [JMAP Calendars](../../references/jmap/draft-ietf-jmap-calendars-36.txt) · [CalDAV](../../references/calendar/rfc4791.txt), [zones by reference](../../references/calendar/rfc7809.txt), [attachments](../../references/calendar/rfc8607.txt) · WebDAV: [base](../../references/webdav/rfc4918.txt), [reports](../../references/webdav/rfc3253.txt), [making collections](../../references/webdav/rfc5689.txt), [adding members](../../references/webdav/rfc5995.txt), [sync](../../references/webdav/rfc6578.txt), [CTag](../../references/webdav/caldav-ctag.txt), [brief answers](../../references/webdav/rfc8144.txt), [discovery](../../references/webdav/rfc6764.txt), [current principal](../../references/webdav/rfc5397.txt)</small>
