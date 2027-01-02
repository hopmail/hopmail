# Generated calendars

> Birthdays and holidays nobody typed in. Both off until someone turns them on.

```mermaid
flowchart LR
  c[(Contacts)] -->|on read| b[Birthdays]
  h[(Holiday data<br>shipped with a release)] -->|on read| o[Holidays]
  b --> l([Calendar list<br>read only])
  o --> l
```

## Invariants

| | | Because |
| --- | --- | --- |
| **GEN.1** | Made when read, never stored, never in the journal | Nothing to fall out of step |
| **GEN.2** | Read-only, one all-day event per day, never busy, no guests, no alarm unless the person sets one for the calendar | It's a reminder, not an appointment |
| **GEN.3** | Each event's UID depends only on its source and year or date, and its `ETag` only on its content | Clients would otherwise see everything change |
| **GEN.4** | They sync like any calendar. The token follows the source: contacts' last change, or the data's version | Phones need tokens |
| **GEN.5** | Bounded: 5 000 birthdays, inside the range asked for, and within every other [limit](model.md#limits) | Cheap to ask for shouldn't mean dear to make |

## Birthdays

| | |
| --- | --- |
| Turned on | Per person, choosing the address books. Shared ones only if chosen |
| Shown | One yearly event per contact with a birthday or an anniversary |
| Age | Only when the year is known |
| 29 February | On 28 February in other years; the person can choose 1 March |
| No year, or no day | No year: repeats without an age. Month or year alone: not shown |
| Another calendar system | Lunar and other dates follow their own rules |
| Shared with others | Never. It reveals the contacts |

### Hiding one

A contact stays off the calendar when its card says so, and the setting travels with the card:

| Seen through | As |
| --- | --- |
| JMAP | `"justinchung.net:hideBirthday": true` on the card |
| CardDAV, and at rest | `JSPROP;JSPTR="justinchung.net:hideBirthday":true` |

This is the standard mapping between the two, so there's no `X-` property of ours to keep in step. The prefix is a domain the author keeps, as JSContact asks. Nothing is served there, and it never changes: it's in people's cards.

Editors that only know vCard can't set it; [ours](../apps/web.md) can. A client that drops unknown properties on save would unhide the contact.

## Holidays

| | |
| --- | --- |
| Source | [holiday-calendars](https://github.com/justin13888/holiday-calendars): static iCalendar files, imported from governments' own publications, reviewed by a person, signed |
| Licence | CC0: nothing stands in the way of a copy |
| Brought in | One signed release, pinned by hash like the [standards](../../references), checked at build, compiled in |
| Kept current | By updating the pin. A server never fetches it |
| Turned on | Per person, by place and language |
| Years | From 2026, as far ahead as each government has published. Past years are never removed |
| Places so far | Canada and four provinces, the United States, Hong Kong, mainland China |

> [!NOTE]
> A server that isn't updated runs out of holidays rather than showing guesses. The calendar says in its description how far it goes.

Moving that repository under this project's organisation changes nothing here: only the pin's address.

---
<small>Standards: [iCalendar](../../references/calendar/rfc5545.txt) · [Other calendars' rules](../../references/calendar/rfc7529.txt) · [JSContact](../../references/contacts/rfc9553.txt), [to vCard](../../references/contacts/rfc9555.txt) · Related: [Contacts](../contacts/model.md)</small>
