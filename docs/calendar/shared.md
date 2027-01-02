# Shared calendars

> A team's calendar belongs to the team. People come and go.

```mermaid
flowchart LR
  p[Provider group] -->|configured mapping| g[Group account]
  g --> c[(Group calendar)]
  c -->|appears in| a([Ana's calendar list])
  c -->|appears in| b([Ben's calendar list])
  a2[(Ana's own calendar)] -->|shared, read only| b
```

## Invariants

| | | Because |
| --- | --- | --- |
| **SHR.1** | A group calendar belongs to a [group account](../identity/groups.md), never to a member | Leaving takes nothing along |
| **SHR.2** | Shared calendars appear in each person's own calendar list, as ordinary calendars | Works in clients that know nothing about sharing |
| **SHR.3** | Rights come from the store, the same for JMAP and DAV, and are checked on every request | A client's copy of them is a hint |
| **SHR.4** | Rights on DAV can be read by clients, not set | Its access lists can say things ours can't mean |
| **SHR.5** | A person's name, colour, order, visibility and alarms for a shared calendar are theirs alone | One person's red isn't everyone's |
| **SHR.6** | Who made or changed an event is recorded, whatever the event says | Clients write the wrong organizer on shared calendars |
| **SHR.7** | Private events show others only the time, busy. Confidential ones don't show at all to those who can't edit | |
| **SHR.8** | Losing access removes the calendar at the next sync. The events stay with their owner | What was already synced [can't be taken back](../security/threat-model.md) |
| **SHR.9** | Nothing is shared outside the server, or by public link, unless an administrator allows it. A public link is random, read-only, and can be ended | |

## Rights

| | Sees busy | Reads | Answers for themself | Adds, edits own | Edits all | Shares |
| --- | :-: | :-: | :-: | :-: | :-: | :-: |
| **Free/busy** | ● | | | | | |
| **Reader** | ● | ● | | | | |
| **Guest** | ● | ● | ● | | | |
| **Contributor** | ● | ● | ● | ● | | |
| **Editor**, a group member's default | ● | ● | ● | ● | ● | |
| **Manager**, the owner; for groups, by mapping | ● | ● | ● | ● | ● | ● |

A right a client sets one by one through JMAP is kept as given; these are the names people see.

## Free/busy

| | |
| --- | --- |
| Inside the server | Times only, on by default; each person can turn it off |
| To the outside | Never |
| Counts | Calendars the person marks as counting. Cancelled, declined and free events don't; tentative ones show as such |
| Hours | Availability is included as unavailable time |

## Clients

| | Sees it | Can share from it |
| --- | --- | --- |
| [Our web and Android apps](../apps/web.md) | Planned | Planned |
| Apple Calendar | ![open](../badges/open.svg) by SHR.2; read-only calendars need a device test | ![no](../badges/no.svg) |
| Thunderbird | ![open](../badges/open.svg) by SHR.2; reads its rights from the server | ![no](../badges/no.svg) |

Apple's older sharing and delegation extensions aren't offered: they were never standardized, and delegation there is all calendars or none.

---
<small>Standards: [JMAP Sharing](../../references/jmap/rfc9670.txt) · [JMAP Calendars](../../references/jmap/draft-ietf-jmap-calendars-36.txt) · [DAV access control](../../references/webdav/rfc3744.txt) · [CalDAV](../../references/calendar/rfc4791.txt) · [Availability](../../references/calendar/rfc7953.txt) · Related: [Groups](../identity/groups.md) · [Revocation](../identity/revocation.md)</small>
