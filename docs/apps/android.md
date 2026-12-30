# Android

> Puts hopmail's calendars and contacts into the ones the phone already has.

![may](../badges/may.svg)

![The app syncs over JMAP, keeps every original object, writes what fits into Android's own providers, and is woken by encrypted push.](../diagrams/android-adapter.svg)

## Why our own

Android syncs neither CalDAV, CardDAV nor JMAP by itself. DAVx5 fills that gap, and is the [tested baseline](../clients/android.md) until this ships.

| | DAVx5 | Ours |
| --- | --- | --- |
| Sign-in | App password; OIDC where it knows the provider | OIDC with any provider |
| Protocol | CalDAV, CardDAV | JMAP |
| What we trust | A separate project with every calendar, contact and a password | Code reviewed and released with the server |
| Set-up | Address, password, choosing collections | Address, sign in |

## Invariants

| | | Because |
| --- | --- | --- |
| **AND.1** | The app has no screens for events or contacts: only accounts, what to sync, and status | The phone's own apps are the interface |
| **AND.2** | The server's original object is kept beside the provider's row | The provider can't hold all of it |
| **AND.3** | A local edit becomes a patch of the fields that changed, never a new object built from the row | Otherwise every sync loses what doesn't fit |
| **AND.4** | A patch names the version it was made from. If the server's moved on, fields changed on one side only are merged; for the rest the server wins, and the other value stays visible in status | [FLO.8](../architecture/flows.md) |
| **AND.5** | A sync that would delete more than half of a calendar or address book stops and asks | A bug or a bad app shouldn't empty an account |
| **AND.6** | The account exists before its rows, and rows are written as a sync adapter | Android deletes contacts without an account, and would mark our writes as edits |
| **AND.7** | A read-only share is read-only on the phone. An edit made anyway is undone, visibly | |
| **AND.8** | Alarms are left to the phone | One alarm, not two |
| **AND.9** | Tokens stay in app storage under a hardware-backed key, and backups exclude them and the originals | |
| **AND.10** | A client certificate is chosen by the person through Android's KeyChain; the app never sees its key | Works with any [certificate infrastructure](../identity/certificates.md) |

## Push

Web Push through a UnifiedPush distributor the person picks. A message says only that something changed, and is encrypted to the app; the distributor learns when, not what. With no distributor, the app checks on a schedule Android allows. It never needs Google's services.

## What Android can't hold

| | In the provider | So the app |
| --- | --- | --- |
| Reminders | Minutes before the start | Keeps others on the server, untouched |
| Repeating events | A duration, not an end | Converts both ways |
| Tasks, journals | Nowhere | Doesn't sync them |
| Attachments, conference links, unknown properties | Nowhere | Keeps them in the original |
| Time zones | By name only | Maps custom ones to the nearest name, keeps the original |
| Custom contact fields | Rows other apps can't edit | Shows them read-only |

## Building it

| | | Because |
| --- | --- | --- |
| **AND.20** | Kotlin, on platform APIs, with few libraries, each [justified](../security/supply-chain.md) | |
| **AND.21** | Prior art under the GPL or AGPL is studied for behaviour, not copied | hopmail is MIT or Apache-2.0 |
| **AND.22** | Reproducible builds, published on F-Droid and as signed files with each release | Anyone can check the build; no store is required |
| **AND.23** | Every synced field is tested there and back with awkward objects, on the oldest and newest Android supported | |

---
<small>Standards: [JMAP](../../references/jmap/rfc8620.txt) · [Contacts](../../references/jmap/rfc9610.txt) · [Calendars](../../references/jmap/draft-ietf-jmap-calendars-36.txt) · Push: [delivery](../../references/jmap/rfc8030.txt), [encryption](../../references/jmap/rfc8291.txt), [sender identity](../../references/jmap/rfc8292.txt), [in JMAP](../../references/jmap/rfc9749.txt) · [OAuth for native apps](../../references/identity/rfc8252.txt) · Related: [Clients](../clients/android.md)</small>
