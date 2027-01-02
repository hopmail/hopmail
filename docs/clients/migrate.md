# Moving in

> Copy, compare, and only then change DNS. Keep the old account until the numbers match.

```mermaid
flowchart LR
  a[1 · Export] --> b[2 · Import] --> c[3 · Compare] --> d[4 · Devices] --> e[5 · DNS] --> f[6 · Last pass] --> g[7 · Close, after 90 days]
  c -.->|differs| b
```

## What to take

| From | Mail | Calendar | Contacts |
| --- | --- | --- | --- |
| **Google** | IMAP with an app password (needs 2-Step Verification), or Takeout: MBOX | Calendar on the web → **Settings → Import & export**: a ZIP of ICS files | Takeout or Contacts: **vCard**, not CSV |
| **Microsoft**, personal | IMAP, turned on in settings, with OAuth; or a PST from desktop Outlook | ICS through a published link, one calendar at a time; or PST | Outlook on the web → **People → Manage → Export**: CSV only |
| **Apple** | IMAP with an app-specific password, or a copy from `privacy.apple.com`: EML | The same copy: ICS; or Calendar on a Mac | The same copy, or Contacts: vCard |

Rechecked 2026-12-30 against each company's help pages where they say; Apple's formats and Google's labels come from secondary sources.

## Steps

1. **Export** as above. Ask for Apple's copy early: it can take a week, and the download then expires in two.
2. **Import** into hopmail: mail by IMAP or MBOX, calendars by ICS, contacts by vCard or CSV. Running it again adds only what's missing.
3. **Compare** the report's counts per folder, calendar and address book with the old account. Open the oldest message, a repeating event and a contact with a photo.
4. **Move devices** to hopmail, one at a time.
5. **DNS last.** Lower the MX record's lifetime a day ahead, publish the [records](../operate/dns.md), then change MX. An address at `gmail.com`, `outlook.com` or `icloud.com` can't move: set forwarding there and tell people.
6. **Last pass**, a few days later: import mail again for what arrived meanwhile.
7. **Close** the old account after 90 days with nothing new in it.

## Rules

| | | Because |
| --- | --- | --- |
| **CLI.30** | Import never changes or deletes anything at the source | It's the only backup until step 7 |
| **CLI.31** | Each object keeps its original bytes, dates and UID | Signatures still verify, invitations still match |
| **CLI.32** | Repeats are recognised, so an import can stop and resume | |
| **CLI.33** | Importing sends nothing: no invitation, reply, alarm or push | Hundreds of old guests would hear about it |
| **CLI.34** | What couldn't be imported is listed and kept as it came, never skipped quietly | |
| **CLI.35** | Credentials for the old account are used for that import and not stored | |

## Shared and group calendars

Only someone allowed to manage a calendar can export it. Export it **once**, import it into a [group](../calendar/shared.md) made at your provider, and remove the copies each member brought along. Sharing settings and memberships don't travel; set them again.

## What doesn't come along

| | |
| --- | --- |
| Google | A message in several labels appears several times over IMAP; import merges them. Filters, Drive attachments, Meet links' ownership and Tasks stay |
| Microsoft | CSV loses photos and unusual fields. Categories, rules and To Do stay |
| Apple | Reminders, notes and rules stay. End-to-end encrypted data isn't in the copy |
| All | Sending reputation, read receipts, snoozes, scheduled messages, other people's replies to past invitations beyond what the event records |

> [!CAUTION]
> A published Microsoft calendar link is readable by anyone who has it. Turn it off once downloaded. Delete export files too: they're your whole mailbox, unencrypted.

<details><summary>Where these facts come from</summary>

Google: [Takeout](https://support.google.com/accounts/answer/3024190), [calendar export](https://support.google.com/calendar/answer/37111), [app passwords](https://support.google.com/accounts/answer/185833) · Microsoft: [IMAP](https://support.microsoft.com/outlook/pop-imap-and-smtp-settings-for-outlook-com), [contacts](https://support.microsoft.com/en-us/outlook/export-contacts-from-outlook-com-or-outlook-on-the-web), [published calendars](https://learn.microsoft.com/exchange/sharing/publish-subscribe-calendars) · Apple: [app-specific passwords](https://support.apple.com/en-us/102654), [calendar export](https://support.apple.com/en-us/108306)
</details>

---
<small>Related: [Tested clients](README.md) · [DNS](../operate/dns.md) · [Backup](../storage/backup.md)</small>
