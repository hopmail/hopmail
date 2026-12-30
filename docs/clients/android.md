# Android

> Thunderbird for mail; the phone's own apps for calendar and contacts, kept in sync.

```mermaid
flowchart LR
  h[hopmail] <-->|IMAP, SMTP| t[Thunderbird]
  h <-->|JMAP| a[Our adapter]
  h <-->|CalDAV, CardDAV| d[DAVx5<br>until then]
  a & d <--> p[(Phone's calendar<br>and contacts)]
```

## Mail

1. Install Thunderbird and type your address.
2. Sign in with an [app password](../identity/app-passwords.md) made in the web app. If it offers sign-in through *your* provider, choose that instead; see [what each supports](README.md#what-each-supports).
3. Optional: install a client certificate on the phone, choose it in the account's incoming **and** outgoing settings, use `mail-cert.` instead of `mail.` as the server, then [bind](../identity/certificates.md) the password to it.

## Calendar and contacts

| | Now: DAVx5 | Later: [our adapter](../apps/android.md) |
| --- | --- | --- |
| Set up | **Login with URL and user name**, `mail.<domain>`, app password | Type your address, sign in |
| Certificate | Chosen at login, with `mail-cert.` | The same |
| Then | Pick calendars and address books, turn on sync | The same |

Allow background use for the sync app when Android asks, or changes arrive late.

> [!TIP]
> Moving from DAVx5 to the adapter: remove the DAVx5 account first, or every event and contact shows twice. Nothing is lost; hopmail has them.

---
<small>Related: [Tested clients](README.md) · [Adapter](../apps/android.md)</small>
