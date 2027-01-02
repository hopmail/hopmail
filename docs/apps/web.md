# Web

> Calendars, contacts and your account, in a browser. Never mail.

![may](../badges/may.svg)

```mermaid
flowchart LR
  b([Browser<br>our code only]) -->|session cookie| f[Front end]
  f -->|sign-in| i([Identity provider])
  f --> s[Store]
  b -.->|opted in| o[(Offline copy)]
```

## What it's for

| Area | Holds |
| --- | --- |
| **Calendar** | Day, week, month and agenda; own, shared, group and generated calendars; invitations |
| **Contacts** | People and groups, search, merging duplicates, birthdays shown or hidden |
| **Sharing** | Who can see or change each calendar and address book |
| **Devices** | [App passwords](../identity/app-passwords.md), bound certificates, last use, sessions, revoke |
| **Set up** | A profile or settings for each [client](../clients/README.md) |

Aliases stay in the relay's own page, on the relay: the two share a look, not a session.

## As good as Google's, or better

| | | Measured by |
| --- | --- | --- |
| **WEB.1** | Every change shows at once and syncs behind; a refused one is put back and explained | No spinner on an edit |
| **WEB.2** | Every change can be undone, deletion included, from one place. Invitations wait for the undo window before going out | One key |
| **WEB.3** | Everything works from the keyboard, with a command palette and a visible list of keys | A day's use without a mouse |
| **WEB.4** | Drag to create, move, resize and copy, across days and calendars; each has a keyboard equal | |
| **WEB.5** | Quick add reads plain language ("lunch with Ana Friday 1pm, 90 min") on the device and shows its reading while you type | Never saves a guess unseen |
| **WEB.6** | Changing a repeating event asks *this one, following, all*, and previews what changes | |
| **WEB.7** | Find a time shows everyone's free and busy times and offers slots, in each person's time zone and [availability](../calendar/scheduling.md) | |
| **WEB.8** | A second time zone can always be shown; an event keeps the zone it was made in | Travel moves nothing |
| **WEB.9** | WCAG 2.2 AA: screen reader, contrast, 200% zoom, reduced motion, touch targets | Tested each release |
| **WEB.10** | A week of a busy calendar is drawn within 100 ms once loaded, on a mid-range phone | A budget checked in CI |
| **WEB.11** | Reads offline once a person marks the device as theirs; edits queue and conflicts are shown, not guessed | |

## Safety

| | | Because |
| --- | --- | --- |
| **WEB.20** | No mail, subject, sender or attachment of a message is ever shown or served to it. The store gives a web session no mail or submission rights, whatever the page asks for | Rendering strangers' HTML is where webmail breaks ([DEC.4](../decisions.md)) |
| **WEB.21** | The server signs in and holds the tokens. The browser gets an opaque session cookie: `__Host-`, `HttpOnly`, `Secure`, `SameSite=Strict` | Script can't take what it can't read |
| **WEB.30** | One sign-in attempt (state, nonce, PKCE) has its own `__Host-` cookie, `HttpOnly` and `SameSite=Lax`, gone after use or 10 minutes. It opens nothing | A `Strict` cookie isn't sent when the provider redirects back |
| **WEB.22** | A strict content policy: own origin only, no inline code, no `eval`, no framing | |
| **WEB.23** | No third-party code, fonts, maps, analytics or avatars at run time | Each is a way in, and tells someone |
| **WEB.24** | Descriptions, names and locations are shown as text with links. HTML in them is reduced to text, never inserted | Anyone can send an invitation |
| **WEB.25** | A link shows its real host, and opens without a referrer | |
| **WEB.26** | A state-changing request must prove it came from our own page | Cookies travel by themselves |
| **WEB.27** | Making an app password, binding a certificate or widening a share asks for a fresh sign-in | A borrowed laptop |
| **WEB.28** | The offline copy is off by default and erased at sign-out or when the session is revoked and the page next opens | It's readable to whoever has the profile |
| **WEB.31** | HTTP Basic, which CalDAV and CardDAV use, is refused on this origin, `calendar.example.org`; they live on `mail.example.org` | A browser remembers Basic credentials and attaches them unasked, to requests other sites start |
| **WEB.29** | It uses only the public [JMAP](../mail/access.md) API | Anyone can write a better one |

> [!NOTE]
> The server that stores the calendars also serves this page. A takeover of the front end that serves it can change what the page does.

---
<small>Standards: [OAuth for browser apps](../../references/identity/rfc10017.txt) · HTTP: [semantics](../../references/http/rfc9110.txt), [caching](../../references/http/rfc9111.txt), [1.1](../../references/http/rfc9112.txt), [2](../../references/http/rfc9113.txt), [3](../../references/http/rfc9114.txt), [structured fields](../../references/http/rfc9651.txt), [HSTS](../../references/http/rfc6797.txt), [immutable](../../references/http/rfc8246.txt), [status codes](../../references/http/rfc6585.txt), [problem details](../../references/http/rfc9457.txt) · [WebSocket](../../references/http/rfc6455.txt) · [JSON](../../references/http/rfc8259.txt) · Times: [3339](../../references/http/rfc3339.txt), [with zones](../../references/http/rfc9557.txt) · [security.txt](../../references/http/rfc9116.txt) · Related: [Model](../calendar/model.md) · [Shared](../calendar/shared.md)</small>
