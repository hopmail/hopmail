# iOS

> One profile sets up mail, calendar and contacts together.

```mermaid
flowchart LR
  w([Web app]) -->|makes an app password,<br>signs a profile| p[/.mobileconfig/]
  p -->|Safari, then Settings| d[iPhone or iPad]
  d --> m[Mail] & c[Calendar] & k[Contacts]
```

## Set up

1. In Safari on the device, open hopmail's web app and sign in.
2. **Devices → Add this device → Apple.** It makes one [app password](../identity/app-passwords.md) for this device and downloads a profile.
3. **Settings → Profile Downloaded → Install.** Check that it says *Verified* and names the server shown beside your password.
4. Send yourself a message, add an event and add a contact.

To remove everything, delete the profile, then revoke the device in the web app.

<details><summary>By hand</summary>

| Account | Server | User | |
| --- | --- | --- | --- |
| IMAP | `mail.<domain>`, 993, SSL on | Full address | App password |
| SMTP | `mail.<domain>`, 465, SSL on | Full address | The same |
| CalDAV, CardDAV | `mail.<domain>`, 443, SSL on | Full address | The same |
</details>

## What to know

| | |
| --- | --- |
| **No client certificate** | Apple's [Mail](../../references/discovery/apple-mail.yaml), [CalDAV](../../references/discovery/apple-caldav.yaml) and [CardDAV](../../references/discovery/apple-carddav.yaml) settings have no field for one; Mail's certificate fields are for S/MIME. The app password is therefore [unbound](../identity/certificates.md), and the device uses `mail.`, which never asks for one, not `mail-cert.` |
| **If you need the certificate anyway** | A profile can install an identity, from a [file](../../references/discovery/apple-security-pkcs12.yaml) or made in hardware over [ACME](../../references/discovery/apple-security-acme.yaml), for a per-app VPN; all three account types can be tied to one |
| **No sign-in through your provider** | Apple's settings offer passwords only |
| **New mail** | Expect checks on a schedule. ![open](../badges/open.svg) Push to be tested on each release |
| **Shared calendars** | Appear beside your own, with no delegation to set up |

## Rules

| | | Because |
| --- | --- | --- |
| **CLI.20** | A profile is made for one person and one device, signed, downloaded once within minutes, and never stored | It carries a password |
| **CLI.21** | It installs accounts only: no restrictions, no root certificate unless your servers use a private one, and then the page says so | A root certificate is a lot to ask |
| **CLI.22** | Its identifiers stay the same for a device, so installing a new one replaces the old | No duplicate accounts |

---
<small>Related: [macOS](macos.md) · [Tested clients](README.md) · Source on IMAP: Apple TN3191</small>
