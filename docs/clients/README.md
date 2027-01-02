# Tested clients

> The few we test on each platform, and what each can really do.

> [!WARNING]
> **Nothing here is verified on a device yet.** The tables are what vendors, release notes and source code said on 2026-12-30. ![reported](../badges/reported.svg) means that and no more. A cell becomes ![tested](../badges/tested.svg) only with a client version and date from our own run.

## Recommended

| | Mail | Calendar and contacts |
| --- | --- | --- |
| **[iOS](ios.md)** | Apple Mail | Apple Calendar and Contacts |
| **[macOS](macos.md)** | Apple Mail or Thunderbird | Apple Calendar and Contacts |
| **[Linux](linux.md)** | Thunderbird | Thunderbird |
| **[Android](android.md)** | Thunderbird | DAVx5 until [our adapter](../apps/android.md) ships |
| Any browser | None, [by choice](../decisions.md) | [Web](../apps/web.md) |

Windows isn't tested. Thunderbird there should behave as on Linux.

## What each supports

| Client | Protocols | Sign in with your provider | App password | Client certificate |
| --- | --- | --- | --- | --- |
| Apple apps, iOS and macOS 26–27 | IMAP, SMTP, CalDAV, CardDAV | ![no](../badges/no.svg) | ![reported](../badges/reported.svg) | ![no](../badges/no.svg) no setting for one |
| Thunderbird 156+, desktop | IMAP, SMTP, CalDAV, CardDAV | ![limited](../badges/limited.svg) mail only, set by hand | ![reported](../badges/reported.svg) | ![open](../badges/open.svg) |
| Thunderbird 26, Android | IMAP, SMTP | ![no](../badges/no.svg) own provider list only | ![reported](../badges/reported.svg) | ![reported](../badges/reported.svg) |
| DAVx5 4.5 | CalDAV, CardDAV | ![no](../badges/no.svg) own provider list only | ![reported](../badges/reported.svg) | ![reported](../badges/reported.svg) |
| pimsync | CalDAV, CardDAV | ![reported](../badges/reported.svg) | ![reported](../badges/reported.svg) | ![reported](../badges/reported.svg) |

JMAP clients work with anything that follows the standard; we'll recommend one once it has passed CLI.3 on two releases in a row.

## Rules

| | | Because |
| --- | --- | --- |
| **CLI.1** | JMAP first. IMAP, CalDAV and CardDAV are for clients that lack it, and lose what those protocols can't express | One model, several windows |
| **CLI.2** | A client that can sign in through your provider does. Otherwise it gets [its own app password](../identity/app-passwords.md) | Losing a phone costs one password |
| **CLI.3** | Each release is tried on every client in the first table: set up, send, receive, move, search, invite, accept, change offline, revoke | |
| **CLI.4** | A workaround for a client names it and its version, and goes when the client is fixed | They pile up otherwise |

## Finding the server

Typing an address should be enough. hopmail serves every method below; the [DNS records](../operate/dns.md) are yours to publish.

| Method | Served as | Read by |
| --- | --- | --- |
| [Mail AutoConfig](../../references/discovery/draft-ietf-mailmaint-autoconfig-07.txt) | `https://autoconfig.<domain>/.well-known/client-autoconfig.xml`, and the older path | Thunderbird |
| [PACC](../../references/discovery/draft-ietf-mailmaint-pacc-05.txt) | `https://ua-auto-config.<domain>/.well-known/user-agent-configuration.json`, with its SHA-256 in a TXT record | No client confirmed yet |
| [Well-known](../../references/http/rfc8615.txt) and [SRV](../../references/dns/rfc2782.txt) for [CalDAV and CardDAV](../../references/webdav/rfc6764.txt) | `/.well-known/caldav`, `/.well-known/carddav` | Most DAV clients |
| [SRV for mail](../../references/dns/rfc6186.txt) | `_imaps._tcp`, `_submissions._tcp` | Few |
| JMAP session | `/.well-known/jmap` | JMAP clients |
| Apple profile | A signed file from the [web app](../apps/web.md) | iOS, macOS |

| | | Because |
| --- | --- | --- |
| **CLI.10** | The answer is the same for any address in a domain | It would otherwise say who exists |
| **CLI.11** | Only encrypted ports and methods we accept are listed. Nothing is served over plain HTTP | Neither can be tampered with on the way |
| **CLI.13** | Every new app password is shown with the exact host names, ports and user name to expect | The only defence against the attack below |
| **CLI.12** | A changed PACC file and its TXT record overlap: both digests are published until caches expire | A mismatch makes clients refuse |

> [!CAUTION]
> An older client may retry its lookup over plain HTTP when HTTPS fails. Someone on its network can block HTTPS, answer that retry, and collect the password. The server can't prevent it: if the client shows a host name other than the one beside your password, stop. A profile avoids the lookup altogether.

---
<small>Related: [Sign-in](../identity/sign-in.md) · [Certificates](../identity/certificates.md) · [Moving in](migrate.md) · [Access](../mail/access.md)</small>
