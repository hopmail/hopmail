# Linux

> Thunderbird for people, pimsync for scripts.

## Thunderbird

1. **New account → Email**, type your address. It finds the servers by itself.
2. Sign in with an [app password](../identity/app-passwords.md) made in the web app, or [through your provider](#sign-in-through-your-provider).
3. Add the calendars and address books it offers. They use an app password in either case.
4. Send a message, add an event and a contact.

### Sign in through your provider

Mail only, from version **156**, typed in once by the user. If Thunderbird offers it for calendars too, use it there.

<details><summary>At the provider, once</summary>

1. Register a **public** client for Thunderbird: authorization code with PKCE, no secret. Its redirect address is the one Thunderbird's custom OAuth form shows.
2. Give its access tokens hopmail's [audience](../identity/sign-in.md), and allow refresh.
</details>

<details><summary>In Thunderbird</summary>

1. Account set-up → **Configure manually** → authentication **OAuth2** → custom settings, for IMAP and for SMTP.
2. Fill in the issuer, client id, scopes, and the authorization and token addresses. The web app lists them to copy.
3. Leave the client secret empty.
4. **Turn PKCE on.** Check it even if it looks set: a client without a secret isn't safe without it.
5. Prefer the external browser, so your password manager and security keys work.
</details>

> [!NOTE]
> Extended-support releases before 156 may lack these settings. Use an app password there.

## Others

| | Mail | Calendar and contacts | Sign in through your provider | Status |
| --- | --- | --- | --- | --- |
| **GNOME**: Evolution, Calendar, Contacts | IMAP | CalDAV, CardDAV | ![no](../badges/no.svg) built-in providers only | Should work with an app password; not tested by us |
| **KDE**: KMail, Merkuro | IMAP | CalDAV, CardDAV | ![open](../badges/open.svg) | The same |
| **pimsync** | – | CalDAV, CardDAV, to files and back | ![reported](../badges/reported.svg) | Meant for our own automated tests; reported to support client certificates |

---
<small>Related: [Tested clients](README.md) · [Sign-in](../identity/sign-in.md) · Configuration: [AutoConfig](../../references/discovery/draft-ietf-mailmaint-autoconfig-07.txt)</small>
