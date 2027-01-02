# Aliases

> An address exists only if someone made it. No catch-all, no subaddressing.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> pending: made by a password manager
  pending --> enabled: first message
  pending --> [*]: none within pending_ttl
  enabled --> disabled
  enabled --> paused
  enabled --> deleted
```

| State | Mail to it |
| --- | --- |
| `pending`, `enabled` | Delivered |
| `disabled` | Delivered with `drain.junk_header`, so the mail server files it as junk |
| `paused` | `450`: senders keep it and retry (hopmail's own; the rest follow JMAP MaskedEmail) |
| `deleted` | `550` |

## What an alias has

| | |
| --- | --- |
| **Address** | Matched whole, ignoring case. Generated: three words and two digits (`quiet-otter-lamp-42@example.org`), never derived from the site |
| **Class** | `direct`: anyone may send. A [`handoff` class](#forwarding-services): only that forwarder. `system`: `postmaster@` every domain, as [RFC 5321](../../references/smtp/rfc5321.txt) requires, to `default_target` |
| **Limits** | Optional expiry and maximum messages (`550` after); rate (`450` over it) |
| **Target** | Its own, else its owner's, else `default_target`. An admin can give up to 8 inboxes: sealed, delivered, retried and recorded apart, so one that refuses never costs another its copy |
| **Note** | `forDomain` (255 bytes), `description` and `url` (2048 each), `tag` |

Targets and notes are sealed to `seal.recipients` when written: the relay passes them on, can't read them back, and the API shows only whether a target is set. The original recipient travels inside the seal.

| Header the drain adds | |
| --- | --- |
| `X-Hopmail-Original-To` | The alias |
| `X-Hopmail-Alias-For` | `forDomain` |
| `X-Hopmail-Tag` | `tag`; in Sieve, `header :is "X-Hopmail-Tag" "shopping"` |

## People

| | |
| --- | --- |
| **Users** | From OpenID Connect sign-in (`oidc:<subject>`) or `user add` (`local:<name>`) |
| **Admins** | Members of `oidc.admin_group`, or added with `--admin`. See the spool and all users, never others' aliases |
| **Delegates** | Named by an admin. In the web UI only, never by token: create someone's aliases, change their state, note and limits. Not their inboxes, tokens, account key or history. Both people see it; [the rules](relay-security.md#delegates) |

## Making them

| API | |
| --- | --- |
| **JMAP MaskedEmail** | `GET /.well-known/jmap`, `POST /jmap/api/`: `MaskedEmail/get`, `/set`, `/changes`, `/query`, and `Core/echo`. Also `class`, `messageCount`, `expiresAt`, `maxMessages`, `rate`, `email` to choose an address, and for admins `target`, one or a list. Notes are write-only and read back empty. No result references |
| **Bitwarden** | `POST /api/v1/aliases`, addy.io's endpoint: makes a `pending` alias, `forDomain` parsed from the description. Off with `api.bitwarden_addy = false` |

addy.io's was chosen over SimpleLogin's, the only other one every Bitwarden client can point at another server: `Bearer` auth, takes the domain, and keeps the site out of URLs and access logs. MaskedEmail is Fastmail's, the only service with a published data model.

**Bitwarden:** Generator → Username → Forwarded email alias → **Addy.io**, `public_url` as the server, a `create` token, one of your alias domains.

- hopmail seals the site's name at once, but the relay host sees it in memory.
- Each tap makes an alias, saved or not; `pending` deletes the unused.
- The device must reach the API at that moment.
- A web vault whose content policy blocks other origins may refuse; the extension and apps aren't affected. ![open](../badges/open.svg)

**Tokens** (`Authorization: Bearer hmc_…` or `hmm_…`) belong to a user. `create` may only make aliases; `manage` may do all of MaskedEmail for that user. Shown once, stored as a hash, never with admin rights.

The OpenAPI 3.1 document is [`openapi/public.openapi.json`](../../openapi/public.openapi.json); `hopmail-relay openapi` prints it.

## Web UI

`api.web_ui = true` with `api.oidc` serves it at `/`: aliases with search, state and creation; tokens and Bitwarden settings; account key; for admins, spool fill, users and delegates. About 78 KB of script gzipped, inside the binary. Register `{public_url}/auth/callback` as the redirect URI.

| | |
| --- | --- |
| **Account key** | Made in the browser, unlocked by a passphrase or a recovery key shown once. The relay keeps each address sealed to it, can't open it and can't reset it. The web UI makes aliases only once you have one |
| **Without one** | A token may still create aliases, since its client gets the address back. The relay keeps no address for those until you type it in the web UI. API clients see `sealedEmail`, not `email`, for existing aliases |
| **History** | Opened by the same key: creation (how, by which token, for which site), changes, and hourly counts of accepted mail with DMARC results, for `history_days` active days. Written sealed; each day's key is only in memory |

## Forwarding services

Such as DuckDuckGo Email Protection. Give it an alias of a `handoff` class, used for nothing else.

| | | Because |
| --- | --- | --- |
| **REL.20** | The session must authenticate as the forwarder: SPF passing for its domain, or a valid DKIM signature from it, checked live | Never a copied address list |
| **REL.21** | Anything else gets `550` | Knowing the destination isn't enough to inject mail |
| **REL.22** | The original sender's DKIM is checked again where it survived, and arrives in `Authentication-Results` and `X-Hopmail-Handoff` | "Authenticated original" differs from "vouched for by the forwarder" |

The `refused` log line with `reason` `handoff` shows what the sender did present (`spf`, `spf_domain`, at DATA `dkim_pass`): that's what `require` should name. Which forwarded alias a message came through is only as reliable as the headers the forwarder adds; DuckDuckGo doesn't document its own. ![open](../badges/open.svg) Its reply feature needs this domain to send mail, so it isn't available with the relay alone.

---
<small>Standards: [JMAP](../../references/jmap/rfc8620.txt) · [Bearer](../../references/identity/rfc6750.txt) · Related: [Settings](relay-config.md) · [Security](relay-security.md)</small>
