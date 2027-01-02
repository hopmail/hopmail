# Relay settings

> `/etc/hopmail/relay.toml`. [The rules every config follows](configuration.md) · [a full example](../../examples/relay.toml)

`a.b` is `b` under `[relay.a]`. `[log]`, `[telemetry]` and `[sandbox]` are [shared](configuration.md#shared-tables).

## `[relay]`

| Key | Default | |
| --- | --- | --- |
| `hostname` | required | Greeting, EHLO, `Received:` and `Authentication-Results` name; match the MX record and certificate. Arriving results that carry it [are removed](relay.md#checks-at-the-earliest-stage-that-can-make-them) |
| `domains` | required | Domains answered for; the first is the default for generated aliases |
| `alias_domains` | all of `domains` | Where users may make aliases, the first by default, through every API and the web UI. `alias add` may use any of `domains`, and existing aliases keep delivering |
| `listen` | `[::]:25` | SMTP |
| `proxy_protocol.trusted` | off | CIDRs that must send a PROXY v1/v2 header |
| `tls.cert`, `tls.key` | off | STARTTLS certificate (PEM), reloaded on change. Set both on any public relay: without them STARTTLS isn't offered, mail arrives in the clear, and a warning says so at startup |
| `tls.require`, `tls.exempt` | `true`, `[]` | With a certificate: refuse MAIL before STARTTLS (`530`), except from these CIDRs |
| `data_dir` | required | `spool/`, `state.redb`, `hash.key`, `control.sock`. A local filesystem where fsync means durable |
| `directory_key_file` | required | Indexes the alias directory, so `state.redb` holds no addresses. Outside `data_dir`, on a secret mount, backed up apart: without it every alias is unknown |
| `pending_ttl` | `7d` | Unclaimed `pending` aliases are deleted after this |
| `history_days` | `365` | Days of history kept, counting only days with activity and relay restarts, so `state.redb` holds no dates |
| `chosen_alias_limit` | `10` | Addresses a new user may choose rather than have generated, deleted ones included. Per user: `user set-limit` or the web UI |
| `default_target` | none | For aliases whose owner has no target, and `postmaster@` |
| `seal.recipients` | required | `age1pq1…` keys, or files of them |
| `seal.none` | `false` | Store plaintext instead |
| `auth.resolver` | `system` | DNS for SPF, DKIM, DMARC, ARC, reverse DNS and the sender domain's MX. While it fails, mail from a sender domain gets `451`: `system`, `cloudflare`, `google`, `quad9` |
| `auth.enforce_dmarc_reject` | `true` | `550` for DMARC `fail` under `p=reject`, or for one of `domains`, when [nothing in the message authenticates](relay.md#checks-at-the-earliest-stage-that-can-make-them). `451` if DNS fails where that decides. Off, DMARC neither refuses nor defers: such mail is accepted and marked as junk, as other failures under `reject` or `quarantine` always are |
| `auth.enforce_single_from_domain` | `true` | `550` for more or fewer than one From, one without exactly one valid author domain, or that mail programs could read differently ([the check](relay.md#the-from-check)). Off, someone can pass DMARC as one domain and show another. Versions before 0.1.0-alpha.7 don't know this setting: remove it before going back to one |

## `[relay.limits]`

| Key | Default | Key | Default |
| --- | --- | --- | --- |
| `max_message_size` | `25MiB` | `max_age` | `30d`, alert only |
| `max_bytes` | `4GiB` | `max_concurrency` | `32` |
| `max_messages` | `50000` | `per_source.connections` | `4` |
| `high_water`, `low_water` | `0.9`, `0.8` | `per_source.rate` | `20/min` |
| `share.per_recipient` | `0.25` | `max_recipients`, an alias once per inbox; announced as `RCPTMAX` | `50` |
| `share.per_sender_domain` | `0.25` | `max_unknown_recipients` | `10` per hour |
| `idle_timeout` | `5m` | `inflight_memory` | `64MiB` |
| `min_free` | `256MiB` | `banner_delay` | `2s` |
| `session_timeout` | `30m` | `data_timeout` | `20m` |

- **`session_timeout`**, **`data_timeout`** cap a session and one DATA, against senders that trickle bytes; both end with `421`.
- **`max_unknown_recipients`** counts unknown and malformed recipients per source (an IPv4 address or IPv6 /64) in memory, for an hour from its first. Up to the limit, `550` at once; past it, each waits (count − limit) seconds, at most 10; at twice the limit, `421`, and `421` for new connections until the hour is up. A restart resets it. Keep monitoring probes under it.
- **`inflight_memory`** is what sessions may hold together of sealed messages on their way to the drain. One that doesn't fit, or would take over a quarter of it, is written to the spool's `tmp/` as it arrives.

## `[[relay.class]]`

`name`, `kind = "handoff"`, and `require.spf_domain` and/or `require.dkim_domain`; either passing is enough.

## `[relay.api]`

The public HTTP API. Off if absent. Put TLS in front of it.

| Key | Default | |
| --- | --- | --- |
| `listen` | required | |
| `public_url` | required | `https://…` as clients see it |
| `bitwarden_addy` | `true` | Serve `POST /api/v1/aliases` |
| `web_ui` | `false` | Serve the UI at `/`; needs `oidc` |
| `oidc.issuer`, `oidc.client_id`, `oidc.client_secret_file` | required | `https` unless loopback |
| `oidc.scopes` | `[]` | Beyond `openid email profile` |
| `oidc.groups_claim` | `groups` | An array of names, a string split on spaces or commas, or an object whose keys are the names |
| `oidc.admin_group`, `oidc.user_group` | none | Admins; if set, the only users allowed to sign in |
| `oidc.target_claim` | `email` | A new user's target, only if `email_verified` isn't false |
| `oidc.target_template` | none | Replaces `target_claim` with one built from string claims, e.g. `{preferred_username}@mail.example.com`. A missing claim, or a result that isn't one address, leaves `default_target`. Use claims users can't choose |
| `oidc.session_ttl` | `12h` | |
| `mta_sts.mode` | off | `testing`, `enforce` or `none`; serves `/.well-known/mta-sts.txt` |
| `mta_sts.mx`, `mta_sts.max_age` | `[hostname]`, `7d` | |

## `[relay.link]`

| Key | Default | |
| --- | --- | --- |
| `listen` | required | UDP address the drain dials |
| `key` | required | The relay's link key, from `hopmail-relay link-key` |
| `drain_key` | required | The drain's link public key, `ed25519:…` |
| `initial_mtu` | unset | [See the link](relay.md#the-link) |
| `handoff_timeout` | `5s` | How long a session waits at the end of DATA for the drain, before spooling. Only the sender's wait depends on it |
| `timeout` | `10m` | How long the drain has to answer for a spooled message before it's held back and offered again |
| `retry_interval` | `1m` | How long a message the drain didn't deliver waits before it's offered again |

---
<small>Standards: [PROXY protocol](https://raw.githubusercontent.com/haproxy/haproxy/v3.2.0/doc/proxy-protocol.txt) · [MTA-STS](../../references/mail-auth/rfc8461.txt) · Related: [Relay](relay.md) · [Commands](edge-commands.md)</small>
