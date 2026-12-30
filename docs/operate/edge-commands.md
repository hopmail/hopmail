# Relay and drain commands

> Management commands talk to the running relay through `data_dir/control.sock`. Run them on its host, as its user.

`-c FILE` · `-v` more, repeatable · `-q` less. The first SIGTERM or SIGINT stops gracefully: SMTP sessions get `421`, the drain finishes what's in hand. A second exits at once.

## Both

| `hopmail-relay …` or `hopmail-drain …` | |
| --- | --- |
| `run` | Run; JSON logs on stdout |
| `config check` | Validate the config, then exit |
| `link-key --out FILE` | Make the link key if missing; print its public key |
| `size` | Memory this config needs, line by line, as a Kubernetes request and limit; asks for what the file doesn't set |

## Drain

| | |
| --- | --- |
| `keygen --out FILE` | New private key, mode 0600; prints the public key |

## Relay

| | |
| --- | --- |
| `directory-key --out FILE` | Make the directory key; never overwrites |
| `user add\|list\|remove` | `--target`, `--admin`, `--no-admin`. `add` on an existing name updates it: `--target` seals its target again; the admin flag changes only when given |
| `user set-target ID TARGET\|--clear` | Any user's own target by id, `oidc:` included; sign-in never overwrites it |
| `user set-limit ID N` | Addresses a user may choose, deleted ones included |
| `user delegate add\|remove OWNER DELEGATE`, `user delegate list` | [Delegates](relay-aliases.md#people) |
| `alias add\|list\|set` | `set` changes state, by id or address. `list` shows ids: addresses are sealed to their owner |
| `alias set-target ALIAS INBOX…\|--clear` | Its own inboxes, each getting every message; `alias add --target`, repeatable, at creation |
| `token create\|list\|revoke` | `--user local:me --scope create bitwarden` |
| `status` | Spool fill and oldest message |
| `openapi` | Print the API's OpenAPI document |

---
<small>Related: [Relay](relay.md) · [Drain](drain.md) · [Deploy](deploy.md)</small>
