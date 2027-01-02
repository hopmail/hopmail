# Configuration

> A setting exists because two real deployments need different answers.

## Rules

| | | Because |
| --- | --- | --- |
| **CFG.1** | A key is added only for a difference between deployments, or to turn on something optional. Never to choose cryptography, or to undo a protection. Two exceptions, both the relay's or drain's: `seal.none`, for a disk you trust, and `sandbox.enabled`, for debugging | ARC.8, CRY.2 |
| **CFG.2** | One TOML file per program. Unknown keys are errors | A typo in a security setting must not pass |
| **CFG.3** | Every default is the one we'd deploy | Most people never change it |
| **CFG.4** | Secrets are named by file, never written in the config or passed on a command line | Configs get copied and pasted |
| **CFG.5** | `config check` reports everything wrong at once, without starting | |
| **CFG.6** | Durations `30s` `5m` `7d` · sizes `25MiB` · rates `20/min` | |
| **CFG.7** | A renamed or removed key says what to use now | |

## Where

| Program | File, unless `-c` or `HOPMAIL_CONFIG` |
| --- | --- |
| hopmail-relay | `/etc/hopmail/relay.toml` · [settings](relay-config.md) · [example](../../examples/relay.toml) |
| hopmail-drain | `/etc/hopmail/drain.toml` · [settings](drain.md#settings-drain) · [example](../../examples/drain.toml) |
| hopmail-server | `/etc/hopmail/server.toml` |

## Shared tables

| Key | Default | |
| --- | --- | --- |
| `log.level` | `info` | A `tracing` filter. Bare `debug` or `trace` apply to hopmail only. `RUST_LOG` and `-v`/`-q` override it |
| `log.format` | `json` | One object per line, or `pretty` |
| `log.refusals` | `info` | Level for the relay's SMTP refusals, `info` or `debug`. At most ten lines a minute per source |
| `telemetry.listen` | off | `/metrics`, `/healthz`, `/readyz`. Unauthenticated: keep it private |
| `telemetry.otlp_endpoint` | off | OTLP/HTTP traces, e.g. `http://otel-collector:4318` |
| `telemetry.otlp_sample_ratio` | `1.0` | Fraction of traces kept |
| `sandbox.enabled` | `true` | Landlock; off only to rule it out while debugging |
| `sandbox.read` | `[]` | More paths to allow reading, beyond the files the config names |

## What hopmail-server has to be told

| | Differs because |
| --- | --- |
| Domains, host names, certificates | Always |
| Identity provider: issuer, client, which groups are what | Always |
| Root key file; device and internal CA files | Always |
| Resolvers, and private suffixes | Networks |
| Proxies whose client addresses count, for rate limits and logs only (NET.7) | Networks |
| Outbound MTA; who may deliver by LMTP | Topology |
| Which roles run here, and where the others are | Topology |
| Quotas and size limits | Hardware |
| Spam scoring; web; holiday calendars; push | ![may](../badges/may.svg) |

---
<small>Related: [Principles](../architecture/overview.md#principles) · [Deploy](deploy.md)</small>
