# Observing

> If a person must act, there's an error with a `kind`. If not, it isn't an error.

## Rules

| | | Because |
| --- | --- | --- |
| **OBS.1** | Logs are JSON lines on stdout, with the session or message id | |
| **OBS.2** | Every warning and error has a stable `kind`, counted in `hopmail_errors_total{kind}` | One alert covers them all |
| **OBS.3** | `error` means a person must act. One that doesn't is a bug: lower it or fix its cause | Alerts people ignore are worse than none |
| **OBS.4** | Addresses, subjects and content are never logged. Recipients are keyed hashes | Logs travel further than mail |
| **OBS.5** | Metrics and health need no sign-in, and listen only on a private address | |
| **OBS.6** | No metric label holds an address, account or anything a stranger can choose | Unbounded, and personal |

**Kinds:** `spool_io` `state_db` `seal` `open` `pinning` `delivery` `fallback` `handoff` `tls` `dns` `oidc` `queue_age` `queue_full` `panic` `sandbox` `lost` `memory` `damage` `rollback` `certificate` `parse` `config` `signal`

`hopmail-server` counts a line by its `kind` as it's logged, whichever part logs it, and also when `log.level` hides it. A line of hopmail's without one of these kinds counts as `other`. What its libraries log has no kind and isn't counted.

Each SMTP refusal is a `refused` line with `stage`, `code` and `reason`; `suppressed` counts those left out while a source was over its budget. A panic logs its location only; the process exits and the orchestrator restarts it. Traces (OTLP) cover each SMTP session and delivery.

| `telemetry.listen` | |
| --- | --- |
| `/metrics` | Prometheus |
| `/healthz` | The process |
| `/readyz` | On the relay, fails when the spool isn't writable. A full one stays ready: senders get `452`, and the link that empties it stays up |

## Relay and drain

| Signal | Means | Do |
| --- | --- | --- |
| 🔔 `increase(hopmail_errors_total[15m]) > 0` | Something logged an error | Search the logs for that `kind` |
| 🔔 `hopmail_relay_spool_oldest_seconds > 3600` | The drain isn't taking mail | `hopmail_relay_link_up`, and the drain's logs |
| 🔔 `hopmail_relay_spool_refusing == 1` | Above high water; senders get `452` | Drain down or slow, or a flood: `hopmail_relay_smtp_refusals_total` by `reason` |
| 🔔 `hopmail_drain_link_up == 0` for 10m | The drain can't reach the relay | DNS, UDP blocked, or a link key that isn't the one pinned (`kind="handoff"`) |
| 🔔 `hopmail_drain_custody_oldest_seconds > 3600` | Something isn't getting delivered | `hopmail_drain_messages_total` by `result`, and the logs |
| `hopmail_drain_messages_total{result="deleted"}` rising | `refused_max` is reached; each deletion leaves a notice in the fallback mailbox | Read them, look at custody, make room |
| 🔔 `hopmail_drain_deliveries_total{result="permfail"}` rising | The mail server refuses a message for good | The drain logs its reply |
| 🔔 `hopmail_drain_deliveries_total{result="fallback"}` rising | An alias points at a mailbox that isn't there | Logs, `kind="fallback"` |
| 🔔 `hopmail_relay_default_target_total{reason="no_target"}` rising | An alias and its owner have no target | `user set-target`, or `oidc.target_template` |
| `hopmail_drain_ledger_gaps_total{class="lost"}` | An accepted message is gone (also `kind="lost"`) | The log names its number; check both disks |
| `hopmail_drain_messages_total{result="unopenable"}` | Can't be opened, or sealed to an extra key (`kind="pinning"`) | Treat pinning as a possible relay compromise |
| `rate(hopmail_relay_spills_total[15m]) > 0`, link up | The drain is slow; senders wait up to `handoff_timeout` | `hopmail_relay_handoff_seconds`, and the drain's disk |

🔔 Installed by the charts' `prometheusRule`, which also alerts when `hopmail_relay_link_up == 0` for 15m.

<details><summary>For understanding, not alerting</summary>

`hopmail_relay_smtp_*` · `hopmail_relay_sessions_total{tls,group}` · `hopmail_relay_auth_results_total` · `hopmail_relay_messages_accepted_total` · `hopmail_relay_handoff_total` · `hopmail_relay_aliases_created_total`
</details>

## hopmail-server must also show

| | Alert when |
| --- | --- |
| **Disk** | Free space would run out within two weeks, and again at 10% |
| **Damage** | The scrub finds one bad file (`kind="damage"`), or hasn't finished within its month |
| **Backup** | The newest verified restore is older than you decided |
| **Writer** | The term goes backwards, or no store holds the lock |
| **Rollback** | A client holds a token from a commit that hasn't happened (`kind="rollback"`) |
| **Index** | A rebuild runs long, or a sample disagrees |
| **Provider** | A check fails; and how long until app passwords stop |
| **Certificates** | [NET.6](../security/network.md) (`kind="certificate"`) |
| **Outbox** | The oldest submission waits over 15 minutes |
| **Old cryptography** | Counts of TLS 1.2 and of classical key exchange, by protocol; not an alert |

> [!IMPORTANT]
> **When the disk fills,** reading goes on; new mail is deferred, so senders keep it, and clients can't save changes. Deleting mail frees nothing for 7 days (JRN.9). To make room now, grow the volume, or stop the store and delete `index/`, which is rebuilt.

## When a certificate expires

| Certificate | What stops | Do |
| --- | --- | --- |
| Clients' host names | Every client | Renew: all of these reload without a restart |
| Relay, port 25 | Senders that enforce MTA-STS defer. Others mostly carry on | Renew with the same key, or [publish the next TLSA](dns.md) first |
| Between hopmail's parts, and to the MTA | Signing in, mail or sending, by which part | Renew from the service CA |
| A device's | That device, on `mail-cert.` | Renew on the device; its [password](../identity/app-passwords.md) stays if bound by name |
| Device or service CA | Everything it signed | Add the new CA to the bundle before the old one ends |
| A CRL | Every certificate it covers | Publish a fresh one (CRT.6) |

The relay–drain link has none: its keys don't expire.

## Backups of relay and drain

| | |
| --- | --- |
| Spool and custody | Ciphertext, safe anywhere |
| `state.redb` | Aliases without addresses, users, token hashes |
| `hash.key` | The key behind hashed recipients in logs |
| Directory key | Separately: it makes aliases findable, and is what a stolen backup lacks |
| Recovery key | Offline |

Everything they create is 0600 or 0700, but existing modes aren't changed: `chmod -R go= DATA_DIR` for a tree from an earlier version, and restore the same way. Never [bring back an older `custody.redb`](edge-upgrade.md#back-out).

---
<small>Related: [Deploy](deploy.md) · [Backup](../storage/backup.md) · [Stabilization](stabilization.md)</small>
