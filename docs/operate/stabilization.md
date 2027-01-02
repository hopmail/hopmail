# Stabilization

> A stage ends when all of its criteria hold, not on a date.

```mermaid
flowchart LR
  a[Alpha<br>0.1.0-alpha.N] --> b[Production<br>0.1.x] --> c[Stable<br>1.0]
```

This covers the relay and drain. hopmail-server goes through the same stages, with the storage format [frozen](../storage/benchmark.md) before anyone's only copy is in it.

## Stage 1: alpha, on the author's domain

A domain that had an MX keeps it as a lower-priority backup; one that didn't has only senders' own retry queues, typically days. Set up [alerts](observe.md) before publishing the MX. Alphas ship as often as fixes land.

- [ ] 30 consecutive days of real mail with no unexplained `hopmail_errors_total`. Every such event is investigated.
- [ ] A drain outage of 24 hours or more, everything delivered afterwards, nothing lost.
- [ ] SIGKILL on the real deployment, each time matching [the guarantees](relay.md#guarantees) with no `lost` in the ledger: the relay during DATA, during a spill's fsync, and between `durable` and `250`; the drain between fsync and `durable`, and between a `2xx` and recording it. Already tested on loopback.
- [ ] Duplicate deliveries (same `X-Hopmail-Id`) counted over those 30 days, and published.
- [ ] Memory measured idle and under 32 sessions against `size`, its constants corrected.
- [ ] An adversarial pass at the relay, every gap fixed: floods and slow sessions, pregreeting, smuggling variants, recipient probing, oversized and trickled messages, a wrong or stolen link key.
- [ ] Bitwarden alias creation tried from the web vault, extension, desktop, Android and iOS.
- [ ] DuckDuckGo's forwarding headers measured from real mail.
- [ ] Images and charts running on a real cluster, amd64 and arm64.
- [ ] No cargo-vet exemptions left for direct dependencies.
- [ ] The first fixture set committed (`mise run fixtures`), and one with every release after.

Then any previous MX is removed and `0.1.0` is released.

## Stage 2: `0.1.x`, others may run it

Release notes say what changed in config, `data_dir` and the APIs.

- [ ] Six months in production, the last three with no bug that lost or exposed mail.
- [ ] Continuous fuzzing of the SMTP session, PROXY header, seal frame, link frames and message authentication (headers, DKIM, ARC, DMARC), every finding fixed.
- [ ] An outside review of sealing, pinning and the link.
- [ ] Every cargo-vet exemption reviewed: audited, or the publisher trusted with a reason.
- [ ] An upgrade from every `0.1.x` tested with a non-empty spool.
- [ ] Config, `v1` APIs and `data_dir` declared stable: changes after 1.0 need a major version.
- [ ] The dynamically linked glibc build revisited against measured memory and contention.

Each release then goes out by [these steps](edge-upgrade.md).

---
<small>Related: [Upgrading the relay and drain](edge-upgrade.md) · [Upgrades of hopmail-server](../architecture/upgrades.md) · [Supply chain](../security/supply-chain.md)</small>
