# Index

> Fast, disposable, and able to tell when it's wrong.

```mermaid
stateDiagram-v2
  direction LR
  [*] --> Check
  Check --> Serving: same place in the chain
  Check --> Replay: behind, same chain
  Check --> Rebuild: other chain, builder or format
  Replay --> Serving
  Rebuild --> Serving
  Serving --> Rebuild: sample disagrees
```

Two of them: **state** (who has what, in which order) and **[search](../mail/search.md)** (which words are where).

## Invariants

| | | Because |
| --- | --- | --- |
| **IDX.1** | Deleting it loses nothing but time. A test deletes it and checks that clients don't resync | Otherwise it's quietly become the truth |
| **IDX.2** | It records the commit, chain hash, builder version and format it was built from, and updates them with the data, atomically | Being out of step is detected, not discovered |
| **IDX.3** | Any mismatch leads to replay or rebuild, never repair | One path, always exercised |
| **IDX.4** | Nothing readable reaches the disk: not words, addresses, names, or its temporary files | A search index is the mailbox in another order |
| **IDX.5** | It's never backed up | IDX.1 |
| **IDX.6** | A slow scrub rebuilds a sample of accounts beside the live index and compares | Finds builder bugs that IDX.2 can't |
| **IDX.7** | Rebuilding is per account; others keep working, and that account can be read meanwhile, unsorted or unsearched if need be | A rebuild isn't an outage |

> [!NOTE]
> ![open](../badges/open.svg) The engines aren't chosen. Whichever is must meet IDX.4 with sealed pages or segments, not a filesystem setting we can't check.

---
<small>Related: [Journal](journal.md) · [Search](../mail/search.md)</small>
