# Supply chain

> Every dependency is a person we decided to trust. There are few, and we wrote down why.

| | | Because |
| --- | --- | --- |
| **SUP.1** | Every direct dependency has a reason in [DEPENDENCIES.md](../../DEPENDENCIES.md), checked in CI | "It was convenient" shows |
| **SUP.2** | Every Rust crate is audited, or from a named publisher; licences and advisories are checked | |
| **SUP.3** | Web packages wait a week before use and run no install scripts | Most hijacks are caught in days |
| **SUP.4** | Tools, actions and images are pinned by hash | A tag can move |
| **SUP.5** | Releases carry build provenance: `gh attestation verify <file> --repo hopmail/hopmail`. Up to 0.1.0-alpha.6, use `--owner justin13888 --signer-repo justin13888/hopmail` instead of `--repo` | Those were built before the repository moved |
| **SUP.6** | Unsafe code is forbidden in ours | |
| **SUP.7** | Any format we'd be stuck with has two unrelated implementations in the tests | A library can be abandoned |
| **SUP.8** | Everything that parses input from outside is fuzzed continuously | |
| **SUP.9** | Standards are [vendored](../../references), pinned by hash; `mise run references:outdated` lists what's been replaced | Links rot |

---
<small>Related: [Stabilization](../operate/stabilization.md) · [Threat model](threat-model.md)</small>
