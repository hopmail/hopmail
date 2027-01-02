# hopmail

- **Design:** [docs/](docs/README.md). Code mirrors it; cite its ids (`STO.1`). If the code must differ, change the page in the same commit.
- **Standards:** [references/](references), pinned in `<area>.pkl`. Read the vendored text, not memory.
- **Build:** `mise run check`, then `clippy`, `cargo nextest run -p <crate>`. Everything CI runs: `mise run ci:light`, `ci:full`.
- **Generated, never edited:** `openapi/`, `docs/diagrams/*.svg`, `web/src/api.gen.ts`, `crates/hopmail-relay/web-dist/`. See `mise tasks`.
- **Conventions:** [CONTRIBUTING.md](CONTRIBUTING.md). Conventional Commits, scopes in `cog.toml`.
