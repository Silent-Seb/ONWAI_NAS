# Contributing

Please read [`README.md`](README.md) (scope, layout, checklist) and [`CLAUDE.md`](CLAUDE.md) (the rules of the repo, for any
contributor) first.

## Scope
NAS of TS 24.501 (5GS) and TS 24.301 (EPS) and the contents their IEs carry: codecs and verification. **Not** in scope: 5GMM/5GSM/
EMM/ESM state machines and timers, NGAP/S1AP, SCTP, HTTP. Open an issue before growing the scope.

## Before you open a pull request
```sh
cargo fmt --all
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo deny check
```
Generated code is never edited by hand; `specs/model/` is extracted by a tool and never edited by hand.
