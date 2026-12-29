# ONWAI_NAS: notes for Claude Code

Rust library for NAS: 5GS (TS 24.501, 24.193) and EPS (TS 24.301), codec and verification only.
**Read `README.md` first**: scope, layout and the step checklist (keep it ticked). `docs/specs.md` says which specs are local.

## Rules of the repo
- **Commit after every step** of the README checklist. **Do not push unless asked.**
- Every crate is `#![forbid(unsafe_code)]`.
- Write the code from the specifications, not from other NAS/5G/4G implementations; do not copy or translate them and do not name other
  core-network projects in code, docs, test data or commit messages. Scan hex payloads and pcaps for such strings before committing.
- The specs live in `/home/sebastian/workspace/specs/TS_spec/` and are **not vendored**. Convert with `python3 -I tools/docx_text.py`
  into the git-ignored `/specs-text/` or the session scratchpad; never commit extracted spec text. `specs/model/*.json` (structure
  tables only) is the one committed extract; never edit it by hand (`tools/extract_nas_model.py`, hashes in `codegen/spec-source.toml`).
- Generated code (`@generated`) is never edited by hand: change the generator (`crates/xtask`) or the model and run `cargo xtask gen`.
- Each IE codec has a doc comment naming the clause and a test vector written from the spec figure, not produced by our encoder.
- Nothing is lost: what we cannot decode stays as raw bytes and re-encodes identically.
- Rules from documents that are not local are marked **verify**.
- Before each commit: fmt, clippy `-D warnings`, tests, rustdoc `-D warnings`, `cargo xtask check` (once it exists).
  `export PATH=$HOME/.cargo/bin:$PATH` first.
- Python tools run as `python3 -I`, stdlib only; the host has no pip.
- `tshark` cannot read files under the workspace (confinement); copy captures to the scratchpad first.
