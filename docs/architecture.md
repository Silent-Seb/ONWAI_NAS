# Architecture

```
specs/model/*.json ──cargo xtask gen──> nas-5gs/src/generated, nas-eps/src/generated, docs/ie-coverage.md

nas-wire ─> nas-common ─> nas-5gs-ie ─> nas-5gs ─┐
                     └──> nas-eps-ie ─> nas-eps ─┼─> onwai-nas (+ sec-nas) ─> nas-tool
nas-atsss, nas-policy, nas-containers  (containers, used on the octets of an element)
```

## Messages and elements

- A **message** is generated from its table: the imperative part as fields, optional elements as `Option`, and `extra` for elements
  that were not used (unknown, repeated, or not decodable).
- An **element** implements `nas_wire::IeValue` for its value part. Which type a table row gets is the list in
  `crates/xtask/src/types.rs`; rows not listed are `Octets`.
- To type another element: write the codec with a doc comment naming the clause and a vector written from the figure, add the row to
  `types.rs`, run `cargo xtask gen`.
- Corrections of the tables themselves are in `ERRATA` of `tools/extract_nas_model.py`; the model is never edited by hand.

## Decoding and receiving

`decode` returns the message and its findings, or an error if a mandatory part cannot be read. `receive` adds the reaction of clause 7:
accept, ignore, or reject with cause and answer. Neither keeps state.

`extra` keeps the received order, and is written after the elements in use.
