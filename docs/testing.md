# Testing

| What | Command |
|---|---|
| vectors, round trips, receive rules, property tests | `cargo test --workspace --all-features` |
| generated code matches the model | `cargo xtask check` |
| README code is taken from built files | `python3 -I tools/check_readme_examples.py` |
| fuzzing (nightly) | `cargo +nightly fuzz run decode_message`, `... decode_containers` |
| against Wireshark | see [`verification.md`](verification.md) |

The property tests (`tests/properties.rs` of `onwai-nas`, `nas-atsss`, `nas-policy`, `nas-containers`) feed arbitrary and damaged
octets to the decoders: nothing may panic, and what decodes must be written so that it decodes again.
`onwai-nas/tests/ie_properties.rs` does the same for each typed element codec on its own.

The fuzz seeds can be made from the message samples: `cargo run -p onwai-nas --example dump_samples` prints one encoding of every
message.

Last fuzz run (2026-12-30, 150 s per target): 2.3 million and 11.9 million executions, no failure.
