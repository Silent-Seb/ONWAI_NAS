# ONWAI_NAS

A Rust library for **NAS, the Non-Access Stratum protocols** between the UE and the core network: **5GS NAS** (5GMM and 5GSM, TS 24.501,
with ATSSS of TS 24.193) and **4G EPS NAS** (EMM and ESM, TS 24.301): information element (TLV) layer, encode, decode and verification.

> **Status: usable, not finished.** 5GS and EPS messages decode, encode and are checked; some containers are still octets. See the
> [checklist](#implementation-checklist-one-commit-per-step) and [limits](#limits). Nothing is published to crates.io (`publish = false`).

**It is a library, not a network function.** It has no 5GMM/5GSM/EMM/ESM state machines or timers: you plug it into an AMF, SMF, MME,
UE simulator, gNB test tool or analyser and keep ownership of state.

---

## What it contains

| Layer | Content | Spec |
|---|---|---|
| **Wire** | information element formats V, LV, LV-E, T, TV, TLV, TLV-E, half octets; unknown IE preservation | TS 24.007 |
| **IEs** | the information element contents, hand-written | TS 24.501 clause 9, TS 24.301 clause 9, TS 24.008 |
| **Messages** | every message with presence, format and length rules, generated from the specification tables | TS 24.501 clause 8 and Annex D, TS 24.301 clause 8 |
| **Verification** | receive rules (too short, unknown message type, invalid mandatory IE, unknown or repeated IEs, conditional errors) with the cause the spec asks for; checks that need no state | clause 7 of TS 24.501 / 24.301 |
| **Containers** | ATSSS rules and PMFP, UE policy delivery and URSP, SMS | TS 24.193, 24.526, 24.011, 23.040, 23.038 |
| **Security** (optional) | integrity, ciphering and NAS COUNT through `sec-nas` of ONWAI_security | TS 33.501, 33.401 |
| **Tool** | `onwai-nas` CLI: decode, check, pcap | this repo |

**Not included:** state machines and timers, NGAP (see ONWAI_ngap), S1AP, SCTP (ONWAI_sctp), authentication key derivation
(ONWAI_security), PFCP (ONWAI_PFCP).

Where this README and a specification disagree, **the specification wins**. The specifications are not vendored (see `NOTICE.md`,
versions in [`docs/specs.md`](docs/specs.md)). The code is written from the specifications, not translated from another implementation.

## Repository structure

```
ONWAI_NAS/
  README.md            this file: use, structure, checklist
  CLAUDE.md            rules of the repo
  CHANGELOG.md  CONTRIBUTING.md  NOTICE.md  LICENSE  deny.toml  rust-toolchain.toml  rustfmt.toml
  Cargo.toml           workspace (edition 2024, unsafe forbidden)
  .github/workflows/   ci.yml
  specs/model/         structure tables extracted from the specifications (committed JSON)
  codegen/             spec-source.toml: versions and hashes of the documents and the model
  crates/
    nas-wire/          Reader/Writer, IE formats, message decoding rules
    nas-common/        types shared by 4G and 5G (TS 24.008, 23.003)
    nas-5gs-ie/        5GS information elements
    nas-5gs/           GENERATED 5GMM/5GSM/UE policy messages; decode, encode, receive
    nas-eps-ie/        EPS information elements
    nas-eps/           GENERATED EMM/ESM messages; decode, encode, receive
    nas-atsss/         TS 24.193: ATSSS parameters and PMFP messages
    nas-policy/        URSP rules and ANDSP (TS 24.526)
    nas-containers/    SMS, supplementary services, location shapes, TSN management
    onwai-nas/         facade: decode any NAS PDU (4G or 5G), nested messages, optional security
    nas-tool/          the `onwai-nas` command line tool
    xtask/             cargo xtask gen | check
  fuzz/                cargo-fuzz targets (nightly)
  tools/               docx_text.py, model extraction, README and Wireshark checks
  docs/                architecture, testing, verification, specs, spec-model, ie-coverage, open-items
```

**Design.** (1) Message layouts (which IEs, presence, format, length) come from the specification tables through a generator; IE
contents are hand-written. (2) Anything not decoded stays as raw bytes and re-encodes identically, so the library round-trips at every
step. (3) Pure, synchronous functions: no sockets, no clock, no state.

## Using it

Add the facade crate from git (nothing is on crates.io):

```toml
[dependencies]
onwai-nas = { git = "https://github.com/Silent-Seb/ONWAI_NAS", features = ["security"] }
```

The blocks below are excerpts of examples that CI builds: `cargo run -p onwai-nas --example usage`.

**Build and encode** a message. Mandatory elements are arguments of `new`; the others are `Option` fields.

<!-- from: crates/onwai-nas/examples/usage.rs -->
```rust
// build a message: a SUCI with the null protection scheme for IMSI 001-01-012345
let identity = FivegsMobileIdentity::decode(&[
    0x01, 0x00, 0xF1, 0x10, 0x21, 0xF3, 0x00, 0x00, 0x10, 0x32, 0x54,
])?;
let request = RegistrationRequest::new(
    FivegsRegistrationType {
        follow_on_request: true,
        value: 1,
    },
    NasKeySetIdentifier {
        mapped: false,
        ksi: 7,
    },
    identity,
);
let wire = Message::mm(request).encode()?;
```

**Decode** any NAS PDU. `findings` lists what was ignored or odd in an accepted message; unknown elements stay in `extra` and are
written back.

<!-- from: crates/onwai-nas/examples/usage.rs -->
```rust
// decode: 4G or 5G, plain or protected
match decode(&wire, Direction::Uplink)? {
    Pdu::FiveGs(d) => println!("{}: {:?}", d.message.body.name(), d.findings),
    Pdu::Eps(d) => println!("{}: {:?}", d.message.body.name(), d.findings),
    other => println!("security protected: {other:?}"),
}
```

**Receive** with the error handling of the specification: a message is accepted, ignored, or rejected with a cause and, where one
exists, the message to answer with.

<!-- from: crates/onwai-nas/examples/usage.rs -->
```rust
// receive as clause 7 of TS 24.501 says
match nas_5gs::receive(&wire, Direction::Uplink) {
    Outcome::Accept(d) => {
        if let Body::RegistrationRequest(r) = &d.message.body {
            println!("registration type {}", r.fivegs_registration_type.value);
        }
    }
    Outcome::Ignore(why) => println!("ignored: {why:?}"),
    Outcome::Reject(r) => println!("cause {}, answer with {:?}", r.cause, r.reply),
}
```

**Open containers**: payload, NAS message and ESM message containers.

<!-- from: crates/onwai-nas/examples/usage.rs -->
```rust
// messages carried inside a message
let pdu = decode(&wire, Direction::Uplink)?;
for n in nested(&pdu, Direction::Uplink) {
    println!("{}: {:?}", n.place, n.message);
}
```

**Protect and unprotect** (feature `security`, over `sec-nas`):

<!-- from: crates/onwai-nas/examples/protect.rs -->
```rust
let mut ue = Session::new(Generation::FiveGs, Role::Ue, keys(), Connection::ThreeGpp);
let mut amf = Session::new(
    Generation::FiveGs,
    Role::Network,
    keys(),
    Connection::ThreeGpp,
);

let plain = [0x7E, 0x00, 0x64, 0x60]; // 5GMM STATUS
let wire = ue.protect(HeaderType::IntegrityProtectedAndCiphered, &plain)?;
let opened = amf.open(&wire)?;
assert_eq!(opened.bytes, plain);
```

With [ONWAI_ngap](https://github.com/Silent-Seb/ONWAI_ngap) the input is the `NAS-PDU` of an Initial UE Message or a NAS Transport
message.

**Positioning.** With the feature `lpp`, `onwai_nas::positioning(&pdu)` decodes the LPP and SLPP messages in the 5GS payload
container (alone or among multiple payloads) and LPP in the EPS generic NAS message container, with
[ONWAI_LPP-SLPP](https://github.com/Silent-Seb/ONWAI_LPP-SLPP), re-exported as `onwai_nas::lpp_slpp`; its `lpp::check` and
`slpp::check` verify them.

**Other containers** have their own crates: `nas_atsss::container::AtsssContainer` (ATSSS), `nas_policy::ursp::Ursp` (URSP rules of a UE
policy part), `nas_containers::sms::cp::CpMessage` (SMS over NAS), `nas_containers::eap::Eap`
(EAP message element, feature `eap`).

**Command line** (`cargo run -p nas-tool --`, binary `onwai-nas`):

```sh
onwai-nas decode 7e00646f                  # show the message and what it carries
onwai-nas check --downlink 7e00646f        # apply the receive rules
onwai-nas pcap capture.pcap                # NAS messages of an NGAP or S1AP capture (needs tshark)
```

Built with `--features lpp` (`cargo run -p nas-tool --features lpp --`), `decode` and `pcap` also show LPP and SLPP messages
and what their checks find.

The repository of ONWAI_LPP-SLPP is private. Cargo fetches it even when the feature is off, so building needs access to it;
with SSH keys, set `CARGO_NET_GIT_FETCH_WITH_CLI=true` and
`git config --global url.git@github.com:Silent-Seb/ONWAI_LPP-SLPP.insteadOf https://github.com/Silent-Seb/ONWAI_LPP-SLPP`.

### Limits

- No state: nothing checks that a message fits the procedure in progress.
- Containers not listed above (V2X, ProSe, A2X, ranging policies) are octets.
- One 4G attach trace has been compared, and Release 17 and later additions have no second implementation to compare with ([`docs/verification.md`](docs/verification.md)).

## Building and testing

```sh
export PATH=$HOME/.cargo/bin:$PATH
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo deny check
cargo xtask check
python3 -I tools/check_readme_examples.py
```

Fuzzing and the other checks: [`docs/testing.md`](docs/testing.md). Design: [`docs/architecture.md`](docs/architecture.md).

Rust 1.100.0 (pinned in `rust-toolchain.toml`; also the minimum supported version).

## Implementation checklist (one commit per step)

- [x] **0. Bootstrap**: specifications downloaded ([`docs/specs.md`](docs/specs.md)), workspace, CI, licence, this README, `CLAUDE.md`.
- [x] **1. Model extraction**: 126 messages of TS 24.501 and 24.301 in `specs/model/*.json` with invariant tests ([`docs/spec-model.md`](docs/spec-model.md)).
- [x] **2. `nas-wire` and `nas-common`**: IE formats and unknown-IEI rules of TS 24.007, message headers; PLMN, GPRS timers, APN/DNN, protocol configuration options, traffic flow template.
- [x] **3. Generator and message skeletons**: `cargo xtask gen | check` writes `nas-5gs` (61 messages) and `nas-eps` (61 messages) from the model; IE contents are still raw octets; every message round-trips fully populated.
- [x] **4. 5GMM IEs A**: 5GS mobile identity, identity, registration and de-registration types, service and payload container types, 5GMM cause, ngKSI, security algorithms, authentication parameters, 5GMM and UE security capabilities, network feature support, PDU session bitmaps, GPRS timers (`nas-5gs-ie`).
- [x] **5. 5GMM IEs B**: S-NSSAI and NSSAI lists, TAI and service area lists, LADN, network name, time, emergency numbers, payload container (with its multiple-payload entries) and small elements. The remaining elements are carried as octets; [`docs/ie-coverage.md`](docs/ie-coverage.md) lists them.
- [x] **6. 5GSM IEs**: QoS rules and flow descriptions, session AMBR, PDU address, 5GSM cause and capability, SSC and session types, mapped EPS bearer contexts, protocol configuration options by direction. Containers of later releases stay octets ([`docs/ie-coverage.md`](docs/ie-coverage.md)).
- [x] **7. `nas-5gs` receive rules and checks**: `receive()` applies clause 7 of TS 24.501 as far as no state is needed and names the cause and the answering message.
- [x] **8. EMM IEs**: EPS mobile identity, mobile identity, capabilities, EMM cause, security, attach, update, detach and service types (`nas-eps-ie`), with tracking area lists, names, times and timers shared through `nas-common`.
- [x] **9. ESM IEs**: APN, EPS QoS and APN-AMBR, PDN address and type, ESM cause, TFT, protocol configuration options by direction and the small elements.
- [x] **10. `nas-eps` receive rules and checks**: `receive()` applies clause 7 of TS 24.301 as far as no state is needed.
- [x] **11. `onwai-nas` facade and security**: `decode` for either generation, `receive`, `nested` for carried messages, and the `security` feature over `sec-nas`, which also opens the NAS message container of an initial 5GS message.
- [x] **12. `nas-atsss`** (TS 24.193).
- [ ] **13. `nas-policy`**: UE policy delivery (24.501 Annex D), URSP (24.526), V2X, ProSe, A2X, ranging policies.
  Done: Annex D, URSP and ANDSP. Open: V2X, ProSe, A2X and ranging policies (carried as octets).
- [x] **14. `nas-containers`**: SMS (CP, RP, TPDU, GSM 7 bit alphabet), supplementary service messages and components
  (TS 24.080), geographical area descriptions (TS 23.032), TSN port and node management (TS 24.539) and EAP (feature `eap`,
  over `sec-eps`). Limits in [`docs/open-items.md`](docs/open-items.md).
- [x] **15. LPP and SLPP**: the codec is its own library, ONWAI_LPP-SLPP; feature `lpp` decodes the containers with it.
- [x] **16. `nas-tool` CLI and pcap decoding**: `onwai-nas decode | check | pcap` (`pcap` runs `tshark` for the lower layers).
  There is no `encode` command: the library has no text form of a message to read.
- [x] **17. Verification against independent sources**: Wireshark, a second implementation run as a black box, real captures.
  Done: Wireshark and a 5G capture ([`docs/verification.md`](docs/verification.md)). A private 4G attach trace and a second implementation. Still wanted: more 4G traces.
- [x] **18. Hardening and housekeeping**: property tests, fuzz targets, README examples checked by CI, documentation.
