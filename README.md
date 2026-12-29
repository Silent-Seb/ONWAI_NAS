# ONWAI_NAS

A Rust library for **NAS, the Non-Access Stratum protocols** between the UE and the core network: **5GS NAS** (5GMM and 5GSM, TS 24.501,
with ATSSS of TS 24.193) and **4G EPS NAS** (EMM and ESM, TS 24.301): information element (TLV) layer, encode, decode and verification.

> **Status: under construction.** See the checklist at the end for what exists. Nothing is published to crates.io (`publish = false`).

**It is a library, not a network function.** It has no 5GMM/5GSM/EMM/ESM state machines or timers: you plug it into an AMF, SMF, MME,
UE simulator, gNB test tool or analyser and keep ownership of state.

---

## What it will contain

| Layer | Content | Spec |
|---|---|---|
| **Wire** | information element formats V, LV, LV-E, T, TV, TLV, TLV-E, half octets; unknown IE preservation | TS 24.007 |
| **IEs** | the information element contents, hand-written | TS 24.501 clause 9, TS 24.301 clause 9, TS 24.008 |
| **Messages** | every message with presence, format and length rules, generated from the specification tables | TS 24.501 clause 8 and Annex D, TS 24.301 clause 8 |
| **Verification** | receive rules (too short, unknown message type, invalid mandatory IE, unknown or repeated IEs, conditional errors) with the cause the spec asks for; checks that need no state | clause 7 of TS 24.501 / 24.301 |
| **Containers** | ATSSS rules and PMFP, UE policy delivery and URSP, V2X / ProSe / A2X policies, SMS, location formats, LPP, SLPP, ... | TS 24.193, 24.526, 24.011, 23.040, 37.355, ... |
| **Security** (optional) | integrity, ciphering and NAS COUNT through `sec-nas` of ONWAI_security | TS 33.501, 33.401 |
| **Tool** | `onwai-nas` CLI: decode, encode, check, pcap | this repo |

**Not included:** state machines and timers, NGAP (see ONWAI_ngap), S1AP, SCTP (ONWAI_sctp), authentication key derivation
(ONWAI_security), PFCP (ONWAI_PFCP).

Where this README and a specification disagree, **the specification wins**. The specifications are not vendored (see `NOTICE.md`,
versions in [`docs/specs.md`](docs/specs.md)). The code is written from the specifications, not translated from another implementation.

## Repository structure

Entries marked *(planned)* do not exist yet.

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
    nas-wire/          Reader/Writer and IE formats
    nas-common/        types shared by 4G and 5G (TS 24.008, 23.003)
    nas-5gs-ie/        5GS information elements
    nas-5gs/           GENERATED 5GMM/5GSM messages; decode and encode
    nas-eps-ie/        EPS information elements                                                    (planned)
    nas-eps/           GENERATED EMM/ESM messages; decode and encode
    nas-atsss/         TS 24.193                                                                   (planned)
    nas-policy/        UE policy delivery, URSP, V2X / ProSe / A2X policies                        (planned)
    nas-containers/    SMS, location, LPP, SLPP, TSN and other containers                          (planned)
    onwai-nas/         facade: decode any NAS PDU (4G or 5G), optional security                    (planned)
    nas-tool/          the `onwai-nas` command line tool                                           (planned)
    xtask/             cargo xtask gen | check
  tools/               docx_text.py, extraction and oracle scripts
  testdata/  fuzz/     (planned)
  docs/                specs.md; architecture, verification, testing                              (partly planned)
```

**Design.** (1) Message layouts (which IEs, presence, format, length) come from the specification tables through a generator; IE
contents are hand-written. (2) Anything not decoded stays as raw bytes and re-encodes identically, so the library round-trips at every
step. (3) Pure, synchronous functions: no sockets, no clock, no state.

## Using it

The library is not usable yet. The intended shape (names may change; this section will be replaced by excerpts of examples that CI runs):

```rust
let pdu = onwai_nas::decode(&bytes, Direction::Uplink)?;      // 5GS or EPS, plain or protected
let out = nas_5gs::receive(&plain, Direction::Uplink);        // message + findings, or a cause
let wire = RegistrationRequest::new(reg_type, ngksi, id).encode()?;
```

With ONWAI_ngap the input is the `NAS-PDU` of an Initial UE Message or NAS Transport message (`&m.nas_pdu.0`).

## Building and testing

```sh
export PATH=$HOME/.cargo/bin:$PATH
cargo fmt --all --check
cargo clippy --workspace --all-targets --all-features -- -D warnings
cargo test --workspace --all-features
RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --all-features
cargo deny check
```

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
  Done: Annex D and URSP. Open: ANDSP, V2X, ProSe, A2X and ranging policies (carried as octets).
- [ ] **14. `nas-containers`**: SMS and supplementary services, location and TSN formats, EAP.
  Done: SMS (CP, RP, TPDU, GSM 7 bit alphabet). Open: supplementary services, location, TSN formats, EAP.
- [ ] **15. LPP and SLPP** (ASN.1, unaligned PER; approach to be evaluated first).
- [x] **16. `nas-tool` CLI and pcap decoding**: `onwai-nas decode | check | pcap` (`pcap` runs `tshark` for the lower layers).
  There is no `encode` command: the library has no text form of a message to read.
- [ ] **17. Verification against independent sources**: Wireshark, a second implementation run as a black box, real captures.
  Done: Wireshark and a 5G capture ([`docs/verification.md`](docs/verification.md)). Open: a second implementation, a 4G capture.
- [ ] **18. Hardening and housekeeping**: fuzzing, property tests, documentation.
