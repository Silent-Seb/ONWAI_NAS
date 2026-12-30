# Verification

## Against the specifications

- Each information element codec has at least one vector written from the figure of its clause, not produced by the encoder.
- Every message with every element present round-trips (`crates/nas-5gs/tests/messages.rs`, `crates/nas-eps/tests/messages.rs`).
- `cargo xtask check` keeps the generated code in step with `specs/model/`, whose hashes are in `codegen/spec-source.toml`.

## Against Wireshark

`tools/wireshark_check.py` has `tshark` dissect one encoding of every 5GMM, 5GSM, EMM and ESM message (UE policy delivery
messages are not covered):

```sh
cargo run -q -p onwai-nas --example dump_samples > /tmp/nas/samples.tsv
python3 -I tools/wireshark_check.py /tmp/nas/samples.tsv /tmp/nas
```

A remark is a question to answer from the specification, not proof of a defect: the sample values are arbitrary octets, so
containers typed as octets hold nothing a dissector can read.

Run of 2026-12-30 with TShark 4.6.9:

- 118 messages dissected, 68 with remarks.
- One defect found and fixed: TS 24.501 Table 8.2.34.1 gives "Relay key request parameters" the format LV, while its length range
  (22-65537) and figure 9.11.3.89.1 need two length octets. The extractor corrects the row (`ERRATA` in
  `tools/extract_nas_model.py`).
- The remarks looked at are of these kinds: arbitrary contents of EAP, NBIFOM, NAS message and service-level-AA containers; elements
  of releases newer than the dissector ("extraneous data"); sample values with spare codings.
- **Not every remark has been traced to its octets**; the ones on EMM messages that end in elements the dissector does not know
  are the least examined.

## Against a capture

A capture of a 5G registration with PDU session establishment (N2, SCTP and NGAP) decodes completely with `onwai-nas pcap`, with
the messages inside the protected ones (null ciphering) and no unknown element left over. The 4G traces are described below.

## Not done

- No comparison with a second independent implementation.
- No interoperability test against a live network function.

## Hand-supplied 4G captures (2026-12-30)

Three Wireshark "Upper PDU" captures supplied locally (not committed). `onwai-nas pcap` does not read this link type, so the NAS
payloads were taken out and given to `onwai-nas decode`, and the files were dissected with `tshark` 4.6.9 for comparison.

**None of the EPS NAS messages in them is well formed**, so they verify rejection only, not correct decoding of 4G traffic.

| message | what is wrong | this library | `tshark` |
|---|---|---|---|
| ATTACH REQUEST (uplink) | EPS mobile identity of 2 octets; the next length (UE network capability, 248) runs past the end | rejected, #96, EPS mobile identity | malformed |
| AUTHENTICATION REQUEST (downlink) | AUTN length 47, 16 octets left | rejected, AUTN truncated | malformed |
| SECURITY MODE COMMAND (downlink) | replayed UE security capabilities length 11, 3 octets left | rejected, truncated | malformed |

The 5GS REGISTRATION REQUEST among them is rejected too (mobile identity length 2816). The paging and the RRC messages are not NAS;
several of the LTE RRC frames are malformed as well, including the ones meant to carry `dedicatedInfoNAS`.

## Private 4G capture (2026-12-30)

An S1AP capture of one attach, default bearer and detach (not committed, no payloads or identities recorded here). All 12 NAS
messages decode with no receive findings and no element left over, each re-encodes to the same octets (for protected messages: the
body, read with the null cipher), and the ESM messages inside them decode. Selected algorithms, GUTI, TAI, EPS bearer identity, PTI,
QCI and PDN address match `tshark`. Message integrity was not checked: the keys are not known.

It showed two faults in `onwai-nas pcap`, both fixed:

* the direction came from the SCTP port, and here both ends use 36412; it now comes from the S1AP or NGAP procedure code;
* NAS-PDUs in list items (`nAS-PDU`, for example the ATTACH ACCEPT in InitialContextSetupRequest, and `pDUSessionNAS-PDU` of NGAP)
  were not read. The 5G capture above has 10 NAS messages, not 9.

The DRX parameter, MS network capability, mobile station classmark 2, MS network feature support and UE additional security
capability of this trace were carried as octets at first; they are typed now, and the fields read from them match `tshark`. Only the
message containers remain octets in the messages, and those are decoded.
