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

A capture of a 5G registration with PDU session establishment (N2, SCTP and NGAP) decodes completely with `onwai-nas pcap`: nine
NAS messages, with the messages inside the protected ones (null ciphering), and no unknown element left over. There is no 4G
capture yet.

## Not done

- No comparison with a second independent implementation.
- No interoperability test against a live network function.
