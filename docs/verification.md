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

### Each later element on its own (2026-12-30)

The 96 message table entries given a codec after the first run were each put into a message holding only its mandatory
elements (with a valid inner message or EAP packet where one is mandatory) and dissected with TShark 4.6.9. The harness was
temporary and is not in the repository.

- 75 dissect without remarks. One defect found and fixed on the way: access technology utilization control accepted a type
  octet without the technologies octet, which the receiver has to ignore (TS 24.301 clause 9.9.3.3A).
- 7 are "not dissected yet": N3QAI, delay budget, URSP rule enforcement reports, protocol description, remote UE context list,
  requested and received MBS containers (5GS). **Unchecked.**
- 9 have an IEI this dissector does not know, and 1 (type 6 IE container) holds an element it does not know. **Unchecked**
  beyond the container.
- SS code: TShark reads the value and then reports extraneous data, with no octet left in the frame. Unexplained.

Where TShark and this library differ, the specification text was read again and the library kept:

| element | TShark | specification |
|---|---|---|
| On-demand NSSAI | reads a two octet inactivity timer | value of the Time duration element, three octets (TS 24.301 clause 9.9.3.68) |
| Extended LADN information | malformed, with or without a length per LADN | no length per LADN (clause 9.11.3.96) |
| CIoT small data container | malformed, even for a one octet container | clause 9.11.3.18B |
| S-NSSAI time validity | takes the recurrence pattern from the upper half octet | bits 1 to 4 (clause 9.11.3.101) |
| Relay key request | shows Nonce_1 from the start of the service code | octets 7 to 22 (clause 9.11.3.89) |

A clean dissection shows that the layouts agree for the sample values, which are small; it does not cover every branch of an
element.

## Against a second implementation (2026-12-30)

An independent implementation in Python was run as a black box on octets encoded by this library. It was kept outside the
repository, and nothing was copied from it. Its message and element definitions are mostly of Release 16 for 5GS and Release 13
for EPS, so it says nothing about what came later. The harness was temporary.

**No defect was found in this library.**

| what | result |
|---|---|
| 22 NAS messages of the two captures (5G, and the private 4G one) | all parse and re-encode to the same octets |
| 118 generated messages with all their elements, embedded containers not opened | 88 the same; 30 hold elements it does not know, and differ by those |
| 285 typed elements, one at a time, one sample value each | 185 decoded to a structure that re-encodes the same; 52 unknown to it; 18 it keeps as octets; 13 half octets not inspected; 10 it cannot decode (below); 7 not placed in a message |
| the UE policy delivery elements of Annex D (6 of the 7 just named) | the same |
| named flags of the capability and feature maps, one bit at a time | the same field wherever it names one |
| SMS through CP, RP and TPDU, supplementary services REGISTER, URSP, TSN port management | the vectors of this library decode to the same fields, except as listed |

Where the two differ, the figure of the specification was read again and the library kept:

| element | the other implementation | specification |
|---|---|---|
| LADN information | no length octets in an entry | DNN and TAI list each with a length (TS 24.501 clause 9.11.3.30) |
| NSAG information | two octets of length in an entry | one (clause 9.11.3.87) |
| NSSRG information | the entry length leaves out the S-NSSAI length octet | it counts it (clause 9.11.3.82) |
| Remote UE context list, 5GS | no three spare bits before the address indicators | figure 9.11.4.29.2 |
| Remote UE context list, EPS | no port behind the IPv4 address | TS 24.301 clause 9.9.4.20 |
| Requested MBS container | other codes for the session ID type | 01 is the TMGI (clause 9.11.4.30) |
| Ciphering key data | seven octets of start time, four of duration | five and two (clause 9.11.3.18C) |
| URSP location criteria | no length octet | figure 5.2.5 of TS 24.526 |
| ATSSS rule | no rule ID and operation | figure 6.1.3.2-2 of TS 24.193 |
| TSN port update result | two octets of length in an entry | one (TS 24.539 clause 9.5) |

The received MBS container and the header compression configuration (5GS and EPS) fail in it too; for the latter the value is
the three octets that are the minimum of the specification. One label differs: its 5G network feature support calls bit 5 of
octet 4 by the name of bit 7; table 9.11.3.5.1 agrees with this library.

Of the points TShark disputed above, the CIoT small data container, the SS code and the relay key request decode here as this
library has them.

This comparison is weaker than it looks in two places. Re-encoding the same octets shows that the lengths and the structure
agree, not that each field means the same. The sample values are small, so optional branches inside an element are mostly not
taken. ANDSP, the geographical shapes and the elements of Release 17 and later that TShark could not check either (N3QAI, delay
budget, URSP rule enforcement reports, protocol description) remain checked only by this library's own vectors.

## Against a capture

A capture of a 5G registration with PDU session establishment (N2, SCTP and NGAP) decodes completely with `onwai-nas pcap`, with
the messages inside the protected ones (null ciphering) and no unknown element left over. The 4G traces are described below.

## Not done

- No second implementation for ANDSP, the geographical shapes and most additions of Release 17 and later.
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

## End-to-end traces of an open-source core (2026-12-31)

17 captures (not committed) of the end-to-end tests of an open-source 4G/5G core, in which its own code plays the UE, the base
station and the network: registration, attach, handover, CS fallback, VoLTE, VoNR, slicing, session transfer and error cases.
6425 NAS PDUs, from NGAP, S1AP and the service based interfaces, with the null cipher. Agreement shows interoperability with one
implementation, not conformance.

* Every message decodes, and those inside it (containers, initial NAS message containers); each re-encodes to the same octets.
* Where `tshark` 4.6.9 (null deciphering on) reports a message type, it is the same. It reports none for the short SERVICE REQUEST.
* Message integrity was not checked.

The traces showed two faults, both fixed:

* a 5GSM request that the AMF did not forward comes back in a DL NAS TRANSPORT with a 5GMM cause (TS 24.501 clause 5.4.5.3.1);
  `nested` read it as a downlink message and failed. It is now read as the uplink message it is;
* an EXTENDED SERVICE REQUEST for mobile terminating CS or 1xCS fallback without a CSFB response was rejected with #100. TS 24.301
  clause 8.2.15.2 allows the element only with that service type and has the UE leave it out for 1xCS fallback.

The receive rules refuse or ignore some other messages of these traces. In the cases looked at, the sender uses an unassigned or
reserved PDU session identity, PTI or EPS bearer identity, which the error tests among them do on purpose.

In the private captures, one optional element of one message does not follow the figure (an IMEISV without the end mark). It is
ignored and kept, but written back after the other elements, so that message does not re-encode to the same octets (see
[`open-items.md`](open-items.md)).
