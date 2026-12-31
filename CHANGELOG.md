# Changelog

## Unreleased
- 5GS NAS (TS 24.501) and EPS NAS (TS 24.301): every message of the specification tables, typed information elements (the rest as
  octets), receive rules of clause 7.
- `onwai-nas` facade with nested messages and optional NAS security over `sec-nas`; the `onwai-nas` command line tool.
- ATSSS (TS 24.193), UE policy delivery, URSP and ANDSP (TS 24.526).
- SMS over NAS, supplementary services, geographical area descriptions, TSN port and node management.
- Property tests, fuzz targets, Wireshark check, comparison with a second implementation.
- LPP and SLPP containers decoded with ONWAI_LPP-SLPP (feature `lpp`).
- Fixed, found with end-to-end traces: `nested` decodes a 5GSM message returned by the AMF as uplink; an EXTENDED SERVICE REQUEST
  without a CSFB response is no longer rejected.
