# Specifications used

Local folder: `/home/sebastian/workspace/specs/TS_spec/` (not vendored; see `NOTICE.md`). Convert a document with
`python3 -I tools/docx_text.py <file.docx>` into a scratch directory; never commit extracted text.

| Spec | Version | File | Used for |
|---|---|---|---|
| TS 24.501 5GS NAS | Rel-20 20.1.0 | `24501-k10/` (7 files) | the protocol |
| TS 24.301 EPS NAS | Rel-20 20.2.0 | `24301-k20.docx` | the protocol |
| TS 23.003 Numbering and addressing | Rel-20 20.1.0 | `23003-k10.docx` | identities |
| TS 23.032 Geographical area description | Rel-19 19.0.0 | `23032-j00.docx` | location |
| TS 23.038 Alphabets | Rel-20 20.0.0 | `23038-k00.docx` | SMS and text coding |
| TS 23.040 SMS technical realization | Rel-20 20.1.0 | `23040-k10.docx` | SMS TPDUs |
| TS 24.007 Layer 3 general aspects | Rel-20 20.1.0 | `24007-k10.docx` | IE formats, unknown-IE rules |
| TS 24.008 Mobile radio L3 | Rel-20 20.2.0 | `24008-k20.docx` | shared IEs |
| TS 24.011 SMS point-to-point | Rel-20 20.1.0 | `24011-k10.docx` | SMS container |
| TS 24.080 Supplementary services | Rel-19 19.4.0 | `24080-j40.docx` | containers |
| TS 24.193 ATSSS | Rel-20 20.1.0 | `24193-k10.docx` | nas-atsss |
| TS 24.250 Reliable Data Service | Rel-19 19.0.0 | `24250-j00.docx` | container |
| TS 24.302 Non-3GPP access to EPC | Rel-19 19.0.0 | `24302-j00.docx` | IEs |
| TS 24.502 Non-3GPP access to 5GS | Rel-20 20.1.0 | `24502-k10.docx` | IEs |
| TS 24.514 Ranging and sidelink positioning | Rel-19 19.3.0 | `24514-j30.docx` | containers |
| TS 24.526 UE policies (URSP) | Rel-20 20.0.0 | `24526-k00.docx` | nas-policy |
| TS 24.535 DS-TT/NW-TT | Rel-19 19.2.0 | `24535-j20.docx` | TSN container |
| TS 24.539 TT protocol aspects | Rel-19 19.3.0 | `24539-j30.docx` | TSN container |
| TS 24.554 ProSe protocol aspects | Rel-20 20.2.0 | `24554-k20.docx` | containers |
| TS 24.555 ProSe policies | Rel-20 20.1.0 | `24555-k10.docx` | nas-policy |
| TS 24.571 5GS control plane LCS | Rel-19 19.5.0 | `24571-j50.docx` | location |
| TS 24.572 User plane LCS | Rel-20 20.0.0 | `24572-k00.docx` | location |
| TS 24.577 A2X protocol aspects | Rel-19 19.3.0 | `24577-j30.docx` | containers |
| TS 24.578 A2X policies | Rel-19 19.0.0 | `24578-j00.docx` | nas-policy |
| TS 24.587 V2X services | Rel-19 19.3.0 | `24587-j30.docx` | V2X containers |
| TS 24.588 V2X policies | Rel-19 19.0.0 | `24588-j00.docx` | nas-policy |
| TS 31.115 Secured packets for (U)SIM | Rel-19 19.0.0 | `31115-j00.docx` | containers |
| TS 37.355 LPP | Rel-19 19.4.0 | `37355-j40.docx` | location container |
| TS 38.355 SLPP | Rel-19 19.2.0 | `38355-j20.docx` | sidelink positioning container |

The documents other than 24.501, 24.193 and 23.003 were downloaded on 2026-12-30, the latest version in the 3GPP archive on that day.
Also local and used for context: TS 23.501, 23.502, 33.401, 33.501. Rules from documents that are not local are marked **verify**.

## SHA-256

```text
f67942ad5cf5a274ddefd2ad6e0c009d4e904c55f1bfe9fabdba8313947973f6  23003-k10.docx
538ad5b7df5635a2e4c546a459dac5b59196e74d29145fcc5d23223676dd0a4a  23032-j00.docx
6b4e3990041aef6d77d60c47856b740fcccf124d885030cf024c69946d9a4cc3  23038-k00.docx
acd9d4b3046a1e850045ec440767c3e779ed31f67f60b02f700b9ca9824edff7  23040-k10.docx
ce7b3df491d1cd4392a8c62caea5a9dd81ab537534c360fd48dc7eac190ab2a3  24007-k10.docx
f37635b8e93421ae28549b53ffe2e5190e73fc7ff3895a698a01239e1cc6516b  24008-k20.docx
f67757d8ac494bfcb835ca9b20d479d337892b37619a9204c2eedc1a4f1cd662  24011-k10.docx
4450e1c50e02ba2a1b82c32ebf73ce8e2cfefe9ebedb249232c3b23ebaa90b0a  24080-j40.docx
9094559f83f2d9350090eecd6f93773f21fd8dc0be102ec3fda6f9277249c0c2  24193-k10.docx
e91964730531b6ff2d77cec23e004958cbb0491636147ffcf41ad36c44eb3fcb  24250-j00.docx
31988fb2feca6489e65aab4cc90fe81b35e5f6dc78dc99c89139475f6bd8577c  24301-k20.docx
53d9a9c264687c3ea7c60debcb1c0c5aec92cb7736108fdb026438253f069bcf  24302-j00.docx
2c4249f6bfacb65cf8db75514cc56d2f342c5d334c87b319b8fb97cc367761c7  24501-k10/24501-k10_0_cover.docx
a621c0c2a6b24c7a3b951a019e9e9610e5a04efc6201fb2463a4298d36866beb  24501-k10/24501-k10_1_Main-Body_s00_s04.docx
d0e62b3cb5b8a674c0583291c24c6c866ed7ae6a07ead32e172011599aa67da4  24501-k10/24501-k10_2_Main-Body_s05_s0504.docx
7320c3c313b9a2efb8ac17ab5cc5ec560e7eb3b0192added2efb9fe4102fe550  24501-k10/24501-k10_3_Main-Body_s0505_s0506.docx
bd47e2b33fed322cdb969fd3085180803e87efe6dcc24949fbacec9b9376b6cd  24501-k10/24501-k10_4_Main-Body_s06_s08.docx
f31ea90233d99a2dd798f861266661a03350b88d53fb8533fde1aa47118e10be  24501-k10/24501-k10_5_Main-Body_s09_s10.docx
2ba615af0579a5ca5d6184709feaee40d393d8e8bda99c2be347cfb3cfaf9d5c  24501-k10/24501-k10_6_Annexes_sA_sHistory.docx
3013c1d59b02b14eb6e7cbfd18666d8aa85b5d10d27bb094025a2396f60c4774  24502-k10.docx
c94673e3485af1ed08750ef653fdf16d5bffa8ea8a2db4fbcad93390136ab22d  24514-j30.docx
ef100fe2e6853a0b1890f7798bce6dc34f5a8ab780c30a90cd0621c1531415e5  24526-k00.docx
ed5fcb118906347b4f5610aa0c4aa56c1715fa5395be9139a40eecc1eaaeeeed  24535-j20.docx
2ad6f1877b29c6cbfca444bb87c8dba32ec6e88a07d3364267797e6534187c90  24539-j30.docx
da520ede335bdf2eeca5c4021f6b55b39750d1b0e67f4f581599a76a76833d60  24554-k20.docx
91696e0841ff36812247730086677456cc2117607d48824bf6c20e55776cb27e  24555-k10.docx
61f99b0dd18661857ce07ccc416df8d9a463ae014350edd1aa4b858c3df3a0e3  24571-j50.docx
26feb09c46146b74e9a4178d2ec4db5f52aa88f475846c82efbf364f7b32bd0c  24572-k00.docx
4368ae52973f6938486dc74de7af276a1aec98f5cb67bfe5c7c6007d3cc8d694  24577-j30.docx
40320653d53cd1db5fb1cf966160e6227bce612e95a8df19d5e84d672fc43d19  24578-j00.docx
b0d2a7a73ff4b425336506185960351b2d9132f1ba1f3f0c6b4540fab8462918  24587-j30.docx
04b8b293de41c8a73084e51ec86ac2233f76db6092bc40038f273a68bc1cbc1b  24588-j00.docx
55c2631d4a729b3a11f80ad15743b841d90699333418b62f6f553c37f3d6dfaa  31115-j00.docx
bd4567aca372301fb531c479a046e3285934bf307453877669059aa62f8c9186  37355-j40.docx
8371673f6dd651c8133ec36d05707556eb3beb1c26e4f306774df5f9b58683ef  38355-j20.docx
```
