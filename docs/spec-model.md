# The specification model (`specs/model/`)

`tools/extract_nas_model.py` reads TS 24.501 and TS 24.301 (versions and hashes in `codegen/spec-source.toml`) and writes:

- `messages.json`: 126 messages (38 5GMM, 20 5GSM, 4 UE policy delivery, 37 EMM, 27 ESM) with type value, direction, header rows and IE
  rows (IEI, name, type and clause, presence, format, minimum and maximum length, half octet).
- `message_types.json`: the message type tables (24.501 9.7.1, 9.7.2, D.6.1.1; 24.301 9.8.1, 9.8.2).

Facts about the documents that the tool works around (it fails on anything else it does not understand):

- 24.501 gives de-registration request and accept two type values each (UE originating / UE terminated); the message's direction picks one.
- 24.301 EMM TRANSPORT: the data container row has an IEI although its format is V; a note says it is all remaining octets.
- SECURITY PROTECTED NAS MESSAGE (both), SERVICE REQUEST and EMM TRANSPORT (24.301) have no message type octet.
- UE POLICY PROVISIONING REQUEST / REJECT have a type value in D.6.1 but their content is in TS 24.587 (step 13).
- 24.301 clause 9.9.3.16 is referenced as both "GPRS timer" and "GPRS timer 2", 24.501 9.11.4.24 under two names; the IE type is the clause.
