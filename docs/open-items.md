# Open items

## Limits of this library so far

* Spare bits are ignored on receipt and sent as zero. Elements are written in the order of the message table, so octets re-encode
  identically only for messages that follow it.
* Receive rules that need protocol state (PTI, PDU session and EPS bearer identities in use; cause #98) are the caller's.

## Elements carried as octets

[`ie-coverage.md`](ie-coverage.md) lists them. Their contents belong to another protocol or specification:

- NAS messages in NAS messages (EPS and 5GS NAS message containers, ESM message container, replayed NAS message container):
  `onwai_nas::nested` decodes the carried message.
- Payloads passed through to other layers: additional information, EAP message (see `nas-containers`), generic message
  container, user data container, port management information container, NBIFOM container.
- Defined in specifications not used here: mobile station classmark 3 (its CSN.1 in TS 24.008), LCS client identity
  (TS 29.002), UE coarse location information (TS 36.331).

## Partly typed elements

- SOR transparent container: header, MAC and counter; the list or secured packet after them stays octets.
- Non-3GPP device information: the connection information of each device stays octets.
- Ciphering key data: the positioning SIB type bitmaps stay octets.
- Non-3GPP delay budget: the figure gives the packet filter list neither a length nor a count, so it is read to the end of
  the element: **verify**.

## Containers (`nas-containers`)

- Supplementary service operation parameters stay as their BER octets; the operations of positioning (TS 24.571) and the user
  plane positioning messages (TS 24.572) are not typed.
- Location shapes: the figures of the two high accuracy shapes with a fixed uncertainty range could not be read; their layout
  is taken from the scalable shapes: **verify**.
- The (g)PTP extensions of TS 24.535 are not covered; they are not carried in NAS.

## ATSSS (TS 24.193)

- The ATSSS PCO containers are carried as octets; decode them with `nas_atsss::pco::AtsssRequest`.
- The measurement assistance information has an IP and an Ethernet form that the octets do not tell apart; the caller picks.
- A rule with nothing after the rule operation is accepted (a deletion): **verify**.

## Writing back a received message

- An element ignored as out of sequence or repeated is kept and written after the others. Writing it there can put it in
  sequence, so decoding the re-encoded message may use an element the first decoding ignored. Forwarding the received octets
  avoids this.
