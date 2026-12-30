# Open items

## Limits of this library so far

* Spare bits are ignored on receipt and sent as zero. Elements are written in the order of the message table, so octets re-encode
  identically only for messages that follow it.
* Receive rules that need protocol state (PTI, PDU session and EPS bearer identities in use; cause #98) are the caller's.

## ATSSS (TS 24.193)

- The ATSSS container IE (TS 24.501 clause 9.11.4.22) and the ATSSS PCO containers are carried as octets in messages; decode them
  with `nas_atsss::container::AtsssContainer` and `nas_atsss::pco::AtsssRequest`.
- The measurement assistance information has an IP and an Ethernet form that the octets do not tell apart; the caller picks.
- A rule with nothing after the rule operation is accepted (a deletion): **verify**.

## Writing back a received message

- An element ignored as out of sequence or repeated is kept and written after the others. Writing it there can put it in
  sequence, so decoding the re-encoded message may use an element the first decoding ignored. Forwarding the received octets
  avoids this.
