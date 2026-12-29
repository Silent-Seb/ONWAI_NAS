# Open items

## In the sibling ONWAI_security (`sec-nas` at 3a57bfa), found when checking its EPS rules against TS 24.301

Nothing was changed there. Checked and matching: the protected message layout, the protocol discriminator, header types 1 to 4,
the SERVICE REQUEST layout and short MAC, BEARER 0.

* Header type 5, "integrity protected and partially ciphered" (CONTROL PLANE SERVICE REQUEST, clause 9.3.1), is refused as
  reserved, so such a message cannot be protected or opened.
* Header type 11 (EMM TRANSPORT) is refused likewise.
* Header types 13 to 15 are to be read as 12 (SERVICE REQUEST); they are refused.

`onwai-nas` takes these apart itself; only the `security` feature inherits the gap.

## Limits of this library so far

* Spare bits are ignored on receipt and sent as zero. Elements are written in the order of the message table, so octets re-encode
  identically only for messages that follow it.
* Receive rules that need protocol state (PTI, PDU session and EPS bearer identities in use; cause #98) are the caller's.
