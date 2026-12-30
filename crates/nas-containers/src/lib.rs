//! What NAS containers carry: SMS over NAS ([`sms`]), geographical area descriptions ([`geo`]),
//! TSN port and node management ([`tsn`]) and, with the `eap` feature, the EAP messages of the EAP message element.
#![forbid(unsafe_code)]

#[cfg(feature = "eap")]
pub use sec_eps::eap;
pub mod geo;
pub mod sms;
pub mod tsn;
