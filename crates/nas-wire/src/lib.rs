//! The NAS wire layer (TS 24.007 clause 11): an octet reader and writer, the information element formats, the rules for
//! information elements a receiver does not know, and the message headers of 5GS and EPS NAS.
//!
//! * [`Reader`] / [`Writer`]: bounds-checked big-endian access.
//! * [`ie`]: [`ie::RawIe`] in the formats of clause 11.2.1.1.4, [`ie::Family`] (unknown IEI rules, clause 11.2.4) and
//!   [`ie::IeValue`], the trait every information element codec implements.
//! * [`header`]: the headers of 5GMM, 5GSM, EMM, ESM and UE policy delivery messages.
//! * [`message`]: the engine behind the generated messages: imperative and non-imperative part, findings and rejections.
//! * [`bcd`]: the digit coding shared by identities and PLMN.
#![forbid(unsafe_code)]

pub mod bcd;
mod error;
pub mod header;
pub mod ie;
pub mod message;
mod reader;
mod writer;

pub use error::Error;
pub use ie::{Family, Format, IeValue, Octets, RawIe};
pub use reader::Reader;
pub use writer::Writer;
