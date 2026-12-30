//! Information elements that 4G and 5G NAS share, most of them defined in TS 24.008.
//!
//! | module | content | clause |
//! |---|---|---|
//! | [`plmn`] | PLMN identity | TS 24.008 10.5.1.3, TS 23.003 clause 2 |
//! | [`timer`] | GPRS timer, GPRS timer 2 and 3 | TS 24.008 10.5.7.3 to 10.5.7.4a |
//! | [`tai`] | tracking area identities, TAI and service area lists | TS 24.501 9.11.3.8, 9.11.3.9, 9.11.3.49 |
//! | [`info`] | PLMN list, network name, time zones, emergency numbers | TS 24.008 10.5.1.13, 10.5.3 |
//! | [`apn`] | access point name / data network name labels | TS 23.003 clause 9 |
//! | [`pco`] | (extended) protocol configuration options | TS 24.008 10.5.6.3, 10.5.6.3A |
//! | [`tft`] | traffic flow template | TS 24.008 10.5.6.12 |
#![forbid(unsafe_code)]

pub mod apn;
pub mod bitrate;
mod bits;
pub mod ciphering;
pub mod info;
mod macros;
pub mod pco;
pub mod plmn;
pub mod records;
pub mod small;
pub mod structured;
pub mod tai;
pub mod tft;
pub mod timer;
pub mod traffic;

pub use apn::Apn;
pub use bits::{Bit, bit_is_set, set_bit};
pub use pco::{Pco, PcoToNetwork, PcoToUe};
pub use plmn::PlmnId;
pub use tft::Tft;
pub use timer::{GprsTimer, GprsTimer2, GprsTimer3};
