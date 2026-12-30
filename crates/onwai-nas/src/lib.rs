//! Decoding of 4G (EPS) and 5G NAS messages from their octets, whichever they are.
//!
//! [`decode`] tells the two generations and the security protected forms apart; [`receive`] applies the receive rules of clause 7
//! of TS 24.501 or TS 24.301; [`nested`] opens the messages carried inside a message. With the `security` feature, `Session`
//! protects and unprotects with the algorithms of `sec-nas`.
#![forbid(unsafe_code)]

mod nested;
#[cfg(feature = "lpp")]
mod positioning;
#[cfg(feature = "security")]
mod security;

use std::fmt;

pub use nas_5gs;
pub use nas_5gs_ie;
pub use nas_common;
pub use nas_eps;
pub use nas_eps_ie;
pub use nas_wire::IeValue;
pub use nas_wire::message::{Direction, Finding};
pub use nested::{Nested, nested};
/// The LPP and SLPP library the positioning containers are decoded with.
#[cfg(feature = "lpp")]
pub use onwai_lpp_slpp as lpp_slpp;
#[cfg(feature = "lpp")]
pub use positioning::{Positioning, PositioningMessage, positioning};
#[cfg(feature = "security")]
pub use sec_nas;
#[cfg(feature = "security")]
pub use security::{Opened, Session, SessionError};

use nas_wire::header::{EPD_5GMM, EPD_5GSM, PD_EMM, PD_ESM};

/// Which NAS a message belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Generation {
    /// EPS NAS, TS 24.301.
    Eps,
    /// 5GS NAS, TS 24.501.
    FiveGs,
}

/// The security header type of EPS that means "SERVICE REQUEST" (TS 24.301 clause 9.3.1); 13 to 15 are read as it.
const EPS_SERVICE_REQUEST: u8 = 12;

/// A security protected message, taken apart without a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Protected {
    pub generation: Generation,
    /// 1 integrity protected, 2 and ciphered, 3 and 4 the same with a new context, 5 partially ciphered (EPS), 11 EMM TRANSPORT
    /// (EPS).
    pub security_header_type: u8,
    pub mac: [u8; 4],
    pub sequence_number: u8,
    /// The plain message, ciphered or not.
    pub body: Vec<u8>,
}

impl Protected {
    /// True if the body cannot be read without the key. EPS header types 5 and 11 are ciphered in part.
    pub fn is_ciphered(&self) -> bool {
        !matches!(self.security_header_type, 1 | 3)
    }

    /// The message inside one that is only integrity protected. The integrity has not been checked.
    pub fn unverified_plain(&self, direction: Direction) -> Option<Result<Pdu, Error>> {
        (!self.is_ciphered()).then(|| decode(&self.body, direction))
    }
}

/// The SERVICE REQUEST of EPS, which has its own short form (TS 24.301 clause 8.2.25).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceRequestShort {
    pub security_header_type: u8,
    /// Key set identifier, 3 bits.
    pub ksi: u8,
    /// The 5 least significant bits of the NAS COUNT.
    pub sequence_number: u8,
    pub short_mac: [u8; 2],
}

/// A NAS message of either generation.
// a message is large either way; boxing would only move the cost to every match
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pdu {
    /// A plain 5GMM or 5GSM message.
    FiveGs(nas_5gs::Decoded),
    /// A plain EMM or ESM message.
    Eps(nas_eps::Decoded),
    Protected(Protected),
    EpsServiceRequest(ServiceRequestShort),
}

/// Why octets could not be decoded.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    TooShort,
    /// The first octet is no EPS or 5GS NAS discriminator.
    Discriminator(u8),
    /// The octets are the data container of an EPS EMM TRANSPORT message, which is not a NAS message.
    DataContainer,
    FiveGs(nas_5gs::DecodeError),
    Eps(nas_eps::DecodeError),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => f.write_str("message too short"),
            Self::DataContainer => f.write_str("a data container, not a NAS message"),
            Self::Discriminator(d) => write!(f, "0x{d:02x} is not a NAS protocol discriminator"),
            Self::FiveGs(e) => write!(f, "5GS NAS: {e}"),
            Self::Eps(e) => write!(f, "EPS NAS: {e}"),
        }
    }
}

impl std::error::Error for Error {}

fn protected(generation: Generation, security_header_type: u8, rest: &[u8]) -> Result<Pdu, Error> {
    let &[m0, m1, m2, m3, sequence_number, ref body @ ..] = rest else {
        return Err(Error::TooShort);
    };
    Ok(Pdu::Protected(Protected {
        generation,
        security_header_type,
        mac: [m0, m1, m2, m3],
        sequence_number,
        body: body.to_vec(),
    }))
}

/// The outer layer of a message that has a security header, or `None` for a plain one.
fn outer(bytes: &[u8]) -> Result<Option<Pdu>, Error> {
    let &[first, ref rest @ ..] = bytes else {
        return Err(Error::TooShort);
    };
    match (first, first & 0x0F) {
        (EPD_5GSM, _) => Ok(None),
        (EPD_5GMM, _) => {
            let &[second, ref rest @ ..] = rest else {
                return Err(Error::TooShort);
            };
            match second & 0x0F {
                0 => Ok(None),
                t => protected(Generation::FiveGs, t, rest).map(Some),
            }
        }
        (_, PD_EMM) => match first >> 4 {
            0 => Ok(None),
            t if t >= EPS_SERVICE_REQUEST => {
                let &[ksi_sn, a, b] = rest else {
                    return Err(Error::TooShort);
                };
                Ok(Some(Pdu::EpsServiceRequest(ServiceRequestShort {
                    security_header_type: t,
                    ksi: ksi_sn >> 5,
                    sequence_number: ksi_sn & 0x1F,
                    short_mac: [a, b],
                })))
            }
            t => protected(Generation::Eps, t, rest).map(Some),
        },
        (_, PD_ESM) => Ok(None),
        _ => Err(Error::Discriminator(first)),
    }
}

/// Decodes a NAS message sent in `direction`.
pub fn decode(bytes: &[u8], direction: Direction) -> Result<Pdu, Error> {
    if let Some(pdu) = outer(bytes)? {
        return Ok(pdu);
    }
    if matches!(bytes.first(), Some(&(EPD_5GMM | EPD_5GSM))) {
        nas_5gs::decode(bytes, direction)
            .map(Pdu::FiveGs)
            .map_err(Error::FiveGs)
    } else {
        nas_eps::decode(bytes, direction)
            .map(Pdu::Eps)
            .map_err(Error::Eps)
    }
}

/// What a receiver does with a message (clause 7 of TS 24.501 and TS 24.301).
#[allow(clippy::large_enum_variant)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Received {
    FiveGs(nas_5gs::Outcome),
    Eps(nas_eps::Outcome),
    /// Security protected: unprotect it first.
    Protected(Box<Pdu>),
    /// Ignored: too short, or not a NAS message.
    Ignored(Error),
}

/// Applies the receive rules to the octets of a NAS message sent in `direction`.
pub fn receive(bytes: &[u8], direction: Direction) -> Received {
    match outer(bytes) {
        Ok(Some(pdu)) => Received::Protected(Box::new(pdu)),
        Ok(None) if matches!(bytes.first(), Some(&(EPD_5GMM | EPD_5GSM))) => {
            Received::FiveGs(nas_5gs::receive(bytes, direction))
        }
        Ok(None) => Received::Eps(nas_eps::receive(bytes, direction)),
        Err(e) => Received::Ignored(e),
    }
}
