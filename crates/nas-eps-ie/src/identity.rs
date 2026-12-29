//! Identities: EPS mobile identity (clause 9.9.3.12), mobile identity (TS 24.008 clause 10.5.1.4), location area identification
//! and identity requests.

use std::fmt;

use nas_common::PlmnId;
use nas_wire::{Error, IeValue, Reader, Writer, bcd};

use crate::macros::value;

const BAD: Error = Error::Invalid {
    what: "mobile identity",
};

/// Globally unique temporary identity of EPS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Guti {
    pub plmn: PlmnId,
    pub mme_group_id: u16,
    pub mme_code: u8,
    pub m_tmsi: u32,
}

/// EPS mobile identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum EpsMobileIdentity {
    Imsi(String),
    Guti(Guti),
    Imei(String),
}

/// Digits behind a type octet: bits 1 to 3 the type, bit 4 set for an odd number of digits, the first digit in bits 5 to 8.
fn read_digits(value: &[u8]) -> Result<String, Error> {
    let first = value[0];
    let mut digits = String::from(bcd::digit(first >> 4)?);
    digits.push_str(&bcd::decode(&value[1..])?);
    if digits.len() % 2 != usize::from(first >> 3 & 1) {
        return Err(Error::Invalid {
            what: "odd/even indication",
        });
    }
    Ok(digits)
}

fn write_digits(w: &mut Writer, kind: u8, digits: &str) -> Result<(), Error> {
    let mut chars = digits.chars();
    let first = chars.next().and_then(|c| c.to_digit(10)).ok_or(BAD)? as u8;
    w.u8(first << 4 | u8::from(digits.len() % 2 == 1) << 3 | kind);
    let rest = chars.as_str();
    w.bytes(&bcd::encode(rest)?);
    Ok(())
}

impl IeValue for EpsMobileIdentity {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let first = *value.first().ok_or(Error::Length {
            what: "EPS mobile identity",
            length: 0,
        })?;
        match first & 0x07 {
            1 => read_digits(value).map(Self::Imsi),
            3 => read_digits(value).map(Self::Imei),
            6 => {
                let mut r = Reader::new(&value[1..]);
                let guti = Guti {
                    plmn: PlmnId::read(&mut r)?,
                    mme_group_id: r.u16()?,
                    mme_code: r.u8()?,
                    m_tmsi: r.u32()?,
                };
                if r.is_empty() {
                    Ok(Self::Guti(guti))
                } else {
                    Err(BAD)
                }
            }
            _ => Err(BAD),
        }
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        match self {
            Self::Imsi(d) => write_digits(w, 1, d),
            Self::Imei(d) => write_digits(w, 3, d),
            Self::Guti(g) => {
                w.u8(0xF6);
                g.plmn.write(w);
                w.u16(g.mme_group_id);
                w.u8(g.mme_code);
                w.u32(g.m_tmsi);
                Ok(())
            }
        }
    }

    fn sample(len: usize) -> Self {
        if len >= 11 {
            Self::Guti(Guti {
                plmn: PlmnId::sample(3),
                mme_group_id: 1,
                mme_code: 1,
                m_tmsi: 1,
            })
        } else {
            Self::Imsi("0".repeat((len * 2).saturating_sub(1).max(1)))
        }
    }
}

impl fmt::Display for EpsMobileIdentity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Imsi(d) => write!(f, "IMSI {d}"),
            Self::Imei(d) => write!(f, "IMEI {d}"),
            Self::Guti(g) => write!(
                f,
                "GUTI {}/{:04x}/{:02x}/{:08x}",
                g.plmn, g.mme_group_id, g.mme_code, g.m_tmsi
            ),
        }
    }
}

/// Mobile identity of TS 24.008 (non-EPS identities in EPS messages).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MobileIdentity {
    NoIdentity,
    Imsi(String),
    Imei(String),
    Imeisv(String),
    Tmsi(u32),
    /// The TMGI and MBS session identity, kept as octets.
    Tmgi(Vec<u8>),
}

impl IeValue for MobileIdentity {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let first = *value.first().ok_or(Error::Length {
            what: "mobile identity",
            length: 0,
        })?;
        match first & 0x07 {
            0 => Ok(Self::NoIdentity),
            1 => read_digits(value).map(Self::Imsi),
            2 => read_digits(value).map(Self::Imei),
            3 => read_digits(value).map(Self::Imeisv),
            4 => {
                let tmsi = value.get(1..).and_then(|v| v.try_into().ok()).ok_or(BAD)?;
                Ok(Self::Tmsi(u32::from_be_bytes(tmsi)))
            }
            5 => Ok(Self::Tmgi(value.to_vec())),
            _ => Err(BAD),
        }
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        match self {
            // "no identity" is sent as three octets of filler and type (clause 10.5.1.4)
            Self::NoIdentity => w.bytes(&[0, 0, 0]),
            Self::Imsi(d) => write_digits(w, 1, d)?,
            Self::Imei(d) => write_digits(w, 2, d)?,
            Self::Imeisv(d) => write_digits(w, 3, d)?,
            Self::Tmsi(t) => {
                w.u8(0xF4);
                w.u32(*t);
            }
            Self::Tmgi(v) => w.bytes(v),
        }
        Ok(())
    }

    fn sample(len: usize) -> Self {
        if len == 5 {
            Self::Tmsi(1)
        } else {
            Self::Imsi("0".repeat((len * 2).saturating_sub(1).max(1)))
        }
    }
}

/// Location area identification (TS 24.008 clause 10.5.1.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LocationAreaIdentification {
    pub plmn: PlmnId,
    pub lac: u16,
}

impl IeValue for LocationAreaIdentification {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let lai = Self {
            plmn: PlmnId::read(&mut r)?,
            lac: r.u16()?,
        };
        if r.is_empty() {
            Ok(lai)
        } else {
            Err(Error::Length {
                what: "location area identification",
                length: value.len(),
            })
        }
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.plmn.write(w);
        w.u16(self.lac);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            plmn: PlmnId::sample(3),
            lac: 1,
        }
    }
}

value!(
    /// Identity type 2 (TS 24.008 clause 10.5.5.9): 1 IMSI, 2 IMEI, 3 IMEISV, 4 TMSI.
    IdentityType2,
    "identity type 2",
    0x07
);
value!(
    /// IMEISV request (TS 24.008 clause 10.5.5.10): 1 requested.
    ImeisvRequest,
    "IMEISV request",
    0x07
);
value!(
    /// TMSI status (TS 24.008 clause 10.5.5.4): 1 a valid TMSI is available.
    TmsiStatus,
    "TMSI status",
    0x01
);
value!(
    /// GUTI type (clause 9.9.3.45): 0 native, 1 mapped.
    GutiType,
    "GUTI type",
    0x01
);
