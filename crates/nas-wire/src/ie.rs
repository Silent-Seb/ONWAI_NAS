//! Information elements (TS 24.007 clause 11.2.1.1) and the trait their codecs implement.

use crate::{Error, Reader, Writer};

/// The protocol family, which decides how an unknown IEI is skipped (TS 24.007 clause 11.2.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// EMM and ESM.
    Eps,
    /// 5GMM, 5GSM and UE policy delivery.
    FiveGs,
}

/// How an information element is laid out (TS 24.007 clause 11.2.1.1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Format {
    /// Value only.
    V,
    /// One-octet length and value.
    Lv,
    /// Two-octet length and value.
    LvE,
    /// IEI in bits 5 to 8, value in bits 1 to 4 (type 1).
    Tv1,
    /// IEI only (type 2).
    T,
    /// IEI and a value of fixed length (type 3).
    Tv,
    /// IEI, one-octet length, value (type 4).
    Tlv,
    /// IEI, two-octet length, value (type 6).
    TlvE,
}

impl Family {
    /// The format a receiver assumes for an IE whose IEI it does not know (clause 11.2.4).
    pub fn unknown_format(self, iei: u8) -> Format {
        if iei & 0x80 != 0 {
            // type 1 or type 2: one octet either way; kept as that octet
            return Format::T;
        }
        let extended = match self {
            Self::Eps => iei & 0x78 == 0x78,
            Self::FiveGs => iei & 0x70 == 0x70,
        };
        if extended { Format::TlvE } else { Format::Tlv }
    }

    /// True if an unknown or out of sequence IE with this IEI makes the message erroneous (clause 11.2.4,
    /// "comprehension required"): type 4 with bits 5 to 8 zero, type 6 with bit 8 zero and bits 2 to 7 one.
    pub fn comprehension_required(iei: u8) -> bool {
        iei & 0xF0 == 0 || iei & 0xFE == 0x7E
    }
}

/// An information element that is not interpreted. Re-encoding gives the octets it was read from.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RawIe {
    /// The IEI octet; for a one-octet IE (type 1 or 2) the whole octet.
    pub iei: u8,
    pub format: Format,
    /// The value part; empty for a one-octet IE.
    pub value: Vec<u8>,
}

impl RawIe {
    /// Reads one IE with an IEI the message does not define.
    pub fn read_unknown(r: &mut Reader<'_>, family: Family) -> Result<Self, Error> {
        let iei = r.u8()?;
        let format = family.unknown_format(iei);
        let value = match format {
            Format::Tlv => r.lv()?.to_vec(),
            Format::TlvE => r.lv_e()?.to_vec(),
            _ => Vec::new(),
        };
        Ok(Self { iei, format, value })
    }

    pub fn write(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.iei);
        match self.format {
            Format::T if self.value.is_empty() => Ok(()),
            Format::Tv => {
                w.bytes(&self.value);
                Ok(())
            }
            Format::Tlv => w.lv(|w| {
                w.bytes(&self.value);
                Ok(())
            }),
            Format::TlvE => w.lv_e(|w| {
                w.bytes(&self.value);
                Ok(())
            }),
            _ => Err(Error::Invalid {
                what: "format of a tagged IE",
            }),
        }
    }
}

/// A codec for the value part of an information element (without IEI and length).
///
/// For a half-octet IE the value is one octet with the four bits in bits 1 to 4.
pub trait IeValue: Sized {
    fn decode(value: &[u8]) -> Result<Self, Error>;

    fn encode(&self, w: &mut Writer) -> Result<(), Error>;

    /// A valid value of about `len` octets, for tests and tools that need a populated message.
    fn sample(len: usize) -> Self;

    /// The encoded value on its own.
    fn to_value(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        self.encode(&mut w)?;
        Ok(w.into_vec())
    }
}

/// The value of an information element that has no typed codec: the octets as they are.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Octets(pub Vec<u8>);

impl IeValue for Octets {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        Ok(Self(value.to_vec()))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.bytes(&self.0);
        Ok(())
    }

    fn sample(len: usize) -> Self {
        Self(vec![1; len])
    }
}
