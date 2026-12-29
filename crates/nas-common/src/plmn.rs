//! PLMN identity: three octets of BCD digits (TS 24.008 clause 10.5.1.3, Figure 10.5.3).

use std::fmt;
use std::str::FromStr;

use nas_wire::{Error, IeValue, Reader, Writer, bcd};

/// Mobile country code and mobile network code.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PlmnId {
    mcc: [u8; 3],
    mnc: [u8; 3],
    mnc_len: u8,
}

const BAD: Error = Error::Invalid {
    what: "PLMN identity",
};

impl PlmnId {
    /// From a three-digit MCC and a two- or three-digit MNC.
    pub fn new(mcc: &str, mnc: &str) -> Result<Self, Error> {
        let digits = |s: &str| {
            s.bytes()
                .map(|c| c.is_ascii_digit().then(|| c - b'0').ok_or(BAD))
                .collect::<Result<Vec<_>, _>>()
        };
        let (mcc, mnc) = (digits(mcc)?, digits(mnc)?);
        if mcc.len() != 3 || !(2..=3).contains(&mnc.len()) {
            return Err(BAD);
        }
        Ok(Self {
            mcc: [mcc[0], mcc[1], mcc[2]],
            mnc: [mnc[0], mnc[1], mnc.get(2).copied().unwrap_or(0)],
            mnc_len: if mnc.len() == 3 { 3 } else { 2 },
        })
    }

    pub fn mcc(&self) -> String {
        self.mcc.iter().map(|d| char::from(b'0' + d)).collect()
    }

    pub fn mnc(&self) -> String {
        self.mnc[..usize::from(self.mnc_len)]
            .iter()
            .map(|d| char::from(b'0' + d))
            .collect()
    }

    pub fn from_octets([a, b, c]: [u8; 3]) -> Result<Self, Error> {
        let digit = |n: u8| bcd::digit(n).map(|_| n).map_err(|_| BAD);
        let (mnc3, mnc_len) = match b >> 4 {
            0xF => (0, 2),
            n => (digit(n)?, 3),
        };
        Ok(Self {
            mcc: [digit(a & 0xF)?, digit(a >> 4)?, digit(b & 0xF)?],
            mnc: [digit(c & 0xF)?, digit(c >> 4)?, mnc3],
            mnc_len,
        })
    }

    pub fn to_octets(&self) -> [u8; 3] {
        let mnc3 = if self.mnc_len == 3 { self.mnc[2] } else { 0xF };
        [
            self.mcc[1] << 4 | self.mcc[0],
            mnc3 << 4 | self.mcc[2],
            self.mnc[1] << 4 | self.mnc[0],
        ]
    }

    pub fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Self::from_octets(r.array()?)
    }

    pub fn write(&self, w: &mut Writer) {
        w.bytes(&self.to_octets());
    }
}

impl IeValue for PlmnId {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        Self::from_octets(value.try_into().map_err(|_| Error::Length {
            what: "PLMN identity",
            length: value.len(),
        })?)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.write(w);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            mcc: [0, 0, 1],
            mnc: [0, 1, 0],
            mnc_len: 2,
        }
    }
}

/// `MCC-MNC`, for example `001-01`.
impl fmt::Display for PlmnId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}-{}", self.mcc(), self.mnc())
    }
}

impl FromStr for PlmnId {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let (mcc, mnc) = s.split_once('-').ok_or(BAD)?;
        Self::new(mcc, mnc)
    }
}
