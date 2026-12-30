//! Structured elements that EPS and 5GS NAS share.

use nas_wire::{Error, IeValue, Reader, Writer};

use crate::bits_ie;

/// The digits of a BCD number: bits 4 to 1 first, an odd count closed by 1111. 10 to 14 are `*`, `#`, `a`, `b`, `c`.
const BCD: &[u8; 15] = b"0123456789*#abc";

/// Reads the digit octets of a BCD number (TS 24.008 clause 10.5.4.7).
pub fn decode_bcd(octets: &[u8]) -> Result<String, Error> {
    let mut digits = String::new();
    for (i, &octet) in octets.iter().enumerate() {
        for (high, nibble) in [(false, octet & 0x0F), (true, octet >> 4)] {
            if nibble == 0x0F && high && i + 1 == octets.len() {
                continue;
            }
            let c = BCD
                .get(usize::from(nibble))
                .ok_or(Error::Invalid { what: "BCD digit" })?;
            digits.push(char::from(*c));
        }
    }
    Ok(digits)
}

/// Writes the digit octets of a BCD number.
pub fn encode_bcd(digits: &str, w: &mut Writer) -> Result<(), Error> {
    let nibbles: Vec<u8> = digits
        .bytes()
        .map(|d| {
            BCD.iter()
                .position(|&c| c == d)
                .map(|p| p as u8)
                .ok_or(Error::Invalid { what: "BCD digit" })
        })
        .collect::<Result<_, _>>()?;
    for pair in nibbles.chunks(2) {
        w.u8(pair.get(1).copied().unwrap_or(0x0F) << 4 | pair[0]);
    }
    Ok(())
}

/// CLI (TS 24.301 clause 9.9.3.38): coded as the Calling party BCD number of TS 24.008 clause 10.5.4.9.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct CallingPartyNumber {
    /// Type of number, 3 bits (1 international).
    pub type_of_number: u8,
    /// Numbering plan identification, 4 bits (1 ISDN/telephony).
    pub numbering_plan: u8,
    /// Octet 3a without its extension bit: presentation indicator (bits 7, 6) and screening indicator (bits 2, 1).
    pub presentation_and_screening: Option<u8>,
    pub digits: String,
}

impl IeValue for CallingPartyNumber {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let first = r.u8()?;
        let presentation_and_screening = if first & 0x80 == 0 {
            let second = r.u8()?;
            if second & 0x80 == 0 {
                return Err(Error::Invalid { what: "CLI" });
            }
            Some(second & 0x7F)
        } else {
            None
        };
        Ok(Self {
            type_of_number: first >> 4 & 0x07,
            numbering_plan: first & 0x0F,
            presentation_and_screening,
            digits: decode_bcd(r.rest())?,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.type_of_number > 7
            || self.numbering_plan > 15
            || self.presentation_and_screening.is_some_and(|o| o > 0x7F)
        {
            return Err(Error::Invalid { what: "CLI" });
        }
        let extension = u8::from(self.presentation_and_screening.is_none()) << 7;
        w.u8(extension | self.type_of_number << 4 | self.numbering_plan);
        if let Some(o) = self.presentation_and_screening {
            w.u8(0x80 | o);
        }
        encode_bcd(&self.digits, w)
    }

    fn sample(_: usize) -> Self {
        Self {
            type_of_number: 1,
            numbering_plan: 1,
            presentation_and_screening: None,
            digits: "4912".into(),
        }
    }
}

/// MO-SMS2ERC configuration (TS 24.301 clause 9.9.3.78): the number to which SMS to an emergency response centre is sent.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct EmergencySmsNumber {
    /// International E.164 number.
    pub digits: String,
}

impl IeValue for EmergencySmsNumber {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let length = usize::from(r.u8()? >> 4);
        let number = r.bytes(length)?;
        if !r.rest().is_empty() {
            return Err(Error::Invalid {
                what: "MO-SMS2ERC configuration",
            });
        }
        Ok(Self {
            digits: decode_bcd(number)?,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        let octets = self.digits.len().div_ceil(2);
        if octets > 15 {
            return Err(Error::TooLong {
                length: octets,
                maximum: 15,
            });
        }
        w.u8((octets as u8) << 4);
        encode_bcd(&self.digits, w)
    }

    fn sample(_: usize) -> Self {
        Self {
            digits: "112".into(),
        }
    }
}

/// The codecs of one radio access technology.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct CodecSet {
    /// System identification (TS 26.103).
    pub system: u8,
    pub bitmap: Vec<u8>,
}

/// Supported codec list (TS 24.008 clause 10.5.4.32).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SupportedCodecList(pub Vec<CodecSet>);

impl IeValue for SupportedCodecList {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut sets = Vec::new();
        while !r.is_empty() {
            let system = r.u8()?;
            let length = usize::from(r.u8()?);
            sets.push(CodecSet {
                system,
                bitmap: r.bytes(length)?.to_vec(),
            });
        }
        Ok(Self(sets))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for set in &self.0 {
            let length = u8::try_from(set.bitmap.len()).map_err(|_| Error::TooLong {
                length: set.bitmap.len(),
                maximum: 255,
            })?;
            w.u8(set.system);
            w.u8(length);
            w.bytes(&set.bitmap);
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![CodecSet {
            system: 4,
            bitmap: vec![0x60, 0x04],
        }])
    }
}

bits_ie!(
    /// Access technology utilization control (TS 24.301 clause 9.9.3.3A): the type of control, then the access technologies. A
    /// value of one octet, the type without the technologies, is refused: the receiver ignores such an element.
    AccessTechnologyUtilizationControl, {
        GERAN = (1, 1) => "GERAN",
        UTRAN = (1, 2) => "UTRAN",
        E_UTRAN = (1, 3) => "E-UTRAN",
        NG_RAN = (1, 4) => "NG-RAN",
        SAT_E_UTRAN = (1, 5) => "satellite E-UTRAN",
        SAT_NG_RAN = (1, 6) => "satellite NG-RAN",
    },
    refused_length = 1
);

/// Three octets of an optional field of the unavailability elements.
fn optional_u24(r: &mut Reader<'_>, present: bool) -> Result<Option<u32>, Error> {
    present
        .then(|| {
            let o = r.bytes(3)?;
            Ok(u32::from_be_bytes([0, o[0], o[1], o[2]]))
        })
        .transpose()
}

fn put_optional_u24(w: &mut Writer, value: Option<u32>) -> Result<(), Error> {
    if let Some(v) = value {
        if v > 0x00FF_FFFF {
            return Err(Error::Invalid {
                what: "unavailability time",
            });
        }
        w.u24(v);
    }
    Ok(())
}

/// Unavailability information (TS 24.301 clause 9.9.3.69, TS 24.501 clause 9.11.2.20).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct UnavailabilityInformation {
    /// 0 UE reasons, 1 discontinuous coverage.
    pub unavailability_type: u8,
    /// Seconds.
    pub period_duration: Option<u32>,
    pub start: Option<u32>,
}

impl IeValue for UnavailabilityInformation {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let first = r.u8()?;
        let out = Self {
            unavailability_type: first & 0x07,
            period_duration: optional_u24(&mut r, first & 0x08 != 0)?,
            start: optional_u24(&mut r, first & 0x10 != 0)?,
        };
        if !r.is_empty() {
            return Err(Error::Length {
                what: "unavailability information",
                length: value.len(),
            });
        }
        Ok(out)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.unavailability_type > 7 {
            return Err(Error::Invalid {
                what: "unavailability type",
            });
        }
        w.u8(u8::from(self.start.is_some()) << 4
            | u8::from(self.period_duration.is_some()) << 3
            | self.unavailability_type);
        put_optional_u24(w, self.period_duration)?;
        put_optional_u24(w, self.start)
    }

    fn sample(_: usize) -> Self {
        Self {
            unavailability_type: 1,
            period_duration: Some(3600),
            start: None,
        }
    }
}

/// Unavailability configuration (TS 24.301 clause 9.9.3.70, TS 24.501 clause 9.11.2.21).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct UnavailabilityConfiguration {
    /// Bit 1 of octet 3: clear if the UE has to report the end of the unavailability period.
    pub end_report_not_needed: bool,
    /// Seconds.
    pub period_duration: Option<u32>,
    pub start: Option<u32>,
}

impl IeValue for UnavailabilityConfiguration {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let first = r.u8()?;
        let out = Self {
            end_report_not_needed: first & 0x01 != 0,
            period_duration: optional_u24(&mut r, first & 0x02 != 0)?,
            start: optional_u24(&mut r, first & 0x04 != 0)?,
        };
        if !r.is_empty() {
            return Err(Error::Length {
                what: "unavailability configuration",
                length: value.len(),
            });
        }
        Ok(out)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(u8::from(self.start.is_some()) << 2
            | u8::from(self.period_duration.is_some()) << 1
            | u8::from(self.end_report_not_needed));
        put_optional_u24(w, self.period_duration)?;
        put_optional_u24(w, self.start)
    }

    fn sample(_: usize) -> Self {
        Self {
            end_report_not_needed: true,
            period_duration: None,
            start: Some(10),
        }
    }
}

/// (IP) header compression configuration (TS 24.301 clause 9.9.4.22, TS 24.501 clause 9.11.4.24).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct HeaderCompressionConfiguration {
    /// ROHC profiles 0x0002, 0x0003, 0x0004, 0x0006, 0x0102, 0x0103 and 0x0104 in bits 1 to 7.
    pub profiles: u8,
    pub max_cid: u16,
    /// Type and contents of the additional context setup parameters.
    pub additional: Option<(u8, Vec<u8>)>,
}

impl IeValue for HeaderCompressionConfiguration {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let profiles = r.u8()? & 0x7F;
        let max_cid = r.u16()?;
        let additional = if r.is_empty() {
            None
        } else {
            Some((r.u8()?, r.rest().to_vec()))
        };
        Ok(Self {
            profiles,
            max_cid,
            additional,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.profiles > 0x7F {
            return Err(Error::Invalid {
                what: "ROHC profiles",
            });
        }
        w.u8(self.profiles);
        w.u16(self.max_cid);
        if let Some((kind, contents)) = &self.additional {
            w.u8(*kind);
            w.bytes(contents);
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            profiles: 0x03,
            max_cid: 15,
            additional: None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check<T: IeValue + PartialEq + std::fmt::Debug>(octets: &[u8], want: T) {
        assert_eq!(T::decode(octets).unwrap(), want);
        let mut w = Writer::new();
        want.encode(&mut w).unwrap();
        assert_eq!(w.into_vec(), octets);
    }

    #[test]
    fn numbers() {
        // international ISDN number with octet 3a: presentation restricted, network provided
        check(
            &[0x11, 0xA3, 0x21, 0xF3],
            CallingPartyNumber {
                type_of_number: 1,
                numbering_plan: 1,
                presentation_and_screening: Some(0x23),
                digits: "123".into(),
            },
        );
        check(
            &[0x20, 0x11, 0xF2],
            EmergencySmsNumber {
                digits: "112".into(),
            },
        );
        assert!(CallingPartyNumber::decode(&[0x11]).is_err());
    }

    #[test]
    fn codecs_unavailability_and_compression() {
        check(
            &[0x04, 0x02, 0x60, 0x04],
            SupportedCodecList(vec![CodecSet {
                system: 4,
                bitmap: vec![0x60, 0x04],
            }]),
        );
        check(
            &[0x19, 0, 0x0E, 0x10, 0, 0, 5],
            UnavailabilityInformation {
                unavailability_type: 1,
                period_duration: Some(3600),
                start: Some(5),
            },
        );
        check(
            &[0x05, 0, 1, 0],
            UnavailabilityConfiguration {
                end_report_not_needed: true,
                period_duration: None,
                start: Some(256),
            },
        );
        check(
            &[0x41, 0x00, 0x0F, 0x01, 0xAA],
            HeaderCompressionConfiguration {
                profiles: 0x41,
                max_cid: 15,
                additional: Some((1, vec![0xAA])),
            },
        );
        assert!(UnavailabilityInformation::decode(&[0x08]).is_err());
    }

    #[test]
    fn access_technology_utilization_control() {
        // figure 9.9.3.3A.1: current PLMN, NG-RAN restricted
        let c = AccessTechnologyUtilizationControl::decode(&[0x00, 0x08]).unwrap();
        assert!(c.has(AccessTechnologyUtilizationControl::NG_RAN));
        // octet 3 without octet 4 is ignored by the receiver
        assert!(AccessTechnologyUtilizationControl::decode(&[0x00]).is_err());
    }
}
