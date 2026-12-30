//! NID, ECN marking for L4S, AUN3 device security key and feature authorization indication.

use nas_common::bits_ie;
use nas_wire::{Error, IeValue, Reader, Writer};

/// NID (TS 24.502 clause 9.2.7): assignment mode and ten hexadecimal digits.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Nid {
    pub assignment_mode: u8,
    /// Digits 1 to 10, each 0 to 15.
    pub digits: [u8; 10],
}

impl IeValue for Nid {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let octets: [u8; 6] = value.try_into().map_err(|_| Error::Length {
            what: "NID",
            length: value.len(),
        })?;
        // the mode, then the digits, one per half octet from bits 4 to 1 upwards
        let mut nibbles = octets.iter().flat_map(|&o| [o & 0x0F, o >> 4]);
        let assignment_mode = nibbles.next().unwrap_or(0);
        let mut digits = [0; 10];
        for (digit, nibble) in digits.iter_mut().zip(nibbles) {
            *digit = nibble;
        }
        Ok(Self {
            assignment_mode,
            digits,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.assignment_mode > 15 || self.digits.iter().any(|&d| d > 15) {
            return Err(Error::Invalid { what: "NID" });
        }
        let mut nibbles = [0u8; 12];
        nibbles[0] = self.assignment_mode;
        nibbles[1..11].copy_from_slice(&self.digits);
        for pair in nibbles.chunks(2) {
            w.u8(pair[1] << 4 | pair[0]);
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            assignment_mode: 1,
            digits: [1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        }
    }
}

/// ECN marking for L4S indication (TS 24.501 clause 9.11.4.40): the QoS rule identifiers to mark.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct EcnMarkingRules(pub Vec<u8>);

impl IeValue for EcnMarkingRules {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        Ok(Self(value.to_vec()))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.bytes(&self.0);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![1, 2])
    }
}

/// AUN3 device security key (TS 24.501 clause 9.11.3.107). `Debug` does not show the key.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct Aun3DeviceSecurityKey {
    /// 0 master session key, 1 KWAGF key.
    pub key_type: u8,
    pub key: Vec<u8>,
}

impl std::fmt::Debug for Aun3DeviceSecurityKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Aun3DeviceSecurityKey")
            .field("key_type", &self.key_type)
            .field("key_length", &self.key.len())
            .finish_non_exhaustive()
    }
}

impl IeValue for Aun3DeviceSecurityKey {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let key_type = r.u8()? & 0x03;
        let length = usize::from(r.u8()?);
        let key = r.bytes(length)?.to_vec();
        if !r.is_empty() {
            return Err(Error::Length {
                what: "AUN3 device security key",
                length: value.len(),
            });
        }
        Ok(Self { key_type, key })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        let length = u8::try_from(self.key.len()).map_err(|_| Error::TooLong {
            length: self.key.len(),
            maximum: 255,
        })?;
        if self.key_type > 3 {
            return Err(Error::Invalid {
                what: "AUN3 device security key type",
            });
        }
        w.u8(self.key_type);
        w.u8(length);
        w.bytes(&self.key);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            key_type: 1,
            key: vec![7; 32],
        }
    }
}

bits_ie!(
    /// Feature authorization indication (TS 24.501 clause 9.11.3.105).
    FeatureAuthorizationIndication, {
        HIGH_PRIORITY_ACCESS_EXEMPT = (0, 3) => "exempt from service area restrictions for high priority access",
    }
);

impl FeatureAuthorizationIndication {
    /// MBSR authorization: 1 not authorized (may operate as a UE), 2 authorized, 0 no information.
    pub fn mbsr(&self) -> u8 {
        self.0.first().map_or(0, |o| o & 0x03)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extra_elements() {
        // figure 9.2.7-2: mode 1, digits 1 to 10 (digit 10 in bits 4 to 1 of octet 8)
        let octets = [0x11, 0x32, 0x54, 0x76, 0x98, 0x0A];
        let nid = Nid::decode(&octets).unwrap();
        assert_eq!(nid, Nid::sample(0));
        let mut w = Writer::new();
        nid.encode(&mut w).unwrap();
        assert_eq!(w.into_vec(), octets);
        let key = Aun3DeviceSecurityKey::decode(&[1, 2, 0xAB, 0xCD]).unwrap();
        assert_eq!((key.key_type, key.key.as_slice()), (1, &[0xAB, 0xCD][..]));
        assert!(!format!("{key:?}").contains("171"));
        assert!(Aun3DeviceSecurityKey::decode(&[1, 3, 0]).is_err());
        assert_eq!(FeatureAuthorizationIndication(vec![0x06]).mbsr(), 2);
    }
}
