//! Small elements of fixed layout, used by 4G, 5G or both.

use nas_wire::{Error, IeValue, Reader, Writer};

use crate::code_ie;

code_ie!(
    /// Access type (TS 24.501 clause 9.11.2.1A).
    AccessType, "access type", {
        THREE_GPP = 1 => "3GPP access",
        NON_3GPP = 2 => "non-3GPP access",
    }
);

code_ie!(
    /// PDU session pair ID (TS 24.501 clause 9.11.4.32): 0 to 6.
    PduSessionPairId, "PDU session pair ID", { ZERO = 0 => "PDU session pair ID 0" }
);

code_ie!(
    /// Redundancy sequence number (TS 24.501 clause 9.11.4.33).
    Rsn, "RSN", { V1 = 0 => "v1", V2 = 1 => "v2" }
);

code_ie!(
    /// NB-S1 DRX parameter (TS 24.301 clause 9.9.3.63): the DRX cycle T.
    NbS1DrxParameter, "NB-S1 DRX parameter", {
        CELL_SPECIFIC = 0 => "use cell specific DRX value",
        T32 = 1 => "T = 32",
        T64 = 2 => "T = 64",
        T128 = 3 => "T = 128",
        T256 = 4 => "T = 256",
        T512 = 5 => "T = 512",
        T1024 = 6 => "T = 1024",
    }
);

code_ie!(
    /// UE request type (TS 24.301 clause 9.9.3.65).
    UeRequestType, "UE request type", {
        CONNECTION_RELEASE = 1 => "NAS signalling connection release",
        REJECTION_OF_PAGING = 2 => "rejection of paging",
    }
);

/// A value of fixed size in network byte order.
macro_rules! number_ie {
    ($(#[$doc:meta])* $name:ident, $what:literal, $int:ty) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub $int);

        impl IeValue for $name {
            fn decode(value: &[u8]) -> Result<Self, Error> {
                let octets = value.try_into().map_err(|_| Error::Length { what: $what, length: value.len() })?;
                Ok(Self(<$int>::from_be_bytes(octets)))
            }

            fn encode(&self, w: &mut Writer) -> Result<(), Error> {
                w.bytes(&self.0.to_be_bytes());
                Ok(())
            }

            fn sample(_: usize) -> Self {
                Self(10)
            }
        }
    };
}

number_ie!(
    /// HashMME (TS 24.301 clause 9.9.3.50).
    HashMme,
    "HashMME",
    u64
);
number_ie!(
    /// IMSI offset (TS 24.301 clause 9.9.3.64).
    ImsiOffset,
    "IMSI offset",
    u16
);
number_ie!(
    /// Serving PLMN rate control (TS 24.301 clause 9.9.4.28): uplink messages per 6 minutes, 0xFFFF for no limit.
    ServingPlmnRateControl,
    "serving PLMN rate control",
    u16
);
number_ie!(
    /// UE-DS-TT residence time (TS 24.501 clause 9.11.4.26), as the correctionField of IEEE 1588.
    UeDsTtResidenceTime,
    "UE-DS-TT residence time",
    u64
);

/// DS-TT Ethernet port MAC address (TS 24.501 clause 9.11.4.25).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DsTtMacAddress(pub [u8; 6]);

impl IeValue for DsTtMacAddress {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let octets = value.try_into().map_err(|_| Error::Length {
            what: "DS-TT MAC address",
            length: value.len(),
        })?;
        Ok(Self(octets))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.bytes(&self.0);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self([2, 0, 0, 0, 0, 1])
    }
}

/// UE radio capability ID (TS 24.501 clause 9.11.3.68, TS 24.301 clause 9.9.3.60): hexadecimal digits, the first in bits 1
/// to 4.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UeRadioCapabilityId(pub Vec<u8>);

impl IeValue for UeRadioCapabilityId {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut digits = Vec::new();
        while !r.is_empty() {
            let octet = r.u8()?;
            digits.push(octet & 0x0F);
            // 1111 fills the last octet of an odd number of digits
            if !r.is_empty() || octet >> 4 != 0x0F {
                digits.push(octet >> 4);
            }
        }
        if digits.is_empty() {
            return Err(Error::Length {
                what: "UE radio capability ID",
                length: 0,
            });
        }
        Ok(Self(digits))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        let bad = Error::Invalid {
            what: "UE radio capability ID",
        };
        let fill_last = self.0.len().is_multiple_of(2) && self.0.last() == Some(&0x0F);
        if self.0.iter().any(|d| *d > 0x0F) || fill_last {
            return Err(bad);
        }
        for pair in self.0.chunks(2) {
            w.u8(pair[0] | pair.get(1).copied().unwrap_or(0x0F) << 4);
        }
        Ok(())
    }

    fn sample(len: usize) -> Self {
        Self(vec![1; len.max(1) * 2])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn radio_capability_id_digits() {
        // three digits: the first two in octet 3, then 3 and the filler
        let v = UeRadioCapabilityId::decode(&[0x21, 0xF3]).unwrap();
        assert_eq!(v.0, [1, 2, 3]);
        assert_eq!(v.to_value().unwrap(), [0x21, 0xF3]);
    }
}
