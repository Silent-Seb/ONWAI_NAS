//! Small elements of fixed layout, used by 4G, 5G or both.

use nas_wire::{Error, IeValue, Reader, Writer};

use crate::{bits_ie, code_ie};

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

code_ie!(
    /// Generic message container type (TS 24.301 clause 9.9.3.42).
    GenericMessageContainerType, "generic message container type", {
        LPP = 1 => "LTE Positioning Protocol message container",
        LOCATION_SERVICES = 2 => "location services message container",
    }
);

code_ie!(
    /// LCS indicator (TS 24.301 clause 9.9.3.40).
    LcsIndicator, "LCS indicator", { MT_LR = 1 => "MT-LR" }
);

bits_ie!(
    /// Additional information requested (TS 24.501 clause 9.11.3.12A, TS 24.301 clause 9.9.3.55).
    AdditionalInformationRequested, {
        CIPHER_KEY = (0, 1) => "ciphering keys for ciphered broadcast assistance data requested",
    }
);

bits_ie!(
    /// Extended 5GMM cause (TS 24.501 clause 9.11.3.109).
    Extended5gmmCause, {
        SATELLITE_NG_RAN_NOT_ALLOWED = (0, 1) => "satellite NG-RAN not allowed in PLMN",
    }
);

/// Paging restriction (TS 24.501 clause 9.11.3.77, TS 24.301 clause 9.9.3.66): the type and, for two of the types, a bitmap of
/// PDU sessions or bearer contexts.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PagingRestriction(pub Vec<u8>);

impl PagingRestriction {
    /// 1 all paging, 2 all except voice, 3 all except the listed sessions, 4 all except voice and the listed sessions.
    pub fn kind(&self) -> u8 {
        self.0.first().map_or(0, |v| v & 0x0F)
    }

    /// The bit of identity `n` (0 to 15) in the bitmap.
    pub fn identity(&self, n: u8) -> bool {
        self.0
            .get(1 + usize::from(n / 8))
            .is_some_and(|v| v >> (n % 8) & 1 != 0)
    }
}

impl IeValue for PagingRestriction {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        if value.is_empty() {
            return Err(Error::Length {
                what: "paging restriction",
                length: 0,
            });
        }
        Ok(Self(value.to_vec()))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.bytes(&self.0);
        Ok(())
    }

    fn sample(len: usize) -> Self {
        Self(vec![1; len.max(1)])
    }
}

bits_ie!(
    /// Mobile station classmark 2 (TS 24.008 clause 10.5.1.6, figure 10.5.6): three octets, used by EPS and 5GS NAS.
    MobileStationClassmark2, {
        ES_IND = (0, 5) => "controlled early classmark sending",
        A5_1_NOT_AVAILABLE = (0, 4) => "A5/1 not available",
        PS_CAPABILITY = (1, 7) => "pseudo-synchronization",
        SM_CAPABILITY = (1, 4) => "mobile terminated point to point SMS",
        VBS = (1, 3) => "VBS notification reception",
        VGCS = (1, 2) => "VGCS notification reception",
        FC = (1, 1) => "frequency capability",
        CM3 = (2, 8) => "options in classmark 3",
        LCS_VA = (2, 6) => "location request notification",
        UCS2 = (2, 5) => "no preference for the default alphabet over UCS2",
        SOLSA = (2, 4) => "SoLSA",
        CMSP = (2, 3) => "network initiated MO CM connection request",
        A5_3 = (2, 2) => "A5/3",
        A5_2 = (2, 1) => "A5/2",
    }
);

impl MobileStationClassmark2 {
    /// Revision level, bits 7 and 6 of the first octet: 2 is R99 or later.
    pub fn revision_level(&self) -> Option<u8> {
        self.0.first().map(|o| o >> 5 & 0b11)
    }

    /// RF power capability, bits 3 to 1 of the first octet: 0 is class 1, 7 is irrelevant.
    pub fn rf_power_capability(&self) -> Option<u8> {
        self.0.first().map(|o| o & 0b111)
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

#[cfg(test)]
mod classmark_tests {
    use super::*;

    #[test]
    fn mobile_station_classmark_2() {
        // figure 10.5.6: revision R99, ES IND, RF class 4; SS screening 1, SM capability; CM3, LCS VA, A5/3
        let octets = [0x53, 0x18, 0xA2];
        let v = MobileStationClassmark2::decode(&octets).unwrap();
        assert_eq!(
            (v.revision_level(), v.rf_power_capability()),
            (Some(2), Some(3))
        );
        assert!(
            v.has(MobileStationClassmark2::ES_IND)
                && !v.has(MobileStationClassmark2::A5_1_NOT_AVAILABLE)
        );
        assert!(
            v.has(MobileStationClassmark2::SM_CAPABILITY) && v.has(MobileStationClassmark2::CM3)
        );
        assert!(v.has(MobileStationClassmark2::LCS_VA) && v.has(MobileStationClassmark2::A5_3));
        let mut w = Writer::new();
        v.encode(&mut w).unwrap();
        assert_eq!(w.into_vec(), octets);
    }
}
