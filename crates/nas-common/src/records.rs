//! Small elements that are one or a few octets of flags and numbers. Spare bits are ignored on receipt and sent as zero.

use nas_wire::{Error, IeValue, Writer};

/// A field of a record: the bits of `mask` in one octet, right aligned.
trait Field: Copy + Default {
    fn get(octet: u8, mask: u8) -> Self;
    fn put(self, octet: &mut u8, mask: u8, what: &'static str) -> Result<(), Error>;
    fn sample() -> Self;
}

impl Field for bool {
    fn get(octet: u8, mask: u8) -> Self {
        octet & mask != 0
    }

    fn put(self, octet: &mut u8, mask: u8, _: &'static str) -> Result<(), Error> {
        if self {
            *octet |= mask;
        }
        Ok(())
    }

    fn sample() -> Self {
        true
    }
}

impl Field for u8 {
    fn get(octet: u8, mask: u8) -> Self {
        (octet & mask) >> mask.trailing_zeros()
    }

    fn put(self, octet: &mut u8, mask: u8, what: &'static str) -> Result<(), Error> {
        if self > mask >> mask.trailing_zeros() {
            return Err(Error::Invalid { what });
        }
        *octet |= self << mask.trailing_zeros();
        Ok(())
    }

    fn sample() -> Self {
        1
    }
}

/// `record!(Name, "IE name", octets, { field: type = (octet, mask), ... })`.
macro_rules! record {
    ($(#[$doc:meta])* $name:ident, $what:literal, $len:literal, {
        $($(#[$field_doc:meta])* $field:ident: $type:ty = ($octet:literal, $mask:literal)),+ $(,)?
    }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
        pub struct $name {
            $($(#[$field_doc])* pub $field: $type,)+
        }

        impl IeValue for $name {
            fn decode(value: &[u8]) -> Result<Self, Error> {
                let octets: [u8; $len] = value.try_into().map_err(|_| Error::Length { what: $what, length: value.len() })?;
                Ok(Self { $($field: Field::get(octets[$octet], $mask),)+ })
            }

            fn encode(&self, w: &mut Writer) -> Result<(), Error> {
                let mut octets = [0u8; $len];
                $(self.$field.put(&mut octets[$octet], $mask, $what)?;)+
                w.bytes(&octets);
                Ok(())
            }

            fn sample(_: usize) -> Self {
                Self { $($field: <$type as Field>::sample(),)+ }
            }
        }
    };
}

record!(
    /// Non-3GPP path switching information (TS 24.501 clause 9.11.3.102).
    Non3gppPathSwitchingInformation, "non-3GPP path switching information", 1,
    { old_resources_while_switching: bool = (0, 0x01) }
);
record!(
    /// Non-3GPP access path switching indication (TS 24.501 clause 9.11.3.99).
    Non3gppPathSwitchingIndication, "non-3GPP access path switching indication", 1,
    { supported: bool = (0, 0x01) }
);
record!(
    /// AUN3 indication (TS 24.501 clause 9.11.3.104).
    Aun3Indication, "AUN3 indication", 1, { registration_requested: bool = (0, 0x01) }
);
record!(
    /// Payload container information (TS 24.501 clause 9.11.3.106): the container is related to a PRU.
    PayloadContainerInformation, "payload container information", 1, { pru_related: bool = (0, 0x01) }
);
record!(
    /// LP-WUS status (TS 24.501 clause 9.11.3.112).
    LpWusStatus, "LP-WUS status", 1, { disabled: bool = (0, 0x01) }
);
record!(
    /// Non-3GPP NW provided policies (TS 24.008 clause 10.5.5.37).
    Non3gppNwProvidedPolicies, "non-3GPP NW provided policies", 1,
    { emergency_numbers_permitted: bool = (0, 0x01) }
);
record!(
    /// N5GC indication (TS 24.501 clause 9.11.3.72).
    N5gcIndication, "N5GC indication", 1, { registration_requested: bool = (0, 0x01) }
);
record!(
    /// Additional configuration indication (TS 24.501 clause 9.11.3.74).
    AdditionalConfigurationIndication, "additional configuration indication", 1,
    { release_not_required: bool = (0, 0x01) }
);
record!(
    /// RAN timing synchronization (TS 24.501 clause 9.11.3.95).
    RanTimingSynchronization, "RAN timing synchronization", 1, { reconnection_requested: bool = (0, 0x01) }
);
record!(
    /// Additional request result (TS 24.501 clause 9.11.3.81, TS 24.301 clause 9.9.3.67).
    AdditionalRequestResult, "additional request result", 1,
    {
        /// 1 accepted, 2 rejected, 0 no information.
        paging_restriction_decision: u8 = (0, 0x03),
    }
);
record!(
    /// PEIPS, LP-WUSPS and WUS assistance information (TS 24.501 clauses 9.11.3.80, 9.11.3.111; TS 24.301 clause 9.9.3.62).
    PagingAssistanceInformation, "paging assistance information", 1,
    {
        /// What `value` is; 0 and 1 are a paging subgroup ID or a paging probability, depending on the element.
        information_type: u8 = (0, 0xE0),
        value: u8 = (0, 0x1F),
    }
);
record!(
    /// Control plane only indication (TS 24.501 clause 9.11.4.23, TS 24.301 clause 9.9.4.23).
    ControlPlaneOnlyIndication, "control plane only indication", 1, { control_plane_only: bool = (0, 0x01) }
);
record!(
    /// Ethernet header compression configuration (TS 24.501 clause 9.11.4.28).
    EthernetHeaderCompression, "Ethernet header compression configuration", 1,
    {
        /// 0 not used, 1 seven bits, 2 fifteen bits.
        cid_length: u8 = (0, 0x03),
    }
);
record!(
    /// Extended EMM cause (TS 24.301 clause 9.9.3.26A).
    ExtendedEmmCause, "extended EMM cause", 1,
    {
        eutran_not_allowed: bool = (0, 0x01),
        optimization_not_supported: bool = (0, 0x02),
        nb_iot_not_allowed: bool = (0, 0x04),
        satellite_eutran_not_allowed: bool = (0, 0x08),
    }
);
record!(
    /// UE radio capability information update needed (TS 24.301 clause 9.9.3.35).
    RadioCapabilityUpdateNeeded, "UE radio capability information update needed", 1,
    { needed: bool = (0, 0x01) }
);
record!(
    /// Network policy (TS 24.301 clause 9.9.3.52).
    NetworkPolicy, "network policy", 1, { unsecured_redirection_not_allowed: bool = (0, 0x01) }
);
record!(
    /// UE radio capability ID request (TS 24.301 clause 9.9.3.59).
    RadioCapabilityIdRequest, "UE radio capability ID request", 1, { requested: bool = (0, 0x01) }
);
record!(
    /// UE information request (TS 24.301 clause 9.9.3.71).
    UeInformationRequest, "UE information request", 1, { coarse_location_requested: bool = (0, 0x01) }
);
record!(
    /// WLAN offload acceptability (TS 24.008 clause 10.5.6.20).
    WlanOffloadAcceptability, "WLAN offload acceptability", 1,
    { eutran: bool = (0, 0x01), utran: bool = (0, 0x02) }
);
record!(
    /// Connectivity type (TS 24.008 clause 10.5.6.19): 1 is a LIPA PDN connection.
    ConnectivityType, "connectivity type", 1, { value: u8 = (0, 0x0F) }
);
record!(
    /// Device properties (TS 24.008 clause 10.5.7.8).
    DeviceProperties, "device properties", 1, { low_priority: bool = (0, 0x01) }
);
record!(
    /// Ciphering key sequence number (TS 24.008 clause 10.5.1.2): 7 means no key.
    CipheringKeySequenceNumber, "ciphering key sequence number", 1, { key_sequence: u8 = (0, 0x07) }
);
record!(
    /// SS code (TS 24.301 clause 9.9.3.39); the values are those of TS 29.002.
    SsCode, "SS code", 1, { code: u8 = (0, 0xFF) }
);
record!(
    /// Paging identity (TS 24.301 clause 9.9.3.25A).
    PagingIdentity, "paging identity", 1, { tmsi: bool = (0, 0x01) }
);
record!(
    /// ProSe relay transaction identity (TS 24.501 clause 9.11.3.88).
    ProseRelayTransactionIdentity, "ProSe relay transaction identity", 1, { value: u8 = (0, 0xFF) }
);

/// A value of `$len` octets kept as a number.
macro_rules! number {
    ($(#[$doc:meta])* $name:ident, $what:literal, $len:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
        pub struct $name(pub u32);

        impl IeValue for $name {
            fn decode(value: &[u8]) -> Result<Self, Error> {
                if value.len() != $len {
                    return Err(Error::Length { what: $what, length: value.len() });
                }
                Ok(Self(value.iter().fold(0, |n, &o| n << 8 | u32::from(o))))
            }

            fn encode(&self, w: &mut Writer) -> Result<(), Error> {
                if self.0 >> (8 * $len) != 0 {
                    return Err(Error::Invalid { what: $what });
                }
                w.bytes(&self.0.to_be_bytes()[4 - $len..]);
                Ok(())
            }

            fn sample(_: usize) -> Self {
                Self(10)
            }
        }
    };
}

number!(
    /// DCN-ID (TS 24.008 clause 10.5.5.35).
    DcnId,
    "DCN-ID",
    2
);
number!(
    /// P-TMSI signature (TS 24.008 clause 10.5.5.8).
    PTmsiSignature,
    "P-TMSI signature",
    3
);

/// Network resource identifier container (TS 24.008 clause 10.5.5.31): the 10 bits of the NRI.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct NetworkResourceIdentifier(pub u16);

impl IeValue for NetworkResourceIdentifier {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let [high, low] = *value else {
            return Err(Error::Length {
                what: "network resource identifier",
                length: value.len(),
            });
        };
        Ok(Self(u16::from_be_bytes([high, low]) >> 6))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.0 > 0x3FF {
            return Err(Error::Invalid {
                what: "network resource identifier",
            });
        }
        w.u16(self.0 << 6);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(10)
    }
}

/// Header compression configuration status (TS 24.301 clause 9.9.4.27): bit `x` set means the configuration of EPS bearer `x` is not
/// used. Bearer 0 is spare.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct HeaderCompressionStatus(pub u16);

impl HeaderCompressionStatus {
    pub fn not_used(&self, ebi: u8) -> bool {
        (1..16).contains(&ebi) && self.0 & 1 << ebi != 0
    }
}

impl IeValue for HeaderCompressionStatus {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let [first, second] = *value else {
            return Err(Error::Length {
                what: "header compression configuration status",
                length: value.len(),
            });
        };
        // octet 3 holds bearers 0 to 7, octet 4 bearers 8 to 15
        Ok(Self(u16::from_le_bytes([first, second]) & !1))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.bytes(&(self.0 & !1).to_le_bytes());
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(1 << 5)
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
    fn flags_and_numbers() {
        check(
            &[1],
            Non3gppPathSwitchingInformation {
                old_resources_while_switching: true,
            },
        );
        check(&[1], Non3gppPathSwitchingIndication { supported: true });
        check(
            &[1],
            Aun3Indication {
                registration_requested: true,
            },
        );
        check(&[1], PayloadContainerInformation { pru_related: true });
        check(&[1], LpWusStatus { disabled: true });
        check(
            &[1],
            Non3gppNwProvidedPolicies {
                emergency_numbers_permitted: true,
            },
        );
        check(
            &[1],
            N5gcIndication {
                registration_requested: true,
            },
        );
        check(
            &[1],
            AdditionalConfigurationIndication {
                release_not_required: true,
            },
        );
        check(
            &[1],
            RanTimingSynchronization {
                reconnection_requested: true,
            },
        );
        check(
            &[2],
            AdditionalRequestResult {
                paging_restriction_decision: 2,
            },
        );
        // type 001, value 9
        check(
            &[0x29],
            PagingAssistanceInformation {
                information_type: 1,
                value: 9,
            },
        );
        check(
            &[1],
            ControlPlaneOnlyIndication {
                control_plane_only: true,
            },
        );
        check(&[2], EthernetHeaderCompression { cid_length: 2 });
        check(
            &[0x05],
            ExtendedEmmCause {
                eutran_not_allowed: true,
                nb_iot_not_allowed: true,
                ..Default::default()
            },
        );
        check(&[1], RadioCapabilityUpdateNeeded { needed: true });
        check(
            &[1],
            NetworkPolicy {
                unsecured_redirection_not_allowed: true,
            },
        );
        check(&[1], RadioCapabilityIdRequest { requested: true });
        check(
            &[1],
            UeInformationRequest {
                coarse_location_requested: true,
            },
        );
        check(
            &[2],
            WlanOffloadAcceptability {
                eutran: false,
                utran: true,
            },
        );
        check(&[1], ConnectivityType { value: 1 });
        check(&[1], DeviceProperties { low_priority: true });
        check(&[7], CipheringKeySequenceNumber { key_sequence: 7 });
        check(&[0x21], SsCode { code: 0x21 });
        check(&[1], PagingIdentity { tmsi: true });
        check(&[0xFE], ProseRelayTransactionIdentity { value: 0xFE });
        check(&[0x12, 0x34], DcnId(0x1234));
        check(&[1, 2, 3], PTmsiSignature(0x01_02_03));
        // NRI bit 9 is bit 8 of the first octet, NRI bit 0 is bit 7 of the second
        check(&[0x80, 0x40], NetworkResourceIdentifier(0x201));
        check(&[0x20, 0x01], HeaderCompressionStatus(1 << 5 | 1 << 8));
        assert!(HeaderCompressionStatus(1 << 5).not_used(5));
        assert!(DeviceProperties::decode(&[0, 0]).is_err());
        assert!(SsCode::decode(&[]).is_err());
    }
}
