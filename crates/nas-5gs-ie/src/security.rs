//! Authentication and security mode elements.

use nas_common::code_ie;
use nas_wire::{Error, IeValue, Writer};

/// NAS key set identifier, ngKSI (clause 9.11.3.32).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NasKeySetIdentifier {
    /// Type of security context: mapped (from KSI ASME) rather than native.
    pub mapped: bool,
    /// 0 to 6; 7 means no key is available.
    pub ksi: u8,
}

impl NasKeySetIdentifier {
    pub const NO_KEY: u8 = 7;
}

impl IeValue for NasKeySetIdentifier {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let v = *value.first().ok_or(Error::Length {
            what: "ngKSI",
            length: 0,
        })?;
        Ok(Self {
            mapped: v & 0x08 != 0,
            ksi: v & 0x07,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.ksi > 7 {
            return Err(Error::Invalid { what: "ngKSI" });
        }
        w.u8(u8::from(self.mapped) << 3 | self.ksi);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            mapped: false,
            ksi: 1,
        }
    }
}

/// Selected NAS security algorithms (clause 9.11.3.34): ciphering in bits 5 to 8, integrity in bits 1 to 4.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NasSecurityAlgorithms {
    /// 5G-EA identifier.
    pub ciphering: u8,
    /// 5G-IA identifier.
    pub integrity: u8,
}

impl IeValue for NasSecurityAlgorithms {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let v = *value.first().ok_or(Error::Length {
            what: "NAS security algorithms",
            length: 0,
        })?;
        Ok(Self {
            ciphering: v >> 4,
            integrity: v & 0x0F,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.ciphering > 15 || self.integrity > 15 {
            return Err(Error::Invalid {
                what: "NAS security algorithm",
            });
        }
        w.u8(self.ciphering << 4 | self.integrity);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            ciphering: 2,
            integrity: 2,
        }
    }
}

/// A value of fixed length.
macro_rules! fixed {
    ($(#[$doc:meta])* $name:ident, $what:literal, $n:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub [u8; $n]);

        impl IeValue for $name {
            fn decode(value: &[u8]) -> Result<Self, Error> {
                value
                    .try_into()
                    .map(Self)
                    .map_err(|_| Error::Length { what: $what, length: value.len() })
            }

            fn encode(&self, w: &mut Writer) -> Result<(), Error> {
                w.bytes(&self.0);
                Ok(())
            }

            fn sample(_: usize) -> Self {
                Self([1; $n])
            }
        }
    };
}

fixed!(
    /// Authentication parameter RAND (clause 9.11.3.16).
    AuthenticationParameterRand,
    "RAND",
    16
);
fixed!(
    /// Authentication parameter AUTN (clause 9.11.3.15).
    AuthenticationParameterAutn,
    "AUTN",
    16
);
fixed!(
    /// Authentication failure parameter (clause 9.11.3.14): AUTS.
    AuthenticationFailureParameter,
    "AUTS",
    14
);

/// A value that is an opaque octet string.
macro_rules! opaque {
    ($(#[$doc:meta])* $name:ident) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
        pub struct $name(pub Vec<u8>);

        impl IeValue for $name {
            fn decode(value: &[u8]) -> Result<Self, Error> {
                Ok(Self(value.to_vec()))
            }

            fn encode(&self, w: &mut Writer) -> Result<(), Error> {
                w.bytes(&self.0);
                Ok(())
            }

            fn sample(len: usize) -> Self {
                Self(vec![0; len.max(2)])
            }
        }
    };
}

opaque!(
    /// Authentication response parameter (clause 9.11.3.17): RES* (16 octets).
    AuthenticationResponseParameter
);
opaque!(
    /// Anti-bidding down between architectures parameter (clause 9.11.3.10).
    Abba
);

/// Additional 5G security information (clause 9.11.3.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct AdditionalSecurityInformation {
    /// Horizontal derivation parameter: KAMF derivation is required.
    pub kamf_derivation_required: bool,
    /// Retransmission of the initial NAS message is requested.
    pub retransmission_requested: bool,
}

impl IeValue for AdditionalSecurityInformation {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let v = *value.first().ok_or(Error::Length {
            what: "additional 5G security information",
            length: 0,
        })?;
        Ok(Self {
            kamf_derivation_required: v & 1 != 0,
            retransmission_requested: v & 2 != 0,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(u8::from(self.retransmission_requested) << 1 | u8::from(self.kamf_derivation_required));
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            kamf_derivation_required: true,
            retransmission_requested: false,
        }
    }
}

code_ie!(
    /// IMEISV request (TS 24.501 clause 9.11.3.28, coded as TS 24.008 clause 10.5.5.10).
    ImeisvRequest, "IMEISV request", {
        REQUESTED = 1 => "IMEISV requested",
        NOT_REQUESTED = 0 => "IMEISV not requested",
    }
);
