//! Security elements (clauses 9.9.3.1 to 9.9.3.4, 9.9.3.21, 9.9.3.23).

use nas_wire::{Error, IeValue, Writer};

use crate::macros::value;

/// NAS key set identifier: bit 4 the type of security context (0 native, 1 mapped), bits 1 to 3 the identifier, 7 "no key".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NasKeySetIdentifier {
    pub mapped: bool,
    pub ksi: u8,
}

impl NasKeySetIdentifier {
    pub const NO_KEY: Self = Self {
        mapped: false,
        ksi: 7,
    };
}

impl IeValue for NasKeySetIdentifier {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let v = *value.first().ok_or(Error::Length {
            what: "NAS key set identifier",
            length: 0,
        })?;
        Ok(Self {
            mapped: v & 0x08 != 0,
            ksi: v & 0x07,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.ksi > 7 {
            return Err(Error::Invalid {
                what: "NAS key set identifier",
            });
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

/// Selected NAS security algorithms: ciphering in bits 5 to 7, integrity in bits 1 to 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NasSecurityAlgorithms {
    pub ciphering: u8,
    pub integrity: u8,
}

impl IeValue for NasSecurityAlgorithms {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let v = *value.first().ok_or(Error::Length {
            what: "NAS security algorithms",
            length: 0,
        })?;
        Ok(Self {
            ciphering: v >> 4 & 0x07,
            integrity: v & 0x07,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.ciphering > 7 || self.integrity > 7 {
            return Err(Error::Invalid {
                what: "NAS security algorithms",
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

macro_rules! fixed {
    ($(#[$doc:meta])* $name:ident, $what:literal, $len:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub [u8; $len]);

        impl IeValue for $name {
            fn decode(value: &[u8]) -> Result<Self, Error> {
                value.try_into().map(Self).map_err(|_| Error::Length { what: $what, length: value.len() })
            }

            fn encode(&self, w: &mut Writer) -> Result<(), Error> {
                w.bytes(&self.0);
                Ok(())
            }

            fn sample(_: usize) -> Self {
                Self([1; $len])
            }
        }
    };
}

fixed!(
    /// Authentication parameter RAND (TS 24.008 clause 10.5.3.1).
    Rand,
    "RAND",
    16
);
fixed!(
    /// Authentication parameter AUTN (TS 24.008 clause 10.5.3.1.1).
    Autn,
    "AUTN",
    16
);
fixed!(
    /// Authentication failure parameter: AUTS (TS 24.008 clause 10.5.3.2.2).
    Auts,
    "AUTS",
    14
);
fixed!(
    /// Nonce (clause 9.9.3.25).
    Nonce,
    "nonce",
    4
);

/// Authentication response parameter: RES, 4 to 16 octets.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AuthenticationResponseParameter(pub Vec<u8>);

impl IeValue for AuthenticationResponseParameter {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        if value.is_empty() {
            return Err(Error::Length {
                what: "RES",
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
        Self(vec![1; len.max(4)])
    }
}

value!(
    /// UE radio capability ID availability (clause 9.9.3.58): 1 available.
    RadioCapabilityIdAvailability,
    "UE radio capability ID availability",
    0x07
);
