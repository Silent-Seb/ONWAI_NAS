//! Half-octet indications of the configuration update and service procedures.

use nas_wire::{Error, IeValue, Writer};

/// A half octet of flags: `flags!(Name, "IE", { field = bit, ... })`.
macro_rules! flags {
    ($(#[$doc:meta])* $name:ident, $what:literal, { $($field:ident = $mask:literal),+ }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
        pub struct $name {
            $(pub $field: bool,)+
        }

        impl IeValue for $name {
            fn decode(value: &[u8]) -> Result<Self, Error> {
                let v = *value.first().ok_or(Error::Length { what: $what, length: 0 })?;
                Ok(Self { $($field: v & $mask != 0,)+ })
            }

            fn encode(&self, w: &mut Writer) -> Result<(), Error> {
                let mut v = 0;
                $(if self.$field {
                    v |= $mask;
                })+
                w.u8(v);
                Ok(())
            }

            fn sample(_: usize) -> Self {
                Self::default()
            }
        }
    };
}

flags!(
    /// Configuration update indication (clause 9.11.3.18).
    ConfigurationUpdateIndication, "configuration update indication",
    { acknowledgement_requested = 1, registration_requested = 2 }
);
flags!(
    /// Network slicing indication (clause 9.11.3.36).
    NetworkSlicingIndication, "network slicing indication",
    { subscription_changed = 1, default_configured_nssai = 2 }
);
flags!(
    /// SMS indication (clause 9.11.3.50A).
    SmsIndication,
    "SMS indication",
    { sms_over_nas_available = 1 }
);

/// NSSAI inclusion mode (clause 9.11.3.37A): 0 mode A to 3 mode D.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NssaiInclusionMode(pub u8);

impl IeValue for NssaiInclusionMode {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let v = *value.first().ok_or(Error::Length {
            what: "NSSAI inclusion mode",
            length: 0,
        })?;
        Ok(Self(v & 0x03))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.0 & 0x03);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(0)
    }
}
