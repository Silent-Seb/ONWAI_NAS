//! GPRS timers (TS 24.008 clauses 10.5.7.3, 10.5.7.4 and 10.5.7.4a): one octet with a unit in bits 6 to 8 and a value in bits 1 to 5.

use std::time::Duration;

use nas_wire::{Error, IeValue, Writer};

fn one_octet(value: &[u8], what: &'static str) -> Result<u8, Error> {
    match value.first() {
        Some(&v) => Ok(v),
        None => Err(Error::Length { what, length: 0 }),
    }
}

macro_rules! timer {
    ($(#[$doc:meta])* $name:ident, $what:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub u8);

        impl $name {
            /// The unit bits (6 to 8).
            pub fn unit(self) -> u8 {
                self.0 >> 5
            }

            /// The binary value (bits 1 to 5).
            pub fn value(self) -> u8 {
                self.0 & 0x1F
            }

            /// `None` if the value is above 31 or the unit above 7.
            pub fn new(unit: u8, value: u8) -> Option<Self> {
                (unit < 8 && value < 32).then_some(Self(unit << 5 | value))
            }
        }

        /// Octets after the first are ignored.
        impl IeValue for $name {
            fn decode(value: &[u8]) -> Result<Self, Error> {
                one_octet(value, $what).map(Self)
            }

            fn encode(&self, w: &mut Writer) -> Result<(), Error> {
                w.u8(self.0);
                Ok(())
            }

            fn sample(_: usize) -> Self {
                Self(1)
            }
        }
    };
}

timer!(
    /// GPRS timer (clause 10.5.7.3): units 2 s, 1 min, decihours; 7 means deactivated.
    GprsTimer,
    "GPRS timer"
);
timer!(
    /// GPRS timer 2 (clause 10.5.7.4): coded as the GPRS timer.
    GprsTimer2,
    "GPRS timer 2"
);
timer!(
    /// GPRS timer 3 (clause 10.5.7.4a): units 10 min, 1 h, 10 h, 2 s, 30 s, 1 min, 320 h; 7 means deactivated.
    GprsTimer3,
    "GPRS timer 3"
);

fn gprs_duration(unit: u8, value: u8) -> Option<Duration> {
    let seconds = match unit {
        0 => 2,
        2 => 360,
        7 => return None,
        // 1, and "other values shall be interpreted as multiples of 1 minute"
        _ => 60,
    };
    Some(Duration::from_secs(u64::from(value) * seconds))
}

impl GprsTimer {
    /// The period; `None` if the timer is deactivated.
    pub fn duration(self) -> Option<Duration> {
        gprs_duration(self.unit(), self.value())
    }
}

impl GprsTimer2 {
    /// The period; `None` if the timer is deactivated.
    pub fn duration(self) -> Option<Duration> {
        gprs_duration(self.unit(), self.value())
    }
}

impl GprsTimer3 {
    /// The period; `None` if the timer is deactivated. Unit 6 is 320 hours; where the clause says it means 1 hour (NOTE 1: a
    /// message without integrity protection, or another IE than T3312 extended, T3412 extended and T3512) the caller decides.
    pub fn duration(self) -> Option<Duration> {
        let seconds = match self.unit() {
            0 => 600,
            1 => 3600,
            2 => 36_000,
            3 => 2,
            4 => 30,
            5 => 60,
            6 => 320 * 3600,
            _ => return None,
        };
        Some(Duration::from_secs(u64::from(self.value()) * seconds))
    }
}
