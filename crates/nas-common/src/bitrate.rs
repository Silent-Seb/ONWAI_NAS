//! The "unit and value" bit rates of 5GS session and flow parameters (TS 24.501 clauses 9.11.4.12 and 9.11.4.14).

/// The multiple in bits per second that a unit octet stands for; `None` for unit 0 ("value is not used"). Units from 25 (256 Pbps)
/// upwards all mean 256 Pbps. Unit 1 is 1 kbps; each next unit is four times the last, and every fifth moves to the next decimal
/// prefix.
pub fn unit_bps(unit: u8) -> Option<u64> {
    let u = u32::from(unit.min(25).checked_sub(1)?);
    Some(4u64.pow(u % 5) * 1000u64.pow(u / 5 + 1))
}

/// A bit rate as sent: a unit octet and a 16-bit value.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct BitRate {
    pub unit: u8,
    pub value: u16,
}

impl BitRate {
    /// The rate in bits per second.
    pub fn bps(self) -> Option<u64> {
        unit_bps(self.unit).and_then(|u| u.checked_mul(u64::from(self.value)))
    }

    /// The smallest unit that holds `bps`, rounded down to a multiple of it.
    pub fn from_bps(bps: u64) -> Self {
        (1..=25)
            .find_map(|unit| {
                let value = u16::try_from(bps / unit_bps(unit)?).ok()?;
                Some(Self { unit, value })
            })
            .unwrap_or(Self {
                unit: 25,
                value: u16::MAX,
            })
    }
}
