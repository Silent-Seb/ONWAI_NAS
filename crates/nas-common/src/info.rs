//! Elements about the network that both generations send: PLMN lists, network names, time and emergency numbers (TS 24.008
//! clauses 10.5.1.13 and 10.5.3).

use nas_wire::{Error, IeValue, Reader, Writer, bcd};

use crate::PlmnId;

/// PLMN list (clause 10.5.1.13), at most 15 entries.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PlmnList(pub Vec<PlmnId>);

impl IeValue for PlmnList {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        if value.is_empty() || !value.len().is_multiple_of(3) {
            return Err(Error::Length {
                what: "PLMN list",
                length: value.len(),
            });
        }
        let mut r = Reader::new(value);
        (0..value.len() / 3)
            .map(|_| PlmnId::read(&mut r))
            .collect::<Result<_, _>>()
            .map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().for_each(|p| p.write(w));
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![PlmnId::sample(3)])
    }
}

/// Network name (clause 10.5.3.5a).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct NetworkName {
    /// 0 is the GSM 7-bit default alphabet, 1 UCS2.
    pub coding_scheme: u8,
    /// Add the country's initials to the name.
    pub add_country_initials: bool,
    /// Number of spare bits in the last octet.
    pub spare_bits: u8,
    pub text: Vec<u8>,
}

impl NetworkName {
    /// The text, if it is UCS2 coded.
    pub fn ucs2(&self) -> Option<String> {
        (self.coding_scheme == 1 && self.text.len().is_multiple_of(2)).then(|| {
            let units = self
                .text
                .chunks(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]));
            char::decode_utf16(units)
                .map(|c| c.unwrap_or(char::REPLACEMENT_CHARACTER))
                .collect()
        })
    }
}

impl IeValue for NetworkName {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let head = r.u8()?;
        Ok(Self {
            coding_scheme: head >> 4 & 0x07,
            add_country_initials: head & 0x08 != 0,
            spare_bits: head & 0x07,
            text: r.rest().to_vec(),
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.coding_scheme > 7 || self.spare_bits > 7 {
            return Err(Error::Invalid {
                what: "network name",
            });
        }
        w.u8(0x80
            | self.coding_scheme << 4
            | u8::from(self.add_country_initials) << 3
            | self.spare_bits);
        w.bytes(&self.text);
        Ok(())
    }

    fn sample(len: usize) -> Self {
        Self {
            coding_scheme: 1,
            add_country_initials: false,
            spare_bits: 0,
            text: vec![0; len.saturating_sub(1)],
        }
    }
}

/// Semi-octet swapped BCD, as in TS 23.040 time stamps: the tens digit in bits 1 to 4.
fn swapped(octet: u8) -> Option<u8> {
    let (tens, units) = (octet & 0x0F, octet >> 4);
    (tens < 10 && units < 10).then_some(tens * 10 + units)
}

fn to_swapped(v: u8) -> u8 {
    ((v % 10) << 4) | ((v / 10) % 10)
}

/// Time zone (clause 10.5.3.8, coded as TS 23.040 TP-SCTS): quarters of an hour from GMT.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TimeZone(pub u8);

impl TimeZone {
    /// The offset in minutes; `None` if the digits are not decimal.
    pub fn minutes(self) -> Option<i32> {
        // bit 4 is the sign, bits 1 to 3 the tens digit
        let (tens, units) = (self.0 & 0x07, self.0 >> 4);
        let quarters = i32::from(tens * 10 + units);
        (units < 10).then_some(if self.0 & 0x08 != 0 {
            -15 * quarters
        } else {
            15 * quarters
        })
    }

    /// From an offset that is a multiple of 15 minutes, up to 79 quarters.
    pub fn from_minutes(minutes: i32) -> Option<Self> {
        let quarters = u8::try_from(minutes.unsigned_abs() / 15).ok()?;
        (minutes % 15 == 0 && quarters < 80)
            .then(|| Self(((quarters % 10) << 4) | (u8::from(minutes < 0) << 3) | (quarters / 10)))
    }
}

impl IeValue for TimeZone {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        value.first().map(|&v| Self(v)).ok_or(Error::Length {
            what: "time zone",
            length: 0,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.0);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(0x40)
    }
}

/// Time zone and time (clause 10.5.3.9): universal time and the local time zone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct TimeZoneAndTime {
    /// Two-digit year.
    pub year: u8,
    pub month: u8,
    pub day: u8,
    pub hour: u8,
    pub minute: u8,
    pub second: u8,
    pub time_zone: TimeZone,
}

impl IeValue for TimeZoneAndTime {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let &[y, mo, d, h, mi, s, tz] = value else {
            return Err(Error::Length {
                what: "time zone and time",
                length: value.len(),
            });
        };
        let digits = |o| swapped(o).ok_or(Error::Invalid { what: "time digit" });
        Ok(Self {
            year: digits(y)?,
            month: digits(mo)?,
            day: digits(d)?,
            hour: digits(h)?,
            minute: digits(mi)?,
            second: digits(s)?,
            time_zone: TimeZone(tz),
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        let fields = [
            self.year,
            self.month,
            self.day,
            self.hour,
            self.minute,
            self.second,
        ];
        if fields.iter().any(|&f| f > 99) {
            return Err(Error::Invalid { what: "time digit" });
        }
        fields.iter().for_each(|&f| w.u8(to_swapped(f)));
        w.u8(self.time_zone.0);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            year: 26,
            month: 1,
            day: 1,
            hour: 0,
            minute: 0,
            second: 0,
            time_zone: TimeZone(0),
        }
    }
}

/// Daylight saving time (clause 10.5.3.12): 0 none, 1 one hour, 2 two hours.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DaylightSavingTime(pub u8);

impl IeValue for DaylightSavingTime {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        value.first().map(|&v| Self(v & 0x03)).ok_or(Error::Length {
            what: "daylight saving time",
            length: 0,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.0 & 0x03);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(1)
    }
}

/// One entry of an emergency number list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct EmergencyNumber {
    /// Emergency service category, bits 1 to 5 (TS 24.008 Table 10.5.135d).
    pub category: u8,
    pub digits: String,
}

/// Emergency number list (clause 10.5.3.13).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct EmergencyNumberList(pub Vec<EmergencyNumber>);

impl IeValue for EmergencyNumberList {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            let mut entry = Reader::new(r.lv()?);
            let category = entry.u8()? & 0x1F;
            list.push(EmergencyNumber {
                category,
                digits: bcd::decode(entry.rest())?,
            });
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for n in &self.0 {
            if n.category > 0x1F {
                return Err(Error::Invalid {
                    what: "emergency service category",
                });
            }
            let digits = bcd::encode(&n.digits)?;
            w.lv(|w| {
                w.u8(n.category);
                w.bytes(&digits);
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![EmergencyNumber {
            category: 1,
            digits: "112".into(),
        }])
    }
}

/// One entry of an extended emergency number list: the digits and the sub-services of its emergency service URN.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExtendedEmergencyNumber {
    pub digits: String,
    /// ASCII labels separated by dots, for example `gas`; empty for plain `urn:service:sos`.
    pub sub_services: Vec<u8>,
}

/// Extended emergency number list (TS 24.301 clause 9.9.3.37A).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ExtendedEmergencyNumberList {
    /// The list is valid only in the country of the sending network (EENLV).
    pub only_in_this_country: bool,
    pub numbers: Vec<ExtendedEmergencyNumber>,
}

impl IeValue for ExtendedEmergencyNumberList {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let only_in_this_country = r.u8()? & 0x01 != 0;
        let mut numbers = Vec::new();
        while !r.is_empty() {
            let digits = bcd::decode(r.lv()?)?;
            numbers.push(ExtendedEmergencyNumber {
                digits,
                sub_services: r.lv()?.to_vec(),
            });
        }
        Ok(Self {
            only_in_this_country,
            numbers,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(u8::from(self.only_in_this_country));
        for n in &self.numbers {
            let digits = bcd::encode(&n.digits)?;
            w.lv(|w| {
                w.bytes(&digits);
                Ok(())
            })?;
            w.lv(|w| {
                w.bytes(&n.sub_services);
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        let number = ExtendedEmergencyNumber {
            digits: "112".into(),
            sub_services: b"police".to_vec(),
        };
        Self {
            only_in_this_country: false,
            numbers: vec![number],
        }
    }
}

/// Extended DRX parameters (TS 24.008 clause 10.5.5.32).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ExtendedDrxParameters {
    /// Paging time window, 4 bits.
    pub paging_time_window: u8,
    /// eDRX value, 4 bits.
    pub edrx_value: u8,
    pub extended_paging_time_window: Option<u8>,
}

impl IeValue for ExtendedDrxParameters {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let v = r.u8()?;
        Ok(Self {
            paging_time_window: v >> 4,
            edrx_value: v & 0x0F,
            extended_paging_time_window: r.rest().first().copied(),
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.paging_time_window > 0x0F || self.edrx_value > 0x0F {
            return Err(Error::Invalid {
                what: "extended DRX parameters",
            });
        }
        w.u8(self.paging_time_window << 4 | self.edrx_value);
        if let Some(v) = self.extended_paging_time_window {
            w.u8(v);
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            paging_time_window: 1,
            edrx_value: 2,
            extended_paging_time_window: None,
        }
    }
}
