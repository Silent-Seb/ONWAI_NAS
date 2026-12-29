//! Protocol configuration options and extended protocol configuration options (TS 24.008 clauses 10.5.6.3 and 10.5.6.3A).
//!
//! The width of a unit's length field depends on the direction for some container identifiers (note of Figure 10.5.136), so the
//! direction is part of the type.

use nas_wire::{Error, IeValue, Reader, Writer};

/// Options sent by the UE.
pub type PcoToNetwork = Pco<false>;
/// Options sent by the network.
pub type PcoToUe = Pco<true>;

/// One protocol or container unit.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PcoUnit {
    /// Protocol identifier or container identifier.
    pub id: u16,
    pub contents: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Pco<const TO_UE: bool> {
    /// Bits 1 to 3 of the first octet; 0 is "PPP for use with IP PDP type or IP PDN type".
    pub configuration_protocol: u8,
    pub units: Vec<PcoUnit>,
}

impl<const TO_UE: bool> Default for Pco<TO_UE> {
    fn default() -> Self {
        Self {
            configuration_protocol: 0,
            units: Vec::new(),
        }
    }
}

impl<const TO_UE: bool> Pco<TO_UE> {
    /// Whether the unit with this identifier has a two-octet length in this direction.
    pub fn long_length(id: u16) -> bool {
        matches!(id, 0x0041 | 0x0051 | 0x0056 | 0x0061)
            || (TO_UE && matches!(id, 0x0023 | 0x0024 | 0x0030 | 0x0031 | 0x0032))
    }

    /// The contents of the first unit with this identifier.
    pub fn get(&self, id: u16) -> Option<&[u8]> {
        self.units
            .iter()
            .find(|u| u.id == id)
            .map(|u| u.contents.as_slice())
    }

    pub fn push(&mut self, id: u16, contents: impl Into<Vec<u8>>) {
        self.units.push(PcoUnit {
            id,
            contents: contents.into(),
        });
    }
}

impl<const TO_UE: bool> IeValue for Pco<TO_UE> {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let configuration_protocol = r.u8()? & 0x07;
        let mut units = Vec::new();
        while !r.is_empty() {
            let id = r.u16()?;
            let contents = if Self::long_length(id) {
                r.lv_e()?
            } else {
                r.lv()?
            };
            units.push(PcoUnit {
                id,
                contents: contents.to_vec(),
            });
        }
        Ok(Self {
            configuration_protocol,
            units,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.configuration_protocol > 7 {
            return Err(Error::Invalid {
                what: "configuration protocol",
            });
        }
        w.u8(0x80 | self.configuration_protocol);
        for unit in &self.units {
            w.u16(unit.id);
            let body = |w: &mut Writer| {
                w.bytes(&unit.contents);
                Ok(())
            };
            if Self::long_length(unit.id) {
                w.lv_e(body)?;
            } else {
                w.lv(body)?;
            }
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        let mut pco = Self::default();
        pco.push(0x000D, Vec::new());
        pco
    }
}
