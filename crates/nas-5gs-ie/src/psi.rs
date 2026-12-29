//! PDU session identity bitmaps: PDU session status (9.11.3.44), uplink data status (9.11.3.57), allowed PDU session status
//! (9.11.3.13) and PDU session reactivation result (9.11.3.42). PSI(0) to PSI(7) are bits 1 to 8 of the first octet.

use nas_wire::{Error, IeValue, Writer};

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PsiBitmap(pub Vec<u8>);

impl PsiBitmap {
    pub fn new(identities: impl IntoIterator<Item = u8>) -> Self {
        let mut b = Self(vec![0, 0]);
        identities.into_iter().for_each(|i| b.set(i));
        b
    }

    pub fn contains(&self, psi: u8) -> bool {
        self.0
            .get(usize::from(psi / 8))
            .is_some_and(|o| o & (1 << (psi % 8)) != 0)
    }

    pub fn set(&mut self, psi: u8) {
        let i = usize::from(psi / 8);
        if self.0.len() <= i {
            self.0.resize(i + 1, 0);
        }
        self.0[i] |= 1 << (psi % 8);
    }

    /// The identities whose bit is set.
    pub fn identities(&self) -> impl Iterator<Item = u8> + '_ {
        (0..=u8::MAX)
            .take(self.0.len() * 8)
            .filter(|&i| self.contains(i))
    }
}

/// At least two octets.
impl IeValue for PsiBitmap {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        if value.len() < 2 {
            return Err(Error::Length {
                what: "PDU session identity bitmap",
                length: value.len(),
            });
        }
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
