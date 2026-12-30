//! Ciphering key data for positioning assistance (TS 24.501 clause 9.11.3.18C and TS 24.301 clause
//! 9.9.3.56). The two differ in the tracking area code and in the positioning SIB types.

use nas_wire::{Error, IeValue, Reader, Writer};

use crate::tai::TaiList;

/// One ciphering data set. `Debug` does not show the key.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct CipheringDataSet<const TAC: usize> {
    pub set_id: u16,
    pub key: [u8; 16],
    pub c0: Vec<u8>,
    /// Bitmap of E-UTRA positioning SIB types: 4 octets in EPS, up to 15 in 5GS.
    pub eutra_sib_types: Vec<u8>,
    /// Bitmap of NR positioning SIB types; 5GS only.
    pub nr_sib_types: Vec<u8>,
    /// Five octets as coded in the specification.
    pub validity_start: [u8; 5],
    pub validity_duration: u16,
    /// `None`: the set applies to the whole serving PLMN.
    pub tracking_areas: Option<TaiList<TAC>>,
}

impl<const TAC: usize> std::fmt::Debug for CipheringDataSet<TAC> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("CipheringDataSet")
            .field("set_id", &self.set_id)
            .field("validity_duration", &self.validity_duration)
            .field("tracking_areas", &self.tracking_areas)
            .finish_non_exhaustive()
    }
}

/// The ciphering data sets; `TAC` is 3 for 5GS and 2 for EPS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct CipheringKeyData<const TAC: usize>(pub Vec<CipheringDataSet<TAC>>);

/// Ciphering key data of 5GS.
pub type FivegsCipheringKeyData = CipheringKeyData<3>;
/// Ciphering key data of EPS.
pub type EpsCipheringKeyData = CipheringKeyData<2>;

/// A field behind a length whose other bits are spare.
fn read_short<'a>(r: &mut Reader<'a>, maximum: u8) -> Result<&'a [u8], Error> {
    let n = r.u8()?;
    if n > maximum {
        return Err(Error::Invalid {
            what: "ciphering data set length",
        });
    }
    r.bytes(usize::from(n))
}

fn write_short(w: &mut Writer, value: &[u8], maximum: usize) -> Result<(), Error> {
    if value.len() > maximum {
        return Err(Error::TooLong {
            length: value.len(),
            maximum,
        });
    }
    w.lv(|w| {
        w.bytes(value);
        Ok(())
    })
}

impl<const TAC: usize> IeValue for CipheringKeyData<TAC> {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut sets = Vec::new();
        while !r.is_empty() {
            let set_id = r.u16()?;
            let key = r.array()?;
            let c0 = read_short(&mut r, 31)?.to_vec();
            let (eutra_sib_types, nr_sib_types) = if TAC == 3 {
                (
                    read_short(&mut r, 15)?.to_vec(),
                    read_short(&mut r, 15)?.to_vec(),
                )
            } else {
                (r.bytes(4)?.to_vec(), Vec::new())
            };
            let validity_start = r.array()?;
            let validity_duration = r.u16()?;
            let list = r.lv()?;
            let tracking_areas = if list.is_empty() {
                None
            } else {
                Some(TaiList::decode(list)?)
            };
            sets.push(CipheringDataSet {
                set_id,
                key,
                c0,
                eutra_sib_types,
                nr_sib_types,
                validity_start,
                validity_duration,
                tracking_areas,
            });
        }
        Ok(Self(sets))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for s in &self.0 {
            w.u16(s.set_id);
            w.bytes(&s.key);
            write_short(w, &s.c0, 31)?;
            if TAC == 3 {
                write_short(w, &s.eutra_sib_types, 15)?;
                write_short(w, &s.nr_sib_types, 15)?;
            } else {
                if s.eutra_sib_types.len() != 4 || !s.nr_sib_types.is_empty() {
                    return Err(Error::Invalid {
                        what: "positioning SIB types",
                    });
                }
                w.bytes(&s.eutra_sib_types);
            }
            w.bytes(&s.validity_start);
            w.u16(s.validity_duration);
            w.lv(|w| s.tracking_areas.as_ref().map_or(Ok(()), |l| l.encode(w)))?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![CipheringDataSet {
            set_id: 1,
            key: [2; 16],
            c0: vec![3],
            eutra_sib_types: vec![0x80, 0, 0, 0],
            nr_sib_types: Vec::new(),
            validity_start: [0x62, 0x21, 0x03, 0, 0],
            validity_duration: 60,
            tracking_areas: Some(TaiList::sample(7)),
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn eps_ciphering_data_set() {
        // figure 9.9.3.56.2: set 1, c0 of one octet, four SIB type octets, empty TAI list
        let mut octets = vec![0, 1];
        octets.extend([2; 16]);
        octets.extend([1, 3, 0x80, 0, 0, 0, 0x62, 0x21, 0x03, 0, 0, 0, 60, 0]);
        let data = EpsCipheringKeyData::decode(&octets).unwrap();
        assert_eq!(data.0[0].tracking_areas, None);
        assert_eq!(data.0[0].validity_duration, 60);
        assert!(!format!("{data:?}").contains("key:"));
        let mut w = Writer::new();
        data.encode(&mut w).unwrap();
        assert_eq!(w.into_vec(), octets);
    }
}
