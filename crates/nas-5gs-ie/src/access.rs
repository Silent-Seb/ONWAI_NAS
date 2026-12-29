//! Elements that restrict or steer access: operator-defined access categories, the extended rejected NSSAI and the CAG
//! information list.

use nas_common::{Apn, PlmnId};
use nas_wire::{Error, IeValue, Reader, Writer};

use crate::SNssai;

/// Reads `count` length-value items.
fn counted<T>(
    r: &mut Reader<'_>,
    mut one: impl FnMut(&mut Reader<'_>) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let count = r.u8()?;
    (0..count).map(|_| one(r)).collect()
}

fn count_of(length: usize) -> Result<u8, Error> {
    u8::try_from(length).map_err(|_| Error::Invalid {
        what: "number of values",
    })
}

/// One criterion of an operator-defined access category.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Criterion {
    Dnns(Vec<Apn>),
    /// (OS identity, OS application identity).
    OsAppIds(Vec<([u8; 16], Vec<u8>)>),
    SNssais(Vec<SNssai>),
    /// A reserved type; what follows it cannot be delimited.
    Unknown {
        kind: u8,
        rest: Vec<u8>,
    },
}

impl Criterion {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u8()? {
            0 => Self::Dnns(counted(r, |r| Apn::decode(r.lv()?))?),
            1 => Self::OsAppIds(counted(r, |r| Ok((r.array()?, r.lv()?.to_vec())))?),
            2 => Self::SNssais(counted(r, |r| SNssai::decode(r.lv()?))?),
            kind => Self::Unknown {
                kind,
                rest: r.rest().to_vec(),
            },
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        match self {
            Self::Dnns(list) => {
                w.u8(0);
                w.u8(count_of(list.len())?);
                list.iter().try_for_each(|d| w.lv(|w| d.encode(w)))?;
            }
            Self::OsAppIds(list) => {
                w.u8(1);
                w.u8(count_of(list.len())?);
                for (os, app) in list {
                    w.bytes(os);
                    w.lv(|w| {
                        w.bytes(app);
                        Ok(())
                    })?;
                }
            }
            Self::SNssais(list) => {
                w.u8(2);
                w.u8(count_of(list.len())?);
                list.iter().try_for_each(|s| w.lv(|w| s.encode(w)))?;
            }
            Self::Unknown { kind, rest } => {
                w.u8(*kind);
                w.bytes(rest);
            }
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct AccessCategoryDefinition {
    pub precedence: u8,
    /// Operator-defined access category number, 32 to 63.
    pub number: u8,
    pub criteria: Vec<Criterion>,
    /// The standardized access category, 0 to 31, used for the establishment cause.
    pub standardized: Option<u8>,
}

/// Operator-defined access category definitions (TS 24.501 clause 9.11.3.38).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct AccessCategoryDefinitions(pub Vec<AccessCategoryDefinition>);

impl IeValue for AccessCategoryDefinitions {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            let mut d = Reader::new(r.lv()?);
            let precedence = d.u8()?;
            let second = d.u8()?;
            let mut c = Reader::new(d.lv()?);
            let mut criteria = Vec::new();
            while !c.is_empty() {
                criteria.push(Criterion::read(&mut c)?);
            }
            let standardized = if second & 0x80 != 0 {
                Some(d.u8()? & 0x1F)
            } else {
                None
            };
            list.push(AccessCategoryDefinition {
                precedence,
                number: 32 + (second & 0x1F),
                criteria,
                standardized,
            });
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for d in &self.0 {
            if !(32..=63).contains(&d.number) || d.standardized.is_some_and(|s| s > 0x1F) {
                return Err(Error::Invalid {
                    what: "access category",
                });
            }
            w.lv(|w| {
                w.u8(d.precedence);
                w.u8(u8::from(d.standardized.is_some()) << 7 | (d.number - 32));
                w.lv(|w| d.criteria.iter().try_for_each(|c| c.write(w)))?;
                d.standardized.into_iter().for_each(|s| w.u8(s));
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self::default()
    }
}

/// One rejected S-NSSAI with its cause and, if present, the S-NSSAI of the HPLMN it maps to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RejectedEntry {
    pub cause: u8,
    pub sst: u8,
    pub sd: Option<[u8; 3]>,
    pub mapped_sst: Option<u8>,
    /// Only together with `sd` and `mapped_sst`.
    pub mapped_sd: Option<[u8; 3]>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RejectedList {
    /// The GPRS timer 3 octet that applies to all of the list.
    pub back_off: Option<u8>,
    /// One to eight entries.
    pub entries: Vec<RejectedEntry>,
}

/// Extended rejected NSSAI (TS 24.501 clause 9.11.3.75).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExtendedRejectedNssai(pub Vec<RejectedList>);

const BAD_REJECTED: Error = Error::Invalid {
    what: "extended rejected NSSAI",
};

impl RejectedEntry {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let first = r.u8()?;
        let length = first >> 4;
        if !matches!(length, 1 | 2 | 4 | 5 | 8) {
            return Err(BAD_REJECTED);
        }
        let sst = r.u8()?;
        let sd = if length >= 4 { Some(r.array()?) } else { None };
        let mapped_sst = if matches!(length, 2 | 5 | 8) {
            Some(r.u8()?)
        } else {
            None
        };
        let mapped_sd = if length == 8 { Some(r.array()?) } else { None };
        Ok(Self {
            cause: first & 0x0F,
            sst,
            sd,
            mapped_sst,
            mapped_sd,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        if self.cause > 0x0F
            || (self.mapped_sd.is_some() && (self.sd.is_none() || self.mapped_sst.is_none()))
        {
            return Err(BAD_REJECTED);
        }
        let length = 1
            + 3 * u8::from(self.sd.is_some())
            + u8::from(self.mapped_sst.is_some())
            + 3 * u8::from(self.mapped_sd.is_some());
        w.u8(length << 4 | self.cause);
        w.u8(self.sst);
        self.sd.into_iter().for_each(|v| w.bytes(&v));
        self.mapped_sst.into_iter().for_each(|v| w.u8(v));
        self.mapped_sd.into_iter().for_each(|v| w.bytes(&v));
        Ok(())
    }
}

impl IeValue for ExtendedRejectedNssai {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut lists = Vec::new();
        while !r.is_empty() {
            let header = r.u8()?;
            let back_off = match header >> 4 & 0x07 {
                0 => None,
                1 => Some(r.u8()?),
                _ => return Err(BAD_REJECTED),
            };
            // values above the eight elements are read as eight
            let count = (header & 0x0F).min(7) + 1;
            let entries = (0..count)
                .map(|_| RejectedEntry::read(&mut r))
                .collect::<Result<_, _>>()?;
            lists.push(RejectedList { back_off, entries });
        }
        if lists.is_empty() {
            return Err(BAD_REJECTED);
        }
        Ok(Self(lists))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for list in &self.0 {
            if !(1..=8).contains(&list.entries.len()) {
                return Err(BAD_REJECTED);
            }
            w.u8(u8::from(list.back_off.is_some()) << 4 | (count_of(list.entries.len())? - 1));
            list.back_off.into_iter().for_each(|v| w.u8(v));
            list.entries.iter().try_for_each(|e| e.write(w))?;
        }
        Ok(())
    }

    fn sample(len: usize) -> Self {
        let entry = RejectedEntry {
            cause: 0,
            sst: 1,
            sd: None,
            mapped_sst: None,
            mapped_sd: None,
        };
        Self(vec![RejectedList {
            back_off: None,
            entries: vec![entry; (len / 2).clamp(1, 8)],
        }])
    }
}

/// The closed access groups of one PLMN.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CagEntry {
    pub plmn: PlmnId,
    /// Bit 1: the UE may use this PLMN only through CAG cells.
    pub flags: u8,
    pub cag_ids: Vec<u32>,
}

impl CagEntry {
    pub fn cag_only(&self) -> bool {
        self.flags & 1 != 0
    }
}

/// CAG information list (TS 24.501 clause 9.11.3.18A).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct CagInformationList(pub Vec<CagEntry>);

impl IeValue for CagInformationList {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            let mut e = Reader::new(r.lv()?);
            let plmn = PlmnId::read(&mut e)?;
            let flags = e.u8()?;
            let mut cag_ids = Vec::new();
            while !e.is_empty() {
                cag_ids.push(e.u32()?);
            }
            list.push(CagEntry {
                plmn,
                flags,
                cag_ids,
            });
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for entry in &self.0 {
            w.lv(|w| {
                entry.plmn.write(w);
                w.u8(entry.flags);
                entry.cag_ids.iter().for_each(|id| w.u32(*id));
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self::default()
    }
}
