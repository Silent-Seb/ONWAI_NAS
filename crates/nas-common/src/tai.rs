//! Tracking area identities and the partial lists they are sent in (TS 24.501 clauses 9.11.3.8, 9.11.3.9 and 9.11.3.49; TS 24.301
//! clause 9.9.3.33). The tracking area code has three octets in 5GS and two in EPS: `TAC` is that number.

use nas_wire::{Error, IeValue, Reader, Writer};

use crate::PlmnId;

const BAD: Error = Error::Invalid {
    what: "tracking area identity list",
};

fn read_tac<const TAC: usize>(r: &mut Reader<'_>) -> Result<u32, Error> {
    Ok(r.bytes(TAC)?.iter().fold(0, |v, &b| v << 8 | u32::from(b)))
}

fn write_tac<const TAC: usize>(w: &mut Writer, tac: u32) -> Result<(), Error> {
    if tac >= 1 << (8 * TAC) {
        return Err(Error::Invalid {
            what: "tracking area code",
        });
    }
    w.bytes(&tac.to_be_bytes()[4 - TAC..]);
    Ok(())
}

/// A tracking area identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Tai<const TAC: usize> {
    pub plmn: PlmnId,
    pub tac: u32,
}

/// 5GS tracking area identity.
pub type Tai5gs = Tai<3>;
/// EPS tracking area identity.
pub type TaiEps = Tai<2>;

impl<const TAC: usize> IeValue for Tai<TAC> {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let tai = Self {
            plmn: PlmnId::read(&mut r)?,
            tac: read_tac::<TAC>(&mut r)?,
        };
        if r.is_empty() { Ok(tai) } else { Err(BAD) }
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.plmn.write(w);
        write_tac::<TAC>(w, self.tac)
    }

    fn sample(_: usize) -> Self {
        Self {
            plmn: PlmnId::sample(3),
            tac: 1,
        }
    }
}

/// One partial list; a list holds 1 to 16 elements.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum PartialList<const TAC: usize> {
    /// Type "00": codes of one PLMN.
    Codes { plmn: PlmnId, tacs: Vec<u32> },
    /// Type "01": `count` consecutive codes of one PLMN from `first`.
    Consecutive { plmn: PlmnId, first: u32, count: u8 },
    /// Type "10": identities of different PLMNs.
    Identities(Vec<Tai<TAC>>),
    /// Type "11" (service area list only): all tracking areas of the PLMNs of the registration area.
    AllOfPlmn(PlmnId),
}

impl<const TAC: usize> PartialList<TAC> {
    /// Reads one partial list and returns it with bit 8 of its first octet.
    fn read(r: &mut Reader<'_>) -> Result<(bool, Self), Error> {
        let head = r.u8()?;
        let count = (head & 0x1F) + 1;
        let list = match head >> 5 & 0x03 {
            0 => {
                let plmn = PlmnId::read(r)?;
                let tacs = (0..count)
                    .map(|_| read_tac::<TAC>(r))
                    .collect::<Result<_, _>>()?;
                Self::Codes { plmn, tacs }
            }
            1 => Self::Consecutive {
                plmn: PlmnId::read(r)?,
                first: read_tac::<TAC>(r)?,
                count,
            },
            2 => Self::Identities(
                (0..count)
                    .map(|_| {
                        Ok(Tai {
                            plmn: PlmnId::read(r)?,
                            tac: read_tac::<TAC>(r)?,
                        })
                    })
                    .collect::<Result<_, Error>>()?,
            ),
            _ => Self::AllOfPlmn(PlmnId::read(r)?),
        };
        Ok((head & 0x80 != 0, list))
    }

    fn write(&self, w: &mut Writer, bit8: bool) -> Result<(), Error> {
        let (kind, count) = match self {
            Self::Codes { tacs, .. } => (0, tacs.len()),
            Self::Consecutive { count, .. } => (1, usize::from(*count)),
            Self::Identities(ids) => (2, ids.len()),
            Self::AllOfPlmn(_) => (3, 1),
        };
        if !(1..=32).contains(&count) {
            return Err(BAD);
        }
        w.u8(u8::from(bit8) << 7 | kind << 5 | (count - 1) as u8);
        match self {
            Self::Codes { plmn, tacs } => {
                plmn.write(w);
                tacs.iter().try_for_each(|&t| write_tac::<TAC>(w, t))?;
            }
            Self::Consecutive { plmn, first, .. } => {
                plmn.write(w);
                write_tac::<TAC>(w, *first)?;
            }
            Self::Identities(ids) => {
                for tai in ids {
                    tai.plmn.write(w);
                    write_tac::<TAC>(w, tai.tac)?;
                }
            }
            Self::AllOfPlmn(plmn) => plmn.write(w),
        }
        Ok(())
    }

    /// The identities the partial list names (none for "all of a PLMN").
    pub fn identities(&self) -> Vec<Tai<TAC>> {
        match self {
            Self::Codes { plmn, tacs } => {
                tacs.iter().map(|&tac| Tai { plmn: *plmn, tac }).collect()
            }
            Self::Consecutive { plmn, first, count } => (0..u32::from(*count))
                .map(|i| Tai {
                    plmn: *plmn,
                    tac: first.wrapping_add(i) & (u32::MAX >> (32 - 8 * TAC)),
                })
                .collect(),
            Self::Identities(ids) => ids.clone(),
            Self::AllOfPlmn(_) => Vec::new(),
        }
    }
}

/// A tracking area identity list: one or more partial lists.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct TaiList<const TAC: usize>(pub Vec<PartialList<TAC>>);

/// A service area list: partial lists that are all allowed or all non-allowed.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ServiceAreaList<const TAC: usize> {
    /// The tracking areas are the non-allowed area, not the allowed one.
    pub non_allowed: bool,
    pub lists: Vec<PartialList<TAC>>,
}

fn read_lists<const TAC: usize>(value: &[u8]) -> Result<Vec<(bool, PartialList<TAC>)>, Error> {
    let mut r = Reader::new(value);
    let mut lists = Vec::new();
    while !r.is_empty() {
        lists.push(PartialList::read(&mut r)?);
    }
    if lists.is_empty() {
        Err(BAD)
    } else {
        Ok(lists)
    }
}

fn sample_list<const TAC: usize>() -> PartialList<TAC> {
    PartialList::Codes {
        plmn: PlmnId::sample(3),
        tacs: vec![1],
    }
}

impl<const TAC: usize> IeValue for TaiList<TAC> {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let lists = read_lists::<TAC>(value)?;
        if lists
            .iter()
            .any(|(_, l)| matches!(l, PartialList::AllOfPlmn(_)))
        {
            return Err(BAD);
        }
        Ok(Self(lists.into_iter().map(|(_, l)| l).collect()))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|l| l.write(w, false))
    }

    fn sample(_: usize) -> Self {
        Self(vec![sample_list()])
    }
}

impl<const TAC: usize> IeValue for ServiceAreaList<TAC> {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let lists = read_lists::<TAC>(value)?;
        // "the Allowed type fields in all the partial service area lists shall have the same value"
        let non_allowed = lists[0].0;
        if lists.iter().any(|&(b, _)| b != non_allowed) {
            return Err(BAD);
        }
        Ok(Self {
            non_allowed,
            lists: lists.into_iter().map(|(_, l)| l).collect(),
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.lists
            .iter()
            .try_for_each(|l| l.write(w, self.non_allowed))
    }

    fn sample(_: usize) -> Self {
        Self {
            non_allowed: false,
            lists: vec![sample_list()],
        }
    }
}
