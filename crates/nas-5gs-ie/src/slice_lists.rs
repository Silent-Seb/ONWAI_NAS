//! Lists keyed by network slice or by closed access group: NSSRG, extended CAG information, NSAG,
//! extended LADN, location and time validity, partial and on-demand NSSAI.
//!
//! An S-NSSAI in these lists is "the length and value part" of clause 9.11.2.8, and a TAI list the
//! length and value part of clause 9.11.3.9.

use nas_common::tai::TaiList;
use nas_common::{Apn, PlmnId};
use nas_wire::{Error, IeValue, Reader, Writer};

use crate::SNssai;

fn read_snssai(r: &mut Reader<'_>) -> Result<SNssai, Error> {
    SNssai::decode(r.lv()?)
}

fn write_snssai(w: &mut Writer, s: &SNssai) -> Result<(), Error> {
    w.lv(|w| s.encode(w))
}

/// Items until the value ends.
fn items<'a, T>(
    value: &'a [u8],
    mut item: impl FnMut(&mut Reader<'a>) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let mut r = Reader::new(value);
    let mut list = Vec::new();
    while !r.is_empty() {
        list.push(item(&mut r)?);
    }
    Ok(list)
}

fn read_time(r: &mut Reader<'_>) -> Result<u64, Error> {
    Ok(u64::from_be_bytes(r.array()?))
}

fn write_time(w: &mut Writer, time: u64) {
    w.bytes(&time.to_be_bytes());
}

fn sample_snssai() -> SNssai {
    SNssai::new(1, Some(0x01_02_03))
}

/// One S-NSSAI and its NSSRG values.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SliceGroups {
    pub snssai: SNssai,
    pub groups: Vec<u8>,
}

/// NSSRG information (clause 9.11.3.82).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct NssrgInformation(pub Vec<SliceGroups>);

impl IeValue for NssrgInformation {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        items(value, |r| {
            let mut entry = Reader::new(r.lv()?);
            Ok(SliceGroups {
                snssai: read_snssai(&mut entry)?,
                groups: entry.rest().to_vec(),
            })
        })
        .map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|s| {
            w.lv(|w| {
                write_snssai(w, &s.snssai)?;
                w.bytes(&s.groups);
                Ok(())
            })
        })
    }

    fn sample(_: usize) -> Self {
        Self(vec![SliceGroups {
            snssai: sample_snssai(),
            groups: vec![1, 2],
        }])
    }
}

/// A time window of a CAG cell: NTP timestamps.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TimePeriod {
    pub start: u64,
    pub stop: u64,
}

/// A CAG-ID with its additional information.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct CagWithInformation {
    pub cag_id: u32,
    /// The indicator octet without bit 1 (TVII), which follows `time_validity`.
    pub indicators: u8,
    pub time_validity: Option<Vec<TimePeriod>>,
    /// Octets this version of the specification does not describe.
    pub extra: Vec<u8>,
}

/// One PLMN of the extended CAG information list.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct CagEntry {
    pub plmn: PlmnId,
    /// The indicator octet without bits 3 (LCI) and 4 (CAILI), which follow the two lists.
    pub indicators: u8,
    pub cag_ids: Option<Vec<u32>>,
    pub with_information: Option<Vec<CagWithInformation>>,
    pub extra: Vec<u8>,
}

impl CagEntry {
    /// The UE may access 5GS only through CAG cells.
    pub fn cag_only(&self) -> bool {
        self.indicators & 0x01 != 0
    }
}

const TVII: u8 = 0x01;
const LCI: u8 = 0x04;
const CAILI: u8 = 0x08;

fn read_cag_with_information(r: &mut Reader<'_>) -> Result<CagWithInformation, Error> {
    let mut r = Reader::new(r.lv_e()?);
    let cag_id = r.u32()?;
    let indicators = r.u8()?;
    let time_validity = if indicators & TVII != 0 {
        let count = r.u8()?;
        let periods = (0..count)
            .map(|_| {
                Ok(TimePeriod {
                    start: read_time(&mut r)?,
                    stop: read_time(&mut r)?,
                })
            })
            .collect::<Result<_, Error>>()?;
        Some(periods)
    } else {
        None
    };
    Ok(CagWithInformation {
        cag_id,
        indicators: indicators & !TVII,
        time_validity,
        extra: r.rest().to_vec(),
    })
}

fn write_cag_with_information(w: &mut Writer, c: &CagWithInformation) -> Result<(), Error> {
    w.lv_e(|w| {
        w.u32(c.cag_id);
        let present = if c.time_validity.is_some() { TVII } else { 0 };
        w.u8(c.indicators & !TVII | present);
        if let Some(periods) = &c.time_validity {
            w.u8(u8::try_from(periods.len()).map_err(|_| Error::TooLong {
                length: periods.len(),
                maximum: 255,
            })?);
            for p in periods {
                write_time(w, p.start);
                write_time(w, p.stop);
            }
        }
        w.bytes(&c.extra);
        Ok(())
    })
}

/// Extended CAG information list (clause 9.11.3.86).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ExtendedCagInformation(pub Vec<CagEntry>);

impl IeValue for ExtendedCagInformation {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        items(value, |r| {
            let mut e = Reader::new(r.lv_e()?);
            let plmn = PlmnId::decode(e.bytes(3)?)?;
            let indicators = e.u8()?;
            let cag_ids = if indicators & LCI != 0 {
                Some(items(e.lv_e()?, |r| r.u32())?)
            } else {
                None
            };
            let with_information = if indicators & CAILI != 0 {
                Some(items(e.lv_e()?, read_cag_with_information)?)
            } else {
                None
            };
            Ok(CagEntry {
                plmn,
                indicators: indicators & !(LCI | CAILI),
                cag_ids,
                with_information,
                extra: e.rest().to_vec(),
            })
        })
        .map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|e| {
            w.lv_e(|w| {
                e.plmn.encode(w)?;
                let lci = if e.cag_ids.is_some() { LCI } else { 0 };
                let caili = if e.with_information.is_some() {
                    CAILI
                } else {
                    0
                };
                w.u8(e.indicators & !(LCI | CAILI) | lci | caili);
                if let Some(ids) = &e.cag_ids {
                    w.lv_e(|w| {
                        ids.iter().for_each(|&id| w.u32(id));
                        Ok(())
                    })?;
                }
                if let Some(list) = &e.with_information {
                    w.lv_e(|w| {
                        list.iter()
                            .try_for_each(|c| write_cag_with_information(w, c))
                    })?;
                }
                w.bytes(&e.extra);
                Ok(())
            })
        })
    }

    fn sample(_: usize) -> Self {
        Self(vec![CagEntry {
            plmn: PlmnId::sample(3),
            indicators: 1,
            cag_ids: Some(vec![7]),
            with_information: Some(vec![CagWithInformation {
                cag_id: 8,
                indicators: 0,
                time_validity: Some(vec![TimePeriod { start: 1, stop: 2 }]),
                extra: Vec::new(),
            }]),
            extra: Vec::new(),
        }])
    }
}

/// One network slice access stratum group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Nsag {
    pub id: u8,
    pub snssais: Vec<SNssai>,
    /// Lower is higher priority.
    pub priority: u8,
    pub tracking_areas: Option<TaiList<3>>,
    pub extra: Vec<u8>,
}

/// NSAG information (clause 9.11.3.87).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct NsagInformation(pub Vec<Nsag>);

impl IeValue for NsagInformation {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        items(value, |r| {
            let mut e = Reader::new(r.lv()?);
            let id = e.u8()?;
            let snssais = items(e.lv()?, read_snssai)?;
            let priority = e.u8()?;
            let tracking_areas = if e.is_empty() {
                None
            } else {
                Some(TaiList::decode(e.lv()?)?)
            };
            Ok(Nsag {
                id,
                snssais,
                priority,
                tracking_areas,
                extra: e.rest().to_vec(),
            })
        })
        .map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|n| {
            if n.tracking_areas.is_none() && !n.extra.is_empty() {
                return Err(Error::Invalid {
                    what: "NSAG octets without a TAI list",
                });
            }
            w.lv(|w| {
                w.u8(n.id);
                w.lv(|w| n.snssais.iter().try_for_each(|s| write_snssai(w, s)))?;
                w.u8(n.priority);
                if let Some(list) = &n.tracking_areas {
                    w.lv(|w| list.encode(w))?;
                }
                w.bytes(&n.extra);
                Ok(())
            })
        })
    }

    fn sample(_: usize) -> Self {
        Self(vec![Nsag {
            id: 1,
            snssais: vec![sample_snssai()],
            priority: 2,
            tracking_areas: Some(TaiList::sample(7)),
            extra: Vec::new(),
        }])
    }
}

/// One LADN of the extended list: DNN, S-NSSAI and tracking areas.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ExtendedLadn {
    pub dnn: Apn,
    pub snssai: SNssai,
    pub tracking_areas: TaiList<3>,
}

/// Extended LADN information (clause 9.11.3.96).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ExtendedLadnInformation(pub Vec<ExtendedLadn>);

impl IeValue for ExtendedLadnInformation {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        items(value, |r| {
            Ok(ExtendedLadn {
                dnn: Apn::decode(r.lv()?)?,
                snssai: read_snssai(r)?,
                tracking_areas: TaiList::decode(r.lv()?)?,
            })
        })
        .map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|l| {
            w.lv(|w| l.dnn.encode(w))?;
            write_snssai(w, &l.snssai)?;
            w.lv(|w| l.tracking_areas.encode(w))
        })
    }

    fn sample(_: usize) -> Self {
        Self(vec![ExtendedLadn {
            dnn: Apn::sample(9),
            snssai: sample_snssai(),
            tracking_areas: TaiList::sample(7),
        }])
    }
}

/// An NR cell global identity: the cell identity (36 bits and 4 spare bits) and the PLMN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct NrCgi {
    pub cell: [u8; 5],
    pub plmn: PlmnId,
}

impl NrCgi {
    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(Self {
            cell: r.array()?,
            plmn: PlmnId::decode(r.bytes(3)?)?,
        })
    }

    pub(crate) fn write(&self, w: &mut Writer) -> Result<(), Error> {
        w.bytes(&self.cell);
        self.plmn.encode(w)
    }

    pub(crate) fn sample() -> Self {
        Self {
            cell: [0, 0, 0, 0, 0x10],
            plmn: PlmnId::sample(3),
        }
    }

    /// The 36-bit NR cell identity.
    pub fn cell_identity(&self) -> u64 {
        self.cell.iter().fold(0, |v, &o| v << 8 | u64::from(o)) >> 4
    }
}

/// Where one S-NSSAI is valid.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SliceLocation {
    pub snssai: SNssai,
    pub cells: Vec<NrCgi>,
}

/// S-NSSAI location validity information (clause 9.11.3.100).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SliceLocationValidity(pub Vec<SliceLocation>);

impl IeValue for SliceLocationValidity {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        items(value, |r| {
            let mut e = Reader::new(r.lv_e()?);
            let snssai = read_snssai(&mut e)?;
            let count = e.u16()?;
            let cells = (0..count)
                .map(|_| NrCgi::read(&mut e))
                .collect::<Result<_, Error>>()?;
            if !e.is_empty() {
                return Err(Error::Invalid {
                    what: "number of NR CGIs",
                });
            }
            Ok(SliceLocation { snssai, cells })
        })
        .map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|l| {
            w.lv_e(|w| {
                write_snssai(w, &l.snssai)?;
                w.u16(u16::try_from(l.cells.len()).map_err(|_| Error::TooLong {
                    length: l.cells.len(),
                    maximum: usize::from(u16::MAX),
                })?);
                l.cells.iter().try_for_each(|c| c.write(w))
            })
        })
    }

    fn sample(_: usize) -> Self {
        Self(vec![SliceLocation {
            snssai: sample_snssai(),
            cells: vec![NrCgi::sample()],
        }])
    }
}

/// How often a time window repeats, and until when.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Recurrence {
    /// The whole octet: the pattern in bits 4 to 1.
    pub pattern: u8,
    /// Absent: repeated indefinitely.
    pub end: Option<u64>,
}

/// A time window of a network slice.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TimeWindow {
    pub start: u64,
    pub stop: u64,
    pub recurrence: Option<Recurrence>,
}

fn read_window(r: &mut Reader<'_>) -> Result<TimeWindow, Error> {
    let mut r = Reader::new(r.lv()?);
    let start = read_time(&mut r)?;
    let stop = read_time(&mut r)?;
    let recurrence = if r.is_empty() {
        None
    } else {
        let pattern = r.u8()?;
        let end = if r.is_empty() {
            None
        } else {
            Some(read_time(&mut r)?)
        };
        Some(Recurrence { pattern, end })
    };
    if !r.is_empty() {
        return Err(Error::Invalid {
            what: "time window",
        });
    }
    Ok(TimeWindow {
        start,
        stop,
        recurrence,
    })
}

fn write_window(w: &mut Writer, t: &TimeWindow) -> Result<(), Error> {
    w.lv(|w| {
        write_time(w, t.start);
        write_time(w, t.stop);
        if let Some(r) = t.recurrence {
            w.u8(r.pattern);
            if let Some(end) = r.end {
                write_time(w, end);
            }
        }
        Ok(())
    })
}

/// When one S-NSSAI is available.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SliceTimes {
    pub snssai: SNssai,
    pub windows: Vec<TimeWindow>,
}

/// S-NSSAI time validity information (clause 9.11.3.101).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SliceTimeValidity(pub Vec<SliceTimes>);

impl IeValue for SliceTimeValidity {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        items(value, |r| {
            let mut e = Reader::new(r.lv()?);
            let snssai = read_snssai(&mut e)?;
            let windows = items(e.lv()?, read_window)?;
            if !e.is_empty() {
                return Err(Error::Invalid {
                    what: "S-NSSAI time validity information",
                });
            }
            Ok(SliceTimes { snssai, windows })
        })
        .map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|s| {
            w.lv(|w| {
                write_snssai(w, &s.snssai)?;
                w.lv(|w| s.windows.iter().try_for_each(|t| write_window(w, t)))
            })
        })
    }

    fn sample(_: usize) -> Self {
        Self(vec![SliceTimes {
            snssai: sample_snssai(),
            windows: vec![TimeWindow {
                start: 1,
                stop: 2,
                recurrence: Some(Recurrence {
                    pattern: 2,
                    end: Some(3),
                }),
            }],
        }])
    }
}

/// One S-NSSAI of the partial NSSAI and where it is supported.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PartialSlice {
    pub snssai: SNssai,
    /// `None` for an empty partial TAI list.
    pub tracking_areas: Option<TaiList<3>>,
}

/// Partial NSSAI (clause 9.11.3.103).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct PartialNssai(pub Vec<PartialSlice>);

impl IeValue for PartialNssai {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        items(value, |r| {
            let snssai = read_snssai(r)?;
            let list = r.lv()?;
            let tracking_areas = if list.is_empty() {
                None
            } else {
                Some(TaiList::decode(list)?)
            };
            Ok(PartialSlice {
                snssai,
                tracking_areas,
            })
        })
        .map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|s| {
            write_snssai(w, &s.snssai)?;
            w.lv(|w| s.tracking_areas.as_ref().map_or(Ok(()), |l| l.encode(w)))
        })
    }

    fn sample(_: usize) -> Self {
        Self(vec![PartialSlice {
            snssai: sample_snssai(),
            tracking_areas: Some(TaiList::sample(7)),
        }])
    }
}

/// One on-demand S-NSSAI.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct OnDemandSlice {
    pub snssai: SNssai,
    /// Slice deregistration inactivity timer in seconds (24 bits).
    pub inactivity_seconds: Option<u32>,
}

/// On-demand NSSAI (clause 9.11.3.108).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct OnDemandNssai(pub Vec<OnDemandSlice>);

impl IeValue for OnDemandNssai {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        items(value, |r| {
            let mut e = Reader::new(r.lv()?);
            let snssai = read_snssai(&mut e)?;
            let inactivity_seconds = if e.is_empty() { None } else { Some(e.u24()?) };
            if !e.is_empty() {
                return Err(Error::Invalid {
                    what: "on-demand S-NSSAI",
                });
            }
            Ok(OnDemandSlice {
                snssai,
                inactivity_seconds,
            })
        })
        .map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|s| {
            w.lv(|w| {
                write_snssai(w, &s.snssai)?;
                if let Some(t) = s.inactivity_seconds {
                    if t > 0x00FF_FFFF {
                        return Err(Error::Invalid {
                            what: "slice deregistration inactivity timer",
                        });
                    }
                    w.u24(t);
                }
                Ok(())
            })
        })
    }

    fn sample(_: usize) -> Self {
        Self(vec![OnDemandSlice {
            snssai: sample_snssai(),
            inactivity_seconds: Some(3600),
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip<T: IeValue + std::fmt::Debug>(value: &[u8]) -> T {
        let decoded = T::decode(value).unwrap();
        let mut w = Writer::new();
        decoded.encode(&mut w).unwrap();
        assert_eq!(w.into_vec(), value);
        decoded
    }

    #[test]
    fn nssrg_on_demand_and_partial() {
        // S-NSSAI length 1 (SST 1), NSSRG values 5 and 6
        let n: NssrgInformation = round_trip(&[4, 1, 1, 5, 6]);
        assert_eq!(n.0[0].groups, [5, 6]);
        // S-NSSAI, then a timer of 0x000E10 seconds; the second entry has none
        let d: OnDemandNssai = round_trip(&[5, 1, 1, 0, 0x0E, 0x10, 2, 1, 2]);
        assert_eq!(d.0[0].inactivity_seconds, Some(3600));
        assert_eq!(d.0[1].inactivity_seconds, None);
        let p: PartialNssai = round_trip(&[1, 1, 0]);
        assert_eq!(p.0[0].tracking_areas, None);
        assert!(OnDemandNssai::decode(&[3, 1, 1, 9]).is_err());
    }

    #[test]
    fn extended_cag_entry() {
        // figures 9.11.3.86.2 to 9.11.3.86.5: PLMN 001/01, CAG only, one CAG-ID without and one
        // with a time period
        // lengths: entry 36 = PLMN and indicators 4, first list 2 + 4, second list 2 + 24
        let mut octets = vec![0x00, 0x24, 0x00, 0xF1, 0x10, 0x0D, 0x00, 0x04, 0, 0, 0, 7];
        // the second list: one item of 22 octets, with one time period
        octets.extend([0x00, 0x18, 0x00, 0x16, 0, 0, 0, 8, 0x01, 0x01]);
        octets.extend(1u64.to_be_bytes());
        octets.extend(2u64.to_be_bytes());
        let list: ExtendedCagInformation = round_trip(&octets);
        let entry = &list.0[0];
        assert!(entry.cag_only());
        assert_eq!(entry.cag_ids.as_deref(), Some(&[7][..]));
        let info = &entry.with_information.as_ref().unwrap()[0];
        assert_eq!(info.cag_id, 8);
        assert_eq!(info.time_validity.as_ref().unwrap()[0].stop, 2);
    }

    #[test]
    fn validity_and_groups() {
        // figure 9.11.3.100: one cell, identity 1
        let mut location = vec![0x00, 0x0C, 1, 1, 0x00, 0x01];
        location.extend([0, 0, 0, 0, 0x10, 0x00, 0xF1, 0x10]);
        let v: SliceLocationValidity = round_trip(&location);
        assert_eq!(v.0[0].cells[0].cell_identity(), 1);
        // one window without recurrence
        let mut time = vec![20, 1, 1, 17, 16];
        time.extend(1u64.to_be_bytes());
        time.extend(2u64.to_be_bytes());
        let t: SliceTimeValidity = round_trip(&time);
        assert_eq!(t.0[0].windows[0].recurrence, None);
        // NSAG 1, one S-NSSAI, priority 9, no TAI list
        let g: NsagInformation = round_trip(&[5, 1, 2, 1, 1, 9]);
        assert_eq!((g.0[0].id, g.0[0].priority), (1, 9));
    }
    #[test]
    fn extended_ladn() {
        // clause 9.11.3.96: DNN "a", S-NSSAI SST 1, one TAI (PLMN 001/01, TAC 7) behind its length
        let l: ExtendedLadnInformation =
            round_trip(&[2, 1, b'a', 1, 1, 7, 0x00, 0x00, 0xF1, 0x10, 0, 0, 7]);
        assert_eq!(l.0[0].snssai, SNssai::new(1, None));
    }
}
