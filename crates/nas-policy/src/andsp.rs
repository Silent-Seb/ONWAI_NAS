//! Access network discovery and selection policy (TS 24.526 clause 5.3): the contents of a UE policy
//! part of type ANDSP.
//!
//! Spare bits of an octet with other fields are kept, so what is decoded is written back as it was.

use nas_wire::{Error, Reader, Writer};

use crate::util::{counted, finish, items, put_count, put_lv};

const BAD: Error = Error::Invalid { what: "ANDSP" };

/// A preferred SSID (figure 5.3.2.4c).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PreferredSsid {
    /// The lower the value, the higher the priority.
    pub priority: u8,
    pub ssid: Option<Vec<u8>>,
    pub hessid: Option<[u8; 6]>,
    /// Bits 8 to 3 of the indication octet.
    pub spare: u8,
}

/// A sub entry of a selection criteria set.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SelectionSubEntry {
    Ssid(PreferredSsid),
    RoamingPartner {
        priority: u8,
        fqdn_match: Vec<u8>,
        country: Vec<u8>,
    },
    ProtocolPort {
        protocol: u8,
        ports: Vec<u8>,
    },
    ExcludedSsid(Vec<u8>),
    /// Minimum backhaul threshold, slice-based TNAN list or a reserved set type: the octets.
    Other(Vec<u8>),
}

/// A selection criteria set (figure 5.3.2.4b).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SelectionSet {
    /// 1 preferred SSIDs, 2 preferred roaming partners, 3 protocol and port, 4 excluded SSIDs, 5
    /// minimum backhaul threshold, 6 slice-based TNAN list.
    pub set_type: u8,
    pub entries: Vec<SelectionSubEntry>,
}

/// A selection criteria entry (figure 5.3.2.4a).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SelectionEntry {
    /// The lower the value, the higher the priority; 0 to 31.
    pub priority: u8,
    pub home_network: bool,
    pub maximum_bss_load: Option<u16>,
    /// Bit 8 of octet 14.
    pub spare: bool,
    pub sets: Vec<SelectionSet>,
}

fn read_sub_entry(set_type: u8, r: &mut Reader<'_>) -> Result<SelectionSubEntry, Error> {
    let octets = r.lv()?;
    let mut e = Reader::new(octets);
    let entry = match set_type {
        1 => {
            let priority = e.u8()?;
            let flags = e.u8()?;
            let ssid = if flags & 1 != 0 {
                Some(e.lv()?.to_vec())
            } else {
                None
            };
            let hessid = if flags & 2 != 0 {
                Some(e.array()?)
            } else {
                None
            };
            SelectionSubEntry::Ssid(PreferredSsid {
                priority,
                ssid,
                hessid,
                spare: flags >> 2,
            })
        }
        2 => SelectionSubEntry::RoamingPartner {
            priority: e.u8()?,
            fqdn_match: e.lv()?.to_vec(),
            country: e.lv()?.to_vec(),
        },
        3 => SelectionSubEntry::ProtocolPort {
            protocol: e.u8()?,
            ports: e.lv()?.to_vec(),
        },
        4 => SelectionSubEntry::ExcludedSsid(e.rest().to_vec()),
        _ => SelectionSubEntry::Other(e.rest().to_vec()),
    };
    finish(&e, "selection criteria sub entry")?;
    Ok(entry)
}

fn write_sub_entry(set_type: u8, entry: &SelectionSubEntry, w: &mut Writer) -> Result<(), Error> {
    w.lv(|w| {
        match (set_type, entry) {
            (1, SelectionSubEntry::Ssid(s)) => {
                if s.spare > 0x3F {
                    return Err(BAD);
                }
                w.u8(s.priority);
                w.u8(s.spare << 2 | u8::from(s.hessid.is_some()) << 1 | u8::from(s.ssid.is_some()));
                if let Some(ssid) = &s.ssid {
                    put_lv(w, ssid)?;
                }
                if let Some(hessid) = &s.hessid {
                    w.bytes(hessid);
                }
            }
            (
                2,
                SelectionSubEntry::RoamingPartner {
                    priority,
                    fqdn_match,
                    country,
                },
            ) => {
                w.u8(*priority);
                put_lv(w, fqdn_match)?;
                put_lv(w, country)?;
            }
            (3, SelectionSubEntry::ProtocolPort { protocol, ports }) => {
                w.u8(*protocol);
                put_lv(w, ports)?;
            }
            (4, SelectionSubEntry::ExcludedSsid(ssid)) => w.bytes(ssid),
            (0 | 5.., SelectionSubEntry::Other(octets)) => w.bytes(octets),
            _ => return Err(BAD),
        }
        Ok(())
    })
}

impl SelectionEntry {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let mut e = Reader::new(r.lv_e()?);
        let head = e.u8()?;
        let maximum_bss_load = if head & 0x40 != 0 {
            Some(e.u16()?)
        } else {
            None
        };
        let sets = items(e.rest(), |r| {
            let mut s = Reader::new(r.lv_e()?);
            let head = s.u8()?;
            let set_type = head >> 4;
            let entries = (0..head & 0x0F)
                .map(|_| read_sub_entry(set_type, &mut s))
                .collect::<Result<_, _>>()?;
            finish(&s, "selection criteria set")?;
            Ok(SelectionSet { set_type, entries })
        })?;
        Ok(Self {
            priority: head & 0x1F,
            home_network: head & 0x20 != 0,
            maximum_bss_load,
            spare: head & 0x80 != 0,
            sets,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        if self.priority > 31 {
            return Err(BAD);
        }
        w.lv_e(|w| {
            w.u8(u8::from(self.spare) << 7
                | u8::from(self.maximum_bss_load.is_some()) << 6
                | u8::from(self.home_network) << 5
                | self.priority);
            if let Some(load) = self.maximum_bss_load {
                w.u16(load);
            }
            for set in &self.sets {
                if set.set_type > 15 || set.entries.len() > 15 {
                    return Err(BAD);
                }
                w.lv_e(|w| {
                    w.u8(set.set_type << 4 | set.entries.len() as u8);
                    set.entries
                        .iter()
                        .try_for_each(|e| write_sub_entry(set.set_type, e, w))
                })?;
            }
            Ok(())
        })
    }
}

/// A field of a 3GPP or WLAN location: its type and contents.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LocationField {
    /// 3GPP: 1 TAC, 2 E-UTRA cell, 3 NR cell, ... WLAN: HESSID, SSID, BSSID.
    pub field_type: u8,
    pub contents: Vec<u8>,
}

/// A geographical circle (figure 5.3.2.11a), coded as in TS 23.032.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct GeoArea {
    pub latitude: [u8; 4],
    pub longitude: [u8; 4],
    pub radius: u16,
}

/// The sub entries of a location entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Locations {
    /// Each with its PLMN identity octets.
    ThreeGpp(Vec<([u8; 3], Vec<LocationField>)>),
    Wlan(Vec<Vec<LocationField>>),
    Geo(Vec<Vec<GeoArea>>),
}

fn read_field(r: &mut Reader<'_>) -> Result<LocationField, Error> {
    let mut f = Reader::new(r.lv()?);
    Ok(LocationField {
        field_type: f.u8()?,
        contents: f.rest().to_vec(),
    })
}

fn write_fields(fields: &[LocationField], w: &mut Writer) -> Result<(), Error> {
    put_count(w, fields.len(), 255)?;
    fields.iter().try_for_each(|f| {
        w.lv(|w| {
            w.u8(f.field_type);
            w.bytes(&f.contents);
            Ok(())
        })
    })
}

impl Locations {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let mut e = Reader::new(r.lv_e()?);
        let head = e.u8()?;
        let count = head & 0x3F;
        let mut subs = Vec::new();
        for _ in 0..count {
            subs.push(e.lv_e()?);
        }
        finish(&e, "location entry")?;
        // each sub entry: what `read` takes from it, then nothing
        fn each<'a, T>(
            subs: Vec<&'a [u8]>,
            mut read: impl FnMut(&mut Reader<'a>) -> Result<T, Error>,
        ) -> Result<Vec<T>, Error> {
            subs.into_iter()
                .map(|s| {
                    let mut r = Reader::new(s);
                    let v = read(&mut r)?;
                    finish(&r, "location sub entry")?;
                    Ok(v)
                })
                .collect()
        }
        Ok(match head >> 6 {
            1 => Self::ThreeGpp(each(subs, |r| Ok((r.array()?, counted(r, read_field)?)))?),
            2 => Self::Wlan(each(subs, |r| counted(r, read_field))?),
            3 => Self::Geo(each(subs, |r| {
                counted(r, |r| {
                    Ok(GeoArea {
                        latitude: r.array()?,
                        longitude: r.array()?,
                        radius: r.u16()?,
                    })
                })
            })?),
            _ => return Err(BAD),
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        let (kind, count) = match self {
            Self::ThreeGpp(l) => (1, l.len()),
            Self::Wlan(l) => (2, l.len()),
            Self::Geo(l) => (3, l.len()),
        };
        if count > 63 {
            return Err(BAD);
        }
        w.lv_e(|w| {
            w.u8(kind << 6 | count as u8);
            match self {
                Self::ThreeGpp(l) => l.iter().try_for_each(|(plmn, fields)| {
                    w.lv_e(|w| {
                        w.bytes(plmn);
                        write_fields(fields, w)
                    })
                }),
                Self::Wlan(l) => l
                    .iter()
                    .try_for_each(|fields| w.lv_e(|w| write_fields(fields, w))),
                Self::Geo(l) => l.iter().try_for_each(|areas| {
                    w.lv_e(|w| {
                        put_count(w, areas.len(), 255)?;
                        for a in areas {
                            w.bytes(&a.latitude);
                            w.bytes(&a.longitude);
                            w.u16(a.radius);
                        }
                        Ok(())
                    })
                }),
            }
        })
    }
}

/// A time of day sub field (figure 5.3.2.17).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TimeOfDayField {
    /// 1 time start, 2 time stop, 4 date start, 8 date stop, 16 day of the week.
    pub field_type: u8,
    pub contents: Vec<u8>,
}

/// A WLAN selection policy rule (figure 5.3.2.3).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WlanspRule {
    pub identifier: u8,
    /// The lower the value, the higher the priority.
    pub priority: u8,
    /// Octet 8 without the validity area (bit 7) and time of day (bit 3) indications: bit 8
    /// roaming, bits 6 to 4 the 3GPP, WLAN and geographical location indications.
    pub flags: u8,
    pub selection: Vec<SelectionEntry>,
    pub validity_area: Option<Vec<Locations>>,
    pub time_of_day: Option<Vec<Vec<TimeOfDayField>>>,
}

const VALIDITY: u8 = 0x40;
const TIME_OF_DAY: u8 = 0x04;

/// A two-octet length, a count and that many items, with nothing after them.
fn block<'a, T>(
    r: &mut Reader<'a>,
    item: impl FnMut(&mut Reader<'a>) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let mut b = Reader::new(r.lv_e()?);
    let list = counted(&mut b, item)?;
    finish(&b, "WLANSP rule")?;
    Ok(list)
}

impl WlanspRule {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        let mut e = Reader::new(r.lv_e()?);
        let identifier = e.u8()?;
        let priority = e.u8()?;
        let flags = e.u8()?;
        let selection = block(&mut e, SelectionEntry::read)?;
        let validity_area = if flags & VALIDITY != 0 {
            Some(block(&mut e, Locations::read)?)
        } else {
            None
        };
        let time_of_day = if flags & TIME_OF_DAY != 0 {
            Some(block(&mut e, |r| {
                let mut entry = Reader::new(r.lv_e()?);
                let fields = counted(&mut entry, |r| {
                    let mut f = Reader::new(r.lv()?);
                    Ok(TimeOfDayField {
                        field_type: f.u8()?,
                        contents: f.rest().to_vec(),
                    })
                })?;
                finish(&entry, "time of day entry")?;
                Ok(fields)
            })?)
        } else {
            None
        };
        finish(&e, "WLANSP rule")?;
        Ok(Self {
            identifier,
            priority,
            flags: flags & !(VALIDITY | TIME_OF_DAY),
            selection,
            validity_area,
            time_of_day,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        w.lv_e(|w| {
            let mut flags = self.flags & !(VALIDITY | TIME_OF_DAY);
            if self.validity_area.is_some() {
                flags |= VALIDITY;
            }
            if self.time_of_day.is_some() {
                flags |= TIME_OF_DAY;
            }
            w.bytes(&[self.identifier, self.priority, flags]);
            w.lv_e(|w| {
                put_count(w, self.selection.len(), 255)?;
                self.selection.iter().try_for_each(|s| s.write(w))
            })?;
            if let Some(area) = &self.validity_area {
                w.lv_e(|w| {
                    put_count(w, area.len(), 255)?;
                    area.iter().try_for_each(|a| a.write(w))
                })?;
            }
            if let Some(times) = &self.time_of_day {
                w.lv_e(|w| {
                    put_count(w, times.len(), 255)?;
                    times.iter().try_for_each(|fields| {
                        w.lv_e(|w| {
                            put_count(w, fields.len(), 255)?;
                            fields.iter().try_for_each(|f| {
                                w.lv(|w| {
                                    w.u8(f.field_type);
                                    w.bytes(&f.contents);
                                    Ok(())
                                })
                            })
                        })
                    })
                })?;
            }
            Ok(())
        })
    }
}

/// An entry of the N3AN node selection information (figure 5.3.3.2.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NodeSelection {
    /// The PLMN identity octets; all zero is "any PLMN".
    pub plmn: [u8; 3],
    /// Octet x+9: FQDN format in bits 8 and 7, preference in bit 6, priority in bits 5 to 1.
    pub selection: u8,
    pub extra: Vec<u8>,
}

/// N3AN node configuration information (figure 5.3.3.1.2).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct N3anConfiguration {
    pub node_selection: Vec<NodeSelection>,
    /// The other configurations (home N3IWF and ePDG identifiers, slice-specific prefixes) as
    /// type and contents.
    pub others: Vec<(u8, Vec<u8>)>,
}

impl N3anConfiguration {
    fn read(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let node_selection = items(r.lv_e()?, |r| {
            let mut e = Reader::new(r.lv()?);
            Ok(NodeSelection {
                plmn: e.array()?,
                selection: e.u8()?,
                extra: e.rest().to_vec(),
            })
        })?;
        let others = items(r.rest(), |r| Ok((r.u8()?, r.lv_e()?.to_vec())))?;
        Ok(Self {
            node_selection,
            others,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        w.lv_e(|w| {
            self.node_selection.iter().try_for_each(|n| {
                w.lv(|w| {
                    w.bytes(&n.plmn);
                    w.u8(n.selection);
                    w.bytes(&n.extra);
                    Ok(())
                })
            })
        })?;
        for (kind, contents) in &self.others {
            w.u8(*kind);
            w.lv_e(|w| {
                w.bytes(contents);
                Ok(())
            })?;
        }
        Ok(())
    }
}

/// One ANDSP information (figure 5.3.1.3).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AndspInfo {
    Wlansp(Vec<WlanspRule>),
    N3an(N3anConfiguration),
    /// A reserved type, with its whole first octet.
    Other {
        kind: u8,
        contents: Vec<u8>,
    },
}

/// The ANDSP of one UE policy part.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Andsp(pub Vec<AndspInfo>);

impl Andsp {
    pub fn decode(octets: &[u8]) -> Result<Self, Error> {
        items(octets, |r| {
            let kind = r.u8()?;
            let contents = r.lv_e()?;
            Ok(match kind {
                1 => AndspInfo::Wlansp(items(contents, WlanspRule::read)?),
                2 => AndspInfo::N3an(N3anConfiguration::read(contents)?),
                _ => AndspInfo::Other {
                    kind,
                    contents: contents.to_vec(),
                },
            })
        })
        .map(Self)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        for info in &self.0 {
            match info {
                AndspInfo::Wlansp(rules) => {
                    w.u8(1);
                    w.lv_e(|w| rules.iter().try_for_each(|r| r.write(w)))?;
                }
                AndspInfo::N3an(configuration) => {
                    w.u8(2);
                    w.lv_e(|w| configuration.write(w))?;
                }
                AndspInfo::Other { kind, contents } => {
                    if matches!(kind, 1 | 2) {
                        return Err(BAD);
                    }
                    w.u8(*kind);
                    w.lv_e(|w| {
                        w.bytes(contents);
                        Ok(())
                    })?;
                }
            }
        }
        Ok(w.into_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wlansp_rule() {
        // figures 5.3.2.3, 5.3.2.4 to 5.3.2.4c, 5.3.2.15 to 5.3.2.17: rule 7, priority 1, one SSID
        // criterion for the home network and one time of day entry with a start time
        let octets = [
            0x01, 0x00, 0x1D, // WLANSP, 29 octets
            0x00, 0x1B, 7, 1, 0x04, // rule of 27 octets with time of day
            0x00, 0x0D, 1, // selection criteria: one entry
            0x00, 0x0A, 0x21, // home network, priority 1
            0x00, 0x07, 0x11, // one preferred SSID
            0x05, 2, 0x01, 2, b'a', b'b', // sub entry: priority 2, SSID "ab"
            0x00, 0x07, 1, // time of day: one entry
            0x00, 0x04, 1, // one sub field
            2, 1, 8, // time start
        ];
        let andsp = Andsp::decode(&octets).unwrap();
        let AndspInfo::Wlansp(rules) = &andsp.0[0] else {
            panic!("WLANSP expected");
        };
        assert!(rules[0].selection[0].home_network);
        assert_eq!(rules[0].time_of_day.as_ref().unwrap()[0][0].field_type, 1);
        assert_eq!(andsp.encode().unwrap(), octets);
    }

    #[test]
    fn n3an_configuration_and_location() {
        // figures 5.3.3.1.2 and 5.3.3.2.2: one entry for any PLMN and one other configuration
        let octets = [
            0x02, 0x00, 0x0B, 0x00, 0x05, 4, 0, 0, 0, 0x21, 3, 0x00, 0x01, 9,
        ];
        let andsp = Andsp::decode(&octets).unwrap();
        assert_eq!(andsp.encode().unwrap(), octets);
        // figure 5.3.2.7 and 5.3.2.10: a 3GPP location with one TAC
        let entry = [
            0x00, 0x0C, 0x41, 0x00, 0x09, 0x00, 0xF1, 0x10, 1, 4, 1, 0, 0, 7,
        ];
        let mut r = Reader::new(&entry);
        let location = Locations::read(&mut r).unwrap();
        let mut w = Writer::new();
        location.write(&mut w).unwrap();
        assert_eq!(w.into_vec(), entry);
    }
}
