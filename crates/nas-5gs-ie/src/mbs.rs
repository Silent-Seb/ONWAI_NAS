//! MBS containers (clauses 9.11.4.30 and 9.11.4.31).

use nas_common::tai::TaiList;
use nas_wire::{Error, IeValue, Reader, Writer};

use crate::NrCgi;

fn invalid(what: &'static str) -> Error {
    Error::Invalid { what }
}

fn put_lv(w: &mut Writer, value: &[u8]) -> Result<(), Error> {
    w.lv(|w| {
        w.bytes(value);
        Ok(())
    })
}

/// The multicast MBS session identity.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum MbsSessionId {
    /// The TMGI from its length octet's value (TS 24.008 clause 10.5.6.13).
    Tmgi(Vec<u8>),
    /// Source and destination address, 4 octets each for IPv4 (type 2), 16 for IPv6 (type 3).
    SourceSpecific {
        source: Vec<u8>,
        destination: Vec<u8>,
    },
}

/// One multicast MBS session the UE wants to join or leave.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MbsRequest {
    /// Octet 4: the session ID type in bits 2 and 1, the operation in bits 4 and 3.
    pub flags: u8,
    pub session: MbsSessionId,
}

/// Requested MBS container (clause 9.11.4.30).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct RequestedMbsContainer(pub Vec<MbsRequest>);

impl IeValue for RequestedMbsContainer {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            let flags = r.u8()?;
            let session = match flags & 3 {
                1 => MbsSessionId::Tmgi(r.lv()?.to_vec()),
                t @ (2 | 3) => {
                    let n = if t == 2 { 4 } else { 16 };
                    MbsSessionId::SourceSpecific {
                        source: r.bytes(n)?.to_vec(),
                        destination: r.bytes(n)?.to_vec(),
                    }
                }
                _ => return Err(invalid("multicast MBS session ID type")),
            };
            list.push(MbsRequest { flags, session });
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for m in &self.0 {
            w.u8(m.flags);
            match &m.session {
                MbsSessionId::Tmgi(tmgi) if m.flags & 3 == 1 => put_lv(w, tmgi)?,
                MbsSessionId::SourceSpecific {
                    source,
                    destination,
                } if matches!(
                    (m.flags & 3, source.len(), destination.len()),
                    (2, 4, 4) | (3, 16, 16)
                ) =>
                {
                    w.bytes(source);
                    w.bytes(destination);
                }
                _ => return Err(invalid("multicast MBS session information")),
            }
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![MbsRequest {
            flags: 0x05,
            session: MbsSessionId::Tmgi(vec![1, 2, 3]),
        }])
    }
}

/// The MBS timer of a received session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MbsTimer {
    /// Coded as the time zone and time of TS 24.008 clause 10.5.3.9, octets 2 to 7.
    Start([u8; 6]),
    /// Octet 3 of GPRS timer 3.
    BackOff(u8),
}

/// One MBS security keys set. `Debug` does not show the keys.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct MbsKeys {
    /// 24 bits.
    pub key_domain_id: u32,
    pub msk_id: u32,
    pub msk: [u8; 16],
    /// MTK ID and encrypted MTK.
    pub mtk: Option<(u16, [u8; 16])>,
    /// The spare bits 8 to 2 of the indication octet.
    pub spare: u8,
}

impl std::fmt::Debug for MbsKeys {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MbsKeys")
            .field("key_domain_id", &self.key_domain_id)
            .field("msk_id", &self.msk_id)
            .field("mtk_id", &self.mtk.map(|(id, _)| id))
            .finish_non_exhaustive()
    }
}

/// One entry of the received MBS container.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct MbsInformation {
    /// MBS decision, bits 3 to 1 of octet 4.
    pub decision: u8,
    /// Rejection cause, bits 8 to 6 of octet 4.
    pub rejection_cause: u8,
    /// The spare bits 8 to 6 of octet 5.
    pub spare: u8,
    /// The TMGI from its length octet's value.
    pub tmgi: Vec<u8>,
    /// Source and destination address: both IPv4 or both IPv6.
    pub addresses: Option<(Vec<u8>, Vec<u8>)>,
    /// Bit 5 of octet 5: the addresses are IPv6. Kept also without addresses.
    pub ipv6: bool,
    pub tracking_areas: Option<TaiList<3>>,
    pub cells: Option<Vec<NrCgi>>,
    pub timer: Option<MbsTimer>,
    pub keys: Option<Vec<MbsKeys>>,
}

fn read_information(r: &mut Reader<'_>) -> Result<MbsInformation, Error> {
    let first = r.u8()?;
    let second = r.u8()?;
    let tmgi = r.lv()?.to_vec();
    let ipv6 = second & 0x10 != 0;
    let addresses = if second & 0x01 != 0 {
        let n = if ipv6 { 16 } else { 4 };
        Some((r.bytes(n)?.to_vec(), r.bytes(n)?.to_vec()))
    } else {
        None
    };
    let area = first >> 3 & 3;
    let tracking_areas = if area & 1 != 0 {
        Some(TaiList::decode(r.lv()?)?)
    } else {
        None
    };
    let cells = if area & 2 != 0 {
        let mut list = Reader::new(r.lv()?);
        let mut cells = Vec::new();
        while !list.is_empty() {
            cells.push(NrCgi::read(&mut list)?);
        }
        Some(cells)
    } else {
        None
    };
    let timer = match second >> 1 & 3 {
        0 => None,
        1 => Some(MbsTimer::Start(r.array()?)),
        2 => Some(MbsTimer::BackOff(r.u8()?)),
        _ => return Err(invalid("MBS timer indication")),
    };
    let keys = if second & 0x08 != 0 {
        let count = r.u8()?;
        let mut sets = Vec::new();
        for _ in 0..count {
            let indication = r.u8()?;
            sets.push(MbsKeys {
                key_domain_id: r.u24()?,
                msk_id: r.u32()?,
                msk: r.array()?,
                mtk: if indication & 1 != 0 {
                    Some((r.u16()?, r.array()?))
                } else {
                    None
                },
                spare: indication >> 1,
            });
        }
        Some(sets)
    } else {
        None
    };
    Ok(MbsInformation {
        decision: first & 7,
        rejection_cause: first >> 5,
        spare: second >> 5,
        tmgi,
        addresses,
        ipv6,
        tracking_areas,
        cells,
        timer,
        keys,
    })
}

fn write_information(w: &mut Writer, m: &MbsInformation) -> Result<(), Error> {
    let n = if m.ipv6 { 16 } else { 4 };
    if m.decision > 7
        || m.rejection_cause > 7
        || m.spare > 7
        || m.addresses
            .as_ref()
            .is_some_and(|(s, d)| s.len() != n || d.len() != n)
    {
        return Err(invalid("received MBS information"));
    }
    let area = u8::from(m.tracking_areas.is_some()) | u8::from(m.cells.is_some()) << 1;
    w.u8(m.rejection_cause << 5 | area << 3 | m.decision);
    let timer = match m.timer {
        None => 0,
        Some(MbsTimer::Start(_)) => 1,
        Some(MbsTimer::BackOff(_)) => 2,
    };
    w.u8(m.spare << 5
        | u8::from(m.ipv6) << 4
        | u8::from(m.keys.is_some()) << 3
        | timer << 1
        | u8::from(m.addresses.is_some()));
    put_lv(w, &m.tmgi)?;
    if let Some((source, destination)) = &m.addresses {
        w.bytes(source);
        w.bytes(destination);
    }
    if let Some(list) = &m.tracking_areas {
        w.lv(|w| list.encode(w))?;
    }
    if let Some(cells) = &m.cells {
        w.lv(|w| cells.iter().try_for_each(|c| c.write(w)))?;
    }
    match m.timer {
        Some(MbsTimer::Start(t)) => w.bytes(&t),
        Some(MbsTimer::BackOff(t)) => w.u8(t),
        None => {}
    }
    if let Some(sets) = &m.keys {
        w.u8(u8::try_from(sets.len()).map_err(|_| Error::TooLong {
            length: sets.len(),
            maximum: 255,
        })?);
        for k in sets {
            if k.spare > 0x7F || k.key_domain_id > 0x00FF_FFFF {
                return Err(invalid("MBS security keys set"));
            }
            w.u8(k.spare << 1 | u8::from(k.mtk.is_some()));
            w.u24(k.key_domain_id);
            w.u32(k.msk_id);
            w.bytes(&k.msk);
            if let Some((id, mtk)) = &k.mtk {
                w.u16(*id);
                w.bytes(mtk);
            }
        }
    }
    Ok(())
}

/// Received MBS container (clause 9.11.4.31).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ReceivedMbsContainer(pub Vec<MbsInformation>);

impl IeValue for ReceivedMbsContainer {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            list.push(read_information(&mut r)?);
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|m| write_information(w, m))
    }

    fn sample(_: usize) -> Self {
        Self(vec![MbsInformation {
            decision: 2,
            tmgi: vec![1, 2, 3],
            addresses: Some((vec![192, 0, 2, 1], vec![232, 0, 0, 1])),
            tracking_areas: Some(TaiList::sample(7)),
            cells: Some(vec![NrCgi::sample()]),
            timer: Some(MbsTimer::BackOff(0x21)),
            keys: Some(vec![MbsKeys {
                msk_id: 1,
                mtk: Some((2, [3; 16])),
                ..MbsKeys::default()
            }]),
            ..MbsInformation::default()
        }])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mbs_containers() {
        // figure 9.11.4.30.2: join (operation 1) by TMGI (type 1)
        let octets = [0x05, 3, 1, 2, 3];
        let request = RequestedMbsContainer::decode(&octets).unwrap();
        assert_eq!(request, RequestedMbsContainer::sample(0));
        // figure 9.11.4.31.2: join rejected, cause 1, back-off timer
        let octets = [0x23, 0x04, 3, 1, 2, 3, 0x21];
        let received = ReceivedMbsContainer::decode(&octets).unwrap();
        assert_eq!(received.0[0].decision, 3);
        assert_eq!(received.0[0].rejection_cause, 1);
        assert_eq!(received.0[0].timer, Some(MbsTimer::BackOff(0x21)));
        let mut w = Writer::new();
        received.encode(&mut w).unwrap();
        assert_eq!(w.into_vec(), octets);
    }
}
