//! Information elements of the UE policy delivery service (TS 24.501 clause D.6).

use nas_common::PlmnId;
use nas_wire::{Error, IeValue, Reader, Writer};

/// Reads items until the reader is empty.
fn all<T>(
    r: &mut Reader<'_>,
    mut one: impl FnMut(&mut Reader<'_>) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let mut list = Vec::new();
    while !r.is_empty() {
        list.push(one(r)?);
    }
    Ok(list)
}

/// One part of a UE policy section: URSP, ANDSP, V2XP, ... (contents as in TS 24.526 and others).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UePolicyPart {
    /// Bits 4 to 1: 1 URSP, 2 ANDSP, 3 V2XP, 4 ProSeP, 5 A2XP, 6 RSLPP.
    pub part_type: u8,
    pub contents: Vec<u8>,
}

/// One instruction: the policy section `upsc` is to hold `parts`; no parts delete it.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Instruction {
    pub upsc: u16,
    pub parts: Vec<UePolicyPart>,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SectionSublist {
    pub plmn: PlmnId,
    pub instructions: Vec<Instruction>,
}

/// UE policy section management list (clause D.6.2).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UePolicySectionManagementList(pub Vec<SectionSublist>);

impl IeValue for UePolicySectionManagementList {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let part = |r: &mut Reader<'_>| {
            let mut p = Reader::new(r.lv_e()?);
            Ok(UePolicyPart {
                part_type: p.u8()? & 0x0F,
                contents: p.rest().to_vec(),
            })
        };
        let instruction = |r: &mut Reader<'_>| {
            let mut i = Reader::new(r.lv_e()?);
            Ok(Instruction {
                upsc: i.u16()?,
                parts: all(&mut i, part)?,
            })
        };
        let list = all(&mut Reader::new(value), |r| {
            let mut s = Reader::new(r.lv_e()?);
            Ok(SectionSublist {
                plmn: PlmnId::read(&mut s)?,
                instructions: all(&mut s, instruction)?,
            })
        })?;
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for sublist in &self.0 {
            w.lv_e(|w| {
                sublist.plmn.write(w);
                for i in &sublist.instructions {
                    w.lv_e(|w| {
                        w.u16(i.upsc);
                        for p in &i.parts {
                            w.lv_e(|w| {
                                w.u8(p.part_type & 0x0F);
                                w.bytes(&p.contents);
                                Ok(())
                            })?;
                        }
                        Ok(())
                    })?;
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![SectionSublist {
            plmn: PlmnId::sample(3),
            instructions: vec![Instruction {
                upsc: 1,
                parts: Vec::new(),
            }],
        }])
    }
}

/// An instruction that the UE could not execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FailedInstruction {
    pub upsc: u16,
    /// Position of the instruction in the sublist, from 1.
    pub order: u16,
    /// 0x6F: protocol error, unspecified (the only defined value).
    pub cause: u8,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct SectionSubresult {
    pub plmn: PlmnId,
    pub results: Vec<FailedInstruction>,
}

/// UE policy section management result (clause D.6.3).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UePolicySectionManagementResult(pub Vec<SectionSubresult>);

impl IeValue for UePolicySectionManagementResult {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let list = all(&mut Reader::new(value), |r| {
            let count = r.u8()?;
            let plmn = PlmnId::read(r)?;
            let results = (0..count)
                .map(|_| {
                    Ok(FailedInstruction {
                        upsc: r.u16()?,
                        order: r.u16()?,
                        cause: r.u8()?,
                    })
                })
                .collect::<Result<_, Error>>()?;
            Ok(SectionSubresult { plmn, results })
        })?;
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for s in &self.0 {
            let count = u8::try_from(s.results.len()).map_err(|_| Error::Invalid {
                what: "number of results",
            })?;
            w.u8(count);
            s.plmn.write(w);
            for f in &s.results {
                w.u16(f.upsc);
                w.u16(f.order);
                w.u8(f.cause);
            }
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![SectionSubresult {
            plmn: PlmnId::sample(3),
            results: vec![FailedInstruction {
                upsc: 1,
                order: 1,
                cause: 0x6F,
            }],
        }])
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UpsiSublist {
    pub plmn: PlmnId,
    pub upscs: Vec<u16>,
}

/// UPSI list (clause D.6.4): the policy sections the UE has stored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct UpsiList(pub Vec<UpsiSublist>);

impl IeValue for UpsiList {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let list = all(&mut Reader::new(value), |r| {
            let mut s = Reader::new(r.lv_e()?);
            Ok(UpsiSublist {
                plmn: PlmnId::read(&mut s)?,
                upscs: all(&mut s, |r| r.u16())?,
            })
        })?;
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for s in &self.0 {
            w.lv_e(|w| {
                s.plmn.write(w);
                s.upscs.iter().for_each(|u| w.u16(*u));
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(len: usize) -> Self {
        if len == 0 {
            return Self::default();
        }
        Self(vec![UpsiSublist {
            plmn: PlmnId::sample(3),
            upscs: vec![1; len.saturating_sub(5) / 2],
        }])
    }
}

nas_common::bits_ie!(
    /// UE policy classmark (clause D.6.5).
    UePolicyClassmark, {
        ANDSP = (0, 1) => "ANDSP supported",
        URSP_IN_EPS = (0, 2) => "URSP provisioning in EPS supported",
        VPS_URSP = (0, 3) => "VPS URSP supported",
        URSP_ENFORCEMENT_REPORTING = (0, 4) => "reporting URSP rule enforcement supported",
        EXTENDED_PCP_DEI = (0, 5) => "extended 802.1Q PCP/DEI traffic descriptors supported",
    }
);

nas_common::bits_ie!(
    /// UE policy network classmark (clause D.6.7).
    UePolicyNetworkClassmark, {
        NO_URSP_FROM_NON_SUBSCRIBED_SNPN = (0, 1) => "URSP from non-subscribed SNPNs not allowed",
    }
);

/// UE OS Id (clause D.6.6): the UUIDs of the operating systems.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct UeOsId(pub Vec<[u8; 16]>);

impl IeValue for UeOsId {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        if value.is_empty() || !value.len().is_multiple_of(16) {
            return Err(Error::Length {
                what: "UE OS Id",
                length: value.len(),
            });
        }
        Ok(Self(all(&mut Reader::new(value), |r| r.array())?))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().for_each(|id| w.bytes(id));
        Ok(())
    }

    fn sample(len: usize) -> Self {
        Self(vec![[1; 16]; (len / 16).max(1)])
    }
}

/// Which VPLMNs a tuple of the VPS URSP configuration applies to.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NetworkDescriptor {
    Plmns(Vec<PlmnId>),
    /// Mobile country codes, three digits each.
    Mccs(Vec<[u8; 3]>),
    AnyVplmn,
}

fn read_mccs(r: &mut Reader<'_>) -> Result<Vec<[u8; 3]>, Error> {
    let count = r.u8()?;
    let mut list = Vec::new();
    for _ in 0..count / 2 {
        let [a, b, c] = r.array::<3>()?;
        list.push([a & 0x0F, a >> 4, b & 0x0F]);
        list.push([c & 0x0F, c >> 4, b >> 4]);
    }
    if count % 2 == 1 {
        let [a, b] = r.array::<2>()?;
        list.push([a & 0x0F, a >> 4, b & 0x0F]);
    }
    Ok(list)
}

fn write_mccs(mccs: &[[u8; 3]], w: &mut Writer) -> Result<(), Error> {
    let bad = Error::Invalid { what: "MCC list" };
    if mccs.iter().flatten().any(|d| *d > 0x0F) {
        return Err(bad);
    }
    w.u8(u8::try_from(mccs.len()).map_err(|_| bad)?);
    let (pairs, odd) = mccs.as_chunks::<2>();
    for p in pairs {
        w.u8(p[0][1] << 4 | p[0][0]);
        w.u8(p[1][2] << 4 | p[0][2]);
        w.u8(p[1][1] << 4 | p[1][0]);
    }
    if let [m] = odd {
        w.u8(m[1] << 4 | m[0]);
        w.u8(m[2]);
    }
    Ok(())
}

impl NetworkDescriptor {
    fn read(r: &mut Reader<'_>) -> Result<Self, Error> {
        Ok(match r.u8()? {
            1 => {
                let count = r.u8()?;
                Self::Plmns(
                    (0..count)
                        .map(|_| PlmnId::read(r))
                        .collect::<Result<_, _>>()?,
                )
            }
            2 => Self::Mccs(read_mccs(r)?),
            3 => Self::AnyVplmn,
            _ => {
                return Err(Error::Invalid {
                    what: "network descriptor entry type",
                });
            }
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        match self {
            Self::Plmns(list) => {
                w.u8(1);
                w.u8(u8::try_from(list.len()).map_err(|_| Error::Invalid { what: "PLMN list" })?);
                list.iter().for_each(|p| p.write(w));
            }
            Self::Mccs(list) => {
                w.u8(2);
                write_mccs(list, w)?;
            }
            Self::AnyVplmn => w.u8(3),
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VpsTuple {
    pub tuple_id: u8,
    pub networks: Vec<NetworkDescriptor>,
    /// Policy sections of the HPLMN whose URSP rules apply.
    pub upscs: Vec<u16>,
}

/// VPS URSP configuration (clause D.6.8).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VpsUrspConfiguration {
    /// 1 per tuple replacement, 2 full list of tuples.
    pub replacement_type: u8,
    pub tuples: Vec<VpsTuple>,
}

impl IeValue for VpsUrspConfiguration {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let replacement_type = r.u8()? & 0x03;
        let tuples = all(&mut r, |r| {
            let mut t = Reader::new(r.lv_e()?);
            let tuple_id = t.u8()?;
            let count = t.u8()?;
            let networks = (0..count)
                .map(|_| NetworkDescriptor::read(&mut t))
                .collect::<Result<_, _>>()?;
            Ok(VpsTuple {
                tuple_id,
                networks,
                upscs: all(&mut t, |r| r.u16())?,
            })
        })?;
        Ok(Self {
            replacement_type,
            tuples,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.replacement_type & 0x03);
        for t in &self.tuples {
            w.lv_e(|w| {
                w.u8(t.tuple_id);
                w.u8(u8::try_from(t.networks.len()).map_err(|_| Error::Invalid {
                    what: "network descriptor",
                })?);
                t.networks.iter().try_for_each(|n| n.write(w))?;
                t.upscs.iter().for_each(|u| w.u16(*u));
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            replacement_type: 2,
            tuples: Vec::new(),
        }
    }
}
