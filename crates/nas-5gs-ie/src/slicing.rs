//! Network slicing elements (clauses 9.11.2.8, 9.11.3.37, 9.11.3.46).

use nas_wire::{Error, IeValue, Reader, Writer};

const BAD: Error = Error::Invalid { what: "S-NSSAI" };

/// Single network slice selection assistance information, with the mapped HPLMN values when present.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SNssai {
    pub sst: u8,
    /// 24 bits.
    pub sd: Option<u32>,
    pub mapped_sst: Option<u8>,
    /// 24 bits; only with `mapped_sst` and `sd`.
    pub mapped_sd: Option<u32>,
}

impl SNssai {
    pub fn new(sst: u8, sd: Option<u32>) -> Self {
        Self {
            sst,
            sd,
            mapped_sst: None,
            mapped_sd: None,
        }
    }
}

/// The contents allowed by the lengths 1, 2, 4, 5 and 8 of Table 9.11.2.8.1.
impl IeValue for SNssai {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let sst = r.u8()?;
        let (sd, mapped_sst, mapped_sd) = match value.len() {
            1 => (None, None, None),
            2 => (None, Some(r.u8()?), None),
            4 => (Some(r.u24()?), None, None),
            5 => (Some(r.u24()?), Some(r.u8()?), None),
            8 => (Some(r.u24()?), Some(r.u8()?), Some(r.u24()?)),
            length => {
                return Err(Error::Length {
                    what: "S-NSSAI",
                    length,
                });
            }
        };
        Ok(Self {
            sst,
            sd,
            mapped_sst,
            mapped_sd,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self
            .sd
            .into_iter()
            .chain(self.mapped_sd)
            .any(|v| v > 0x00FF_FFFF)
            || (self.mapped_sd.is_some() && (self.mapped_sst.is_none() || self.sd.is_none()))
        {
            return Err(BAD);
        }
        w.u8(self.sst);
        if let Some(sd) = self.sd {
            w.u24(sd);
        }
        if let Some(sst) = self.mapped_sst {
            w.u8(sst);
        }
        if let Some(sd) = self.mapped_sd {
            w.u24(sd);
        }
        Ok(())
    }

    fn sample(len: usize) -> Self {
        Self::new(1, (len >= 4).then_some(1))
    }
}

/// NSSAI (clause 9.11.3.37): S-NSSAIs behind their length octets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Nssai(pub Vec<SNssai>);

impl IeValue for Nssai {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            list.push(SNssai::decode(r.lv()?)?);
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|s| w.lv(|w| s.encode(w)))
    }

    fn sample(len: usize) -> Self {
        Self(vec![SNssai::new(1, None); (len / 2).max(1)])
    }
}

/// A rejected S-NSSAI with its cause (0 not available in the PLMN, 1 not available in the registration area, 2 failed or revoked
/// slice-specific authentication).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct RejectedSNssai {
    pub cause: u8,
    pub sst: u8,
    pub sd: Option<u32>,
}

/// Rejected NSSAI (clause 9.11.3.46). The first octet of an entry holds the length of SST and SD in bits 5 to 8.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct RejectedNssai(pub Vec<RejectedSNssai>);

impl IeValue for RejectedNssai {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            let head = r.u8()?;
            let mut body = Reader::new(r.bytes(usize::from(head >> 4))?);
            let sst = body.u8()?;
            let sd = match body.remaining() {
                0 => None,
                3 => Some(body.u24()?),
                _ => return Err(BAD),
            };
            list.push(RejectedSNssai {
                cause: head & 0x0F,
                sst,
                sd,
            });
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for e in &self.0 {
            if e.cause > 0x0F || e.sd.is_some_and(|v| v > 0x00FF_FFFF) {
                return Err(BAD);
            }
            let length = if e.sd.is_some() { 4 } else { 1 };
            w.u8(length << 4 | e.cause);
            w.u8(e.sst);
            if let Some(sd) = e.sd {
                w.u24(sd);
            }
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![RejectedSNssai {
            cause: 0,
            sst: 1,
            sd: None,
        }])
    }
}

/// One S-NSSAI of the HPLMN.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct HplmnSNssai {
    pub sst: u8,
    pub sd: Option<[u8; 3]>,
}

/// Mapped NSSAI (TS 24.501 clause 9.11.3.31B).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct MappedNssai(pub Vec<HplmnSNssai>);

impl nas_wire::IeValue for MappedNssai {
    fn decode(value: &[u8]) -> Result<Self, nas_wire::Error> {
        let bad = nas_wire::Error::Invalid {
            what: "mapped NSSAI",
        };
        let mut r = nas_wire::Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            list.push(match *r.lv()? {
                [sst] => HplmnSNssai { sst, sd: None },
                [sst, a, b, c] => HplmnSNssai {
                    sst,
                    sd: Some([a, b, c]),
                },
                _ => return Err(bad),
            });
        }
        if list.is_empty() {
            return Err(bad);
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut nas_wire::Writer) -> Result<(), nas_wire::Error> {
        for s in &self.0 {
            w.lv(|w| {
                w.u8(s.sst);
                if let Some(sd) = s.sd {
                    w.bytes(&sd);
                }
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(len: usize) -> Self {
        Self(vec![HplmnSNssai { sst: 1, sd: None }; (len / 2).max(1)])
    }
}

/// Alternative NSSAI (TS 24.501 clause 9.11.3.97): (S-NSSAI to be replaced, alternative S-NSSAI).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct AlternativeNssai(pub Vec<(SNssai, SNssai)>);

impl nas_wire::IeValue for AlternativeNssai {
    fn decode(value: &[u8]) -> Result<Self, nas_wire::Error> {
        let mut r = nas_wire::Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            list.push((SNssai::decode(r.lv()?)?, SNssai::decode(r.lv()?)?));
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut nas_wire::Writer) -> Result<(), nas_wire::Error> {
        for (from, to) in &self.0 {
            w.lv(|w| from.encode(w))?;
            w.lv(|w| to.encode(w))?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self::default()
    }
}
