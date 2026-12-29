//! Local area data network elements (clauses 9.11.3.29 and 9.11.3.30).

use nas_common::Apn;
use nas_common::tai::TaiList;
use nas_wire::{Error, IeValue, Reader, Writer};

/// LADN indication: the DNNs.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct LadnIndication(pub Vec<Apn>);

impl IeValue for LadnIndication {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            list.push(Apn::decode(r.lv()?)?);
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|d| w.lv(|w| d.encode(w)))
    }

    fn sample(_: usize) -> Self {
        Self(vec![Apn::sample(9)])
    }
}

/// One LADN: its DNN and its tracking areas.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Ladn {
    pub dnn: Apn,
    pub tracking_areas: TaiList<3>,
}

/// LADN information: DNN and tracking area identity list, each behind its length.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct LadnInformation(pub Vec<Ladn>);

impl IeValue for LadnInformation {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            list.push(Ladn {
                dnn: Apn::decode(r.lv()?)?,
                tracking_areas: TaiList::decode(r.lv()?)?,
            });
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for ladn in &self.0 {
            w.lv(|w| ladn.dnn.encode(w))?;
            w.lv(|w| ladn.tracking_areas.encode(w))?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![Ladn {
            dnn: Apn::sample(9),
            tracking_areas: TaiList::sample(7),
        }])
    }
}
