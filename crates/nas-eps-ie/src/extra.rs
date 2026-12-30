//! N1 UE network capability, extended QoS, transaction identifier and PKMF address.

use std::net::IpAddr;

use nas_common::bits_ie;
use nas_wire::{Error, IeValue, Reader, Writer};

bits_ie!(
    /// N1 UE network capability (TS 24.301 clause 9.9.3.57).
    N1UeNetworkCapability, {
        CP_CIOT = (0, 1) => "control plane CIoT 5GS optimization",
        N3_DATA_NOT_SUPPORTED = (0, 2) => "no N3 data transfer",
        HC_CP_CIOT = (0, 3) => "IP header compression for control plane CIoT 5GS optimization",
        UP_CIOT = (0, 4) => "user plane CIoT 5GS optimization",
        PNB_CIOT = (0, 5) => "preferred network behaviour for CIoT 5GS",
        EHC_CP_CIOT = (0, 7) => "Ethernet header compression for control plane CIoT 5GS optimization",
    }
);

/// Extended quality of service (TS 24.301 clauses 9.9.4.30 and 9.9.4.31): the units and coded values; the meaning of a unit differs
/// between the two elements.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ExtendedQos {
    pub maximum_unit: u8,
    pub maximum_uplink: u16,
    pub maximum_downlink: u16,
    pub guaranteed_unit: u8,
    pub guaranteed_uplink: u16,
    pub guaranteed_downlink: u16,
}

impl IeValue for ExtendedQos {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        if value.len() != 10 {
            return Err(Error::Length {
                what: "extended quality of service",
                length: value.len(),
            });
        }
        let mut r = Reader::new(value);
        Ok(Self {
            maximum_unit: r.u8()?,
            maximum_uplink: r.u16()?,
            maximum_downlink: r.u16()?,
            guaranteed_unit: r.u8()?,
            guaranteed_uplink: r.u16()?,
            guaranteed_downlink: r.u16()?,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.maximum_unit);
        w.u16(self.maximum_uplink);
        w.u16(self.maximum_downlink);
        w.u8(self.guaranteed_unit);
        w.u16(self.guaranteed_uplink);
        w.u16(self.guaranteed_downlink);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            maximum_unit: 2,
            maximum_uplink: 100,
            maximum_downlink: 200,
            ..Self::default()
        }
    }
}

/// Transaction identifier (TS 24.008 clause 10.5.6.7, the Linked TI; TS 24.007 clause 11.2.3.1.3).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct TransactionIdentifier {
    /// The TI flag.
    pub flag: bool,
    /// 0 to 127; 7 and above use the extension octet.
    pub value: u8,
}

impl IeValue for TransactionIdentifier {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        const WHAT: &str = "transaction identifier";
        let (first, ti) = match *value {
            [first] if first >> 4 & 0x07 != 7 => (first, first >> 4 & 0x07),
            [first, second]
                if first >> 4 & 0x07 == 7 && second & 0x80 != 0 && second & 0x7F >= 7 =>
            {
                (first, second & 0x7F)
            }
            _ => return Err(Error::Invalid { what: WHAT }),
        };
        Ok(Self {
            flag: first & 0x80 != 0,
            value: ti,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.value > 0x7F {
            return Err(Error::Invalid {
                what: "transaction identifier",
            });
        }
        let flag = u8::from(self.flag) << 7;
        if self.value < 7 {
            w.u8(flag | self.value << 4);
        } else {
            w.u8(flag | 0x70);
            w.u8(0x80 | self.value);
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            flag: false,
            value: 3,
        }
    }
}

/// PKMF address (TS 24.301 clause 9.9.4.21).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PkmfAddress(pub IpAddr);

impl IeValue for PkmfAddress {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let wrong = Error::Length {
            what: "PKMF address",
            length: value.len(),
        };
        let (&kind, address) = value.split_first().ok_or(wrong)?;
        match kind & 0x07 {
            1 => <[u8; 4]>::try_from(address).map(|a| Self(IpAddr::from(a))),
            2 => <[u8; 16]>::try_from(address).map(|a| Self(IpAddr::from(a))),
            _ => {
                return Err(Error::Invalid {
                    what: "PKMF address type",
                });
            }
        }
        .map_err(|_| wrong)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        match self.0 {
            IpAddr::V4(a) => {
                w.u8(1);
                w.bytes(&a.octets());
            }
            IpAddr::V6(a) => {
                w.u8(2);
                w.bytes(&a.octets());
            }
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(IpAddr::from([192, 0, 2, 1]))
    }
}

/// S&F satellite operation parameters (TS 24.301 clause 9.9.3.73).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SfSatelliteOperation {
    /// Seconds.
    pub wait_time: Option<u16>,
    /// Seconds, 24 bits.
    pub uplink_delivery_time: Option<u32>,
    pub monitoring_list: Option<Vec<u8>>,
    /// Delete any monitoring list received before.
    pub delete_monitoring_list: bool,
    /// Bits 8 to 5 of octet 3.
    pub spare: u8,
}

impl IeValue for SfSatelliteOperation {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let flags = r.u8()?;
        let wait_time = if flags & 1 != 0 { Some(r.u16()?) } else { None };
        let uplink_delivery_time = if flags & 2 != 0 { Some(r.u24()?) } else { None };
        let list = flags >> 2 & 3;
        let monitoring_list = if list == 2 {
            Some(r.lv()?.to_vec())
        } else {
            None
        };
        if !r.is_empty() || list == 3 {
            return Err(Error::Invalid {
                what: "S&F satellite operation parameters",
            });
        }
        Ok(Self {
            wait_time,
            uplink_delivery_time,
            monitoring_list,
            delete_monitoring_list: list == 1,
            spare: flags >> 4,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        let invalid = Error::Invalid {
            what: "S&F satellite operation parameters",
        };
        if self.spare > 15
            || self.uplink_delivery_time.is_some_and(|t| t > 0x00FF_FFFF)
            || (self.delete_monitoring_list && self.monitoring_list.is_some())
        {
            return Err(invalid);
        }
        let list = if self.monitoring_list.is_some() {
            2
        } else {
            u8::from(self.delete_monitoring_list)
        };
        w.u8(self.spare << 4
            | list << 2
            | u8::from(self.uplink_delivery_time.is_some()) << 1
            | u8::from(self.wait_time.is_some()));
        if let Some(t) = self.wait_time {
            w.u16(t);
        }
        if let Some(t) = self.uplink_delivery_time {
            w.u24(t);
        }
        if let Some(ids) = &self.monitoring_list {
            w.lv(|w| {
                w.bytes(ids);
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            wait_time: Some(60),
            uplink_delivery_time: Some(3600),
            monitoring_list: Some(vec![1, 2]),
            delete_monitoring_list: false,
            spare: 0,
        }
    }
}

/// One remote UE of the EPS remote UE context list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct EpsRemoteUe {
    /// Each user identity: its first octet holds the type (bits 3 to 1) and the odd/even bit.
    pub identities: Vec<Vec<u8>>,
    /// Octet j: address type in bits 3 to 1, TCP and UDP port range indications in bits 4 and 5.
    pub address_type: u8,
    /// Address and port information.
    pub address: Vec<u8>,
}

/// Remote UE context list (TS 24.301 clause 9.9.4.20).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct EpsRemoteUeContextList(pub Vec<EpsRemoteUe>);

impl IeValue for EpsRemoteUeContextList {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let count = r.u8()?;
        let mut list = Vec::new();
        for _ in 0..count {
            let mut c = Reader::new(r.lv()?);
            let n = c.u8()?;
            let identities = (0..n)
                .map(|_| Ok(c.lv()?.to_vec()))
                .collect::<Result<_, Error>>()?;
            list.push(EpsRemoteUe {
                identities,
                address_type: c.u8()?,
                address: c.rest().to_vec(),
            });
        }
        if !r.is_empty() {
            return Err(Error::Invalid {
                what: "number of remote UE contexts",
            });
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        let count = |length: usize| {
            u8::try_from(length).map_err(|_| Error::TooLong {
                length,
                maximum: 255,
            })
        };
        w.u8(count(self.0.len())?);
        for ue in &self.0 {
            w.lv(|w| {
                w.u8(count(ue.identities.len())?);
                for id in &ue.identities {
                    w.lv(|w| {
                        w.bytes(id);
                        Ok(())
                    })?;
                }
                w.u8(ue.address_type);
                w.bytes(&ue.address);
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![EpsRemoteUe {
            identities: vec![vec![0x0A, 0x21, 0x43]],
            address_type: 1,
            address: vec![192, 0, 2, 2, 0x10, 0x00],
        }])
    }
}

/// Quality of service (TS 24.008 clause 10.5.6.5), kept as its octets 3 onwards: 3 octets from an
/// early sender up to 20 with all extensions.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct QualityOfService(pub Vec<u8>);

impl QualityOfService {
    fn field(&self, octet: usize, shift: u8, mask: u8) -> Option<u8> {
        self.0.get(octet - 3).map(|o| o >> shift & mask)
    }

    pub fn delay_class(&self) -> Option<u8> {
        self.field(3, 3, 0x07)
    }

    pub fn reliability_class(&self) -> Option<u8> {
        self.field(3, 0, 0x07)
    }

    pub fn peak_throughput(&self) -> Option<u8> {
        self.field(4, 4, 0x0F)
    }

    pub fn precedence_class(&self) -> Option<u8> {
        self.field(4, 0, 0x07)
    }

    pub fn mean_throughput(&self) -> Option<u8> {
        self.field(5, 0, 0x1F)
    }

    pub fn traffic_class(&self) -> Option<u8> {
        self.field(6, 5, 0x07)
    }

    /// The coded value of octet 8.
    pub fn max_bit_rate_uplink(&self) -> Option<u8> {
        self.field(8, 0, 0xFF)
    }

    /// The coded value of octet 9.
    pub fn max_bit_rate_downlink(&self) -> Option<u8> {
        self.field(9, 0, 0xFF)
    }
}

impl IeValue for QualityOfService {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        if !(3..=20).contains(&value.len()) {
            return Err(Error::Length {
                what: "quality of service",
                length: value.len(),
            });
        }
        Ok(Self(value.to_vec()))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.bytes(&self.0);
        Ok(())
    }

    fn sample(length: usize) -> Self {
        Self(vec![0x21; length.clamp(12, 20)])
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check<T: IeValue + PartialEq + std::fmt::Debug>(octets: &[u8], want: T) {
        assert_eq!(T::decode(octets).unwrap(), want);
        let mut w = Writer::new();
        want.encode(&mut w).unwrap();
        assert_eq!(w.into_vec(), octets);
    }

    #[test]
    fn extra_elements() {
        check(
            &[2, 0, 100, 0, 200, 1, 0, 50, 0, 60],
            ExtendedQos {
                maximum_unit: 2,
                maximum_uplink: 100,
                maximum_downlink: 200,
                guaranteed_unit: 1,
                guaranteed_uplink: 50,
                guaranteed_downlink: 60,
            },
        );
        check(
            &[0xB0],
            TransactionIdentifier {
                flag: true,
                value: 3,
            },
        );
        check(
            &[0x70, 0x89],
            TransactionIdentifier {
                flag: false,
                value: 9,
            },
        );
        check(
            &[1, 192, 0, 2, 1],
            PkmfAddress(IpAddr::from([192, 0, 2, 1])),
        );
        assert!(PkmfAddress::decode(&[1, 192]).is_err());
        assert!(TransactionIdentifier::decode(&[0x70]).is_err());
    }

    #[test]
    fn satellite_remote_ue_and_qos() {
        // figure 9.9.3.73.1: wait time 60 s and a list of satellites 1 and 2
        let octets = [0x09, 0, 60, 2, 1, 2];
        let p = SfSatelliteOperation::decode(&octets).unwrap();
        assert_eq!(
            (p.wait_time, p.monitoring_list.as_deref()),
            (Some(60), Some(&[1, 2][..]))
        );
        let mut w = Writer::new();
        p.encode(&mut w).unwrap();
        assert_eq!(w.into_vec(), octets);
        // figure 9.9.4.20.2: one UE, one identity, IPv4 and port
        let octets = [1, 12, 1, 3, 0x0A, 0x21, 0x43, 1, 192, 0, 2, 2, 0x10, 0x00];
        let list = EpsRemoteUeContextList::decode(&octets).unwrap();
        assert_eq!(list, EpsRemoteUeContextList::sample(0));
        // figure 10.5.138: delay class 4, reliability class 3, traffic class 4
        let qos = QualityOfService::decode(&[0x23, 0x12, 0x1F, 0x80]).unwrap();
        assert_eq!(qos.delay_class(), Some(4));
        assert_eq!(qos.reliability_class(), Some(3));
        assert_eq!(qos.traffic_class(), Some(4));
        assert_eq!(qos.max_bit_rate_uplink(), None);
    }
}
