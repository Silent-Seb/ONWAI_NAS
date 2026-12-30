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
}
