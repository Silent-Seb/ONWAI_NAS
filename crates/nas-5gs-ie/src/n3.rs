//! QoS assistance for traffic of devices behind the UE, URSP rule enforcement reports and protocol
//! description (clauses 9.11.4.36 to 9.11.4.41).

use nas_wire::{Error, IeValue, Reader, Writer};

fn invalid(what: &'static str) -> Error {
    Error::Invalid { what }
}

/// A count in one octet, then that many octets.
fn put_lv(w: &mut Writer, value: &[u8]) -> Result<(), Error> {
    w.lv(|w| {
        w.bytes(value);
        Ok(())
    })
}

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

fn count(length: usize) -> Result<u8, Error> {
    u8::try_from(length).map_err(|_| Error::TooLong {
        length,
        maximum: 255,
    })
}

/// The N3QAI of some QoS flows: parameters as identifier and contents.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct N3qai {
    pub qfis: Vec<u8>,
    pub parameters: Vec<(u8, Vec<u8>)>,
}

/// N3QAI (clause 9.11.4.36).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct N3qaiList(pub Vec<N3qai>);

impl IeValue for N3qaiList {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        items(value, |r| {
            let qfis = r.lv()?.to_vec();
            let n = r.u8()?;
            let parameters = (0..n)
                .map(|_| Ok((r.u8()?, r.lv()?.to_vec())))
                .collect::<Result<_, Error>>()?;
            Ok(N3qai { qfis, parameters })
        })
        .map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for q in &self.0 {
            put_lv(w, &q.qfis)?;
            w.u8(count(q.parameters.len())?);
            for (id, contents) in &q.parameters {
                w.u8(*id);
                put_lv(w, contents)?;
            }
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![N3qai {
            qfis: vec![1],
            parameters: vec![(1, vec![5])],
        }])
    }
}

/// One non-3GPP delay budget.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct DelayBudget {
    /// In units of 0.5 ms.
    pub value: u16,
    pub qfis: Option<Vec<u8>>,
    /// The packet filter list as coded in the QoS rules. **verify**: the figure gives it neither a
    /// length nor a count, so it is taken to the end of the element.
    pub packet_filters: Option<Vec<u8>>,
    /// Bits 8 to 3 of the indication octet.
    pub spare: u8,
}

/// Non-3GPP delay budget (clause 9.11.4.37).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct DelayBudgetList(pub Vec<DelayBudget>);

impl IeValue for DelayBudgetList {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        items(value, |r| {
            let value = r.u16()?;
            let flags = r.u8()?;
            let qfis = if flags & 2 != 0 {
                Some(r.lv()?.to_vec())
            } else {
                None
            };
            let packet_filters = (flags & 1 != 0).then(|| r.rest().to_vec());
            Ok(DelayBudget {
                value,
                qfis,
                packet_filters,
                spare: flags >> 2,
            })
        })
        .map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for (i, d) in self.0.iter().enumerate() {
            if d.spare > 0x3F || (d.packet_filters.is_some() && i + 1 != self.0.len()) {
                return Err(invalid("non-3GPP delay budget"));
            }
            w.u16(d.value);
            w.u8(d.spare << 2
                | u8::from(d.qfis.is_some()) << 1
                | u8::from(d.packet_filters.is_some()));
            if let Some(qfis) = &d.qfis {
                put_lv(w, qfis)?;
            }
            if let Some(filters) = &d.packet_filters {
                w.bytes(filters);
            }
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![DelayBudget {
            value: 20,
            qfis: Some(vec![5]),
            packet_filters: None,
            spare: 0,
        }])
    }
}

/// URSP rule enforcement reports (clause 9.11.4.38): the connection capabilities of each rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct UrspEnforcementReports(pub Vec<Vec<u8>>);

impl IeValue for UrspEnforcementReports {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        items(value, |r| Ok(r.lv()?.to_vec())).map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        self.0.iter().try_for_each(|c| put_lv(w, c))
    }

    fn sample(_: usize) -> Self {
        Self(vec![vec![1, 2]])
    }
}

const HEIPI: u8 = 0x10;
const PILPI: u8 = 0x20;

/// The protocol description of one QoS rule.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ProtocolDescription {
    pub qos_rule: u8,
    /// Octet 7 without the two presence bits: the transport protocol in bits 4 to 1.
    pub transport: Option<u8>,
    /// RTP header extension type and identifier.
    pub header_extension: Option<(u8, u8)>,
    /// RTP payload format and the payload types of each.
    pub payloads: Option<Vec<(u8, Vec<u8>)>>,
    pub extra: Vec<u8>,
}

/// Protocol description (clause 9.11.4.39).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ProtocolDescriptionList(pub Vec<ProtocolDescription>);

impl IeValue for ProtocolDescriptionList {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        items(value, |r| {
            let mut e = Reader::new(r.lv_e()?);
            let mut d = ProtocolDescription {
                qos_rule: e.u8()?,
                ..ProtocolDescription::default()
            };
            if !e.is_empty() {
                let flags = e.u8()?;
                d.transport = Some(flags & !(HEIPI | PILPI));
                if flags & HEIPI != 0 {
                    d.header_extension = Some((e.u8()?, e.u8()?));
                }
                if flags & PILPI != 0 {
                    d.payloads = Some(items(e.lv_e()?, |p| Ok((p.u8()?, p.lv()?.to_vec())))?);
                }
                d.extra = e.rest().to_vec();
            }
            Ok(d)
        })
        .map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for d in &self.0 {
            if d.transport.is_none()
                && (d.header_extension.is_some() || d.payloads.is_some() || !d.extra.is_empty())
            {
                return Err(invalid("protocol description without a transport protocol"));
            }
            w.lv_e(|w| {
                w.u8(d.qos_rule);
                let Some(transport) = d.transport else {
                    return Ok(());
                };
                let mut flags = transport & !(HEIPI | PILPI);
                if d.header_extension.is_some() {
                    flags |= HEIPI;
                }
                if d.payloads.is_some() {
                    flags |= PILPI;
                }
                w.u8(flags);
                if let Some((kind, id)) = d.header_extension {
                    w.u8(kind);
                    w.u8(id);
                }
                if let Some(payloads) = &d.payloads {
                    w.lv_e(|w| {
                        payloads.iter().try_for_each(|(format, types)| {
                            w.u8(*format);
                            put_lv(w, types)
                        })
                    })?;
                }
                w.bytes(&d.extra);
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![ProtocolDescription {
            qos_rule: 1,
            transport: Some(1),
            header_extension: Some((0, 3)),
            payloads: Some(vec![(1, vec![96])]),
            extra: Vec::new(),
        }])
    }
}

/// One non-3GPP device behind the UE.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Non3gppDevice {
    /// Up to 127 octets, coded as in TS 23.003.
    pub identifier: Vec<u8>,
    /// The connection information, whose form depends on the PDU session type.
    pub connection: Vec<u8>,
}

/// Non-3GPP device information (clause 9.11.4.41).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Non3gppDeviceInformation {
    /// Octet 4: the PDU session type in bits 3 to 1.
    pub session_type: u8,
    pub devices: Vec<Non3gppDevice>,
}

impl IeValue for Non3gppDeviceInformation {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let session_type = r.u8()?;
        let devices = items(r.rest(), |r| {
            let mut e = Reader::new(r.lv()?);
            let n = e.u8()?;
            if n > 127 {
                return Err(invalid("non-3GPP device identifier length"));
            }
            Ok(Non3gppDevice {
                identifier: e.bytes(usize::from(n))?.to_vec(),
                connection: e.rest().to_vec(),
            })
        })?;
        Ok(Self {
            session_type,
            devices,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.session_type);
        for d in &self.devices {
            if d.identifier.len() > 127 {
                return Err(invalid("non-3GPP device identifier length"));
            }
            w.lv(|w| {
                put_lv(w, &d.identifier)?;
                w.bytes(&d.connection);
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            session_type: 1,
            devices: vec![Non3gppDevice {
                identifier: vec![1, 2, 3],
                connection: vec![0],
            }],
        }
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
    fn n3_elements() {
        // figure 9.11.4.36.2: QFI 1, one parameter
        let q: N3qaiList = round_trip(&[1, 1, 1, 1, 1, 5]);
        assert_eq!(q, N3qaiList::sample(0));
        // figure 9.11.4.37.2: 10 ms for QFI 5
        let d: DelayBudgetList = round_trip(&[0, 20, 2, 1, 5]);
        assert_eq!(d, DelayBudgetList::sample(0));
        // figure 9.11.4.39.2: rule 1, RTP with header extension id 3 and payload type 96
        let p: ProtocolDescriptionList = round_trip(&[0, 9, 1, 0x31, 0, 3, 0, 3, 1, 1, 96]);
        assert_eq!(p, ProtocolDescriptionList::sample(0));
        round_trip::<ProtocolDescriptionList>(&[0, 1, 7]);
        // figure 9.11.4.41.2: IPv4 session, one device with a three octet identifier
        let n: Non3gppDeviceInformation = round_trip(&[1, 5, 3, 1, 2, 3, 0]);
        assert_eq!(n, Non3gppDeviceInformation::sample(0));
    }
    #[test]
    fn ursp_reports() {
        // figure 9.11.4.38.2: two connection capabilities, then one
        let r: UrspEnforcementReports = round_trip(&[2, 1, 2, 1, 8]);
        assert_eq!(r.0, [vec![1, 2], vec![8]]);
    }
}
