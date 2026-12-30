//! Elements of relay, access selection and small data services (clauses 9.11.2.10, 9.11.3.18B,
//! 9.11.3.51, 9.11.3.89 to 9.11.3.98 and 9.11.4.29).

use nas_common::PlmnId;
use nas_wire::{Error, Format, IeValue, RawIe, Reader, Writer};

fn invalid(what: &'static str) -> Error {
    Error::Invalid { what }
}

/// Relay key request parameters (clause 9.11.3.89).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct RelayKeyRequest {
    /// 24 bits.
    pub relay_service_code: u32,
    pub nonce: [u8; 16],
    /// Octet 23: bit 1 is the UE ID type, 0 SUCI, 1 CP-PRUK ID.
    pub ue_id_type: u8,
    pub ue_id: Vec<u8>,
}

impl IeValue for RelayKeyRequest {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        Ok(Self {
            relay_service_code: r.u24()?,
            nonce: r.array()?,
            ue_id_type: r.u8()?,
            ue_id: r.rest().to_vec(),
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.relay_service_code > 0x00FF_FFFF {
            return Err(invalid("relay service code"));
        }
        w.u24(self.relay_service_code);
        w.bytes(&self.nonce);
        w.u8(self.ue_id_type);
        w.bytes(&self.ue_id);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            relay_service_code: 5,
            nonce: [1; 16],
            ue_id_type: 1,
            ue_id: vec![2; 4],
        }
    }
}

/// Relay key response parameters (clause 9.11.3.90). `Debug` does not show the key.
#[derive(Clone, Default, PartialEq, Eq, Hash)]
pub struct RelayKeyResponse {
    pub key: [u8; 32],
    pub nonce: [u8; 16],
    pub cp_pruk_id: Vec<u8>,
}

impl std::fmt::Debug for RelayKeyResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayKeyResponse")
            .field("nonce", &self.nonce)
            .field("cp_pruk_id", &self.cp_pruk_id)
            .finish_non_exhaustive()
    }
}

impl IeValue for RelayKeyResponse {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        Ok(Self {
            key: r.array()?,
            nonce: r.array()?,
            cp_pruk_id: r.rest().to_vec(),
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.bytes(&self.key);
        w.bytes(&self.nonce);
        w.bytes(&self.cp_pruk_id);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            key: [3; 32],
            nonce: [4; 16],
            cp_pruk_id: vec![5; 4],
        }
    }
}

/// N3IWF identifier (clause 9.11.3.93).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum N3iwfIdentifier {
    Ipv4([u8; 4]),
    Ipv6([u8; 16]),
    Ipv4v6([u8; 4], [u8; 16]),
    /// Coded as in TS 23.003 clause 28.3.2.2.
    Fqdn(Vec<u8>),
}

impl IeValue for N3iwfIdentifier {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let id = match r.u8()? {
            1 => Self::Ipv4(r.array()?),
            2 => Self::Ipv6(r.array()?),
            3 => Self::Ipv4v6(r.array()?, r.array()?),
            4 => Self::Fqdn(r.rest().to_vec()),
            _ => return Err(invalid("N3IWF identifier type")),
        };
        if !r.is_empty() {
            return Err(invalid("N3IWF identifier"));
        }
        Ok(id)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        match self {
            Self::Ipv4(a) => {
                w.u8(1);
                w.bytes(a);
            }
            Self::Ipv6(a) => {
                w.u8(2);
                w.bytes(a);
            }
            Self::Ipv4v6(a, b) => {
                w.u8(3);
                w.bytes(a);
                w.bytes(b);
            }
            Self::Fqdn(name) => {
                w.u8(4);
                w.bytes(name);
            }
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self::Ipv4([192, 0, 2, 1])
    }
}

/// TNAN information (clause 9.11.3.94).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct TnanInformation {
    pub tngf_id: Option<Vec<u8>>,
    pub ssid: Option<Vec<u8>>,
}

impl IeValue for TnanInformation {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let flags = r.u8()?;
        if flags > 3 {
            return Err(invalid("TNAN information indications"));
        }
        let tngf_id = if flags & 1 != 0 {
            Some(r.lv()?.to_vec())
        } else {
            None
        };
        let ssid = if flags & 2 != 0 {
            Some(r.lv()?.to_vec())
        } else {
            None
        };
        if !r.is_empty() {
            return Err(invalid("TNAN information"));
        }
        Ok(Self { tngf_id, ssid })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(u8::from(self.tngf_id.is_some()) | u8::from(self.ssid.is_some()) << 1);
        for field in [&self.tngf_id, &self.ssid].into_iter().flatten() {
            w.lv(|w| {
                w.bytes(field);
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            tngf_id: Some(vec![1, 2]),
            ssid: Some(b"net".to_vec()),
        }
    }
}

/// Type 6 IE container (clause 9.11.3.98): each element with its IEI, in TLV-E.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Type6Container(pub Vec<(u8, Vec<u8>)>);

impl IeValue for Type6Container {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            list.push((r.u8()?, r.lv_e()?.to_vec()));
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for (iei, value) in &self.0 {
            w.u8(*iei);
            w.lv_e(|w| {
                w.bytes(value);
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![(0x71, vec![1, 2, 3])])
    }
}

/// Service-level-AA container (clause 9.11.2.10): the parameters, each coded after the type of
/// information element its IEI denotes. A type 1 parameter is one octet in [`RawIe::iei`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct ServiceLevelAaContainer(pub Vec<RawIe>);

impl IeValue for ServiceLevelAaContainer {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut list = Vec::new();
        while !r.is_empty() {
            let iei = r.u8()?;
            // TS 24.007 clause 11.2.4: bit 8 set is type 1 or 2, bits 8 to 5 0111 is type 6
            let (format, value) = if iei & 0x80 != 0 {
                (Format::T, Vec::new())
            } else if iei & 0xF0 == 0x70 {
                (Format::TlvE, r.lv_e()?.to_vec())
            } else {
                (Format::Tlv, r.lv()?.to_vec())
            };
            list.push(RawIe { iei, format, value });
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for p in &self.0 {
            let type6 = p.iei & 0xF0 == 0x70;
            let format = match p.iei {
                i if i & 0x80 != 0 => Format::T,
                _ if type6 => Format::TlvE,
                _ => Format::Tlv,
            };
            if format != p.format || (format == Format::T && !p.value.is_empty()) {
                return Err(invalid("service-level-AA parameter format"));
            }
            w.u8(p.iei);
            let body = |w: &mut Writer| {
                w.bytes(&p.value);
                Ok(())
            };
            match format {
                Format::TlvE => w.lv_e(body)?,
                Format::Tlv => w.lv(body)?,
                _ => {}
            }
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![RawIe {
            iei: 0x10,
            format: Format::Tlv,
            value: vec![1, 2],
        }])
    }
}

/// CIoT small data container (clause 9.11.3.18B). The data type is in bits 8 to 6 of octet 3.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum CiotSmallData {
    /// Data type 0: downlink data expected and PDU session identity.
    UserData {
        ddx: u8,
        pdu_session_identity: u8,
        data: Vec<u8>,
    },
    /// Data type 1.
    Sms { spare: u8, data: Vec<u8> },
    /// Data type 2.
    LocationServices {
        ddx: u8,
        spare: u8,
        additional_information: Vec<u8>,
        data: Vec<u8>,
    },
}

impl IeValue for CiotSmallData {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let o = r.u8()?;
        let ddx = o >> 3 & 3;
        Ok(match o >> 5 {
            0 => Self::UserData {
                ddx,
                pdu_session_identity: o & 7,
                data: r.rest().to_vec(),
            },
            1 => Self::Sms {
                spare: o & 0x1F,
                data: r.rest().to_vec(),
            },
            2 => Self::LocationServices {
                ddx,
                spare: o & 7,
                additional_information: r.lv()?.to_vec(),
                data: r.rest().to_vec(),
            },
            _ => return Err(invalid("CIoT small data type")),
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        match self {
            Self::UserData {
                ddx,
                pdu_session_identity,
                data,
            } => {
                if *ddx > 3 || *pdu_session_identity > 7 {
                    return Err(invalid("CIoT small data container"));
                }
                w.u8(ddx << 3 | pdu_session_identity);
                w.bytes(data);
            }
            Self::Sms { spare, data } => {
                if *spare > 0x1F {
                    return Err(invalid("CIoT small data container"));
                }
                w.u8(1 << 5 | spare);
                w.bytes(data);
            }
            Self::LocationServices {
                ddx,
                spare,
                additional_information,
                data,
            } => {
                if *ddx > 3 || *spare > 7 {
                    return Err(invalid("CIoT small data container"));
                }
                w.u8(2 << 5 | ddx << 3 | spare);
                w.lv(|w| {
                    w.bytes(additional_information);
                    Ok(())
                })?;
                w.bytes(data);
            }
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self::UserData {
            ddx: 1,
            pdu_session_identity: 5,
            data: vec![1, 2, 3],
        }
    }
}

/// SOR transparent container (clause 9.11.3.51): the header, the MAC and, unless it is an
/// acknowledgement, the counter. What follows depends on the header and stays as octets.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct SorTransparentContainer {
    pub header: u8,
    /// SOR-MAC-IAUSF, or SOR-MAC-IUE in an acknowledgement.
    pub mac: [u8; 16],
    pub counter: Option<u16>,
    pub rest: Vec<u8>,
}

impl SorTransparentContainer {
    /// SOR data type 1: the UE's acknowledgement.
    pub fn is_acknowledgement(&self) -> bool {
        self.header & 1 != 0
    }
}

impl IeValue for SorTransparentContainer {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let header = r.u8()?;
        let mac = r.array()?;
        let counter = if header & 1 == 0 {
            Some(r.u16()?)
        } else {
            None
        };
        Ok(Self {
            header,
            mac,
            counter,
            rest: r.rest().to_vec(),
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.counter.is_some() == self.is_acknowledgement() {
            return Err(invalid("SOR counter"));
        }
        w.u8(self.header);
        w.bytes(&self.mac);
        if let Some(c) = self.counter {
            w.u16(c);
        }
        w.bytes(&self.rest);
        Ok(())
    }

    fn sample(length: usize) -> Self {
        // 17 octets are the acknowledgement of REGISTRATION COMPLETE
        if length == 17 {
            return Self {
                header: 0x01,
                mac: [1; 16],
                counter: None,
                rest: Vec::new(),
            };
        }
        Self {
            header: 0x06,
            mac: [1; 16],
            counter: Some(2),
            rest: vec![3, 4],
        }
    }
}

/// One remote UE of the remote UE context list.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct RemoteUe {
    /// Octet 6: the ID type in bits 3 to 1, the ID format in bit 4.
    pub id_type: u8,
    pub id: Vec<u8>,
    /// Protocol in bits 3 to 1, TCP and UDP port range indications in bits 4 and 5.
    pub protocol: u8,
    /// IPv4 address and port ranges (UDP first), IPv6 /64 prefix or MAC address.
    pub address: Vec<u8>,
    /// Present with a PRUK ID in 64-bit string format.
    pub hplmn: Option<PlmnId>,
    pub extra: Vec<u8>,
}

impl RemoteUe {
    fn address_length(protocol: u8) -> usize {
        match protocol & 7 {
            1 => 4 + 4 * usize::from(protocol & 0x08 != 0) + 4 * usize::from(protocol & 0x10 != 0),
            2 => 8,
            5 => 6,
            _ => 0,
        }
    }

    fn has_hplmn(id_type: u8) -> bool {
        matches!(id_type & 7, 1 | 2) && id_type & 0x08 != 0
    }
}

/// Remote UE context list (clause 9.11.4.29).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct RemoteUeContextList(pub Vec<RemoteUe>);

impl IeValue for RemoteUeContextList {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let count = r.u8()?;
        let mut list = Vec::new();
        for _ in 0..count {
            let mut c = Reader::new(r.lv()?);
            let id_type = c.u8()?;
            let id = c.lv()?.to_vec();
            let protocol = c.u8()?;
            let address = c.bytes(RemoteUe::address_length(protocol))?.to_vec();
            let hplmn = if RemoteUe::has_hplmn(id_type) {
                Some(PlmnId::decode(c.bytes(3)?)?)
            } else {
                None
            };
            list.push(RemoteUe {
                id_type,
                id,
                protocol,
                address,
                hplmn,
                extra: c.rest().to_vec(),
            });
        }
        if !r.is_empty() {
            return Err(invalid("number of remote UE contexts"));
        }
        Ok(Self(list))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(u8::try_from(self.0.len()).map_err(|_| Error::TooLong {
            length: self.0.len(),
            maximum: 255,
        })?);
        for ue in &self.0 {
            if ue.address.len() != RemoteUe::address_length(ue.protocol)
                || ue.hplmn.is_some() != RemoteUe::has_hplmn(ue.id_type)
            {
                return Err(invalid("remote UE context"));
            }
            w.lv(|w| {
                w.u8(ue.id_type);
                w.lv(|w| {
                    w.bytes(&ue.id);
                    Ok(())
                })?;
                w.u8(ue.protocol);
                w.bytes(&ue.address);
                if let Some(plmn) = &ue.hplmn {
                    plmn.encode(w)?;
                }
                w.bytes(&ue.extra);
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(vec![RemoteUe {
            id_type: 0x03,
            id: vec![0x12; 8],
            protocol: 1,
            address: vec![192, 0, 2, 2],
            hplmn: None,
            extra: Vec::new(),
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
    fn containers() {
        // figure 9.11.3.94.1: TNGF ID ABCD, no SSID
        let t: TnanInformation = round_trip(&[1, 2, 0xAB, 0xCD]);
        assert_eq!(t.ssid, None);
        // figure 9.11.3.18B.2: user data, DDX 1, PDU session 5
        let c: CiotSmallData = round_trip(&[0x0D, 1, 2, 3]);
        assert_eq!(c, CiotSmallData::sample(0));
        round_trip::<CiotSmallData>(&[0x40, 1, 9, 7]);
        // payload type (IEI 40) then a type 6 payload (IEI 70)
        let s: ServiceLevelAaContainer = round_trip(&[0x40, 1, 1, 0x70, 0, 1, 9, 0xA1]);
        assert_eq!(s.0.len(), 3);
        // figure 9.11.3.51.4: acknowledgement, no counter
        let mut ack = vec![0x01];
        ack.extend([7; 16]);
        assert_eq!(round_trip::<SorTransparentContainer>(&ack).counter, None);
        assert!(N3iwfIdentifier::decode(&[5, 0]).is_err());
    }

    #[test]
    fn remote_ue_contexts() {
        // figure 9.11.4.29.2: CP-PRUK ID as a 64-bit string, IPv4 with a UDP port range, HPLMN
        let mut octets = vec![1, 22, 0x0A, 8];
        octets.extend([0x11; 8]);
        octets.extend([0x11, 192, 0, 2, 2, 0x10, 0x00, 0x10, 0xFF, 0x00, 0xF1, 0x10]);
        let list: RemoteUeContextList = round_trip(&octets);
        assert_eq!(list.0[0].address.len(), 8);
        assert!(list.0[0].hplmn.is_some());
    }
    #[test]
    fn relay_identifiers_and_type_6() {
        // figure 9.11.3.89.1: service code 5, nonce, CP-PRUK ID type and identifier
        let mut octets = vec![0, 0, 5];
        octets.extend([1; 16]);
        octets.extend([1, 2, 2, 2, 2]);
        assert_eq!(
            round_trip::<RelayKeyRequest>(&octets),
            RelayKeyRequest::sample(0)
        );
        // figure 9.11.3.90.1: key, nonce, CP-PRUK ID
        let mut octets = vec![3; 32];
        octets.extend([4; 16]);
        octets.extend([5; 4]);
        assert_eq!(
            round_trip::<RelayKeyResponse>(&octets),
            RelayKeyResponse::sample(0)
        );
        // figure 9.11.3.93.2: type IPv4 and the address
        let n: N3iwfIdentifier = round_trip(&[1, 192, 0, 2, 1]);
        assert_eq!(n, N3iwfIdentifier::sample(0));
        // figure 9.11.3.98.2: one element, IEI 71, two-octet length
        let c: Type6Container = round_trip(&[0x71, 0, 3, 1, 2, 3]);
        assert_eq!(c, Type6Container::sample(0));
    }
}
