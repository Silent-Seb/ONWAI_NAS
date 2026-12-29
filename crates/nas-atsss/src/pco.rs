//! ATSSS request PCO parameter (clause 6.1.6.2): what the UE supports.

use nas_wire::{Error, IeValue, Writer};

/// The contents of the ATSSS request container unit of the protocol configuration options.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct AtsssRequest(pub Vec<u8>);

impl AtsssRequest {
    fn bits(&self, octet: usize, shift: u8, mask: u8) -> u8 {
        self.0.get(octet).map_or(0, |v| v >> shift & mask)
    }

    /// ATSSS-ST, the steering functionalities and modes of the 5GSM capability (bits 1 to 4 of octet 1).
    pub fn atsss_st(&self) -> u8 {
        self.bits(0, 0, 0x0F)
    }

    /// ATSSS-LL functionality (bits 5 and 6).
    pub fn atsss_ll(&self) -> u8 {
        self.bits(0, 4, 0x03)
    }

    pub fn mptcp(&self) -> bool {
        self.bits(0, 6, 1) != 0
    }

    pub fn mpquic_udp(&self) -> bool {
        self.bits(0, 7, 1) != 0
    }

    pub fn mpquic_ip(&self) -> bool {
        self.bits(1, 0, 1) != 0
    }

    pub fn mpquic_e(&self) -> bool {
        self.bits(1, 1, 1) != 0
    }

    /// ATSSS rules provisioning via 3GPP access connected to EPS is supported.
    pub fn rules_via_eps(&self) -> bool {
        self.bits(1, 2, 1) != 0
    }
}

impl IeValue for AtsssRequest {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        if value.is_empty() {
            return Err(Error::Length {
                what: "ATSSS request PCO parameter",
                length: 0,
            });
        }
        Ok(Self(value.to_vec()))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.bytes(&self.0);
        Ok(())
    }

    fn sample(len: usize) -> Self {
        Self(vec![1; len.max(1)])
    }
}
