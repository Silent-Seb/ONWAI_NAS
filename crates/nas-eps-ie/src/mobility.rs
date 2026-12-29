//! Elements of attach, tracking area updating, detach and service request.

use nas_wire::{Error, IeValue, Writer};

use crate::macros::value;

value!(
    /// EPS attach type (clause 9.9.3.11): 1 EPS, 2 combined EPS/IMSI, 3 RLOS, 6 emergency, 7 disaster roaming.
    EpsAttachType,
    "EPS attach type",
    0x07
);
value!(
    /// EPS attach result (clause 9.9.3.10): 1 EPS only, 2 combined EPS/IMSI.
    EpsAttachResult,
    "EPS attach result",
    0x07
);
value!(
    /// EPS update type (clause 9.9.3.14): bits 1 to 3 the value (0 TA, 1 combined TA/LA, 2 with IMSI attach, 3 periodic,
    /// 6 disaster roaming), bit 4 the "active" flag.
    EpsUpdateType,
    "EPS update type",
    0x0F
);
value!(
    /// EPS update result (clause 9.9.3.13): 0 TA updated, 1 combined TA/LA, 4 and 5 the same with ISR activated.
    EpsUpdateResult,
    "EPS update result",
    0x07
);
value!(
    /// Detach type (clause 9.9.3.7): bits 1 to 3 the type of detach, bit 4 "switch off" (UE to network only).
    DetachType,
    "detach type",
    0x0F
);
value!(
    /// Service type (clause 9.9.3.27): 0 to 2 CS fallback, 8 packet services via S1.
    ServiceType,
    "service type",
    0x0F
);
value!(
    /// Control plane service type (clause 9.9.3.47): bits 1 to 3 the value, bit 4 the "active" flag.
    ControlPlaneServiceType,
    "control plane service type",
    0x0F
);
value!(
    /// Additional update result (clause 9.9.3.0A): 1 CS fallback not preferred, 2 SMS only.
    AdditionalUpdateResult,
    "additional update result",
    0x03
);
value!(
    /// Additional update type (clause 9.9.3.0B): bit 1 SMS only, bit 2 signalling active, bits 3 and 4 preferred CIoT
    /// behaviour.
    AdditionalUpdateType,
    "additional update type",
    0x0F
);
value!(
    /// SMS services status (clause 9.9.3.4B): 0 not available, 1 not available in this PLMN, 2 network failure, 3 congestion.
    SmsServicesStatus,
    "SMS services status",
    0x07
);
value!(
    /// CSFB response (clause 9.9.3.5): 0 rejected, 1 accepted.
    CsfbResponse,
    "CSFB response",
    0x07
);
value!(
    /// Voice domain preference and UE's usage setting (TS 24.008 clause 10.5.5.28): bits 1 and 2 the voice domain preference,
    /// bit 3 data centric.
    VoiceDomainPreference,
    "voice domain preference",
    0x07
);

/// EPS bearer context status (clause 9.9.2.1): EBI(0) to EBI(15), EBI(n) being bit (n mod 8) + 1 of octet n / 8.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct EpsBearerContextStatus(pub u16);

impl EpsBearerContextStatus {
    pub fn new(identities: impl IntoIterator<Item = u8>) -> Self {
        Self(
            identities
                .into_iter()
                .filter(|&i| i < 16)
                .fold(0, |v, i| v | 1 << i),
        )
    }

    pub fn is_active(self, ebi: u8) -> bool {
        ebi < 16 && self.0 & (1 << ebi) != 0
    }
}

impl IeValue for EpsBearerContextStatus {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let &[low, high] = value else {
            return Err(Error::Length {
                what: "EPS bearer context status",
                length: value.len(),
            });
        };
        Ok(Self(u16::from_le_bytes([low, high])))
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.bytes(&self.0.to_le_bytes());
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self::new([5])
    }
}
