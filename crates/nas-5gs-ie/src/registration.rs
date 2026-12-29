//! Registration, de-registration and service related elements.

use nas_common::code_ie;
use nas_wire::{Error, IeValue, Writer};

fn first(value: &[u8], what: &'static str) -> Result<u8, Error> {
    value
        .first()
        .copied()
        .ok_or(Error::Length { what, length: 0 })
}

/// 5GS registration type (clause 9.11.3.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FivegsRegistrationType {
    pub follow_on_request: bool,
    /// Bits 1 to 3; unused values are read by the network as initial registration.
    pub value: u8,
}

impl FivegsRegistrationType {
    pub const INITIAL: u8 = 1;
    pub const MOBILITY_UPDATING: u8 = 2;
    pub const PERIODIC_UPDATING: u8 = 3;
    pub const EMERGENCY: u8 = 4;
    pub const SNPN_ONBOARDING: u8 = 5;
    pub const DISASTER_MOBILITY_UPDATING: u8 = 6;
    pub const DISASTER_INITIAL: u8 = 7;

    pub fn name(self) -> &'static str {
        match self.value {
            2 => "mobility registration updating",
            3 => "periodic registration updating",
            4 => "emergency registration",
            5 => "SNPN onboarding registration",
            6 => "disaster roaming mobility registration updating",
            7 => "disaster roaming initial registration",
            _ => "initial registration",
        }
    }
}

impl IeValue for FivegsRegistrationType {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let v = first(value, "5GS registration type")?;
        Ok(Self {
            follow_on_request: v & 0x08 != 0,
            value: v & 0x07,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.value > 7 {
            return Err(Error::Invalid {
                what: "registration type value",
            });
        }
        w.u8(u8::from(self.follow_on_request) << 3 | self.value);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            follow_on_request: false,
            value: Self::INITIAL,
        }
    }
}

/// De-registration type (clause 9.11.3.20). "Switch off" is meaningful from the UE, "re-registration required" from the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeregistrationType {
    pub switch_off: bool,
    pub re_registration_required: bool,
    /// 1 3GPP access, 2 non-3GPP access, 3 both.
    pub access_type: u8,
}

impl IeValue for DeregistrationType {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let v = first(value, "de-registration type")?;
        Ok(Self {
            switch_off: v & 0x08 != 0,
            re_registration_required: v & 0x04 != 0,
            access_type: v & 0x03,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        if self.access_type > 3 {
            return Err(Error::Invalid {
                what: "access type",
            });
        }
        w.u8(u8::from(self.switch_off) << 3
            | u8::from(self.re_registration_required) << 2
            | self.access_type);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            switch_off: false,
            re_registration_required: false,
            access_type: 1,
        }
    }
}

/// 5GS registration result (clause 9.11.3.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FivegsRegistrationResult(pub u8);

impl FivegsRegistrationResult {
    /// 1 3GPP access, 2 non-3GPP access, 3 both.
    pub fn value(self) -> u8 {
        self.0 & 0x07
    }
    pub fn sms_allowed(self) -> bool {
        self.0 & 0x08 != 0
    }
    pub fn nssaa_to_be_performed(self) -> bool {
        self.0 & 0x10 != 0
    }
    pub fn emergency_registered(self) -> bool {
        self.0 & 0x20 != 0
    }
    pub fn disaster_roaming_not_for_disaster(self) -> bool {
        self.0 & 0x40 != 0
    }
}

impl IeValue for FivegsRegistrationResult {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        first(value, "5GS registration result").map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.0);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(1)
    }
}

code_ie!(
    /// Service type (clause 9.11.3.50).
    ServiceType, "service type", {
        SIGNALLING = 0 => "signalling",
        DATA = 1 => "data",
        MOBILE_TERMINATED_SERVICES = 2 => "mobile terminated services",
        EMERGENCY_SERVICES = 3 => "emergency services",
        EMERGENCY_SERVICES_FALLBACK = 4 => "emergency services fallback",
        HIGH_PRIORITY_ACCESS = 5 => "high priority access",
        ELEVATED_SIGNALLING = 6 => "elevated signalling",
    }
);

code_ie!(
    /// Payload container type (clause 9.11.3.40).
    PayloadContainerType, "payload container type", {
        N1_SM_INFORMATION = 1 => "N1 SM information",
        SMS = 2 => "SMS",
        LPP = 3 => "LTE Positioning Protocol (LPP) message container",
        SOR_TRANSPARENT_CONTAINER = 4 => "SOR transparent container",
        UE_POLICY_CONTAINER = 5 => "UE policy container",
        UE_PARAMETERS_UPDATE = 6 => "UE parameters update transparent container",
        LOCATION_SERVICES = 7 => "location services message container",
        CIOT_USER_DATA = 8 => "CIoT user data container",
        SERVICE_LEVEL_AA = 9 => "service-level-AA container",
        EVENT_NOTIFICATION = 10 => "event notification",
        UPP_CMI = 11 => "UPP-CMI container",
        SLPP = 12 => "SLPP message container",
        MULTIPLE_PAYLOADS = 15 => "multiple payloads",
    }
);

code_ie!(
    /// Request type (clause 9.11.3.47).
    RequestType, "request type", {
        INITIAL_REQUEST = 1 => "initial request",
        EXISTING_PDU_SESSION = 2 => "existing PDU session",
        INITIAL_EMERGENCY_REQUEST = 3 => "initial emergency request",
        EXISTING_EMERGENCY_PDU_SESSION = 4 => "existing emergency PDU session",
        MODIFICATION_REQUEST = 5 => "modification request",
        MA_PDU_REQUEST = 6 => "MA PDU request",
    }
);

/// PDU session identity 2 (clause 9.11.3.41).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PduSessionIdentity2(pub u8);

impl IeValue for PduSessionIdentity2 {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        first(value, "PDU session identity 2").map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.0);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(5)
    }
}

/// MICO indication (clause 9.11.3.31).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MicoIndication {
    pub registration_area_allocation: bool,
    pub strictly_periodic_registration_timer: bool,
}

impl IeValue for MicoIndication {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let v = first(value, "MICO indication")?;
        Ok(Self {
            registration_area_allocation: v & 1 != 0,
            strictly_periodic_registration_timer: v & 2 != 0,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(u8::from(self.strictly_periodic_registration_timer) << 1
            | u8::from(self.registration_area_allocation));
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            registration_area_allocation: true,
            strictly_periodic_registration_timer: false,
        }
    }
}

/// 5GS update type (clause 9.11.3.9A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FivegsUpdateType(pub u8);

impl FivegsUpdateType {
    pub fn sms_requested(self) -> bool {
        self.0 & 0x01 != 0
    }
    pub fn ng_ran_radio_capability_update(self) -> bool {
        self.0 & 0x02 != 0
    }
    /// 0 none, 1 control plane, 2 user plane CIoT 5GS optimization.
    pub fn fivegs_preferred_ciot_behaviour(self) -> u8 {
        self.0 >> 2 & 0x03
    }
    pub fn eps_preferred_ciot_behaviour(self) -> u8 {
        self.0 >> 4 & 0x03
    }
}

impl IeValue for FivegsUpdateType {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        first(value, "5GS update type").map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.0);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(1)
    }
}

/// 5GS DRX parameters (clause 9.11.3.2A).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct FivegsDrxParameters(pub u8);

impl FivegsDrxParameters {
    /// The DRX cycle T, if one is specified.
    pub fn cycle(self) -> Option<u16> {
        match self.0 & 0x0F {
            v @ 1..=4 => Some(16 << v),
            _ => None,
        }
    }
}

impl IeValue for FivegsDrxParameters {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        first(value, "5GS DRX parameters").map(Self)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(self.0);
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self(1)
    }
}

/// UE's usage setting (clause 9.11.3.55).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UesUsageSetting {
    pub data_centric: bool,
}

impl IeValue for UesUsageSetting {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        Ok(Self {
            data_centric: first(value, "UE's usage setting")? & 1 != 0,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(u8::from(self.data_centric));
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self { data_centric: true }
    }
}

/// UE status (clause 9.11.3.56).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct UeStatus {
    pub emm_registered: bool,
    pub fivegmm_registered: bool,
}

impl IeValue for UeStatus {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let v = first(value, "UE status")?;
        Ok(Self {
            emm_registered: v & 1 != 0,
            fivegmm_registered: v & 2 != 0,
        })
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        w.u8(u8::from(self.fivegmm_registered) << 1 | u8::from(self.emm_registered));
        Ok(())
    }

    fn sample(_: usize) -> Self {
        Self {
            emm_registered: true,
            fivegmm_registered: false,
        }
    }
}
