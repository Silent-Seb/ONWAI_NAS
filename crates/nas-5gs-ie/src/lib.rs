//! Information elements of 5GS NAS (TS 24.501 clause 9). Each codec works on the value part, without IEI and length.
//!
//! Spare bits are ignored on decoding and sent as zero, except in the fields of named bits, which keep every octet.
#![forbid(unsafe_code)]

pub mod areas;
pub mod capability;
pub mod cause;
pub mod identity;
pub mod indication;
pub mod psi;
pub mod registration;
pub mod security;
pub mod slicing;
pub mod transport;

pub use areas::{Ladn, LadnIndication, LadnInformation};
pub use capability::{
    FivegmmCapability, FivegsNetworkFeatureSupport, S1UeSecurityCapability, UeSecurityCapability,
};
pub use cause::FivegmmCause;
pub use identity::{FivegsIdentityType, FivegsMobileIdentity, Guti, STmsi, Suci};
pub use indication::{
    ConfigurationUpdateIndication, NetworkSlicingIndication, NssaiInclusionMode, SmsIndication,
};
pub use psi::PsiBitmap;
pub use registration::{
    DeregistrationType, FivegsDrxParameters, FivegsRegistrationResult, FivegsRegistrationType,
    FivegsUpdateType, MicoIndication, PayloadContainerType, PduSessionIdentity2, RequestType,
    ServiceType, UeStatus, UesUsageSetting,
};
pub use security::{
    Abba, AdditionalSecurityInformation, AuthenticationFailureParameter,
    AuthenticationParameterAutn, AuthenticationParameterRand, AuthenticationResponseParameter,
    ImeisvRequest, NasKeySetIdentifier, NasSecurityAlgorithms,
};
pub use slicing::{Nssai, RejectedNssai, RejectedSNssai, SNssai};
pub use transport::{
    ControlPlaneServiceType, MaPduSessionInformation, NbN1DrxParameters, PayloadContainer,
    PayloadEntry, PriorityIndicator, RadioCapabilityIdDeletion, ReactivationResultErrorCause,
    RegistrationWaitRange, ReleaseAssistanceIndication, Snpn, SnpnList,
    TruncatedStmsiConfiguration,
};
