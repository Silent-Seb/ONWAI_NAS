//! Information elements of 5GS NAS (TS 24.501 clause 9). Each codec works on the value part, without IEI and length.
//!
//! Spare bits are ignored on decoding and sent as zero, except in the fields of named bits, which keep every octet.
#![forbid(unsafe_code)]

pub mod capability;
pub mod cause;
pub mod identity;
pub mod psi;
pub mod registration;
pub mod security;

pub use capability::{
    FivegmmCapability, FivegsNetworkFeatureSupport, S1UeSecurityCapability, UeSecurityCapability,
};
pub use cause::FivegmmCause;
pub use identity::{FivegsIdentityType, FivegsMobileIdentity, Guti, STmsi, Suci};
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
