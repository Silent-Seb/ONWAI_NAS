//! UE policies carried in the UE policy parts of TS 24.501 annex D: URSP ([`ursp`], TS 24.526 clause 5.2).
//!
//! The other part types (ANDSP, V2XP, ProSeP, A2XP, RSLPP) stay as the octets of
//! `nas_5gs_ie::policy::UePolicyPart`.
#![forbid(unsafe_code)]

pub mod ursp;
