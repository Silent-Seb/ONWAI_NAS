//! Short messages over NAS: the SMS payload container and the EPS NAS message container hold a [`cp::CpMessage`], whose
//! CP-DATA holds an [`rp::RpMessage`], whose user data is a [`tpdu::Tpdu`].

pub mod alphabet;
pub mod cp;
pub mod rp;
pub mod tpdu;
