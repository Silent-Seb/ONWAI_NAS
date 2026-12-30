//! Protection with the keys of a security context (`security` feature).

use std::fmt;

use sec_nas::protect::Endpoint;
use sec_nas::{HeaderType, Role};

use crate::{Direction, Error, Generation, Pdu, decode};

/// Why a message could not be protected or opened.
#[derive(Debug)]
#[non_exhaustive]
pub enum SessionError {
    /// Protection failed: a wrong MAC, a used COUNT, a header type this build does not handle.
    Security(sec_nas::Error),
    /// The plain message could not be decoded or encoded.
    Nas(Error),
    Encode(nas_wire::Error),
}

impl fmt::Display for SessionError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Security(e) => write!(f, "NAS security: {e}"),
            Self::Nas(e) => e.fmt(f),
            Self::Encode(e) => write!(f, "encoding: {e}"),
        }
    }
}

impl std::error::Error for SessionError {}

/// A verified and deciphered message.
#[derive(Debug, Clone)]
pub struct Opened {
    pub header_type: HeaderType,
    pub count: sec_nas::NasCount,
    /// The plain octets.
    pub bytes: Vec<u8>,
    /// The plain message; an error here comes after the security checks passed. For EMM TRANSPORT it is
    /// [`Error::DataContainer`]: `bytes` then holds the data container.
    pub message: Result<Pdu, Error>,
}

/// One end of a NAS connection: an [`Endpoint`] of `sec-nas` that speaks in messages.
#[derive(Debug, Clone)]
pub struct Session {
    pub endpoint: Endpoint,
    role: Role,
    generation: Generation,
}

impl Session {
    /// `endpoint` must have been made with the same `role` and `generation`.
    pub fn new(
        generation: Generation,
        role: Role,
        keys: sec_nas::Keys,
        connection: sec_nas::Connection,
    ) -> Self {
        let g = match generation {
            Generation::Eps => sec_nas::Generation::Eps,
            Generation::FiveGs => sec_nas::Generation::Nr,
        };
        Self {
            endpoint: Endpoint::new(g, role, connection, keys),
            role,
            generation,
        }
    }

    /// The direction of the messages this end receives.
    pub fn receive_direction(&self) -> Direction {
        match self.role {
            Role::Ue => Direction::Downlink,
            Role::Network => Direction::Uplink,
        }
    }

    /// Protects the octets of a plain message and advances the COUNT.
    pub fn protect(
        &mut self,
        header_type: HeaderType,
        plain: &[u8],
    ) -> Result<Vec<u8>, SessionError> {
        self.endpoint
            .send(header_type, plain)
            .map_err(SessionError::Security)
    }

    /// Encodes and protects a 5GS message.
    pub fn protect_5gs(
        &mut self,
        header_type: HeaderType,
        message: &nas_5gs::Message,
    ) -> Result<Vec<u8>, SessionError> {
        let plain = message.encode().map_err(SessionError::Encode)?;
        self.protect(header_type, &plain)
    }

    /// Encodes and protects an EPS message.
    pub fn protect_eps(
        &mut self,
        header_type: HeaderType,
        message: &nas_eps::Message,
    ) -> Result<Vec<u8>, SessionError> {
        let plain = message.encode().map_err(SessionError::Encode)?;
        self.protect(header_type, &plain)
    }

    /// Verifies and deciphers a protected message and decodes it. A 5GS network end also deciphers the NAS message container of an
    /// initial message and returns the message inside. A failure leaves the COUNTs unchanged.
    pub fn open(&mut self, bytes: &[u8]) -> Result<Opened, SessionError> {
        let unprotected = if self.generation == Generation::FiveGs {
            self.endpoint.receive_initial(bytes)
        } else {
            self.endpoint.receive(bytes)
        }
        .map_err(SessionError::Security)?;
        let message = if unprotected.header_type == HeaderType::EmmTransport {
            Err(Error::DataContainer)
        } else {
            decode(&unprotected.plain, self.receive_direction())
        };
        Ok(Opened {
            header_type: unprotected.header_type,
            count: unprotected.count,
            bytes: unprotected.plain,
            message,
        })
    }
}
