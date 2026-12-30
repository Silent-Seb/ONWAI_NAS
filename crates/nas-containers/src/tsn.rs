//! Port and user plane node management messages between the TSN application function and the TSN
//! translators (TS 24.539 clauses 8 and 9), carried in the port management information container.
//!
//! The two services share their layouts and differ in message type values, so the caller says
//! which one a container belongs to ([`Service`]).

use nas_wire::{Error, Reader, Writer};

const BAD: Error = Error::Invalid {
    what: "TSN management message",
};

/// Which management service a message belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Service {
    Port,
    UserPlaneNode,
}

/// One operation of a management list (clauses 9.2 and 9.5B).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Operation {
    /// 1 get capabilities; 2, 4 and 5 name a parameter; 3 and 6 to 9 also give a value.
    pub code: u8,
    pub parameter: Option<u16>,
    pub value: Option<Vec<u8>>,
}

impl Operation {
    fn shape(code: u8) -> Result<(bool, bool), Error> {
        match code {
            1 => Ok((false, false)),
            2 | 4 | 5 => Ok((true, false)),
            3 | 6..=9 => Ok((true, true)),
            _ => Err(BAD),
        }
    }
}

/// A parameter and its value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Parameter {
    pub name: u16,
    pub value: Vec<u8>,
}

/// A parameter that could not be read or set, and why.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct ParameterError {
    pub name: u16,
    pub cause: u8,
}

/// Port or user plane node status (clauses 9.4 and 9.5D).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Status {
    pub read: Vec<Parameter>,
    pub errors: Vec<ParameterError>,
}

/// Port or user plane node update result (clauses 9.5 and 9.5E).
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct UpdateResult {
    /// Values of at most 255 octets.
    pub updated: Vec<Parameter>,
    pub errors: Vec<ParameterError>,
    /// Longer values; absent if the list is not sent.
    pub extended: Option<Vec<Parameter>>,
}

/// A management message.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Message {
    Command(Vec<Operation>),
    Complete {
        /// The names of the supported parameters.
        capability: Option<Vec<u16>>,
        status: Option<Status>,
        update_result: Option<UpdateResult>,
        /// Elements with other identifiers, which the receiver ignores.
        others: Vec<(u8, Vec<u8>)>,
    },
    Notify(Status),
    NotifyAck,
    /// Port management only.
    NotifyComplete,
    /// Port management only.
    Capability(Vec<u16>),
}

fn long(w: &mut Writer, value: &[u8]) -> Result<(), Error> {
    w.lv_e(|w| {
        w.bytes(value);
        Ok(())
    })
}

fn count(w: &mut Writer, length: usize) -> Result<(), Error> {
    w.u8(u8::try_from(length).map_err(|_| Error::TooLong {
        length,
        maximum: 255,
    })?);
    Ok(())
}

fn read_names(octets: &[u8]) -> Result<Vec<u16>, Error> {
    let mut r = Reader::new(octets);
    let mut names = Vec::new();
    while !r.is_empty() {
        names.push(r.u16()?);
    }
    Ok(names)
}

fn write_names(names: &[u16], w: &mut Writer) {
    names.iter().for_each(|&n| w.u16(n));
}

fn read_errors(r: &mut Reader<'_>) -> Result<Vec<ParameterError>, Error> {
    let n = r.u8()?;
    (0..n)
        .map(|_| {
            Ok(ParameterError {
                name: r.u16()?,
                cause: r.u8()?,
            })
        })
        .collect()
}

fn write_errors(errors: &[ParameterError], w: &mut Writer) -> Result<(), Error> {
    count(w, errors.len())?;
    for e in errors {
        w.u16(e.name);
        w.u8(e.cause);
    }
    Ok(())
}

impl Status {
    fn read(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let n = r.u8()?;
        let read = (0..n)
            .map(|_| {
                Ok(Parameter {
                    name: r.u16()?,
                    value: r.lv_e()?.to_vec(),
                })
            })
            .collect::<Result<_, Error>>()?;
        let errors = read_errors(&mut r)?;
        if !r.is_empty() {
            return Err(BAD);
        }
        Ok(Self { read, errors })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        count(w, self.read.len())?;
        for p in &self.read {
            w.u16(p.name);
            long(w, &p.value)?;
        }
        write_errors(&self.errors, w)
    }
}

impl UpdateResult {
    fn read(octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let n = r.u8()?;
        let updated = (0..n)
            .map(|_| {
                Ok(Parameter {
                    name: r.u16()?,
                    value: r.lv()?.to_vec(),
                })
            })
            .collect::<Result<_, Error>>()?;
        let errors = read_errors(&mut r)?;
        let extended = if r.is_empty() {
            None
        } else {
            let mut list = Reader::new(r.lv_e()?);
            let mut parameters = Vec::new();
            while !list.is_empty() {
                parameters.push(Parameter {
                    name: list.u16()?,
                    value: list.lv_e()?.to_vec(),
                });
            }
            Some(parameters)
        };
        if !r.is_empty() {
            return Err(BAD);
        }
        Ok(Self {
            updated,
            errors,
            extended,
        })
    }

    fn write(&self, w: &mut Writer) -> Result<(), Error> {
        count(w, self.updated.len())?;
        for p in &self.updated {
            w.u16(p.name);
            w.lv(|w| {
                w.bytes(&p.value);
                Ok(())
            })?;
        }
        write_errors(&self.errors, w)?;
        if let Some(extended) = &self.extended {
            w.lv_e(|w| {
                extended.iter().try_for_each(|p| {
                    w.u16(p.name);
                    long(w, &p.value)
                })
            })?;
        }
        Ok(())
    }
}

fn read_operations(octets: &[u8]) -> Result<Vec<Operation>, Error> {
    let mut r = Reader::new(octets);
    let mut list = Vec::new();
    while !r.is_empty() {
        let code = r.u8()?;
        let (named, valued) = Operation::shape(code)?;
        let parameter = if named { Some(r.u16()?) } else { None };
        let value = if valued {
            Some(r.lv_e()?.to_vec())
        } else {
            None
        };
        list.push(Operation {
            code,
            parameter,
            value,
        });
    }
    Ok(list)
}

fn write_operations(list: &[Operation], w: &mut Writer) -> Result<(), Error> {
    for o in list {
        if Operation::shape(o.code)? != (o.parameter.is_some(), o.value.is_some()) {
            return Err(BAD);
        }
        w.u8(o.code);
        if let Some(name) = o.parameter {
            w.u16(name);
        }
        if let Some(value) = &o.value {
            long(w, value)?;
        }
    }
    Ok(())
}

impl Message {
    pub fn decode(service: Service, octets: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(octets);
        let message = match (r.u8()?, service) {
            (1, _) => Self::Command(read_operations(r.lv_e()?)?),
            (2, _) => {
                let (mut capability, mut status, mut update_result) = (None, None, None);
                let mut others = Vec::new();
                while !r.is_empty() {
                    let iei = r.u8()?;
                    let value = r.lv_e()?;
                    match iei {
                        0x70 if capability.is_none() => capability = Some(read_names(value)?),
                        0x71 if status.is_none() => status = Some(Status::read(value)?),
                        0x72 if update_result.is_none() => {
                            update_result = Some(UpdateResult::read(value)?);
                        }
                        _ => others.push((iei, value.to_vec())),
                    }
                }
                Self::Complete {
                    capability,
                    status,
                    update_result,
                    others,
                }
            }
            (3, _) => Self::Notify(Status::read(r.lv_e()?)?),
            (4, _) => Self::NotifyAck,
            (5, Service::Port) => Self::NotifyComplete,
            (6, Service::Port) => Self::Capability(read_names(r.lv_e()?)?),
            _ => return Err(BAD),
        };
        if !r.is_empty() {
            return Err(BAD);
        }
        Ok(message)
    }

    pub fn encode(&self, service: Service) -> Result<Vec<u8>, Error> {
        let mut w = Writer::new();
        match self {
            Self::Command(list) => {
                w.u8(1);
                w.lv_e(|w| write_operations(list, w))?;
            }
            Self::Complete {
                capability,
                status,
                update_result,
                others,
            } => {
                w.u8(2);
                if let Some(names) = capability {
                    w.u8(0x70);
                    w.lv_e(|w| {
                        write_names(names, w);
                        Ok(())
                    })?;
                }
                if let Some(status) = status {
                    w.u8(0x71);
                    w.lv_e(|w| status.write(w))?;
                }
                if let Some(result) = update_result {
                    w.u8(0x72);
                    w.lv_e(|w| result.write(w))?;
                }
                for (iei, value) in others {
                    w.u8(*iei);
                    long(&mut w, value)?;
                }
            }
            Self::Notify(status) => {
                w.u8(3);
                w.lv_e(|w| status.write(w))?;
            }
            Self::NotifyAck => w.u8(4),
            Self::NotifyComplete if service == Service::Port => w.u8(5),
            Self::Capability(names) if service == Service::Port => {
                w.u8(6);
                w.lv_e(|w| {
                    write_names(names, w);
                    Ok(())
                })?;
            }
            _ => return Err(BAD),
        }
        Ok(w.into_vec())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn round_trip(service: Service, octets: &[u8]) -> Message {
        let message = Message::decode(service, octets).unwrap();
        assert_eq!(message.encode(service).unwrap(), octets);
        message
    }

    #[test]
    fn command_and_complete() {
        // figures 9.2.3 to 9.2.5: get capabilities, read parameter 2, set parameter 3
        let m = round_trip(Service::Port, &[1, 0, 10, 1, 2, 0, 2, 3, 0, 3, 0, 1, 0xAA]);
        assert!(matches!(m, Message::Command(ref l) if l[2].value == Some(vec![0xAA])));
        // figures 9.4.1 to 9.4.5 and 9.5.1 to 9.5.5: capability, status and update result
        let octets = [
            2, 0x70, 0, 2, 0, 1, //
            0x71, 0, 10, 1, 0, 1, 0, 1, 9, 1, 0, 2, 1, //
            0x72, 0, 6, 1, 0, 3, 1, 7, 0,
        ];
        let Message::Complete {
            status: Some(status),
            update_result: Some(result),
            ..
        } = round_trip(Service::Port, &octets)
        else {
            panic!("complete expected");
        };
        assert_eq!(status.errors, [ParameterError { name: 2, cause: 1 }]);
        assert_eq!(result.updated[0].value, [7]);
        assert_eq!(result.extended, None);
    }

    #[test]
    fn types_of_one_service_only() {
        assert_eq!(round_trip(Service::Port, &[5]), Message::NotifyComplete);
        assert!(Message::decode(Service::UserPlaneNode, &[5]).is_err());
    }
}
