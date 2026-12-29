//! Access point name and data network name: a sequence of labels, each behind its length octet (TS 23.003 clause 9.1, RFC 1035).

use std::fmt;

use nas_wire::{Error, IeValue, Reader, Writer};

/// An APN or DNN as its labels.
#[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
pub struct Apn(Vec<Vec<u8>>);

const BAD: Error = Error::Invalid {
    what: "access point name label",
};

impl Apn {
    /// From labels of 1 to 63 octets.
    pub fn from_labels(labels: Vec<Vec<u8>>) -> Result<Self, Error> {
        if labels.iter().any(|l| l.is_empty() || l.len() > 63) {
            return Err(BAD);
        }
        Ok(Self(labels))
    }

    /// From the dotted form, for example `internet.mnc001.mcc001.gprs`.
    pub fn from_dotted(name: &str) -> Result<Self, Error> {
        Self::from_labels(name.split('.').map(|l| l.as_bytes().to_vec()).collect())
    }

    pub fn labels(&self) -> &[Vec<u8>] {
        &self.0
    }
}

impl IeValue for Apn {
    fn decode(value: &[u8]) -> Result<Self, Error> {
        let mut r = Reader::new(value);
        let mut labels = Vec::new();
        while !r.is_empty() {
            labels.push(r.lv()?.to_vec());
        }
        Self::from_labels(labels)
    }

    fn encode(&self, w: &mut Writer) -> Result<(), Error> {
        for label in &self.0 {
            w.lv(|w| {
                w.bytes(label);
                Ok(())
            })?;
        }
        Ok(())
    }

    fn sample(len: usize) -> Self {
        Self(vec![vec![b'a'; len.saturating_sub(1).clamp(1, 63)]])
    }
}

/// The dotted form; octets outside printable ASCII are shown escaped.
impl fmt::Display for Apn {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (i, label) in self.0.iter().enumerate() {
            if i > 0 {
                f.write_str(".")?;
            }
            write!(f, "{}", label.escape_ascii())?;
        }
        Ok(())
    }
}
