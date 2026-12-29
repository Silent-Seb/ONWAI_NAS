use crate::Error;

/// Builds an encoded message.
#[derive(Debug, Clone, Default)]
pub struct Writer {
    data: Vec<u8>,
}

impl Writer {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.data.len()
    }

    pub fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub fn as_slice(&self) -> &[u8] {
        &self.data
    }

    pub fn into_vec(self) -> Vec<u8> {
        self.data
    }

    pub fn u8(&mut self, v: u8) {
        self.data.push(v);
    }

    pub fn u16(&mut self, v: u16) {
        self.bytes(&v.to_be_bytes());
    }

    /// The low 24 bits of `v`.
    pub fn u24(&mut self, v: u32) {
        self.bytes(&v.to_be_bytes()[1..]);
    }

    pub fn u32(&mut self, v: u32) {
        self.bytes(&v.to_be_bytes());
    }

    pub fn bytes(&mut self, v: &[u8]) {
        self.data.extend_from_slice(v);
    }

    /// Writes what `body` writes behind a one-octet length. Nothing is written if `body` fails or produces more than 255 octets.
    pub fn lv(&mut self, body: impl FnOnce(&mut Self) -> Result<(), Error>) -> Result<(), Error> {
        self.prefixed(1, usize::from(u8::MAX), body)
    }

    /// Like [`Writer::lv`] with a two-octet length.
    pub fn lv_e(&mut self, body: impl FnOnce(&mut Self) -> Result<(), Error>) -> Result<(), Error> {
        self.prefixed(2, usize::from(u16::MAX), body)
    }

    fn prefixed(
        &mut self,
        width: usize,
        maximum: usize,
        body: impl FnOnce(&mut Self) -> Result<(), Error>,
    ) -> Result<(), Error> {
        let start = self.data.len();
        self.data.resize(start + width, 0);
        let result = body(self).and_then(|()| {
            let length = self.data.len() - start - width;
            if length > maximum {
                return Err(Error::TooLong { length, maximum });
            }
            Ok(length)
        });
        match result {
            Ok(length) => {
                let be = length.to_be_bytes();
                self.data[start..start + width].copy_from_slice(&be[be.len() - width..]);
                Ok(())
            }
            Err(e) => {
                self.data.truncate(start);
                Err(e)
            }
        }
    }
}
