//! Helpers for the length-delimited lists of the policy encodings.

use nas_wire::{Error, Reader, Writer};

/// Items until the octets end.
pub(crate) fn items<'a, T>(
    octets: &'a [u8],
    mut item: impl FnMut(&mut Reader<'a>) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let mut r = Reader::new(octets);
    let mut list = Vec::new();
    while !r.is_empty() {
        list.push(item(&mut r)?);
    }
    Ok(list)
}

/// A count in one octet and that many items.
pub(crate) fn counted<'a, T>(
    r: &mut Reader<'a>,
    mut item: impl FnMut(&mut Reader<'a>) -> Result<T, Error>,
) -> Result<Vec<T>, Error> {
    let count = r.u8()?;
    (0..count).map(|_| item(r)).collect()
}

pub(crate) fn put_count(w: &mut Writer, length: usize, maximum: u8) -> Result<(), Error> {
    match u8::try_from(length) {
        Ok(n) if n <= maximum => {
            w.u8(n);
            Ok(())
        }
        _ => Err(Error::TooLong {
            length,
            maximum: usize::from(maximum),
        }),
    }
}

/// Octets behind a one-octet length.
pub(crate) fn put_lv(w: &mut Writer, value: &[u8]) -> Result<(), Error> {
    w.lv(|w| {
        w.bytes(value);
        Ok(())
    })
}

/// Fails unless everything has been read.
pub(crate) fn finish(r: &Reader<'_>, what: &'static str) -> Result<(), Error> {
    if r.is_empty() {
        Ok(())
    } else {
        Err(Error::Invalid { what })
    }
}
