use core::fmt;

/// Errors of the wire layer and of information element codecs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// The input ends before the field does.
    Truncated { needed: usize, available: usize },
    /// A value does not fit the length field that has to carry it.
    TooLong { length: usize, maximum: usize },
    /// A value of the wrong size for its information element.
    Length { what: &'static str, length: usize },
    /// A field holds a value that cannot be represented or is not allowed.
    Invalid { what: &'static str },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Truncated { needed, available } => {
                write!(
                    f,
                    "truncated: {needed} octets needed, {available} available"
                )
            }
            Self::TooLong { length, maximum } => {
                write!(f, "{length} octets do not fit, maximum {maximum}")
            }
            Self::Length { what, length } => write!(f, "{what}: wrong length {length}"),
            Self::Invalid { what } => write!(f, "invalid {what}"),
        }
    }
}

impl std::error::Error for Error {}
