//! Macros for the two shapes most information elements take: one octet with a set of values, and a field of named bits.

/// A one-octet (or half-octet) value with names: `code_ie!(Name, "IE name", { CONSTANT = value => "text", ... })`.
///
/// The type keeps the whole value, so values the table does not list survive; `name()` is `None` for them.
#[macro_export]
macro_rules! code_ie {
    ($(#[$doc:meta])* $name:ident, $what:literal, { $($constant:ident = $value:literal => $text:literal),+ $(,)? }) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
        pub struct $name(pub u8);

        impl $name {
            $(
                #[doc = $text]
                pub const $constant: Self = Self($value);
            )+

            /// The name the specification gives the value.
            pub fn name(self) -> Option<&'static str> {
                match self.0 {
                    $($value => Some($text),)+
                    _ => None,
                }
            }
        }

        /// Octets after the first are ignored.
        impl ::nas_wire::IeValue for $name {
            fn decode(value: &[u8]) -> Result<Self, ::nas_wire::Error> {
                value
                    .first()
                    .map(|&v| Self(v))
                    .ok_or(::nas_wire::Error::Length { what: $what, length: 0 })
            }

            fn encode(&self, w: &mut ::nas_wire::Writer) -> Result<(), ::nas_wire::Error> {
                w.u8(self.0);
                Ok(())
            }

            fn sample(_: usize) -> Self {
                Self([$($value),+][0])
            }
        }
    };
}

/// A field of named bits: `bits_ie!(Name, { CONSTANT = (octet, bit) => "text", ... })`, octet counted from 0 in the value and bit
/// from 1 (least significant) to 8, as the figures draw it. All octets are kept, also those without a name.
#[macro_export]
macro_rules! bits_ie {
    ($(#[$doc:meta])* $name:ident, { $($constant:ident = ($octet:literal, $bit:literal) => $text:literal),* $(,)? }
        $(, refused_length = $refused:literal)?) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Default, PartialEq, Eq, Hash)]
        pub struct $name(pub Vec<u8>);

        impl $name {
            $(
                #[doc = $text]
                pub const $constant: $crate::Bit = $crate::Bit { octet: $octet, bit: $bit };
            )*

            /// All named bits with their names.
            pub const NAMED: &'static [($crate::Bit, &'static str)] = &[$((Self::$constant, $text)),*];

            /// False if the value is too short to hold the bit.
            pub fn has(&self, bit: $crate::Bit) -> bool {
                $crate::bit_is_set(&self.0, bit)
            }

            /// Sets or clears a bit, growing the value if a set bit needs it.
            pub fn set(&mut self, bit: $crate::Bit, on: bool) {
                $crate::set_bit(&mut self.0, bit, on);
            }

            /// Names of the named bits that are set.
            pub fn names(&self) -> impl Iterator<Item = &'static str> + '_ {
                Self::NAMED.iter().filter(|(b, _)| self.has(*b)).map(|&(_, n)| n)
            }
        }

        impl ::nas_wire::IeValue for $name {
            fn decode(value: &[u8]) -> Result<Self, ::nas_wire::Error> {
                $(
                    if value.len() == $refused {
                        return Err(::nas_wire::Error::Length {
                            what: stringify!($name),
                            length: value.len(),
                        });
                    }
                )?
                Ok(Self(value.to_vec()))
            }

            fn encode(&self, w: &mut ::nas_wire::Writer) -> Result<(), ::nas_wire::Error> {
                w.bytes(&self.0);
                Ok(())
            }

            fn sample(len: usize) -> Self {
                let len = len.max(1);
                $(let len = if len == $refused { len + 1 } else { len };)?
                Self(vec![0; len])
            }
        }
    };
}
