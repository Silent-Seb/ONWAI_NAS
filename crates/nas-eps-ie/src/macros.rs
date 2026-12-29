/// A one-octet or half-octet value whose meaning is in its doc comment; bits outside `mask` are spare and sent as zero.
macro_rules! value {
    ($(#[$doc:meta])* $name:ident, $what:literal, $mask:literal) => {
        $(#[$doc])*
        #[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash)]
        pub struct $name(pub u8);

        impl ::nas_wire::IeValue for $name {
            fn decode(value: &[u8]) -> Result<Self, ::nas_wire::Error> {
                let v = value.first().ok_or(::nas_wire::Error::Length { what: $what, length: 0 })?;
                Ok(Self(v & $mask))
            }

            fn encode(&self, w: &mut ::nas_wire::Writer) -> Result<(), ::nas_wire::Error> {
                w.u8(self.0 & $mask);
                Ok(())
            }

            fn sample(_: usize) -> Self {
                Self(1)
            }
        }
    };
}

pub(crate) use value;
