//! Deserialize **objects** only. Serde also accepts positional arrays
//! for derived structs. Those would bypass our named-field grammar.

use std::{fmt, marker::PhantomData};

use serde::{
    Deserialize, Deserializer,
    de::{MapAccess, Visitor, value::MapAccessDeserializer},
};

use super::super::{ImportFormat, ImportParseError, UnsupportedFormatImport};

pub(in crate::importer) struct Object<T>(pub T);

impl<'de, T: Deserialize<'de>> Deserialize<'de> for Object<T> {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct NamedFields<T>(PhantomData<T>);

        impl<'de, T: Deserialize<'de>> Visitor<'de> for NamedFields<T> {
            type Value = Object<T>;

            fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
                formatter.write_str("an object with named fields")
            }

            fn visit_map<M: MapAccess<'de>>(self, map: M) -> Result<Self::Value, M::Error> {
                T::deserialize(MapAccessDeserializer::new(map)).map(Object)
            }
        }

        deserializer.deserialize_map(NamedFields(PhantomData))
    }
}

/// Reject unidentified schemas as a whole. Never put input fields or
/// deserializer diagnostics in an API error, even for nested records.
pub(in crate::importer) fn decode<'de, T: Deserialize<'de>>(
    text: &'de str,
    format: ImportFormat,
    request: &'static str,
) -> Result<T, ImportParseError> {
    serde_json::from_str::<Object<T>>(text)
        .map(|Object(value)| value)
        .map_err(|_| UnsupportedFormatImport::new(format, request).into())
}
