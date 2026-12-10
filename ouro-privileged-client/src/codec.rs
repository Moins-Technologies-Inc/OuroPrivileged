//! Recursive D-Bus `a{sv}` codec for [`ParamValue`] (CORE-009c, CORE-009d).

use std::collections::{BTreeMap, HashMap};

use zbus::{OwnedVariant, Str, Variant};

use crate::wire::ParamValue;

/// Encode a typed parameter map into a D-Bus `a{sv}` dictionary.
pub(crate) fn encode_param_map(
    params: &BTreeMap<String, ParamValue>,
) -> HashMap<String, OwnedVariant> {
    let mut out = HashMap::with_capacity(params.len());
    for (k, v) in params {
        match encode_param_value(v) {
            Some(ov) => {
                out.insert(k.clone(), ov);
            }
            None => {
                tracing::debug!(
                    target: "ouro_privileged_client",
                    key = k,
                    "skipped unencodable ParamValue"
                );
            }
        }
    }
    out
}

fn encode_param_value(val: &ParamValue) -> Option<OwnedVariant> {
    match val {
        ParamValue::Str(s) => Some(OwnedVariant::from(Str::from(s.clone()))),
        ParamValue::Bool(b) => Some(OwnedVariant::from(*b)),
        ParamValue::Int(i) => Some(OwnedVariant::from(*i)),
        ParamValue::Uint(u) => Some(OwnedVariant::from(*u)),
        ParamValue::StrList(list) => Variant::from(list.clone()).try_into_owned().ok(),
        ParamValue::List(items) => {
            let mut encoded = Vec::with_capacity(items.len());
            for item in items {
                encoded.push(encode_param_value(item)?);
            }
            Variant::from(encoded).try_into_owned().ok()
        }
        ParamValue::Map(map) => {
            let encoded = encode_param_map(map);
            Variant::from(encoded).try_into_owned().ok()
        }
    }
}

/// Decode a D-Bus `a{sv}` dictionary into a [`BTreeMap<String, ParamValue>`] recursively.
pub(crate) fn decode_variant_map(
    raw: HashMap<String, OwnedVariant>,
) -> BTreeMap<String, ParamValue> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        if let Some(val) = decode_variant(&v) {
            out.insert(k, val);
        }
    }
    out
}

fn decode_variant(val: &Variant<'_>) -> Option<ParamValue> {
    match val {
        Variant::Str(s) => Some(ParamValue::Str(s.as_str().to_owned())),
        Variant::Bool(b) => Some(ParamValue::Bool(*b)),
        Variant::I16(n) => Some(ParamValue::Int(i64::from(*n))),
        Variant::I32(n) => Some(ParamValue::Int(i64::from(*n))),
        Variant::I64(n) => Some(ParamValue::Int(*n)),
        Variant::U8(n) => Some(ParamValue::Uint(u64::from(*n))),
        Variant::U16(n) => Some(ParamValue::Uint(u64::from(*n))),
        Variant::U32(n) => Some(ParamValue::Uint(u64::from(*n))),
        Variant::U64(n) => Some(ParamValue::Uint(*n)),
        Variant::Variant(inner) => decode_variant(inner),
        Variant::Array(arr) => decode_array(arr),
        Variant::Dict(dict) => {
            let mut map = BTreeMap::new();
            for (k, v) in dict.iter() {
                if let Variant::Str(ks) = k
                    && let Some(decoded_v) = decode_variant(v)
                {
                    map.insert(ks.as_str().to_owned(), decoded_v);
                }
            }
            Some(ParamValue::Map(map))
        }
        Variant::Structure(structure) => {
            let mut items = Vec::with_capacity(structure.fields().len());
            for field in structure.fields() {
                if let Some(decoded) = decode_variant(field) {
                    items.push(decoded);
                }
            }
            Some(ParamValue::List(items))
        }
        _ => None,
    }
}

fn decode_array(arr: &zbus::Array<'_>) -> Option<ParamValue> {
    if arr.is_empty() {
        return if arr.element_signature().to_string() == "s" {
            Some(ParamValue::StrList(Vec::new()))
        } else {
            Some(ParamValue::List(Vec::new()))
        };
    }

    if arr.iter().all(|elem| matches!(elem, Variant::Str(_))) {
        let mut strings = Vec::with_capacity(arr.len());
        for elem in arr.iter() {
            if let Variant::Str(s) = elem {
                strings.push(s.as_str().to_owned());
            }
        }
        return Some(ParamValue::StrList(strings));
    }

    let mut items = Vec::with_capacity(arr.len());
    for elem in arr.iter() {
        if let Some(decoded) = decode_variant(elem) {
            items.push(decoded);
        }
    }
    Some(ParamValue::List(items))
}
