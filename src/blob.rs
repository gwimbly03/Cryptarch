//! Bitwarden sealed vault items. Keep the original envelope for sync and
//! build an encrypted field representation for the existing editor.
use crate::{
    crypto::{CryptoError, SymKey},
    model::{get, put, text},
};
use bitwarden_crypto::{
    key_slot_ids,
    safe::{DataEnvelope, DataEnvelopeNamespace, SealableVersionedData},
    EncString, KeyStore,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use zeroize::Zeroize;

key_slot_ids! {
    #[symmetric] enum Sym { #[local] Local(LocalId) }
    #[private] enum Private { #[local] Local(LocalId) }
    #[signing] enum Signing { #[local] Local(LocalId) }
    Slots => Sym, Private, Signing;
}

#[derive(Serialize, Deserialize)]
struct Sealed {
    format_version: u8,
    wrapped_cek: EncString,
    envelope: DataEnvelope,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Payload {
    version: String,
    content: Value,
}
// The SDK consumes the payload on seal. Clear temporary plaintext strings
// on both successful serialization and early returns.
impl Drop for Payload {
    fn drop(&mut self) {
        fn wipe(v: &mut Value) {
            match v {
                Value::String(s) => s.zeroize(),
                Value::Array(a) => a.iter_mut().for_each(wipe),
                Value::Object(m) => m.values_mut().for_each(wipe),
                _ => (),
            }
        }
        wipe(&mut self.content);
    }
}

impl SealableVersionedData for Payload {
    const NAMESPACE: DataEnvelopeNamespace = DataEnvelopeNamespace::VaultItem;
}

type Result<T> = std::result::Result<T, CryptoError>;
const BAD: CryptoError = CryptoError::Malformed;
const COMMON: [&str; 4] = ["name", "notes", "fields", "passwordHistory"];
fn part(raw: &Value) -> Result<&'static str> {
    match get(raw, "type").as_u64() {
        Some(1) => Ok("login"),
        Some(2) => Ok("secureNote"),
        Some(3) => Ok("card"),
        Some(4) => Ok("identity"),
        Some(5) => Ok("sshKey"),
        _ => Err(CryptoError::Unsupported),
    }
}

// Dates and enum values are metadata in the field-level representation.
// Passkey counters and flags are encrypted strings there, typed in blobs.
fn convert(value: &mut Value, field: &str, k: &SymKey, opening: bool) -> Result<()> {
    match value {
        Value::Object(map) => {
            for (name, v) in map {
                convert(v, name, k, opening)?;
            }
        }
        Value::Array(values) => {
            for v in values {
                convert(v, field, k, opening)?;
            }
        }
        Value::Null => (),
        _ if matches!(
            field,
            "creationDate" | "lastUsedDate" | "passwordRevisionDate"
        ) =>
        {
            ()
        }
        _ if opening && matches!(field, "counter" | "discoverable") => {
            *value = json!(k.encrypt(value.to_string().as_bytes()));
        }
        Value::String(s) if opening => {
            let encrypted = k.encrypt(s.as_bytes());
            s.zeroize();
            *s = encrypted;
        }
        Value::String(s) => {
            let plain = k.decrypt_str(s)?;
            *value = match field {
                "counter" => json!(plain.parse::<u64>().map_err(|_| BAD)?),
                "discoverable" => json!(plain.parse::<bool>().map_err(|_| BAD)?),
                _ => Value::String(plain.to_string()),
            };
        }
        _ => (),
    }
    Ok(())
}

pub(crate) fn open(raw: &mut Value, k: &SymKey) -> Result<()> {
    let kind = part(raw)?;
    let sealed: Sealed = serde_json::from_str(text(raw, "data").ok_or(BAD)?).map_err(|_| BAD)?;
    if sealed.format_version != 1 || text(raw, "key").is_none() {
        return Err(CryptoError::Unsupported);
    }
    let store = KeyStore::<Slots>::default();
    let mut ctx = store.context_mut();
    let slot = ctx.add_local_symmetric_key(k.sdk_key()?);
    let mut payload: Payload = sealed
        .envelope
        .unseal_with_wrapping_key(&slot, &sealed.wrapped_cek, &mut ctx)
        .map_err(|_| CryptoError::BadMac)?;
    let content = &mut payload.content;
    if payload.version != "1"
        || content["typeData"]["type"] != kind
        || !content["name"].is_string()
        || content
            .as_object()
            .ok_or(BAD)?
            .keys()
            .any(|n| n != "typeData" && !COMMON.contains(&n.as_str()))
    {
        return Err(CryptoError::Unsupported);
    }
    let mut details = content["typeData"].take();
    details.as_object_mut().ok_or(BAD)?.remove("type");
    if kind == "secureNote" {
        details = json!({"type":details["secureNoteType"]});
    }
    convert(&mut details, "", k, true)?;
    convert(content, "", k, true)?;
    for field in COMMON {
        put(raw, field, content[field].take());
    }
    put(raw, kind, details);
    Ok(())
}

pub(crate) fn seal(req: &mut Value, k: &SymKey) -> Result<()> {
    let kind = part(req)?;
    let map = req.as_object_mut().ok_or(BAD)?;
    let mut details = map.remove(kind).ok_or(BAD)?;
    if !details.is_object() {
        return Err(BAD);
    }
    if kind == "secureNote" {
        details = json!({"secureNoteType":details["type"]});
    }
    if let Some(uris) = details.get_mut("uris").and_then(Value::as_array_mut) {
        for u in uris {
            u.as_object_mut().ok_or(BAD)?.remove("uriChecksum");
        }
    }
    let mut payload = Payload {
        version: "1".into(),
        content: json!({}),
    };
    let content = &mut payload.content;
    for field in COMMON {
        if let Some(v) = map.remove(field).filter(|v| !v.is_null()) {
            content[field] = v;
        }
    }
    content["typeData"] = details;
    convert(content, "", k, false)?;
    content["typeData"]["type"] = json!(kind);
    let store = KeyStore::<Slots>::default();
    let mut ctx = store.context_mut();
    let slot = ctx.add_local_symmetric_key(k.sdk_key()?);
    let (envelope, wrapped_cek) =
        DataEnvelope::seal_with_wrapping_key(payload, &slot, &mut ctx).map_err(|_| BAD)?;
    let sealed = Sealed {
        format_version: 1,
        wrapped_cek,
        envelope,
    };
    req["data"] = Value::String(serde_json::to_string(&sealed).map_err(|_| BAD)?);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_fields_roundtrip_and_fail_closed() {
        let key = SymKey::generate();
        let enc = |s: &str| key.encrypt(s.as_bytes());
        for (ty, kind, details) in [
            (
                1,
                "login",
                json!({"password":enc("secret"),"fido2Credentials":[{"counter":enc("42"),"discoverable":enc("true")}]}),
            ),
            (2, "secureNote", json!({"type":0})),
            (3, "card", json!({"number":enc("1234")})),
            (4, "identity", json!({"firstName":enc("Sam")})),
            (
                5,
                "sshKey",
                json!({"privateKey":enc("secret"),"publicKey":enc("public"),"fingerprint":enc("print")}),
            ),
        ] {
            let mut wire = json!({"type":ty,"key":"wrapped","name":enc("account"),"notes":enc("notes"),kind:details});
            seal(&mut wire, &key).unwrap();
            assert!(wire.get(kind).is_none() && wire.get("name").is_none());
            assert!(open(&mut wire.clone(), &SymKey::generate()).is_err());
            let mut newer = wire.clone();
            let mut sealed: Value = serde_json::from_str(newer["data"].as_str().unwrap()).unwrap();
            sealed["format_version"] = json!(2);
            newer["data"] = json!(sealed.to_string());
            assert_eq!(open(&mut newer, &key), Err(CryptoError::Unsupported));
            open(&mut wire, &key).unwrap();
            assert_eq!(
                &*key.decrypt_str(wire["name"].as_str().unwrap()).unwrap(),
                "account"
            );
            let mut actual = wire[kind].take();
            let mut expected = details;
            convert(&mut actual, "", &key, false).unwrap();
            convert(&mut expected, "", &key, false).unwrap();
            assert_eq!(actual, expected);
        }
    }
}
