//! Passkeys: checking a site's request, making keys and signing. The private key
//! stays in the app; the browser only gets the signed answer.

use crate::crypto::SymKey;
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine};
use p256::{ecdsa::{signature::Signer, Signature, SigningKey}, elliptic_curve::sec1::ToEncodedPoint, pkcs8::{DecodePrivateKey, EncodePrivateKey, EncodePublicKey}, SecretKey};
use reqwest::Url;
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// What a page asks for, as passed on by the extension.
#[derive(Deserialize, Default, Clone)]
#[serde(default)]
pub struct Wish {
    /// Names this request, so its answer can be collected.
    pub ask: String,
    pub create: bool,
    pub rp: String,
    pub challenge: String,
    /// required, preferred or discouraged
    pub verify: String,
    /// Credentials to choose from, or for a new one, those the account already has.
    pub ids: Vec<String>,
    /// Chosen in the list under a login box.
    pub pick: String,
    pub rp_name: String,
    pub user: String,
    pub user_name: String,
    pub user_display: String,
}

/// Where a request comes from, after checking that the page may use that name.
#[derive(Clone, Debug, PartialEq)]
pub struct Place {
    pub origin: String,
    pub host: String,
    pub rp: String,
}

impl Place {
    /// A page may use its own host name or a parent domain, but never something
    /// others can register under, such as `co.uk`.
    pub fn check(page: &Url, rp: &str) -> Option<Place> {
        let host = page.domain()?.to_owned();
        let local = host == "localhost" || host.ends_with(".localhost");
        if page.scheme() != "https" && !(page.scheme() == "http" && local) {
            return None;
        }
        let rp = if rp.is_empty() { host.clone() } else { rp.to_owned() };
        let parent = host.strip_suffix(&rp).is_some_and(|rest| rest.ends_with('.')) && psl::domain(rp.as_bytes()).is_some();
        (rp == host || parent).then(|| Place { origin: page.origin().ascii_serialization(), host, rp })
    }
}

pub fn encode(b: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(b)
}
pub fn decode(s: &str) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(s.trim_end_matches('=')).ok()
}

/// A passkey stored in a login.
#[derive(Clone)]
pub struct Passkey {
    pub id: Vec<u8>,
    pub rp: String,
    pub user: Vec<u8>,
    pub user_name: String,
    /// PKCS#8, as Bitwarden stores it.
    pub key: Zeroizing<String>,
    pub counter: u32,
    pub created: String,
}

impl Passkey {
    /// `get` decrypts one field.
    pub fn read(get: impl Fn(&str) -> Zeroizing<String>, created: &str) -> Option<Self> {
        if *get("keyType") != "public-key" || *get("keyAlgorithm") != "ECDSA" || *get("keyCurve") != "P-256" {
            return None;
        }
        // Stored as a UUID, or as plain bytes for passkeys from other apps.
        let id = get("credentialId");
        let id = match id.strip_prefix("b64.") {
            Some(b) => decode(b)?,
            None => uuid::Uuid::parse_str(&id).ok()?.as_bytes().to_vec(),
        };
        Some(Passkey {
            id, rp: get("rpId").to_string(), user: decode(&get("userHandle")).unwrap_or_default(), user_name: get("userName").to_string(),
            key: get("keyValue"), counter: get("counter").parse().unwrap_or(0), created: created.into(),
        })
    }

    /// The answer to a sign-in. `counter` is what the site will see.
    pub fn sign(&self, place: &Place, challenge: &str, verified: bool, counter: u32) -> Option<Value> {
        let key = SigningKey::from(SecretKey::from_pkcs8_der(&Zeroizing::new(decode(&self.key)?)).ok()?);
        let client = client_data("webauthn.get", place, challenge)?;
        let auth = auth_data(&place.rp, verified, counter, None);
        let signature: Signature = key.sign(&[&auth[..], &Sha256::digest(&client)].concat());
        Some(json!({
            "id": encode(&self.id), "client": encode(client.as_bytes()), "auth": encode(&auth),
            "signature": encode(signature.to_der().as_bytes()), "user": encode(&self.user),
        }))
    }
}

/// Make a passkey: what to store in the login (encrypted), and what to tell the site.
pub fn create(wish: &Wish, place: &Place, verified: bool, vault: &SymKey, now: &str) -> Option<(Value, Value)> {
    let secret = SecretKey::random(&mut rand::rngs::OsRng);
    let id = uuid::Uuid::new_v4();
    let public = secret.public_key();
    let point = public.to_encoded_point(false);
    // The public key in COSE form: EC2, ES256, P-256, x, y.
    let mut cose = vec![0xA5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20];
    cose.extend(point.x()?);
    cose.extend([0x22, 0x58, 0x20]);
    cose.extend(point.y()?);
    let auth = auth_data(&place.rp, verified, 0, Some((id.as_bytes(), &cose)));
    let client = client_data("webauthn.create", place, &wish.challenge)?;
    // {"fmt": "none", "attStmt": {}, "authData": …} in CBOR.
    let mut attestation = b"\xA3\x63fmt\x64none\x67attStmt\xA0\x68authData\x58".to_vec();
    attestation.push(u8::try_from(auth.len()).ok()?);
    attestation.extend(&auth);

    let pkcs8 = secret.to_pkcs8_der().ok()?;
    let e = |s: &str| vault.encrypt(s.as_bytes());
    let stored = json!({
        "credentialId": e(&id.to_string()), "keyType": e("public-key"), "keyAlgorithm": e("ECDSA"), "keyCurve": e("P-256"),
        "keyValue": e(&Zeroizing::new(encode(pkcs8.as_bytes()))), "rpId": e(&place.rp), "userHandle": e(&wish.user), "userName": e(&wish.user_name),
        "counter": e("0"), "rpName": e(if wish.rp_name.is_empty() { &place.rp } else { &wish.rp_name }), "userDisplayName": e(&wish.user_display),
        "discoverable": e("true"), "creationDate": now,
    });
    let answer = json!({
        "id": encode(id.as_bytes()), "client": encode(client.as_bytes()), "auth": encode(&auth),
        "attestation": encode(&attestation), "public": encode(public.to_public_key_der().ok()?.as_bytes()),
    });
    Some((stored, answer))
}

fn client_data(kind: &str, place: &Place, challenge: &str) -> Option<String> {
    // The app writes this itself, so a page can't claim to be another site.
    decode(challenge)?;
    Some(format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":{},"crossOrigin":false}}"#, serde_json::to_string(&place.origin).ok()?))
}

fn auth_data(rp: &str, verified: bool, counter: u32, new: Option<(&[u8], &[u8])>) -> Vec<u8> {
    // User present; may be and is backed up, since the vault syncs.
    let flags = 0x01 | 0x08 | 0x10 | if verified { 0x04 } else { 0 } | if new.is_some() { 0x40 } else { 0 };
    let mut out = Sha256::digest(rp.as_bytes()).to_vec();
    out.push(flags);
    out.extend(counter.to_be_bytes());
    if let Some((id, key)) = new {
        out.extend([0; 16]); // no claim about the kind of authenticator
        out.extend((id.len() as u16).to_be_bytes());
        out.extend(id);
        out.extend(key);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::{ecdsa::{signature::Verifier, VerifyingKey}, pkcs8::DecodePublicKey};

    #[test]
    fn sites_can_only_use_their_own_names() {
        let ok = |page: &str, rp: &str| Place::check(&Url::parse(page).unwrap(), rp).map(|p| p.rp);
        assert_eq!(ok("https://login.acme.com/x", "").as_deref(), Some("login.acme.com"));
        assert_eq!(ok("https://login.acme.com/x", "acme.com").as_deref(), Some("acme.com"));
        assert_eq!(ok("http://localhost:8087/", "localhost").as_deref(), Some("localhost"));
        for (page, rp) in [("https://evil.com", "acme.com"), ("https://notacme.com", "acme.com"), ("https://acme.com", "login.acme.com"), ("https://acme.com", "com"),
            ("https://shop.co.uk", "co.uk"), ("https://me.github.io", "github.io"), ("http://acme.com", "acme.com"), ("https://10.0.0.1", "10.0.0.1"), ("https://acme.com", ".com"), ("https://acme.com.evil.com", "acme.com")] {
            assert_eq!(ok(page, rp), None, "{page} as {rp}");
        }
    }

    #[test]
    fn makes_a_passkey_and_signs_in_with_it() {
        let vault = SymKey::generate();
        let place = Place::check(&Url::parse("https://login.acme.com/").unwrap(), "acme.com").unwrap();
        let wish = Wish { challenge: encode(b"first challenge"), user: encode(b"user-7"), user_name: "sam".into(), ..Default::default() };
        let (stored, made) = create(&wish, &place, true, &vault, "2026-01-01T00:00:00Z").unwrap();
        // Random Base64 ciphertext can contain short words such as "sam".
        // Only the creation timestamp is stored in plaintext.
        for (field, value) in stored.as_object().unwrap() {
            if field != "creationDate" {
                assert!(vault.decrypt_str(value.as_str().unwrap()).is_ok(), "{field} must be encrypted");
            }
        }
        let p = Passkey::read(|f| vault.decrypt_str(stored[f].as_str().unwrap()).unwrap(), "").unwrap();
        assert_eq!((p.rp.as_str(), p.user_name.as_str(), encode(&p.id)), ("acme.com", "sam", made["id"].as_str().unwrap().to_owned()));

        let auth = decode(made["auth"].as_str().unwrap()).unwrap();
        assert_eq!((auth.len(), auth[32], &auth[..32]), (37 + 18 + 16 + 77, 0x5D, &Sha256::digest(b"acme.com")[..]));

        let a = p.sign(&place, &encode(b"second"), false, 0).unwrap();
        let get = |f: &str| decode(a[f].as_str().unwrap()).unwrap();
        let client: Value = serde_json::from_slice(&get("client")).unwrap();
        assert_eq!(client, json!({"type": "webauthn.get", "challenge": encode(b"second"), "origin": "https://login.acme.com", "crossOrigin": false}));
        assert_eq!((get("auth")[32], get("user")), (0x19, b"user-7".to_vec()));
        let key = VerifyingKey::from_public_key_der(&decode(made["public"].as_str().unwrap()).unwrap()).unwrap();
        let signed = [get("auth"), Sha256::digest(get("client")).to_vec()].concat();
        key.verify(&signed, &Signature::from_der(&get("signature")).unwrap()).unwrap();
        // A challenge that isn't one can't smuggle anything into the signed text.
        assert!(p.sign(&place, "x\",\"origin\":\"https://evil.com", true, 0).is_none());
    }
}
