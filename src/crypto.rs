//! Bitwarden's client-side encryption scheme.
//!
//! master password --KDF--> master key --HKDF--> stretched key --unwraps--> user key
//! The user key then unwraps organisation keys, per-item keys and every field.

use aes::cipher::{block_padding::Pkcs7, BlockDecryptMut, BlockEncryptMut, KeyIvInit};
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bitwarden_crypto::{BitwardenLegacyKeyBytes, CoseKeyBytes, CoseSerializable, CoseSign1Bytes,
    EncString, KeyDecryptable, KeyEncryptable, OctetStreamBytes, SignedObject, SignedPublicKey,
    SigningKey, SigningNamespace, SymmetricCryptoKey};
use hmac::{Hmac, Mac};
use rand::{rngs::OsRng, RngCore};
use rsa::{pkcs8::DecodePrivateKey, Oaep, RsaPrivateKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

type Enc = cbc::Encryptor<aes::Aes256>;
type Dec = cbc::Decryptor<aes::Aes256>;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoError {
    Malformed,
    /// The authentication tag did not match: wrong key or tampered data.
    BadMac,
    /// An algorithm this client does not implement.
    Unsupported,
    /// The server asked for key derivation settings that are unsafe or invalid.
    BadKdf,
}

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Malformed => "The encrypted data is malformed.",
            Self::BadMac => "Decryption failed: wrong key or altered data.",
            Self::Unsupported => {
                "This account uses a newer encryption format that Cryptarch does not support yet."
            }
            Self::BadKdf => "The server sent unsafe key derivation settings, so sign-in was stopped.",
        })
    }
}
type Result<T> = std::result::Result<T, CryptoError>;

/// Legacy AES/HMAC or an SDK-managed COSE key. Wiped on drop.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SymKey {
    // The SDK zeroizes its own key on drop.
    #[zeroize(skip)]
    modern: Option<Box<SymmetricCryptoKey>>,
    enc: [u8; 32],
    mac: [u8; 32],
}

impl SymKey {
    pub fn from_bytes(b: &[u8]) -> Result<Self> {
        if b.len() > 64 {
            let key = SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(b))
                .map_err(|_| CryptoError::Malformed)?;
            if !matches!(key, SymmetricCryptoKey::XAes256GcmKey(_) | SymmetricCryptoKey::XChaCha20Poly1305Key(_)) {
                return Err(CryptoError::Unsupported);
            }
            return Ok(Self { modern: Some(Box::new(key)), enc: [0; 32], mac: [0; 32] });
        }
        if b.len() != 64 {
            return Err(CryptoError::Unsupported);
        }
        let mut k = SymKey { modern: None, enc: [0; 32], mac: [0; 32] };
        k.enc.copy_from_slice(&b[..32]);
        k.mac.copy_from_slice(&b[32..]);
        Ok(k)
    }

    pub fn generate() -> Self {
        let mut b = Zeroizing::new([0u8; 64]);
        OsRng.fill_bytes(&mut *b);
        Self::from_bytes(&*b).expect("64 bytes")
    }

    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        if let Some(key) = &self.modern {
            return Zeroizing::new(key.to_encoded().as_ref().to_vec());
        }
        Zeroizing::new([self.enc, self.mac].concat())
    }

    /// The key for one shared link, made from the seed inside it.
    pub fn for_share(seed: &[u8]) -> Self {
        let mut b = Zeroizing::new([0u8; 64]);
        hkdf::Hkdf::<Sha256>::new(Some(b"bitwarden-send"), seed).expand(b"send", &mut *b).expect("valid length");
        Self::from_bytes(&*b).expect("64 bytes")
    }

    pub(crate) fn sdk_key(&self) -> Result<SymmetricCryptoKey> {
        if let Some(key) = self.modern.as_deref() { return Ok(key.clone()); }
        SymmetricCryptoKey::try_from(&BitwardenLegacyKeyBytes::from(self.to_bytes().as_slice()))
            .map_err(|_| CryptoError::Malformed)
    }

    pub fn is_modern(&self) -> bool {
        self.modern.is_some()
    }

    pub fn wrap_key(&self, other: &Self) -> String {
        let bytes = other.to_bytes();
        if let Some(key) = self.modern.as_deref() {
            return (&BitwardenLegacyKeyBytes::from(bytes.as_slice())).encrypt_with_key(key)
                .expect("supported wrapping key").to_string();
        }
        self.encrypt(&bytes)
    }

    pub fn verify_account(&self, account: &serde_json::Value) -> Result<(RsaPrivateKey, u64)> {
        use crate::model::{get, text};
        if !matches!(self.modern.as_deref(), Some(SymmetricCryptoKey::XAes256GcmKey(_))) {
            return Err(CryptoError::Unsupported);
        }
        let pair = get(account, "publicKeyEncryptionKeyPair");
        let signing = get(account, "signatureKeyPair");
        let bytes = self.decrypt(text(signing, "wrappedSigningKey").ok_or(CryptoError::Malformed)?)?;
        let verifier = SigningKey::from_cose(&CoseKeyBytes::from(bytes.as_slice()))
            .map_err(|_| CryptoError::Malformed)?.to_verifying_key();
        let public = text(pair, "signedPublicKey").ok_or(CryptoError::Malformed)?
            .parse::<SignedPublicKey>().map_err(|_| CryptoError::Malformed)?
            .verify_and_unwrap(&verifier).map_err(|_| CryptoError::BadMac)?;
        let state = text(get(account, "securityState"), "securityState").ok_or(CryptoError::Malformed)?;
        #[derive(Deserialize)]
        struct State { version: u64 }
        let state: State = SignedObject::from_cose(&CoseSign1Bytes::from(B64.decode(state).map_err(|_| CryptoError::Malformed)?))
            .map_err(|_| CryptoError::Malformed)?
            .verify_and_unwrap(&verifier, &SigningNamespace::SecurityState).map_err(|_| CryptoError::BadMac)?;
        if !(1..=2).contains(&state.version) { return Err(CryptoError::Unsupported); }
        let private = parse_private_key(&self.decrypt(text(pair, "wrappedPrivateKey").ok_or(CryptoError::Malformed)?)?)?;
        use rsa::pkcs8::EncodePublicKey;
        let derived = private.to_public_key().to_public_key_der().map_err(|_| CryptoError::Malformed)?;
        if derived.as_bytes() != public.to_der().map_err(|_| CryptoError::Malformed)?.as_ref() {
            return Err(CryptoError::BadMac);
        }
        Ok((private, state.version))
    }

    pub fn encrypt(&self, plain: &[u8]) -> String {
        if let Some(key) = self.modern.as_deref() {
            let value: EncString = match std::str::from_utf8(plain) {
                Ok(text) => text.encrypt_with_key(key),
                Err(_) => (&OctetStreamBytes::from(plain)).encrypt_with_key(key),
            }.expect("supported encryption key");
            return value.to_string();
        }
        let (iv, ct, tag) = self.seal(plain);
        format!("2.{}|{}|{}", B64.encode(iv), B64.encode(ct), B64.encode(tag))
    }

    /// Encrypt to the binary form used for files: type, iv, mac, ciphertext.
    pub fn encrypt_bytes(&self, plain: &[u8]) -> Vec<u8> {
        if let Some(key) = self.modern.as_deref() {
            return (&OctetStreamBytes::from(plain)).encrypt_with_key(key)
                .expect("supported file key").to_buffer().expect("valid ciphertext");
        }
        let (iv, ct, tag) = self.seal(plain);
        [&[2u8][..], &iv, &tag, &ct].concat()
    }

    fn seal(&self, plain: &[u8]) -> ([u8; 16], Vec<u8>, [u8; 32]) {
        let mut iv = [0u8; 16];
        OsRng.fill_bytes(&mut iv);
        let ct = Enc::new(&self.enc.into(), &iv.into()).encrypt_padded_vec_mut::<Pkcs7>(plain);
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&self.mac).expect("any length");
        m.update(&iv);
        m.update(&ct);
        (iv, ct, m.finalize().into_bytes().into())
    }

    /// The reverse of `encrypt_bytes`.
    pub fn decrypt_bytes(&self, b: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if let Some(key) = self.modern.as_deref() {
            let value = EncString::from_buffer(b).map_err(|_| CryptoError::Malformed)?;
            return value.decrypt_with_key(key).map(Zeroizing::new).map_err(|_| CryptoError::BadMac);
        }
        if b.first() != Some(&2) {
            return Err(CryptoError::Unsupported);
        }
        if b.len() < 49 {
            return Err(CryptoError::Malformed);
        }
        self.unseal(&b[1..17], &b[49..], &b[17..49])
    }

    pub fn decrypt(&self, s: &str) -> Result<Zeroizing<Vec<u8>>> {
        if let Some(key) = self.modern.as_deref() {
            let value = EncString::parse_strict(s).map_err(|_| CryptoError::Malformed)?;
            return value.decrypt_with_key(key).map(Zeroizing::new).map_err(|_| CryptoError::BadMac);
        }
        let (ty, body) = s.split_once('.').ok_or(CryptoError::Malformed)?;
        if ty != "2" {
            return Err(CryptoError::Unsupported);
        }
        let mut parts = body.split('|').map(|p| B64.decode(p).map_err(|_| CryptoError::Malformed));
        let mut next = || parts.next().ok_or(CryptoError::Malformed)?;
        let (iv, ct, tag) = (next()?, next()?, next()?);
        self.unseal(&iv, &ct, &tag)
    }

    fn unseal(&self, iv: &[u8], ct: &[u8], tag: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        if iv.len() != 16 {
            return Err(CryptoError::Malformed);
        }
        // Authenticate before touching the ciphertext (constant-time compare).
        let mut m = <Hmac<Sha256> as Mac>::new_from_slice(&self.mac).expect("any length");
        m.update(iv);
        m.update(ct);
        m.verify_slice(tag).map_err(|_| CryptoError::BadMac)?;
        Dec::new_from_slices(&self.enc, iv)
            .map_err(|_| CryptoError::Malformed)?
            .decrypt_padded_vec_mut::<Pkcs7>(ct)
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Malformed)
    }

    pub fn decrypt_str(&self, s: &str) -> Result<Zeroizing<String>> {
        let b = self.decrypt(s)?;
        std::str::from_utf8(&b)
            .map(|s| Zeroizing::new(s.to_owned()))
            .map_err(|_| CryptoError::Malformed)
    }

    pub fn unwrap_key(&self, s: &str) -> Result<SymKey> {
        SymKey::from_bytes(&self.decrypt(s)?)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Kdf {
    /// 0 = PBKDF2-SHA256, 1 = Argon2id
    pub kind: u32,
    pub iterations: u32,
    pub memory_mib: Option<u32>,
    pub parallelism: Option<u32>,
    pub salt: String,
}

#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MasterKey([u8; 32]);

impl MasterKey {
    pub fn derive(password: &str, kdf: &Kdf) -> Result<Self> {
        let mut out = [0u8; 32];
        match kdf.kind {
            // Floors stop a hostile server from requesting a trivially crackable hash.
            0 if (5_000..=10_000_000).contains(&kdf.iterations) => {
                pbkdf2::pbkdf2_hmac::<Sha256>(
                    password.as_bytes(),
                    kdf.salt.as_bytes(),
                    kdf.iterations,
                    &mut out,
                );
            }
            1 => {
                let mem = kdf.memory_mib.unwrap_or(64);
                let par = kdf.parallelism.unwrap_or(4);
                if !(15..=1024).contains(&mem)
                    || !(2..=100).contains(&kdf.iterations)
                    || !(1..=16).contains(&par)
                {
                    return Err(CryptoError::BadKdf);
                }
                let params = argon2::Params::new(mem * 1024, kdf.iterations, par, Some(32))
                    .map_err(|_| CryptoError::BadKdf)?;
                argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params)
                    .hash_password_into(
                        password.as_bytes(),
                        &Sha256::digest(kdf.salt.as_bytes()),
                        &mut out,
                    )
                    .map_err(|_| CryptoError::BadKdf)?;
            }
            _ => return Err(CryptoError::BadKdf),
        }
        Ok(MasterKey(out))
    }

    /// What the server sees in place of the password.
    pub fn auth_hash(&self, password: &str) -> Zeroizing<String> {
        let mut out = Zeroizing::new([0u8; 32]);
        pbkdf2::pbkdf2_hmac::<Sha256>(&self.0, password.as_bytes(), 1, &mut *out);
        Zeroizing::new(B64.encode(*out))
    }

    pub fn stretch(&self) -> SymKey {
        let hk = hkdf::Hkdf::<Sha256>::from_prk(&self.0).expect("32-byte prk");
        let mut k = SymKey { modern: None, enc: [0; 32], mac: [0; 32] };
        hk.expand(b"enc", &mut k.enc).expect("valid length");
        hk.expand(b"mac", &mut k.mac).expect("valid length");
        k
    }
}

/// Organisation keys arrive wrapped with the user's RSA key (type 4, OAEP-SHA1).
pub fn unwrap_org_key(private: &RsaPrivateKey, s: &str) -> Result<SymKey> {
    let (ty, body) = s.split_once('.').ok_or(CryptoError::Malformed)?;
    let ct = B64
        .decode(body.split('|').next().unwrap_or(""))
        .map_err(|_| CryptoError::Malformed)?;
    let plain = match ty {
        "4" | "6" => private.decrypt_blinded(&mut OsRng, Oaep::new::<sha1::Sha1>(), &ct),
        "3" | "5" => private.decrypt_blinded(&mut OsRng, Oaep::new::<Sha256>(), &ct),
        _ => return Err(CryptoError::Unsupported),
    };
    SymKey::from_bytes(&Zeroizing::new(plain.map_err(|_| CryptoError::BadMac)?))
}

pub fn parse_private_key(der: &[u8]) -> Result<RsaPrivateKey> {
    RsaPrivateKey::from_pkcs8_der(der).map_err(|_| CryptoError::Malformed)
}

pub fn uri_checksum(uri: &str) -> String {
    B64.encode(Sha256::digest(uri.as_bytes()))
}

#[cfg(test)]
mod tests {
    #[test]
    fn sdk_account() {
        use bitwarden_crypto::{PrivateKey, PublicKeyEncryptionAlgorithm, SignatureAlgorithm, SignedPublicKeyMessage};
        let raw = SymmetricCryptoKey::make(bitwarden_crypto::SymmetricKeyAlgorithm::XAes256Gcm);
        let key = SymKey::from_bytes(raw.to_encoded().as_ref()).unwrap();
        let private = PrivateKey::make(PublicKeyEncryptionAlgorithm::RsaOaepSha1);
        let signing = SigningKey::make(SignatureAlgorithm::default_algorithm());
        let public = SignedPublicKeyMessage::from_public_key(&private.to_public_key()).unwrap().sign(&signing).unwrap();
        let state = signing.sign(&serde_json::json!({"version": 2}), &SigningNamespace::SecurityState).unwrap();
        let mut data = serde_json::json!({
            "publicKeyEncryptionKeyPair": {
                "wrappedPrivateKey": (&private.to_der().unwrap()).encrypt_with_key(&raw).unwrap().to_string(),
                "signedPublicKey": String::from(public)
            },
            "signatureKeyPair": {"wrappedSigningKey": (&signing.to_cose()).encrypt_with_key(&raw).unwrap().to_string()},
            "securityState": {"securityState": B64.encode(state.to_cose().as_ref())}
        });
        key.verify_account(&data).unwrap();
        data["securityState"]["securityState"] = data["publicKeyEncryptionKeyPair"]["signedPublicKey"].clone();
        assert!(key.verify_account(&data).is_err());
    }

    #[test]
    fn v2_roundtrip() {
        let raw = SymmetricCryptoKey::make(bitwarden_crypto::SymmetricKeyAlgorithm::XAes256Gcm);
        let master = SymKey::generate();
        let key = master.unwrap_key(&master.encrypt(raw.to_encoded().as_ref())).unwrap();
        let text = key.encrypt(b"website");
        assert!(text.starts_with("7."));
        assert_eq!(&**key.decrypt_str(&text).unwrap(), "website");
        let item = SymKey::generate();
        assert_eq!(key.unwrap_key(&key.wrap_key(&item)).unwrap().to_bytes(), item.to_bytes());
        assert_eq!(&**key.decrypt_bytes(&key.encrypt_bytes(b"file")).unwrap(), b"file");
        assert!(key.decrypt(&master.encrypt(b"website")).is_err());
    }

    use super::*;

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    #[test]
    fn round_trip_and_tamper() {
        let k = SymKey::generate();
        let s = k.encrypt("pässword".as_bytes());
        assert_eq!(k.decrypt_str(&s).unwrap().as_str(), "pässword");
        assert_eq!(SymKey::generate().decrypt(&s).unwrap_err(), CryptoError::BadMac);
        let mut p: Vec<String> = s[2..].split('|').map(String::from).collect();
        let mut ct = B64.decode(&p[1]).unwrap();
        ct[0] ^= 1;
        p[1] = B64.encode(ct);
        assert_eq!(k.decrypt(&format!("2.{}", p.join("|"))).unwrap_err(), CryptoError::BadMac);
        let mut b = k.encrypt_bytes(b"a file");
        assert_eq!(&**k.decrypt_bytes(&b).unwrap(), b"a file");
        *b.last_mut().unwrap() ^= 1;
        assert_eq!(k.decrypt_bytes(&b).unwrap_err(), CryptoError::BadMac);
        assert!(k.decrypt_bytes(&[2; 20]).is_err() && k.decrypt_bytes(&[]).is_err());
        assert_eq!(k.decrypt("7.abc").unwrap_err(), CryptoError::Unsupported);
    }

    /// Expected values come from an independent implementation (Python's hashlib
    /// and hmac, see tests/vectors.py).
    #[test]
    fn derivation_matches_reference() {
        let kdf = Kdf { kind: 0, iterations: 5000, memory_mib: None, parallelism: None,
            salt: "test@example.com".into() };
        let mk = MasterKey::derive("correct horse", &kdf).unwrap();
        assert_eq!(hex(&mk.0), include_str!("../tests/v_master.txt").trim());
        assert_eq!(mk.auth_hash("correct horse").as_str(), include_str!("../tests/v_auth.txt").trim());
        assert_eq!(hex(&mk.stretch().to_bytes()), include_str!("../tests/v_stretch.txt").trim());
    }

    #[test]
    fn argon2_matches_reference() {
        let kdf = Kdf { kind: 1, iterations: 3, memory_mib: Some(64), parallelism: Some(4),
            salt: "test@example.com".into() };
        let mk = MasterKey::derive("correct horse", &kdf).unwrap();
        assert_eq!(hex(&mk.0), include_str!("../tests/v_argon2.txt").trim());
    }

    #[test]
    fn weak_kdf_refused() {
        let kdf = Kdf { kind: 0, iterations: 1, memory_mib: None, parallelism: None, salt: "a".into() };
        assert!(matches!(MasterKey::derive("x", &kdf), Err(CryptoError::BadKdf)));
    }
}
