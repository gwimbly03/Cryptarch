//! An SSH agent for the SSH keys in the vault. `ssh`, `git` and friends ask it
//! to sign; private keys never leave this process.

use crate::model::{Detail, Item};
use rsa::pkcs1v15;
use sha2::{Sha256, Sha512};
use rand::RngCore;
use ssh_key::{private::{Ed25519Keypair, KeypairData}, HashAlg, LineEnding, PrivateKey};
use zeroize::Zeroizing;
use signature::{SignatureEncoding, Signer};
use std::path::PathBuf;
use tokio::{io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt}, sync::{mpsc, oneshot}};

const FAILURE: u8 = 5;
const LIST: u8 = 11;
const LIST_ANSWER: u8 = 12;
const SIGN: u8 = 13;
const SIGN_ANSWER: u8 = 14;

pub enum Ask {
    List(oneshot::Sender<Vec<(Vec<u8>, String)>>),
    Sign { key: Vec<u8>, data: Vec<u8>, flags: u32, reply: oneshot::Sender<Vec<u8>> },
}

/// Where `ssh` finds the agent.
pub fn address() -> PathBuf {
    if cfg!(windows) {
        return PathBuf::from(r"\\.\pipe\openssh-ssh-agent");
    }
    if let Some(p) = std::env::var_os("CRYPTARCH_SSH_SOCK") {
        return p.into();
    }
    dirs::runtime_dir().or_else(dirs::data_local_dir).unwrap_or_default().join("cryptarch-ssh.sock")
}

#[cfg(windows)]
pub fn listen(tx: mpsc::UnboundedSender<Ask>) -> Result<impl std::future::Future<Output = ()>, String> {
    use tokio::net::windows::named_pipe::ServerOptions;
    let mut pipe = ServerOptions::new().first_pipe_instance(true).reject_remote_clients(true).create(address())
        .map_err(|_| "Another SSH agent is running. Turn off the Windows service \"OpenSSH Authentication Agent\", then try again.".to_string())?;
    Ok(async move {
        loop {
            if pipe.connect().await.is_err() {
                return;
            }
            let Ok(next) = ServerOptions::new().reject_remote_clients(true).create(address()) else { return };
            tokio::spawn(talk(std::mem::replace(&mut pipe, next), tx.clone()));
        }
    })
}

#[cfg(unix)]
pub fn listen(tx: mpsc::UnboundedSender<Ask>) -> Result<impl std::future::Future<Output = ()>, String> {
    use std::os::unix::fs::PermissionsExt;
    let at = address();
    let _ = std::fs::remove_file(&at);
    let l = tokio::net::UnixListener::bind(&at).map_err(|e| format!("Couldn't start the SSH agent: {e}"))?;
    let _ = std::fs::set_permissions(&at, PermissionsExt::from_mode(0o600));
    Ok(async move {
        while let Ok((s, _)) = l.accept().await {
            tokio::spawn(talk(s, tx.clone()));
        }
    })
}

async fn talk(mut s: impl AsyncRead + AsyncWrite + Unpin, tx: mpsc::UnboundedSender<Ask>) -> Option<()> {
    loop {
        let len = s.read_u32().await.ok()? as usize;
        if !(1..=256 * 1024).contains(&len) {
            return None;
        }
        let mut msg = vec![0; len];
        s.read_exact(&mut msg).await.ok()?;
        let out = answer(&msg, &tx).await.unwrap_or_else(|| vec![FAILURE]);
        s.write_u32(out.len() as u32).await.ok()?;
        s.write_all(&out).await.ok()?;
        s.flush().await.ok()?;
    }
}

async fn answer(msg: &[u8], tx: &mpsc::UnboundedSender<Ask>) -> Option<Vec<u8>> {
    match msg[0] {
        LIST => {
            let (reply, rx) = oneshot::channel();
            tx.send(Ask::List(reply)).ok()?;
            let keys = rx.await.ok()?;
            let mut out = vec![LIST_ANSWER];
            out.extend((keys.len() as u32).to_be_bytes());
            for (blob, name) in keys {
                put(&mut out, &blob);
                put(&mut out, name.as_bytes());
            }
            Some(out)
        }
        SIGN => {
            let mut rest = &msg[1..];
            let (key, data) = (take(&mut rest)?.to_vec(), take(&mut rest)?.to_vec());
            let flags = u32::from_be_bytes(rest.get(..4)?.try_into().ok()?);
            let (reply, rx) = oneshot::channel();
            tx.send(Ask::Sign { key, data, flags, reply }).ok()?;
            let mut out = vec![SIGN_ANSWER];
            put(&mut out, &rx.await.ok()?);
            Some(out)
        }
        _ => None,
    }
}

fn put(out: &mut Vec<u8>, b: &[u8]) {
    out.extend((b.len() as u32).to_be_bytes());
    out.extend(b);
}

fn take<'a>(b: &mut &'a [u8]) -> Option<&'a [u8]> {
    let n = u32::from_be_bytes(b.get(..4)?.try_into().ok()?) as usize;
    let v = b.get(4..n.checked_add(4)?)?;
    *b = &b[n + 4..];
    Some(v)
}

fn private(d: &Detail) -> Option<PrivateKey> {
    let pem = d.fields.iter().find(|f| f.label == "Private key")?;
    PrivateKey::from_openssh(pem.value.trim()).ok().filter(|k| !k.is_encrypted())
}

/// The stored fields of an SSH key: from the private key given, or for a new
/// Ed25519 key when it is empty.
pub fn fields(pem: &str, comment: &str) -> Result<Vec<(String, Zeroizing<String>)>, String> {
    let odd = |_| "That key couldn't be used.".to_string();
    let key = if pem.trim().is_empty() {
        let mut seed = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *seed);
        PrivateKey::new(KeypairData::Ed25519(Ed25519Keypair::from_seed(&seed)), comment.trim()).map_err(odd)?
    } else {
        let key = PrivateKey::from_openssh(pem.trim())
            .map_err(|_| "That isn't an OpenSSH private key. It starts with \"-----BEGIN OPENSSH PRIVATE KEY-----\".".to_string())?;
        if key.is_encrypted() {
            return Err("That key has a passphrase. Remove it with ssh-keygen -p first; the vault encrypts the key itself.".into());
        }
        key
    };
    Ok(vec![
        ("privateKey".into(), key.to_openssh(LineEnding::LF).map_err(odd)?),
        ("publicKey".into(), Zeroizing::new(key.public_key().to_openssh().map_err(odd)?)),
        ("keyFingerprint".into(), Zeroizing::new(key.fingerprint(HashAlg::Sha256).to_string())),
    ])
}

/// The public half in wire format, and its fingerprint.
pub fn public(i: &Item) -> Option<(Vec<u8>, String)> {
    let k = private(&i.open())?;
    Some((k.public_key().to_bytes().ok()?, k.fingerprint(HashAlg::Sha256).to_string()))
}

pub fn sign(i: &Item, data: &[u8], flags: u32) -> Option<Vec<u8>> {
    let k = private(&i.open())?;
    if let KeypairData::Rsa(pair) = k.key_data() {
        // Built by hand because ssh-key 0.6's own conversion rejects valid keys.
        let n = |m: &ssh_key::Mpint| m.as_positive_bytes().map(rsa::BigUint::from_bytes_be);
        let key = rsa::RsaPrivateKey::from_components(n(&pair.public.n)?, n(&pair.public.e)?, n(&pair.private.d)?, vec![n(&pair.private.p)?, n(&pair.private.q)?]).ok()?;
        // The old SHA-1 signatures are refused, as current servers do.
        let (name, sig) = if flags & 4 != 0 {
            ("rsa-sha2-512", pkcs1v15::SigningKey::<Sha512>::new(key).try_sign(data).ok()?.to_vec())
        } else if flags & 2 != 0 {
            ("rsa-sha2-256", pkcs1v15::SigningKey::<Sha256>::new(key).try_sign(data).ok()?.to_vec())
        } else {
            return None;
        };
        let mut out = vec![];
        put(&mut out, name.as_bytes());
        put(&mut out, &sig);
        return Some(out);
    }
    let sig: ssh_key::Signature = k.try_sign(data).ok()?;
    Vec::<u8>::try_from(sig).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_and_pasted_keys() {
        let made = fields("", "Deploy").unwrap();
        assert!(made[0].1.starts_with("-----BEGIN OPENSSH PRIVATE KEY-----") && made[1].1.starts_with("ssh-ed25519 ") && made[1].1.ends_with(" Deploy") && made[2].1.starts_with("SHA256:"));
        assert_ne!(*made[0].1, *fields("", "Deploy").unwrap()[0].1);
        // Windows line ends and stray space from pasting are fine.
        let again = fields(&format!("  {}\r\n", made[0].1.replace('\n', "\r\n")), "ignored").unwrap();
        assert_eq!((&*again[1].1, &*again[2].1), (&*made[1].1, &*made[2].1));
        assert!(fields("ssh-ed25519 AAAA", "").is_err());
    }
}
