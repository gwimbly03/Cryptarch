//! The live-update channel: SignalR over a WebSocket, encoded as MessagePack.
//! The server sends a small message the moment anything in the vault changes.

use crate::api::{Api, ApiError};
use futures_util::{SinkExt, StreamExt};
use rmpv::Value;
use std::{sync::Arc, time::Duration};
use tokio::{sync::mpsc, time};
use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest, Message};

#[derive(Debug, Clone, PartialEq)]
pub enum Push {
    Up,
    Down,
    Changed(String),
    Deleted(String),
    /// Something wider changed; fetch the whole vault.
    Resync,
    LogOut,
}

const HANDSHAKE: &str = "{\"protocol\":\"messagepack\",\"version\":1}\u{1e}";
const PING: [u8; 3] = [2, 0x91, 6];

/// Keep a connection open until the task is aborted, reconnecting with backoff.
pub async fn run(api: Arc<Api>, device_id: String, tx: mpsc::UnboundedSender<Push>) {
    let mut delay = 1.0f32;
    let mut query_auth = false;
    loop {
        let started = time::Instant::now();
        let r = connect(&api, &device_id, &tx, query_auth).await;
        if tx.send(Push::Down).is_err() {
            return;
        }
        if let Err(tungstenite::Error::Http(r)) = &r {
            if r.status() == 401 {
                // Some proxies drop the header; the query form is the fallback.
                query_auth = !query_auth;
                api.expire_access().await;
            }
        }
        if started.elapsed() > Duration::from_secs(60) {
            delay = 1.0;
        }
        time::sleep(Duration::from_secs_f32(delay * (0.8 + rand::random::<f32>() * 0.4))).await;
        delay = (delay * 2.0).min(60.0);
    }
}

async fn connect(api: &Api, device_id: &str, tx: &mpsc::UnboundedSender<Push>, query_auth: bool) -> Result<(), tungstenite::Error> {
    let closed = || tungstenite::Error::ConnectionClosed;
    let token = api.bearer().await.map_err(|e| {
        if matches!(e, ApiError::SignedOut) {
            let _ = tx.send(Push::LogOut);
        }
        closed()
    })?;
    let mut url = format!("{}/hub", api.urls.notifications.replacen("http", "ws", 1));
    if query_auth {
        url = format!("{url}?access_token={}", token.as_str());
    }
    let mut req = url.into_client_request()?;
    if !query_auth {
        req.headers_mut().insert("Authorization", format!("Bearer {}", token.as_str()).parse().map_err(|_| closed())?);
    }
    let (mut ws, _) = time::timeout(Duration::from_secs(15), tokio_tungstenite::connect_async_with_config(req, None, true))
        .await.map_err(|_| closed())??;
    ws.send(Message::text(HANDSHAKE)).await?;

    let mut ping = time::interval(Duration::from_secs(15));
    let mut last_seen = time::Instant::now();
    let mut ready = false;
    loop {
        tokio::select! {
            _ = ping.tick() => {
                // The server speaks at least every 15 seconds; silence means a dead link.
                if last_seen.elapsed() > Duration::from_secs(45) {
                    return Err(closed());
                }
                if ready {
                    ws.send(Message::binary(PING.to_vec())).await?;
                }
            }
            msg = ws.next() => {
                let msg = msg.ok_or_else(closed)??;
                last_seen = time::Instant::now();
                let data = match &msg {
                    Message::Binary(b) => &b[..],
                    Message::Text(t) => t.as_bytes(),
                    Message::Close(_) => return Ok(()),
                    _ => continue,
                };
                let mut rest = data;
                if !ready {
                    let end = data.iter().position(|b| *b == 0x1e).ok_or_else(closed)?;
                    let hello: serde_json::Value = serde_json::from_slice(&data[..end]).unwrap_or_default();
                    if hello.get("error").is_some_and(|e| !e.is_null()) {
                        return Err(closed());
                    }
                    ready = true;
                    let _ = tx.send(Push::Up);
                    rest = &data[end + 1..];
                }
                for frame in frames(rest) {
                    match decode(frame, device_id) {
                        Decoded::Push(p) => { let _ = tx.send(p); }
                        Decoded::Close => return Ok(()),
                        Decoded::Ignore => {}
                    }
                }
            }
        }
    }
}

/// Split a payload into messages, each prefixed with a variable-length size.
fn frames(mut b: &[u8]) -> Vec<&[u8]> {
    let mut out = vec![];
    while !b.is_empty() {
        let (mut len, mut n) = (0usize, 0);
        loop {
            let Some(&x) = b.get(n).filter(|_| n < 5) else { return out };
            len |= ((x & 0x7f) as usize) << (7 * n);
            n += 1;
            if x & 0x80 == 0 {
                break;
            }
        }
        let Some(f) = n.checked_add(len).and_then(|end| b.get(n..end)) else { return out };
        out.push(f);
        b = &b[n + len..];
    }
    out
}

enum Decoded {
    Push(Push),
    Close,
    Ignore,
}

fn field<'a>(v: &'a Value, name: &str) -> Option<&'a Value> {
    v.as_map()?.iter().find(|(k, _)| k.as_str().is_some_and(|k| k.eq_ignore_ascii_case(name))).map(|(_, v)| v)
}

fn decode(mut frame: &[u8], device_id: &str) -> Decoded {
    let Ok(v) = rmpv::decode::read_value(&mut frame) else { return Decoded::Ignore };
    let Some(a) = v.as_array() else { return Decoded::Ignore };
    match a.first().and_then(Value::as_u64) {
        Some(7) => return Decoded::Close,
        Some(1) if a.get(3).and_then(Value::as_str) == Some("ReceiveMessage") => {}
        _ => return Decoded::Ignore,
    }
    let Some(m) = a.get(4).and_then(|x| x.as_array()).and_then(|x| x.first()) else { return Decoded::Ignore };
    // Our own saves come back too; they are already on screen.
    if field(m, "ContextId").and_then(Value::as_str) == Some(device_id) {
        return Decoded::Ignore;
    }
    let payload = field(m, "Payload");
    let id = payload.and_then(|p| field(p, "Id")).and_then(Value::as_str).map(String::from);
    Decoded::Push(match (field(m, "Type").and_then(Value::as_u64), id) {
        (Some(0 | 1), Some(id)) => Push::Changed(id),
        (Some(2 | 9), Some(id)) => Push::Deleted(id),
        (Some(0..=8 | 10 | 12..=14 | 17), _) => Push::Resync,
        (Some(11), _) => Push::LogOut,
        _ => return Decoded::Ignore,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    fn message(ty: u8, ctx: Value) -> Vec<u8> {
        let v = Value::Array(vec![1.into(), Value::Map(vec![]), Value::Nil, "ReceiveMessage".into(),
            Value::Array(vec![Value::Map(vec![("ContextId".into(), ctx), ("Type".into(), ty.into()),
                ("Payload".into(), Value::Map(vec![("Id".into(), "abc".into())]))])])]);
        let mut b = vec![];
        rmpv::encode::write_value(&mut b, &v).unwrap();
        b
    }
    #[test]
    fn decodes_changes_and_skips_own() {
        assert!(matches!(decode(&message(1, Value::Nil), "me"), Decoded::Push(Push::Changed(id)) if id == "abc"));
        assert!(matches!(decode(&message(2, Value::Nil), "me"), Decoded::Push(Push::Deleted(_))));
        assert!(matches!(decode(&message(5, Value::Nil), "me"), Decoded::Push(Push::Resync)));
        assert!(matches!(decode(&message(1, "me".into()), "me"), Decoded::Ignore));
    }
    #[test]
    fn splits_frames_and_survives_garbage() {
        let big = vec![7u8; 200];
        let mut b = vec![2, 0x91, 6, 0xC8, 0x01];
        b.extend(&big);
        assert_eq!(frames(&b), vec![&[0x91u8, 6][..], &big[..]]);
        assert!(frames(&[0xff; 9]).is_empty());
        assert!(frames(&[50, 1]).is_empty());
    }
}
