//! Cliente del relay: transporte sustituible y operaciones de la API.

use std::borrow::Cow;
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use base64::prelude::{Engine as _, BASE64_URL_SAFE_NO_PAD as B64};
use ed25519_dalek::SigningKey;
use futures_util::{SinkExt, StreamExt};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use serde_json::json;
use tokio_tungstenite::tungstenite::{protocol::WebSocketConfig, Message as WsMessage};
use tokio_tungstenite::Connector;

use crate::codec::{encode, sha256, sign, Id16, Id32};
use crate::error::{CoreError, Result};
use crate::identity::host_of;

const MAX_RESPONSE: usize = 8 << 20;
const TIMEOUT: Duration = Duration::from_secs(60);
/// Los trozos de un adjunto tardan más, pero no pueden quedarse parados.
const TOTAL_TIMEOUT: Duration = Duration::from_secs(6 * 60);
/// Velocidad mínima de subida, en bytes por segundo.
const SLOWEST: u64 = 16 << 10;

pub struct Request {
    pub method: Cow<'static, str>,
    pub url: String,
    pub bearer: Option<String>,
    pub headers: Vec<(Cow<'static, str>, String)>,
    pub body: Vec<u8>,
}
#[derive(Default)]
pub struct Response {
    pub status: u16,
    pub retry_after: Option<u64>,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}
/// La petición pudo o no llegar al relay.
#[derive(Debug)]
pub struct NetError;

#[async_trait]
pub trait Transport: Send + Sync {
    async fn send(&self, r: Request) -> std::result::Result<Response, NetError>;
    async fn connect(&self, url: &str) -> std::result::Result<Box<dyn WsStream>, NetError>;
}
#[async_trait]
pub trait WsStream: Send {
    async fn send(&mut self, b: Vec<u8>) -> std::result::Result<(), NetError>;
    /// Se puede cancelar sin perder mensajes.
    async fn recv(&mut self) -> std::result::Result<Vec<u8>, NetError>;
}

pub struct HttpTransport(reqwest::Client, Arc<rustls::ClientConfig>);

impl HttpTransport {
    pub fn new() -> Result<Self> {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_safe_default_protocol_versions()
            .map_err(|_| CoreError::Network)?
            .with_root_certificates(roots)
            .with_no_client_auth();
        reqwest::Client::builder()
            .tls_backend_preconfigured(tls.clone())
            .timeout(TOTAL_TIMEOUT)
            .connect_timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .map(|c| Self(c, Arc::new(tls)))
            .map_err(|_| CoreError::Network)
    }
}

#[async_trait]
impl Transport for HttpTransport {
    async fn send(&self, r: Request) -> std::result::Result<Response, NetError> {
        let method = r.method.parse().map_err(|_| NetError)?;
        let limit = TIMEOUT + Duration::from_secs(r.body.len() as u64 / SLOWEST);
        let mut b = self.0.request(method, &r.url).body(r.body);
        if let Some(t) = &r.bearer {
            b = b.bearer_auth(t);
        }
        for (k, v) in &r.headers {
            b = b.header(&**k, v);
        }
        let mut resp = tokio::time::timeout(limit, b.send()).await.map_err(|_| NetError)?.map_err(|_| NetError)?;
        let status = resp.status().as_u16();
        let retry_after = resp.headers().get("retry-after").and_then(|v| v.to_str().ok()?.parse().ok());
        let headers = resp.headers().iter().filter_map(|(k, v)| Some((k.to_string(), v.to_str().ok()?.to_string()))).collect();
        let mut body = Vec::new();
        while let Some(c) = tokio::time::timeout(TIMEOUT, resp.chunk()).await.map_err(|_| NetError)?.map_err(|_| NetError)? {
            if body.len() + c.len() > MAX_RESPONSE {
                return Err(NetError);
            }
            body.extend_from_slice(&c);
        }
        Ok(Response { status, retry_after, headers, body })
    }

    async fn connect(&self, url: &str) -> std::result::Result<Box<dyn WsStream>, NetError> {
        let cfg = WebSocketConfig::default().max_message_size(Some(1 << 20)).max_frame_size(Some(1 << 20));
        let c = tokio_tungstenite::connect_async_tls_with_config(url, Some(cfg), true, Some(Connector::Rustls(self.1.clone())));
        let (s, _) = tokio::time::timeout(TIMEOUT, c).await.map_err(|_| NetError)?.map_err(|_| NetError)?;
        Ok(Box::new(Ws(s)))
    }
}

struct Ws(tokio_tungstenite::WebSocketStream<tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>>);

#[async_trait]
impl WsStream for Ws {
    async fn send(&mut self, b: Vec<u8>) -> std::result::Result<(), NetError> {
        let s = self.0.send(WsMessage::Binary(b.into()));
        tokio::time::timeout(TIMEOUT, s).await.map_err(|_| NetError)?.map_err(|_| NetError)
    }
    async fn recv(&mut self) -> std::result::Result<Vec<u8>, NetError> {
        loop {
            // El relay envía ping cada 30 s: más silencio es una conexión muerta.
            let next = tokio::time::timeout(Duration::from_secs(90), self.0.next());
            match next.await.map_err(|_| NetError)? {
                Some(Ok(WsMessage::Binary(b))) => return Ok(b.to_vec()),
                Some(Ok(WsMessage::Ping(_) | WsMessage::Pong(_))) => {}
                _ => return Err(NetError),
            }
        }
    }
}

// ---- API ----

#[derive(Serialize, Deserialize)]
pub struct Deposited {
    pub seq: u64,
    #[serde(with = "serde_bytes")]
    pub blob_id: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}
#[derive(Serialize, Deserialize)]
pub struct LogAppend {
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub next_write_pk: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub sig: Vec<u8>,
}
#[derive(Deserialize)]
pub struct LogEntry {
    pub epoch: u64,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub next_write_pk: Vec<u8>,
}
#[derive(Deserialize)]
pub struct LogPage {
    pub epoch: u64,
    pub entries: Vec<LogEntry>,
}
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Frame {
    #[serde(rename = "type")]
    pub kind: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub session: String,
    #[serde(with = "serde_bytes", skip_serializing_if = "Vec::is_empty")]
    pub mailbox_id: Vec<u8>,
    #[serde(skip_serializing_if = "is_zero")]
    pub seq: u64,
    #[serde(with = "serde_bytes", skip_serializing_if = "Vec::is_empty")]
    pub blob_id: Vec<u8>,
    #[serde(with = "serde_bytes", skip_serializing_if = "Vec::is_empty")]
    pub data: Vec<u8>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub blob_ids: Vec<serde_bytes::ByteBuf>,
}
fn is_zero(n: &u64) -> bool {
    *n == 0
}

pub fn parse<T: DeserializeOwned>(b: &[u8]) -> Result<T> {
    ciborium::from_reader(b).map_err(|_| CoreError::Invalid("respuesta del relay"))
}

/// Construye el cuerpo exacto que se guarda antes de publicarlo.
pub fn log_body(relay: &str, log: &Id32, epoch: u64, data: &[u8], key: &SigningKey, next: &Id32) -> Result<Vec<u8>> {
    let msg = encode(&(host_of(relay)?, log, epoch, sha256(data), next));
    let sig = sign(key, "mx/log-append/v1", &msg);
    Ok(encode(&LogAppend { data: data.to_vec(), next_write_pk: next.0.to_vec(), sig }))
}

struct Session {
    token: String,
    renew_at: i64,
    boxes: HashSet<Id32>,
}

/// Cliente de todos los relays. Las sesiones viven solo en memoria.
pub struct Relay {
    pub t: Arc<dyn Transport>,
    sessions: HashMap<String, Session>,
}

impl Relay {
    pub fn new(t: Arc<dyn Transport>) -> Self {
        Self { t, sessions: HashMap::new() }
    }

    async fn call(
        &self, method: &'static str, relay: &str, path: String, bearer: Option<String>, body: Vec<u8>,
        headers: Vec<(&'static str, String)>,
    ) -> Result<Response> {
        let url = format!("{relay}/v1/{path}");
        self.t.send(Request { method: method.into(), url, bearer, headers: headers.into_iter().map(|(k, v)| (k.into(), v)).collect(), body }).await.map_err(|_| CoreError::Network)
    }

    /// Devuelve una sesión que cubre todos los buzones, y la renueva si no.
    pub async fn session(&mut self, relay: &str, boxes: &[(Id32, SigningKey)], now: i64) -> Result<String> {
        if let Some(s) = self.sessions.get(relay) {
            if now < s.renew_at && boxes.iter().all(|b| s.boxes.contains(&b.0)) {
                return Ok(s.token.clone());
            }
        }
        #[derive(Deserialize)]
        struct Challenge {
            nonce: String,
        }
        #[derive(Deserialize)]
        struct Opened {
            session: String,
        }
        let bad = |_| CoreError::Invalid("respuesta del relay");
        let r = ok(self.call("POST", relay, "challenge".into(), None, vec![], vec![]).await?)?;
        let c: Challenge = serde_json::from_slice(&r.body).map_err(bad)?;
        let nonce = B64.decode(&c.nonce).map_err(|_| CoreError::Invalid("respuesta del relay"))?;
        let host = host_of(relay)?;
        let proofs: Vec<_> = boxes
            .iter()
            .map(|(id, k)| {
                let msg = encode(&(&host, serde_bytes::Bytes::new(&nonce), id));
                json!({"bk_pub": B64.encode(k.verifying_key().as_bytes()),
                       "sig": B64.encode(sign(k, "mx/relay-auth/v1", &msg))})
            })
            .collect();
        let body = json!({"nonce": c.nonce, "boxes": proofs}).to_string().into_bytes();
        let r = ok(self.call("POST", relay, "session".into(), None, body, vec![]).await?)?;
        let o: Opened = serde_json::from_slice(&r.body).map_err(bad)?;
        // Duración propia: el reloj del relay y el nuestro pueden diferir.
        let s = Session { token: o.session, renew_at: now + 10 * 60_000, boxes: boxes.iter().map(|b| b.0).collect() };
        let token = s.token.clone();
        self.sessions.insert(relay.into(), s);
        Ok(token)
    }

    pub fn forget_session(&mut self, relay: &str) {
        self.sessions.remove(relay);
    }

    pub async fn put_box(&self, relay: &str, sess: &str, id: &Id32, send: &Id32, code: Option<&str>) -> Result<()> {
        let body = json!({"send_token_hash": B64.encode(sha256(&send.0).0)}).to_string().into_bytes();
        ok(self.call("PUT", relay, format!("box/{}", b64(&id.0)), Some(sess.into()), body, access(code)).await?)?;
        Ok(())
    }

    pub async fn delete_box(&self, relay: &str, sess: &str, id: &Id32) -> Result<()> {
        ok(self.call("DELETE", relay, format!("box/{}", b64(&id.0)), Some(sess.into()), vec![], vec![]).await?)?;
        Ok(())
    }

    /// Un destino por cada buzón. `gateway` es una URL base distinta del relay.
    pub async fn push_handles(&self, gateway: &str, token: &str, count: usize) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        struct Out {
            handles: Vec<String>,
        }
        let body = json!({"token": token, "count": count}).to_string().into_bytes();
        let r = ok(self.call("POST", gateway, "handles".into(), None, body, vec![]).await?)?;
        let o: Out = serde_json::from_slice(&r.body).map_err(|_| CoreError::Invalid("respuesta del relay"))?;
        if o.handles.len() == count { Ok(o.handles) } else { Err(CoreError::Invalid("respuesta del relay")) }
    }

    /// `target` nulo elimina el aviso.
    pub async fn set_push(&self, relay: &str, sess: &str, id: &Id32, target: Option<serde_json::Value>) -> Result<()> {
        let (method, body) = target.map_or(("DELETE", vec![]), |t| ("PUT", t.to_string().into_bytes()));
        ok(self.call(method, relay, format!("box/{}/push", b64(&id.0)), Some(sess.into()), body, vec![]).await?)?;
        Ok(())
    }

    pub async fn fetch(&self, relay: &str, sess: &str, id: &Id32) -> Result<Vec<Deposited>> {
        let path = format!("box/{}/msg?limit=200", b64(&id.0));
        parse(&ok(self.call("GET", relay, path, Some(sess.into()), vec![], vec![]).await?)?.body)
    }

    pub async fn ack(&self, relay: &str, sess: &str, id: &Id32, blobs: &[Id16]) -> Result<()> {
        let ids: Vec<_> = blobs.iter().map(|b| b64(&b.0)).collect();
        let body = json!({"blob_ids": ids}).to_string().into_bytes();
        ok(self.call("POST", relay, format!("box/{}/ack", b64(&id.0)), Some(sess.into()), body, vec![]).await?)?;
        Ok(())
    }

    /// El estado lo interpreta la cola de salida.
    pub async fn deposit(
        &self, relay: &str, id: &Id32, send: &Id32, blob: &Id16, env: Vec<u8>, quiet: bool,
    ) -> Result<Response> {
        let h = if quiet { vec![("X-Push", "none".to_string())] } else { vec![] };
        self.call("PUT", relay, format!("box/{}/msg/{}", b64(&id.0), b64(&blob.0)), Some(b64(&send.0)), env, h).await
    }

    /// `mailbox` es el buzón propio al que se carga la cuota.
    pub async fn put_blob(&self, relay: &str, sess: &str, mailbox: &Id32, id: &Id32, delete: &Id32, data: Vec<u8>) -> Result<()> {
        let path = format!("blob/{}?box={}", b64(&id.0), b64(&mailbox.0));
        let h = vec![("X-Delete-Token-Hash", b64(&sha256(&delete.0).0))];
        ok(self.call("PUT", relay, path, Some(sess.into()), data, h).await?)?;
        Ok(())
    }

    /// Nulo si no existe o caducó.
    pub async fn get_blob(&self, relay: &str, id: &Id32) -> Result<Option<Vec<u8>>> {
        let r = self.call("GET", relay, format!("blob/{}", b64(&id.0)), None, vec![], vec![]).await?;
        if r.status == 404 { Ok(None) } else { ok(r).map(|r| Some(r.body)) }
    }

    pub async fn delete_blob(&self, relay: &str, id: &Id32, delete: &Id32) -> Result<()> {
        ok(self.call("DELETE", relay, format!("blob/{}", b64(&id.0)), Some(b64(&delete.0)), vec![], vec![]).await?)?;
        Ok(())
    }

    pub async fn count_key_packages(&self, relay: &str, sess: &str, id: &Id32) -> Result<u32> {
        #[derive(Deserialize)]
        struct Count {
            remaining: u32,
        }
        let r = ok(self.call("GET", relay, format!("box/{}/kp", b64(&id.0)), Some(sess.into()), vec![], vec![]).await?)?;
        let c: Count = serde_json::from_slice(&r.body).map_err(|_| CoreError::Invalid("respuesta del relay"))?;
        Ok(c.remaining)
    }

    /// Cada elemento va con su marca de último recurso.
    pub async fn put_key_packages(&self, relay: &str, sess: &str, id: &Id32, items: Vec<(Vec<u8>, bool)>) -> Result<()> {
        #[derive(Serialize)]
        struct Item {
            #[serde(with = "serde_bytes")]
            data: Vec<u8>,
            last_resort: bool,
        }
        let body = encode(&items.into_iter().map(|(data, last_resort)| Item { data, last_resort }).collect::<Vec<_>>());
        ok(self.call("PUT", relay, format!("box/{}/kp", b64(&id.0)), Some(sess.into()), body, vec![]).await?)?;
        Ok(())
    }

    pub async fn take_key_package(&self, relay: &str, id: &Id32, send: &Id32) -> Result<Vec<u8>> {
        let path = format!("box/{}/kp/take", b64(&id.0));
        Ok(ok(self.call("POST", relay, path, Some(b64(&send.0)), vec![], vec![]).await?)?.body)
    }

    pub async fn create_log(&self, relay: &str, sess: &str, init: Vec<u8>, code: Option<&str>) -> Result<()> {
        ok(self.call("POST", relay, "log".into(), Some(sess.into()), init, access(code)).await?)?;
        Ok(())
    }

    pub async fn append_log(&self, relay: &str, log: &Id32, epoch: u64, body: Vec<u8>) -> Result<u16> {
        Ok(self.call("PUT", relay, format!("log/{}/{epoch}", b64(&log.0)), None, body, vec![]).await?.status)
    }

    pub async fn read_log(&self, relay: &str, log: &Id32, read: &Id32, from: u64) -> Result<LogPage> {
        let path = format!("log/{}?from={from}", b64(&log.0));
        parse(&ok(self.call("GET", relay, path, Some(b64(&read.0)), vec![], vec![]).await?)?.body)
    }

    pub async fn listen(&self, relay: &str, sess: &str) -> Result<Box<dyn WsStream>> {
        let url = format!("{}/v1/listen", relay.replacen("http", "ws", 1));
        let mut ws = self.t.connect(&url).await.map_err(|_| CoreError::Network)?;
        let auth = Frame { kind: "auth".into(), session: sess.into(), ..Default::default() };
        ws.send(encode(&auth)).await.map_err(|_| CoreError::Network)?;
        Ok(ws)
    }
}

pub fn log_init(log: &Id32, epoch: u64, write_pk: &Id32, read: &Id32) -> Vec<u8> {
    json!({"log_id": b64(&log.0), "epoch": epoch, "write_pk": b64(&write_pk.0),
           "read_token_hash": b64(&sha256(&read.0).0)})
    .to_string()
    .into_bytes()
}

fn access(code: Option<&str>) -> Vec<(&'static str, String)> {
    code.map(|c| ("X-Access-Code", c.to_string())).into_iter().collect()
}
fn b64(b: &[u8]) -> String {
    B64.encode(b)
}
fn ok(r: Response) -> Result<Response> {
    match r.status {
        200..=299 => Ok(r),
        s => Err(CoreError::Relay(s)),
    }
}
