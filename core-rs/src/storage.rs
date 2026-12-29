//! Almacenamiento del propio usuario: carpeta, S3 o WebDAV.

use std::sync::Arc;

use futures_util::stream;
use opendal::{Buffer, ErrorKind, HttpBody, HttpTransporter, OperationContext, Operator};
use serde::{Deserialize, Serialize};
use url::Url;

use crate::codec::{hash, Id32};
use crate::error::{CoreError, Result};
use crate::identity::normalize_relay;
use crate::relay::{Request, Transport};

/// Dónde se guarda el archivo, con sus credenciales. Sin `Debug` a propósito.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
pub enum Storage {
    /// Carpeta de este equipo. No se comparte con los demás dispositivos.
    Folder { path: String },
    S3 { endpoint: String, region: String, bucket: String, prefix: String, access_key: String, secret_key: String },
    WebDav { url: String, user: String, password: String },
}

impl Storage {
    /// Las credenciales solo viajan cifradas, salvo hacia este mismo equipo
    /// durante el desarrollo.
    pub(crate) fn normalize(self, allow_insecure: bool) -> Result<Self> {
        let bad = || CoreError::Invalid("dirección de almacenamiento");
        let short = |v: &[&str]| v.iter().all(|s| s.len() <= 1024 && !s.chars().any(char::is_control));
        match self {
            Self::Folder { path } if std::path::Path::new(&path).is_absolute() => Ok(Self::Folder { path }),
            Self::S3 { endpoint, region, bucket, prefix, access_key, secret_key }
                if !bucket.is_empty()
                    && bucket.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._".contains(&b))
                    && !access_key.is_empty()
                    && !secret_key.is_empty()
                    && short(&[&region, &bucket, &prefix, &access_key, &secret_key]) =>
            {
                let endpoint = normalize_relay(&endpoint, allow_insecure).map_err(|_| bad())?;
                let region = if region.trim().is_empty() { "auto".into() } else { region.trim().into() };
                Ok(Self::S3 { endpoint, region, bucket, prefix: prefix.trim_matches('/').into(), access_key, secret_key })
            }
            Self::WebDav { url, user, password } if short(&[&url, &user, &password]) => {
                let u = Url::parse(&url).map_err(|_| bad())?;
                normalize_relay(&u.origin().ascii_serialization(), allow_insecure).map_err(|_| bad())?;
                if !u.username().is_empty() || u.password().is_some() || u.query().is_some() || u.fragment().is_some() {
                    return Err(bad());
                }
                Ok(Self::WebDav { url: u.as_str().trim_end_matches('/').into(), user, password })
            }
            _ => Err(bad()),
        }
    }

    pub fn kind(&self) -> &'static str {
        match self {
            Self::Folder { .. } => "folder",
            Self::S3 { .. } => "s3",
            Self::WebDav { .. } => "webdav",
        }
    }

    /// Lugar legible, sin credenciales.
    pub fn location(&self) -> String {
        match self {
            Self::Folder { path } => path.clone(),
            Self::S3 { endpoint, bucket, prefix, .. } if prefix.is_empty() => format!("{endpoint}/{bucket}"),
            Self::S3 { endpoint, bucket, prefix, .. } => format!("{endpoint}/{bucket}/{prefix}"),
            Self::WebDav { url, .. } => url.clone(),
        }
    }

    /// Cambia con el lugar, no con las credenciales.
    pub(crate) fn target(&self) -> Id32 {
        let user = if let Self::WebDav { user, .. } = self { user } else { "" };
        hash("mx/archive/target/v1", format!("{}\0{}\0{user}", self.kind(), self.location()).as_bytes())
    }

    pub(crate) fn open(&self, t: Arc<dyn Transport>) -> Result<Store> {
        let op = match self {
            Self::Folder { path } => {
                let tmp = std::path::Path::new(path).join(".mexenger-tmp");
                Operator::new(opendal::services::Fs::default().root(path).atomic_write_dir(&tmp.to_string_lossy()))
            }
            Self::S3 { endpoint, region, bucket, prefix, access_key, secret_key } => Operator::new(
                opendal::services::S3::default()
                    .endpoint(endpoint)
                    .region(region)
                    .bucket(bucket)
                    .root(prefix)
                    .access_key_id(access_key)
                    .secret_access_key(secret_key)
                    // Nunca credenciales del entorno de este equipo.
                    .disable_config_load()
                    .disable_ec2_metadata(),
            ),
            Self::WebDav { url, user, password } => {
                let u = Url::parse(url).map_err(|_| CoreError::Invalid("dirección de almacenamiento"))?;
                // Como raíz y no como servidor, para crear la carpeta si falta.
                let root = percent_encoding::percent_decode_str(u.path()).decode_utf8_lossy();
                Operator::new(
                    opendal::services::Webdav::default()
                        .endpoint(&u.origin().ascii_serialization())
                        .root(&root)
                        .username(user)
                        .password(password)
                        .disable_depth_infinity(true),
                )
            }
        };
        let ctx = OperationContext::new().with_http_transport(HttpTransporter::new(Http(t)));
        Ok(Store(op.map_err(error)?.with_context(ctx)))
    }
}

/// Archivos por ruta. Las listas no son recursivas: es lo que admiten todos.
pub(crate) struct Store(Operator);

impl Store {
    pub async fn put(&self, path: &str, data: Vec<u8>) -> Result<()> {
        self.0.write(path, data).await.map(drop).map_err(error)
    }
    /// Nulo si no existe.
    pub async fn get(&self, path: &str) -> Result<Option<Vec<u8>>> {
        match self.0.read(path).await {
            Ok(b) => Ok(Some(b.to_vec())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(None),
            Err(e) => Err(error(e)),
        }
    }
    pub async fn delete(&self, path: &str) -> Result<()> {
        match self.0.delete(path).await {
            Err(e) if e.kind() != ErrorKind::NotFound => Err(error(e)),
            _ => Ok(()),
        }
    }
    /// Nombres dentro de una carpeta que termina en `/`.
    pub async fn list(&self, dir: &str) -> Result<Vec<String>> {
        match self.0.list(dir).await {
            Ok(v) => Ok(v
                .iter()
                .filter_map(|e| e.path().strip_prefix(dir))
                .map(|n| n.trim_end_matches('/').to_string())
                .filter(|n| !n.is_empty())
                .collect()),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(vec![]),
            Err(e) => Err(error(e)),
        }
    }
}

fn error(e: opendal::Error) -> CoreError {
    CoreError::Storage(match e.kind() {
        ErrorKind::PermissionDenied => "el almacenamiento rechazó las credenciales",
        ErrorKind::ConfigInvalid | ErrorKind::NotFound => "el lugar indicado no existe",
        ErrorKind::RateLimited => "el almacenamiento pide esperar",
        ErrorKind::Unexpected if e.is_temporary() => "sin conexión con el almacenamiento",
        _ => "el almacenamiento respondió con un error",
    })
}

/// OpenDAL sobre el transporte del núcleo: mismas raíces TLS y límites.
struct Http(Arc<dyn Transport>);

impl opendal::HttpTransport for Http {
    async fn fetch(&self, req: http::Request<Buffer>) -> opendal::Result<http::Response<HttpBody>> {
        let fail = || opendal::Error::new(ErrorKind::Unexpected, "red").set_temporary();
        let (p, body) = req.into_parts();
        let head = p.method == http::Method::HEAD;
        let r = Request {
            method: p.method.to_string().into(),
            url: p.uri.to_string(),
            bearer: None,
            headers: p
                .headers
                .iter()
                .filter(|(k, _)| *k != http::header::CONTENT_LENGTH && *k != http::header::HOST)
                .filter_map(|(k, v)| Some((k.to_string().into(), v.to_str().ok()?.to_string())))
                .collect(),
            body: body.to_vec(),
        };
        let r = self.0.send(r).await.map_err(|_| fail())?;
        let mut out = http::Response::builder().status(r.status);
        for (k, v) in &r.headers {
            out = out.header(k, v);
        }
        let size = (!head).then_some(r.body.len() as u64);
        out.body(HttpBody::new(stream::iter([Ok(Buffer::from(r.body))]), size)).map_err(|_| fail())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn urls() {
        let dav = |u: &str, dev| Storage::WebDav { url: u.into(), user: "u".into(), password: "p".into() }.normalize(dev).ok();
        assert_eq!(dav("https://n.example/dav/files/u/", false).unwrap().location(), "https://n.example/dav/files/u");
        for bad in ["http://n.example/dav", "https://a:b@n.example/", "https://n.example/?x", "ftp://n.example", "x"] {
            assert!(dav(bad, true).is_none(), "{bad}");
        }
        assert!(dav("http://127.0.0.1:80/x", true).is_some() && dav("http://127.0.0.1:80/x", false).is_none());
        let s3 = |bucket: &str| Storage::S3 {
            endpoint: "https://s3.example/".into(), region: "".into(), bucket: bucket.into(), prefix: "/a/b/".into(),
            access_key: "k".into(), secret_key: "s".into(),
        };
        assert_eq!(s3("copia").normalize(false).unwrap().location(), "https://s3.example/copia/a/b");
        assert!(s3("a/../b").normalize(false).is_err() && s3("").normalize(false).is_err());
        assert!(Storage::Folder { path: "relativa".into() }.normalize(true).is_err());
    }
}
