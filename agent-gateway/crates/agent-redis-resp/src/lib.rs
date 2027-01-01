use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use rustls::RootCertStore;
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, ServerName};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use url::Url;

const IO_TIMEOUT: Duration = Duration::from_secs(10);
pub const MAX_RESP_LINE_BYTES: usize = 64 * 1024;
pub const MAX_RESP_BULK_BYTES: usize = 1024 * 1024;
pub const MAX_RESP_ARRAY_LEN: usize = 1024;
pub const MAX_RESP_DEPTH: usize = 8;

#[derive(Debug, Error)]
pub enum RedisError {
    #[error("invalid REDIS_URL: {0}")]
    InvalidUrl(String),
    #[error("REDIS_URL must use rediss:// when REDIS_REQUIRE_TLS=1")]
    TlsRequired,
    #[error("TLS configuration error: {0}")]
    TlsConfig(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("Redis operation timed out")]
    Timeout,
    #[error("Redis protocol error: {0}")]
    Protocol(String),
    #[error("Redis server error: {0}")]
    Server(String),
}

#[derive(Debug, Clone)]
pub struct RedisEndpoint {
    pub host: String,
    pub port: u16,
    pub use_tls: bool,
    pub username: Option<String>,
    pub password: Option<String>,
    pub db: u32,
    pub ca_cert_path: Option<String>,
}

impl RedisEndpoint {
    pub fn parse(
        raw_url: &str,
        ca_cert_path: Option<String>,
        require_tls: bool,
    ) -> Result<Self, RedisError> {
        let parsed =
            Url::parse(raw_url.trim()).map_err(|e| RedisError::InvalidUrl(e.to_string()))?;
        let use_tls = match parsed.scheme() {
            "redis" => false,
            "rediss" => true,
            other => {
                return Err(RedisError::InvalidUrl(format!(
                    "unsupported scheme '{other}'"
                )));
            }
        };
        if require_tls && !use_tls {
            return Err(RedisError::TlsRequired);
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| RedisError::InvalidUrl("missing host".into()))?
            .to_string();
        let port = parsed.port().unwrap_or(6379);
        let username = if parsed.username().is_empty() {
            None
        } else {
            Some(parsed.username().to_string())
        };
        let password = parsed.password().map(|p| p.to_string());
        let db = match parsed.path().trim_start_matches('/') {
            "" => 0,
            s => s
                .parse::<u32>()
                .map_err(|_| RedisError::InvalidUrl(format!("invalid db index '{s}'")))?,
        };
        if use_tls
            && let Some(ref ca) = ca_cert_path
            && !Path::new(ca).is_file()
        {
            return Err(RedisError::TlsConfig(format!(
                "REDIS_TLS_CA_CERT not found: {ca}"
            )));
        }
        Ok(Self {
            host,
            port,
            use_tls,
            username,
            password,
            db,
            ca_cert_path,
        })
    }
}

pub type StreamEntry = (String, BTreeMap<String, String>);

trait AsyncReadWrite: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> AsyncReadWrite for T {}

pub struct RedisRespClient {
    endpoint: RedisEndpoint,
    conn: Option<BufReader<Box<dyn AsyncReadWrite>>>,
}

impl RedisRespClient {
    pub fn new(endpoint: RedisEndpoint) -> Self {
        Self {
            endpoint,
            conn: None,
        }
    }

    async fn connect(&mut self) -> Result<(), RedisError> {
        let addr = format!("{}:{}", self.endpoint.host, self.endpoint.port);
        let tcp = timeout(IO_TIMEOUT, TcpStream::connect(&addr))
            .await
            .map_err(|_| RedisError::Timeout)??;
        let _ = tcp.set_nodelay(true);

        let stream: Box<dyn AsyncReadWrite> = if self.endpoint.use_tls {
            let mut roots = RootCertStore::empty();
            if let Some(ref ca_path) = self.endpoint.ca_cert_path {
                let certs = CertificateDer::pem_file_iter(ca_path)
                    .map_err(|e| RedisError::TlsConfig(e.to_string()))?
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|e| RedisError::TlsConfig(e.to_string()))?;
                let (added, _) = roots.add_parsable_certificates(certs);
                if added == 0 {
                    return Err(RedisError::TlsConfig(
                        "no valid CA certificates loaded".into(),
                    ));
                }
            } else {
                roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
            }
            #[allow(deprecated)]
            let provider = Arc::new(rustls::crypto::ring::default_provider());
            let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
                .with_safe_default_protocol_versions()
                .map_err(|e| RedisError::TlsConfig(e.to_string()))?
                .with_root_certificates(roots)
                .with_no_client_auth();
            let connector = TlsConnector::from(Arc::new(tls_cfg));
            let server_name = ServerName::try_from(self.endpoint.host.clone())
                .map_err(|e| RedisError::TlsConfig(e.to_string()))?;
            let tls = timeout(IO_TIMEOUT, connector.connect(server_name, tcp))
                .await
                .map_err(|_| RedisError::Timeout)??;
            Box::new(tls)
        } else {
            Box::new(tcp)
        };

        self.conn = Some(BufReader::new(stream));

        if let Some(password) = self.endpoint.password.clone() {
            let mut args = vec!["AUTH".to_string()];
            if let Some(user) = self.endpoint.username.clone() {
                args.push(user);
            }
            args.push(password);
            self.send_command_raw(&args).await?;
        }
        if self.endpoint.db > 0 {
            let args = vec!["SELECT".to_string(), self.endpoint.db.to_string()];
            self.send_command_raw(&args).await?;
        }
        Ok(())
    }

    pub async fn xgroup_create_mkstream(
        &mut self,
        stream: &str,
        group: &str,
    ) -> Result<(), RedisError> {
        let args = vec![
            "XGROUP".into(),
            "CREATE".into(),
            stream.into(),
            group.into(),
            "0".into(),
            "MKSTREAM".into(),
        ];
        match self.execute_with_reconnect(&args).await {
            Ok(_) => Ok(()),
            Err(RedisError::Server(msg)) if msg.contains("BUSYGROUP") => Ok(()),
            Err(e) => Err(e),
        }
    }

    pub async fn xadd(
        &mut self,
        stream: &str,
        fields: &[(&str, String)],
    ) -> Result<String, RedisError> {
        let mut args = Vec::with_capacity(3 + fields.len() * 2);
        args.push("XADD".into());
        args.push(stream.into());
        args.push("*".into());
        for (k, v) in fields {
            args.push((*k).into());
            args.push(v.clone());
        }
        match self.execute_with_reconnect(&args).await? {
            RespValue::BulkString(Some(s)) | RespValue::SimpleString(s) => Ok(s),
            other => Err(RedisError::Protocol(format!(
                "unexpected XADD reply: {other:?}"
            ))),
        }
    }

    pub async fn xlen(&mut self, stream: &str) -> Result<i64, RedisError> {
        let args = vec!["XLEN".into(), stream.into()];
        match self.execute_with_reconnect(&args).await? {
            RespValue::Integer(n) => Ok(n),
            other => Err(RedisError::Protocol(format!(
                "unexpected XLEN reply: {other:?}"
            ))),
        }
    }

    pub async fn xack(
        &mut self,
        stream: &str,
        group: &str,
        message_id: &str,
    ) -> Result<i64, RedisError> {
        let args = vec![
            "XACK".into(),
            stream.into(),
            group.into(),
            message_id.into(),
        ];
        match self.execute_with_reconnect(&args).await? {
            RespValue::Integer(n) => Ok(n),
            other => Err(RedisError::Protocol(format!("unexpected XACK: {other:?}"))),
        }
    }

    pub async fn xpending_count(&mut self, stream: &str, group: &str) -> Result<i64, RedisError> {
        let args = vec!["XPENDING".into(), stream.into(), group.into()];
        match self.execute_with_reconnect(&args).await? {
            RespValue::Array(Some(items)) if !items.is_empty() => match &items[0] {
                RespValue::Integer(n) => Ok(*n),
                other => Err(RedisError::Protocol(format!(
                    "unexpected XPENDING count: {other:?}"
                ))),
            },
            other => Err(RedisError::Protocol(format!(
                "unexpected XPENDING: {other:?}"
            ))),
        }
    }

    pub async fn xautoclaim(
        &mut self,
        stream: &str,
        group: &str,
        consumer: &str,
        min_idle_ms: u64,
        start_id: &str,
        count: usize,
    ) -> Result<Vec<StreamEntry>, RedisError> {
        let args = vec![
            "XAUTOCLAIM".into(),
            stream.into(),
            group.into(),
            consumer.into(),
            min_idle_ms.to_string(),
            start_id.into(),
            "COUNT".into(),
            count.to_string(),
        ];
        let val = self.execute_with_reconnect(&args).await?;
        let RespValue::Array(Some(parts)) = val else {
            return Ok(Vec::new());
        };
        if parts.len() < 2 {
            return Ok(Vec::new());
        }
        parse_entries_array(&parts[1])
    }

    pub async fn xreadgroup(
        &mut self,
        group: &str,
        consumer: &str,
        stream: &str,
        count: usize,
        block_ms: u64,
    ) -> Result<Vec<StreamEntry>, RedisError> {
        let args = vec![
            "XREADGROUP".into(),
            "GROUP".into(),
            group.into(),
            consumer.into(),
            "COUNT".into(),
            count.to_string(),
            "BLOCK".into(),
            block_ms.to_string(),
            "STREAMS".into(),
            stream.into(),
            ">".into(),
        ];
        let val = self.execute_with_reconnect(&args).await?;
        let RespValue::Array(Some(streams)) = val else {
            return Ok(Vec::new());
        };
        let mut out = Vec::new();
        for s in streams {
            if let RespValue::Array(Some(pair)) = s
                && pair.len() == 2
            {
                out.extend(parse_entries_array(&pair[1])?);
            }
        }
        Ok(out)
    }

    async fn execute_with_reconnect(&mut self, args: &[String]) -> Result<RespValue, RedisError> {
        if self.conn.is_none() {
            self.connect().await?;
        }
        match self.send_command_raw(args).await {
            Ok(v) => Ok(v),
            Err(RedisError::Io(_)) | Err(RedisError::Timeout) => {
                self.conn = None;
                self.connect().await?;
                self.send_command_raw(args).await
            }
            Err(e) => Err(e),
        }
    }

    async fn send_command_raw(&mut self, args: &[String]) -> Result<RespValue, RedisError> {
        let encoded = encode_resp_array(args);
        let reader = self
            .conn
            .as_mut()
            .ok_or_else(|| RedisError::Protocol("not connected".into()))?;
        timeout(IO_TIMEOUT, reader.get_mut().write_all(&encoded))
            .await
            .map_err(|_| RedisError::Timeout)??;
        timeout(IO_TIMEOUT, reader.get_mut().flush())
            .await
            .map_err(|_| RedisError::Timeout)??;
        timeout(IO_TIMEOUT, read_resp_value(reader))
            .await
            .map_err(|_| RedisError::Timeout)?
    }
}

fn parse_entries_array(val: &RespValue) -> Result<Vec<StreamEntry>, RedisError> {
    let RespValue::Array(Some(entries)) = val else {
        return Ok(Vec::new());
    };
    let mut out = Vec::with_capacity(entries.len());
    for entry in entries {
        let RespValue::Array(Some(pair)) = entry else {
            continue;
        };
        if pair.len() != 2 {
            continue;
        }
        let Some(id) = pair[0].as_str() else {
            continue;
        };
        let mut fields = BTreeMap::new();
        if let RespValue::Array(Some(kv)) = &pair[1] {
            let mut i = 0;
            while i + 1 < kv.len() {
                if let (Some(k), Some(v)) = (kv[i].as_str(), kv[i + 1].as_str()) {
                    fields.insert(k.to_string(), v.to_string());
                }
                i += 2;
            }
        }
        out.push((id.to_string(), fields));
    }
    Ok(out)
}

#[derive(Debug, PartialEq, Eq)]
pub enum RespValue {
    SimpleString(String),
    Integer(i64),
    BulkString(Option<String>),
    Array(Option<Vec<RespValue>>),
}

impl RespValue {
    pub fn as_str(&self) -> Option<&str> {
        match self {
            RespValue::BulkString(Some(s)) | RespValue::SimpleString(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

pub fn encode_resp_array(args: &[String]) -> Vec<u8> {
    let mut buf = format!("*{}\r\n", args.len()).into_bytes();
    for arg in args {
        buf.extend_from_slice(format!("${}\r\n", arg.len()).as_bytes());
        buf.extend_from_slice(arg.as_bytes());
        buf.extend_from_slice(b"\r\n");
    }
    buf
}

async fn read_line_crlf<R: AsyncBufReadExt + AsyncReadExt + Unpin>(
    reader: &mut R,
) -> Result<String, RedisError> {
    let mut line = String::new();
    let n = {
        let mut limited = (&mut *reader).take((MAX_RESP_LINE_BYTES + 1) as u64);
        limited.read_line(&mut line).await?
    };
    if n == 0 {
        return Err(RedisError::Io(std::io::Error::new(
            std::io::ErrorKind::UnexpectedEof,
            "connection closed by Redis",
        )));
    }
    if line.len() > MAX_RESP_LINE_BYTES {
        return Err(RedisError::Protocol("RESP line exceeds max length".into()));
    }
    if !line.ends_with("\r\n") {
        return Err(RedisError::Protocol(format!("malformed line: {line:?}")));
    }
    line.truncate(line.len() - 2);
    Ok(line)
}

pub fn read_resp_value<'a, R: AsyncBufReadExt + AsyncReadExt + Unpin + Send>(
    reader: &'a mut R,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<RespValue, RedisError>> + Send + 'a>>
{
    read_resp_value_bounded(reader, 0)
}

fn read_resp_value_bounded<'a, R: AsyncBufReadExt + AsyncReadExt + Unpin + Send>(
    reader: &'a mut R,
    depth: usize,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Result<RespValue, RedisError>> + Send + 'a>>
{
    Box::pin(async move {
        if depth > MAX_RESP_DEPTH {
            return Err(RedisError::Protocol("RESP nesting depth exceeded".into()));
        }
        let line = read_line_crlf(reader).await?;
        let mut chars = line.chars();
        let prefix = chars
            .next()
            .ok_or_else(|| RedisError::Protocol("empty RESP frame".into()))?;
        let rest = chars.as_str();
        match prefix {
            '+' => Ok(RespValue::SimpleString(rest.to_string())),
            '-' => Err(RedisError::Server(rest.to_string())),
            ':' => {
                let n = rest
                    .parse::<i64>()
                    .map_err(|_| RedisError::Protocol(format!("invalid integer: {rest}")))?;
                Ok(RespValue::Integer(n))
            }
            '$' => {
                let len = rest
                    .parse::<isize>()
                    .map_err(|_| RedisError::Protocol(format!("invalid bulk length: {rest}")))?;
                if len < 0 {
                    return Ok(RespValue::BulkString(None));
                }
                let len = len as usize;
                if len > MAX_RESP_BULK_BYTES {
                    return Err(RedisError::Protocol(
                        "RESP bulk string exceeds max length".into(),
                    ));
                }
                let mut data = vec![0u8; len + 2];
                reader.read_exact(&mut data).await?;
                if &data[len..] != b"\r\n" {
                    return Err(RedisError::Protocol(
                        "bulk string missing trailing CRLF".into(),
                    ));
                }
                data.truncate(len);
                let s = String::from_utf8(data)
                    .map_err(|e| RedisError::Protocol(format!("invalid utf-8: {e}")))?;
                Ok(RespValue::BulkString(Some(s)))
            }
            '*' => {
                let len = rest
                    .parse::<isize>()
                    .map_err(|_| RedisError::Protocol(format!("invalid array length: {rest}")))?;
                if len < 0 {
                    return Ok(RespValue::Array(None));
                }
                let len = len as usize;
                if len > MAX_RESP_ARRAY_LEN {
                    return Err(RedisError::Protocol("RESP array exceeds max length".into()));
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(read_resp_value_bounded(reader, depth + 1).await?);
                }
                Ok(RespValue::Array(Some(items)))
            }
            other => Err(RedisError::Protocol(format!(
                "unsupported RESP prefix '{other}'"
            ))),
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn endpoint_enforces_tls_and_parses_acl_credentials() {
        let err = RedisEndpoint::parse("redis://localhost:6379/0", None, true).unwrap_err();
        assert!(matches!(err, RedisError::TlsRequired));

        let ok = RedisEndpoint::parse(
            "rediss://worker_acl:s3cr3t@redis.internal:6380/2",
            None,
            true,
        )
        .expect("rediss accepted");
        assert!(ok.use_tls);
        assert_eq!(ok.host, "redis.internal");
        assert_eq!(ok.port, 6380);
        assert_eq!(ok.username.as_deref(), Some("worker_acl"));
        assert_eq!(ok.password.as_deref(), Some("s3cr3t"));
        assert_eq!(ok.db, 2);

        let missing_ca = RedisEndpoint::parse(
            "rediss://redis.internal:6380/0",
            Some("/nonexistent/ca.pem".into()),
            true,
        )
        .unwrap_err();
        assert!(matches!(missing_ca, RedisError::TlsConfig(_)));
    }

    #[tokio::test]
    async fn resp2_encoder_and_parser_cover_all_frame_types() {
        let encoded = encode_resp_array(&[
            "XADD".into(),
            "gateway.tasks".into(),
            "*".into(),
            "k".into(),
            "v".into(),
        ]);
        assert_eq!(
            String::from_utf8(encoded).unwrap(),
            "*5\r\n$4\r\nXADD\r\n$13\r\ngateway.tasks\r\n$1\r\n*\r\n$1\r\nk\r\n$1\r\nv\r\n"
        );

        let mut ok_cur = Cursor::new(b"+OK\r\n".to_vec());
        assert_eq!(
            read_resp_value(&mut ok_cur).await.unwrap(),
            RespValue::SimpleString("OK".into())
        );

        let mut int_cur = Cursor::new(b":42\r\n".to_vec());
        assert_eq!(
            read_resp_value(&mut int_cur).await.unwrap(),
            RespValue::Integer(42)
        );

        let mut bulk_cur = Cursor::new(b"$15\r\n1735641234567-0\r\n".to_vec());
        assert_eq!(
            read_resp_value(&mut bulk_cur).await.unwrap(),
            RespValue::BulkString(Some("1735641234567-0".into()))
        );

        let mut null_bulk = Cursor::new(b"$-1\r\n".to_vec());
        assert_eq!(
            read_resp_value(&mut null_bulk).await.unwrap(),
            RespValue::BulkString(None)
        );

        let mut nested_arr =
            Cursor::new(b"*2\r\n$3\r\n1-0\r\n*2\r\n$1\r\na\r\n$1\r\nb\r\n".to_vec());
        let parsed = read_resp_value(&mut nested_arr).await.unwrap();
        assert_eq!(
            parsed,
            RespValue::Array(Some(vec![
                RespValue::BulkString(Some("1-0".into())),
                RespValue::Array(Some(vec![
                    RespValue::BulkString(Some("a".into())),
                    RespValue::BulkString(Some("b".into())),
                ])),
            ]))
        );

        let mut err_cur = Cursor::new(b"-NOAUTH Authentication required.\r\n".to_vec());
        let err = read_resp_value(&mut err_cur).await.unwrap_err();
        assert!(matches!(err, RedisError::Server(_)));
    }

    #[tokio::test]
    async fn resp2_parser_rejects_oversized_frames_and_excessive_depth() {
        let mut huge_bulk = Cursor::new(b"$2000000\r\n".to_vec());
        let err = read_resp_value(&mut huge_bulk).await.unwrap_err();
        assert!(matches!(err, RedisError::Protocol(_)));

        let mut huge_array = Cursor::new(b"*2000\r\n".to_vec());
        let err = read_resp_value(&mut huge_array).await.unwrap_err();
        assert!(matches!(err, RedisError::Protocol(_)));

        let mut deep_bytes = b"*1\r\n".repeat(MAX_RESP_DEPTH + 2);
        deep_bytes.extend_from_slice(b"+OK\r\n");
        let mut deep_cur = Cursor::new(deep_bytes);
        let err = read_resp_value(&mut deep_cur).await.unwrap_err();
        assert!(matches!(err, RedisError::Protocol(_)));

        let mut long_line = vec![b'a'; MAX_RESP_LINE_BYTES + 16];
        long_line.insert(0, b'+');
        long_line.extend_from_slice(b"\r\n");
        let mut line_cur = Cursor::new(long_line);
        let err = read_resp_value(&mut line_cur).await.unwrap_err();
        assert!(matches!(err, RedisError::Protocol(_)));
    }
}
