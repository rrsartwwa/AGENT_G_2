use std::collections::BTreeMap;
use std::time::Duration;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use chrono::{Duration as ChronoDuration, Utc};
use hmac::{Hmac, Mac};
use md5::{Digest as Md5Digest, Md5};
use reqwest::{Certificate, Client};
use sha2::Sha256;
use thiserror::Error;
use url::Url;

type HmacSha256 = Hmac<Sha256>;
pub const MAX_S3_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Error)]
pub enum WormError {
    #[error("configuration error: {0}")]
    Config(String),
    #[error("WORM HTTP {status}: {message}")]
    Http { status: u16, message: String },
    #[error("network error: {0}")]
    Network(#[from] reqwest::Error),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WormBucketInfo {
    pub object_lock_enabled: bool,
    pub versioning_enabled: bool,
    pub default_retention_mode: Option<String>,
    pub default_retention_days: Option<i64>,
}

#[derive(Debug, Clone)]
pub struct S3WormClient {
    base_url: String,
    host_header: String,
    bucket: String,
    access_key: String,
    secret_key: String,
    session_token: Option<String>,
    region: String,
    client: Client,
}

impl S3WormClient {
    pub fn new(
        endpoint: &str,
        bucket: &str,
        access_key: &str,
        secret_key: &str,
        region: &str,
        allow_http: bool,
    ) -> Result<Self, WormError> {
        Self::with_options(
            endpoint, bucket, access_key, secret_key, region, allow_http, None, None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn with_options(
        endpoint: &str,
        bucket: &str,
        access_key: &str,
        secret_key: &str,
        region: &str,
        allow_http: bool,
        ca_cert_path: Option<&str>,
        session_token: Option<String>,
    ) -> Result<Self, WormError> {
        let trimmed = endpoint.trim().trim_end_matches('/');
        let parsed = Url::parse(trimmed)
            .map_err(|_| WormError::Config("Invalid WORM S3 endpoint URL".into()))?;
        let scheme = parsed.scheme();
        if scheme == "http" && !allow_http {
            return Err(WormError::Config(
                "WORM S3 endpoint must use https:// unless AUDIT_WORM_ALLOW_HTTP=1".into(),
            ));
        }
        if scheme != "https" && scheme != "http" {
            return Err(WormError::Config("Invalid WORM S3 endpoint URL".into()));
        }
        let host = parsed
            .host_str()
            .ok_or_else(|| WormError::Config("Invalid WORM S3 endpoint URL".into()))?;
        if bucket.is_empty() || access_key.is_empty() || secret_key.is_empty() {
            return Err(WormError::Config(
                "WORM bucket, access_key, and secret_key are required".into(),
            ));
        }
        let default_port = if scheme == "https" { 443 } else { 80 };
        let port = parsed.port().unwrap_or(default_port);
        let host_header = if port == default_port {
            host.to_string()
        } else {
            format!("{host}:{port}")
        };
        let mut builder = Client::builder()
            .timeout(Duration::from_secs(15))
            .redirect(reqwest::redirect::Policy::none());
        if let Some(ca_path) = ca_cert_path.map(str::trim).filter(|s| !s.is_empty()) {
            let pem = std::fs::read(ca_path).map_err(|e| {
                WormError::Config(format!("failed reading AUDIT_WORM_CA_CERT: {e}"))
            })?;
            let cert = Certificate::from_pem(&pem)
                .map_err(|e| WormError::Config(format!("invalid AUDIT_WORM_CA_CERT PEM: {e}")))?;
            builder = builder.add_root_certificate(cert);
        }
        let client = builder.build()?;
        let session_token = session_token
            .map(|t| t.trim().to_string())
            .filter(|t| !t.is_empty());

        Ok(Self {
            base_url: format!("{scheme}://{host_header}"),
            host_header,
            bucket: bucket.to_string(),
            access_key: access_key.to_string(),
            secret_key: secret_key.to_string(),
            session_token,
            region: region.to_string(),
            client,
        })
    }

    pub fn from_env() -> Result<Self, WormError> {
        let endpoint = std::env::var("AUDIT_WORM_ENDPOINT")
            .map_err(|_| WormError::Config("AUDIT_WORM_ENDPOINT is required".into()))?;
        let bucket = std::env::var("AUDIT_WORM_BUCKET")
            .map_err(|_| WormError::Config("AUDIT_WORM_BUCKET is required".into()))?;
        let access_key = std::env::var("AUDIT_WORM_ACCESS_KEY")
            .map_err(|_| WormError::Config("AUDIT_WORM_ACCESS_KEY is required".into()))?;
        let secret_key = std::env::var("AUDIT_WORM_SECRET_KEY")
            .map_err(|_| WormError::Config("AUDIT_WORM_SECRET_KEY is required".into()))?;
        let region = std::env::var("AUDIT_WORM_REGION").unwrap_or_else(|_| "us-east-1".into());
        let allow_http = std::env::var("AUDIT_WORM_ALLOW_HTTP").as_deref() == Ok("1");
        let ca_cert = std::env::var("AUDIT_WORM_CA_CERT")
            .ok()
            .filter(|s| !s.trim().is_empty());
        let session_token = std::env::var("AUDIT_WORM_SESSION_TOKEN")
            .ok()
            .filter(|s| !s.trim().is_empty());
        Self::with_options(
            &endpoint,
            &bucket,
            &access_key,
            &secret_key,
            &region,
            allow_http,
            ca_cert.as_deref(),
            session_token,
        )
    }

    async fn sign_and_request(
        &self,
        method: &str,
        path: &str,
        query_params: Option<&[(&str, &str)]>,
        body: &[u8],
        extra_headers: Option<&[(&str, &str)]>,
    ) -> Result<(u16, BTreeMap<String, String>, Vec<u8>), WormError> {
        let now = Utc::now();
        let amz_date = now.format("%Y%m%dT%H%M%SZ").to_string();
        let date_stamp = now.format("%Y%m%d").to_string();
        let payload_hash = hex::encode(Sha256::digest(body));

        let canonical_uri = percent_encode_path(path);
        let canonical_query = match query_params {
            Some(params) if !params.is_empty() => {
                let mut sorted: Vec<(String, String)> = params
                    .iter()
                    .map(|(k, v)| (percent_encode_component(k), percent_encode_component(v)))
                    .collect();
                sorted.sort();
                sorted
                    .into_iter()
                    .map(|(k, v)| format!("{k}={v}"))
                    .collect::<Vec<_>>()
                    .join("&")
            }
            _ => String::new(),
        };

        let mut headers = BTreeMap::new();
        headers.insert("host".to_string(), self.host_header.clone());
        headers.insert("x-amz-content-sha256".to_string(), payload_hash.clone());
        headers.insert("x-amz-date".to_string(), amz_date.clone());
        if let Some(ref token) = self.session_token {
            headers.insert("x-amz-security-token".to_string(), token.clone());
        }
        if let Some(extra) = extra_headers {
            for (k, v) in extra {
                headers.insert(k.to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let canonical_headers: String = headers.iter().map(|(k, v)| format!("{k}:{v}\n")).collect();
        let signed_headers: String = headers.keys().cloned().collect::<Vec<_>>().join(";");

        let canonical_request = format!(
            "{}\n{}\n{}\n{}\n{}\n{}",
            method.to_ascii_uppercase(),
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash
        );
        let credential_scope = format!("{date_stamp}/{}/s3/aws4_request", self.region);
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{}\n{}\n{}",
            amz_date,
            credential_scope,
            hex::encode(Sha256::digest(canonical_request.as_bytes()))
        );

        let k_date = hmac_sha256(format!("AWS4{}", self.secret_key).as_bytes(), &date_stamp);
        let k_region = hmac_sha256(&k_date, &self.region);
        let k_service = hmac_sha256(&k_region, "s3");
        let k_signing = hmac_sha256(&k_service, "aws4_request");
        let signature = hex::encode(hmac_sha256(&k_signing, &string_to_sign));

        let authorization = format!(
            "AWS4-HMAC-SHA256 Credential={}/{}, SignedHeaders={}, Signature={}",
            self.access_key, credential_scope, signed_headers, signature
        );

        let url = if canonical_query.is_empty() {
            format!("{}{}", self.base_url, canonical_uri)
        } else {
            format!("{}{}?{}", self.base_url, canonical_uri, canonical_query)
        };

        let req_method = reqwest::Method::from_bytes(method.as_bytes())
            .map_err(|e| WormError::Config(e.to_string()))?;
        let mut req = self.client.request(req_method, &url);
        for (k, v) in &headers {
            if k != "host" {
                req = req.header(k.as_str(), v.as_str());
            }
        }
        req = req.header("authorization", authorization);
        if !body.is_empty() {
            req = req.body(body.to_vec());
        }

        let mut resp = req.send().await?;
        let status = resp.status().as_u16();
        let mut resp_headers = BTreeMap::new();
        for (k, v) in resp.headers() {
            if let Ok(val) = v.to_str() {
                resp_headers.insert(k.as_str().to_ascii_lowercase(), val.to_string());
            }
        }
        let mut resp_body = Vec::new();
        while let Some(chunk) = resp.chunk().await? {
            if resp_body.len().saturating_add(chunk.len()) > MAX_S3_RESPONSE_BYTES {
                return Err(WormError::Http {
                    status: 502,
                    message: "WORM response exceeds size limit".into(),
                });
            }
            resp_body.extend_from_slice(&chunk);
        }
        Ok((status, resp_headers, resp_body))
    }

    pub async fn ensure_worm_bucket(&self) -> Result<(), WormError> {
        let (status, _, body) = self
            .sign_and_request(
                "PUT",
                &format!("/{}", self.bucket),
                None,
                b"",
                Some(&[("x-amz-bucket-object-lock-enabled", "true")]),
            )
            .await?;
        if status == 200 || status == 204 {
            return Ok(());
        }
        let text = String::from_utf8_lossy(&body);
        if status == 409 && text.contains("BucketAlreadyOwnedByYou") {
            return Ok(());
        }
        Err(WormError::Http {
            status,
            message: text.chars().take(256).collect(),
        })
    }

    pub async fn verify_worm_bucket(
        &self,
        require_compliance_retention: bool,
        min_retention_days: i64,
    ) -> Result<WormBucketInfo, WormError> {
        let (status, _, body) = self
            .sign_and_request(
                "GET",
                &format!("/{}", self.bucket),
                Some(&[("object-lock", "")]),
                b"",
                None,
            )
            .await?;
        let body_str = String::from_utf8_lossy(&body);
        if status == 404 {
            if body_str.contains("NoSuchBucket") {
                return Err(WormError::Http {
                    status: 404,
                    message: format!("bucket '{}' does not exist", self.bucket),
                });
            }
            return Err(WormError::Http {
                status: 404,
                message: format!("bucket '{}' has no object-lock configuration", self.bucket),
            });
        }
        if status == 403 {
            return Err(WormError::Http {
                status: 403,
                message: format!(
                    "IAM denied reading object-lock configuration for bucket '{}'",
                    self.bucket
                ),
            });
        }
        if status != 200 {
            return Err(WormError::Http {
                status,
                message: format!(
                    "failed reading object-lock config: {}",
                    body_str.chars().take(200).collect::<String>()
                ),
            });
        }

        let lock_enabled = extract_xml_tag(&body_str, "ObjectLockEnabled");
        if lock_enabled.as_deref() != Some("Enabled") {
            return Err(WormError::Http {
                status: 409,
                message: format!(
                    "Object Lock is not enabled on bucket '{}' (got {:?})",
                    self.bucket, lock_enabled
                ),
            });
        }

        let default_mode = extract_xml_tag(&body_str, "Mode");
        let default_days = if let Some(d) = extract_xml_tag(&body_str, "Days") {
            d.parse::<i64>().ok()
        } else if let Some(y) = extract_xml_tag(&body_str, "Years") {
            y.parse::<i64>().ok().map(|v| v * 365)
        } else {
            None
        };

        if require_compliance_retention {
            if default_mode.as_deref() != Some("COMPLIANCE") {
                return Err(WormError::Http {
                    status: 409,
                    message: format!(
                        "bucket '{}' default retention mode must be COMPLIANCE (got {:?})",
                        self.bucket, default_mode
                    ),
                });
            }
            let min_days = min_retention_days.max(1);
            if default_days.unwrap_or(0) < min_days {
                return Err(WormError::Http {
                    status: 409,
                    message: format!(
                        "bucket '{}' default retention {:?}d is below required {}d",
                        self.bucket, default_days, min_days
                    ),
                });
            }
        }

        let (v_status, _, v_body) = self
            .sign_and_request(
                "GET",
                &format!("/{}", self.bucket),
                Some(&[("versioning", "")]),
                b"",
                None,
            )
            .await?;
        let v_str = String::from_utf8_lossy(&v_body);
        if v_status == 403 {
            return Err(WormError::Http {
                status: 403,
                message: format!(
                    "IAM denied reading versioning configuration for bucket '{}'",
                    self.bucket
                ),
            });
        }
        if v_status != 200 {
            return Err(WormError::Http {
                status: v_status,
                message: format!(
                    "failed reading versioning config: {}",
                    v_str.chars().take(200).collect::<String>()
                ),
            });
        }
        let versioning_status = extract_xml_tag(&v_str, "Status");
        if versioning_status.as_deref() != Some("Enabled") {
            return Err(WormError::Http {
                status: 409,
                message: format!(
                    "bucket '{}' versioning is not Enabled (got {:?})",
                    self.bucket, versioning_status
                ),
            });
        }

        Ok(WormBucketInfo {
            object_lock_enabled: true,
            versioning_enabled: true,
            default_retention_mode: default_mode,
            default_retention_days: default_days,
        })
    }

    pub async fn put_worm_object(
        &self,
        key: &str,
        data: &[u8],
        content_type: &str,
        retention_mode: &str,
        retention_days: i64,
    ) -> Result<Option<String>, WormError> {
        if retention_mode != "COMPLIANCE" && retention_mode != "GOVERNANCE" {
            return Err(WormError::Config(
                "retention_mode must be COMPLIANCE or GOVERNANCE".into(),
            ));
        }
        let retain_until = (Utc::now() + ChronoDuration::days(retention_days.max(1)))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        let md5_b64 = BASE64.encode(Md5::digest(data));
        let path = format!("/{}/{}", self.bucket, key.trim_start_matches('/'));
        let (status, headers, body) = self
            .sign_and_request(
                "PUT",
                &path,
                None,
                data,
                Some(&[
                    ("content-type", content_type),
                    ("content-md5", &md5_b64),
                    ("x-amz-object-lock-mode", retention_mode),
                    ("x-amz-object-lock-retain-until-date", &retain_until),
                ]),
            )
            .await?;
        if status != 200 && status != 201 && status != 204 {
            return Err(WormError::Http {
                status,
                message: String::from_utf8_lossy(&body).chars().take(256).collect(),
            });
        }
        Ok(headers.get("x-amz-version-id").cloned())
    }
}

fn hmac_sha256(key: &[u8], msg: &str) -> Vec<u8> {
    let mut mac = HmacSha256::new_from_slice(key).expect("HMAC accepts any key size");
    mac.update(msg.as_bytes());
    mac.finalize().into_bytes().to_vec()
}

fn percent_encode_component(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_encode_path(s: &str) -> String {
    s.split('/')
        .map(percent_encode_component)
        .collect::<Vec<_>>()
        .join("/")
}

fn strip_xml_comments(xml: &str) -> String {
    let mut out = String::with_capacity(xml.len());
    let mut rest = xml;
    while let Some(start) = rest.find("<!--") {
        out.push_str(&rest[..start]);
        let after_start = &rest[start + 4..];
        if let Some(end) = after_start.find("-->") {
            rest = &after_start[end + 3..];
        } else {
            return out;
        }
    }
    out.push_str(rest);
    out
}

/// Extract text inside `<TagName>...</TagName>` (supporting optional XML namespace prefixes/attrs).
pub fn extract_xml_tag(xml: &str, local_name: &str) -> Option<String> {
    let cleaned = strip_xml_comments(xml);
    let xml = cleaned.as_str();
    let bytes = xml.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'<' {
            let start_tag = i + 1;
            let Some(rel_end) = xml[start_tag..].find('>') else {
                break;
            };
            let end_tag = start_tag + rel_end;
            let tag_content = xml[start_tag..end_tag].trim();
            if !tag_content.starts_with('/')
                && !tag_content.starts_with('?')
                && !tag_content.starts_with('!')
                && !tag_content.ends_with('/')
            {
                let full_name = tag_content.split_whitespace().next().unwrap_or("");
                let stripped = full_name.rsplit(':').next().unwrap_or(full_name);
                if stripped == local_name {
                    let value_start = end_tag + 1;
                    let close_needle = format!("</{full_name}>");
                    if let Some(rel_close) = xml[value_start..].find(&close_needle) {
                        let val = xml[value_start..value_start + rel_close].trim();
                        if !val.is_empty() {
                            return Some(val.to_string());
                        }
                    }
                }
            }
            i = end_tag + 1;
        } else {
            i += 1;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_https_unless_allow_http() {
        let err = S3WormClient::new("http://minio:9000", "b", "ak", "sk", "us-east-1", false)
            .unwrap_err();
        assert!(matches!(err, WormError::Config(_)));

        let ok = S3WormClient::new("http://minio:9000", "b", "ak", "sk", "us-east-1", true);
        assert!(ok.is_ok());
    }

    #[test]
    fn xml_extractor_parses_object_lock_and_versioning() {
        let xml = r#"<ObjectLockConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><ObjectLockEnabled>Enabled</ObjectLockEnabled><Rule><DefaultRetention><Mode>COMPLIANCE</Mode><Days>30</Days></DefaultRetention></Rule></ObjectLockConfiguration>"#;
        assert_eq!(
            extract_xml_tag(xml, "ObjectLockEnabled").as_deref(),
            Some("Enabled")
        );
        assert_eq!(extract_xml_tag(xml, "Mode").as_deref(), Some("COMPLIANCE"));
        assert_eq!(extract_xml_tag(xml, "Days").as_deref(), Some("30"));
    }

    #[test]
    fn xml_extractor_ignores_commented_tags() {
        let xml = r#"<ObjectLockConfiguration><!-- <ObjectLockEnabled>Enabled</ObjectLockEnabled> --><ObjectLockEnabled>Disabled</ObjectLockEnabled></ObjectLockConfiguration>"#;
        assert_eq!(
            extract_xml_tag(xml, "ObjectLockEnabled").as_deref(),
            Some("Disabled")
        );
        let unclosed =
            r#"<ObjectLockConfiguration><!-- <ObjectLockEnabled>Enabled</ObjectLockEnabled>"#;
        assert_eq!(extract_xml_tag(unclosed, "ObjectLockEnabled"), None);
    }

    #[test]
    fn rejects_missing_ca_cert_file() {
        let err = S3WormClient::with_options(
            "https://s3.example.com",
            "b",
            "ak",
            "sk",
            "us-east-1",
            false,
            Some("/nonexistent/worm-ca.pem"),
            Some("sts-token".into()),
        )
        .unwrap_err();
        assert!(matches!(err, WormError::Config(_)));
    }
}
