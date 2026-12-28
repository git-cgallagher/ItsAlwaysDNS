//! Minimal blocking client for the loopback control API (used by the CLI and the tray app).

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::path::Path;
use std::time::Duration;

use serde::de::DeserializeOwned;
use serde_json::Value;

use crate::api::ADMIN_HEADER;
use crate::config::Config;
use crate::platform::paths;

#[derive(Debug, Clone)]
pub struct ApiClient {
    pub addr: SocketAddr,
    pub token: String,
    /// Needed for config and browser-policy changes; see [`ApiClient::with_admin`].
    pub admin_token: Option<String>,
    pub timeout: Duration,
}

#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    #[error("ItsAlwaysDNS is not running (nothing on {0})")]
    NotRunning(SocketAddr),
    #[error("cannot read the API token ({0}); is ItsAlwaysDNS installed and has it run once?")]
    NoToken(String),
    #[error("{0}")]
    Http(String),
    #[error("{0}")]
    Io(#[from] std::io::Error),
}

impl ApiClient {
    /// Builds a client from the config (for the API address) and the token file.
    pub fn from_config(config_path: &Path) -> Result<ApiClient, ClientError> {
        let addr =
            Config::load(config_path).map(|c| c.api.listen).unwrap_or_else(|_| "127.0.0.1:5380".parse().unwrap());
        let token_path = paths::api_token();
        let token = std::fs::read_to_string(&token_path)
            .map(|t| t.trim().to_string())
            .map_err(|e| ClientError::NoToken(format!("{}: {e}", token_path.display())))?;
        Ok(ApiClient { addr, token, admin_token: None, timeout: Duration::from_secs(30) })
    }

    /// Adds the admin token when this process may read it (root/administrator).
    pub fn with_admin(mut self) -> ApiClient {
        self.admin_token = std::fs::read_to_string(paths::admin_token()).ok().map(|t| t.trim().to_string());
        self
    }

    pub fn dashboard_url(&self) -> String {
        format!("http://{}/", self.addr)
    }

    pub fn get<T: DeserializeOwned>(&self, path: &str) -> Result<T, ClientError> {
        self.request("GET", path, None, "application/json")
    }

    pub fn post<T: DeserializeOwned>(&self, path: &str, body: &Value) -> Result<T, ClientError> {
        self.request("POST", path, Some(body.to_string()), "application/json")
    }

    pub fn put_text<T: DeserializeOwned>(&self, path: &str, body: &str) -> Result<T, ClientError> {
        self.request("PUT", path, Some(body.to_string()), "text/plain; charset=utf-8")
    }

    pub fn delete<T: DeserializeOwned>(&self, path: &str) -> Result<T, ClientError> {
        self.request("DELETE", path, None, "application/json")
    }

    fn request<T: DeserializeOwned>(
        &self,
        method: &str,
        path: &str,
        body: Option<String>,
        ct: &str,
    ) -> Result<T, ClientError> {
        let mut stream =
            TcpStream::connect_timeout(&self.addr, Duration::from_secs(2)).map_err(|e| match e.kind() {
                std::io::ErrorKind::ConnectionRefused | std::io::ErrorKind::TimedOut => {
                    ClientError::NotRunning(self.addr)
                }
                _ => ClientError::Io(e),
            })?;
        stream.set_read_timeout(Some(self.timeout))?;
        stream.set_write_timeout(Some(self.timeout))?;
        let body = body.unwrap_or_default();
        let admin = self.admin_token.as_ref().map(|t| format!("{ADMIN_HEADER}: {t}\r\n")).unwrap_or_default();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Bearer {}\r\n{admin}Accept: application/json\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            self.addr,
            self.token,
            body.len()
        );
        // One write for headers and body: some handlers answer without reading the body, and a body
        // that arrives after the server closes resets the connection and can lose the response.
        req.push_str(&body);
        stream.write_all(req.as_bytes())?;
        let mut reader = BufReader::new(stream);
        let mut status_line = String::new();
        reader.read_line(&mut status_line)?;
        let code: u16 = status_line.split_whitespace().nth(1).and_then(|c| c.parse().ok()).unwrap_or(0);
        let mut chunked = false;
        let mut length: Option<usize> = None;
        loop {
            let mut line = String::new();
            if reader.read_line(&mut line)? == 0 {
                break;
            }
            let line = line.trim_end();
            if line.is_empty() {
                break;
            }
            if let Some((k, v)) = line.split_once(':') {
                let (k, v) = (k.trim().to_ascii_lowercase(), v.trim());
                if k == "transfer-encoding" && v.eq_ignore_ascii_case("chunked") {
                    chunked = true;
                } else if k == "content-length" {
                    length = v.parse().ok();
                }
            }
        }
        let mut payload = Vec::new();
        if chunked {
            loop {
                let mut size_line = String::new();
                reader.read_line(&mut size_line)?;
                let size = usize::from_str_radix(size_line.trim().split(';').next().unwrap_or("0"), 16).unwrap_or(0);
                if size == 0 {
                    break;
                }
                let mut chunk = vec![0u8; size];
                reader.read_exact(&mut chunk)?;
                payload.extend_from_slice(&chunk);
                let mut crlf = [0u8; 2];
                reader.read_exact(&mut crlf)?;
            }
        } else if let Some(n) = length {
            payload.resize(n, 0);
            reader.read_exact(&mut payload)?;
        } else {
            reader.read_to_end(&mut payload)?;
        }
        let text = String::from_utf8_lossy(&payload);
        if !(200..300).contains(&code) {
            let msg = serde_json::from_str::<Value>(&text)
                .ok()
                .and_then(|v| v.get("error").and_then(|e| e.as_str()).map(str::to_string))
                .unwrap_or_else(|| text.trim().to_string());
            return Err(ClientError::Http(format!("{method} {path}: HTTP {code}: {msg}")));
        }
        serde_json::from_str(&text).map_err(|e| ClientError::Http(format!("{method} {path}: bad JSON: {e}")))
    }
}
