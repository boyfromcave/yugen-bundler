//! A JSON-RPC 1.0 client over HTTP/1.1 (one connection a call, `Connection: close`), as `ycashd`
//! speaks it. No TLS: the sidecar talks to a node on the same host or a private network.

use serde_json::{json, Value};
use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

#[derive(Clone, Debug)]
pub struct Client {
    pub addr: String,
    /// `user:password` for basic auth.
    pub auth: Option<String>,
    pub timeout: Duration,
}

#[derive(Debug, Clone, PartialEq)]
pub enum RpcError {
    Io(String),
    Http(String),
    /// The node's error object: code and message.
    Node(i64, String),
}

fn b64(s: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut o = String::new();
    for c in s.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            o.push(if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    o
}

impl Client {
    pub fn call(&self, method: &str, params: Value) -> Result<Value, RpcError> {
        let body = json!({"jsonrpc": "1.0", "id": "yugen-bundler", "method": method, "params": params}).to_string();
        let io = |e: std::io::Error| RpcError::Io(e.to_string());
        let mut s = TcpStream::connect(&self.addr).map_err(io)?;
        s.set_read_timeout(Some(self.timeout)).map_err(io)?;
        s.set_write_timeout(Some(self.timeout)).map_err(io)?;
        let mut req = format!("POST / HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n", self.addr, body.len());
        if let Some(a) = &self.auth {
            req += &format!("Authorization: Basic {}\r\n", b64(a.as_bytes()));
        }
        req += "\r\n";
        s.write_all(req.as_bytes()).and_then(|_| s.write_all(body.as_bytes())).map_err(io)?;
        let mut resp = Vec::new();
        s.read_to_end(&mut resp).map_err(io)?;
        let split = resp.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| RpcError::Http("no header end".into()))?;
        let head = String::from_utf8_lossy(&resp[..split]).to_string();
        let mut body = resp[split + 4..].to_vec();
        if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
            body = dechunk(&body).ok_or_else(|| RpcError::Http("bad chunked body".into()))?;
        }
        let v: Value = serde_json::from_slice(&body).map_err(|_| RpcError::Http(head.lines().next().unwrap_or("").to_string()))?;
        match v.get("error") {
            Some(e) if !e.is_null() => Err(RpcError::Node(e["code"].as_i64().unwrap_or(0), e["message"].as_str().unwrap_or("").to_string())),
            _ => Ok(v.get("result").cloned().unwrap_or(Value::Null)),
        }
    }
}

fn dechunk(mut b: &[u8]) -> Option<Vec<u8>> {
    let mut o = Vec::new();
    loop {
        let eol = b.windows(2).position(|w| w == b"\r\n")?;
        let n = usize::from_str_radix(std::str::from_utf8(&b[..eol]).ok()?.split(';').next()?.trim(), 16).ok()?;
        b = &b[eol + 2..];
        if n == 0 {
            return Some(o);
        }
        o.extend_from_slice(b.get(..n)?);
        b = b.get(n + 2..)?;
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64() {
        assert_eq!(super::b64(b"user:pass"), "dXNlcjpwYXNz");
        assert_eq!(super::b64(b"ab"), "YWI=");
        assert_eq!(super::dechunk(b"3\r\nabc\r\n2\r\nde\r\n0\r\n\r\n").unwrap(), b"abcde");
    }
}
