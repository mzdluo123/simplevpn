//! The two HTTP/1.1 messages that open a tunnel connection.

use std::{
    io,
    time::{SystemTime, UNIX_EPOCH},
};

use tokio::io::{AsyncRead, AsyncReadExt};

use crate::Endpoint;

/// Enough for message 1 with 2048 bytes of early data plus headers added by a proxy.
const MAX_HEAD: usize = 16 * 1024;
const TUNNEL_HEADER: &str = "x-tunnel";

pub fn request(endpoint: &Endpoint, message1: &str) -> String {
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nConnection: Upgrade\r\nUpgrade: tunnel\r\nX-Tunnel: {message1}\r\n\r\n",
        endpoint.path, endpoint.host,
    )
}

pub const SWITCHING_PROTOCOLS: &str =
    "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: tunnel\r\n\r\n";

/// The only error response. `Date` lets a client with a wrong clock correct its timestamps.
pub fn not_found() -> String {
    format!(
        "HTTP/1.1 404 Not Found\r\nDate: {}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        httpdate::fmt_http_date(SystemTime::now()),
    )
}

/// Reads up to and including the blank line. Returns the head and any bytes after it.
async fn read_head<S: AsyncRead + Unpin>(io: &mut S) -> io::Result<(String, Vec<u8>)> {
    let mut buf = Vec::with_capacity(4096);
    loop {
        let scanned = buf.len().saturating_sub(3);
        if io.read_buf(&mut buf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        if let Some(at) = buf[scanned..].windows(4).position(|w| w == b"\r\n\r\n") {
            let rest = buf.split_off(scanned + at + 4);
            let head = String::from_utf8(buf).map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
            return Ok((head, rest));
        }
        if buf.len() >= MAX_HEAD {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "HTTP head too large"));
        }
    }
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.split("\r\n").skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.eq_ignore_ascii_case(name).then(|| value.trim())
    })
}

pub struct Request {
    pub path: String,
    pub message1: Option<String>,
    pub rest: Vec<u8>,
}

pub async fn read_request<S: AsyncRead + Unpin>(io: &mut S) -> io::Result<Request> {
    let (head, rest) = read_head(io).await?;
    let mut line = head.split("\r\n").next().unwrap_or_default().split(' ');
    let (method, path) = (line.next().unwrap_or_default(), line.next().unwrap_or_default());
    let message1 = (method == "GET").then(|| header(&head, TUNNEL_HEADER)).flatten();
    Ok(Request { path: path.to_owned(), message1: message1.map(str::to_owned), rest })
}

pub struct Response {
    pub status: u16,
    /// `Date` header as Unix seconds.
    pub date: Option<u64>,
    pub rest: Vec<u8>,
}

pub async fn read_response<S: AsyncRead + Unpin>(io: &mut S) -> io::Result<Response> {
    let (head, rest) = read_head(io).await?;
    let status = head
        .strip_prefix("HTTP/1.")
        .and_then(|line| line.split(' ').nth(1))
        .and_then(|code| code.split("\r\n").next()?.parse().ok())
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "malformed HTTP response"))?;
    let date = header(&head, "date")
        .and_then(|date| httpdate::parse_http_date(date).ok())
        .and_then(|date| date.duration_since(UNIX_EPOCH).ok())
        .map(|date| date.as_secs());
    Ok(Response { status, date, rest })
}

pub fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |now| now.as_secs())
}
