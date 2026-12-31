use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

pub const FIXED_USER_AGENT: &str =
    "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0";

const MAX_HEADER_COUNT: usize = 64;
const MAX_HEADER_SECTION_BYTES: usize = 16 * 1024;
const MAX_BODY_BYTES: usize = 512 * 1024;
const MAX_COOKIES: usize = 32;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedUrl {
    pub scheme: String,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub is_tls: bool,
}

pub fn parse_url(raw: &str) -> Result<ParsedUrl, &'static str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 {
        return Err("Invalid URL length");
    }
    if trimmed.starts_with("about:") {
        let page = &trimmed[6..];
        return Ok(ParsedUrl {
            scheme: String::from("about"),
            host: String::from(page),
            port: 0,
            path: String::from("/"),
            is_tls: false,
        });
    }
    // Block script / local file schemes
    let lower = trimmed.to_ascii_lowercase();
    let (is_tls, scheme, rest) = if lower.starts_with("https://") {
        (true, "https", &trimmed[8..])
    } else if lower.starts_with("http://") {
        (false, "http", &trimmed[7..])
    } else {
        return Err("Unsupported or blocked URL scheme");
    };

    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() || authority.contains('@') || authority.contains(' ') {
        return Err("Invalid URL authority");
    }
    let (host, port) = if let Some(colon) = authority.rfind(':') {
        let h = &authority[..colon];
        let p_str = &authority[colon + 1..];
        let p = p_str.parse::<u16>().map_err(|_| "Invalid port")?;
        if p == 0 || p == 53 {
            return Err("Blocked port");
        }
        (h, p)
    } else {
        (authority, if is_tls { 443 } else { 80 })
    };
    if host.is_empty() {
        return Err("Empty host");
    }

    Ok(ParsedUrl {
        scheme: String::from(scheme),
        host: String::from(host),
        port,
        path: String::from(path),
        is_tls,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionCookie {
    pub name: String,
    pub value: String,
    pub host: String,
    pub path: String,
    pub http_only: bool,
    pub secure: bool,
}

/// Session-only in-RAM cookie store. Never persisted to disk and cleared on "New Identity".
#[derive(Debug, Default, Clone)]
pub struct CookieJar {
    cookies: Vec<SessionCookie>,
}

impl CookieJar {
    pub fn new() -> Self {
        Self { cookies: Vec::new() }
    }

    pub fn clear(&mut self) {
        self.cookies.clear();
    }

    pub fn len(&self) -> usize {
        self.cookies.len()
    }

    pub fn ingest_set_cookie(&mut self, host: &str, header_val: &str) {
        let mut parts = header_val.split(';');
        let Some(first) = parts.next() else {
            return;
        };
        let Some(eq) = first.find('=') else {
            return;
        };
        let name = first[..eq].trim();
        let value = first[eq + 1..].trim();
        if name.is_empty() || name.len() > 64 || value.len() > 512 {
            return;
        }
        let mut path = String::from("/");
        let mut http_only = false;
        let mut secure = false;
        for attr in parts {
            let a = attr.trim();
            let al = a.to_ascii_lowercase();
            if al == "httponly" {
                http_only = true;
            } else if al == "secure" {
                secure = true;
            } else if let Some(rest) = a.strip_prefix("Path=").or_else(|| a.strip_prefix("path=")) {
                if !rest.is_empty() && rest.len() <= 128 {
                    path = String::from(rest);
                }
            }
        }

        for c in &mut self.cookies {
            if c.host == host && c.name == name && c.path == path {
                c.value = String::from(value);
                c.http_only = http_only;
                c.secure = secure;
                return;
            }
        }
        if self.cookies.len() < MAX_COOKIES {
            self.cookies.push(SessionCookie {
                name: String::from(name),
                value: String::from(value),
                host: String::from(host),
                path,
                http_only,
                secure,
            });
        }
    }

    pub fn cookie_header_for(&self, host: &str, path: &str, is_tls: bool) -> Option<String> {
        let mut out = String::new();
        for c in &self.cookies {
            if c.host.eq_ignore_ascii_case(host) && path.starts_with(c.path.as_str()) {
                if c.secure && !is_tls {
                    continue;
                }
                if !out.is_empty() {
                    out.push_str("; ");
                }
                out.push_str(&c.name);
                out.push('=');
                out.push_str(&c.value);
            }
        }
        if out.is_empty() {
            None
        } else {
            Some(out)
        }
    }
}

pub fn build_http1_get_request(url: &ParsedUrl, cookies: &CookieJar) -> Vec<u8> {
    let mut req = format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: {}\r\nAccept: text/html,image/png,image/jpeg,image/gif,*/*;q=0.8\r\nAccept-Language: en-US,en;q=0.5\r\nConnection: close\r\n",
        url.path, url.host, FIXED_USER_AGENT
    );
    if let Some(ch) = cookies.cookie_header_for(&url.host, &url.path, url.is_tls) {
        req.push_str("Cookie: ");
        req.push_str(&ch);
        req.push_str("\r\n");
    }
    req.push_str("\r\n");
    req.into_bytes()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case(name) {
                return Some(v.as_str());
            }
        }
        None
    }
}

fn find_subseq(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.is_empty() || haystack.len() < needle.len() {
        return None;
    }
    haystack.windows(needle.len()).position(|w| w == needle)
}

pub fn decode_chunked_body(raw: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut chunks = 0usize;
    while pos < raw.len() {
        chunks += 1;
        if chunks > 2048 {
            return Err("Too many HTTP chunks");
        }
        let line_rel = find_subseq(&raw[pos..], b"\r\n").ok_or("Unterminated chunk size")?;
        if line_rel > 64 {
            return Err("Chunk size line too long");
        }
        let size_line = core::str::from_utf8(&raw[pos..pos + line_rel]).map_err(|_| "Non-UTF8 chunk len")?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_part, 16).map_err(|_| "Invalid chunk hex")?;
        pos += line_rel + 2;
        if chunk_len == 0 {
            return Ok(out);
        }
        if chunk_len > MAX_BODY_BYTES || out.len().saturating_add(chunk_len) > MAX_BODY_BYTES {
            return Err("HTTP chunked body exceeds cap");
        }
        let data_end = pos.checked_add(chunk_len).ok_or("Chunk overflow")?;
        if data_end + 2 > raw.len() {
            return Err("Truncated chunk data");
        }
        out.extend_from_slice(&raw[pos..data_end]);
        if &raw[data_end..data_end + 2] != b"\r\n" {
            return Err("Missing CRLF after chunk");
        }
        pos = data_end + 2;
    }
    Err("Missing terminating 0-byte chunk")
}

pub fn parse_http1_response(raw: &[u8]) -> Result<HttpResponse, &'static str> {
    let hdr_end = find_subseq(raw, b"\r\n\r\n").ok_or("Missing HTTP header terminator")?;
    if hdr_end > MAX_HEADER_SECTION_BYTES {
        return Err("HTTP headers exceed maximum size");
    }
    let hdr_str = core::str::from_utf8(&raw[..hdr_end]).map_err(|_| "Non-UTF8 HTTP headers")?;
    let mut lines = hdr_str.split("\r\n");
    let status_line = lines.next().ok_or("Missing status line")?;
    let mut sp = status_line.split_ascii_whitespace();
    let ver = sp.next().ok_or("Missing HTTP version")?;
    if !ver.starts_with("HTTP/1.") {
        return Err("Unsupported HTTP version");
    }
    let code_str = sp.next().ok_or("Missing status code")?;
    let status = code_str.parse::<u16>().map_err(|_| "Invalid HTTP status code")?;

    let mut headers = Vec::new();
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if headers.len() >= MAX_HEADER_COUNT {
            return Err("Too many HTTP headers");
        }
        let Some(colon) = line.find(':') else {
            continue;
        };
        let key = line[..colon].trim();
        let val = line[colon + 1..].trim();
        if key.is_empty() || key.len() > 128 || val.len() > 2048 {
            return Err("Header name/value out of bounds");
        }
        if key.eq_ignore_ascii_case("transfer-encoding") && val.to_ascii_lowercase().contains("chunked") {
            is_chunked = true;
        } else if key.eq_ignore_ascii_case("content-length") {
            if let Ok(cl) = val.parse::<usize>() {
                content_length = Some(cl);
            }
        }
        headers.push((String::from(key), String::from(val)));
    }

    let body_raw = &raw[hdr_end + 4..];
    let body = if is_chunked {
        decode_chunked_body(body_raw)?
    } else if let Some(cl) = content_length {
        if cl > MAX_BODY_BYTES || body_raw.len() < cl {
            return Err("HTTP Content-Length truncated or too large");
        }
        body_raw[..cl].to_vec()
    } else {
        let take = body_raw.len().min(MAX_BODY_BYTES);
        body_raw[..take].to_vec()
    };

    Ok(HttpResponse {
        status,
        headers,
        body,
    })
}
