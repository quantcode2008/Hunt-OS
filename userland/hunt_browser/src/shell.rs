use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::html_css::HtmlDocument;
use crate::http::{build_http1_get_request, parse_http1_response, parse_url, CookieJar};
use crate::image::{scrub_media_metadata, DecodedImage, decode_image_auto};
use crate::layout::{compute_layout, LayoutItem, WindowBucket};
use crate::transport::{BrowserNetError, CircuitInfo, StreamId, Transport};

pub const MAX_TABS: usize = 8;

#[derive(Debug, Clone)]
pub struct BrowserTab {
    pub tab_id: u32,
    pub url: String,
    pub title: String,
    pub status_text: String,
    pub stream_id: Option<StreamId>,
    pub circuit: CircuitInfo,
    pub doc: HtmlDocument,
    pub layout: Vec<LayoutItem>,
    pub images: Vec<DecodedImage>,
    pub history: Vec<String>,
}

impl BrowserTab {
    pub fn offline_home(tab_id: u32, bucket: WindowBucket, net_available: bool) -> Self {
        let status = if net_available {
            "Ready"
        } else {
            "Network: not available"
        };
        let html = format!(
            "<html><head><title>Hunt Tor Browser</title></head><body>\
             <h1>Hunt Tor Browser</h1>\
             <p style=\"color:#a1a1aa\">{status}</p>\
             <div><p>No JavaScript. No plugins. Session-only cookies.</p></div>\
             </body></html>"
        );
        let doc = HtmlDocument::parse(&html);
        let (vw, _) = bucket.dimensions();
        let layout = compute_layout(&doc, vw as i32);
        Self {
            tab_id,
            url: String::from("about:hunt"),
            title: doc.title.clone(),
            status_text: String::from(status),
            stream_id: None,
            circuit: CircuitInfo::Unavailable,
            doc,
            layout,
            images: Vec::new(),
            history: vec![String::from("about:hunt")],
        }
    }
}

pub struct BrowserShell<T: Transport> {
    pub transport: T,
    pub tabs: Vec<BrowserTab>,
    pub active_tab: usize,
    pub cookies: CookieJar,
    pub bucket: WindowBucket,
    pub address_bar: String,
    next_tab_id: u32,
}

impl<T: Transport> BrowserShell<T> {
    pub fn new(transport: T, avail_w: usize, avail_h: usize) -> Self {
        let bucket = WindowBucket::quantize(avail_w, avail_h);
        let net_avail = transport.is_available();
        let t0 = BrowserTab::offline_home(1, bucket, net_avail);
        Self {
            transport,
            address_bar: t0.url.clone(),
            tabs: vec![t0],
            active_tab: 0,
            cookies: CookieJar::new(),
            bucket,
            next_tab_id: 2,
        }
    }

    pub fn new_tab(&mut self) -> Result<usize, &'static str> {
        if self.tabs.len() >= MAX_TABS {
            return Err("Tab limit reached");
        }
        let id = self.next_tab_id;
        self.next_tab_id = self.next_tab_id.saturating_add(1);
        let tab = BrowserTab::offline_home(id, self.bucket, self.transport.is_available());
        self.tabs.push(tab);
        self.active_tab = self.tabs.len() - 1;
        self.address_bar = self.tabs[self.active_tab].url.clone();
        Ok(self.active_tab)
    }

    pub fn close_tab(&mut self, idx: usize) {
        if idx >= self.tabs.len() || self.tabs.len() <= 1 {
            return;
        }
        if let Some(sid) = self.tabs[idx].stream_id {
            self.transport.close(sid);
        }
        self.tabs.remove(idx);
        if self.active_tab >= self.tabs.len() {
            self.active_tab = self.tabs.len() - 1;
        }
        self.address_bar = self.tabs[self.active_tab].url.clone();
    }

    /// Navigate active tab cleanly via the abstract `Transport` (no ambient DNS, per-tab stream isolation).
    pub fn navigate(&mut self, raw_url: &str) -> Result<(), BrowserNetError> {
        let parsed = parse_url(raw_url).map_err(|_| BrowserNetError::InvalidUrl)?;
        let tab_id = self.tabs[self.active_tab].tab_id;

        if parsed.scheme == "about" {
            let clean = BrowserTab::offline_home(tab_id, self.bucket, self.transport.is_available());
            self.tabs[self.active_tab] = clean;
            self.address_bar = String::from("about:hunt");
            return Ok(());
        }

        if let Some(old_sid) = self.tabs[self.active_tab].stream_id.take() {
            self.transport.close(old_sid);
        }

        let sid = match self.transport.connect(&parsed.host, parsed.port, tab_id) {
            Ok(s) => s,
            Err(err) => {
                let msg = match &err {
                    BrowserNetError::NetworkNotAvailable => "Network: not available",
                    BrowserNetError::KillSwitchEngaged => "Kill switch: tunnel down (blocked)",
                    BrowserNetError::DnsLeakBlocked => "Blocked non-Tor DNS port 53",
                    _ => "Connection failed",
                };
                self.tabs[self.active_tab].status_text = String::from(msg);
                self.tabs[self.active_tab].circuit = CircuitInfo::Unavailable;
                self.tabs[self.active_tab].url = String::from(raw_url);
                self.address_bar = String::from(raw_url);
                return Err(err);
            }
        };

        let req = build_http1_get_request(&parsed, &self.cookies);
        if let Err(e) = self.transport.write(sid, &req) {
            self.transport.close(sid);
            self.tabs[self.active_tab].circuit = CircuitInfo::Unavailable;
            self.tabs[self.active_tab].status_text = String::from("Kill switch / write aborted");
            return Err(e);
        }

        let mut raw_resp = Vec::new();
        let mut chunk = [0u8; 2048];
        loop {
            match self.transport.read(sid, &mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if raw_resp.len() + n > 524_288 {
                        self.transport.close(sid);
                        return Err(BrowserNetError::ProtocolError("Response exceeds 512 KiB limit"));
                    }
                    raw_resp.extend_from_slice(&chunk[..n]);
                }
                Err(e) => {
                    self.transport.close(sid);
                    self.tabs[self.active_tab].circuit = CircuitInfo::Unavailable;
                    self.tabs[self.active_tab].status_text = String::from("Transfer aborted (kill switch / I/O)");
                    return Err(e);
                }
            }
        }

        let circ = self.transport.circuit_info(sid);
        self.transport.close(sid);

        let resp = parse_http1_response(&raw_resp).map_err(BrowserNetError::ProtocolError)?;
        for (k, v) in &resp.headers {
            if k.eq_ignore_ascii_case("set-cookie") {
                self.cookies.ingest_set_cookie(&parsed.host, v);
            }
        }

        let tab = &mut self.tabs[self.active_tab];
        tab.url = String::from(raw_url);
        tab.history.push(tab.url.clone());
        tab.circuit = circ;
        tab.status_text = format!("HTTP {}", resp.status);
        self.address_bar = tab.url.clone();

        if let Some(img) = decode_image_auto(&resp.body).ok() {
            tab.images = vec![img];
            tab.doc = HtmlDocument::parse("<html><title>Image</title><body><img src=\"inline\"/></body></html>");
        } else {
            let text = String::from_utf8_lossy(&resp.body);
            tab.doc = HtmlDocument::parse(&text);
            tab.images.clear();
        }
        tab.title = tab.doc.title.clone();
        let (vw, _) = self.bucket.dimensions();
        tab.layout = compute_layout(&tab.doc, vw as i32);
        Ok(())
    }

    /// "New Identity": close open streams, rotate Transport circuits, clear session cookies, reset tabs & history.
    pub fn new_identity(&mut self) {
        for tab in &mut self.tabs {
            if let Some(sid) = tab.stream_id.take() {
                self.transport.close(sid);
            }
        }
        self.cookies.clear();
        self.transport.new_identity();
        let avail = self.transport.is_available();
        self.tabs.clear();
        self.tabs.push(BrowserTab::offline_home(1, self.bucket, avail));
        self.active_tab = 0;
        self.next_tab_id = 2;
        self.address_bar = self.tabs[0].url.clone();
    }

    /// Scrub identifying EXIF/tEXt/Comment metadata from a download before saving to encrypted vault.
    pub fn prepare_scrubbed_vault_download(&self, raw_bytes: &[u8]) -> Vec<u8> {
        scrub_media_metadata(raw_bytes)
    }
}
