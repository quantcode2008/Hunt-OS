use alloc::string::String;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamId(pub u64);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BrowserNetError {
    NetworkNotAvailable,
    KillSwitchEngaged,
    DnsLeakBlocked,
    InvalidUrl,
    ProtocolError(&'static str),
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CircuitInfo {
    /// Default/only state when Arti + rustls transport is not yet linked.
    Unavailable,
    /// Only constructible by tests when exercising `MockTransport` or future real Arti streams.
    Active {
        isolation_key: u64,
        hops: [String; 3],
    },
}

/// Abstract stream transport separating the browser engine from Arti + rustls.
/// All network operations, DNS resolution, and circuit lifecycle live behind this trait.
pub trait Transport {
    fn connect(&mut self, host: &str, port: u16, tab_id: u32) -> Result<StreamId, BrowserNetError>;
    fn write(&mut self, stream: StreamId, buf: &[u8]) -> Result<usize, BrowserNetError>;
    fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<usize, BrowserNetError>;
    fn close(&mut self, stream: StreamId);
    fn circuit_info(&self, stream: StreamId) -> CircuitInfo;
    fn new_identity(&mut self);
    fn is_available(&self) -> bool;
}

/// Production transport used by `tor_browser.happ` until `arti-client` + `rustls` are linked.
/// Never opens sockets, never spoofs responses, and always reports `"Network: not available"`.
#[derive(Debug, Default, Clone, Copy)]
pub struct UnavailableTransport;

impl UnavailableTransport {
    pub const fn new() -> Self {
        Self
    }
}

impl Transport for UnavailableTransport {
    fn connect(&mut self, _host: &str, _port: u16, _tab_id: u32) -> Result<StreamId, BrowserNetError> {
        Err(BrowserNetError::NetworkNotAvailable)
    }

    fn write(&mut self, _stream: StreamId, _buf: &[u8]) -> Result<usize, BrowserNetError> {
        Err(BrowserNetError::NetworkNotAvailable)
    }

    fn read(&mut self, _stream: StreamId, _buf: &mut [u8]) -> Result<usize, BrowserNetError> {
        Err(BrowserNetError::NetworkNotAvailable)
    }

    fn close(&mut self, _stream: StreamId) {}

    fn circuit_info(&self, _stream: StreamId) -> CircuitInfo {
        CircuitInfo::Unavailable
    }

    fn new_identity(&mut self) {}

    fn is_available(&self) -> bool {
        false
    }
}

/// Strictly test-only in-memory Transport double for unit tests.
/// NEVER compiled into shipped `tor_browser.happ` (gated behind `#[cfg(any(test, feature = "mock-transport"))]`).
#[cfg(any(test, feature = "mock-transport"))]
pub mod test_double {
    use super::*;
    use alloc::collections::BTreeMap;
    use alloc::format;
    use alloc::vec::Vec;

    #[derive(Clone)]
    struct MockStream {
        tab_id: u32,
        host: String,
        port: u16,
        req_buf: Vec<u8>,
        resp_bytes: Vec<u8>,
        resp_pos: usize,
        closed: bool,
    }

    pub struct MockTransport {
        pub kill_switch_engaged: bool,
        pub epoch: u64,
        next_id: u64,
        routes: BTreeMap<String, Vec<u8>>,
        streams: BTreeMap<u64, MockStream>,
        pub recorded_connects: Vec<(String, u16, u32)>,
    }

    impl MockTransport {
        pub fn new() -> Self {
            Self {
                kill_switch_engaged: false,
                epoch: 1,
                next_id: 1,
                routes: BTreeMap::new(),
                streams: BTreeMap::new(),
                recorded_connects: Vec::new(),
            }
        }

        pub fn register_response(&mut self, host_and_port: &str, raw_http_resp: &[u8]) {
            self.routes.insert(String::from(host_and_port), raw_http_resp.to_vec());
        }
    }

    impl Transport for MockTransport {
        fn connect(&mut self, host: &str, port: u16, tab_id: u32) -> Result<StreamId, BrowserNetError> {
            if self.kill_switch_engaged {
                return Err(BrowserNetError::KillSwitchEngaged);
            }
            if port == 53 {
                return Err(BrowserNetError::DnsLeakBlocked);
            }
            let id = self.next_id;
            self.next_id += 1;
            let key = format!("{host}:{port}");
            let resp = self
                .routes
                .get(&key)
                .cloned()
                .unwrap_or_else(|| b"HTTP/1.1 404 Not Found\r\nContent-Length: 9\r\n\r\nNot Found".to_vec());
            self.recorded_connects.push((String::from(host), port, tab_id));
            self.streams.insert(
                id,
                MockStream {
                    tab_id,
                    host: String::from(host),
                    port,
                    req_buf: Vec::new(),
                    resp_bytes: resp,
                    resp_pos: 0,
                    closed: false,
                },
            );
            Ok(StreamId(id))
        }

        fn write(&mut self, stream: StreamId, buf: &[u8]) -> Result<usize, BrowserNetError> {
            if self.kill_switch_engaged {
                return Err(BrowserNetError::KillSwitchEngaged);
            }
            let st = self.streams.get_mut(&stream.0).ok_or(BrowserNetError::Closed)?;
            if st.closed {
                return Err(BrowserNetError::Closed);
            }
            st.req_buf.extend_from_slice(buf);
            Ok(buf.len())
        }

        fn read(&mut self, stream: StreamId, buf: &mut [u8]) -> Result<usize, BrowserNetError> {
            if self.kill_switch_engaged {
                return Err(BrowserNetError::KillSwitchEngaged);
            }
            let st = self.streams.get_mut(&stream.0).ok_or(BrowserNetError::Closed)?;
            if st.closed {
                return Err(BrowserNetError::Closed);
            }
            if st.resp_pos >= st.resp_bytes.len() {
                return Ok(0);
            }
            let avail = st.resp_bytes.len() - st.resp_pos;
            let n = avail.min(buf.len());
            buf[..n].copy_from_slice(&st.resp_bytes[st.resp_pos..st.resp_pos + n]);
            st.resp_pos += n;
            Ok(n)
        }

        fn close(&mut self, stream: StreamId) {
            if let Some(st) = self.streams.get_mut(&stream.0) {
                st.closed = true;
            }
        }

        fn circuit_info(&self, stream: StreamId) -> CircuitInfo {
            match self.streams.get(&stream.0) {
                Some(st) if !st.closed => CircuitInfo::Active {
                    isolation_key: ((self.epoch) << 32) | (st.tab_id as u64),
                    hops: [
                        format!("Guard-Test-{:x}", self.epoch),
                        format!("Middle-Test-tab{}", st.tab_id),
                        format!("Exit-Test-{}:{}", st.host, st.port),
                    ],
                },
                _ => CircuitInfo::Unavailable,
            }
        }

        fn new_identity(&mut self) {
            self.epoch = self.epoch.saturating_add(1);
            for st in self.streams.values_mut() {
                st.closed = true;
            }
            self.streams.clear();
        }

        fn is_available(&self) -> bool {
            !self.kill_switch_engaged
        }
    }
}
