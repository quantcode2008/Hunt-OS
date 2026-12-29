// ============================================================================
// Hunt OS - Keystroke Timing Obfuscation, Live Packet Viewer & Cover Traffic Policy
// - Item 7: Optional keystroke timing obfuscation toggle + live packet viewer ring.
// - Item 8: Cover traffic explicitly deferred to post-v1.0.
// ============================================================================

use crate::serial_print;

pub struct KeystrokeTimingObfuscator {
    pub enabled: bool,
    pub bucket_ms: u64,
    pub last_release_ms: u64,
}

impl KeystrokeTimingObfuscator {
    pub const fn new(enabled: bool, bucket_ms: u64) -> Self {
        Self {
            enabled,
            bucket_ms,
            last_release_ms: 0,
        }
    }

    /// Quantize/pad keystroke release time onto fixed cadence buckets when enabled
    pub fn schedule_keystroke_release_ms(&mut self, raw_press_ms: u64) -> u64 {
        if !self.enabled {
            self.last_release_ms = raw_press_ms;
            return raw_press_ms;
        }
        let b = self.bucket_ms.max(1);
        let next_bucket = ((raw_press_ms + b - 1) / b) * b;
        let release = if next_bucket <= self.last_release_ms {
            self.last_release_ms + b
        } else {
            next_bucket
        };
        self.last_release_ms = release;
        release
    }
}

#[derive(Debug, Clone, Copy)]
pub struct PacketTraceEntry {
    pub active: bool,
    pub app_id: u16,
    pub len_bytes: u16,
    pub route_tag: &'static str,
    pub status: &'static str,
}

impl PacketTraceEntry {
    pub const fn empty() -> Self {
        Self {
            active: false,
            app_id: 0,
            len_bytes: 0,
            route_tag: "",
            status: "",
        }
    }
}

pub const MAX_PACKET_TRACE: usize = 32;

pub struct LivePacketViewer {
    pub entries: [PacketTraceEntry; MAX_PACKET_TRACE],
    pub total_observed: usize,
    /// Item 8: Cover traffic explicitly deferred until post-v1.0
    pub cover_traffic_enabled: bool,
}

impl LivePacketViewer {
    pub const fn new() -> Self {
        Self {
            entries: [PacketTraceEntry::empty(); MAX_PACKET_TRACE],
            total_observed: 0,
            cover_traffic_enabled: false, // Deferred post-v1.0 per roadmap
        }
    }

    pub fn record(&mut self, app_id: u16, len_bytes: u16, route_tag: &'static str, status: &'static str) {
        let idx = self.total_observed % MAX_PACKET_TRACE;
        self.entries[idx] = PacketTraceEntry {
            active: true,
            app_id,
            len_bytes,
            route_tag,
            status,
        };
        self.total_observed += 1;
    }

    pub fn dump_summary(&self) -> Result<(), &'static str> {
        serial_print("[PKT-VIEWER] Live Packet Telemetry Active (Cover Traffic: deferred post-v1.0)\n")?;
        for entry in self.entries.iter().filter(|e| e.active).take(6) {
            serial_print("[PKT-VIEWER]   -> ")?;
            serial_print(entry.route_tag)?;
            serial_print(" : ")?;
            serial_print(entry.status)?;
            serial_print("\n")?;
        }
        Ok(())
    }
}

#[cfg(feature = "deferred-cover-traffic")]
pub mod cover_traffic {
    use crate::serial_print;

    pub const FIXED_CELL_BYTES: usize = 512;

    pub struct CoverTrafficScheduler {
        pub active: bool,
        pub cadence_ms: u64,
        pub real_cells_sent: u64,
        pub dummy_cells_sent: u64,
    }

    impl CoverTrafficScheduler {
        pub const fn new(cadence_ms: u64) -> Self {
            Self {
                active: true,
                cadence_ms,
                real_cells_sent: 0,
                dummy_cells_sent: 0,
            }
        }

        /// Constant-rate scheduler emitting fixed 512B padded cells (dummy chaff when idle).
        pub fn next_slot(&mut self, real_payload_len: Option<usize>) -> (usize, bool) {
            match real_payload_len {
                Some(_len) => {
                    self.real_cells_sent += 1;
                    (FIXED_CELL_BYTES, false)
                }
                None => {
                    self.dummy_cells_sent += 1;
                    (FIXED_CELL_BYTES, true)
                }
            }
        }
    }

    pub fn verify_cover_traffic_deferred() -> Result<(), &'static str> {
        let mut sched = CoverTrafficScheduler::new(100);
        let (sz1, chaff1) = sched.next_slot(Some(42));
        let (sz2, chaff2) = sched.next_slot(None);
        let (sz3, chaff3) = sched.next_slot(None);
        if sz1 != FIXED_CELL_BYTES
            || sz2 != FIXED_CELL_BYTES
            || sz3 != FIXED_CELL_BYTES
            || chaff1
            || !chaff2
            || !chaff3
            || sched.dummy_cells_sent != 2
        {
            return Err("Cover traffic constant-size shaping failed");
        }
        serial_print("[COVER-TRAFFIC] Constant-rate 512B Tor/WG chaff scheduler active (deferred flag) PASSED\n")?;
        Ok(())
    }
}
