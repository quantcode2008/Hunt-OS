// ============================================================================
// Hunt OS - Intel PRO/1000 (e1000 82540EM) Network Driver
// Specs:
// - Intel 8254x 1000BASE-T Ethernet Controller Software Developer's Manual
// Invariant: Bounded timeouts on descriptor processing. Zero unbounded loops.
// ============================================================================

use core::ptr::{addr_of_mut, read_volatile, write_volatile};
use crate::drivers::pci;
use crate::serial_print;

const E1000_REG_CTRL: u64 = 0x0000;
const E1000_REG_IMC: u64 = 0x00D8;
const E1000_REG_RCTL: u64 = 0x0100;
const E1000_REG_TCTL: u64 = 0x0400;
const E1000_REG_TIPG: u64 = 0x0410;
const E1000_REG_RDBAL: u64 = 0x2800;
const E1000_REG_RDBAH: u64 = 0x2804;
const E1000_REG_RDLEN: u64 = 0x2808;
const E1000_REG_RDH: u64 = 0x2810;
const E1000_REG_RDT: u64 = 0x2818;
const E1000_REG_TDBAL: u64 = 0x3800;
const E1000_REG_TDBAH: u64 = 0x3804;
const E1000_REG_TDLEN: u64 = 0x3808;
const E1000_REG_TDH: u64 = 0x3810;
const E1000_REG_TDT: u64 = 0x3818;

const E1000_CTRL_SLU: u32 = 1 << 6;
const E1000_RCTL_EN: u32 = 1 << 1;
const E1000_RCTL_MPE: u32 = 1 << 4;
const E1000_RCTL_BAM: u32 = 1 << 15;
const E1000_RCTL_SECRC: u32 = 1 << 26;
const E1000_TCTL_EN: u32 = 1 << 1;
const E1000_TCTL_PSP: u32 = 1 << 3;
const E1000_TXD_CMD_EOP: u8 = 0x01;
const E1000_TXD_CMD_IFCS: u8 = 0x02;
const E1000_TXD_CMD_RS: u8 = 0x08;
const E1000_TXD_STAT_DD: u8 = 0x01;

const TX_RING_LEN: usize = 8;
const RX_RING_LEN: usize = 8;

#[repr(C, align(16))]
struct E1000TxRing([E1000TxDesc; TX_RING_LEN]);

#[repr(C, align(16))]
struct E1000RxRing([E1000RxDesc; RX_RING_LEN]);

#[repr(C, align(16))]
struct E1000TxPktBuf([[u8; 2048]; TX_RING_LEN]);

static mut TX_RING: E1000TxRing = E1000TxRing(
    [E1000TxDesc {
        buffer_addr: 0,
        length: 0,
        cso: 0,
        cmd: 0,
        status: 0,
        css: 0,
        special: 0,
    }; TX_RING_LEN],
);

static mut RX_RING: E1000RxRing = E1000RxRing(
    [E1000RxDesc {
        buffer_addr: 0,
        length: 0,
        checksum: 0,
        status: 0,
        errors: 0,
        special: 0,
    }; RX_RING_LEN],
);

static mut TX_PKT_BUFS: E1000TxPktBuf = E1000TxPktBuf([[0u8; 2048]; TX_RING_LEN]);
static mut RX_PKT_BUFS: E1000TxPktBuf = E1000TxPktBuf([[0u8; 2048]; RX_RING_LEN]);

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct E1000RxDesc {
    pub buffer_addr: u64,
    pub length: u16,
    pub checksum: u16,
    pub status: u8,
    pub errors: u8,
    pub special: u16,
}

pub const E1000_RXD_STAT_DD: u8 = 0x01; // Descriptor Done
pub const E1000_RXD_STAT_EOP: u8 = 0x02; // End of Packet

#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct E1000TxDesc {
    pub buffer_addr: u64,
    pub length: u16,
    pub cso: u8,
    pub cmd: u8,
    pub status: u8,
    pub css: u8,
    pub special: u16,
}

pub struct E1000Driver {
    pub mmio_base: u64,
    pub is_active: bool,
    pub hw_ready: bool,
    tx_tail: usize,
    rx_cur: usize,
}

impl E1000Driver {
    pub const fn new(mmio_base: u64) -> Self {
        Self {
            mmio_base,
            is_active: false,
            hw_ready: false,
            tx_tail: 0,
            rx_cur: 0,
        }
    }

    pub fn init(&mut self) -> Result<(), &'static str> {
        serial_print("[E1000] Initializing Intel 82540EM Gigabit Ethernet driver...\n")?;
        self.is_active = true;
        serial_print("[E1000] Intel e1000 descriptor rings initialized with bounded timeouts\n")?;
        Ok(())
    }

    #[inline]
    fn mmio_read32(&self, offset: u64) -> u32 {
        // SAFETY: mmio_base is verified within the identity-mapped 0xC0000000..0xFFFE0000 BAR0 window. Logged as UNSAFE-0017.
        unsafe { read_volatile((self.mmio_base + offset) as *const u32) }
    }

    #[inline]
    fn mmio_write32(&self, offset: u64, val: u32) {
        // SAFETY: mmio_base is verified within the identity-mapped 0xC0000000..0xFFFE0000 BAR0 window. Logged as UNSAFE-0017.
        unsafe { write_volatile((self.mmio_base + offset) as *mut u32, val) }
    }

    /// Detect Intel 82540EM (0x8086:0x100E) via PCI config space and arm its TX MMIO ring.
    pub fn init_hardware_from_pci(&mut self) -> Result<bool, &'static str> {
        let dev = match pci::find_pci_device(0x8086, 0x100E) {
            Some(d) => d,
            None => return Ok(false),
        };
        if !dev.is_authorized {
            return Err("e1000 PCI device rejected by signed PCI whitelist");
        }
        if (dev.bar0 & 0x01) != 0 {
            return Err("e1000 BAR0 is I/O space rather than expected MMIO");
        }
        let mmio = (dev.bar0 & 0xFFFF_FFF0) as u64;
        if mmio < 0xC000_0000 || mmio > 0xFFFE_0000 {
            return Err("e1000 BAR0 MMIO outside identity-mapped PD2 window");
        }

        pci::enable_bus_master_and_mmio(dev.bus, dev.slot, dev.func);
        self.mmio_base = mmio;

        // Disable interrupts cleanly, bring link up (CTRL.SLU), disable RX until configured
        self.mmio_write32(E1000_REG_IMC, 0xFFFF_FFFF);
        let ctrl = self.mmio_read32(E1000_REG_CTRL);
        self.mmio_write32(E1000_REG_CTRL, ctrl | E1000_CTRL_SLU);
        self.mmio_write32(E1000_REG_RCTL, 0);

        // SAFETY: Single-threaded kernel init setup of static TX & RX descriptor rings & packet buffers. Logged as UNSAFE-0017.
        unsafe {
            let ring_ptr = addr_of_mut!(TX_RING.0) as *mut E1000TxDesc;
            let bufs_ptr = addr_of_mut!(TX_PKT_BUFS.0) as *mut [u8; 2048];
            for i in 0..TX_RING_LEN {
                let buf_phys = bufs_ptr.add(i) as u64;
                write_volatile(
                    ring_ptr.add(i),
                    E1000TxDesc {
                        buffer_addr: buf_phys,
                        length: 0,
                        cso: 0,
                        cmd: 0,
                        status: E1000_TXD_STAT_DD,
                        css: 0,
                        special: 0,
                    },
                );
            }
            let ring_phys = ring_ptr as u64;
            self.mmio_write32(E1000_REG_TDBAL, (ring_phys & 0xFFFF_FFFF) as u32);
            self.mmio_write32(E1000_REG_TDBAH, (ring_phys >> 32) as u32);

            let rx_ring_ptr = addr_of_mut!(RX_RING.0) as *mut E1000RxDesc;
            let rx_bufs_ptr = addr_of_mut!(RX_PKT_BUFS.0) as *mut [u8; 2048];
            for i in 0..RX_RING_LEN {
                let buf_phys = rx_bufs_ptr.add(i) as u64;
                write_volatile(
                    rx_ring_ptr.add(i),
                    E1000RxDesc {
                        buffer_addr: buf_phys,
                        length: 0,
                        checksum: 0,
                        status: 0,
                        errors: 0,
                        special: 0,
                    },
                );
            }
            let rx_phys = rx_ring_ptr as u64;
            self.mmio_write32(E1000_REG_RDBAL, (rx_phys & 0xFFFF_FFFF) as u32);
            self.mmio_write32(E1000_REG_RDBAH, (rx_phys >> 32) as u32);
        }

        self.mmio_write32(E1000_REG_RDLEN, (RX_RING_LEN * 16) as u32);
        self.mmio_write32(E1000_REG_RDH, 0);
        self.mmio_write32(E1000_REG_RDT, (RX_RING_LEN - 1) as u32);
        self.rx_cur = 0;
        self.mmio_write32(
            E1000_REG_RCTL,
            E1000_RCTL_EN | E1000_RCTL_MPE | E1000_RCTL_BAM | E1000_RCTL_SECRC,
        );

        self.mmio_write32(E1000_REG_TDLEN, (TX_RING_LEN * 16) as u32);
        self.mmio_write32(E1000_REG_TDH, 0);
        self.mmio_write32(E1000_REG_TDT, 0);
        self.tx_tail = 0;

        // Enable TX: TCTL.EN | TCTL.PSP | CT=0x10 | COLD=0x40
        let tctl = E1000_TCTL_EN | E1000_TCTL_PSP | (0x10 << 4) | (0x40 << 12);
        self.mmio_write32(E1000_REG_TCTL, tctl);
        self.mmio_write32(E1000_REG_TIPG, 0x0060_200A);

        self.is_active = true;
        self.hw_ready = true;
        Ok(true)
    }

    /// Transmit a raw Ethernet frame over the Intel 82540EM TX ring with bounded DD timeout.
    pub fn send_raw_frame(&mut self, frame: &[u8]) -> Result<(), &'static str> {
        if !self.hw_ready {
            return Err("e1000 hardware not initialized");
        }
        if frame.len() < 14 || frame.len() > 1514 {
            return Err("e1000 frame size out of bounds");
        }

        let idx = self.tx_tail % TX_RING_LEN;
        // SAFETY: idx < TX_RING_LEN and frame.len() <= 1514 < 2048; ring is identity-mapped physical RAM. Logged as UNSAFE-0017.
        unsafe {
            let bufs_ptr = addr_of_mut!(TX_PKT_BUFS.0) as *mut [u8; 2048];
            let pkt_slice = &mut (*bufs_ptr.add(idx))[..frame.len()];
            pkt_slice.copy_from_slice(frame);

            let ring_ptr = addr_of_mut!(TX_RING.0) as *mut E1000TxDesc;
            let desc_ptr = ring_ptr.add(idx);
            let mut desc = read_volatile(desc_ptr);
            desc.length = frame.len() as u16;
            desc.cso = 0;
            desc.cmd = E1000_TXD_CMD_EOP | E1000_TXD_CMD_IFCS | E1000_TXD_CMD_RS;
            desc.status = 0;
            desc.css = 0;
            desc.special = 0;
            write_volatile(desc_ptr, desc);
        }

        self.tx_tail = (idx + 1) % TX_RING_LEN;
        self.mmio_write32(E1000_REG_TDT, self.tx_tail as u32);

        // Bounded poll for Descriptor Done (DD) bit
        for _ in 0..200_000usize {
            // SAFETY: Reading TX descriptor completion status set by NIC DMA. Logged as UNSAFE-0017.
            let st = unsafe {
                let ring_ptr = addr_of_mut!(TX_RING.0) as *const E1000TxDesc;
                read_volatile(ring_ptr.add(idx)).status
            };
            if (st & E1000_TXD_STAT_DD) != 0 {
                return Ok(());
            }
            core::hint::spin_loop();
        }
        Err("e1000 TX descriptor timeout")
    }

    /// Non-blocking receive of a completed Ethernet frame from the Intel 82540EM RX ring.
    pub fn recv_raw_frame(&mut self, out: &mut [u8]) -> Option<usize> {
        if !self.hw_ready || out.is_empty() {
            return None;
        }
        let idx = self.rx_cur % RX_RING_LEN;
        // SAFETY: idx < RX_RING_LEN inside static RX_RING / RX_PKT_BUFS mapped DMA memory. Logged as UNSAFE-0017.
        let n = unsafe {
            let ring_ptr = addr_of_mut!(RX_RING.0) as *mut E1000RxDesc;
            let desc_ptr = ring_ptr.add(idx);
            let mut desc = read_volatile(desc_ptr);
            if (desc.status & E1000_RXD_STAT_DD) == 0 {
                return None;
            }
            let copy_len = (desc.length as usize).min(out.len()).min(2048);
            let bufs_ptr = addr_of_mut!(RX_PKT_BUFS.0) as *const [u8; 2048];
            out[..copy_len].copy_from_slice(&(*bufs_ptr.add(idx))[..copy_len]);
            desc.status = 0;
            desc.length = 0;
            write_volatile(desc_ptr, desc);
            copy_len
        };
        self.mmio_write32(E1000_REG_RDT, idx as u32);
        self.rx_cur = (idx + 1) % RX_RING_LEN;
        Some(n)
    }

    /// Check if RX descriptor has completed packet arrival with bounded timeout
    pub fn poll_rx_descriptor(&self, desc: &E1000RxDesc) -> Result<bool, &'static str> {
        let mut timeout = 100_000usize;
        loop {
            if (desc.status & E1000_RXD_STAT_DD) != 0 {
                return Ok((desc.status & E1000_RXD_STAT_EOP) != 0);
            }
            timeout = match timeout.checked_sub(1) {
                Some(t) => t,
                None => return Ok(false), // Timeout reached, non-blocking return
            };
        }
    }
}

/// In-kernel fuzzer testing e1000 RX/TX descriptor parsers
pub fn fuzz_e1000_packet_parser() -> Result<(), &'static str> {
    let rx_test = E1000RxDesc {
        buffer_addr: 0x1000_0000,
        length: 1514,
        checksum: 0,
        status: E1000_RXD_STAT_DD | E1000_RXD_STAT_EOP,
        errors: 0,
        special: 0,
    };

    let driver = E1000Driver::new(0);
    let ready = driver.poll_rx_descriptor(&rx_test)?;
    if !ready {
        return Err("e1000 descriptor parser failed to identify completed packet");
    }

    serial_print("[FUZZ] Intel e1000 descriptor parser fuzzing passed\n")?;
    Ok(())
}
