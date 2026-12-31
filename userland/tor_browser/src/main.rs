#![no_std]
#![no_main]

extern crate alloc;

use core::panic::PanicInfo;
use hunt_browser::{BrowserNetError, BrowserShell, CircuitInfo, UnavailableTransport};
use hunt_ui::{Button, Label, Rect, Tabs, TextInput, THEME_MUTED, THEME_TEXT};
use libc_lite::{exit, hunt_mmap_ext, hunt_request_sensor, print};

#[no_mangle]
#[link_section = ".text._start"]
pub extern "C" fn _start() -> ! {
    // Allocate dynamic extended userland heap (`SYS_MMAP_EXT -> 0x0300_0000+`)
    if hunt_mmap_ext(262_144).is_null() {
        print("[TOR-BROWSER] mmap_ext failed\n");
        exit(10);
    }

    // Least-privilege enforcement: browser MUST NEVER access Camera or Microphone
    if hunt_request_sensor(1) != -13 || hunt_request_sensor(2) != -13 {
        print("[TOR-BROWSER] Sensor denial violation\n");
        exit(11);
    }

    // Ship ONLY UnavailableTransport — never MockTransport, never fake circuits or .onion state
    let mut shell = BrowserShell::new(UnavailableTransport::new(), 1200, 900);
    if shell.tabs[0].status_text != "Network: not available"
        || shell.tabs[0].circuit != CircuitInfo::Unavailable
    {
        exit(12);
    }

    // Instantiate UI widgets (tabs, address bar, "Network: not available", "New Identity")
    let _tabs = Tabs::new(Rect::new(8, 8, 240, 20), ["Tab 1", "+", ""], 2);
    let _addr = TextInput::new(Rect::new(8, 32, 320, 22), shell.address_bar.as_str());
    let _status_lbl = Label::new(Rect::new(8, 60, 220, 14), "Network: not available", THEME_MUTED);
    let _new_id = Button::new(Rect::new(260, 8, 110, 20), "New Identity", true);
    let _body_lbl = Label::new(Rect::new(8, 82, 260, 14), shell.tabs[0].title.as_str(), THEME_TEXT);

    if shell.navigate("https://example.org/") != Err(BrowserNetError::NetworkNotAvailable) {
        exit(13);
    }

    let _ = shell.new_tab();
    shell.new_identity();
    if shell.tabs.len() != 1 || shell.tabs[0].status_text != "Network: not available" {
        exit(14);
    }

    // Metadata scrubber smoke check
    let dirty_png = [
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A,
        0, 0, 0, 4, b't', b'E', b'X', b't', b'A', b'B', b'C', b'D', 0, 0, 0, 0,
        0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
    ];
    let scrubbed = shell.prepare_scrubbed_vault_download(&dirty_png);
    if scrubbed.windows(4).any(|w| w == b"tEXt") {
        exit(15);
    }

    print("[TOR-BROWSER] Signed Ring3 shell active (Network: not available)\n");
    exit(0);
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    print("[TOR-BROWSER] PANIC\n");
    exit(99);
}
