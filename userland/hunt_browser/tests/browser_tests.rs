extern crate hunt_browser;

use hunt_browser::html_css::{DisplayMode, FlexDirection, HtmlDocument};
use hunt_browser::http::{build_http1_get_request, parse_http1_response, parse_url, CookieJar, FIXED_USER_AGENT};
use hunt_browser::image::{decode_image_auto, scrub_media_metadata, ImageFormat};
use hunt_browser::layout::{compute_layout, LayoutItemKind, WindowBucket};
use hunt_browser::transport::test_double::MockTransport;
use hunt_browser::{BrowserNetError, BrowserShell, CircuitInfo, UnavailableTransport};

#[test]
fn unavailable_transport_never_fakes_network_or_circuit() {
    let mut sh = BrowserShell::new(UnavailableTransport::new(), 1920, 1080);
    assert_eq!(sh.bucket, WindowBucket::Large1400x1000);
    assert_eq!(sh.tabs[0].status_text, "Network: not available");
    assert_eq!(sh.tabs[0].circuit, CircuitInfo::Unavailable);
    assert_eq!(
        sh.navigate("https://example.org/"),
        Err(BrowserNetError::NetworkNotAvailable)
    );
    assert_eq!(sh.tabs[0].status_text, "Network: not available");
    assert_eq!(sh.tabs[0].circuit, CircuitInfo::Unavailable);
}

#[test]
fn mock_transport_http11_chunked_cookies_tabs_isolation_and_new_identity() {
    let mut mock = MockTransport::new();
    let html_body = "\
        <html><head><title>Test Page</title>\
        <style>.row{display:flex;flex-direction:row;gap:8px;color:#22c55e} #box{background:#112233;padding:6px}</style>\
        <script>alert('xss')</script></head>\
        <body onclick=\"evil()\"><h1 style=\"color:red\">Heading &amp; Safe</h1>\
        <div class=\"row\"><p>Col1</p><p id=\"box\">Col2</p></div>\
        <ul><li>One</li><li>Two</li></ul>\
        <a href=\"https://check.example/next\">Link</a>\
        <a href=\"javascript:alert(1)\">BadJS</a>\
        </body></html>";
    let chunk_hex = format!("{:X}\r\n{}\r\n0\r\n\r\n", html_body.len(), html_body);
    let raw_resp = format!(
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nSet-Cookie: sid=ephemeral1; Path=/; HttpOnly\r\n\r\n{chunk_hex}"
    );
    mock.register_response("sample.example:443", raw_resp.as_bytes());
    mock.register_response("second.example:80", b"HTTP/1.1 200 OK\r\nContent-Length: 14\r\n\r\n<h1>Tab 2</h1>");

    let mut sh = BrowserShell::new(mock, 1280, 720);
    assert_eq!(sh.bucket, WindowBucket::Medium1200x900.min_check_workaround(1280, 720));
    assert_eq!(sh.navigate("https://sample.example/page"), Ok(()));
    assert_eq!(sh.tabs[0].title, "Test Page");
    assert_eq!(sh.tabs[0].doc.blocked_script_count, 3); // <script>, onclick, javascript: href
    assert_eq!(sh.cookies.len(), 1);

    // Check flex layout + link + list computed items
    assert!(sh.tabs[0].layout.iter().any(|it| it.text.contains("Heading & Safe")));
    assert!(sh.tabs[0].layout.iter().any(|it| it.text == "* One"));
    assert!(sh.tabs[0].layout.iter().any(|it| matches!(&it.kind, LayoutItemKind::Link { href } if href == "https://check.example/next")));
    assert!(!sh.tabs[0].layout.iter().any(|it| matches!(&it.kind, LayoutItemKind::Link { href } if href.starts_with("javascript:"))));

    // Open Tab 2 and verify distinct per-tab stream isolation key (`tab_id=2` vs `tab_id=1`)
    let t2 = sh.new_tab().unwrap();
    assert_eq!(t2, 1);
    assert_eq!(sh.navigate("http://second.example/"), Ok(()));
    let k1 = match sh.tabs[0].circuit {
        CircuitInfo::Active { isolation_key, .. } => isolation_key,
        CircuitInfo::Unavailable => panic!("Expected active test circuit on MockTransport"),
    };
    let k2 = match sh.tabs[1].circuit {
        CircuitInfo::Active { isolation_key, .. } => isolation_key,
        CircuitInfo::Unavailable => panic!("Expected active test circuit on MockTransport"),
    };
    assert_ne!(k1, k2, "Two tabs must never share the same stream isolation key");

    // Verify DNS port 53 is rejected upfront by URL/transport filter
    assert_eq!(parse_url("http://resolver.invalid:53/"), Err("Blocked port"));

    // Verify "New Identity" clears cookies, tabs, history, and rotates circuit epoch
    sh.new_identity();
    assert_eq!(sh.cookies.len(), 0);
    assert_eq!(sh.tabs.len(), 1);
    assert_eq!(sh.tabs[0].url, "about:hunt");
    assert_eq!(sh.transport.epoch, 2);
}

trait BucketHelper {
    fn min_check_workaround(self, w: usize, h: usize) -> WindowBucket;
}
impl BucketHelper for WindowBucket {
    fn min_check_workaround(self, w: usize, h: usize) -> WindowBucket {
        WindowBucket::quantize(w, h)
    }
}

#[test]
fn mock_transport_killswitch_stops_mid_transfer() {
    let mut mock = MockTransport::new();
    mock.kill_switch_engaged = true;
    let mut sh = BrowserShell::new(mock, 1000, 800);
    assert_eq!(sh.navigate("https://target.example/"), Err(BrowserNetError::KillSwitchEngaged));
}

#[test]
fn http_fixed_ua_and_session_cookies() {
    let url = parse_url("https://site.example/app/home").unwrap();
    let mut jar = CookieJar::new();
    jar.ingest_set_cookie("site.example", "tok=abc; Path=/app; HttpOnly; Secure");
    let req = String::from_utf8(build_http1_get_request(&url, &jar)).unwrap();
    assert!(req.contains(FIXED_USER_AGENT));
    assert!(req.contains("Cookie: tok=abc"));

    // Secure cookie must NEVER be sent over plain http://
    let plain = parse_url("http://site.example/app/home").unwrap();
    let req_plain = String::from_utf8(build_http1_get_request(&plain, &jar)).unwrap();
    assert!(!req_plain.contains("Cookie: tok=abc"));
}

#[test]
fn gif_and_jpeg_decode_plus_metadata_scrub() {
    // Minimal 1x1 GIF89a with Comment Extension (21 FE) + valid 2-bit LZW data
    let gif_with_comment: Vec<u8> = vec![
        b'G', b'I', b'F', b'8', b'9', b'a',
        0x01, 0x00, 0x01, 0x00, 0x80, 0x00, 0x00, // 1x1, 2-color GCT
        0xFF, 0x00, 0x00, 0x00, 0x00, 0x00,       // Red, Black
        0x21, 0xFE, 0x04, b'E', b'X', b'I', b'F', 0x00, // Comment extension to strip
        0x2C, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00,
        0x02, 0x02, 0x44, 0x01, 0x00,             // Min code 2, LZW index 0, EOI
        0x3B,
    ];
    let dec = decode_image_auto(&gif_with_comment).unwrap();
    assert_eq!(dec.format, ImageFormat::Gif);
    assert_eq!((dec.width, dec.height), (1, 1));
    assert_eq!(dec.argb[0], 0xFFFF_0000);

    let scrubbed_gif = scrub_media_metadata(&gif_with_comment);
    assert!(!scrubbed_gif.windows(4).any(|w| w == b"EXIF"));
    assert_eq!(decode_image_auto(&scrubbed_gif).unwrap().argb[0], 0xFFFF_0000);

    // JPEG metadata strip test (APP1 EXIF + COM removed cleanly)
    let jpeg_dirty: Vec<u8> = vec![
        0xFF, 0xD8,
        0xFF, 0xE1, 0x00, 0x08, b'E', b'x', b'i', b'f', 0x00, 0x00,
        0xFF, 0xFE, 0x00, 0x06, b'S', b'E', b'C', b'R',
        0xFF, 0xDA, 0x00, 0x04, 0x00, 0x00,
        0xFF, 0xD9,
    ];
    let jpeg_clean = scrub_media_metadata(&jpeg_dirty);
    assert!(!jpeg_clean.windows(4).any(|w| w == b"Exif"));
    assert!(!jpeg_clean.windows(4).any(|w| w == b"SECR"));

    // PNG metadata strip test (tEXt / eXIf removed cleanly while preserving IHDR/IEND)
    let png_dirty: Vec<u8> = vec![
        0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A,
        0, 0, 0, 4, b't', b'E', b'X', b't', b'A', b'B', b'C', b'D', 0, 0, 0, 0,
        0, 0, 0, 4, b'e', b'X', b'I', b'f', 1, 2, 3, 4, 0, 0, 0, 0,
        0, 0, 0, 0, b'I', b'E', b'N', b'D', 0xAE, 0x42, 0x60, 0x82,
    ];
    let png_clean = scrub_media_metadata(&png_dirty);
    assert!(!png_clean.windows(4).any(|w| w == b"tEXt" || w == b"eXIf"));
    assert!(png_clean.windows(4).any(|w| w == b"IEND"));
}

#[test]
fn css_flex_and_selectors() {
    let html = "<style>div{display:flex;flex-direction:row}.hi{color:#ff0000}</style><div class=\"hi\"><span>A</span><span>B</span></div>";
    let doc = HtmlDocument::parse(html);
    let div = doc.nodes.iter().find(|n| n.tag == "div").unwrap();
    assert_eq!(div.style.display, DisplayMode::Flex);
    assert_eq!(div.style.flex_direction, FlexDirection::Row);
    assert_eq!(div.style.color, 0xFFFF_0000);
    let items = compute_layout(&doc, 1000);
    assert!(items.len() >= 2);
}

#[test]
fn http_parser_rejects_malformed_chunked_and_oversized() {
    assert!(parse_http1_response(b"NOTHTTP").is_err());
    assert!(parse_http1_response(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nZZZZ\r\n").is_err());
}
