#![no_main]
use hunt_browser::html_css::{parse_css_stylesheet, HtmlDocument};
use hunt_browser::http::{parse_http1_response, parse_url, CookieJar};
use hunt_browser::image::{decode_image_auto, scrub_media_metadata};
use hunt_browser::layout::compute_layout;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // 1. Fuzz HTML5 subset parser + inline/stylesheet CSS cascade + flex/block layout engine
    let text = String::from_utf8_lossy(data);
    let doc = HtmlDocument::parse(&text);
    let width = ((data.first().copied().unwrap_or(100) as i32) * 8).max(240);
    let _layout = compute_layout(&doc, width);

    let mut rules = Vec::new();
    parse_css_stylesheet(&text, &mut rules);

    // 2. Fuzz HTTP/1.1 response parser, chunked decoder, URL parser & session cookie ingestion
    let _ = parse_http1_response(data);
    let _ = parse_url(&text);
    let mut jar = CookieJar::new();
    jar.ingest_set_cookie("fuzz.example", &text);

    // 3. Fuzz PNG/GIF/JPEG decoders & metadata scrubber
    let _ = decode_image_auto(data);
    let scrubbed = scrub_media_metadata(data);
    let _ = decode_image_auto(&scrubbed);
});
