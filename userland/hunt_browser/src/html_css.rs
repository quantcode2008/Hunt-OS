use alloc::string::String;
use alloc::vec::Vec;

pub const MAX_HTML_BYTES: usize = 262_144;
pub const MAX_NODES: usize = 512;
pub const MAX_DEPTH: usize = 32;
pub const MAX_ATTRS: usize = 16;
pub const MAX_CSS_RULES: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayMode {
    Block,
    Inline,
    Flex,
    None,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FlexDirection {
    Row,
    Column,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JustifyContent {
    Start,
    Center,
    End,
    SpaceBetween,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ComputedStyle {
    pub display: DisplayMode,
    pub flex_direction: FlexDirection,
    pub justify_content: JustifyContent,
    pub gap: i32,
    pub color: u32,
    pub bg_color: Option<u32>,
    pub margin: i32,
    pub padding: i32,
    pub bold: bool,
    pub underline: bool,
    pub font_scale: u8,
}

impl ComputedStyle {
    pub const fn default_block() -> Self {
        Self {
            display: DisplayMode::Block,
            flex_direction: FlexDirection::Row,
            justify_content: JustifyContent::Start,
            gap: 6,
            color: 0xFFE2_E8F0,
            bg_color: None,
            margin: 0,
            padding: 0,
            bold: false,
            underline: false,
            font_scale: 1,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CssDecl {
    pub prop: String,
    pub val: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CssRule {
    pub selector: String,
    pub decls: Vec<CssDecl>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeKind {
    Root,
    Element,
    Text,
}

#[derive(Debug, Clone)]
pub struct DomNode {
    pub kind: NodeKind,
    pub tag: String,
    pub text: String,
    pub id_attr: String,
    pub classes: Vec<String>,
    pub href: Option<String>,
    pub src: Option<String>,
    pub inline_style: String,
    pub children: Vec<usize>,
    pub style: ComputedStyle,
}

#[derive(Debug, Clone)]
pub struct HtmlDocument {
    pub title: String,
    pub nodes: Vec<DomNode>,
    pub rules: Vec<CssRule>,
    pub blocked_script_count: usize,
}

impl HtmlDocument {
    pub fn empty() -> Self {
        Self {
            title: String::from("Hunt Tor Browser"),
            nodes: alloc::vec![DomNode {
                kind: NodeKind::Root,
                tag: String::from("root"),
                text: String::new(),
                id_attr: String::new(),
                classes: Vec::new(),
                href: None,
                src: None,
                inline_style: String::new(),
                children: Vec::new(),
                style: ComputedStyle::default_block(),
            }],
            rules: Vec::new(),
            blocked_script_count: 0,
        }
    }

    pub fn parse(html: &str) -> Self {
        let clamped = if html.len() > MAX_HTML_BYTES {
            &html[..MAX_HTML_BYTES]
        } else {
            html
        };
        let bytes = clamped.as_bytes();
        let mut doc = Self::empty();
        let mut stack: Vec<usize> = alloc::vec![0];
        let mut pos = 0usize;
        let mut in_title = false;
        let mut in_style = false;
        let mut skip_tag: Option<&'static str> = None;

        while pos < bytes.len() && doc.nodes.len() < MAX_NODES {
            if let Some(skip) = skip_tag {
                // Consume content inside forbidden active tags (<script>, <iframe>, <object>, <embed>) without executing
                if bytes[pos] == b'<' && pos + 2 < bytes.len() && bytes[pos + 1] == b'/' {
                    if let Some(gt_rel) = clamped[pos + 2..].find('>') {
                        let cname = clamped[pos + 2..pos + 2 + gt_rel].trim().to_ascii_lowercase();
                        if cname == skip {
                            pos += 2 + gt_rel + 1;
                            skip_tag = None;
                            continue;
                        }
                    }
                }
                pos += 1;
                continue;
            }

            if bytes[pos] == b'<' {
                // HTML comment <!-- ... -->
                if clamped[pos..].starts_with("<!--") {
                    if let Some(end_c) = clamped[pos + 4..].find("-->") {
                        pos += 4 + end_c + 3;
                        continue;
                    } else {
                        break;
                    }
                }
                let Some(gt_rel) = clamped[pos + 1..].find('>') else {
                    break;
                };
                let inside = clamped[pos + 1..pos + 1 + gt_rel].trim();
                pos += 1 + gt_rel + 1;

                if inside.is_empty() || inside.starts_with('!') || inside.starts_with('?') {
                    continue;
                }

                if let Some(closing) = inside.strip_prefix('/') {
                    let cname = closing.trim().to_ascii_lowercase();
                    if cname == "title" {
                        in_title = false;
                    } else if cname == "style" {
                        in_style = false;
                    }
                    // Pop matching ancestor cleanly
                    for back in (1..stack.len()).rev() {
                        if doc.nodes[stack[back]].tag == cname {
                            stack.truncate(back);
                            break;
                        }
                    }
                    continue;
                }

                let self_closing = inside.ends_with('/');
                let tag_body = if self_closing {
                    inside[..inside.len() - 1].trim()
                } else {
                    inside
                };

                let (raw_name, attr_str) = match tag_body.find(|c: char| c.is_ascii_whitespace()) {
                    Some(sp) => (&tag_body[..sp], tag_body[sp..].trim()),
                    None => (tag_body, ""),
                };
                let tag = raw_name.to_ascii_lowercase();

                // Security policy: NEVER execute or retain <script>/<iframe>/<object>/<embed>
                if matches!(tag.as_str(), "script" | "iframe" | "object" | "embed") {
                    doc.blocked_script_count += 1;
                    if !self_closing {
                        skip_tag = Some(match tag.as_str() {
                            "script" => "script",
                            "iframe" => "iframe",
                            "object" => "object",
                            _ => "embed",
                        });
                    }
                    continue;
                }

                if tag == "title" {
                    in_title = true;
                    continue;
                }
                if tag == "style" {
                    in_style = true;
                    continue;
                }

                if stack.len() >= MAX_DEPTH {
                    continue;
                }

                let mut node = DomNode {
                    kind: NodeKind::Element,
                    tag: tag.clone(),
                    text: String::new(),
                    id_attr: String::new(),
                    classes: Vec::new(),
                    href: None,
                    src: None,
                    inline_style: String::new(),
                    children: Vec::new(),
                    style: default_style_for_tag(&tag),
                };

                for (k, v) in parse_attrs(attr_str).into_iter().take(MAX_ATTRS) {
                    if k.starts_with("on") {
                        // Strip inline JS event handlers (`onclick`, `onload`, etc.)
                        doc.blocked_script_count += 1;
                        continue;
                    }
                    match k.as_str() {
                        "id" => node.id_attr = v,
                        "class" => {
                            for cls in v.split_ascii_whitespace().take(8) {
                                node.classes.push(String::from(cls));
                            }
                        }
                        "style" => node.inline_style = v,
                        "href" => {
                            let low = v.trim().to_ascii_lowercase();
                            if low.starts_with("javascript:") || low.starts_with("vbscript:") {
                                doc.blocked_script_count += 1;
                            } else {
                                node.href = Some(v);
                            }
                        }
                        "src" => node.src = Some(v),
                        _ => {}
                    }
                }

                let new_idx = doc.nodes.len();
                let parent_idx = *stack.last().unwrap_or(&0);
                doc.nodes.push(node);
                doc.nodes[parent_idx].children.push(new_idx);

                let void_elem = self_closing || matches!(tag.as_str(), "br" | "hr" | "img" | "meta" | "link" | "input");
                if !void_elem {
                    stack.push(new_idx);
                }
            } else {
                let next_lt = clamped[pos..].find('<').map(|d| pos + d).unwrap_or(bytes.len());
                let raw_txt = &clamped[pos..next_lt];
                pos = next_lt;

                if in_style {
                    parse_css_stylesheet(raw_txt, &mut doc.rules);
                    continue;
                }
                if in_title {
                    let t = decode_entities(raw_txt.trim());
                    if !t.is_empty() {
                        doc.title = t;
                    }
                    continue;
                }

                let decoded = decode_entities(raw_txt);
                let normalized = collapse_ws(&decoded);
                if normalized.is_empty() {
                    continue;
                }
                let parent_idx = *stack.last().unwrap_or(&0);
                let new_idx = doc.nodes.len();
                doc.nodes.push(DomNode {
                    kind: NodeKind::Text,
                    tag: String::new(),
                    text: normalized,
                    id_attr: String::new(),
                    classes: Vec::new(),
                    href: None,
                    src: None,
                    inline_style: String::new(),
                    children: Vec::new(),
                    style: doc.nodes[parent_idx].style,
                });
                doc.nodes[parent_idx].children.push(new_idx);
            }
        }

        // Apply CSS cascade + inheritance
        apply_styles(&mut doc, 0, ComputedStyle::default_block());
        doc
    }
}

fn default_style_for_tag(tag: &str) -> ComputedStyle {
    let mut s = ComputedStyle::default_block();
    match tag {
        "span" | "a" | "code" | "b" | "strong" | "em" => s.display = DisplayMode::Inline,
        "h1" => {
            s.bold = true;
            s.font_scale = 2;
            s.margin = 6;
        }
        "h2" | "h3" => {
            s.bold = true;
            s.margin = 4;
        }
        "p" | "pre" => s.margin = 4,
        "ul" | "ol" => {
            s.padding = 12;
            s.margin = 4;
        }
        "head" | "style" | "meta" => s.display = DisplayMode::None,
        _ => {}
    }
    if tag == "a" {
        s.color = 0xFF60_A5FA;
        s.underline = true;
    }
    if tag == "b" || tag == "strong" {
        s.bold = true;
    }
    s
}

fn parse_attrs(mut s: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    while !s.is_empty() && out.len() < MAX_ATTRS {
        s = s.trim_start();
        if s.is_empty() {
            break;
        }
        let eq_or_ws = s.find(|c: char| c == '=' || c.is_ascii_whitespace());
        let (k, after_k) = match eq_or_ws {
            Some(idx) => (&s[..idx], s[idx..].trim_start()),
            None => (s, ""),
        };
        let key = k.to_ascii_lowercase();
        if let Some(rest) = after_k.strip_prefix('=') {
            let rest = rest.trim_start();
            let (val, rem) = if let Some(q) = rest.strip_prefix('"') {
                match q.find('"') {
                    Some(endq) => (&q[..endq], &q[endq + 1..]),
                    None => (q, ""),
                }
            } else if let Some(q) = rest.strip_prefix('\'') {
                match q.find('\'') {
                    Some(endq) => (&q[..endq], &q[endq + 1..]),
                    None => (q, ""),
                }
            } else {
                match rest.find(|c: char| c.is_ascii_whitespace()) {
                    Some(sp) => (&rest[..sp], &rest[sp..]),
                    None => (rest, ""),
                }
            };
            if !key.is_empty() {
                out.push((key, decode_entities(val)));
            }
            s = rem;
        } else {
            if !key.is_empty() {
                out.push((key, String::new()));
            }
            s = after_k;
        }
    }
    out
}

pub fn decode_entities(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.find(';') {
            if semi <= 12 {
                let ent = &after[..semi];
                let ch_opt = match ent {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some(' '),
                    _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                        u32::from_str_radix(&ent[2..], 16).ok().and_then(char::from_u32)
                    }
                    _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                    _ => None,
                };
                if let Some(ch) = ch_opt {
                    out.push(ch);
                    rest = &after[semi + 1..];
                    continue;
                }
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

fn collapse_ws(s: &str) -> String {
    let mut out = String::new();
    let mut prev_ws = false;
    for ch in s.chars() {
        if ch.is_ascii_whitespace() {
            if !prev_ws && !out.is_empty() {
                out.push(' ');
                prev_ws = true;
            }
        } else {
            out.push(ch);
            prev_ws = false;
        }
    }
    if out.ends_with(' ') {
        out.pop();
    }
    out
}

pub fn parse_css_stylesheet(css: &str, out_rules: &mut Vec<CssRule>) {
    let mut rest = css;
    while let Some(open_b) = rest.find('{') {
        if out_rules.len() >= MAX_CSS_RULES {
            break;
        }
        let sel_raw = rest[..open_b].trim();
        let after = &rest[open_b + 1..];
        let Some(close_b) = after.find('}') else {
            break;
        };
        let decl_raw = &after[..close_b];
        rest = &after[close_b + 1..];
        let decls = parse_css_decls(decl_raw);
        if decls.is_empty() {
            continue;
        }
        for sel in sel_raw.split(',') {
            let s = sel.trim().to_ascii_lowercase();
            if !s.is_empty() && out_rules.len() < MAX_CSS_RULES {
                out_rules.push(CssRule {
                    selector: s,
                    decls: decls.clone(),
                });
            }
        }
    }
}

pub fn parse_css_decls(raw: &str) -> Vec<CssDecl> {
    let mut out = Vec::new();
    for item in raw.split(';').take(32) {
        let Some(colon) = item.find(':') else {
            continue;
        };
        let prop = item[..colon].trim().to_ascii_lowercase();
        let val = item[colon + 1..].trim().to_ascii_lowercase();
        if !prop.is_empty() && !val.is_empty() {
            out.push(CssDecl { prop, val });
        }
    }
    out
}

fn selector_matches(node: &DomNode, sel: &str) -> bool {
    if let Some(id_s) = sel.strip_prefix('#') {
        !node.id_attr.is_empty() && node.id_attr.eq_ignore_ascii_case(id_s)
    } else if let Some(cls_s) = sel.strip_prefix('.') {
        node.classes.iter().any(|c| c.eq_ignore_ascii_case(cls_s))
    } else {
        node.tag == sel
    }
}

pub fn parse_css_color(v: &str) -> Option<u32> {
    let s = v.trim();
    if let Some(hex) = s.strip_prefix('#') {
        if hex.len() == 6 {
            let rgb = u32::from_str_radix(hex, 16).ok()?;
            return Some(0xFF00_0000 | rgb);
        } else if hex.len() == 3 {
            let bs = hex.as_bytes();
            let r = u32::from_str_radix(core::str::from_utf8(&[bs[0], bs[0]]).ok()?, 16).ok()?;
            let g = u32::from_str_radix(core::str::from_utf8(&[bs[1], bs[1]]).ok()?, 16).ok()?;
            let b = u32::from_str_radix(core::str::from_utf8(&[bs[2], bs[2]]).ok()?, 16).ok()?;
            return Some(0xFF00_0000 | (r << 16) | (g << 8) | b);
        }
    }
    if let Some(inner) = s.strip_prefix("rgb(").and_then(|r| r.strip_suffix(')')) {
        let mut nums = inner.split(',').filter_map(|p| p.trim().parse::<u8>().ok());
        let r = nums.next()? as u32;
        let g = nums.next()? as u32;
        let b = nums.next()? as u32;
        return Some(0xFF00_0000 | (r << 16) | (g << 8) | b);
    }
    match s {
        "black" => Some(0xFF00_0000),
        "white" => Some(0xFFFF_FFFF),
        "red" => Some(0xFFE1_1D48),
        "green" => Some(0xFF22_C55E),
        "blue" => Some(0xFF3B_82F6),
        "yellow" => Some(0xFFEA_B308),
        "purple" => Some(0xFFA8_55F7),
        "gray" | "grey" => Some(0xFF71_717A),
        "crimson" => Some(0xFFC5_191B),
        _ => None,
    }
}

fn parse_px(v: &str) -> Option<i32> {
    let trimmed = v.trim().strip_suffix("px").unwrap_or(v.trim());
    trimmed.parse::<i32>().ok().map(|n| n.clamp(0, 256))
}

fn apply_decl(st: &mut ComputedStyle, d: &CssDecl) {
    match d.prop.as_str() {
        "display" => match d.val.as_str() {
            "block" => st.display = DisplayMode::Block,
            "inline" => st.display = DisplayMode::Inline,
            "flex" => st.display = DisplayMode::Flex,
            "none" => st.display = DisplayMode::None,
            _ => {}
        },
        "flex-direction" => match d.val.as_str() {
            "row" => st.flex_direction = FlexDirection::Row,
            "column" => st.flex_direction = FlexDirection::Column,
            _ => {}
        },
        "justify-content" => match d.val.as_str() {
            "center" => st.justify_content = JustifyContent::Center,
            "flex-end" | "end" => st.justify_content = JustifyContent::End,
            "space-between" => st.justify_content = JustifyContent::SpaceBetween,
            _ => st.justify_content = JustifyContent::Start,
        },
        "gap" => {
            if let Some(px) = parse_px(&d.val) {
                st.gap = px;
            }
        }
        "color" => {
            if let Some(c) = parse_css_color(&d.val) {
                st.color = c;
            }
        }
        "background" | "background-color" => {
            if let Some(c) = parse_css_color(&d.val) {
                st.bg_color = Some(c);
            }
        }
        "margin" => {
            if let Some(px) = parse_px(&d.val) {
                st.margin = px;
            }
        }
        "padding" => {
            if let Some(px) = parse_px(&d.val) {
                st.padding = px;
            }
        }
        "font-weight" => st.bold = d.val == "bold" || d.val == "700",
        "text-decoration" => st.underline = d.val.contains("underline"),
        _ => {}
    }
}

fn apply_styles(doc: &mut HtmlDocument, idx: usize, inherited: ComputedStyle) {
    if idx >= doc.nodes.len() {
        return;
    }
    let mut st = if doc.nodes[idx].kind == NodeKind::Element {
        let mut s = default_style_for_tag(&doc.nodes[idx].tag);
        s.color = inherited.color;
        if doc.nodes[idx].tag == "a" {
            s.color = 0xFF60_A5FA;
        }
        s.bold |= inherited.bold;
        s.underline |= inherited.underline;
        s
    } else {
        inherited
    };

    for rule in &doc.rules {
        if doc.nodes[idx].kind == NodeKind::Element && selector_matches(&doc.nodes[idx], &rule.selector) {
            for d in &rule.decls {
                apply_decl(&mut st, d);
            }
        }
    }
    if !doc.nodes[idx].inline_style.is_empty() {
        for d in parse_css_decls(&doc.nodes[idx].inline_style) {
            apply_decl(&mut st, &d);
        }
    }

    doc.nodes[idx].style = st;
    let children = doc.nodes[idx].children.clone();
    for ch in children {
        apply_styles(doc, ch, st);
    }
}
