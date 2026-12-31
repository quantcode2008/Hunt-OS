use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::html_css::{DisplayMode, FlexDirection, HtmlDocument, JustifyContent, NodeKind};

/// Anti-fingerprinting fixed window size buckets matching Tor Browser letterboxing discipline.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowBucket {
    Small1000x800,
    Medium1200x900,
    Large1400x1000,
}

impl WindowBucket {
    pub fn quantize(avail_w: usize, avail_h: usize) -> Self {
        if avail_w >= 1400 && avail_h >= 1000 {
            Self::Large1400x1000
        } else if avail_w >= 1200 && avail_h >= 900 {
            Self::Medium1200x900
        } else {
            Self::Small1000x800
        }
    }

    pub const fn dimensions(self) -> (usize, usize) {
        match self {
            Self::Small1000x800 => (1000, 800),
            Self::Medium1200x900 => (1200, 900),
            Self::Large1400x1000 => (1400, 1000),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LayoutItemKind {
    RectFill,
    Text,
    Link { href: String },
    Image { src: String },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayoutItem {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub fg: u32,
    pub bg: Option<u32>,
    pub text: String,
    pub underline: bool,
    pub bold: bool,
    pub kind: LayoutItemKind,
}

pub fn compute_layout(doc: &HtmlDocument, viewport_w: i32) -> Vec<LayoutItem> {
    let mut items = Vec::new();
    let mut y = 8i32;
    let max_w = viewport_w.max(240);
    layout_node(doc, 0, 8, &mut y, max_w - 16, &mut items, None, 0);
    items
}

fn layout_node(
    doc: &HtmlDocument,
    idx: usize,
    x: i32,
    y: &mut i32,
    avail_w: i32,
    items: &mut Vec<LayoutItem>,
    list_ordinal: Option<usize>,
    depth: usize,
) {
    if idx >= doc.nodes.len() || depth > 32 {
        return;
    }
    let node = &doc.nodes[idx];
    if node.style.display == DisplayMode::None {
        return;
    }

    match node.kind {
        NodeKind::Text => {
            let line_h = if node.style.font_scale > 1 { 20 } else { 14 };
            items.push(LayoutItem {
                x,
                y: *y,
                w: avail_w.min((node.text.len() as i32) * 8 + 4),
                h: line_h,
                fg: node.style.color,
                bg: node.style.bg_color,
                text: node.text.clone(),
                underline: node.style.underline,
                bold: node.style.bold,
                kind: match &node.href {
                    Some(h) => LayoutItemKind::Link { href: h.clone() },
                    None => LayoutItemKind::Text,
                },
            });
            *y += line_h + 2;
        }
        NodeKind::Root => {
            for &ch in &node.children {
                layout_node(doc, ch, x, y, avail_w, items, None, depth + 1);
            }
        }
        NodeKind::Element => {
            if node.tag == "br" {
                *y += 12;
                return;
            }
            if node.tag == "img" {
                let src = node.src.clone().unwrap_or_default();
                items.push(LayoutItem {
                    x: x + node.style.margin,
                    y: *y + node.style.margin,
                    w: 64,
                    h: 48,
                    fg: 0xFF94_A3B8,
                    bg: Some(0xFF1E_293B),
                    text: src.clone(),
                    underline: false,
                    bold: false,
                    kind: LayoutItemKind::Image { src },
                });
                *y += 56 + node.style.margin;
                return;
            }

            let margin = node.style.margin;
            let pad = node.style.padding;
            *y += margin;
            let start_y = *y;
            let box_rect_idx = if node.style.bg_color.is_some() {
                let i = items.len();
                items.push(LayoutItem {
                    x,
                    y: start_y,
                    w: avail_w,
                    h: 16,
                    fg: node.style.color,
                    bg: node.style.bg_color,
                    text: String::new(),
                    underline: false,
                    bold: false,
                    kind: LayoutItemKind::RectFill,
                });
                Some(i)
            } else {
                None
            };

            *y += pad;
            let inner_x = x + pad;
            let inner_w = (avail_w - pad * 2).max(60);

            if node.tag == "a" {
                let label = collect_text(doc, idx);
                let href = node.href.clone().unwrap_or_default();
                items.push(LayoutItem {
                    x: inner_x,
                    y: *y,
                    w: inner_w.min((label.len() as i32) * 8 + 4),
                    h: 14,
                    fg: node.style.color,
                    bg: node.style.bg_color,
                    text: label,
                    underline: true,
                    bold: node.style.bold,
                    kind: LayoutItemKind::Link { href },
                });
                *y += 16;
            } else if node.tag == "li" {
                let prefix = match list_ordinal {
                    Some(n) => format!("{}. ", n),
                    None => String::from("* "),
                };
                let body = collect_text(doc, idx);
                items.push(LayoutItem {
                    x: inner_x,
                    y: *y,
                    w: inner_w,
                    h: 14,
                    fg: node.style.color,
                    bg: node.style.bg_color,
                    text: format!("{prefix}{body}"),
                    underline: false,
                    bold: node.style.bold,
                    kind: LayoutItemKind::Text,
                });
                *y += 16;
            } else if node.style.display == DisplayMode::Flex && node.style.flex_direction == FlexDirection::Row {
                let cnt = node.children.len().max(1) as i32;
                let total_gap = node.style.gap * (cnt - 1).max(0);
                let cell_w = ((inner_w - total_gap) / cnt).max(40);
                let mut cx = match node.style.justify_content {
                    JustifyContent::Center => inner_x + ((inner_w - (cell_w * cnt + total_gap)).max(0) / 2),
                    JustifyContent::End => inner_x + (inner_w - (cell_w * cnt + total_gap)).max(0),
                    _ => inner_x,
                };
                let row_top = *y;
                let mut max_row_bottom = row_top + 16;
                for &ch in &node.children {
                    let mut cy = row_top;
                    layout_node(doc, ch, cx, &mut cy, cell_w, items, None, depth + 1);
                    if cy > max_row_bottom {
                        max_row_bottom = cy;
                    }
                    cx += cell_w + node.style.gap;
                }
                *y = max_row_bottom;
            } else {
                let is_ol = node.tag == "ol";
                let mut ord = 1usize;
                for &ch in &node.children {
                    let pass_ord = if is_ol {
                        let cur = ord;
                        ord += 1;
                        Some(cur)
                    } else {
                        None
                    };
                    layout_node(doc, ch, inner_x, y, inner_w, items, pass_ord, depth + 1);
                }
            }

            *y += pad;
            if let Some(ri) = box_rect_idx {
                items[ri].h = (*y - start_y).max(16);
            }
            *y += margin;
        }
    }
}

fn collect_text(doc: &HtmlDocument, idx: usize) -> String {
    let mut out = String::new();
    let mut stack = alloc::vec![idx];
    let mut steps = 0usize;
    while let Some(cur) = stack.pop() {
        steps += 1;
        if steps > 128 || cur >= doc.nodes.len() {
            break;
        }
        let n = &doc.nodes[cur];
        if n.kind == NodeKind::Text {
            if !out.is_empty() {
                out.push(' ');
            }
            out.push_str(&n.text);
        } else {
            for &ch in n.children.iter().rev() {
                stack.push(ch);
            }
        }
    }
    out
}
