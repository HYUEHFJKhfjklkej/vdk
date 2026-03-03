/// Dialog template parsing and minimal rendering for PE dialog resources.
///
/// Parses DLGTEMPLATE / DLGITEMTEMPLATE structures from the PE's .rsrc section,
/// then renders controls into the GDI framebuffer using the existing 8x8 bitmap font.

use vdk_cpu::Emulator;

// --- Data structures ---

#[derive(Debug, Clone, PartialEq)]
pub enum ControlClass {
    Button,
    Edit,
    Static,
    ListBox,
    ScrollBar,
    ComboBox,
    Custom(String),
}

#[derive(Debug, Clone)]
pub struct DialogItem {
    pub class: ControlClass,
    pub id: u16,
    pub x: i16,
    pub y: i16,
    pub width: i16,
    pub height: i16,
    pub text: String,
    pub style: u32,
}

#[derive(Debug, Clone)]
pub struct DialogTemplate {
    pub style: u32,
    pub width: i16,
    pub height: i16,
    pub title: String,
    pub items: Vec<DialogItem>,
}

/// A dialog control instance with pixel coordinates and mutable state.
#[derive(Debug, Clone)]
pub struct DialogControl {
    pub id: u16,
    pub class: ControlClass,
    pub x: i32,
    pub y: i32,
    pub width: i32,
    pub height: i32,
    pub text: String,
    pub style: u32,
    pub enabled: bool,
    pub progress_pos: u32,
    pub progress_range: (u32, u32),
    /// Fake HWND for this control (0x20000 + id)
    pub hwnd: u64,
}

// --- Emulator memory read helpers ---

/// Read a u16 from emulator memory (Emulator only has read_u32).
fn read_emu_u16(emu: &Emulator, addr: u64) -> Option<u16> {
    let bytes = emu.mem_read(addr, 2).ok()?;
    Some(u16::from_le_bytes([bytes[0], bytes[1]]))
}

// --- Resource directory parsing ---

/// RT_DIALOG resource type ID
const RT_DIALOG: u16 = 5;

/// Walk the PE's .rsrc section to find a dialog template by integer resource ID.
/// Returns the raw bytes of the dialog template data.
/// NOTE: Use `find_dialog_resource_ex` instead — it takes image_base for proper RVA resolution.
#[allow(dead_code)]
fn find_dialog_resource(
    emu: &Emulator,
    rsrc_va: u64,
    rsrc_size: u32,
    resource_id: u16,
) -> Option<Vec<u8>> {
    if rsrc_va == 0 || rsrc_size == 0 {
        return None;
    }
    // Delegate to the _ex version — we don't have image_base here, so just return None.
    let _ = (emu, resource_id);
    None
}

/// Find a dialog resource, returning its raw bytes.
/// `image_base` is the PE's load address, `rsrc_va` is the absolute address of .rsrc section.
pub fn find_dialog_resource_ex(
    emu: &Emulator,
    image_base: u64,
    rsrc_va: u64,
    rsrc_size: u32,
    resource_id: u16,
) -> Option<Vec<u8>> {
    if rsrc_va == 0 || rsrc_size == 0 {
        return None;
    }

    let base = rsrc_va;

    // Level 1: find RT_DIALOG type
    let type_dir_offset = find_entry_in_dir(emu, base, base, RT_DIALOG as u32)?;
    if type_dir_offset & 0x80000000 == 0 {
        return None; // Must be a subdirectory
    }

    // Level 2: find resource by ID
    let name_dir_va = base + (type_dir_offset & 0x7FFFFFFF) as u64;
    let lang_dir_offset = find_entry_in_dir(emu, base, name_dir_va, resource_id as u32)?;
    if lang_dir_offset & 0x80000000 == 0 {
        return None; // Must be a subdirectory
    }

    // Level 3: take first entry (any language)
    let lang_dir_va = base + (lang_dir_offset & 0x7FFFFFFF) as u64;
    let data_entry_offset = find_first_data_entry(emu, lang_dir_va)?;
    if data_entry_offset & 0x80000000 != 0 {
        return None; // Should be a data entry, not subdirectory
    }

    let entry_va = base + data_entry_offset as u64;
    let data_rva = emu.read_u32(entry_va).ok()?;
    let data_size = emu.read_u32(entry_va + 4).ok()?;

    if data_size == 0 || data_size > 0x100000 {
        return None;
    }

    let data_va = image_base + data_rva as u64;
    emu.mem_read(data_va, data_size as usize).ok()
}

/// Search a resource directory for an entry matching the given ID.
/// Returns the offset/data field from the matching entry.
fn find_entry_in_dir(
    emu: &Emulator,
    _rsrc_base: u64,
    dir_va: u64,
    target_id: u32,
) -> Option<u32> {
    let named_count = read_emu_u16(emu, dir_va + 0x0C)? as u32;
    let id_count = read_emu_u16(emu, dir_va + 0x0E)? as u32;
    let total = named_count + id_count;

    let entries_va = dir_va + 16; // entries start after 16-byte header

    for i in 0..total {
        let entry_va = entries_va + (i as u64) * 8;
        let name_or_id = emu.read_u32(entry_va).ok()?;
        let offset = emu.read_u32(entry_va + 4).ok()?;

        // Skip named entries (bit 31 set in name field = name offset)
        if name_or_id & 0x80000000 != 0 {
            continue;
        }

        if name_or_id == target_id {
            return Some(offset);
        }
    }

    // If exact ID not found, try first entry as fallback (useful for single-resource PEs)
    if total > 0 {
        let entry_va = entries_va + (named_count as u64) * 8; // skip named, take first ID entry
        let offset = emu.read_u32(entry_va + 4).ok()?;
        return Some(offset);
    }

    None
}

/// Get the first data entry from a resource directory (used for language level).
fn find_first_data_entry(emu: &Emulator, dir_va: u64) -> Option<u32> {
    let named_count = read_emu_u16(emu, dir_va + 0x0C)? as u32;
    let id_count = read_emu_u16(emu, dir_va + 0x0E)? as u32;
    let total = named_count + id_count;

    if total == 0 {
        return None;
    }

    let entries_va = dir_va + 16;
    // Take the first entry
    let offset = emu.read_u32(entries_va + 4).ok()?;
    Some(offset)
}

// --- DLGTEMPLATE parsing ---

/// Parse a DLGTEMPLATE (or DLGTEMPLATEEX) from raw bytes.
pub fn parse_dialog_template(data: &[u8]) -> Option<DialogTemplate> {
    if data.len() < 18 {
        return None;
    }

    let mut pos = 0;

    // Check for DLGTEMPLATEEX: starts with 0xFFFF, dlgVer
    let signature = read_u16(data, pos);
    let is_ex = signature == 0xFFFF;

    if is_ex {
        // DLGTEMPLATEEX
        // +0x00: dlgVer (2) = 0xFFFF
        // +0x02: signature (2) = 0x0001
        // +0x04: helpID (4)
        // +0x08: exStyle (4)
        // +0x0C: style (4)
        // +0x10: cDlgItems (2)
        // +0x12: x (2)
        // +0x14: y (2)
        // +0x16: cx (2)
        // +0x18: cy (2)
        if data.len() < 0x1A {
            return None;
        }
        let style = read_u32(data, 0x0C);
        let item_count = read_u16(data, 0x10);
        let _x = read_i16(data, 0x12);
        let _y = read_i16(data, 0x14);
        let width = read_i16(data, 0x16);
        let height = read_i16(data, 0x18);
        pos = 0x1A;

        // menu: sz_or_ord
        pos = skip_sz_or_ord(data, pos)?;
        // windowClass: sz_or_ord
        pos = skip_sz_or_ord(data, pos)?;
        // title: wide string
        let (title, new_pos) = read_wide_str(data, pos)?;
        pos = new_pos;

        // If DS_SETFONT (0x40) is set, read font info
        if style & 0x40 != 0 {
            if pos + 6 > data.len() {
                return None;
            }
            let _point_size = read_u16(data, pos);
            let _weight = read_u16(data, pos + 2);
            let _italic = data.get(pos + 4).copied().unwrap_or(0);
            let _charset = data.get(pos + 5).copied().unwrap_or(0);
            pos = pos + 6;
            // typeface: wide string
            let (_font_name, new_pos) = read_wide_str(data, pos)?;
            pos = new_pos;
        }

        // Parse items
        let mut items = Vec::new();
        for _ in 0..item_count {
            // Align to DWORD
            pos = align4(pos);
            if let Some((item, new_pos)) = parse_dlgitemtemplate_ex(data, pos) {
                items.push(item);
                pos = new_pos;
            } else {
                break;
            }
        }

        Some(DialogTemplate {
            style,
            width,
            height,
            title,
            items,
        })
    } else {
        // Standard DLGTEMPLATE
        // +0x00: style (4)
        // +0x04: dwExtendedStyle (4)
        // +0x08: cdit (2)
        // +0x0A: x (2)
        // +0x0C: y (2)
        // +0x0E: cx (2)
        // +0x10: cy (2)
        let style = read_u32(data, 0);
        let item_count = read_u16(data, 8);
        let _x = read_i16(data, 0x0A);
        let _y = read_i16(data, 0x0C);
        let width = read_i16(data, 0x0E);
        let height = read_i16(data, 0x10);
        pos = 0x12;

        // menu: sz_or_ord
        pos = skip_sz_or_ord(data, pos)?;
        // windowClass: sz_or_ord
        pos = skip_sz_or_ord(data, pos)?;
        // title: wide string
        let (title, new_pos) = read_wide_str(data, pos)?;
        pos = new_pos;

        // If DS_SETFONT (0x40) is set, read font info
        if style & 0x40 != 0 {
            if pos + 2 > data.len() {
                return None;
            }
            let _point_size = read_u16(data, pos);
            pos += 2;
            // typeface: wide string
            let (_font_name, new_pos) = read_wide_str(data, pos)?;
            pos = new_pos;
        }

        // Parse items
        let mut items = Vec::new();
        for _ in 0..item_count {
            pos = align4(pos);
            if let Some((item, new_pos)) = parse_dlgitemtemplate(data, pos) {
                items.push(item);
                pos = new_pos;
            } else {
                break;
            }
        }

        Some(DialogTemplate {
            style,
            width,
            height,
            title,
            items,
        })
    }
}

/// Parse a DLGTEMPLATEEX item.
fn parse_dlgitemtemplate_ex(data: &[u8], pos: usize) -> Option<(DialogItem, usize)> {
    // DLGITEMTEMPLATEEX:
    // +0x00: helpID (4)
    // +0x04: exStyle (4)
    // +0x08: style (4)
    // +0x0C: x (2)
    // +0x0E: y (2)
    // +0x10: cx (2)
    // +0x12: cy (2)
    // +0x14: id (4) — yes, 4 bytes in EX version
    if pos + 0x18 > data.len() {
        return None;
    }

    let style = read_u32(data, pos + 0x08);
    let x = read_i16(data, pos + 0x0C);
    let y = read_i16(data, pos + 0x0E);
    let width = read_i16(data, pos + 0x10);
    let height = read_i16(data, pos + 0x12);
    let id = read_u32(data, pos + 0x14) as u16;
    let mut cur = pos + 0x18;

    // windowClass: sz_or_ord
    let class = parse_class(data, cur)?;
    cur = skip_sz_or_ord(data, cur)?;

    // title: sz_or_ord
    let (text, new_cur) = read_sz_or_ord_text(data, cur)?;
    cur = new_cur;

    // extraCount: 2 bytes
    if cur + 2 > data.len() {
        return None;
    }
    let extra = read_u16(data, cur);
    cur += 2;
    if extra > 0 {
        cur += extra as usize;
    }

    Some((
        DialogItem {
            class,
            id,
            x,
            y,
            width,
            height,
            text,
            style,
        },
        cur,
    ))
}

/// Parse a standard DLGITEMTEMPLATE.
fn parse_dlgitemtemplate(data: &[u8], pos: usize) -> Option<(DialogItem, usize)> {
    // DLGITEMTEMPLATE:
    // +0x00: style (4)
    // +0x04: dwExtendedStyle (4)
    // +0x08: x (2)
    // +0x0A: y (2)
    // +0x0C: cx (2)
    // +0x0E: cy (2)
    // +0x10: id (2)
    if pos + 0x12 > data.len() {
        return None;
    }

    let style = read_u32(data, pos);
    let x = read_i16(data, pos + 0x08);
    let y = read_i16(data, pos + 0x0A);
    let width = read_i16(data, pos + 0x0C);
    let height = read_i16(data, pos + 0x0E);
    let id = read_u16(data, pos + 0x10);
    let mut cur = pos + 0x12;

    // windowClass: sz_or_ord
    let class = parse_class(data, cur)?;
    cur = skip_sz_or_ord(data, cur)?;

    // title: sz_or_ord
    let (text, new_cur) = read_sz_or_ord_text(data, cur)?;
    cur = new_cur;

    // extraCount: 2 bytes
    if cur + 2 > data.len() {
        return None;
    }
    let extra = read_u16(data, cur);
    cur += 2;
    if extra > 0 {
        cur += extra as usize;
    }

    Some((
        DialogItem {
            class,
            id,
            x,
            y,
            width,
            height,
            text,
            style,
        },
        cur,
    ))
}

/// Parse the window class from sz_or_ord format.
fn parse_class(data: &[u8], pos: usize) -> Option<ControlClass> {
    if pos + 2 > data.len() {
        return None;
    }
    let w = read_u16(data, pos);
    if w == 0xFFFF {
        // Ordinal class
        if pos + 4 > data.len() {
            return None;
        }
        let ordinal = read_u16(data, pos + 2);
        Some(match ordinal {
            0x0080 => ControlClass::Button,
            0x0081 => ControlClass::Edit,
            0x0082 => ControlClass::Static,
            0x0083 => ControlClass::ListBox,
            0x0084 => ControlClass::ScrollBar,
            0x0085 => ControlClass::ComboBox,
            _ => ControlClass::Custom(format!("#{}", ordinal)),
        })
    } else if w == 0 {
        Some(ControlClass::Custom("unknown".to_string()))
    } else {
        // String class name
        let (name, _) = read_wide_str(data, pos)?;
        let lower = name.to_lowercase();
        Some(match lower.as_str() {
            "button" => ControlClass::Button,
            "edit" => ControlClass::Edit,
            "static" => ControlClass::Static,
            "listbox" => ControlClass::ListBox,
            "scrollbar" => ControlClass::ScrollBar,
            "combobox" => ControlClass::ComboBox,
            "msctls_progress32" => ControlClass::Custom("msctls_progress32".to_string()),
            _ => ControlClass::Custom(name),
        })
    }
}

// --- DLU to pixel conversion ---

/// Convert dialog units to pixels.
/// Approximate: px_x = dlu * 7/4, px_y = dlu * 15/8 (for 8-point font).
pub fn dlu_to_px_x(dlu: i16) -> i32 {
    (dlu as i32 * 7) / 4
}

pub fn dlu_to_px_y(dlu: i16) -> i32 {
    (dlu as i32 * 15) / 8
}

// --- Rendering ---

/// Render all dialog controls to a framebuffer.
/// `fb` is ARGB pixels, `fb_w` x `fb_h`.
pub fn render_dialog(
    fb: &mut [u32],
    fb_w: u32,
    fb_h: u32,
    controls: &[DialogControl],
) {
    let w = fb_w as i32;
    let h = fb_h as i32;

    // Fill background with system gray (0xF0F0F0)
    let bg = 0xFF_F0_F0_F0u32;
    for pixel in fb.iter_mut() {
        *pixel = bg;
    }

    for ctrl in controls {
        match &ctrl.class {
            ControlClass::Static => {
                render_static_text(fb, w, h, ctrl);
            }
            ControlClass::Button => {
                render_button(fb, w, h, ctrl);
            }
            ControlClass::Edit => {
                render_edit(fb, w, h, ctrl);
            }
            ControlClass::Custom(name) if name == "msctls_progress32" => {
                render_progress(fb, w, h, ctrl);
            }
            _ => {
                // Unknown control — render as a labeled box
                render_static_text(fb, w, h, ctrl);
            }
        }
    }
}

fn render_static_text(fb: &mut [u32], w: i32, h: i32, ctrl: &DialogControl) {
    let text_color = 0xFF_00_00_00u32; // black
    let text = ctrl.text.replace('&', "");
    draw_text(fb, w, h, ctrl.x, ctrl.y + 1, &text, text_color);
}

fn render_button(fb: &mut [u32], w: i32, h: i32, ctrl: &DialogControl) {
    let x = ctrl.x;
    let y = ctrl.y;
    let bw = ctrl.width;
    let bh = ctrl.height;

    // BS_GROUPBOX = 0x07
    if ctrl.style & 0x0F == 0x07 {
        // Group box: draw border and label
        let border_color = 0xFF_80_80_80u32;
        draw_rect_outline(fb, w, h, x, y + 4, bw, bh - 4, border_color);
        let text = ctrl.text.replace('&', "");
        if !text.is_empty() {
            // Draw label with background to cut through the border
            let bg = 0xFF_F0_F0_F0u32;
            fill_rect_raw(fb, w, h, x + 8, y, text.len() as i32 * 8 + 4, 10, bg);
            draw_text(fb, w, h, x + 10, y + 1, &text, 0xFF_00_00_00);
        }
        return;
    }

    let face_color = if ctrl.enabled { 0xFF_E0_E0_E0u32 } else { 0xFF_D0_D0_D0u32 };
    let highlight = 0xFF_FF_FF_FFu32;
    let shadow = 0xFF_80_80_80u32;
    let dark_shadow = 0xFF_40_40_40u32;

    // Fill face
    fill_rect_raw(fb, w, h, x, y, bw, bh, face_color);

    // 3D border: top-left highlight, bottom-right shadow
    draw_hline(fb, w, h, x, y, bw, highlight);
    draw_vline(fb, w, h, x, y, bh, highlight);
    draw_hline(fb, w, h, x, y + bh - 1, bw, dark_shadow);
    draw_vline(fb, w, h, x + bw - 1, y, bh, dark_shadow);
    draw_hline(fb, w, h, x + 1, y + bh - 2, bw - 2, shadow);
    draw_vline(fb, w, h, x + bw - 2, y + 1, bh - 2, shadow);

    // Center text
    let text = ctrl.text.replace('&', "");
    let text_w = text.len() as i32 * 8;
    let tx = x + (bw - text_w) / 2;
    let ty = y + (bh - 8) / 2;
    let text_color = if ctrl.enabled { 0xFF_00_00_00u32 } else { 0xFF_80_80_80u32 };
    draw_text(fb, w, h, tx, ty, &text, text_color);
}

fn render_edit(fb: &mut [u32], w: i32, h: i32, ctrl: &DialogControl) {
    let x = ctrl.x;
    let y = ctrl.y;
    let ew = ctrl.width;
    let eh = ctrl.height;

    // Sunken white box
    let shadow = 0xFF_80_80_80u32;
    let dark_shadow = 0xFF_40_40_40u32;
    let highlight = 0xFF_FF_FF_FFu32;
    let white = 0xFF_FF_FF_FFu32;

    fill_rect_raw(fb, w, h, x + 2, y + 2, ew - 4, eh - 4, white);

    // Sunken border: top-left dark, bottom-right light
    draw_hline(fb, w, h, x, y, ew, dark_shadow);
    draw_vline(fb, w, h, x, y, eh, dark_shadow);
    draw_hline(fb, w, h, x + 1, y + 1, ew - 2, shadow);
    draw_vline(fb, w, h, x + 1, y + 1, eh - 2, shadow);
    draw_hline(fb, w, h, x, y + eh - 1, ew, highlight);
    draw_vline(fb, w, h, x + ew - 1, y, eh, highlight);

    // Draw text inside
    let text = &ctrl.text;
    if !text.is_empty() {
        draw_text(fb, w, h, x + 3, y + (eh - 8) / 2, text, 0xFF_00_00_00);
    }
}

fn render_progress(fb: &mut [u32], w: i32, h: i32, ctrl: &DialogControl) {
    let x = ctrl.x;
    let y = ctrl.y;
    let pw = ctrl.width;
    let ph = ctrl.height;

    // Sunken border
    let shadow = 0xFF_80_80_80u32;
    let highlight = 0xFF_FF_FF_FFu32;
    fill_rect_raw(fb, w, h, x + 2, y + 2, pw - 4, ph - 4, 0xFF_FF_FF_FF);
    draw_hline(fb, w, h, x, y, pw, shadow);
    draw_vline(fb, w, h, x, y, ph, shadow);
    draw_hline(fb, w, h, x, y + ph - 1, pw, highlight);
    draw_vline(fb, w, h, x + pw - 1, y, ph, highlight);

    // Green fill proportional to position
    let range = ctrl.progress_range.1.saturating_sub(ctrl.progress_range.0);
    if range > 0 && ctrl.progress_pos > 0 {
        let fill_w = ((pw - 4) as u64 * ctrl.progress_pos as u64 / range as u64) as i32;
        if fill_w > 0 {
            fill_rect_raw(fb, w, h, x + 2, y + 2, fill_w, ph - 4, 0xFF_06_B0_25);
        }
    }
}

// --- Low-level drawing helpers ---

fn fill_rect_raw(fb: &mut [u32], w: i32, h: i32, x: i32, y: i32, rw: i32, rh: i32, color: u32) {
    for py in y..(y + rh) {
        for px in x..(x + rw) {
            if px >= 0 && px < w && py >= 0 && py < h {
                fb[(py * w + px) as usize] = color;
            }
        }
    }
}

fn draw_hline(fb: &mut [u32], w: i32, h: i32, x: i32, y: i32, len: i32, color: u32) {
    if y < 0 || y >= h {
        return;
    }
    for px in x..(x + len) {
        if px >= 0 && px < w {
            fb[(y * w + px) as usize] = color;
        }
    }
}

fn draw_vline(fb: &mut [u32], w: i32, h: i32, x: i32, y: i32, len: i32, color: u32) {
    if x < 0 || x >= w {
        return;
    }
    for py in y..(y + len) {
        if py >= 0 && py < h {
            fb[(py * w + x) as usize] = color;
        }
    }
}

fn draw_rect_outline(
    fb: &mut [u32],
    w: i32,
    h: i32,
    x: i32,
    y: i32,
    rw: i32,
    rh: i32,
    color: u32,
) {
    draw_hline(fb, w, h, x, y, rw, color);
    draw_hline(fb, w, h, x, y + rh - 1, rw, color);
    draw_vline(fb, w, h, x, y, rh, color);
    draw_vline(fb, w, h, x + rw - 1, y, rh, color);
}

fn draw_text(fb: &mut [u32], w: i32, h: i32, x: i32, y: i32, text: &str, color: u32) {
    let mut cx = x;
    for ch in text.chars() {
        let glyph = crate::gdi::get_basic_glyph_pub(ch);
        for row in 0..8 {
            for col in 0..8 {
                if glyph[row] & (1 << (7 - col)) != 0 {
                    let px = cx + col as i32;
                    let py = y + row as i32;
                    if px >= 0 && px < w && py >= 0 && py < h {
                        fb[(py * w + px) as usize] = color;
                    }
                }
            }
        }
        cx += 8;
    }
}

// --- Binary reading helpers ---

fn read_u16(data: &[u8], pos: usize) -> u16 {
    if pos + 2 > data.len() {
        return 0;
    }
    u16::from_le_bytes([data[pos], data[pos + 1]])
}

fn read_i16(data: &[u8], pos: usize) -> i16 {
    read_u16(data, pos) as i16
}

fn read_u32(data: &[u8], pos: usize) -> u32 {
    if pos + 4 > data.len() {
        return 0;
    }
    u32::from_le_bytes([data[pos], data[pos + 1], data[pos + 2], data[pos + 3]])
}

/// Skip a sz_or_ord field (used for menu, class, title in DLGTEMPLATE).
/// Format: if first WORD is 0x0000 → empty, if 0xFFFF → ordinal (skip 4 bytes),
/// otherwise a null-terminated wide string.
fn skip_sz_or_ord(data: &[u8], pos: usize) -> Option<usize> {
    if pos + 2 > data.len() {
        return None;
    }
    let w = read_u16(data, pos);
    if w == 0x0000 {
        Some(pos + 2)
    } else if w == 0xFFFF {
        Some(pos + 4)
    } else {
        // Wide string — scan for null terminator
        let mut p = pos;
        loop {
            if p + 2 > data.len() {
                return None;
            }
            let ch = read_u16(data, p);
            p += 2;
            if ch == 0 {
                return Some(p);
            }
        }
    }
}

/// Read a sz_or_ord field as text. If ordinal, returns the ordinal as string.
fn read_sz_or_ord_text(data: &[u8], pos: usize) -> Option<(String, usize)> {
    if pos + 2 > data.len() {
        return None;
    }
    let w = read_u16(data, pos);
    if w == 0x0000 {
        Some((String::new(), pos + 2))
    } else if w == 0xFFFF {
        let ord = read_u16(data, pos + 2);
        Some((format!("#{}", ord), pos + 4))
    } else {
        read_wide_str(data, pos)
    }
}

/// Read a null-terminated wide string from byte data.
fn read_wide_str(data: &[u8], pos: usize) -> Option<(String, usize)> {
    let mut chars = Vec::new();
    let mut p = pos;
    loop {
        if p + 2 > data.len() {
            return None;
        }
        let ch = read_u16(data, p);
        p += 2;
        if ch == 0 {
            break;
        }
        chars.push(ch);
    }
    Some((String::from_utf16_lossy(&chars), p))
}

fn align4(pos: usize) -> usize {
    (pos + 3) & !3
}
