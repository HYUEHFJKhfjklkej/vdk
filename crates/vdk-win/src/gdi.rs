use std::collections::HashMap;

#[allow(dead_code)]
enum GdiObject {
    SolidBrush { color: u32 },
    Pen { color: u32, width: u32 },
    Font { height: i32 },
    Bitmap { width: u32, height: u32, pixels: Vec<u32> },
}

struct DeviceContext {
    hwnd: u64,
    width: u32,
    height: u32,
    selected_brush: u64,
    selected_pen: u64,
    text_color: u32,
    bg_color: u32,
    bk_mode: u32,
    move_x: i32,
    move_y: i32,
}

/// Manages GDI objects and device contexts.
pub struct GdiSubsystem {
    dcs: HashMap<u64, DeviceContext>,
    objects: HashMap<u64, GdiObject>,
    next_handle: u64,
    /// Reference to the window manager's framebuffer (shared via pointer).
    /// The window manager owns the actual framebuffer; we write into it.
    framebuffer: *mut Vec<u32>,
    fb_width: u32,
    fb_height: u32,
}

impl GdiSubsystem {
    pub fn new() -> Self {
        Self {
            dcs: HashMap::new(),
            objects: HashMap::new(),
            next_handle: 0xDC_0001,
            framebuffer: std::ptr::null_mut(),
            fb_width: 0,
            fb_height: 0,
        }
    }

    /// Link the framebuffer from the WindowManager.
    ///
    /// # Safety
    /// The caller must ensure the framebuffer pointer remains valid.
    pub unsafe fn set_framebuffer(&mut self, fb: *mut Vec<u32>, width: u32, height: u32) {
        self.framebuffer = fb;
        self.fb_width = width;
        self.fb_height = height;
    }

    fn alloc_handle(&mut self) -> u64 {
        let h = self.next_handle;
        self.next_handle += 1;
        h
    }

    pub fn get_dc(&mut self, hwnd: u64) -> u64 {
        let handle = self.alloc_handle();
        self.dcs.insert(
            handle,
            DeviceContext {
                hwnd,
                width: self.fb_width,
                height: self.fb_height,
                selected_brush: 0,
                selected_pen: 0,
                text_color: 0x00000000, // black
                bg_color: 0x00FFFFFF,   // white
                bk_mode: 2,            // OPAQUE
                move_x: 0,
                move_y: 0,
            },
        );
        handle
    }

    pub fn create_compatible_dc(&mut self) -> u64 {
        let handle = self.alloc_handle();
        self.dcs.insert(
            handle,
            DeviceContext {
                hwnd: 0,
                width: 1,
                height: 1,
                selected_brush: 0,
                selected_pen: 0,
                text_color: 0x00000000,
                bg_color: 0x00FFFFFF,
                bk_mode: 2,
                move_x: 0,
                move_y: 0,
            },
        );
        handle
    }

    pub fn delete_object(&mut self, handle: u64) {
        self.objects.remove(&handle);
        self.dcs.remove(&handle);
    }

    pub fn create_solid_brush(&mut self, color: u32) -> u64 {
        let handle = self.alloc_handle();
        self.objects.insert(handle, GdiObject::SolidBrush { color });
        handle
    }

    pub fn create_pen(&mut self, _style: u32, width: u32, color: u32) -> u64 {
        let handle = self.alloc_handle();
        self.objects.insert(handle, GdiObject::Pen { color, width });
        handle
    }

    pub fn create_font(&mut self, height: i32) -> u64 {
        let handle = self.alloc_handle();
        self.objects.insert(handle, GdiObject::Font { height });
        handle
    }

    pub fn select_object(&mut self, hdc: u64, obj: u64) -> u64 {
        if let Some(dc) = self.dcs.get_mut(&hdc) {
            if let Some(gdi_obj) = self.objects.get(&obj) {
                match gdi_obj {
                    GdiObject::SolidBrush { .. } => {
                        let old = dc.selected_brush;
                        dc.selected_brush = obj;
                        return old;
                    }
                    GdiObject::Pen { .. } => {
                        let old = dc.selected_pen;
                        dc.selected_pen = obj;
                        return old;
                    }
                    GdiObject::Font { .. } | GdiObject::Bitmap { .. } => {
                        return 0;
                    }
                }
            }
        }
        0
    }

    pub fn release_dc(&mut self, hdc: u64) {
        self.dcs.remove(&hdc);
    }

    /// Draw a rectangle outline using the selected pen.
    pub fn rectangle(&mut self, hdc: u64, left: i32, top: i32, right: i32, bottom: i32) {
        let (pen_color, brush_handle) = if let Some(dc) = self.dcs.get(&hdc) {
            let pc = self.get_pen_color(dc.selected_pen);
            (pc, dc.selected_brush)
        } else {
            return;
        };

        // Fill interior with brush
        self.fill_rect(hdc, left + 1, top + 1, right - left - 2, bottom - top - 2, brush_handle);

        // Draw outline with pen
        let pixel = colorref_to_argb(pen_color);
        self.draw_hline(left, right, top, pixel);
        self.draw_hline(left, right, bottom - 1, pixel);
        self.draw_vline(left, top, bottom, pixel);
        self.draw_vline(right - 1, top, bottom, pixel);
    }

    /// Draw a rounded rectangle.
    pub fn round_rect(
        &mut self, hdc: u64,
        left: i32, top: i32, right: i32, bottom: i32,
        _width: i32, _height: i32,
    ) {
        // Simplified: draw as regular rectangle
        self.rectangle(hdc, left, top, right, bottom);
    }

    /// Draw an ellipse.
    pub fn ellipse(&mut self, hdc: u64, left: i32, top: i32, right: i32, bottom: i32) {
        let (pen_color, brush_handle) = if let Some(dc) = self.dcs.get(&hdc) {
            (self.get_pen_color(dc.selected_pen), dc.selected_brush)
        } else {
            return;
        };

        let brush_color = if let Some(GdiObject::SolidBrush { color }) = self.objects.get(&brush_handle) {
            colorref_to_argb(*color)
        } else {
            0xFF_FF_FF_FF
        };

        let cx = (left + right) as f64 / 2.0;
        let cy = (top + bottom) as f64 / 2.0;
        let rx = (right - left) as f64 / 2.0;
        let ry = (bottom - top) as f64 / 2.0;

        let fb = unsafe {
            if self.framebuffer.is_null() { return; }
            &mut *self.framebuffer
        };
        let w = self.fb_width as i32;
        let h = self.fb_height as i32;
        let outline = colorref_to_argb(pen_color);

        for py in top..bottom {
            for px in left..right {
                if px < 0 || px >= w || py < 0 || py >= h { continue; }
                let dx = (px as f64 - cx) / rx;
                let dy = (py as f64 - cy) / ry;
                let d = dx * dx + dy * dy;
                if d <= 1.0 {
                    let color = if d > 0.85 { outline } else { brush_color };
                    fb[(py * w + px) as usize] = color;
                }
            }
        }
    }

    /// Move the current position for LineTo.
    pub fn move_to(&mut self, hdc: u64, x: i32, y: i32) -> (i32, i32) {
        if let Some(dc) = self.dcs.get_mut(&hdc) {
            let old = (dc.move_x, dc.move_y);
            dc.move_x = x;
            dc.move_y = y;
            old
        } else {
            (0, 0)
        }
    }

    /// Draw a line from current position to (x, y).
    pub fn line_to(&mut self, hdc: u64, x: i32, y: i32) {
        let (x0, y0, pen_handle) = if let Some(dc) = self.dcs.get_mut(&hdc) {
            let r = (dc.move_x, dc.move_y, dc.selected_pen);
            dc.move_x = x;
            dc.move_y = y;
            r
        } else {
            return;
        };
        let pen_color = self.get_pen_color(pen_handle);

        let pixel = colorref_to_argb(pen_color);
        self.draw_line(x0, y0, x, y, pixel);
    }

    fn get_pen_color(&self, pen_handle: u64) -> u32 {
        if let Some(GdiObject::Pen { color, .. }) = self.objects.get(&pen_handle) {
            *color
        } else {
            0x00000000 // black default
        }
    }

    fn draw_hline(&mut self, x0: i32, x1: i32, y: i32, color: u32) {
        let fb = unsafe {
            if self.framebuffer.is_null() { return; }
            &mut *self.framebuffer
        };
        let w = self.fb_width as i32;
        let h = self.fb_height as i32;
        if y < 0 || y >= h { return; }
        for x in x0.max(0)..x1.min(w) {
            fb[(y * w + x) as usize] = color;
        }
    }

    fn draw_vline(&mut self, x: i32, y0: i32, y1: i32, color: u32) {
        let fb = unsafe {
            if self.framebuffer.is_null() { return; }
            &mut *self.framebuffer
        };
        let w = self.fb_width as i32;
        let h = self.fb_height as i32;
        if x < 0 || x >= w { return; }
        for y in y0.max(0)..y1.min(h) {
            fb[(y * w + x) as usize] = color;
        }
    }

    fn draw_line(&mut self, x0: i32, y0: i32, x1: i32, y1: i32, color: u32) {
        let fb = unsafe {
            if self.framebuffer.is_null() { return; }
            &mut *self.framebuffer
        };
        let w = self.fb_width as i32;
        let h = self.fb_height as i32;

        // Bresenham's line algorithm
        let dx = (x1 - x0).abs();
        let dy = -(y1 - y0).abs();
        let sx = if x0 < x1 { 1 } else { -1 };
        let sy = if y0 < y1 { 1 } else { -1 };
        let mut err = dx + dy;
        let mut cx = x0;
        let mut cy = y0;

        loop {
            if cx >= 0 && cx < w && cy >= 0 && cy < h {
                fb[(cy * w + cx) as usize] = color;
            }
            if cx == x1 && cy == y1 { break; }
            let e2 = 2 * err;
            if e2 >= dy { err += dy; cx += sx; }
            if e2 <= dx { err += dx; cy += sy; }
        }
    }

    pub fn set_text_color(&mut self, hdc: u64, color: u32) -> u32 {
        if let Some(dc) = self.dcs.get_mut(&hdc) {
            let old = dc.text_color;
            dc.text_color = color;
            old
        } else {
            0
        }
    }

    pub fn set_bk_color(&mut self, hdc: u64, color: u32) -> u32 {
        if let Some(dc) = self.dcs.get_mut(&hdc) {
            let old = dc.bg_color;
            dc.bg_color = color;
            old
        } else {
            0
        }
    }

    pub fn set_bk_mode(&mut self, hdc: u64, mode: u32) -> u32 {
        if let Some(dc) = self.dcs.get_mut(&hdc) {
            let old = dc.bk_mode;
            dc.bk_mode = mode;
            old
        } else {
            0
        }
    }

    /// Draw text at (x, y) using a simple 8x8 bitmap font.
    pub fn text_out(&mut self, hdc: u64, x: i32, y: i32, text: &str) {
        let (text_color, _bg_color, _bk_mode) = if let Some(dc) = self.dcs.get(&hdc) {
            (dc.text_color, dc.bg_color, dc.bk_mode)
        } else {
            return;
        };

        let pixel_color = colorref_to_argb(text_color);

        let fb = unsafe {
            if self.framebuffer.is_null() {
                return;
            }
            &mut *self.framebuffer
        };

        let w = self.fb_width as i32;
        let h = self.fb_height as i32;

        let mut cx = x;
        for ch in text.chars() {
            let glyph = get_basic_glyph(ch);
            for row in 0..8 {
                for col in 0..8 {
                    if glyph[row] & (1 << (7 - col)) != 0 {
                        let px = cx + col as i32;
                        let py = y + row as i32;
                        if px >= 0 && px < w && py >= 0 && py < h {
                            fb[(py * w + px) as usize] = pixel_color;
                        }
                    }
                }
            }
            cx += 8;
        }
    }

    /// Fill a rectangle with a solid color.
    pub fn fill_rect(
        &mut self,
        _hdc: u64,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        brush_handle: u64,
    ) {
        let color = if let Some(GdiObject::SolidBrush { color }) = self.objects.get(&brush_handle)
        {
            colorref_to_argb(*color)
        } else {
            0xFF_FF_FF_FF // white fallback
        };

        let fb = unsafe {
            if self.framebuffer.is_null() {
                return;
            }
            &mut *self.framebuffer
        };

        let w = self.fb_width as i32;
        let h = self.fb_height as i32;

        for py in y..(y + height) {
            for px in x..(x + width) {
                if px >= 0 && px < w && py >= 0 && py < h {
                    fb[(py * w + px) as usize] = color;
                }
            }
        }
    }

    /// PatBlt using the DC's selected brush.
    pub fn pat_blt(&mut self, hdc: u64, x: i32, y: i32, width: i32, height: i32) {
        let brush = if let Some(dc) = self.dcs.get(&hdc) {
            dc.selected_brush
        } else {
            return;
        };
        self.fill_rect(hdc, x, y, width, height, brush);
    }

    /// BitBlt: copy pixels from source DC to destination DC.
    pub fn bit_blt(
        &mut self,
        _hdc_dest: u64,
        _x_dest: i32,
        _y_dest: i32,
        _width: i32,
        _height: i32,
        _hdc_src: u64,
        _x_src: i32,
        _y_src: i32,
    ) {
        // Simplified: no-op for now since we only have one framebuffer
        log::debug!("[GDI] BitBlt: stub (no-op)");
    }
}

/// Convert a Windows COLORREF (0x00BBGGRR) to minifb ARGB (0xAARRGGBB).
fn colorref_to_argb(colorref: u32) -> u32 {
    let r = colorref & 0xFF;
    let g = (colorref >> 8) & 0xFF;
    let b = (colorref >> 16) & 0xFF;
    0xFF_00_00_00 | (r << 16) | (g << 8) | b
}

/// Public wrapper for dialog rendering to access the glyph font.
pub fn get_basic_glyph_pub(ch: char) -> [u8; 8] {
    get_basic_glyph(ch)
}

/// Basic 8x8 bitmap font — returns an 8-row bitmask for the character.
fn get_basic_glyph(ch: char) -> [u8; 8] {
    match ch {
        // ASCII
        ' ' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        '!' => [0x18, 0x18, 0x18, 0x18, 0x18, 0x00, 0x18, 0x00],
        '"' => [0x6C, 0x6C, 0x24, 0x00, 0x00, 0x00, 0x00, 0x00],
        '#' => [0x24, 0x7E, 0x24, 0x24, 0x7E, 0x24, 0x00, 0x00],
        '(' => [0x0C, 0x18, 0x30, 0x30, 0x30, 0x18, 0x0C, 0x00],
        ')' => [0x30, 0x18, 0x0C, 0x0C, 0x0C, 0x18, 0x30, 0x00],
        '/' => [0x02, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x40, 0x00],
        '\\' => [0x40, 0x60, 0x30, 0x18, 0x0C, 0x06, 0x02, 0x00],
        '[' => [0x3C, 0x30, 0x30, 0x30, 0x30, 0x30, 0x3C, 0x00],
        ']' => [0x3C, 0x0C, 0x0C, 0x0C, 0x0C, 0x0C, 0x3C, 0x00],
        '{' => [0x0E, 0x18, 0x18, 0x70, 0x18, 0x18, 0x0E, 0x00],
        '}' => [0x70, 0x18, 0x18, 0x0E, 0x18, 0x18, 0x70, 0x00],
        '<' => [0x06, 0x0C, 0x18, 0x30, 0x18, 0x0C, 0x06, 0x00],
        '>' => [0x60, 0x30, 0x18, 0x0C, 0x18, 0x30, 0x60, 0x00],
        '|' => [0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00],
        '~' => [0x00, 0x00, 0x76, 0xDC, 0x00, 0x00, 0x00, 0x00],
        '@' => [0x3C, 0x66, 0x6E, 0x6A, 0x6E, 0x60, 0x3C, 0x00],
        '$' => [0x18, 0x3E, 0x60, 0x3C, 0x06, 0x7C, 0x18, 0x00],
        '%' => [0x62, 0x66, 0x0C, 0x18, 0x30, 0x66, 0x46, 0x00],
        '&' => [0x38, 0x6C, 0x38, 0x76, 0xDC, 0xCC, 0x76, 0x00],
        '*' => [0x00, 0x66, 0x3C, 0xFF, 0x3C, 0x66, 0x00, 0x00],
        '^' => [0x18, 0x3C, 0x66, 0x00, 0x00, 0x00, 0x00, 0x00],
        '4' => [0x0C, 0x1C, 0x2C, 0x4C, 0x7E, 0x0C, 0x0C, 0x00],
        '5' => [0x7E, 0x60, 0x7C, 0x06, 0x06, 0x66, 0x3C, 0x00],
        '6' => [0x3C, 0x66, 0x60, 0x7C, 0x66, 0x66, 0x3C, 0x00],
        '7' => [0x7E, 0x06, 0x0C, 0x18, 0x30, 0x30, 0x30, 0x00],
        '8' => [0x3C, 0x66, 0x66, 0x3C, 0x66, 0x66, 0x3C, 0x00],
        '9' => [0x3C, 0x66, 0x66, 0x3E, 0x06, 0x66, 0x3C, 0x00],
        'A' => [0x18, 0x3C, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x00],
        'B' => [0x7C, 0x66, 0x66, 0x7C, 0x66, 0x66, 0x7C, 0x00],
        'C' => [0x3C, 0x66, 0x60, 0x60, 0x60, 0x66, 0x3C, 0x00],
        'D' => [0x78, 0x6C, 0x66, 0x66, 0x66, 0x6C, 0x78, 0x00],
        'E' => [0x7E, 0x60, 0x60, 0x78, 0x60, 0x60, 0x7E, 0x00],
        'F' => [0x7E, 0x60, 0x60, 0x78, 0x60, 0x60, 0x60, 0x00],
        'G' => [0x3C, 0x66, 0x60, 0x6E, 0x66, 0x66, 0x3E, 0x00],
        'H' => [0x66, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0x00],
        'I' => [0x3C, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00],
        'J' => [0x1E, 0x0C, 0x0C, 0x0C, 0x0C, 0x6C, 0x38, 0x00],
        'K' => [0x66, 0x6C, 0x78, 0x70, 0x78, 0x6C, 0x66, 0x00],
        'L' => [0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x7E, 0x00],
        'M' => [0xC6, 0xEE, 0xFE, 0xD6, 0xC6, 0xC6, 0xC6, 0x00],
        'N' => [0x66, 0x76, 0x7E, 0x7E, 0x6E, 0x66, 0x66, 0x00],
        'O' => [0x3C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00],
        'P' => [0x7C, 0x66, 0x66, 0x7C, 0x60, 0x60, 0x60, 0x00],
        'Q' => [0x3C, 0x66, 0x66, 0x66, 0x6A, 0x6C, 0x36, 0x00],
        'R' => [0x7C, 0x66, 0x66, 0x7C, 0x78, 0x6C, 0x66, 0x00],
        'S' => [0x3C, 0x66, 0x60, 0x3C, 0x06, 0x66, 0x3C, 0x00],
        'T' => [0x7E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00],
        'U' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00],
        'V' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00],
        'W' => [0xC6, 0xC6, 0xC6, 0xD6, 0xFE, 0xEE, 0xC6, 0x00],
        'X' => [0x66, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x66, 0x00],
        'Y' => [0x66, 0x66, 0x3C, 0x18, 0x18, 0x18, 0x18, 0x00],
        'Z' => [0x7E, 0x06, 0x0C, 0x18, 0x30, 0x60, 0x7E, 0x00],
        'a' => [0x00, 0x00, 0x3C, 0x06, 0x3E, 0x66, 0x3E, 0x00],
        'b' => [0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x00],
        'c' => [0x00, 0x00, 0x3C, 0x66, 0x60, 0x66, 0x3C, 0x00],
        'd' => [0x06, 0x06, 0x3E, 0x66, 0x66, 0x66, 0x3E, 0x00],
        'e' => [0x00, 0x00, 0x3C, 0x66, 0x7E, 0x60, 0x3C, 0x00],
        'f' => [0x1C, 0x30, 0x7C, 0x30, 0x30, 0x30, 0x30, 0x00],
        'g' => [0x00, 0x00, 0x3E, 0x66, 0x66, 0x3E, 0x06, 0x3C],
        'h' => [0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x00],
        'i' => [0x18, 0x00, 0x38, 0x18, 0x18, 0x18, 0x3C, 0x00],
        'j' => [0x0C, 0x00, 0x0C, 0x0C, 0x0C, 0x0C, 0x6C, 0x38],
        'k' => [0x60, 0x60, 0x66, 0x6C, 0x78, 0x6C, 0x66, 0x00],
        'l' => [0x38, 0x18, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00],
        'm' => [0x00, 0x00, 0xEC, 0xFE, 0xD6, 0xC6, 0xC6, 0x00],
        'n' => [0x00, 0x00, 0x7C, 0x66, 0x66, 0x66, 0x66, 0x00],
        'o' => [0x00, 0x00, 0x3C, 0x66, 0x66, 0x66, 0x3C, 0x00],
        'p' => [0x00, 0x00, 0x7C, 0x66, 0x66, 0x7C, 0x60, 0x60],
        'q' => [0x00, 0x00, 0x3E, 0x66, 0x66, 0x3E, 0x06, 0x06],
        'r' => [0x00, 0x00, 0x6C, 0x76, 0x60, 0x60, 0x60, 0x00],
        's' => [0x00, 0x00, 0x3E, 0x60, 0x3C, 0x06, 0x7C, 0x00],
        't' => [0x30, 0x30, 0x7C, 0x30, 0x30, 0x30, 0x1C, 0x00],
        'u' => [0x00, 0x00, 0x66, 0x66, 0x66, 0x66, 0x3E, 0x00],
        'v' => [0x00, 0x00, 0x66, 0x66, 0x66, 0x3C, 0x18, 0x00],
        'w' => [0x00, 0x00, 0xC6, 0xC6, 0xD6, 0xFE, 0x6C, 0x00],
        'x' => [0x00, 0x00, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x00],
        'y' => [0x00, 0x00, 0x66, 0x66, 0x66, 0x3E, 0x06, 0x3C],
        'z' => [0x00, 0x00, 0x7E, 0x0C, 0x18, 0x30, 0x7E, 0x00],
        '0' => [0x3C, 0x66, 0x6E, 0x76, 0x66, 0x66, 0x3C, 0x00],
        '1' => [0x18, 0x38, 0x18, 0x18, 0x18, 0x18, 0x3C, 0x00],
        '2' => [0x3C, 0x66, 0x06, 0x1C, 0x30, 0x60, 0x7E, 0x00],
        '3' => [0x3C, 0x66, 0x06, 0x1C, 0x06, 0x66, 0x3C, 0x00],
        '.' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x00],
        ',' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x18, 0x18, 0x30],
        ';' => [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x30],
        ':' => [0x00, 0x18, 0x18, 0x00, 0x00, 0x18, 0x18, 0x00],
        '?' => [0x3C, 0x66, 0x06, 0x0C, 0x18, 0x00, 0x18, 0x00],
        '-' => [0x00, 0x00, 0x00, 0x7E, 0x00, 0x00, 0x00, 0x00],
        '+' => [0x00, 0x18, 0x18, 0x7E, 0x18, 0x18, 0x00, 0x00],
        '=' => [0x00, 0x00, 0x7E, 0x00, 0x7E, 0x00, 0x00, 0x00],
        '_' => [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x7E, 0x00],
        '\'' => [0x18, 0x18, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00],

        // ── Cyrillic uppercase (А-Я) ──
        'А' => [0x18, 0x3C, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x00],
        'Б' => [0x7E, 0x60, 0x60, 0x7C, 0x66, 0x66, 0x7C, 0x00],
        'В' => [0x7C, 0x66, 0x66, 0x7C, 0x66, 0x66, 0x7C, 0x00],
        'Г' => [0x7E, 0x60, 0x60, 0x60, 0x60, 0x60, 0x60, 0x00],
        'Д' => [0x1E, 0x36, 0x36, 0x36, 0x36, 0x36, 0x7F, 0x41],
        'Е' => [0x7E, 0x60, 0x60, 0x78, 0x60, 0x60, 0x7E, 0x00],
        'Ж' => [0xDB, 0x5A, 0x7E, 0x3C, 0x7E, 0x5A, 0xDB, 0x00],
        'З' => [0x3C, 0x66, 0x06, 0x1C, 0x06, 0x66, 0x3C, 0x00],
        'И' => [0x66, 0x66, 0x6E, 0x7E, 0x76, 0x66, 0x66, 0x00],
        'Й' => [0x3C, 0x66, 0x6E, 0x7E, 0x76, 0x66, 0x66, 0x00],
        'К' => [0x66, 0x6C, 0x78, 0x70, 0x78, 0x6C, 0x66, 0x00],
        'Л' => [0x1E, 0x36, 0x66, 0x66, 0x66, 0x66, 0x66, 0x00],
        'М' => [0xC6, 0xEE, 0xFE, 0xD6, 0xC6, 0xC6, 0xC6, 0x00],
        'Н' => [0x66, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x66, 0x00],
        'О' => [0x3C, 0x66, 0x66, 0x66, 0x66, 0x66, 0x3C, 0x00],
        'П' => [0x7E, 0x66, 0x66, 0x66, 0x66, 0x66, 0x66, 0x00],
        'Р' => [0x7C, 0x66, 0x66, 0x7C, 0x60, 0x60, 0x60, 0x00],
        'С' => [0x3C, 0x66, 0x60, 0x60, 0x60, 0x66, 0x3C, 0x00],
        'Т' => [0x7E, 0x18, 0x18, 0x18, 0x18, 0x18, 0x18, 0x00],
        'У' => [0x66, 0x66, 0x66, 0x3E, 0x06, 0x06, 0x3C, 0x00],
        'Ф' => [0x18, 0x7E, 0xDB, 0xDB, 0x7E, 0x18, 0x18, 0x00],
        'Х' => [0x66, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x66, 0x00],
        'Ц' => [0x66, 0x66, 0x66, 0x66, 0x66, 0x7F, 0x03, 0x00],
        'Ч' => [0x66, 0x66, 0x66, 0x3E, 0x06, 0x06, 0x06, 0x00],
        'Ш' => [0xDB, 0xDB, 0xDB, 0xDB, 0xDB, 0xDB, 0xFF, 0x00],
        'Щ' => [0xDB, 0xDB, 0xDB, 0xDB, 0xDB, 0xFF, 0x03, 0x00],
        'Ъ' => [0xE0, 0x60, 0x6C, 0x76, 0x66, 0x76, 0x6C, 0x00],
        'Ы' => [0xC6, 0xC6, 0xD6, 0xDE, 0xD6, 0xDE, 0xD6, 0x00],
        'Ь' => [0x60, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x7C, 0x00],
        'Э' => [0x3C, 0x66, 0x06, 0x1E, 0x06, 0x66, 0x3C, 0x00],
        'Ю' => [0xCE, 0xDB, 0xDB, 0xFB, 0xDB, 0xDB, 0xCE, 0x00],
        'Я' => [0x3E, 0x66, 0x66, 0x3E, 0x36, 0x66, 0x66, 0x00],

        // ── Cyrillic lowercase (а-я) ──
        'а' => [0x00, 0x00, 0x3C, 0x06, 0x3E, 0x66, 0x3E, 0x00],
        'б' => [0x3E, 0x60, 0x7C, 0x66, 0x66, 0x66, 0x3C, 0x00],
        'в' => [0x00, 0x00, 0x7C, 0x66, 0x7C, 0x66, 0x7C, 0x00],
        'г' => [0x00, 0x00, 0x7E, 0x60, 0x60, 0x60, 0x60, 0x00],
        'д' => [0x00, 0x00, 0x1E, 0x36, 0x36, 0x36, 0x7F, 0x41],
        'е' => [0x00, 0x00, 0x3C, 0x66, 0x7E, 0x60, 0x3C, 0x00],
        'ж' => [0x00, 0x00, 0xDB, 0x7E, 0x3C, 0x7E, 0xDB, 0x00],
        'з' => [0x00, 0x00, 0x3C, 0x06, 0x1C, 0x06, 0x3C, 0x00],
        'и' => [0x00, 0x00, 0x66, 0x6E, 0x7E, 0x76, 0x66, 0x00],
        'й' => [0x18, 0x00, 0x66, 0x6E, 0x7E, 0x76, 0x66, 0x00],
        'к' => [0x00, 0x00, 0x66, 0x6C, 0x78, 0x6C, 0x66, 0x00],
        'л' => [0x00, 0x00, 0x1E, 0x36, 0x66, 0x66, 0x66, 0x00],
        'м' => [0x00, 0x00, 0xC6, 0xEE, 0xFE, 0xD6, 0xC6, 0x00],
        'н' => [0x00, 0x00, 0x66, 0x66, 0x7E, 0x66, 0x66, 0x00],
        'о' => [0x00, 0x00, 0x3C, 0x66, 0x66, 0x66, 0x3C, 0x00],
        'п' => [0x00, 0x00, 0x7E, 0x66, 0x66, 0x66, 0x66, 0x00],
        'р' => [0x00, 0x00, 0x7C, 0x66, 0x66, 0x7C, 0x60, 0x60],
        'с' => [0x00, 0x00, 0x3C, 0x66, 0x60, 0x66, 0x3C, 0x00],
        'т' => [0x00, 0x00, 0x7E, 0x18, 0x18, 0x18, 0x18, 0x00],
        'у' => [0x00, 0x00, 0x66, 0x66, 0x3E, 0x06, 0x3C, 0x00],
        'ф' => [0x00, 0x18, 0x7E, 0xDB, 0xDB, 0x7E, 0x18, 0x00],
        'х' => [0x00, 0x00, 0x66, 0x3C, 0x18, 0x3C, 0x66, 0x00],
        'ц' => [0x00, 0x00, 0x66, 0x66, 0x66, 0x7F, 0x03, 0x00],
        'ч' => [0x00, 0x00, 0x66, 0x66, 0x3E, 0x06, 0x06, 0x00],
        'ш' => [0x00, 0x00, 0xDB, 0xDB, 0xDB, 0xDB, 0xFF, 0x00],
        'щ' => [0x00, 0x00, 0xDB, 0xDB, 0xDB, 0xFF, 0x03, 0x00],
        'ъ' => [0x00, 0x00, 0xE0, 0x6C, 0x76, 0x76, 0x6C, 0x00],
        'ы' => [0x00, 0x00, 0xC6, 0xD6, 0xDE, 0xDE, 0xD6, 0x00],
        'ь' => [0x00, 0x00, 0x60, 0x7C, 0x66, 0x66, 0x7C, 0x00],
        'э' => [0x00, 0x00, 0x3C, 0x06, 0x1E, 0x06, 0x3C, 0x00],
        'ю' => [0x00, 0x00, 0xCE, 0xDB, 0xFB, 0xDB, 0xCE, 0x00],
        'я' => [0x00, 0x00, 0x3E, 0x66, 0x3E, 0x36, 0x66, 0x00],

        // Ё / ё
        'Ё' => [0x66, 0x00, 0x7E, 0x60, 0x78, 0x60, 0x7E, 0x00],
        'ё' => [0x66, 0x00, 0x3C, 0x66, 0x7E, 0x60, 0x3C, 0x00],

        // common Unicode punctuation
        '—' | '–' => [0x00, 0x00, 0x00, 0xFF, 0x00, 0x00, 0x00, 0x00],
        '«' => [0x00, 0x24, 0x48, 0x90, 0x48, 0x24, 0x00, 0x00],
        '»' => [0x00, 0x48, 0x24, 0x12, 0x24, 0x48, 0x00, 0x00],

        _ => [0x00, 0x00, 0x00, 0x18, 0x18, 0x00, 0x00, 0x00], // small dot for unknown char
    }
}

// ===========================================================================
// OpenGL helper functions
// ===========================================================================

use vdk_cpu::Emulator;
use crate::state::WinState;
use crate::WinApiError;

/// GL extensions we advertise (OpenGL 4.5 core + common ARB/EXT).
const GL_EXTENSIONS_LIST: &[&str] = &[
    "GL_ARB_buffer_storage",
    "GL_ARB_clip_control",
    "GL_ARB_compute_shader",
    "GL_ARB_copy_buffer",
    "GL_ARB_debug_output",
    "GL_ARB_depth_buffer_float",
    "GL_ARB_depth_clamp",
    "GL_ARB_direct_state_access",
    "GL_ARB_draw_buffers",
    "GL_ARB_draw_elements_base_vertex",
    "GL_ARB_explicit_attrib_location",
    "GL_ARB_explicit_uniform_location",
    "GL_ARB_fragment_shader",
    "GL_ARB_framebuffer_object",
    "GL_ARB_framebuffer_sRGB",
    "GL_ARB_geometry_shader4",
    "GL_ARB_get_program_binary",
    "GL_ARB_gpu_shader5",
    "GL_ARB_half_float_pixel",
    "GL_ARB_half_float_vertex",
    "GL_ARB_instanced_arrays",
    "GL_ARB_invalidate_subdata",
    "GL_ARB_map_buffer_range",
    "GL_ARB_multi_draw_indirect",
    "GL_ARB_multisample",
    "GL_ARB_multitexture",
    "GL_ARB_occlusion_query",
    "GL_ARB_pixel_buffer_object",
    "GL_ARB_program_interface_query",
    "GL_ARB_sampler_objects",
    "GL_ARB_seamless_cube_map",
    "GL_ARB_separate_shader_objects",
    "GL_ARB_shader_image_load_store",
    "GL_ARB_shader_objects",
    "GL_ARB_shader_storage_buffer_object",
    "GL_ARB_shading_language_420pack",
    "GL_ARB_sync",
    "GL_ARB_texture_buffer_object",
    "GL_ARB_texture_buffer_range",
    "GL_ARB_texture_compression",
    "GL_ARB_texture_compression_rgtc",
    "GL_ARB_texture_cube_map",
    "GL_ARB_texture_env_combine",
    "GL_ARB_texture_filter_anisotropic",
    "GL_ARB_texture_float",
    "GL_ARB_texture_multisample",
    "GL_ARB_texture_non_power_of_two",
    "GL_ARB_texture_rectangle",
    "GL_ARB_texture_rg",
    "GL_ARB_texture_storage",
    "GL_ARB_timer_query",
    "GL_ARB_transform_feedback2",
    "GL_ARB_uniform_buffer_object",
    "GL_ARB_vertex_array_object",
    "GL_ARB_vertex_buffer_object",
    "GL_ARB_vertex_shader",
    "GL_EXT_framebuffer_object",
    "GL_EXT_packed_depth_stencil",
    "GL_EXT_texture_array",
    "GL_EXT_texture_compression_s3tc",
    "GL_EXT_texture_filter_anisotropic",
    "GL_EXT_texture_sRGB",
    "GL_KHR_debug",
    "GL_NV_fbo_color_attachments",
    "GL_S3_s3tc",
];

/// Allocate GL string storage in the heap (one-time setup).
/// Returns the base address of a larger block for storing GL strings + extensions.
pub fn ensure_gl_string_storage(emu: &mut Emulator, state: &mut WinState) -> u64 {
    if state.gl_string_base != 0 {
        return state.gl_string_base;
    }

    // Build the space-separated extensions string
    let ext_joined = GL_EXTENSIONS_LIST.join(" ");

    // We need: 0x400 for core strings, then per-extension strings for glGetStringi,
    // plus the joined extensions string. Allocate generously.
    let total_size: u64 = 0x400 + (ext_joined.len() as u64 + 1) + GL_EXTENSIONS_LIST.len() as u64 * 80;
    let alloc_size = (total_size + 0xFFF) & !0xFFF; // round up to 4KB

    let base = state.process_heap + state.heap_offset;
    state.heap_offset += alloc_size;
    // Zero it out
    let zeros = vec![0u8; alloc_size as usize];
    let _ = emu.mem_write(base, &zeros);

    // Write core GL strings at known offsets (0x000..0x3FF)
    let strings: &[(&str, u64)] = &[
        ("4.5.0 VDK Software\0", 0x000),            // GL_VERSION
        ("VDK Software Renderer\0", 0x080),          // GL_RENDERER
        ("VDK\0", 0x100),                            // GL_VENDOR
        ("4.50 VDK\0", 0x200),                       // GL_SHADING_LANGUAGE_VERSION
    ];
    for (s, offset) in strings {
        let _ = emu.mem_write(base + offset, s.as_bytes());
    }

    // Write space-separated GL_EXTENSIONS at offset 0x180
    // If it doesn't fit in the 0x80 slot, use the overflow area at 0x400
    let ext_bytes = format!("{}\0", ext_joined);
    if ext_bytes.len() <= 0x80 {
        let _ = emu.mem_write(base + 0x180, ext_bytes.as_bytes());
    } else {
        // Store at offset 0x400 where we have more room
        let _ = emu.mem_write(base + 0x400, ext_bytes.as_bytes());
        // Store a redirect marker — gl_get_string will use 0x400
    }

    // Write individual extension strings for glGetStringi at offset 0x400 + ext_joined.len() + 16
    let stringi_base = 0x400 + ext_bytes.len() as u64 + 16;
    let mut offset = stringi_base;
    for ext in GL_EXTENSIONS_LIST {
        let s = format!("{}\0", ext);
        let _ = emu.mem_write(base + offset, s.as_bytes());
        offset += s.len() as u64;
    }

    state.gl_string_base = base;
    base
}

/// Get the address of the nth extension string (for glGetStringi).
pub fn gl_get_stringi_address(emu: &mut Emulator, state: &mut WinState, index: u32) -> u64 {
    let base = ensure_gl_string_storage(emu, state);
    let ext_joined = GL_EXTENSIONS_LIST.join(" ");
    let ext_bytes_len = ext_joined.len() + 1; // +1 for null
    let stringi_base = 0x400 + ext_bytes_len as u64 + 16;

    // Walk through extensions to find the nth one
    let mut offset = stringi_base;
    for (i, ext) in GL_EXTENSIONS_LIST.iter().enumerate() {
        if i as u32 == index {
            return base + offset;
        }
        offset += ext.len() as u64 + 1; // +1 for null terminator
    }
    0 // out of range
}

/// Return a pointer to the WGL extensions string (stored in GL string area at offset 0x300).
pub fn ensure_wgl_extensions_string(emu: &mut Emulator, state: &mut WinState) -> u64 {
    let base = ensure_gl_string_storage(emu, state);
    // WGL extensions at offset 0x300
    let wgl_ext = "WGL_ARB_create_context WGL_ARB_create_context_profile WGL_ARB_pixel_format WGL_EXT_swap_control\0";
    let _ = emu.mem_write(base + 0x300, wgl_ext.as_bytes());
    base + 0x300
}

/// glGetString(name) — return a pointer to a static GL string.
pub fn gl_get_string(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let name = emu.read_arg(0)? as u32;
    let base = ensure_gl_string_storage(emu, state);

    let offset = match name {
        0x1F02 => 0x000, // GL_VERSION
        0x1F01 => 0x080, // GL_RENDERER
        0x1F00 => 0x100, // GL_VENDOR
        0x1F03 => 0x400, // GL_EXTENSIONS (stored at 0x400 for more room)
        0x8B8C => 0x200, // GL_SHADING_LANGUAGE_VERSION
        _ => {
            log::debug!("[GL] glGetString({:#x}) -> NULL (unknown)", name);
            emu.set_return_value(0)?;
            return Ok(());
        }
    };

    let ptr = base + offset;
    log::debug!("[GL] glGetString({:#x}) -> {:#x}", name, ptr);
    emu.set_return_value(ptr)?;
    Ok(())
}

/// glGetStringi(name, index) — return a pointer to the indexed extension string.
pub fn gl_get_stringi(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let name = emu.read_arg(0)? as u32;
    let index = emu.read_arg(1)? as u32;

    if name != 0x1F03 {
        // GL_EXTENSIONS is the only valid name for glGetStringi
        log::debug!("[GL] glGetStringi({:#x}, {}) -> NULL (unsupported name)", name, index);
        emu.set_return_value(0)?;
        return Ok(());
    }

    let ptr = gl_get_stringi_address(emu, state, index);
    log::debug!("[GL] glGetStringi(GL_EXTENSIONS, {}) -> {:#x}", index, ptr);
    emu.set_return_value(ptr)?;
    Ok(())
}

/// glGetIntegerv(pname, params) — write integer values for common GL queries.
pub fn gl_get_integerv(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let pname = emu.read_arg(0)? as u32;
    let params = emu.read_arg(1)?;

    if params == 0 {
        return Ok(());
    }

    let val: i32 = match pname {
        0x0D33 => 16384,   // GL_MAX_TEXTURE_SIZE
        0x851C => 16384,   // GL_MAX_CUBE_MAP_TEXTURE_SIZE
        0x8073 => 2048,    // GL_MAX_3D_TEXTURE_SIZE
        0x88FF => 2048,    // GL_MAX_ARRAY_TEXTURE_LAYERS
        0x0D32 => 16384,   // GL_MAX_VIEWPORT_DIMS
        0x0D3A => 32,      // GL_MAX_TEXTURE_UNITS (legacy)
        0x8872 => 32,      // GL_MAX_TEXTURE_IMAGE_UNITS
        0x8871 => 32,      // GL_MAX_VERTEX_TEXTURE_IMAGE_UNITS
        0x8824 => 8,       // GL_MAX_DRAW_BUFFERS
        0x8869 => 16,      // GL_MAX_VERTEX_ATTRIBS
        0x821A => 4,       // GL_MAJOR_VERSION
        0x821B => 5,       // GL_MINOR_VERSION
        0x8B4A => 1024,    // GL_MAX_VERTEX_UNIFORM_VECTORS
        0x8B4B => 128,     // GL_MAX_VARYING_FLOATS
        0x8B4C => 4096,    // GL_MAX_VERTEX_UNIFORM_COMPONENTS
        0x8B49 => 4096,    // GL_MAX_FRAGMENT_UNIFORM_COMPONENTS
        0x8A28 => 16,      // GL_MAX_VERTEX_UNIFORM_BLOCKS
        0x8A2A => 16,      // GL_MAX_FRAGMENT_UNIFORM_BLOCKS
        0x8A2B => 16,      // GL_MAX_COMBINED_UNIFORM_BLOCKS
        0x8A2F => 24,      // GL_MAX_UNIFORM_BUFFER_BINDINGS
        0x8A30 => 65536,   // GL_MAX_UNIFORM_BLOCK_SIZE
        0x8A34 => 256,     // GL_UNIFORM_BUFFER_OFFSET_ALIGNMENT
        0x8A2E => 36,      // GL_MAX_COMBINED_VERTEX_UNIFORM_COMPONENTS
        0x84E8 => 16384,   // GL_MAX_RENDERBUFFER_SIZE
        0x8D6B => 8,       // GL_MAX_COLOR_ATTACHMENTS
        0x825A => 16384,   // GL_MAX_FRAMEBUFFER_WIDTH
        0x825B => 16384,   // GL_MAX_FRAMEBUFFER_HEIGHT
        0x84E2 => 16,      // GL_MAX_TEXTURE_MAX_ANISOTROPY
        0x0BA2 => 0,       // GL_VIEWPORT (4 values, just first)
        0x8DFD => 0,       // GL_NUM_SHADER_BINARY_FORMATS
        0x821D => GL_EXTENSIONS_LIST.len() as i32, // GL_NUM_EXTENSIONS
        0x0CF5 => 4,       // GL_UNPACK_ALIGNMENT (default is 4)
        0x0D05 => 4,       // GL_PACK_ALIGNMENT
        0x8B4D => 32,      // GL_MAX_VARYING_VECTORS
        0x8B4E => 1024,    // GL_MAX_FRAGMENT_UNIFORM_VECTORS
        0x9122 => 8,       // GL_MAX_SAMPLES
        0x8E70 => 4096,    // GL_MAX_SUBROUTINES
        0x8E71 => 1024,    // GL_MAX_SUBROUTINE_UNIFORM_LOCATIONS
        0x90D2 => 8,       // GL_MAX_SHADER_STORAGE_BUFFER_BINDINGS
        0x90D5 => 128 * 1024 * 1024, // GL_MAX_SHADER_STORAGE_BLOCK_SIZE
        0x90D3 => 256,     // GL_SHADER_STORAGE_BUFFER_OFFSET_ALIGNMENT
        0x8CDF => 4,       // GL_MAX_GEOMETRY_OUTPUT_VERTICES
        0x8263 => 1,       // GL_NUM_PROGRAM_BINARY_FORMATS
        0x8B89 => 128,     // GL_MAX_VERTEX_OUTPUT_COMPONENTS
        0x9125 => 128,     // GL_MAX_GEOMETRY_INPUT_COMPONENTS
        0x9124 => 128,     // GL_MAX_GEOMETRY_OUTPUT_COMPONENTS
        0x8B8B => 128,     // GL_MAX_FRAGMENT_INPUT_COMPONENTS
        0x8E89 => 1048576, // GL_MAX_COMPUTE_WORK_GROUP_INVOCATIONS
        _ => {
            log::debug!("[GL] glGetIntegerv({:#x}) -> 0 (unknown)", pname);
            0
        }
    };

    emu.write_u32(params, val as u32)?;
    Ok(())
}

/// glGen* functions — write sequential IDs to the output array.
pub fn gl_gen_objects(emu: &mut Emulator, state: &mut WinState, func_name: &str) -> Result<(), WinApiError> {
    // Most glGen* take (n, *ids), but glCreateProgram takes no args and returns ID
    if func_name == "glCreateProgram" {
        let id = state.gl_next_id();
        emu.set_return_value(id)?;
        return Ok(());
    }

    let n = emu.read_arg(0)? as u32;
    let ids_ptr = emu.read_arg(1)?;
    if ids_ptr == 0 {
        emu.set_return_value(0)?;
        return Ok(());
    }

    for i in 0..n {
        let id = state.gl_next_id() as u32;
        emu.write_u32(ids_ptr + (i as u64) * 4, id)?;
    }
    emu.set_return_value(0)?;
    Ok(())
}
