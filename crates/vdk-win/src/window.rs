use std::collections::HashMap;
use crate::dialog::{DialogControl, ControlClass};

/// A Windows message.
#[derive(Debug, Clone)]
pub struct Msg {
    pub hwnd: u64,
    pub message: u32,
    pub wparam: u64,
    pub lparam: u64,
}

/// Data for a registered window class.
struct WndClassData {
    wndproc: u64,
}

#[allow(dead_code)]
struct WindowData {
    hwnd: u64,
    class_name: String,
    title: String,
    x: i32,
    y: i32,
    width: u32,
    height: u32,
    style: u32,
    wndproc: u64,
    visible: bool,
    /// Per-window extra data indexed by offset (for SetWindowLongPtrW/GetWindowLongPtrW).
    /// GWLP_USERDATA (-21) and cbWndExtra offsets (0, 8, ...) are stored here.
    extra_data: HashMap<i32, u64>,
    /// Dialog controls (populated by CreateDialogParamW).
    controls: Vec<DialogControl>,
}

/// Manages the windowing subsystem backed by minifb.
pub struct WindowManager {
    classes: HashMap<String, WndClassData>,
    windows: HashMap<u64, WindowData>,
    next_hwnd: u64,
    /// Queue of messages to deliver.
    message_queue: Vec<Msg>,
    /// Whether we have posted WM_QUIT.
    quit_posted: bool,
    quit_code: i32,
    /// The minifb window (one window for now).
    minifb_window: Option<minifb::Window>,
    /// Framebuffer pixels (ARGB, minifb format: 0xAARRGGBB).
    pub framebuffer: Vec<u32>,
    pub fb_width: u32,
    pub fb_height: u32,
    /// Last known mouse position to avoid spamming WM_MOUSEMOVE.
    last_mouse_pos: Option<(i32, i32)>,
    /// Track left button state to generate DOWN/UP correctly.
    last_lbutton_down: bool,
}

#[allow(dead_code)]
const WM_CREATE: u32 = 0x0001;
const WM_DESTROY: u32 = 0x0002;
const WM_PAINT: u32 = 0x000F;
#[allow(dead_code)]
const WM_QUIT: u32 = 0x0012;
const WM_KEYDOWN: u32 = 0x0100;
const WM_KEYUP: u32 = 0x0101;
const WM_MOUSEMOVE: u32 = 0x0200;
const WM_LBUTTONDOWN: u32 = 0x0201;
#[allow(dead_code)]
const WM_LBUTTONUP: u32 = 0x0202;

impl WindowManager {
    pub fn new() -> Self {
        Self {
            classes: HashMap::new(),
            windows: HashMap::new(),
            next_hwnd: 0x0001_0000,
            message_queue: Vec::new(),
            quit_posted: false,
            quit_code: 0,
            minifb_window: None,
            framebuffer: Vec::new(),
            fb_width: 0,
            fb_height: 0,
            last_mouse_pos: None,
            last_lbutton_down: false,
        }
    }

    pub fn register_class(&mut self, name: &str, wndproc: u64) {
        self.classes.insert(
            name.to_string(),
            WndClassData { wndproc },
        );
    }

    pub fn create_window(
        &mut self,
        class_name: &str,
        title: &str,
        style: u32,
        x: i32,
        y: i32,
        width: u32,
        height: u32,
    ) -> u64 {
        let hwnd = self.next_hwnd;
        self.next_hwnd += 1;

        let wndproc = self
            .classes
            .get(class_name)
            .map(|c| c.wndproc)
            .unwrap_or(0);

        self.windows.insert(
            hwnd,
            WindowData {
                hwnd,
                class_name: class_name.to_string(),
                title: title.to_string(),
                x,
                y,
                width,
                height,
                style,
                wndproc,
                visible: false,
                extra_data: HashMap::new(),
                controls: Vec::new(),
            },
        );

        // Queue WM_CREATE message
        self.message_queue.push(Msg {
            hwnd,
            message: WM_CREATE,
            wparam: 0,
            lparam: 0,
        });

        hwnd
    }

    pub fn show_window(&mut self, hwnd: u64) {
        if let Some(win) = self.windows.get_mut(&hwnd) {
            win.visible = true;

            // Create minifb window if not yet created
            if self.minifb_window.is_none() {
                let width = win.width as usize;
                let height = win.height as usize;

                match minifb::Window::new(
                    &win.title,
                    width,
                    height,
                    minifb::WindowOptions {
                        resize: true,
                        ..minifb::WindowOptions::default()
                    },
                ) {
                    Ok(mut window) => {
                        // Limit update rate to ~60 fps
                        window.set_target_fps(60);
                        self.minifb_window = Some(window);
                        self.fb_width = width as u32;
                        self.fb_height = height as u32;
                        self.framebuffer = vec![0xFF_FF_FF_FF; width * height]; // white bg
                        log::info!("Created minifb window: {}x{}", width, height);
                    }
                    Err(e) => {
                        log::error!("Failed to create minifb window: {}", e);
                    }
                }
            }

            // Queue WM_PAINT
            self.message_queue.push(Msg {
                hwnd,
                message: WM_PAINT,
                wparam: 0,
                lparam: 0,
            });
        }
    }

    pub fn get_wndproc(&self, hwnd: u64) -> u64 {
        self.windows.get(&hwnd).map(|w| w.wndproc).unwrap_or(0)
    }

    /// SetWindowLongPtrW: store data per window by index.
    /// Standard indices: GWLP_WNDPROC(-4), GWLP_USERDATA(-21), GWL_STYLE(-16), GWL_EXSTYLE(-20)
    /// Positive indices access cbWndExtra data.
    pub fn set_window_long_ptr(&mut self, hwnd: u64, index: i32, value: u64) -> u64 {
        if let Some(win) = self.windows.get_mut(&hwnd) {
            // GWLP_WNDPROC = -4
            if index == -4 {
                let old = win.wndproc;
                win.wndproc = value;
                return old;
            }
            let old = win.extra_data.insert(index, value).unwrap_or(0);
            old
        } else {
            0
        }
    }

    /// GetWindowLongPtrW: retrieve data per window by index.
    pub fn get_window_long_ptr(&self, hwnd: u64, index: i32) -> u64 {
        if let Some(win) = self.windows.get(&hwnd) {
            if index == -4 {
                return win.wndproc;
            }
            // GWL_STYLE = -16
            if index == -16 {
                return win.style as u64;
            }
            win.extra_data.get(&index).copied().unwrap_or(0)
        } else {
            0
        }
    }

    /// Get window dimensions (for GetWindowRect, GetClientRect)
    pub fn get_window_rect(&self, hwnd: u64) -> (i32, i32, u32, u32) {
        if let Some(win) = self.windows.get(&hwnd) {
            (win.x, win.y, win.width, win.height)
        } else {
            (0, 0, 800, 600)
        }
    }

    /// Remove a queued WM_CREATE message for a given hwnd (already sent synchronously).
    pub fn remove_queued_create(&mut self, hwnd: u64) {
        self.message_queue.retain(|m| !(m.hwnd == hwnd && m.message == WM_CREATE));
    }

    pub fn destroy_window(&mut self, hwnd: u64) {
        self.message_queue.push(Msg {
            hwnd,
            message: WM_DESTROY,
            wparam: 0,
            lparam: 0,
        });
        self.windows.remove(&hwnd);
    }

    pub fn post_quit_message(&mut self, exit_code: i32) {
        self.quit_posted = true;
        self.quit_code = exit_code;
    }

    /// Blocking message retrieval (like GetMessage).
    /// Polls minifb events and returns the next message.
    pub fn get_message(&mut self) -> Option<Msg> {
        // Pump minifb events into the queue
        self.pump_events();

        // Return queued messages first
        if !self.message_queue.is_empty() {
            return Some(self.message_queue.remove(0));
        }

        // If quit posted, return WM_QUIT
        if self.quit_posted {
            return None; // Signals WM_QUIT to the caller
        }

        // Block until there's an event (simple polling)
        loop {
            // Check if minifb window is still open
            if let Some(ref window) = self.minifb_window {
                if !window.is_open() {
                    self.quit_posted = true;
                    return None;
                }
            }

            self.pump_events();
            if !self.message_queue.is_empty() {
                return Some(self.message_queue.remove(0));
            }

            if self.quit_posted {
                return None;
            }

            // Small sleep to avoid busy-waiting
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
    }

    /// Non-blocking message check (like PeekMessage).
    pub fn peek_message(&mut self) -> Option<Msg> {
        self.pump_events();
        if !self.message_queue.is_empty() {
            Some(self.message_queue.remove(0))
        } else {
            None
        }
    }

    /// Update the framebuffer display.
    pub fn update_display(&mut self) {
        if let Some(ref mut window) = self.minifb_window {
            let _ = window.update_with_buffer(
                &self.framebuffer,
                self.fb_width as usize,
                self.fb_height as usize,
            );
        }
    }

    /// Pump minifb events into the message queue.
    fn pump_events(&mut self) {
        // Update the display with current framebuffer
        if let Some(ref mut window) = self.minifb_window {
            let _ = window.update_with_buffer(
                &self.framebuffer,
                self.fb_width as usize,
                self.fb_height as usize,
            );

            if !window.is_open() {
                self.quit_posted = true;
                return;
            }

            // Find the first visible window's hwnd
            let hwnd = self
                .windows
                .values()
                .find(|w| w.visible)
                .map(|w| w.hwnd)
                .unwrap_or(0);

            // Check for key events
            let keys_pressed = window.get_keys_pressed(minifb::KeyRepeat::No);
            for key in keys_pressed {
                let vk = minifb_key_to_vk(key);
                if vk != 0 {
                    self.message_queue.push(Msg {
                        hwnd,
                        message: WM_KEYDOWN,
                        wparam: vk as u64,
                        lparam: 0,
                    });
                }
            }

            let keys_released = window.get_keys_released();
            for key in keys_released {
                let vk = minifb_key_to_vk(key);
                if vk != 0 {
                    self.message_queue.push(Msg {
                        hwnd,
                        message: WM_KEYUP,
                        wparam: vk as u64,
                        lparam: 0,
                    });
                }
            }

            // Check for mouse events — only send WM_MOUSEMOVE when position changes
            if let Some((mx, my)) = window.get_mouse_pos(minifb::MouseMode::Clamp) {
                let ix = mx as i32;
                let iy = my as i32;
                if self.last_mouse_pos != Some((ix, iy)) {
                    self.last_mouse_pos = Some((ix, iy));
                    self.message_queue.push(Msg {
                        hwnd,
                        message: WM_MOUSEMOVE,
                        wparam: 0,
                        lparam: (iy as u32 as u64) << 16 | (ix as u32 as u64),
                    });
                }
            }

            let lbutton = window.get_mouse_down(minifb::MouseButton::Left);
            if lbutton && !self.last_lbutton_down {
                self.last_lbutton_down = true;
                let lparam = self.last_mouse_pos.map(|(x, y)| {
                    (y as u32 as u64) << 16 | (x as u32 as u64)
                }).unwrap_or(0);
                self.message_queue.push(Msg {
                    hwnd,
                    message: WM_LBUTTONDOWN,
                    wparam: 0x0001, // MK_LBUTTON
                    lparam,
                });

                // Hit-test dialog controls — post WM_COMMAND for button clicks
                if let Some((mx, my)) = self.last_mouse_pos {
                    if let Some(ctrl_id) = self.hit_test_button(hwnd, mx, my) {
                        // WM_COMMAND: wparam = MAKEWPARAM(id, BN_CLICKED=0)
                        let child_hwnd = 0x20000u64 + ctrl_id as u64;
                        self.message_queue.push(Msg {
                            hwnd,
                            message: 0x0111, // WM_COMMAND
                            wparam: ctrl_id as u64,
                            lparam: child_hwnd,
                        });
                    }
                }
            } else if !lbutton && self.last_lbutton_down {
                self.last_lbutton_down = false;
                let lparam = self.last_mouse_pos.map(|(x, y)| {
                    (y as u32 as u64) << 16 | (x as u32 as u64)
                }).unwrap_or(0);
                self.message_queue.push(Msg {
                    hwnd,
                    message: WM_LBUTTONUP,
                    wparam: 0,
                    lparam,
                });
            }
        }
    }

    /// Add dialog controls to a window.
    pub fn set_controls(&mut self, hwnd: u64, controls: Vec<DialogControl>) {
        if let Some(win) = self.windows.get_mut(&hwnd) {
            win.controls = controls;
        }
    }

    /// Get a control by ID from a dialog window.
    pub fn get_control(&self, hwnd: u64, control_id: u16) -> Option<&DialogControl> {
        self.windows.get(&hwnd)
            .and_then(|w| w.controls.iter().find(|c| c.id == control_id))
    }

    /// Get a mutable control by ID.
    pub fn get_control_mut(&mut self, hwnd: u64, control_id: u16) -> Option<&mut DialogControl> {
        self.windows.get_mut(&hwnd)
            .and_then(|w| w.controls.iter_mut().find(|c| c.id == control_id))
    }

    /// Get a control by its child HWND (0x20000 + id).
    pub fn get_control_by_hwnd(&self, child_hwnd: u64) -> Option<(u64, &DialogControl)> {
        for (parent_hwnd, win) in &self.windows {
            for ctrl in &win.controls {
                if ctrl.hwnd == child_hwnd {
                    return Some((*parent_hwnd, ctrl));
                }
            }
        }
        None
    }

    /// Get a mutable control by its child HWND.
    pub fn get_control_by_hwnd_mut(&mut self, child_hwnd: u64) -> Option<&mut DialogControl> {
        for win in self.windows.values_mut() {
            for ctrl in &mut win.controls {
                if ctrl.hwnd == child_hwnd {
                    return Some(ctrl);
                }
            }
        }
        None
    }

    /// Set text on a dialog control by ID within a dialog window.
    pub fn set_dlg_item_text(&mut self, hwnd: u64, control_id: u16, text: &str) {
        if let Some(win) = self.windows.get_mut(&hwnd) {
            if let Some(ctrl) = win.controls.iter_mut().find(|c| c.id == control_id) {
                ctrl.text = text.to_string();
            }
        }
    }

    /// Get text from a dialog control by ID.
    pub fn get_dlg_item_text(&self, hwnd: u64, control_id: u16) -> String {
        self.windows.get(&hwnd)
            .and_then(|w| w.controls.iter().find(|c| c.id == control_id))
            .map(|c| c.text.clone())
            .unwrap_or_default()
    }

    /// Hit-test mouse coordinates against dialog controls.
    /// Returns the control ID if a button was clicked.
    pub fn hit_test_button(&self, hwnd: u64, x: i32, y: i32) -> Option<u16> {
        if let Some(win) = self.windows.get(&hwnd) {
            for ctrl in &win.controls {
                if matches!(ctrl.class, ControlClass::Button)
                    && ctrl.enabled
                    && ctrl.style & 0x0F != 0x07 // not a groupbox
                    && x >= ctrl.x
                    && x < ctrl.x + ctrl.width
                    && y >= ctrl.y
                    && y < ctrl.y + ctrl.height
                {
                    return Some(ctrl.id);
                }
            }
        }
        None
    }

    /// Re-render dialog controls into the framebuffer.
    pub fn render_dialog_controls(&mut self, hwnd: u64) {
        let controls: Vec<DialogControl> = if let Some(win) = self.windows.get(&hwnd) {
            if win.controls.is_empty() {
                return;
            }
            win.controls.clone()
        } else {
            return;
        };

        if !self.framebuffer.is_empty() {
            crate::dialog::render_dialog(
                &mut self.framebuffer,
                self.fb_width,
                self.fb_height,
                &controls,
            );
        }
    }

    /// Check if a window has dialog controls.
    pub fn has_controls(&self, hwnd: u64) -> bool {
        self.windows.get(&hwnd).map(|w| !w.controls.is_empty()).unwrap_or(false)
    }
}

/// Map minifb key codes to Windows virtual key codes.
fn minifb_key_to_vk(key: minifb::Key) -> u32 {
    match key {
        minifb::Key::Escape => 0x1B,
        minifb::Key::Enter => 0x0D,
        minifb::Key::Space => 0x20,
        minifb::Key::Left => 0x25,
        minifb::Key::Up => 0x26,
        minifb::Key::Right => 0x27,
        minifb::Key::Down => 0x28,
        minifb::Key::A => 0x41,
        minifb::Key::B => 0x42,
        minifb::Key::C => 0x43,
        minifb::Key::D => 0x44,
        minifb::Key::W => 0x57,
        minifb::Key::S => 0x53,
        minifb::Key::Q => 0x51,
        minifb::Key::F1 => 0x70,
        minifb::Key::F2 => 0x71,
        minifb::Key::F4 => 0x73,
        _ => 0,
    }
}
