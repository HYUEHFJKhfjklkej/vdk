use crate::WinApiError;
use crate::WinState;
use vdk_cpu::Emulator;

// MessageBox button style constants
const MB_OK: u32 = 0x0000;
const MB_OKCANCEL: u32 = 0x0001;
const MB_YESNOCANCEL: u32 = 0x0003;
const MB_YESNO: u32 = 0x0004;
// Return value constants
const IDOK: u64 = 1;
const IDCANCEL: u64 = 2;
const IDYES: u64 = 6;
const IDNO: u64 = 7;

/// Show a native macOS dialog via osascript and return the appropriate ID.
fn show_native_message_box(caption: &str, text: &str, style: u32) -> u64 {
    let button_type = style & 0x0F;
    let buttons = match button_type {
        x if x == MB_YESNO => r#"buttons {"No", "Yes"} default button "Yes""#,
        x if x == MB_YESNOCANCEL => r#"buttons {"Cancel", "No", "Yes"} default button "Yes""#,
        x if x == MB_OKCANCEL => r#"buttons {"Cancel", "OK"} default button "OK""#,
        _ => r#"buttons {"OK"} default button "OK""#, // MB_OK
    };

    // Escape double quotes in text/caption for AppleScript
    let escaped_text = text.replace('\\', "\\\\").replace('"', "\\\"");
    let escaped_caption = caption.replace('\\', "\\\\").replace('"', "\\\"");

    let script = format!(
        r#"display dialog "{}" with title "{}" {} with icon caution"#,
        escaped_text, escaped_caption, buttons
    );

    match std::process::Command::new("osascript")
        .arg("-e")
        .arg(&script)
        .output()
    {
        Ok(output) => {
            let result = String::from_utf8_lossy(&output.stdout);
            log::info!("[MessageBox] osascript result: {}", result.trim());
            if result.contains("Yes") {
                IDYES
            } else if result.contains("No") {
                IDNO
            } else if result.contains("Cancel") || !output.status.success() {
                IDCANCEL
            } else {
                IDOK
            }
        }
        Err(e) => {
            log::warn!("[MessageBox] osascript failed: {}, returning IDOK", e);
            IDOK
        }
    }
}

pub fn message_box_a(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _hwnd = emu.read_arg(0)?;
    let text_ptr = emu.read_arg(1)?;
    let caption_ptr = emu.read_arg(2)?;
    let style = emu.read_arg(3)? as u32;

    let text = if text_ptr != 0 { emu.read_string(text_ptr, 1024)? } else { String::new() };
    let caption = if caption_ptr != 0 { emu.read_string(caption_ptr, 256)? } else { String::new() };

    log::info!("[API] MessageBoxA(\"{}\", \"{}\", style=0x{:x})", caption, text, style);
    let result = show_native_message_box(&caption, &text, style);
    emu.set_return_value(result)?;
    Ok(())
}

pub fn message_box_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _hwnd = emu.read_arg(0)?;
    let text_ptr = emu.read_arg(1)?;
    let caption_ptr = emu.read_arg(2)?;
    let style = emu.read_arg(3)? as u32;

    let text = if text_ptr != 0 { emu.read_wide_string(text_ptr, 1024)? } else { String::new() };
    let caption = if caption_ptr != 0 { emu.read_wide_string(caption_ptr, 256)? } else { String::new() };

    log::info!("[API] MessageBoxW(\"{}\", \"{}\", style=0x{:x})", caption, text, style);
    let result = show_native_message_box(&caption, &text, style);
    emu.set_return_value(result)?;
    Ok(())
}

/// RegisterClassW: reads WNDCLASSW struct, registers class, returns atom.
pub fn register_class_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let wndclass_ptr = emu.read_arg(0)?;

    // WNDCLASSW layout (x64):
    // 0x00: UINT style (4) + pad(4)
    // 0x08: WNDPROC lpfnWndProc (8)
    // 0x10: int cbClsExtra (4)
    // 0x14: int cbWndExtra (4)
    // 0x18: HINSTANCE hInstance (8)
    // 0x20: HICON hIcon (8)
    // 0x28: HCURSOR hCursor (8)
    // 0x30: HBRUSH hbrBackground (8)
    // 0x38: LPCWSTR lpszMenuName (8)
    // 0x40: LPCWSTR lpszClassName (8)
    let wndproc = emu.read_u64(wndclass_ptr + 0x08)?;
    let class_name_ptr = emu.read_u64(wndclass_ptr + 0x40)?;

    let class_name = if class_name_ptr != 0 {
        emu.read_wide_string(class_name_ptr, 256)?
    } else {
        String::from("UnnamedClass")
    };

    log::info!("[USER32] RegisterClassW: '{}' wndproc=0x{:x}", class_name, wndproc);

    state.init_graphics();
    if let Some(ref mut wm) = state.window_manager {
        wm.register_class(&class_name, wndproc);
    }

    // Return a non-zero atom (class ID)
    emu.set_return_value(0xC001)?;
    Ok(())
}

/// CreateWindowExW
pub fn create_window_ex_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let ex_style = emu.read_arg(0)? as u32;
    let class_name_ptr = emu.read_arg(1)?;
    let title_ptr = emu.read_arg(2)?;
    let style = emu.read_arg(3)? as u32;
    let x = emu.read_arg(4)? as i32;
    let y = emu.read_arg(5)? as i32;
    let width = emu.read_arg(6)? as u32;
    let height = emu.read_arg(7)? as u32;
    let _parent_hwnd = emu.read_arg(8)?;
    let _menu = emu.read_arg(9)?;
    let h_instance = emu.read_arg(10)?;
    let lp_param = emu.read_arg(11)?;

    let class_name = if class_name_ptr != 0 {
        emu.read_wide_string(class_name_ptr, 256)?
    } else {
        String::new()
    };

    let title = if title_ptr != 0 {
        emu.read_wide_string(title_ptr, 256)?
    } else {
        String::new()
    };

    // CW_USEDEFAULT = 0x80000000
    let width = if width == 0x80000000 { 800 } else { width };
    let height = if height == 0x80000000 { 600 } else { height };

    log::info!(
        "[USER32] CreateWindowExW: class='{}' title='{}' {}x{} style=0x{:x} lpParam={:#x}",
        class_name, title, width, height, style, lp_param
    );

    state.init_graphics();
    let hwnd = if let Some(ref mut wm) = state.window_manager {
        wm.create_window(&class_name, &title, style, x, y, width, height)
    } else {
        0
    };

    // Send WM_CREATE synchronously to the WndProc (like real Windows).
    // Allocate a CREATESTRUCTW on the heap and pass it as lParam.
    let wndproc = if let Some(ref wm) = state.window_manager {
        wm.get_wndproc(hwnd)
    } else {
        0
    };

    if wndproc != 0 {
        // Allocate CREATESTRUCTW (80 bytes on x64) on the guest heap
        let cs_ptr = crate::kernel32::heap_alloc_simple(emu, state, 80)?;
        // CREATESTRUCTW layout:
        //   +0x00: lpCreateParams (8)
        //   +0x08: hInstance (8)
        //   +0x10: hMenu (8)
        //   +0x18: hwndParent (8)
        //   +0x20: cy (4)
        //   +0x24: cx (4)
        //   +0x28: y (4)
        //   +0x2c: x (4)
        //   +0x30: style (4) + pad (4)
        //   +0x38: lpszName (8)
        //   +0x40: lpszClass (8)
        //   +0x48: dwExStyle (4)
        emu.write_u64(cs_ptr, lp_param)?;          // lpCreateParams
        emu.write_u64(cs_ptr + 0x08, h_instance)?;  // hInstance
        emu.write_u64(cs_ptr + 0x10, 0)?;            // hMenu
        emu.write_u64(cs_ptr + 0x18, 0)?;            // hwndParent
        emu.write_u32(cs_ptr + 0x20, height)?;       // cy
        emu.write_u32(cs_ptr + 0x24, width)?;        // cx
        emu.write_u32(cs_ptr + 0x28, y as u32)?;     // y
        emu.write_u32(cs_ptr + 0x2c, x as u32)?;     // x
        emu.write_u32(cs_ptr + 0x30, style)?;         // style
        emu.write_u64(cs_ptr + 0x38, title_ptr)?;     // lpszName
        emu.write_u64(cs_ptr + 0x40, class_name_ptr)?;// lpszClass
        emu.write_u32(cs_ptr + 0x48, ex_style)?;      // dwExStyle

        log::debug!(
            "[USER32] CreateWindowExW: sending WM_CREATE to WndProc {:#x} with CREATESTRUCT at {:#x}",
            wndproc, cs_ptr
        );

        let ret = emu.call_pe_callback(wndproc, &[hwnd, 0x0001, 0, cs_ptr])?;
        if ret as i64 == -1 {
            // WndProc returned -1, meaning creation should fail
            log::warn!("[USER32] CreateWindowExW: WndProc returned -1 for WM_CREATE");
            if let Some(ref mut wm) = state.window_manager {
                wm.destroy_window(hwnd);
            }
            emu.set_return_value(0)?;
            return Ok(());
        }

        // Remove the queued WM_CREATE message since we already sent it
        if let Some(ref mut wm) = state.window_manager {
            wm.remove_queued_create(hwnd);
        }
    }

    emu.set_return_value(hwnd)?;
    Ok(())
}

/// ShowWindow
pub fn show_window(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hwnd = emu.read_arg(0)?;
    let _cmd_show = emu.read_arg(1)?;

    log::info!("[USER32] ShowWindow: hwnd=0x{:x}", hwnd);

    if let Some(ref mut wm) = state.window_manager {
        wm.show_window(hwnd);
    }
    // Link GDI framebuffer after window is shown
    state.link_gdi_framebuffer();

    emu.set_return_value(1)?;
    Ok(())
}

/// UpdateWindow
pub fn update_window(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _hwnd = emu.read_arg(0)?;

    if let Some(ref mut wm) = state.window_manager {
        wm.update_display();
    }

    emu.set_return_value(1)?;
    Ok(())
}

/// GetMessageW: blocking message retrieval
pub fn get_message_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let msg_ptr = emu.read_arg(0)?;

    let msg = if let Some(ref mut wm) = state.window_manager {
        wm.get_message()
    } else {
        None
    };

    match msg {
        Some(m) => {
            // Write MSG struct: hwnd(8), message(4), pad(4), wParam(8), lParam(8), time(4), pt.x(4), pt.y(4), pad(4)
            emu.write_u64(msg_ptr, m.hwnd)?;
            emu.write_u32(msg_ptr + 8, m.message)?;
            emu.write_u64(msg_ptr + 16, m.wparam)?;
            emu.write_u64(msg_ptr + 24, m.lparam)?;
            emu.write_u32(msg_ptr + 32, 0)?; // time
            emu.write_u32(msg_ptr + 36, 0)?; // pt.x
            emu.write_u32(msg_ptr + 40, 0)?; // pt.y
            // Return TRUE (non-WM_QUIT message)
            emu.set_return_value(1)?;
        }
        None => {
            // WM_QUIT: write WM_QUIT message and return FALSE
            emu.write_u64(msg_ptr, 0)?;
            emu.write_u32(msg_ptr + 8, 0x0012)?; // WM_QUIT
            emu.write_u64(msg_ptr + 16, 0)?;
            emu.write_u64(msg_ptr + 24, 0)?;
            emu.set_return_value(0)?;
        }
    }

    Ok(())
}

/// TranslateMessage: no-op (we handle input directly)
pub fn translate_message(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0)?;
    Ok(())
}

/// DispatchMessageW: call the window's WndProc via thunk
pub fn dispatch_message_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let msg_ptr = emu.read_arg(0)?;

    let hwnd = emu.read_u64(msg_ptr)?;
    let message = emu.read_u32(msg_ptr + 8)?;
    let wparam = emu.read_u64(msg_ptr + 16)?;
    let lparam = emu.read_u64(msg_ptr + 24)?;

    let wndproc = if let Some(ref wm) = state.window_manager {
        wm.get_wndproc(hwnd)
    } else {
        0
    };

    if wndproc != 0 {
        log::debug!(
            "[USER32] DispatchMessageW: calling WndProc 0x{:x} hwnd=0x{:x} msg=0x{:x} wParam=0x{:x} lParam=0x{:x}",
            wndproc, hwnd, message, wparam, lparam
        );
        // Call the WndProc: WndProc(hwnd, message, wParam, lParam)
        // We need to call back into PE code. Set up args and call.
        let ret = emu.call_pe_callback(wndproc, &[hwnd, message as u64, wparam, lparam])?;
        emu.set_return_value(ret)?;
    } else {
        emu.set_return_value(0)?;
    }

    Ok(())
}

/// DefWindowProcW: default window procedure
pub fn def_window_proc_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hwnd = emu.read_arg(0)?;
    let msg = emu.read_arg(1)? as u32;
    let _wparam = emu.read_arg(2)?;
    let _lparam = emu.read_arg(3)?;

    match msg {
        0x0002 => {
            // WM_DESTROY — post quit
            if let Some(ref mut wm) = state.window_manager {
                wm.post_quit_message(0);
            }
        }
        0x000F => {
            // WM_PAINT — validate the window
            if let Some(ref mut wm) = state.window_manager {
                wm.update_display();
            }
        }
        0x0010 => {
            // WM_CLOSE — destroy window
            if let Some(ref mut wm) = state.window_manager {
                wm.destroy_window(hwnd);
            }
        }
        _ => {}
    }

    emu.set_return_value(0)?;
    Ok(())
}

/// BeginPaint: allocate a PAINTSTRUCT and return HDC
pub fn begin_paint(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hwnd = emu.read_arg(0)?;
    let paint_ptr = emu.read_arg(1)?;

    let hdc = if let Some(ref mut gdi) = state.gdi {
        gdi.get_dc(hwnd)
    } else {
        state.init_graphics();
        if let Some(ref mut gdi) = state.gdi {
            gdi.get_dc(hwnd)
        } else {
            0
        }
    };

    // PAINTSTRUCT (x64): hdc(8), fErase(4), rcPaint(16), fRestore(4), fIncUpdate(4), rgbReserved[32]
    if paint_ptr != 0 {
        emu.write_u64(paint_ptr, hdc)?;        // hdc
        emu.write_u32(paint_ptr + 8, 1)?;      // fErase = TRUE
        // rcPaint = client rect (0,0,width,height)
        emu.write_u32(paint_ptr + 12, 0)?;     // left
        emu.write_u32(paint_ptr + 16, 0)?;     // top
        if let Some(ref wm) = state.window_manager {
            emu.write_u32(paint_ptr + 20, wm.fb_width)?;
            emu.write_u32(paint_ptr + 24, wm.fb_height)?;
        } else {
            emu.write_u32(paint_ptr + 20, 800)?;
            emu.write_u32(paint_ptr + 24, 600)?;
        }
    }

    emu.set_return_value(hdc)?;
    Ok(())
}

/// EndPaint
pub fn end_paint(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _hwnd = emu.read_arg(0)?;
    let _paint_ptr = emu.read_arg(1)?;

    // Update display after painting
    if let Some(ref mut wm) = state.window_manager {
        wm.update_display();
    }

    emu.set_return_value(1)?;
    Ok(())
}

/// GetClientRect
pub fn get_client_rect(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _hwnd = emu.read_arg(0)?;
    let rect_ptr = emu.read_arg(1)?;

    if rect_ptr != 0 {
        let (w, h) = if let Some(ref wm) = state.window_manager {
            (wm.fb_width, wm.fb_height)
        } else {
            (800, 600)
        };
        // RECT: left(4), top(4), right(4), bottom(4)
        emu.write_u32(rect_ptr, 0)?;
        emu.write_u32(rect_ptr + 4, 0)?;
        emu.write_u32(rect_ptr + 8, w)?;
        emu.write_u32(rect_ptr + 12, h)?;
    }

    emu.set_return_value(1)?;
    Ok(())
}

/// FillRect (USER32 version — takes hDC, lpRect, hBrush)
pub fn fill_rect(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hdc = emu.read_arg(0)?;
    let rect_ptr = emu.read_arg(1)?;
    let hbrush = emu.read_arg(2)?;

    let (left, top, right, bottom) = if rect_ptr != 0 {
        (
            emu.read_u32(rect_ptr)? as i32,
            emu.read_u32(rect_ptr + 4)? as i32,
            emu.read_u32(rect_ptr + 8)? as i32,
            emu.read_u32(rect_ptr + 12)? as i32,
        )
    } else {
        (0, 0, 0, 0)
    };

    if let Some(ref mut gdi) = state.gdi {
        gdi.fill_rect(hdc, left, top, right - left, bottom - top, hbrush);
    }

    emu.set_return_value(1)?;
    Ok(())
}

/// DrawTextW
pub fn draw_text_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hdc = emu.read_arg(0)?;
    let text_ptr = emu.read_arg(1)?;
    let text_len = emu.read_arg(2)? as i32;
    let rect_ptr = emu.read_arg(3)?;
    let _format = emu.read_arg(4)?;

    let text = if text_ptr != 0 {
        if text_len == -1 {
            emu.read_wide_string(text_ptr, 1024)?
        } else {
            let bytes = emu.mem_read(text_ptr, (text_len as usize) * 2)?;
            let u16s: Vec<u16> = bytes
                .chunks_exact(2)
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&u16s)
        }
    } else {
        String::new()
    };

    let (left, top) = if rect_ptr != 0 {
        (
            emu.read_u32(rect_ptr)? as i32,
            emu.read_u32(rect_ptr + 4)? as i32,
        )
    } else {
        (0, 0)
    };

    if let Some(ref mut gdi) = state.gdi {
        gdi.text_out(hdc, left, top, &text);
    }

    emu.set_return_value(text.len() as u64)?;
    Ok(())
}

/// InvalidateRect
pub fn invalidate_rect(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hwnd = emu.read_arg(0)?;
    let _rect_ptr = emu.read_arg(1)?;
    let _erase = emu.read_arg(2)?;

    // Queue a WM_PAINT message
    if let Some(ref mut wm) = state.window_manager {
        wm.update_display();
        // The next GetMessage will deliver WM_PAINT if needed
        let _ = hwnd;
    }

    emu.set_return_value(1)?;
    Ok(())
}

/// PostQuitMessage
pub fn post_quit_message(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let exit_code = emu.read_arg(0)? as i32;

    log::info!("[USER32] PostQuitMessage({})", exit_code);

    if let Some(ref mut wm) = state.window_manager {
        wm.post_quit_message(exit_code);
    }

    emu.set_return_value(0)?;
    Ok(())
}

/// LoadCursorW — return a fake cursor handle
pub fn load_cursor_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _instance = emu.read_arg(0)?;
    let _cursor_name = emu.read_arg(1)?;
    // Return a fake handle
    emu.set_return_value(0xCCCC_0001)?;
    Ok(())
}

/// LoadIconW — return a fake icon handle
pub fn load_icon_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _instance = emu.read_arg(0)?;
    let _icon_name = emu.read_arg(1)?;
    // Return a fake handle
    emu.set_return_value(0x1C1C_0001)?;
    Ok(())
}

/// PeekMessageW: non-blocking message check.
pub fn peek_message_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let msg_ptr = emu.read_arg(0)?;
    let _hwnd_filter = emu.read_arg(1)?;
    let _msg_min = emu.read_arg(2)?;
    let _msg_max = emu.read_arg(3)?;
    // wRemoveMsg is 5th arg
    let _remove_msg = emu.read_arg(4)?;

    let msg = if let Some(ref mut wm) = state.window_manager {
        wm.peek_message()
    } else {
        None
    };

    match msg {
        Some(m) => {
            if msg_ptr != 0 {
                emu.write_u64(msg_ptr, m.hwnd)?;
                emu.write_u32(msg_ptr + 8, m.message)?;
                emu.write_u64(msg_ptr + 16, m.wparam)?;
                emu.write_u64(msg_ptr + 24, m.lparam)?;
                emu.write_u32(msg_ptr + 32, 0)?; // time
                emu.write_u32(msg_ptr + 36, 0)?; // pt.x
                emu.write_u32(msg_ptr + 40, 0)?; // pt.y
            }
            emu.set_return_value(1)?;
        }
        None => {
            emu.set_return_value(0)?;
        }
    }

    Ok(())
}

/// SetWindowLongPtrW: store per-window data by index.
pub fn set_window_long_ptr_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hwnd = emu.read_arg(0)?;
    let index = emu.read_arg(1)? as i32;
    let value = emu.read_arg(2)?;

    log::debug!("[USER32] SetWindowLongPtrW(hwnd={:#x}, index={}, value={:#x})", hwnd, index, value);

    let old = if let Some(ref mut wm) = state.window_manager {
        wm.set_window_long_ptr(hwnd, index, value)
    } else {
        0
    };

    emu.set_return_value(old)?;
    Ok(())
}

/// GetWindowLongPtrW: retrieve per-window data by index.
pub fn get_window_long_ptr_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hwnd = emu.read_arg(0)?;
    let index = emu.read_arg(1)? as i32;

    let value = if let Some(ref wm) = state.window_manager {
        wm.get_window_long_ptr(hwnd, index)
    } else {
        0
    };

    log::debug!("[USER32] GetWindowLongPtrW(hwnd={:#x}, index={}) = {:#x}", hwnd, index, value);

    emu.set_return_value(value)?;
    Ok(())
}

/// SetWindowLongW: 32-bit version (handles LONG values).
pub fn set_window_long_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hwnd = emu.read_arg(0)?;
    let index = emu.read_arg(1)? as i32;
    let value = emu.read_arg(2)? as u32;

    log::debug!("[USER32] SetWindowLongW(hwnd={:#x}, index={}, value={:#x})", hwnd, index, value);

    let old = if let Some(ref mut wm) = state.window_manager {
        wm.set_window_long_ptr(hwnd, index, value as u64)
    } else {
        0
    };

    emu.set_return_value(old)?;
    Ok(())
}

/// GetWindowLongW: 32-bit version.
pub fn get_window_long_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hwnd = emu.read_arg(0)?;
    let index = emu.read_arg(1)? as i32;

    let value = if let Some(ref wm) = state.window_manager {
        wm.get_window_long_ptr(hwnd, index)
    } else {
        0
    };

    log::debug!("[USER32] GetWindowLongW(hwnd={:#x}, index={}) = {:#x}", hwnd, index, value);

    emu.set_return_value(value as u32 as u64)?;
    Ok(())
}

// Progress bar messages
const PBM_SETRANGE: u32 = 0x0401;
const PBM_SETPOS: u32 = 0x0402;
const PBM_SETRANGE32: u32 = 0x0406;
// Window messages
const WM_SETTEXT: u32 = 0x000C;
const WM_ENABLE: u32 = 0x000A;

/// SendMessageW: synchronously dispatch a message to a window's WndProc.
pub fn send_message_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hwnd = emu.read_arg(0)?;
    let msg = emu.read_arg(1)? as u32;
    let wparam = emu.read_arg(2)?;
    let lparam = emu.read_arg(3)?;

    // Handle messages to dialog controls (hwnd >= 0x20000)
    if hwnd >= 0x20000 {
        if let Some(ref mut wm) = state.window_manager {
            let handled = handle_control_message(emu, wm, hwnd, msg, wparam, lparam)?;
            if handled {
                emu.set_return_value(0)?;
                return Ok(());
            }
        }
    }

    let wndproc = if let Some(ref wm) = state.window_manager {
        wm.get_wndproc(hwnd)
    } else {
        0
    };

    if wndproc != 0 {
        log::debug!(
            "[USER32] SendMessageW: calling WndProc {:#x} hwnd={:#x} msg={:#x} wParam={:#x} lParam={:#x}",
            wndproc, hwnd, msg, wparam, lparam
        );
        let ret = emu.call_pe_callback(wndproc, &[hwnd, msg as u64, wparam, lparam])?;
        emu.set_return_value(ret)?;
    } else {
        log::debug!("[USER32] SendMessageW: no WndProc for hwnd={:#x}, returning 0", hwnd);
        emu.set_return_value(0)?;
    }

    Ok(())
}

/// Handle messages sent to dialog controls (progress bar, buttons, etc.)
fn handle_control_message(
    emu: &mut Emulator,
    wm: &mut crate::window::WindowManager,
    hwnd: u64,
    msg: u32,
    wparam: u64,
    lparam: u64,
) -> Result<bool, WinApiError> {
    match msg {
        PBM_SETPOS => {
            if let Some(ctrl) = wm.get_control_by_hwnd_mut(hwnd) {
                ctrl.progress_pos = wparam as u32;
                log::debug!("[CONTROL] Progress bar {:#x}: pos={}", hwnd, wparam);
            }
            // Re-render to show progress
            if let Some((parent_hwnd, _)) = wm.get_control_by_hwnd(hwnd) {
                let parent = parent_hwnd;
                wm.render_dialog_controls(parent);
            }
            Ok(true)
        }
        PBM_SETRANGE => {
            let lo = (lparam & 0xFFFF) as u32;
            let hi = ((lparam >> 16) & 0xFFFF) as u32;
            if let Some(ctrl) = wm.get_control_by_hwnd_mut(hwnd) {
                ctrl.progress_range = (lo, hi);
                log::debug!("[CONTROL] Progress bar {:#x}: range={}..{}", hwnd, lo, hi);
            }
            Ok(true)
        }
        PBM_SETRANGE32 => {
            if let Some(ctrl) = wm.get_control_by_hwnd_mut(hwnd) {
                ctrl.progress_range = (wparam as u32, lparam as u32);
                log::debug!("[CONTROL] Progress bar {:#x}: range32={}..{}", hwnd, wparam, lparam);
            }
            Ok(true)
        }
        WM_SETTEXT => {
            if lparam != 0 {
                let text = emu.read_wide_string(lparam, 512)?;
                if let Some(ctrl) = wm.get_control_by_hwnd_mut(hwnd) {
                    ctrl.text = text.clone();
                    log::debug!("[CONTROL] SetText {:#x}: '{}'", hwnd, text);
                }
                if let Some((parent_hwnd, _)) = wm.get_control_by_hwnd(hwnd) {
                    let parent = parent_hwnd;
                    wm.render_dialog_controls(parent);
                }
            }
            Ok(true)
        }
        WM_ENABLE => {
            if let Some(ctrl) = wm.get_control_by_hwnd_mut(hwnd) {
                ctrl.enabled = wparam != 0;
                log::debug!("[CONTROL] Enable {:#x}: {}", hwnd, wparam != 0);
            }
            Ok(true)
        }
        _ => Ok(false), // Not handled
    }
}

/// CallWindowProcW: call a window procedure directly.
pub fn call_window_proc_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let wndproc = emu.read_arg(0)?;
    let hwnd = emu.read_arg(1)?;
    let msg = emu.read_arg(2)? as u32;
    let wparam = emu.read_arg(3)?;
    // lParam is 5th arg (stack)
    let lparam = emu.read_arg(4)?;

    if wndproc != 0 {
        log::debug!(
            "[USER32] CallWindowProcW: calling {:#x} hwnd={:#x} msg={:#x}",
            wndproc, hwnd, msg
        );
        let ret = emu.call_pe_callback(wndproc, &[hwnd, msg as u64, wparam, lparam])?;
        emu.set_return_value(ret)?;
    } else {
        emu.set_return_value(0)?;
    }

    Ok(())
}

/// GetWindowRect: get window position and size.
pub fn get_window_rect(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hwnd = emu.read_arg(0)?;
    let rect_ptr = emu.read_arg(1)?;

    let (x, y, w, h) = if let Some(ref wm) = state.window_manager {
        wm.get_window_rect(hwnd)
    } else {
        (0, 0, 800, 600)
    };

    if rect_ptr != 0 {
        emu.write_u32(rect_ptr, x as u32)?;      // left
        emu.write_u32(rect_ptr + 4, y as u32)?;   // top
        emu.write_u32(rect_ptr + 8, (x as u32).wrapping_add(w))?;  // right
        emu.write_u32(rect_ptr + 12, (y as u32).wrapping_add(h))?; // bottom
    }

    emu.set_return_value(1)?;
    Ok(())
}

/// DestroyWindow
pub fn destroy_window(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hwnd = emu.read_arg(0)?;

    log::info!("[USER32] DestroyWindow(hwnd={:#x})", hwnd);

    if let Some(ref mut wm) = state.window_manager {
        wm.destroy_window(hwnd);
    }

    emu.set_return_value(1)?;
    Ok(())
}

/// MoveWindow
pub fn move_window(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _hwnd = emu.read_arg(0)?;
    let _x = emu.read_arg(1)?;
    let _y = emu.read_arg(2)?;
    let _w = emu.read_arg(3)?;
    // nWidth, nHeight, bRepaint are 5th/6th args
    emu.set_return_value(1)?;
    Ok(())
}

/// GetDesktopWindow: return a fake desktop HWND.
pub fn get_desktop_window(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0x0000_FFFF)?;
    Ok(())
}

/// MonitorFromWindow: return a fake monitor handle.
pub fn monitor_from_window(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _hwnd = emu.read_arg(0)?;
    let _flags = emu.read_arg(1)?;
    emu.set_return_value(0xAAAA_0001)?;
    Ok(())
}

/// GetMonitorInfoW: fill MONITORINFO with fake screen dimensions.
pub fn get_monitor_info_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _hmonitor = emu.read_arg(0)?;
    let info_ptr = emu.read_arg(1)?;

    if info_ptr != 0 {
        let cb_size = emu.read_u32(info_ptr)?;
        // MONITORINFO: cbSize(4), rcMonitor(16), rcWork(16), dwFlags(4)
        // rcMonitor: left, top, right, bottom
        emu.write_u32(info_ptr + 4, 0)?;     // rcMonitor.left
        emu.write_u32(info_ptr + 8, 0)?;     // rcMonitor.top
        emu.write_u32(info_ptr + 12, 1920)?; // rcMonitor.right
        emu.write_u32(info_ptr + 16, 1080)?; // rcMonitor.bottom
        // rcWork = same as rcMonitor
        emu.write_u32(info_ptr + 20, 0)?;
        emu.write_u32(info_ptr + 24, 0)?;
        emu.write_u32(info_ptr + 28, 1920)?;
        emu.write_u32(info_ptr + 32, 1080)?;
        emu.write_u32(info_ptr + 36, 0x1)?; // MONITORINFOF_PRIMARY
        let _ = cb_size;
    }

    emu.set_return_value(1)?;
    Ok(())
}

/// AdjustWindowRectEx: adjust window rect for style.
pub fn adjust_window_rect_ex(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    // Just return TRUE without modifying the rect (pretend no borders)
    let _rect_ptr = emu.read_arg(0)?;
    emu.set_return_value(1)?;
    Ok(())
}

/// GetActiveWindow / GetForegroundWindow
pub fn get_active_window(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let hwnd = if let Some(ref wm) = state.window_manager {
        // Return first visible window or 0
        wm.get_wndproc(0x10000); // check if main window exists
        0x10000u64
    } else {
        0
    };
    emu.set_return_value(hwnd)?;
    Ok(())
}

/// CreateDialogParamW(hInstance, lpTemplateName, hWndParent, lpDialogFunc, dwInitParam) -> HWND
pub fn create_dialog_param_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _h_instance = emu.read_arg(0)?;
    let template_name = emu.read_arg(1)?;
    let _hwnd_parent = emu.read_arg(2)?;
    let dialog_func = emu.read_arg(3)?;
    let init_param = emu.read_arg(4)?;

    log::info!(
        "[USER32] CreateDialogParamW: template={:#x} dlgProc={:#x} initParam={:#x}",
        template_name, dialog_func, init_param
    );

    // Check if template_name is an integer resource ID (IS_INTRESOURCE)
    let resource_id = if template_name < 0x10000 {
        template_name as u16
    } else {
        // It's a string pointer — try to read it as a resource name
        // For now just use a generic ID
        log::warn!("[USER32] CreateDialogParamW: string template names not yet supported");
        0
    };

    // Try to find and parse the dialog template from PE resources
    let tmpl = if resource_id != 0 && state.rsrc_va != 0 {
        let data = crate::dialog::find_dialog_resource_ex(
            emu,
            state.pe_image_base,
            state.rsrc_va,
            state.rsrc_size,
            resource_id,
        );
        match data {
            Some(raw) => {
                let parsed = crate::dialog::parse_dialog_template(&raw);
                if parsed.is_some() {
                    log::info!("[USER32] Parsed dialog template: {:?}", parsed.as_ref().unwrap().title);
                }
                parsed
            }
            None => {
                log::warn!("[USER32] Dialog resource {} not found", resource_id);
                None
            }
        }
    } else {
        None
    };

    state.init_graphics();

    let (hwnd, _pixel_w, _pixel_h) = if let Some(ref tmpl) = tmpl {
        // Convert DLU to pixels
        let px_w = crate::dialog::dlu_to_px_x(tmpl.width) as u32;
        let px_h = crate::dialog::dlu_to_px_y(tmpl.height) as u32;
        let title = if tmpl.title.is_empty() { "Dialog" } else { &tmpl.title };

        let h = if let Some(ref mut wm) = state.window_manager {
            wm.create_window("Dialog", title, tmpl.style, 0, 0, px_w, px_h)
        } else {
            0
        };

        // Build DialogControl instances from template items
        let mut controls = Vec::new();
        for item in &tmpl.items {
            let cx = crate::dialog::dlu_to_px_x(item.x);
            let cy = crate::dialog::dlu_to_px_y(item.y);
            let cw = crate::dialog::dlu_to_px_x(item.width);
            let ch = crate::dialog::dlu_to_px_y(item.height);

            controls.push(crate::dialog::DialogControl {
                id: item.id,
                class: item.class.clone(),
                x: cx,
                y: cy,
                width: cw,
                height: ch,
                text: item.text.clone(),
                style: item.style,
                enabled: true,
                progress_pos: 0,
                progress_range: (0, 100),
                hwnd: 0x20000u64 + item.id as u64,
            });

            log::info!(
                "  Control: id={} class={:?} text='{}' pos=({},{}) size={}x{}",
                item.id, item.class, item.text, cx, cy, cw, ch
            );
        }

        // Store controls in the window
        if let Some(ref mut wm) = state.window_manager {
            wm.set_controls(h, controls);
        }

        (h, px_w, px_h)
    } else {
        // Fallback: create a default 400x300 dialog
        let h = if let Some(ref mut wm) = state.window_manager {
            wm.create_window("Dialog", "Dialog", 0x10CF0000, 0, 0, 400, 300)
        } else {
            0
        };
        (h, 400, 300)
    };

    // Set the dialog procedure as the wndproc
    if dialog_func != 0 {
        if let Some(ref mut wm) = state.window_manager {
            wm.set_window_long_ptr(hwnd, -4, dialog_func);
        }
    }

    // Show the window and render
    if let Some(ref mut wm) = state.window_manager {
        wm.show_window(hwnd);
    }
    state.link_gdi_framebuffer();

    // Render dialog controls
    if let Some(ref mut wm) = state.window_manager {
        wm.render_dialog_controls(hwnd);
        wm.update_display();
    }

    // Remove the queued WM_CREATE since we handle dialog initialization differently
    if let Some(ref mut wm) = state.window_manager {
        wm.remove_queued_create(hwnd);
    }

    // Send WM_INITDIALOG to the dialog proc
    if dialog_func != 0 {
        log::info!("[USER32] Sending WM_INITDIALOG to dlgProc {:#x}", dialog_func);
        match emu.call_pe_callback(dialog_func, &[hwnd, 0x0110, 0, init_param]) {
            Ok(r) => log::info!("[USER32] WM_INITDIALOG returned {}", r),
            Err(e) => log::warn!("[USER32] WM_INITDIALOG failed: {}", e),
        }

        // Re-render after WM_INITDIALOG (dialog proc may have set control text)
        if let Some(ref mut wm) = state.window_manager {
            wm.render_dialog_controls(hwnd);
            wm.update_display();
        }
    }

    emu.set_return_value(hwnd)?;
    Ok(())
}
