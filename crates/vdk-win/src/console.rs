use crate::types::*;
use crate::WinApiError;
use crate::WinState;
use vdk_cpu::Emulator;

use std::io::{self, Write};

/// Console subsystem state for terminal raw mode and input handling.
pub struct ConsoleState {
    #[cfg(unix)]
    saved_termios: Option<libc::termios>,
    pub raw_mode: bool,
}

impl ConsoleState {
    pub fn new() -> Self {
        Self {
            #[cfg(unix)]
            saved_termios: None,
            raw_mode: false,
        }
    }

    /// Enter raw mode: disable canonical mode and echo so we get keypresses immediately.
    /// Uses VMIN=0, VTIME=0 for non-blocking reads without O_NONBLOCK
    /// (O_NONBLOCK would also affect stdout on macOS since they share a file description).
    #[cfg(unix)]
    pub fn enter_raw_mode(&mut self) {
        if self.raw_mode {
            return;
        }
        unsafe {
            let mut termios: libc::termios = std::mem::zeroed();
            if libc::tcgetattr(0, &mut termios) == 0 {
                self.saved_termios = Some(termios);
                let mut raw = termios;
                raw.c_lflag &= !(libc::ICANON | libc::ECHO);
                raw.c_cc[libc::VMIN] = 0;
                raw.c_cc[libc::VTIME] = 0;
                libc::tcsetattr(0, libc::TCSANOW, &raw);
                self.raw_mode = true;
            }
        }
    }

    /// Leave raw mode: restore original terminal settings.
    #[cfg(unix)]
    pub fn leave_raw_mode(&mut self) {
        if let Some(saved) = self.saved_termios.take() {
            unsafe {
                libc::tcsetattr(0, libc::TCSANOW, &saved);
            }
            self.raw_mode = false;
        }
    }

    /// Check if there is input available (non-blocking).
    #[cfg(unix)]
    pub fn peek_input(&self) -> bool {
        unsafe {
            let mut pfd = libc::pollfd {
                fd: 0,
                events: libc::POLLIN,
                revents: 0,
            };
            libc::poll(&mut pfd, 1, 0) > 0 && (pfd.revents & libc::POLLIN) != 0
        }
    }

    /// Read a key from stdin. Translates ANSI escape sequences to Windows VK codes.
    /// Returns (vk_code, ascii_char) or None if no input.
    #[cfg(unix)]
    pub fn read_key(&self) -> Option<(u16, u8)> {
        let mut buf = [0u8; 8];
        let n = unsafe {
            libc::read(0, buf.as_mut_ptr() as *mut libc::c_void, buf.len())
        };
        if n <= 0 {
            return None;
        }
        let n = n as usize;

        // ESC sequence: \x1b[X
        if n >= 3 && buf[0] == 0x1b && buf[1] == b'[' {
            let vk = match buf[2] {
                b'A' => 0x26u16, // VK_UP
                b'B' => 0x28,    // VK_DOWN
                b'C' => 0x27,    // VK_RIGHT
                b'D' => 0x25,    // VK_LEFT
                _ => 0,
            };
            if vk != 0 {
                return Some((vk, 0));
            }
        }

        // Single byte
        let ch = buf[0];
        let vk = match ch {
            b' ' => 0x20,       // VK_SPACE
            b'q' | b'Q' => 0x51, // Q key
            b'p' | b'P' => 0x50, // P key
            0x1b => 0x1B,       // VK_ESCAPE
            0x0d => 0x0D,       // VK_RETURN
            _ => ch as u16,
        };
        Some((vk, ch))
    }
}

impl Drop for ConsoleState {
    fn drop(&mut self) {
        #[cfg(unix)]
        self.leave_raw_mode();
    }
}

// ---------------------------------------------------------------------------
// Console API implementations
// ---------------------------------------------------------------------------

/// kernel32!Sleep
pub fn sleep(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let ms = emu.read_arg(0)? as u64;
    std::thread::sleep(std::time::Duration::from_millis(ms));
    emu.set_return_value(0)?;
    Ok(())
}

/// kernel32!SetConsoleCursorPosition
/// BOOL SetConsoleCursorPosition(HANDLE hConsoleOutput, COORD dwCursorPosition)
/// COORD is packed as a DWORD: low 16 bits = X, high 16 bits = Y
pub fn set_console_cursor_position(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let coord = emu.read_arg(1)? as u32;
    let x = (coord & 0xFFFF) as u16;
    let y = ((coord >> 16) & 0xFFFF) as u16;
    // ANSI escape: \x1b[row;colH (1-based)
    print!("\x1b[{};{}H", y + 1, x + 1);
    let _ = io::stdout().flush();
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

/// kernel32!GetConsoleMode
pub fn get_console_mode(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let mode_ptr = emu.read_arg(1)?;
    // ENABLE_PROCESSED_INPUT (0x1) | ENABLE_LINE_INPUT (0x2)
    if mode_ptr != 0 {
        emu.write_u32(mode_ptr, 0x3)?;
    }
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

/// kernel32!SetConsoleMode
pub fn set_console_mode(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let mode = emu.read_arg(1)? as u32;

    // If ENABLE_LINE_INPUT (0x2) is cleared, enter raw mode
    if mode & 0x2 == 0 {
        state.console.enter_raw_mode();
    }
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

/// kernel32!ReadConsoleInputA — blocking read of one input event
/// BOOL ReadConsoleInputA(HANDLE hConsoleInput, PINPUT_RECORD lpBuffer,
///                         DWORD nLength, LPDWORD lpNumberOfEventsRead)
pub fn read_console_input_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let buffer_ptr = emu.read_arg(1)?;
    let _max_events = emu.read_arg(2)? as u32;
    let events_read_ptr = emu.read_arg(3)?;

    if !state.console.raw_mode {
        state.console.enter_raw_mode();
    }

    // Block until we get a key
    loop {
        if let Some((vk, ch)) = state.console.read_key() {
            // Write KEY_EVENT INPUT_RECORD (20 bytes on x64, but we use 32 for alignment)
            // Offset 0x00: WORD EventType = KEY_EVENT (0x0001)
            // Offset 0x04: BOOL bKeyDown = TRUE
            // Offset 0x08: WORD wRepeatCount = 1
            // Offset 0x0A: WORD wVirtualKeyCode
            // Offset 0x0C: WORD wVirtualScanCode = 0
            // Offset 0x0E: CHAR/WCHAR uChar = ascii
            // Offset 0x10: DWORD dwControlKeyState = 0
            let mut record = vec![0u8; 32];
            // EventType
            record[0] = 0x01;
            record[1] = 0x00;
            // Padding to align Event union at offset 4
            // bKeyDown = TRUE
            record[4] = 1;
            record[5] = 0;
            record[6] = 0;
            record[7] = 0;
            // wRepeatCount = 1
            record[8] = 1;
            record[9] = 0;
            // wVirtualKeyCode
            record[10] = (vk & 0xFF) as u8;
            record[11] = ((vk >> 8) & 0xFF) as u8;
            // wVirtualScanCode = 0
            record[12] = 0;
            record[13] = 0;
            // uChar (AsciiChar)
            record[14] = ch;
            record[15] = 0;
            // dwControlKeyState = 0
            record[16] = 0;
            record[17] = 0;
            record[18] = 0;
            record[19] = 0;

            emu.mem_write(buffer_ptr, &record)?;
            if events_read_ptr != 0 {
                emu.write_u32(events_read_ptr, 1)?;
            }
            emu.set_return_value(TRUE as u64)?;
            return Ok(());
        }
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
}

/// kernel32!PeekConsoleInputA — non-blocking check
pub fn peek_console_input_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let buffer_ptr = emu.read_arg(1)?;
    let _max_events = emu.read_arg(2)? as u32;
    let events_read_ptr = emu.read_arg(3)?;

    if !state.console.raw_mode {
        state.console.enter_raw_mode();
    }

    if state.console.peek_input() {
        if let Some((vk, ch)) = state.console.read_key() {
            let mut record = vec![0u8; 32];
            record[0] = 0x01; // KEY_EVENT
            record[4] = 1;    // bKeyDown
            record[8] = 1;    // wRepeatCount
            record[10] = (vk & 0xFF) as u8;
            record[11] = ((vk >> 8) & 0xFF) as u8;
            record[14] = ch;
            emu.mem_write(buffer_ptr, &record)?;
            if events_read_ptr != 0 {
                emu.write_u32(events_read_ptr, 1)?;
            }
            emu.set_return_value(TRUE as u64)?;
            return Ok(());
        }
    }

    if events_read_ptr != 0 {
        emu.write_u32(events_read_ptr, 0)?;
    }
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

/// kernel32!GetNumberOfConsoleInputEvents
pub fn get_number_of_console_input_events(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let count_ptr = emu.read_arg(1)?;

    if !state.console.raw_mode {
        state.console.enter_raw_mode();
    }

    let count = if state.console.peek_input() { 1u32 } else { 0u32 };
    if count_ptr != 0 {
        emu.write_u32(count_ptr, count)?;
    }
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

/// kernel32!GetConsoleScreenBufferInfo
/// Fills CONSOLE_SCREEN_BUFFER_INFO struct (22 bytes)
pub fn get_console_screen_buffer_info(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let info_ptr = emu.read_arg(1)?;

    // CONSOLE_SCREEN_BUFFER_INFO layout:
    // +0x00: COORD dwSize (cols=80, rows=25)
    // +0x04: COORD dwCursorPosition (0,0)
    // +0x08: WORD wAttributes (0x07 = white on black)
    // +0x0A: SMALL_RECT srWindow (left=0, top=0, right=79, bottom=24)
    // +0x12: COORD dwMaximumWindowSize (80, 25)
    let mut buf = vec![0u8; 22];
    // dwSize: 80 cols, 25 rows
    buf[0] = 80; buf[1] = 0;
    buf[2] = 25; buf[3] = 0;
    // dwCursorPosition: 0, 0
    // wAttributes: 0x07
    buf[8] = 0x07; buf[9] = 0x00;
    // srWindow: left=0, top=0, right=79, bottom=24
    buf[10] = 0; buf[11] = 0;   // Left
    buf[12] = 0; buf[13] = 0;   // Top
    buf[14] = 79; buf[15] = 0;  // Right
    buf[16] = 24; buf[17] = 0;  // Bottom
    // dwMaximumWindowSize: 80, 25
    buf[18] = 80; buf[19] = 0;
    buf[20] = 25; buf[21] = 0;

    emu.mem_write(info_ptr, &buf)?;
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

/// kernel32!SetConsoleTextAttribute
/// Maps Windows CHAR_ATTRIBUTES to ANSI color codes
pub fn set_console_text_attribute(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let attr = emu.read_arg(1)? as u16;

    // Windows console colors (low nibble = foreground, high nibble = background)
    let fg = attr & 0x0F;
    let bg = (attr >> 4) & 0x0F;

    let ansi_fg = win_color_to_ansi_fg(fg);
    let ansi_bg = win_color_to_ansi_bg(bg);

    print!("\x1b[{};{}m", ansi_fg, ansi_bg);
    let _ = io::stdout().flush();

    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

/// kernel32!FillConsoleOutputCharacterA
/// BOOL FillConsoleOutputCharacterA(HANDLE, CHAR cCharacter, DWORD nLength,
///                                   COORD dwWriteCoord, LPDWORD lpNumberOfCharsWritten)
pub fn fill_console_output_character_a(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let ch = (emu.read_arg(1)? & 0xFF) as u8;
    let length = emu.read_arg(2)? as u32;
    let coord = emu.read_arg(3)? as u32;
    let written_ptr = emu.read_arg(4)?;

    let x = (coord & 0xFFFF) as u16;
    let y = ((coord >> 16) & 0xFFFF) as u16;

    // Position cursor and repeat character
    print!("\x1b[{};{}H", y + 1, x + 1);
    let s: String = std::iter::repeat(ch as char).take(length as usize).collect();
    print!("{}", s);
    let _ = io::stdout().flush();

    if written_ptr != 0 {
        emu.write_u32(written_ptr, length)?;
    }
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

/// kernel32!FillConsoleOutputAttribute — stub (just return success)
pub fn fill_console_output_attribute(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let _attr = emu.read_arg(1)?;
    let length = emu.read_arg(2)? as u32;
    let _coord = emu.read_arg(3)?;
    let written_ptr = emu.read_arg(4)?;

    if written_ptr != 0 {
        emu.write_u32(written_ptr, length)?;
    }
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

/// kernel32!SetConsoleCursorInfo — stub to hide/show cursor
pub fn set_console_cursor_info(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let info_ptr = emu.read_arg(1)?;

    if info_ptr != 0 {
        // CONSOLE_CURSOR_INFO: DWORD dwSize, BOOL bVisible
        let visible = emu.read_u32(info_ptr + 4)?;
        if visible == 0 {
            print!("\x1b[?25l"); // hide cursor
        } else {
            print!("\x1b[?25h"); // show cursor
        }
        let _ = io::stdout().flush();
    }

    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

/// kernel32!WriteConsoleOutputCharacterA
pub fn write_console_output_character_a(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let buffer_ptr = emu.read_arg(1)?;
    let length = emu.read_arg(2)? as usize;
    let coord = emu.read_arg(3)? as u32;
    let written_ptr = emu.read_arg(4)?;

    let x = (coord & 0xFFFF) as u16;
    let y = ((coord >> 16) & 0xFFFF) as u16;

    let data = emu.mem_read(buffer_ptr, length)?;
    let text = String::from_utf8_lossy(&data);

    print!("\x1b[{};{}H{}", y + 1, x + 1, text);
    let _ = io::stdout().flush();

    if written_ptr != 0 {
        emu.write_u32(written_ptr, length as u32)?;
    }
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Convert Windows console foreground color (0-15) to ANSI SGR code
fn win_color_to_ansi_fg(color: u16) -> u32 {
    match color {
        0x0 => 30,  // Black
        0x1 => 34,  // Dark Blue
        0x2 => 32,  // Dark Green
        0x3 => 36,  // Dark Cyan
        0x4 => 31,  // Dark Red
        0x5 => 35,  // Dark Magenta
        0x6 => 33,  // Dark Yellow
        0x7 => 37,  // Gray
        0x8 => 90,  // Dark Gray
        0x9 => 94,  // Blue
        0xA => 92,  // Green
        0xB => 96,  // Cyan
        0xC => 91,  // Red
        0xD => 95,  // Magenta
        0xE => 93,  // Yellow
        0xF => 97,  // White
        _ => 37,
    }
}

/// Convert Windows console background color (0-15) to ANSI SGR code
fn win_color_to_ansi_bg(color: u16) -> u32 {
    match color {
        0x0 => 40,
        0x1 => 44,
        0x2 => 42,
        0x3 => 46,
        0x4 => 41,
        0x5 => 45,
        0x6 => 43,
        0x7 => 47,
        0x8 => 100,
        0x9 => 104,
        0xA => 102,
        0xB => 106,
        0xC => 101,
        0xD => 105,
        0xE => 103,
        0xF => 107,
        _ => 40,
    }
}
