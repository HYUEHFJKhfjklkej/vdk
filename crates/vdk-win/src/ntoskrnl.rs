use crate::dispatch::ApiResult;
use crate::WinState;
use vdk_cpu::Emulator;
use vdk_cpu::Prot;

/// Dispatch an NT syscall by number.
///
/// Syscall numbers are read from EAX. Arguments follow the Windows x64 ABI:
/// RCX, RDX, R8, R9, then stack.
///
/// NT kernel syscalls (ntdll) are in the range 0x0000-0x0FFF.
/// Win32k syscalls (win32u/user32/gdi32) are in the range 0x1000+.
pub fn dispatch_syscall(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let syscall_num = emu.saved_state.rax as u32;

    if state.trace_api {
        log::info!("[SYSCALL] #{:#x}", syscall_num);
    }

    match syscall_num {
        // ── NT Kernel syscalls ──────────────────────────────────────────

        // NtAllocateVirtualMemory
        0x0018 => nt_allocate_virtual_memory(emu, state),
        // NtFreeVirtualMemory
        0x001E => nt_free_virtual_memory(emu, state),
        // NtProtectVirtualMemory
        0x0050 => nt_protect_virtual_memory(emu, state),
        // NtClose
        0x000F => nt_close(emu, state),
        // NtQueryInformationProcess
        0x0019 => nt_stub_success(emu, "NtQueryInformationProcess"),
        // NtQuerySystemInformation
        0x0036 => nt_stub_success(emu, "NtQuerySystemInformation"),
        // NtQueryVirtualMemory
        0x0023 => nt_query_virtual_memory(emu, state),
        // NtSetInformationThread
        0x000D => nt_stub_success(emu, "NtSetInformationThread"),
        // NtQueryInformationThread
        0x0025 => nt_stub_success(emu, "NtQueryInformationThread"),
        // NtSetEvent
        0x000E => nt_stub_success(emu, "NtSetEvent"),
        // NtWaitForSingleObject
        0x0004 => nt_stub_success(emu, "NtWaitForSingleObject"),
        // NtDelayExecution (Sleep)
        0x0034 => nt_delay_execution(emu),
        // NtCreateEvent
        0x0048 => nt_create_event(emu, state),
        // NtQueryPerformanceCounter
        0x0031 => nt_query_performance_counter(emu),
        // NtFlushBuffersFile
        0x004B => nt_stub_success(emu, "NtFlushBuffersFile"),
        // NtCreateSection
        0x004A => nt_stub_success(emu, "NtCreateSection"),
        // NtMapViewOfSection
        0x0028 => nt_stub_success(emu, "NtMapViewOfSection"),

        // ── Win32k User syscalls (0x1000+) ──────────────────────────────

        // NtUserRegisterClassExWOW
        0x1066 => nt_user_register_class(emu, state),
        // NtUserCreateWindowEx
        0x107B => nt_user_create_window_ex(emu, state),
        // NtUserShowWindow
        0x1098 => nt_user_show_window(emu, state),
        // NtUserGetMessage
        0x108E => nt_user_get_message(emu, state),
        // NtUserTranslateMessage
        0x1096 => nt_user_translate_message(emu),
        // NtUserDispatchMessage
        0x1099 => nt_user_dispatch_message(emu, state),
        // NtUserDefWindowProc
        0x104E => nt_user_def_window_proc(emu, state),
        // NtUserDestroyWindow
        0x106C => nt_user_destroy_window(emu, state),
        // NtUserPostQuitMessage
        0x109D => nt_user_post_quit_message(emu, state),
        // NtUserGetDC
        0x1082 => nt_user_get_dc(emu, state),
        // NtUserReleaseDC
        0x108B => nt_user_release_dc(emu),
        // NtUserUpdateWindow
        0x109E => nt_user_update_window(emu),
        // NtUserBeginPaint
        0x1070 => nt_user_begin_paint(emu, state),
        // NtUserEndPaint
        0x1078 => nt_user_end_paint(emu),
        // NtUserFillRect
        0x107A => nt_gdi_fill_rect(emu, state),
        // NtUserInvalidateRect
        0x1085 => nt_stub_success(emu, "NtUserInvalidateRect"),
        // NtUserSetWindowPos
        0x109A => nt_stub_success(emu, "NtUserSetWindowPos"),
        // NtUserMoveWindow
        0x1090 => nt_stub_success(emu, "NtUserMoveWindow"),
        // NtUserSetTimer
        0x109C => nt_stub_success(emu, "NtUserSetTimer"),
        // NtUserKillTimer
        0x108A => nt_stub_success(emu, "NtUserKillTimer"),
        // NtUserPeekMessage
        0x108F => nt_user_peek_message(emu, state),
        // NtUserCallNoParam
        0x1072 => nt_stub_success(emu, "NtUserCallNoParam"),
        // NtUserCallOneParam
        0x1073 => nt_stub_success(emu, "NtUserCallOneParam"),
        // NtUserCallTwoParam
        0x1074 => nt_stub_success(emu, "NtUserCallTwoParam"),
        // NtUserGetClassInfoEx
        0x1080 => nt_stub_success(emu, "NtUserGetClassInfoEx"),
        // NtUserSetCursor
        0x109B => nt_stub_success(emu, "NtUserSetCursor"),
        // NtUserGetCursorInfo
        0x107F => nt_stub_success(emu, "NtUserGetCursorInfo"),
        // NtUserLoadCursorA (common)
        0x1088 => nt_stub_success(emu, "NtUserLoadCursor"),
        // NtUserLoadIconA
        0x1089 => nt_stub_success(emu, "NtUserLoadIcon"),
        // NtUserGetSystemMetrics
        0x1083 => nt_user_get_system_metrics(emu),

        // ── Win32k GDI syscalls ─────────────────────────────────────────

        // NtGdiCreateCompatibleDC
        0x1300 => nt_gdi_create_compatible_dc(emu, state),
        // NtGdiDeleteObjectApp
        0x1301 => nt_gdi_delete_object(emu, state),
        // NtGdiSelectObject / NtGdiSelectBitmap etc
        0x1302 => nt_stub_success(emu, "NtGdiSelectObject"),
        // NtGdiExtTextOutW
        0x1320 => nt_gdi_ext_text_out(emu, state),
        // NtGdiBitBlt
        0x1310 => nt_gdi_bit_blt(emu, state),
        // NtGdiCreateSolidBrush
        0x1303 => nt_gdi_create_solid_brush(emu, state),
        // NtGdiPatBlt
        0x1311 => nt_gdi_pat_blt(emu, state),
        // NtGdiSetTextColor
        0x1321 => nt_gdi_set_text_color(emu, state),
        // NtGdiSetBkColor
        0x1322 => nt_gdi_set_bk_color(emu, state),
        // NtGdiSetBkMode
        0x1323 => nt_gdi_set_bk_mode(emu, state),

        _ => {
            log::warn!("[SYSCALL] Unimplemented syscall #{:#x}", syscall_num);
            // STATUS_NOT_IMPLEMENTED
            emu.set_return_value(0xC000_0002)?;
            Ok(())
        }
    }
}

// ── NT Kernel stubs ──────────────────────────────────────────────────────

fn nt_stub_success(emu: &mut Emulator, name: &str) -> ApiResult {
    log::debug!("[SYSCALL] {} -> STATUS_SUCCESS (stub)", name);
    emu.set_return_value(0)?; // STATUS_SUCCESS
    Ok(())
}

fn nt_allocate_virtual_memory(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    // NTSTATUS NtAllocateVirtualMemory(
    //   HANDLE ProcessHandle,     RCX
    //   PVOID *BaseAddress,       RDX -> pointer to base
    //   ULONG_PTR ZeroBits,       R8
    //   PSIZE_T RegionSize,       R9 -> pointer to size
    //   ULONG AllocationType,     [RSP+0x28]
    //   ULONG Protect             [RSP+0x30]
    // )
    let base_addr_ptr = emu.saved_state.rdx;
    let region_size_ptr = emu.saved_state.r9;
    let alloc_type = emu.read_arg(4)? as u32;
    let protect = emu.read_arg(5)? as u32;

    let mut base = emu.read_u64(base_addr_ptr)?;
    let mut size = emu.read_u64(region_size_ptr)?;

    // Align size to page boundary
    size = (size + 0xFFF) & !0xFFF;

    if base == 0 {
        // Allocate from address space
        let alloc_type = vdk_mem::AllocationType::from_bits_truncate(alloc_type);
        let protection = vdk_mem::Protection::from_bits_truncate(protect);
        match state.address_space.alloc(None, size, alloc_type, protection) {
            Ok(allocated_base) => {
                base = allocated_base;
                let perms = nt_protect_to_prot(protect);
                let _ = emu.mem_map(base, size as usize, perms);
                let zeros = vec![0u8; size as usize];
                let _ = emu.mem_write(base, &zeros);
            }
            Err(_) => {
                emu.set_return_value(0xC000_0018)?; // STATUS_NO_MEMORY
                return Ok(());
            }
        }
    } else {
        let perms = nt_protect_to_prot(protect);
        let _ = emu.mem_map(base, size as usize, perms);
    }

    emu.write_u64(base_addr_ptr, base)?;
    emu.write_u64(region_size_ptr, size)?;
    emu.set_return_value(0)?; // STATUS_SUCCESS
    Ok(())
}

fn nt_free_virtual_memory(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let base_addr_ptr = emu.saved_state.rdx;
    let base = emu.read_u64(base_addr_ptr)?;
    let _ = state.address_space.free(base);
    emu.set_return_value(0)?;
    Ok(())
}

fn nt_protect_virtual_memory(emu: &mut Emulator, _state: &mut WinState) -> ApiResult {
    // NtProtectVirtualMemory(ProcessHandle, BaseAddress*, RegionSize*, NewProtect, OldProtect*)
    let base_addr_ptr = emu.saved_state.rdx;
    let region_size_ptr = emu.saved_state.r9;
    let new_protect = emu.read_arg(4)? as u32;
    let old_protect_ptr = emu.read_arg(5)?;

    let base = emu.read_u64(base_addr_ptr)?;
    let size = emu.read_u64(region_size_ptr)?;
    let perms = nt_protect_to_prot(new_protect);

    let _ = emu.mem_protect(base, size as usize, perms);
    if old_protect_ptr != 0 {
        emu.write_u32(old_protect_ptr, 0x04)?; // PAGE_READWRITE as old
    }
    emu.set_return_value(0)?;
    Ok(())
}

fn nt_close(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let handle = emu.saved_state.rcx;
    let _ = state.handles.remove(handle);
    emu.set_return_value(0)?;
    Ok(())
}

fn nt_query_virtual_memory(emu: &mut Emulator, _state: &mut WinState) -> ApiResult {
    // Return basic info — committed, readable
    let _process = emu.saved_state.rcx;
    let _base_addr = emu.saved_state.rdx;
    let _info_class = emu.saved_state.r8;
    let buffer = emu.saved_state.r9;
    let buffer_size = emu.read_arg(4)?;
    let return_length_ptr = emu.read_arg(5)?;

    if buffer != 0 && buffer_size >= 48 {
        // MEMORY_BASIC_INFORMATION (48 bytes on x64)
        let mut info = vec![0u8; 48];
        // State = MEM_COMMIT (0x1000)
        info[24..28].copy_from_slice(&0x1000u32.to_le_bytes());
        // Protect = PAGE_READWRITE (0x04)
        info[28..32].copy_from_slice(&0x04u32.to_le_bytes());
        // Type = MEM_PRIVATE (0x20000)
        info[32..36].copy_from_slice(&0x20000u32.to_le_bytes());
        emu.mem_write(buffer, &info)?;
    }

    if return_length_ptr != 0 {
        emu.write_u64(return_length_ptr, 48)?;
    }
    emu.set_return_value(0)?;
    Ok(())
}

fn nt_delay_execution(emu: &mut Emulator) -> ApiResult {
    // NtDelayExecution(Alertable, DelayInterval*)
    // Simple stub: just return immediately
    emu.set_return_value(0)?;
    Ok(())
}

fn nt_create_event(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    // Return a fake event handle
    let handle_ptr = emu.saved_state.rcx;
    let handle = state.handles.insert(crate::handle_table::HandleObject::Heap { base: 0 });
    if handle_ptr != 0 {
        emu.write_u64(handle_ptr, handle)?;
    }
    emu.set_return_value(0)?;
    Ok(())
}

fn nt_query_performance_counter(emu: &mut Emulator) -> ApiResult {
    let counter_ptr = emu.saved_state.rcx;
    let freq_ptr = emu.saved_state.rdx;

    let counter: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64 / 100)
        .unwrap_or(0);

    if counter_ptr != 0 {
        emu.write_u64(counter_ptr, counter)?;
    }
    if freq_ptr != 0 {
        emu.write_u64(freq_ptr, 10_000_000)?;
    }
    emu.set_return_value(0)?;
    Ok(())
}

// ── Win32k User syscalls ────────────────────────────────────────────────

fn nt_user_register_class(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    // We receive a WNDCLASSEXW structure pointer
    // For now, just extract the wndproc and class name, store in WinState
    let wndclassex_ptr = emu.saved_state.rcx;

    // WNDCLASSEXW layout:
    // +0x00: cbSize (UINT)
    // +0x04: style (UINT)
    // +0x08: lpfnWndProc (WNDPROC) -- 8 bytes on x64
    // +0x10: cbClsExtra (int)
    // +0x14: cbWndExtra (int)
    // +0x18: hInstance (HINSTANCE)
    // +0x20: hIcon
    // +0x28: hCursor
    // +0x30: hbrBackground
    // +0x38: lpszMenuName
    // +0x40: lpszClassName -> LPCWSTR
    // +0x48: hIconSm

    let wndproc = emu.read_u64(wndclassex_ptr + 0x08)?;
    let class_name_ptr = emu.read_u64(wndclassex_ptr + 0x40)?;
    let class_name = if class_name_ptr != 0 {
        emu.read_wide_string(class_name_ptr, 256)?
    } else {
        "UnknownClass".to_string()
    };

    log::info!(
        "[SYSCALL] NtUserRegisterClassEx: class={}, wndproc={:#x}",
        class_name,
        wndproc
    );

    if let Some(ref mut wm) = state.window_manager {
        wm.register_class(&class_name, wndproc);
    }

    // Return an atom (non-zero = success)
    emu.set_return_value(0xC001)?;
    Ok(())
}

fn nt_user_create_window_ex(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    // Simplified: extract essential parameters
    // CreateWindowEx has many parameters; we read the key ones
    let _ex_style = emu.saved_state.rcx as u32;
    let class_name_ptr = emu.saved_state.rdx;
    let window_name_ptr = emu.saved_state.r8;
    let style = emu.saved_state.r9 as u32;
    let x = emu.read_arg(4)? as i32;
    let y = emu.read_arg(5)? as i32;
    let width = emu.read_arg(6)? as i32;
    let height = emu.read_arg(7)? as i32;

    let class_name = if class_name_ptr != 0 && class_name_ptr < 0x10000 {
        format!("Atom_{}", class_name_ptr)
    } else if class_name_ptr != 0 {
        emu.read_wide_string(class_name_ptr, 256)?
    } else {
        String::new()
    };

    let window_name = if window_name_ptr != 0 {
        emu.read_wide_string(window_name_ptr, 256)?
    } else {
        String::new()
    };

    // Use default size if CW_USEDEFAULT
    let width = if width == 0x80000000u32 as i32 { 800 } else { width };
    let height = if height == 0x80000000u32 as i32 { 600 } else { height };
    let x = if x == 0x80000000u32 as i32 { 100 } else { x };
    let y = if y == 0x80000000u32 as i32 { 100 } else { y };

    log::info!(
        "[SYSCALL] NtUserCreateWindowEx: class={}, title={}, {}x{} at ({},{})",
        class_name, window_name, width, height, x, y
    );

    let hwnd = if let Some(ref mut wm) = state.window_manager {
        wm.create_window(
            &class_name,
            &window_name,
            style,
            x,
            y,
            width as u32,
            height as u32,
        )
    } else {
        0
    };

    emu.set_return_value(hwnd)?;
    Ok(())
}

fn nt_user_show_window(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let hwnd = emu.saved_state.rcx;
    let _cmd_show = emu.saved_state.rdx as u32;

    if let Some(ref mut wm) = state.window_manager {
        wm.show_window(hwnd);
    }

    emu.set_return_value(1)?; // TRUE
    Ok(())
}

fn nt_user_get_message(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let msg_ptr = emu.saved_state.rcx;
    let _hwnd_filter = emu.saved_state.rdx;
    let _msg_filter_min = emu.saved_state.r8 as u32;
    let _msg_filter_max = emu.saved_state.r9 as u32;

    let msg = if let Some(ref mut wm) = state.window_manager {
        wm.get_message()
    } else {
        None
    };

    if let Some(msg) = msg {
        // Write MSG structure (48 bytes on x64):
        // +0x00: HWND (8)
        // +0x08: UINT message (4)
        // +0x10: WPARAM (8)
        // +0x18: LPARAM (8)
        // +0x20: DWORD time (4)
        // +0x24: POINT pt (8)
        emu.write_u64(msg_ptr + 0x00, msg.hwnd)?;
        emu.write_u32(msg_ptr + 0x08, msg.message)?;
        emu.write_u64(msg_ptr + 0x10, msg.wparam)?;
        emu.write_u64(msg_ptr + 0x18, msg.lparam)?;
        emu.write_u32(msg_ptr + 0x20, 0)?; // time
        emu.write_u32(msg_ptr + 0x24, 0)?; // pt.x
        emu.write_u32(msg_ptr + 0x28, 0)?; // pt.y

        // GetMessage returns 0 for WM_QUIT, -1 for error, positive otherwise
        if msg.message == 0x0012 {
            // WM_QUIT
            emu.set_return_value(0)?;
        } else {
            emu.set_return_value(1)?;
        }
    } else {
        // No message, return WM_QUIT
        emu.write_u64(msg_ptr + 0x00, 0)?;
        emu.write_u32(msg_ptr + 0x08, 0x0012)?; // WM_QUIT
        emu.write_u64(msg_ptr + 0x10, 0)?;
        emu.write_u64(msg_ptr + 0x18, 0)?;
        emu.set_return_value(0)?;
    }
    Ok(())
}

fn nt_user_peek_message(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let msg_ptr = emu.saved_state.rcx;
    let _hwnd_filter = emu.saved_state.rdx;
    let _msg_filter_min = emu.saved_state.r8 as u32;
    let _msg_filter_max = emu.saved_state.r9 as u32;
    let _remove_msg = emu.read_arg(4)? as u32;

    let has_msg = if let Some(ref mut wm) = state.window_manager {
        if let Some(msg) = wm.peek_message() {
            if msg_ptr != 0 {
                emu.write_u64(msg_ptr + 0x00, msg.hwnd)?;
                emu.write_u32(msg_ptr + 0x08, msg.message)?;
                emu.write_u64(msg_ptr + 0x10, msg.wparam)?;
                emu.write_u64(msg_ptr + 0x18, msg.lparam)?;
            }
            true
        } else {
            false
        }
    } else {
        false
    };

    emu.set_return_value(if has_msg { 1 } else { 0 })?;
    Ok(())
}

fn nt_user_translate_message(emu: &mut Emulator) -> ApiResult {
    // No-op for now
    emu.set_return_value(0)?;
    Ok(())
}

fn nt_user_dispatch_message(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let msg_ptr = emu.saved_state.rcx;

    let hwnd = emu.read_u64(msg_ptr + 0x00)?;
    let message = emu.read_u32(msg_ptr + 0x08)?;
    let wparam = emu.read_u64(msg_ptr + 0x10)?;
    let lparam = emu.read_u64(msg_ptr + 0x18)?;

    // Find the WndProc for this window
    let wndproc = if let Some(ref wm) = state.window_manager {
        wm.get_wndproc(hwnd)
    } else {
        0
    };

    if wndproc != 0 {
        // Call the PE WndProc: LRESULT WndProc(HWND, UINT, WPARAM, LPARAM)
        let result = emu.call_pe_callback(wndproc, &[hwnd, message as u64, wparam, lparam])?;
        emu.set_return_value(result)?;
    } else {
        emu.set_return_value(0)?;
    }
    Ok(())
}

fn nt_user_def_window_proc(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let hwnd = emu.saved_state.rcx;
    let msg = emu.saved_state.rdx as u32;
    let _wparam = emu.saved_state.r8;
    let _lparam = emu.saved_state.r9;

    match msg {
        0x0002 => {
            // WM_DESTROY -> PostQuitMessage(0)
            if let Some(ref mut wm) = state.window_manager {
                wm.post_quit_message(0);
            }
            emu.set_return_value(0)?;
        }
        0x0010 => {
            // WM_CLOSE -> DestroyWindow
            if let Some(ref mut wm) = state.window_manager {
                wm.destroy_window(hwnd);
            }
            emu.set_return_value(0)?;
        }
        0x000F => {
            // WM_PAINT -> return 0
            emu.set_return_value(0)?;
        }
        _ => {
            emu.set_return_value(0)?;
        }
    }
    Ok(())
}

fn nt_user_destroy_window(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let hwnd = emu.saved_state.rcx;
    if let Some(ref mut wm) = state.window_manager {
        wm.destroy_window(hwnd);
    }
    emu.set_return_value(1)?;
    Ok(())
}

fn nt_user_post_quit_message(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let exit_code = emu.saved_state.rcx as i32;
    if let Some(ref mut wm) = state.window_manager {
        wm.post_quit_message(exit_code);
    }
    emu.set_return_value(0)?;
    Ok(())
}

fn nt_user_get_dc(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let hwnd = emu.saved_state.rcx;
    let hdc = if let Some(ref mut gdi) = state.gdi {
        gdi.get_dc(hwnd)
    } else {
        0
    };
    emu.set_return_value(hdc)?;
    Ok(())
}

fn nt_user_release_dc(emu: &mut Emulator) -> ApiResult {
    // No-op
    emu.set_return_value(1)?;
    Ok(())
}

fn nt_user_update_window(emu: &mut Emulator) -> ApiResult {
    emu.set_return_value(1)?;
    Ok(())
}

fn nt_user_begin_paint(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let hwnd = emu.saved_state.rcx;
    let paintstruct_ptr = emu.saved_state.rdx;

    let hdc = if let Some(ref mut gdi) = state.gdi {
        gdi.get_dc(hwnd)
    } else {
        0
    };

    // Fill PAINTSTRUCT (72 bytes on x64):
    // +0x00: HDC hdc (8)
    // +0x08: BOOL fErase (4)
    // +0x0C: RECT rcPaint (16: left, top, right, bottom as i32)
    // +0x1C: BOOL fRestore (4)
    // +0x20: BOOL fIncUpdate (4)
    // +0x24: BYTE rgbReserved[32]
    if paintstruct_ptr != 0 {
        emu.write_u64(paintstruct_ptr + 0x00, hdc)?;
        emu.write_u32(paintstruct_ptr + 0x08, 1)?; // fErase = TRUE
        // rcPaint = full client area
        emu.write_u32(paintstruct_ptr + 0x0C, 0)?; // left
        emu.write_u32(paintstruct_ptr + 0x10, 0)?; // top
        emu.write_u32(paintstruct_ptr + 0x14, 800)?; // right
        emu.write_u32(paintstruct_ptr + 0x18, 600)?; // bottom
    }

    emu.set_return_value(hdc)?;
    Ok(())
}

fn nt_user_end_paint(emu: &mut Emulator) -> ApiResult {
    emu.set_return_value(1)?;
    Ok(())
}

fn nt_user_get_system_metrics(emu: &mut Emulator) -> ApiResult {
    let index = emu.saved_state.rcx as u32;
    let value = match index {
        0 => 1920,  // SM_CXSCREEN
        1 => 1080,  // SM_CYSCREEN
        _ => 0,
    };
    emu.set_return_value(value)?;
    Ok(())
}

// ── Win32k GDI syscalls ─────────────────────────────────────────────────

fn nt_gdi_create_compatible_dc(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let _hdc = emu.saved_state.rcx;
    let hdc = if let Some(ref mut gdi) = state.gdi {
        gdi.create_compatible_dc()
    } else {
        0
    };
    emu.set_return_value(hdc)?;
    Ok(())
}

fn nt_gdi_delete_object(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let handle = emu.saved_state.rcx;
    if let Some(ref mut gdi) = state.gdi {
        gdi.delete_object(handle);
    }
    emu.set_return_value(1)?;
    Ok(())
}

fn nt_gdi_ext_text_out(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let hdc = emu.saved_state.rcx;
    let x = emu.saved_state.rdx as i32;
    let y = emu.saved_state.r8 as i32;
    let _options = emu.saved_state.r9 as u32;
    let string_ptr = emu.read_arg(5)?;
    let count = emu.read_arg(6)? as usize;

    if string_ptr != 0 && count > 0 {
        let text = emu.read_wide_string(string_ptr, count)?;
        log::debug!("[GDI] ExtTextOut: hdc={:#x} ({},{}) \"{}\"", hdc, x, y, text);

        if let Some(ref mut gdi) = state.gdi {
            gdi.text_out(hdc, x, y, &text);
        }
    }

    emu.set_return_value(1)?;
    Ok(())
}

fn nt_gdi_bit_blt(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let hdc_dest = emu.saved_state.rcx;
    let x_dest = emu.saved_state.rdx as i32;
    let y_dest = emu.saved_state.r8 as i32;
    let width = emu.saved_state.r9 as i32;
    let height = emu.read_arg(4)? as i32;
    let hdc_src = emu.read_arg(5)?;
    let x_src = emu.read_arg(6)? as i32;
    let y_src = emu.read_arg(7)? as i32;

    log::debug!(
        "[GDI] BitBlt: dest={:#x} ({},{}) {}x{} src={:#x} ({},{})",
        hdc_dest, x_dest, y_dest, width, height, hdc_src, x_src, y_src
    );

    if let Some(ref mut gdi) = state.gdi {
        gdi.bit_blt(hdc_dest, x_dest, y_dest, width, height, hdc_src, x_src, y_src);
    }

    emu.set_return_value(1)?;
    Ok(())
}

fn nt_gdi_create_solid_brush(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let color = emu.saved_state.rcx as u32;
    let handle = if let Some(ref mut gdi) = state.gdi {
        gdi.create_solid_brush(color)
    } else {
        0
    };
    emu.set_return_value(handle)?;
    Ok(())
}

fn nt_gdi_pat_blt(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let hdc = emu.saved_state.rcx;
    let x = emu.saved_state.rdx as i32;
    let y = emu.saved_state.r8 as i32;
    let width = emu.saved_state.r9 as i32;
    let height = emu.read_arg(4)? as i32;

    if let Some(ref mut gdi) = state.gdi {
        gdi.pat_blt(hdc, x, y, width, height);
    }

    emu.set_return_value(1)?;
    Ok(())
}

fn nt_gdi_fill_rect(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let hdc = emu.saved_state.rcx;
    let rect_ptr = emu.saved_state.rdx;
    let brush = emu.saved_state.r8;

    if rect_ptr != 0 {
        let left = emu.read_u32(rect_ptr)? as i32;
        let top = emu.read_u32(rect_ptr + 4)? as i32;
        let right = emu.read_u32(rect_ptr + 8)? as i32;
        let bottom = emu.read_u32(rect_ptr + 12)? as i32;

        if let Some(ref mut gdi) = state.gdi {
            gdi.fill_rect(hdc, left, top, right - left, bottom - top, brush);
        }
    }

    emu.set_return_value(1)?;
    Ok(())
}

fn nt_gdi_set_text_color(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let hdc = emu.saved_state.rcx;
    let color = emu.saved_state.rdx as u32;
    let old_color = if let Some(ref mut gdi) = state.gdi {
        gdi.set_text_color(hdc, color)
    } else {
        0
    };
    emu.set_return_value(old_color as u64)?;
    Ok(())
}

fn nt_gdi_set_bk_color(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let hdc = emu.saved_state.rcx;
    let color = emu.saved_state.rdx as u32;
    let old_color = if let Some(ref mut gdi) = state.gdi {
        gdi.set_bk_color(hdc, color)
    } else {
        0
    };
    emu.set_return_value(old_color as u64)?;
    Ok(())
}

fn nt_gdi_set_bk_mode(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let hdc = emu.saved_state.rcx;
    let mode = emu.saved_state.rdx as u32;
    let old_mode = if let Some(ref mut gdi) = state.gdi {
        gdi.set_bk_mode(hdc, mode)
    } else {
        0
    };
    emu.set_return_value(old_mode as u64)?;
    Ok(())
}

// ── Helpers ─────────────────────────────────────────────────────────────

fn nt_protect_to_prot(protect: u32) -> Prot {
    match protect {
        0x01 => Prot::NONE,                        // PAGE_NOACCESS
        0x02 => Prot::READ,                        // PAGE_READONLY
        0x04 => Prot::READ | Prot::WRITE,          // PAGE_READWRITE
        0x08 => Prot::READ | Prot::WRITE,          // PAGE_WRITECOPY
        0x10 => Prot::READ | Prot::EXEC,           // PAGE_EXECUTE
        0x20 => Prot::READ | Prot::EXEC,           // PAGE_EXECUTE_READ
        0x40 => Prot::READ | Prot::WRITE,          // PAGE_EXECUTE_READWRITE (W^X: RW)
        0x80 => Prot::READ | Prot::WRITE,          // PAGE_EXECUTE_WRITECOPY (W^X: RW)
        _ => Prot::READ | Prot::WRITE,
    }
}
