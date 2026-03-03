use crate::{WinApiError, WinState};
use crate::types::*;
use vdk_cpu::Emulator;
use vdk_cpu::RegisterX86;

pub type ApiResult = Result<(), WinApiError>;
pub type ApiHandler = fn(&mut Emulator, &mut WinState) -> ApiResult;

/// Map POSIX errno to Winsock error code.
fn posix_to_wsa_error(errno: i32) -> u32 {
    match errno {
        libc::ECONNREFUSED => 10061,  // WSAECONNREFUSED
        libc::ETIMEDOUT => 10060,     // WSAETIMEDOUT
        libc::ENETUNREACH => 10051,   // WSAENETUNREACH
        libc::EHOSTUNREACH => 10065,  // WSAEHOSTUNREACH
        libc::EADDRINUSE => 10048,    // WSAEADDRINUSE
        libc::EADDRNOTAVAIL => 10049, // WSAEADDRNOTAVAIL
        libc::ECONNRESET => 10054,    // WSAECONNRESET
        libc::EISCONN => 10056,       // WSAEISCONN
        libc::ENOTCONN => 10057,      // WSAENOTCONN
        libc::EWOULDBLOCK => 10035,   // WSAEWOULDBLOCK
        libc::EINPROGRESS => 10036,   // WSAEINPROGRESS
        libc::EALREADY => 10037,      // WSAEALREADY
        libc::EACCES => 10013,        // WSAEACCES
        _ => 10000 + errno as u32,    // generic mapping
    }
}

/// Convert a macOS POSIX path back to a Windows-style path using VirtualFs drive mappings.
fn posix_to_win_path(fs: &vdk_fs::VirtualFs, posix: &str) -> String {
    // Try each mounted drive and see if the posix path starts with its host dir
    for drive_letter in ['C', 'D', 'E', 'F'] {
        if let Some(host_root) = fs.drives().resolve(drive_letter) {
            let root_str = host_root.to_string_lossy();
            let root_str = root_str.trim_end_matches('/');
            if posix.starts_with(&*root_str) {
                let remainder = &posix[root_str.len()..];
                let win_remainder = remainder.replace('/', "\\");
                return format!("{}:{}", drive_letter, if win_remainder.is_empty() { "\\".to_string() } else { win_remainder });
            }
        }
    }
    // Fallback: just use C:\ prefix
    format!("C:{}", posix.replace('/', "\\"))
}

/// Special thunk ID that indicates a syscall dispatch (not a normal API thunk).
/// This is set by the syscall trampoline dispatch callback in main.rs.
pub const SYSCALL_THUNK_ID: u64 = 0xFFFF_FFFF_DEAD_BEEF;

/// Dispatch an API call by thunk ID.
/// Reads the thunk ID from RAX, looks up the function, calls the handler.
pub fn dispatch_api(emu: &mut Emulator, state: &mut WinState) -> ApiResult {
    let thunk_id = emu.reg_read(RegisterX86::RAX).map_err(WinApiError::Cpu)?;

    // Check if this is a syscall dispatch (routed via the syscall trampoline)
    if thunk_id == SYSCALL_THUNK_ID {
        return crate::ntoskrnl::dispatch_syscall(emu, state);
    }

    let (dll_name, func_name) = match emu.thunks.lookup(thunk_id) {
        Some(names) => (names.0.clone(), names.1.clone()),
        None => {
            log::warn!("Unknown thunk ID: {}", thunk_id);
            emu.set_return_value(0)?;
            return Ok(());
        }
    };

    if state.trace_api {
        log::info!("[API] {}!{}", dll_name, func_name);
    }
    log::trace!("[TRACE] {}!{} args=[{:#x}, {:#x}, {:#x}, {:#x}]",
        dll_name, func_name,
        emu.saved_state.rcx, emu.saved_state.rdx,
        emu.saved_state.r8, emu.saved_state.r9);

    let dll_lower = dll_name.to_lowercase();
    let dll_lower = dll_lower.trim_end_matches(".dll");

    match (dll_lower, func_name.as_str()) {
        // kernel32 / kernelbase
        ("kernel32" | "kernelbase", "GetModuleHandleA") => {
            crate::kernel32::get_module_handle_a(emu, state)
        }
        ("kernel32" | "kernelbase", "GetModuleHandleW") => {
            crate::kernel32::get_module_handle_w(emu, state)
        }
        ("kernel32" | "kernelbase", "LoadLibraryA") => {
            crate::kernel32::load_library_a(emu, state)
        }
        ("kernel32" | "kernelbase", "LoadLibraryW") => {
            crate::kernel32::load_library_w(emu, state)
        }
        ("kernel32" | "kernelbase", "LoadLibraryExA") => {
            crate::kernel32::load_library_a(emu, state)
        }
        ("kernel32" | "kernelbase", "LoadLibraryExW") => {
            crate::kernel32::load_library_w(emu, state)
        }
        ("kernel32" | "kernelbase", "GetProcAddress") => {
            crate::kernel32::get_proc_address(emu, state)
        }
        ("kernel32" | "kernelbase", "VirtualAlloc") => {
            crate::kernel32::virtual_alloc(emu, state)
        }
        ("kernel32" | "kernelbase", "VirtualFree") => {
            crate::kernel32::virtual_free(emu, state)
        }
        ("kernel32" | "kernelbase", "VirtualProtect") => {
            crate::kernel32::virtual_protect(emu, state)
        }
        ("kernel32" | "kernelbase", "VirtualQuery") => {
            crate::kernel32::virtual_query(emu, state)
        }
        ("kernel32" | "kernelbase", "GetLastError") => {
            crate::kernel32::get_last_error(emu, state)
        }
        ("kernel32" | "kernelbase", "SetLastError") => {
            crate::kernel32::set_last_error(emu, state)
        }
        ("kernel32" | "kernelbase", "HeapAlloc") => {
            crate::kernel32::heap_alloc(emu, state)
        }
        ("kernel32" | "kernelbase", "HeapFree") => {
            crate::kernel32::heap_free(emu, state)
        }
        ("kernel32" | "kernelbase", "HeapReAlloc") => {
            crate::kernel32::heap_realloc(emu, state)
        }
        ("kernel32" | "kernelbase", "HeapSize") => {
            crate::kernel32::heap_size(emu, state)
        }
        ("kernel32" | "kernelbase", "GetProcessHeap") => {
            crate::kernel32::get_process_heap(emu, state)
        }
        ("kernel32" | "kernelbase", "HeapCreate") => {
            crate::kernel32::heap_create(emu, state)
        }
        ("kernel32" | "kernelbase", "GetStdHandle") => {
            crate::kernel32::get_std_handle(emu, state)
        }
        ("kernel32" | "kernelbase", "WriteConsoleA") => {
            crate::kernel32::write_console_a(emu, state)
        }
        ("kernel32" | "kernelbase", "WriteConsoleW") => {
            crate::kernel32::write_console_w(emu, state)
        }
        ("kernel32" | "kernelbase", "CreateFileA") => {
            crate::kernel32::create_file_a(emu, state)
        }
        ("kernel32" | "kernelbase", "CreateFileW") => {
            crate::kernel32::create_file_w(emu, state)
        }
        ("kernel32" | "kernelbase", "ReadFile") => {
            crate::kernel32::read_file(emu, state)
        }
        ("kernel32" | "kernelbase", "WriteFile") => {
            crate::kernel32::write_file(emu, state)
        }
        ("kernel32" | "kernelbase", "CloseHandle") => {
            crate::kernel32::close_handle(emu, state)
        }
        ("kernel32" | "kernelbase", "ExitProcess") => {
            crate::kernel32::exit_process(emu, state)
        }
        ("kernel32" | "kernelbase", "GetSystemInfo") => {
            crate::kernel32::get_system_info(emu, state)
        }
        ("kernel32" | "kernelbase", "GetVersionExA")
        | ("kernel32" | "kernelbase", "GetVersionExW") => {
            crate::kernel32::get_version_ex(emu, state)
        }
        ("kernel32" | "kernelbase", "GetVersion") => {
            // Returns packed version: LOBYTE(LOWORD) = major, HIBYTE(LOWORD) = minor,
            // HIWORD = build number. Windows 10 = 6.2 build 19041.
            // Note: GetVersion is deprecated but still used by older CRT startup code.
            let version: u32 = (19041 << 16) | (2 << 8) | 6; // 6.2 build 19041
            emu.set_return_value(version as u64)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "QueryPerformanceCounter") => {
            crate::kernel32::query_performance_counter(emu, state)
        }
        ("kernel32" | "kernelbase", "QueryPerformanceFrequency") => {
            crate::kernel32::query_performance_frequency(emu, state)
        }
        ("kernel32" | "kernelbase", "GetTickCount") => {
            crate::kernel32::get_tick_count(emu, state)
        }
        ("kernel32" | "kernelbase", "GetCurrentProcessId") => {
            crate::kernel32::get_current_process_id(emu, state)
        }
        ("kernel32" | "kernelbase", "GetCurrentThreadId") => {
            crate::kernel32::get_current_thread_id(emu, state)
        }
        ("kernel32" | "kernelbase", "GetCurrentProcess") => {
            crate::kernel32::get_current_process(emu, state)
        }
        ("kernel32" | "kernelbase", "InitializeCriticalSection")
        | ("kernel32" | "kernelbase", "InitializeCriticalSectionAndSpinCount")
        | ("kernel32" | "kernelbase", "InitializeCriticalSectionEx") => {
            crate::kernel32::initialize_critical_section(emu, state)
        }
        ("kernel32" | "kernelbase", "EnterCriticalSection") => {
            crate::kernel32::enter_critical_section(emu, state)
        }
        ("kernel32" | "kernelbase", "LeaveCriticalSection") => {
            crate::kernel32::leave_critical_section(emu, state)
        }
        ("kernel32" | "kernelbase", "DeleteCriticalSection") => {
            crate::kernel32::delete_critical_section(emu, state)
        }
        ("kernel32" | "kernelbase", "MultiByteToWideChar") => {
            crate::kernel32::multi_byte_to_wide_char(emu, state)
        }
        ("kernel32" | "kernelbase", "WideCharToMultiByte") => {
            crate::kernel32::wide_char_to_multi_byte(emu, state)
        }
        ("kernel32" | "kernelbase", "lstrlenA") => {
            crate::kernel32::lstrlen_a(emu, state)
        }
        ("kernel32" | "kernelbase", "lstrlenW") => {
            crate::kernel32::lstrlen_w(emu, state)
        }
        ("kernel32" | "kernelbase", "lstrlenA") => {
            let ptr = emu.read_arg(0)?;
            if ptr == 0 {
                emu.set_return_value(0)?;
            } else {
                let mut len = 0u64;
                loop {
                    let b = emu.mem_read(ptr + len, 1)?;
                    if b[0] == 0 { break; }
                    len += 1;
                    if len > 0x10000 { break; }
                }
                emu.set_return_value(len)?;
            }
            Ok(())
        }
        ("kernel32" | "kernelbase", "lstrcpyW") => {
            let dst = emu.read_arg(0)?;
            let src = emu.read_arg(1)?;
            if dst != 0 && src != 0 {
                // Read wide string and copy it
                let s = emu.read_wide_string(src, 4096)?;
                let wide: Vec<u16> = s.encode_utf16().chain(std::iter::once(0)).collect();
                let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                emu.mem_write(dst, &bytes)?;
            }
            emu.set_return_value(dst)?; // returns lpString1
            Ok(())
        }
        ("kernel32" | "kernelbase", "lstrcpyA") => {
            let dst = emu.read_arg(0)?;
            let src = emu.read_arg(1)?;
            if dst != 0 && src != 0 {
                let s = emu.read_string(src, 4096)?;
                let mut bytes = s.into_bytes();
                bytes.push(0);
                emu.mem_write(dst, &bytes)?;
            }
            emu.set_return_value(dst)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "lstrcatW") => {
            let dst = emu.read_arg(0)?;
            let src = emu.read_arg(1)?;
            if dst != 0 && src != 0 {
                // Find end of dst string
                let dst_str = emu.read_wide_string(dst, 4096)?;
                let src_str = emu.read_wide_string(src, 4096)?;
                let combined = format!("{}{}", dst_str, src_str);
                let wide: Vec<u16> = combined.encode_utf16().chain(std::iter::once(0)).collect();
                let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                emu.mem_write(dst, &bytes)?;
            }
            emu.set_return_value(dst)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "lstrcatA") => {
            let dst = emu.read_arg(0)?;
            let src = emu.read_arg(1)?;
            if dst != 0 && src != 0 {
                let dst_str = emu.read_string(dst, 4096)?;
                let src_str = emu.read_string(src, 4096)?;
                let combined = format!("{}{}", dst_str, src_str);
                let mut bytes = combined.into_bytes();
                bytes.push(0);
                emu.mem_write(dst, &bytes)?;
            }
            emu.set_return_value(dst)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "TlsAlloc") => {
            crate::kernel32::tls_alloc(emu, state)
        }
        ("kernel32" | "kernelbase", "TlsFree") => {
            crate::kernel32::tls_free(emu, state)
        }
        ("kernel32" | "kernelbase", "TlsGetValue") => {
            crate::kernel32::tls_get_value(emu, state)
        }
        ("kernel32" | "kernelbase", "TlsSetValue") => {
            crate::kernel32::tls_set_value(emu, state)
        }
        ("kernel32" | "kernelbase", "GetCommandLineA") => {
            crate::kernel32::get_command_line_a(emu, state)
        }
        ("kernel32" | "kernelbase", "GetCommandLineW") => {
            crate::kernel32::get_command_line_w(emu, state)
        }
        ("kernel32" | "kernelbase", "IsProcessorFeaturePresent") => {
            // Return TRUE for all features.
            // PF_FASTFAIL_AVAILABLE (23) = TRUE — int 0x29 is patched to nop;ret
            emu.set_return_value(1)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "IsDebuggerPresent") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetModuleFileNameA") => {
            crate::kernel32::get_module_file_name_a(emu, state)
        }
        ("kernel32" | "kernelbase", "GetModuleFileNameW") => {
            crate::kernel32::get_module_file_name_w(emu, state)
        }
        ("kernel32" | "kernelbase", "SetUnhandledExceptionFilter") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "UnhandledExceptionFilter") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "TerminateProcess") => {
            crate::kernel32::exit_process(emu, state)
        }
        ("kernel32" | "kernelbase", "GetACP") => {
            emu.set_return_value(65001)?; // UTF-8
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetOEMCP") => {
            emu.set_return_value(437)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetCPInfo") => {
            // Fill CPINFO with defaults
            let cp_info_ptr = emu.read_arg(1)?;
            if cp_info_ptr != 0 {
                emu.write_u32(cp_info_ptr, 1)?; // MaxCharSize
            }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetStringTypeW") => {
            emu.set_return_value(1)?;
            Ok(())
        }
        // LCMapStringW / LCMapStringEx handled below with locale APIs
        ("kernel32" | "kernelbase", "FlsAlloc") => {
            crate::kernel32::tls_alloc(emu, state)
        }
        ("kernel32" | "kernelbase", "FlsFree") => {
            crate::kernel32::tls_free(emu, state)
        }
        ("kernel32" | "kernelbase", "FlsGetValue") => {
            crate::kernel32::tls_get_value(emu, state)
        }
        ("kernel32" | "kernelbase", "FlsSetValue") => {
            crate::kernel32::tls_set_value(emu, state)
        }
        ("kernel32" | "kernelbase", "GetEnvironmentStringsW") => {
            // Return a pointer to an empty double-null-terminated string
            let align = 16u64;
            let offset = (state.heap_offset + align - 1) & !(align - 1);
            let addr = state.process_heap + offset;
            state.heap_offset = offset + 4;
            let page_base = addr & !0xFFFF;
            let _ = emu.mem_map(page_base, 0x10000, vdk_cpu::Prot::READ | vdk_cpu::Prot::WRITE);
            emu.mem_write(addr, &[0, 0, 0, 0])?; // double null
            emu.set_return_value(addr)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "FreeEnvironmentStringsW") => {
            emu.set_return_value(1)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetStartupInfoW") => {
            let info_ptr = emu.read_arg(0)?;
            if info_ptr != 0 {
                let zeros = vec![0u8; 104]; // STARTUPINFOW is 104 bytes on x64
                emu.mem_write(info_ptr, &zeros)?;
                emu.write_u32(info_ptr, 104)?; // cb = sizeof(STARTUPINFOW)
            }
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetStartupInfoA") => {
            let info_ptr = emu.read_arg(0)?;
            if info_ptr != 0 {
                let zeros = vec![0u8; 96]; // STARTUPINFOA is 96 bytes on x64
                emu.mem_write(info_ptr, &zeros)?;
                emu.write_u32(info_ptr, 96)?; // cb = sizeof(STARTUPINFOA)
            }
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetSystemDirectoryW") => {
            let buf = emu.read_arg(0)?;
            let buf_size = emu.read_arg(1)? as u32;
            let path = "C:\\Windows\\System32";
            let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
            let needed = wide.len() as u32 - 1; // chars, not including null
            if buf != 0 && buf_size >= wide.len() as u32 {
                let bytes: Vec<u8> = wide.iter().flat_map(|&w| w.to_le_bytes()).collect();
                emu.mem_write(buf, &bytes)?;
            }
            emu.set_return_value(needed as u64)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetSystemDirectoryA") => {
            let buf = emu.read_arg(0)?;
            let buf_size = emu.read_arg(1)? as u32;
            let path = b"C:\\Windows\\System32\0";
            let needed = path.len() as u32 - 1;
            if buf != 0 && buf_size >= path.len() as u32 {
                emu.mem_write(buf, path)?;
            }
            emu.set_return_value(needed as u64)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetWindowsDirectoryW") => {
            let buf = emu.read_arg(0)?;
            let buf_size = emu.read_arg(1)? as u32;
            let path = "C:\\Windows";
            let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
            let needed = wide.len() as u32 - 1;
            if buf != 0 && buf_size >= wide.len() as u32 {
                let bytes: Vec<u8> = wide.iter().flat_map(|&w| w.to_le_bytes()).collect();
                emu.mem_write(buf, &bytes)?;
            }
            emu.set_return_value(needed as u64)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetSystemTimeAsFileTime") => {
            crate::kernel32::get_system_time_as_file_time(emu, state)
        }
        ("kernel32" | "kernelbase", "GetFileType") => {
            crate::kernel32::get_file_type(emu, state)
        }
        ("kernel32" | "kernelbase", "IsValidCodePage") => {
            crate::kernel32::is_valid_code_page(emu, state)
        }
        ("kernel32" | "kernelbase", "GetCurrentThread") => {
            crate::kernel32::get_current_thread(emu, state)
        }
        ("kernel32" | "kernelbase", "EncodePointer") => {
            crate::kernel32::encode_pointer(emu, state)
        }
        ("kernel32" | "kernelbase", "DecodePointer") => {
            crate::kernel32::decode_pointer(emu, state)
        }
        ("kernel32" | "kernelbase", "InitializeSListHead") => {
            crate::kernel32::initialize_slist_head(emu, state)
        }
        ("kernel32" | "kernelbase", "InitializeConditionVariable") => {
            crate::kernel32::initialize_condition_variable(emu, state)
        }
        ("kernel32" | "kernelbase", "InitializeSRWLock") => {
            crate::kernel32::initialize_srw_lock(emu, state)
        }
        ("kernel32" | "kernelbase", "AcquireSRWLockExclusive") => {
            crate::kernel32::acquire_srw_lock_exclusive(emu, state)
        }
        ("kernel32" | "kernelbase", "ReleaseSRWLockExclusive") => {
            crate::kernel32::release_srw_lock_exclusive(emu, state)
        }
        ("kernel32" | "kernelbase", "AcquireSRWLockShared") => {
            crate::kernel32::acquire_srw_lock_shared(emu, state)
        }
        ("kernel32" | "kernelbase", "ReleaseSRWLockShared") => {
            crate::kernel32::release_srw_lock_shared(emu, state)
        }
        ("kernel32" | "kernelbase", "TryAcquireSRWLockExclusive") => {
            crate::kernel32::try_acquire_srw_lock_exclusive(emu, state)
        }
        ("kernel32" | "kernelbase", "GetModuleHandleExW") => {
            crate::kernel32::get_module_handle_ex_w(emu, state)
        }
        ("kernel32" | "kernelbase", "GetThreadTimes") => {
            crate::kernel32::get_thread_times(emu, state)
        }
        ("kernel32" | "kernelbase", "CreateThread") => {
            crate::kernel32::create_thread(emu, state)
        }
        ("kernel32" | "kernelbase", "RaiseException") => {
            crate::kernel32::raise_exception(emu, state)
        }
        ("kernel32" | "kernelbase", "RtlPcToFileHeader") => {
            crate::kernel32::rtl_pc_to_file_header(emu, state)
        }
        ("kernel32" | "kernelbase", "CreateEventExW") | ("kernel32" | "kernelbase", "CreateEventW") | ("kernel32" | "kernelbase", "CreateEventA") => {
            crate::kernel32::create_event_ex_w(emu, state)
        }
        ("kernel32" | "kernelbase", "CreateSemaphoreExW") | ("kernel32" | "kernelbase", "CreateSemaphoreW") => {
            crate::kernel32::create_semaphore_ex_w(emu, state)
        }
        ("kernel32" | "kernelbase", "SetEvent") => {
            crate::kernel32::set_event(emu, state)
        }
        ("kernel32" | "kernelbase", "ReleaseSemaphore") => {
            crate::kernel32::release_semaphore(emu, state)
        }
        ("kernel32" | "kernelbase", "WaitForSingleObject") | ("kernel32" | "kernelbase", "WaitForSingleObjectEx") => {
            crate::kernel32::wait_for_single_object_ex(emu, state)
        }
        ("kernel32" | "kernelbase", "SleepConditionVariableSRW") => {
            crate::kernel32::sleep_condition_variable_srw(emu, state)
        }
        ("kernel32" | "kernelbase", "WakeAllConditionVariable") => {
            crate::kernel32::wake_all_condition_variable(emu, state)
        }
        ("kernel32" | "kernelbase", "WakeConditionVariable") => {
            crate::kernel32::wake_condition_variable(emu, state)
        }
        ("kernel32" | "kernelbase", "ExitThread") => {
            crate::kernel32::exit_thread(emu, state)
        }
        ("kernel32" | "kernelbase", "SwitchToThread") => {
            crate::kernel32::switch_to_thread(emu, state)
        }
        ("kernel32" | "kernelbase", "GetConsoleOutputCP") => {
            crate::kernel32::get_console_output_cp(emu, state)
        }
        ("kernel32" | "kernelbase", "GetFileSizeEx") => {
            crate::kernel32::get_file_size_ex(emu, state)
        }
        ("kernel32" | "kernelbase", "SetFilePointerEx") => {
            crate::kernel32::set_file_pointer_ex(emu, state)
        }
        ("kernel32" | "kernelbase", "SetFilePointer") => {
            crate::kernel32::set_file_pointer(emu, state)
        }
        ("kernel32" | "kernelbase", "FlushFileBuffers") => {
            crate::kernel32::flush_file_buffers(emu, state)
        }
        ("kernel32" | "kernelbase", "GetFileAttributesExW") => {
            crate::kernel32::get_file_attributes_ex_w(emu, state)
        }
        ("kernel32" | "kernelbase", "GetFileAttributesW") => {
            crate::kernel32::get_file_attributes_w(emu, state)
        }
        ("kernel32" | "kernelbase", "GetFileAttributesA") => {
            crate::kernel32::get_file_attributes_a(emu, state)
        }
        ("kernel32" | "kernelbase", "DeleteFileW") | ("kernel32" | "kernelbase", "DeleteFileA") => {
            crate::kernel32::delete_file_w(emu, state)
        }
        ("kernel32" | "kernelbase", "MoveFileExW") => {
            // MoveFileExW(lpExistingFileName, lpNewFileName, dwFlags) -> BOOL
            let src_ptr = emu.read_arg(0)?;
            let dst_ptr = emu.read_arg(1)?;
            let _flags = emu.read_arg(2)?;
            let src = emu.read_wide_string(src_ptr, 256)?;
            let dst = if dst_ptr != 0 { emu.read_wide_string(dst_ptr, 256)? } else { String::new() };
            log::info!("[API] MoveFileExW(\"{}\" -> \"{}\")", src, dst);
            if dst_ptr == 0 {
                // Delete file
                if let Ok(host_path) = state.fs.resolve_path(&src) {
                    let _ = std::fs::remove_file(&host_path);
                }
                emu.set_return_value(1)?;
            } else if let Ok(src_host) = state.fs.resolve_path(&src) {
                if let Ok(dst_host) = state.fs.resolve_path(&dst) {
                    match std::fs::rename(&src_host, &dst_host) {
                        Ok(()) => emu.set_return_value(1)?,
                        Err(_) => emu.set_return_value(0)?,
                    }
                } else {
                    emu.set_return_value(0)?;
                }
            } else {
                emu.set_return_value(0)?;
            }
            Ok(())
        }
        ("kernel32" | "kernelbase", "SetFileTime") => {
            // SetFileTime(hFile, lpCreationTime, lpLastAccessTime, lpLastWriteTime) -> BOOL
            // Stub: just return success
            emu.set_return_value(1)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "CreateDirectoryW") => {
            crate::kernel32::create_directory_w(emu, state)
        }
        ("kernel32" | "kernelbase", "RemoveDirectoryW") => {
            crate::kernel32::remove_directory_w(emu, state)
        }
        ("kernel32" | "kernelbase", "SetFileAttributesW") => {
            // SetFileAttributesW(lpFileName, dwFileAttributes) -> BOOL
            emu.set_return_value(1)?; // success
            Ok(())
        }
        ("kernel32" | "kernelbase", "SetFileAttributesA") => {
            emu.set_return_value(1)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "FormatMessageW") | ("kernel32" | "kernelbase", "FormatMessageA") => {
            // FormatMessageW(dwFlags, lpSource, dwMessageId, dwLanguageId, lpBuffer, nSize, Arguments) -> DWORD
            let _flags = emu.read_arg(0)?;
            let buf = emu.read_arg(4)?;
            // Write empty string
            if buf != 0 {
                emu.write_u16(buf, 0)?;
            }
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "LocalFree") => {
            // LocalFree(hMem) -> HLOCAL (NULL on success)
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetDriveTypeW") => {
            crate::kernel32::get_drive_type_w(emu, state)
        }
        ("kernel32" | "kernelbase", "GlobalFree") => {
            crate::kernel32::global_free(emu, state)
        }
        ("kernel32" | "kernelbase", "SystemTimeToTzSpecificLocalTime") => {
            crate::kernel32::system_time_to_tz_specific_local_time(emu, state)
        }
        ("kernel32" | "kernelbase", "FileTimeToSystemTime") => {
            crate::kernel32::file_time_to_system_time(emu, state)
        }
        ("kernel32" | "kernelbase", "GetTimeZoneInformation") => {
            crate::kernel32::get_time_zone_information(emu, state)
        }
        ("kernel32" | "kernelbase", "GetDateFormatW") => {
            crate::kernel32::get_date_format_w(emu, state)
        }
        ("kernel32" | "kernelbase", "GetTimeFormatW") => {
            crate::kernel32::get_time_format_w(emu, state)
        }
        ("kernel32" | "kernelbase", "CompareStringW") => {
            crate::kernel32::compare_string_w(emu, state)
        }
        ("kernel32" | "kernelbase", "LCMapStringW") | ("kernel32" | "kernelbase", "LCMapStringEx") => {
            crate::kernel32::get_locale_info_w(emu, state)
        }
        ("kernel32" | "kernelbase", "GetLocaleInfoW") => {
            crate::kernel32::get_locale_info_w(emu, state)
        }
        ("kernel32" | "kernelbase", "IsValidLocale") => {
            crate::kernel32::is_valid_locale(emu, state)
        }
        ("kernel32" | "kernelbase", "GetUserDefaultLCID") => {
            crate::kernel32::get_user_default_lcid(emu, state)
        }
        ("kernel32" | "kernelbase", "EnumSystemLocalesW") => {
            crate::kernel32::enum_system_locales_w(emu, state)
        }
        ("kernel32" | "kernelbase", "SetStdHandle") => {
            crate::kernel32::set_std_handle(emu, state)
        }
        ("kernel32" | "kernelbase", "GetNativeSystemInfo") => {
            crate::kernel32::get_native_system_info(emu, state)
        }
        ("kernel32" | "kernelbase", "VirtualAllocEx") => {
            crate::kernel32::virtual_alloc_ex(emu, state)
        }
        ("kernel32" | "kernelbase", "VirtualFreeEx") => {
            crate::kernel32::virtual_free_ex(emu, state)
        }
        ("kernel32" | "kernelbase", "FreeLibraryAndExitThread") => {
            crate::kernel32::free_library_and_exit_thread(emu, state)
        }
        ("kernel32" | "kernelbase", "SignalObjectAndWait") => {
            // Return WAIT_OBJECT_0
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetThreadPriority") => {
            emu.set_return_value(0)?; // THREAD_PRIORITY_NORMAL
            Ok(())
        }
        ("kernel32" | "kernelbase", "SetThreadGroupAffinity") | ("kernel32" | "kernelbase", "GetThreadGroupAffinity") => {
            emu.set_return_value(1)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetNumaHighestNodeNumber") => {
            let ptr = emu.read_arg(0)?;
            if ptr != 0 { emu.write_u32(ptr, 0)?; }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetLogicalProcessorInformationEx") => {
            state.last_error = 122; // ERROR_INSUFFICIENT_BUFFER
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "GetCurrentProcessorNumberEx") => {
            let ptr = emu.read_arg(0)?;
            if ptr != 0 {
                emu.write_u32(ptr, 0)?; // Group = 0, Number = 0
            }
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "FlushProcessWriteBuffers") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "QueryDepthSList") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "InterlockedFlushSList") | ("kernel32" | "kernelbase", "InterlockedPopEntrySList") => {
            emu.set_return_value(0)?; // NULL = empty list
            Ok(())
        }
        ("kernel32" | "kernelbase", "InterlockedPushEntrySList") => {
            emu.set_return_value(0)?; // previous first entry (NULL)
            Ok(())
        }
        ("kernel32" | "kernelbase", "RtlUnwind") | ("kernel32" | "kernelbase", "RtlUnwindEx") => {
            log::warn!("[API] RtlUnwind/Ex called — not implemented, aborting");
            std::process::exit(3);
        }
        ("kernel32" | "kernelbase", "RtlAddFunctionTable") => {
            // Dynamic function table registration (used by JIT compilers).
            // We don't need actual registration since our SEH uses .pdata directly.
            emu.set_return_value(1)?; // TRUE = success
            Ok(())
        }
        ("kernel32" | "kernelbase", "RtlDeleteFunctionTable") => {
            emu.set_return_value(1)?; // TRUE = success
            Ok(())
        }
        ("kernel32" | "kernelbase", "RtlCaptureContext") => {
            // Fills a CONTEXT structure. Zero it out for now.
            let ctx_ptr = emu.read_arg(0)?;
            if ctx_ptr != 0 {
                let zeros = vec![0u8; 1232]; // CONTEXT size
                let _ = emu.mem_write(ctx_ptr, &zeros);
            }
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "CloseThreadpoolWait") | ("kernel32" | "kernelbase", "CloseThreadpoolTimer") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "SetThreadpoolWait") | ("kernel32" | "kernelbase", "SetThreadpoolTimer") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "CreateThreadpoolWait") | ("kernel32" | "kernelbase", "CreateThreadpoolTimer") => {
            // Return a fake handle
            emu.set_return_value(0xDEAD_0001)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "WaitForThreadpoolTimerCallbacks") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        ("kernel32" | "kernelbase", "FreeLibraryWhenCallbackReturns") => {
            emu.set_return_value(0)?;
            Ok(())
        }

        // Console & timing APIs
        ("kernel32" | "kernelbase", "Sleep") => {
            crate::console::sleep(emu, state)
        }
        ("kernel32" | "kernelbase", "SleepEx") => {
            // SleepEx(dwMilliseconds, bAlertable) -> DWORD
            let ms = emu.read_arg(0)? as u32;
            let _alertable = emu.read_arg(1)? as u32;
            if ms > 0 {
                std::thread::sleep(std::time::Duration::from_millis(ms as u64));
            }
            emu.set_return_value(0)?; // 0 = timeout expired (no APC queued)
            Ok(())
        }
        ("kernel32" | "kernelbase", "SetConsoleCursorPosition") => {
            crate::console::set_console_cursor_position(emu, state)
        }
        ("kernel32" | "kernelbase", "GetConsoleMode") => {
            crate::console::get_console_mode(emu, state)
        }
        ("kernel32" | "kernelbase", "SetConsoleMode") => {
            crate::console::set_console_mode(emu, state)
        }
        ("kernel32" | "kernelbase", "ReadConsoleInputA") => {
            crate::console::read_console_input_a(emu, state)
        }
        ("kernel32" | "kernelbase", "PeekConsoleInputA") => {
            crate::console::peek_console_input_a(emu, state)
        }
        ("kernel32" | "kernelbase", "GetNumberOfConsoleInputEvents") => {
            crate::console::get_number_of_console_input_events(emu, state)
        }
        ("kernel32" | "kernelbase", "GetConsoleScreenBufferInfo") => {
            crate::console::get_console_screen_buffer_info(emu, state)
        }
        ("kernel32" | "kernelbase", "SetConsoleTextAttribute") => {
            crate::console::set_console_text_attribute(emu, state)
        }
        ("kernel32" | "kernelbase", "FillConsoleOutputCharacterA") => {
            crate::console::fill_console_output_character_a(emu, state)
        }
        ("kernel32" | "kernelbase", "FillConsoleOutputAttribute") => {
            crate::console::fill_console_output_attribute(emu, state)
        }
        ("kernel32" | "kernelbase", "SetConsoleCursorInfo") => {
            crate::console::set_console_cursor_info(emu, state)
        }
        ("kernel32" | "kernelbase", "WriteConsoleOutputCharacterA") => {
            crate::console::write_console_output_character_a(emu, state)
        }

        // msvcrt / ucrtbase CRT functions
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0" | "api-ms-win-crt-heap-l1-1-0"
         | "api-ms-win-crt-stdio-l1-1-0" | "api-ms-win-crt-math-l1-1-0", "malloc") => {
            crate::msvcrt::malloc(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-heap-l1-1-0", "calloc") => {
            crate::msvcrt::calloc(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-heap-l1-1-0", "realloc") => {
            crate::msvcrt::realloc(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-heap-l1-1-0", "free") => {
            crate::msvcrt::free(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0", "__set_app_type") => {
            crate::msvcrt::set_app_type(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-math-l1-1-0", "__setusermatherr") => {
            crate::msvcrt::setusermatherr(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0", "__wgetmainargs") => {
            crate::msvcrt::wgetmainargs(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0", "__getmainargs") => {
            crate::msvcrt::getmainargs(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0", "_initterm") => {
            crate::msvcrt::initterm(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0", "exit") => {
            crate::msvcrt::exit_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0", "abort") => {
            crate::msvcrt::abort_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0", "_cexit") => {
            crate::msvcrt::cexit(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0", "_onexit") => {
            crate::msvcrt::onexit(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0", "_amsg_exit") => {
            crate::msvcrt::amsg_exit(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0", "__C_specific_handler") => {
            crate::msvcrt::c_specific_handler(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0", "_CxxThrowException") => {
            crate::msvcrt::cxx_throw_exception(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0", "__CxxFrameHandler") => {
            crate::msvcrt::cxx_frame_handler(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-stdio-l1-1-0", "__iob_func") |
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-stdio-l1-1-0", "__acrt_iob_func") => {
            crate::msvcrt::iob_func(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-stdio-l1-1-0", "fputs") => {
            crate::msvcrt::fputs_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-stdio-l1-1-0", "fputc") => {
            crate::msvcrt::fputc_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-stdio-l1-1-0", "fflush") => {
            crate::msvcrt::fflush_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-stdio-l1-1-0", "fgetc") => {
            // Return EOF (-1)
            emu.set_return_value(u64::MAX)?;
            Ok(())
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-stdio-l1-1-0", "fprintf") => {
            crate::msvcrt::fprintf_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-stdio-l1-1-0", "fwrite") => {
            crate::msvcrt::fwrite_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-stdio-l1-1-0", "vfprintf") => {
            crate::msvcrt::vfprintf_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-string-l1-1-0", "memcpy") => {
            crate::msvcrt::memcpy_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-string-l1-1-0", "memmove") => {
            crate::msvcrt::memmove_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-string-l1-1-0", "memset") => {
            crate::msvcrt::memset_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-string-l1-1-0", "memcmp") => {
            crate::msvcrt::memcmp_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-string-l1-1-0", "strlen") => {
            crate::msvcrt::strlen_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-string-l1-1-0", "wcslen") => {
            crate::msvcrt::wcslen_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-string-l1-1-0", "strcmp") => {
            crate::msvcrt::strcmp_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-string-l1-1-0", "strncmp") => {
            crate::msvcrt::strncmp_crt(emu, state)
        }
        ("msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
         | "api-ms-win-crt-runtime-l1-1-0", "signal" | "_signal") => {
            crate::msvcrt::signal_crt(emu, state)
        }

        // ntdll
        ("ntdll", "RtlInitializeCriticalSection") => {
            crate::kernel32::initialize_critical_section(emu, state)
        }
        ("ntdll", "RtlEnterCriticalSection") => {
            crate::kernel32::enter_critical_section(emu, state)
        }
        ("ntdll", "RtlLeaveCriticalSection") => {
            crate::kernel32::leave_critical_section(emu, state)
        }
        ("ntdll", "RtlDeleteCriticalSection") => {
            crate::kernel32::delete_critical_section(emu, state)
        }
        ("ntdll", "RtlInitializeSListHead") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        ("ntdll", "RtlAllocateHeap") => {
            crate::kernel32::heap_alloc(emu, state)
        }
        ("ntdll", "RtlFreeHeap") => {
            crate::kernel32::heap_free(emu, state)
        }
        ("ntdll", "RtlReAllocateHeap") => {
            crate::kernel32::heap_realloc(emu, state)
        }
        ("ntdll", "RtlSizeHeap") => {
            crate::kernel32::heap_size(emu, state)
        }
        ("ntdll", "RtlNtStatusToDosError") => {
            // Simplified: return status as-is
            let status = emu.read_arg(0)? as u32;
            emu.set_return_value(status as u64)?;
            Ok(())
        }
        ("ntdll", "RtlSetLastWin32Error") | ("ntdll", "RtlSetLastWin32ErrorAndNtStatusFromNtStatus") => {
            let code = emu.read_arg(0)? as u32;
            state.last_error = code;
            emu.set_return_value(0)?;
            Ok(())
        }
        ("ntdll", "RtlGetVersion") => {
            crate::kernel32::get_version_ex(emu, state)
        }

        // advapi32
        ("advapi32", "RegOpenKeyExA") => {
            crate::advapi32::reg_open_key_ex_a(emu, state)
        }
        ("advapi32", "RegOpenKeyExW") => {
            crate::advapi32::reg_open_key_ex_w(emu, state)
        }
        ("advapi32", "RegCreateKeyExA") => {
            crate::advapi32::reg_create_key_ex_a(emu, state)
        }
        ("advapi32", "RegCreateKeyExW") => {
            crate::advapi32::reg_create_key_ex_w(emu, state)
        }
        ("advapi32", "RegQueryValueExA") => {
            crate::advapi32::reg_query_value_ex_a(emu, state)
        }
        ("advapi32", "RegQueryValueExW") => {
            crate::advapi32::reg_query_value_ex_w(emu, state)
        }
        ("advapi32", "RegSetValueExA") => {
            crate::advapi32::reg_set_value_ex_a(emu, state)
        }
        ("advapi32", "RegSetValueExW") => {
            crate::advapi32::reg_set_value_ex_w(emu, state)
        }
        ("advapi32", "RegCloseKey") => {
            crate::advapi32::reg_close_key(emu, state)
        }
        ("advapi32", "RegEnumKeyExA") => {
            crate::advapi32::reg_enum_key_ex_a(emu, state)
        }
        ("advapi32", "RegEnumKeyExW") => {
            crate::advapi32::reg_enum_key_ex_w(emu, state)
        }
        ("advapi32", "RegEnumValueA") => {
            crate::advapi32::reg_enum_value_a(emu, state)
        }
        ("advapi32", "RegEnumValueW") => {
            crate::advapi32::reg_enum_value_w(emu, state)
        }
        ("advapi32", "RegDeleteKeyA") | ("advapi32", "RegDeleteKeyW") => {
            crate::advapi32::reg_delete_key(emu, state)
        }
        ("advapi32", "RegNotifyChangeKeyValue") => {
            crate::advapi32::reg_notify_change_key_value(emu, state)
        }
        ("advapi32", "OpenProcessToken") => {
            // OpenProcessToken(ProcessHandle, DesiredAccess, TokenHandle) -> BOOL
            let _process = emu.read_arg(0)?;
            let _access = emu.read_arg(1)?;
            let token_ptr = emu.read_arg(2)?;
            if token_ptr != 0 {
                emu.write_u64(token_ptr, 0xDEAD0001)?; // fake token handle
            }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("advapi32", "LookupPrivilegeValueW") | ("advapi32", "LookupPrivilegeValueA") => {
            // LookupPrivilegeValue(lpSystemName, lpName, lpLuid) -> BOOL
            let _sys = emu.read_arg(0)?;
            let _name = emu.read_arg(1)?;
            let luid_ptr = emu.read_arg(2)?;
            if luid_ptr != 0 {
                emu.write_u64(luid_ptr, 1)?; // fake LUID
            }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("advapi32", "AdjustTokenPrivileges") => {
            // AdjustTokenPrivileges(...) -> BOOL
            emu.set_return_value(1)?;
            Ok(())
        }

        // user32
        ("user32", "MessageBoxA") => {
            crate::user32::message_box_a(emu, state)
        }
        ("user32", "MessageBoxW") => {
            crate::user32::message_box_w(emu, state)
        }
        ("user32", "RegisterClassW") | ("user32", "RegisterClassExW") => {
            crate::user32::register_class_w(emu, state)
        }
        ("user32", "CreateWindowExW") | ("user32", "CreateWindowExA") => {
            crate::user32::create_window_ex_w(emu, state)
        }
        ("user32", "CreateDialogParamW") | ("user32", "CreateDialogParamA") => {
            crate::user32::create_dialog_param_w(emu, state)
        }
        ("user32", "ShowWindow") => {
            crate::user32::show_window(emu, state)
        }
        ("user32", "UpdateWindow") => {
            crate::user32::update_window(emu, state)
        }
        ("user32", "GetMessageW") | ("user32", "GetMessageA") => {
            crate::user32::get_message_w(emu, state)
        }
        ("user32", "TranslateMessage") => {
            crate::user32::translate_message(emu, state)
        }
        ("user32", "DispatchMessageW") | ("user32", "DispatchMessageA") => {
            crate::user32::dispatch_message_w(emu, state)
        }
        ("user32", "DefWindowProcW") | ("user32", "DefWindowProcA") => {
            crate::user32::def_window_proc_w(emu, state)
        }
        ("user32", "BeginPaint") => {
            crate::user32::begin_paint(emu, state)
        }
        ("user32", "EndPaint") => {
            crate::user32::end_paint(emu, state)
        }
        ("user32", "GetClientRect") => {
            crate::user32::get_client_rect(emu, state)
        }
        ("user32", "FillRect") => {
            crate::user32::fill_rect(emu, state)
        }
        ("user32", "DrawTextW") | ("user32", "DrawTextA") => {
            crate::user32::draw_text_w(emu, state)
        }
        ("user32", "InvalidateRect") => {
            crate::user32::invalidate_rect(emu, state)
        }
        ("user32", "PostQuitMessage") => {
            crate::user32::post_quit_message(emu, state)
        }
        ("user32", "LoadCursorW") | ("user32", "LoadCursorA") => {
            crate::user32::load_cursor_w(emu, state)
        }
        ("user32", "LoadIconW") | ("user32", "LoadIconA") => {
            crate::user32::load_icon_w(emu, state)
        }
        ("user32", "DestroyWindow") => {
            crate::user32::destroy_window(emu, state)
        }
        ("user32", "SetWindowLongPtrW") | ("user32", "SetWindowLongPtrA") => {
            crate::user32::set_window_long_ptr_w(emu, state)
        }
        ("user32", "GetWindowLongPtrW") | ("user32", "GetWindowLongPtrA") => {
            crate::user32::get_window_long_ptr_w(emu, state)
        }
        ("user32", "SetWindowLongW") | ("user32", "SetWindowLongA") => {
            crate::user32::set_window_long_w(emu, state)
        }
        ("user32", "GetWindowLongW") | ("user32", "GetWindowLongA") => {
            crate::user32::get_window_long_w(emu, state)
        }
        ("user32", "SendMessageW") => {
            crate::user32::send_message_w(emu, state)
        }
        ("user32", "SendMessageA") => {
            crate::user32::send_message_w(emu, state) // same impl, messages are numeric
        }
        ("user32", "CallWindowProcW") | ("user32", "CallWindowProcA") => {
            crate::user32::call_window_proc_w(emu, state)
        }
        ("user32", "GetWindowRect") => {
            crate::user32::get_window_rect(emu, state)
        }
        ("user32", "MoveWindow") => {
            crate::user32::move_window(emu, state)
        }
        ("user32", "GetDesktopWindow") => {
            crate::user32::get_desktop_window(emu, state)
        }
        ("user32", "MonitorFromWindow") => {
            crate::user32::monitor_from_window(emu, state)
        }
        ("user32", "GetMonitorInfoW") | ("user32", "GetMonitorInfoA") => {
            crate::user32::get_monitor_info_w(emu, state)
        }
        ("user32", "AdjustWindowRectEx") | ("user32", "AdjustWindowRect") => {
            crate::user32::adjust_window_rect_ex(emu, state)
        }
        ("user32", "GetActiveWindow") | ("user32", "GetForegroundWindow") => {
            crate::user32::get_active_window(emu, state)
        }
        ("user32", "SetForegroundWindow") => {
            emu.set_return_value(1)?;
            Ok(())
        }
        ("user32", "SetWindowPos") => {
            // TODO: update window position/size
            emu.set_return_value(1)?;
            Ok(())
        }
        ("user32", "SetWindowTextW") | ("user32", "SetWindowTextA") => {
            emu.set_return_value(1)?;
            Ok(())
        }
        ("user32", "GetDlgItem") => {
            let hwnd = emu.read_arg(0)?;
            let id = emu.read_arg(1)? as u16;
            // Check if this control exists in the window's control list
            let child_hwnd = if let Some(ref wm) = state.window_manager {
                wm.get_control(hwnd, id)
                    .map(|c| c.hwnd)
                    .unwrap_or(0x20000u64 + id as u64)
            } else {
                0x20000u64 + id as u64
            };
            log::debug!("[USER32] GetDlgItem(hwnd={:#x}, id={}) = {:#x}", hwnd, id, child_hwnd);
            emu.set_return_value(child_hwnd)?;
            Ok(())
        }
        ("user32", "SetDlgItemTextW") => {
            let hwnd = emu.read_arg(0)?;
            let id = emu.read_arg(1)? as u16;
            let text_ptr = emu.read_arg(2)?;
            let text = if text_ptr != 0 {
                emu.read_wide_string(text_ptr, 1024)?
            } else {
                String::new()
            };
            log::debug!("[USER32] SetDlgItemTextW(hwnd={:#x}, id={}, text='{}')", hwnd, id, text);
            if let Some(ref mut wm) = state.window_manager {
                wm.set_dlg_item_text(hwnd, id, &text);
                wm.render_dialog_controls(hwnd);
                wm.update_display();
            }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("user32", "SetDlgItemTextA") => {
            let hwnd = emu.read_arg(0)?;
            let id = emu.read_arg(1)? as u16;
            let text_ptr = emu.read_arg(2)?;
            let text = if text_ptr != 0 {
                emu.read_string(text_ptr, 1024)?
            } else {
                String::new()
            };
            log::debug!("[USER32] SetDlgItemTextA(hwnd={:#x}, id={}, text='{}')", hwnd, id, text);
            if let Some(ref mut wm) = state.window_manager {
                wm.set_dlg_item_text(hwnd, id, &text);
                wm.render_dialog_controls(hwnd);
                wm.update_display();
            }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("user32", "GetDlgItemTextW") => {
            let hwnd = emu.read_arg(0)?;
            let id = emu.read_arg(1)? as u16;
            let buf = emu.read_arg(2)?;
            let max_chars = emu.read_arg(3)? as u32;
            let text = if let Some(ref wm) = state.window_manager {
                wm.get_dlg_item_text(hwnd, id)
            } else {
                String::new()
            };
            if buf != 0 && max_chars > 0 {
                let wide: Vec<u16> = text.encode_utf16().collect();
                let copy_len = wide.len().min((max_chars - 1) as usize);
                for (i, &ch) in wide[..copy_len].iter().enumerate() {
                    emu.write_u16(buf + (i as u64) * 2, ch)?;
                }
                emu.write_u16(buf + (copy_len as u64) * 2, 0)?;
                emu.set_return_value(copy_len as u64)?;
            } else {
                emu.set_return_value(0)?;
            }
            Ok(())
        }
        ("user32", "GetDlgItemTextA") => {
            let hwnd = emu.read_arg(0)?;
            let id = emu.read_arg(1)? as u16;
            let buf = emu.read_arg(2)?;
            let max_chars = emu.read_arg(3)? as u32;
            let text = if let Some(ref wm) = state.window_manager {
                wm.get_dlg_item_text(hwnd, id)
            } else {
                String::new()
            };
            if buf != 0 && max_chars > 0 {
                let bytes = text.as_bytes();
                let copy_len = bytes.len().min((max_chars - 1) as usize);
                if copy_len > 0 {
                    emu.mem_write(buf, &bytes[..copy_len])?;
                }
                emu.mem_write(buf + copy_len as u64, &[0u8])?;
                emu.set_return_value(copy_len as u64)?;
            } else {
                emu.set_return_value(0)?;
            }
            Ok(())
        }
        ("user32", "EnableWindow") => {
            let child_hwnd = emu.read_arg(0)?;
            let enable = emu.read_arg(1)? != 0;
            // Try to find this as a dialog control
            let was_disabled = if let Some(ref mut wm) = state.window_manager {
                if let Some(ctrl) = wm.get_control_by_hwnd_mut(child_hwnd) {
                    let was = !ctrl.enabled;
                    ctrl.enabled = enable;
                    was
                } else {
                    false
                }
            } else {
                false
            };
            emu.set_return_value(was_disabled as u64)?;
            Ok(())
        }
        ("user32", "SendDlgItemMessageW") | ("user32", "SendDlgItemMessageA") => {
            let hwnd = emu.read_arg(0)?;
            let id = emu.read_arg(1)? as u16;
            let msg = emu.read_arg(2)? as u32;
            let wparam = emu.read_arg(3)?;
            let lparam = emu.read_arg(4)?;
            log::debug!("[USER32] SendDlgItemMessage(hwnd={:#x}, id={}, msg={:#x}, wp={:#x}, lp={:#x})",
                hwnd, id, msg, wparam, lparam);
            // Handle progress bar messages
            match msg {
                0x0402 => { // PBM_SETRANGE (WM_USER+2)
                    // lparam = MAKELPARAM(low, high)
                    let lo = (lparam & 0xFFFF) as u32;
                    let hi = ((lparam >> 16) & 0xFFFF) as u32;
                    if let Some(ref mut wm) = state.window_manager {
                        if let Some(ctrl) = wm.get_control_mut(hwnd, id) {
                            ctrl.progress_range = (lo, hi);
                        }
                    }
                }
                0x0406 => { // PBM_SETPOS (WM_USER+6) — 32-bit version (PBM_SETPOS32)
                    let pos = wparam as u32;
                    if let Some(ref mut wm) = state.window_manager {
                        if let Some(ctrl) = wm.get_control_mut(hwnd, id) {
                            ctrl.progress_pos = pos;
                        }
                        wm.render_dialog_controls(hwnd);
                        wm.update_display();
                    }
                }
                0x040A => { // PBM_SETRANGE32
                    let lo = wparam as u32;
                    let hi = lparam as u32;
                    if let Some(ref mut wm) = state.window_manager {
                        if let Some(ctrl) = wm.get_control_mut(hwnd, id) {
                            ctrl.progress_range = (lo, hi);
                        }
                    }
                }
                _ => {}
            }
            emu.set_return_value(0)?;
            Ok(())
        }
        ("user32", "IsDialogMessageW") | ("user32", "IsDialogMessageA") => {
            // IsDialogMessage(hDlg, lpMsg) -> BOOL
            // Return FALSE so the caller continues normal message processing
            emu.set_return_value(0)?;
            Ok(())
        }
        ("user32", "SetFocus") => {
            let hwnd = emu.read_arg(0)?;
            emu.set_return_value(hwnd)?; // return previous focus (fake)
            Ok(())
        }
        ("user32", "PeekMessageW") | ("user32", "PeekMessageA") => {
            crate::user32::peek_message_w(emu, state)
        }
        ("user32", "GetDC") => {
            let hwnd = emu.read_arg(0)?;
            let hdc = if let Some(ref mut gdi) = state.gdi {
                gdi.get_dc(hwnd)
            } else {
                0
            };
            emu.set_return_value(hdc)?;
            Ok(())
        }
        ("user32", "ReleaseDC") => {
            let _hwnd = emu.read_arg(0)?;
            let hdc = emu.read_arg(1)?;
            if let Some(ref mut gdi) = state.gdi {
                gdi.release_dc(hdc);
            }
            emu.set_return_value(1)?;
            Ok(())
        }

        // gdi32
        ("gdi32", "CreateSolidBrush") => {
            let color = emu.read_arg(0)? as u32;
            let h = if let Some(ref mut gdi) = state.gdi {
                gdi.create_solid_brush(color)
            } else { 0 };
            emu.set_return_value(h)?;
            Ok(())
        }
        ("gdi32", "CreatePen") => {
            let style = emu.read_arg(0)? as u32;
            let width = emu.read_arg(1)? as u32;
            let color = emu.read_arg(2)? as u32;
            let h = if let Some(ref mut gdi) = state.gdi {
                gdi.create_pen(style, width, color)
            } else { 0 };
            emu.set_return_value(h)?;
            Ok(())
        }
        ("gdi32", "CreateFontW") | ("gdi32", "CreateFontA") => {
            let height = emu.read_arg(0)? as i32;
            let h = if let Some(ref mut gdi) = state.gdi {
                gdi.create_font(height)
            } else { 0 };
            emu.set_return_value(h)?;
            Ok(())
        }
        ("gdi32", "SelectObject") => {
            let hdc = emu.read_arg(0)?;
            let obj = emu.read_arg(1)?;
            let old = if let Some(ref mut gdi) = state.gdi {
                gdi.select_object(hdc, obj)
            } else { 0 };
            emu.set_return_value(old)?;
            Ok(())
        }
        ("gdi32", "DeleteObject") => {
            let obj = emu.read_arg(0)?;
            if let Some(ref mut gdi) = state.gdi {
                gdi.delete_object(obj);
            }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("gdi32", "SetTextColor") => {
            let hdc = emu.read_arg(0)?;
            let color = emu.read_arg(1)? as u32;
            let old = if let Some(ref mut gdi) = state.gdi {
                gdi.set_text_color(hdc, color)
            } else { 0 };
            emu.set_return_value(old as u64)?;
            Ok(())
        }
        ("gdi32", "SetBkMode") => {
            let hdc = emu.read_arg(0)?;
            let mode = emu.read_arg(1)? as u32;
            let old = if let Some(ref mut gdi) = state.gdi {
                gdi.set_bk_mode(hdc, mode)
            } else { 0 };
            emu.set_return_value(old as u64)?;
            Ok(())
        }
        ("gdi32", "SetBkColor") => {
            let hdc = emu.read_arg(0)?;
            let color = emu.read_arg(1)? as u32;
            let old = if let Some(ref mut gdi) = state.gdi {
                gdi.set_bk_color(hdc, color)
            } else { 0 };
            emu.set_return_value(old as u64)?;
            Ok(())
        }
        ("gdi32", "Rectangle") => {
            let hdc = emu.read_arg(0)?;
            let left = emu.read_arg(1)? as i32;
            let top = emu.read_arg(2)? as i32;
            let right = emu.read_arg(3)? as i32;
            let bottom = emu.read_arg(4)? as i32;
            if let Some(ref mut gdi) = state.gdi {
                gdi.rectangle(hdc, left, top, right, bottom);
            }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("gdi32", "RoundRect") => {
            let hdc = emu.read_arg(0)?;
            let left = emu.read_arg(1)? as i32;
            let top = emu.read_arg(2)? as i32;
            let right = emu.read_arg(3)? as i32;
            let bottom = emu.read_arg(4)? as i32;
            let w = emu.read_arg(5)? as i32;
            let h = emu.read_arg(6)? as i32;
            if let Some(ref mut gdi) = state.gdi {
                gdi.round_rect(hdc, left, top, right, bottom, w, h);
            }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("gdi32", "Ellipse") => {
            let hdc = emu.read_arg(0)?;
            let left = emu.read_arg(1)? as i32;
            let top = emu.read_arg(2)? as i32;
            let right = emu.read_arg(3)? as i32;
            let bottom = emu.read_arg(4)? as i32;
            if let Some(ref mut gdi) = state.gdi {
                gdi.ellipse(hdc, left, top, right, bottom);
            }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("gdi32", "MoveToEx") => {
            let hdc = emu.read_arg(0)?;
            let x = emu.read_arg(1)? as i32;
            let y = emu.read_arg(2)? as i32;
            let old_pt = emu.read_arg(3)?;
            if let Some(ref mut gdi) = state.gdi {
                let (ox, oy) = gdi.move_to(hdc, x, y);
                if old_pt != 0 {
                    let _ = emu.write_u32(old_pt, ox as u32);
                    let _ = emu.write_u32(old_pt + 4, oy as u32);
                }
            }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("gdi32", "LineTo") => {
            let hdc = emu.read_arg(0)?;
            let x = emu.read_arg(1)? as i32;
            let y = emu.read_arg(2)? as i32;
            if let Some(ref mut gdi) = state.gdi {
                gdi.line_to(hdc, x, y);
            }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("gdi32", "TextOutW") | ("gdi32", "TextOutA") => {
            let hdc = emu.read_arg(0)?;
            let x = emu.read_arg(1)? as i32;
            let y = emu.read_arg(2)? as i32;
            let text_ptr = emu.read_arg(3)?;
            let _len = emu.read_arg(4)?;
            let text = if text_ptr != 0 {
                emu.read_wide_string(text_ptr, 256)?
            } else { String::new() };
            if let Some(ref mut gdi) = state.gdi {
                gdi.text_out(hdc, x, y, &text);
            }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("gdi32", "CreateCompatibleDC") => {
            let h = if let Some(ref mut gdi) = state.gdi {
                gdi.create_compatible_dc()
            } else { 0 };
            emu.set_return_value(h)?;
            Ok(())
        }
        ("gdi32", "BitBlt") => {
            let hdc_dest = emu.read_arg(0)?;
            let x_dest = emu.read_arg(1)? as i32;
            let y_dest = emu.read_arg(2)? as i32;
            let width = emu.read_arg(3)? as i32;
            let height = emu.read_arg(4)? as i32;
            let hdc_src = emu.read_arg(5)?;
            let x_src = emu.read_arg(6)? as i32;
            let y_src = emu.read_arg(7)? as i32;
            if let Some(ref mut gdi) = state.gdi {
                gdi.bit_blt(hdc_dest, x_dest, y_dest, width, height, hdc_src, x_src, y_src);
            }
            emu.set_return_value(1)?;
            Ok(())
        }
        ("gdi32", "PatBlt") => {
            let hdc = emu.read_arg(0)?;
            let x = emu.read_arg(1)? as i32;
            let y = emu.read_arg(2)? as i32;
            let width = emu.read_arg(3)? as i32;
            let height = emu.read_arg(4)? as i32;
            if let Some(ref mut gdi) = state.gdi {
                gdi.pat_blt(hdc, x, y, width, height);
            }
            emu.set_return_value(1)?;
            Ok(())
        }

        // --- GetFileInformationByHandle ---
        (_, "GetFileInformationByHandle") => {
            crate::kernel32::get_file_information_by_handle(emu, state)
        }
        // --- FindFirstFileW / FindNextFileW / FindClose ---
        (_, "FindFirstFileW") => {
            crate::kernel32::find_first_file_w(emu, state)
        }
        (_, "FindFirstFileExW") => {
            // FindFirstFileExW(lpFileName, fInfoLevelId, lpFindFileData, fSearchOp, lpSearchFilter, dwAdditionalFlags)
            // We treat it the same as FindFirstFileW — arg0=pattern, arg2=data
            let pattern_ptr = emu.read_arg(0)?;
            let data_ptr = emu.read_arg(2)?;
            // Temporarily patch args for our FindFirstFileW implementation
            // Actually, just call the same function — it reads arg(0) and arg(1)
            // but FindFirstFileExW has data at arg(2). Let's inline.
            let pattern = emu.read_wide_string(pattern_ptr, 260)?;
            let pattern_norm = pattern.replace('\\', "/");
            log::info!("[API] FindFirstFileExW(\"{}\")", pattern_norm);

            let (dir_path, file_pattern) = match pattern_norm.rfind('/') {
                Some(pos) => (&pattern_norm[..pos], &pattern_norm[pos + 1..]),
                None => (".", pattern_norm.as_str()),
            };

            let entries = match state.fs.list_directory(dir_path) {
                Ok(entries) => entries,
                Err(_) => {
                    state.last_error = ERROR_FILE_NOT_FOUND;
                    emu.set_return_value(INVALID_HANDLE_VALUE)?;
                    return Ok(());
                }
            };

            let matching: Vec<String> = entries
                .into_iter()
                .filter(|name| name != "." && name != ".." && crate::kernel32::wildcard_match(file_pattern, name))
                .collect();

            if matching.is_empty() {
                state.last_error = ERROR_FILE_NOT_FOUND;
                emu.set_return_value(INVALID_HANDLE_VALUE)?;
                return Ok(());
            }

            crate::kernel32::fill_find_data(emu, state, data_ptr, dir_path, &matching[0])?;

            let handle = state.handles.insert(crate::handle_table::HandleObject::FindSearch {
                entries: matching.iter().map(|s| format!("{}|{}", dir_path, s)).collect(),
                index: 1,
            });

            log::info!("[API] FindFirstFileExW: found {} matches, first=\"{}\"", matching.len(), &matching[0]);
            state.last_error = ERROR_SUCCESS;
            emu.set_return_value(handle)?;
            Ok(())
        }
        (_, "FindNextFileW") => {
            crate::kernel32::find_next_file_w(emu, state)
        }
        (_, "FindClose") => {
            crate::kernel32::find_close(emu, state)
        }

        // --- GetFullPathNameW: convert relative path to absolute ---
        (_, "GetFullPathNameW") => {
            let filename_ptr = emu.read_arg(0)?;
            let buf_len = emu.read_arg(1)? as u32;
            let buf_ptr = emu.read_arg(2)?;
            let _file_part_ptr = emu.read_arg(3)?;

            let filename = emu.read_wide_string(filename_ptr, 260)?;
            log::info!("[API] GetFullPathNameW(\"{}\")", filename);
            // Simple: if path starts with drive letter, it's already absolute
            let full_path = if filename.len() >= 2 && filename.as_bytes()[1] == b':' {
                filename.clone()
            } else {
                format!("C:\\{}", filename)
            };

            if buf_ptr != 0 && buf_len > 0 {
                let wide: Vec<u16> = full_path.encode_utf16().chain(std::iter::once(0)).collect();
                let chars_needed = wide.len() as u32 - 1; // not counting null
                if chars_needed < buf_len {
                    let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                    emu.mem_write(buf_ptr, &bytes)?;
                    emu.set_return_value(chars_needed as u64)?;
                } else {
                    emu.set_return_value((chars_needed + 1) as u64)?;
                }
            } else {
                let wide: Vec<u16> = full_path.encode_utf16().collect();
                emu.set_return_value((wide.len() + 1) as u64)?;
            }
            Ok(())
        }

        // --- GetEnvironmentVariableW ---
        (_, "GetEnvironmentVariableW") => {
            let name_ptr = emu.read_arg(0)?;
            let buf_ptr = emu.read_arg(1)?;
            let buf_size = emu.read_arg(2)? as u32;
            let name = emu.read_wide_string(name_ptr, 260)?;

            log::info!("[API] GetEnvironmentVariableW(\"{}\")", name);
            // Return empty for most env vars, but provide some defaults
            let value = match name.to_uppercase().as_str() {
                "SYSTEMROOT" => Some("C:\\Windows".to_string()),
                "WINDIR" => Some("C:\\Windows".to_string()),
                "USERPROFILE" => Some("C:\\Users\\User".to_string()),
                "APPDATA" => Some("C:\\Users\\User\\AppData\\Roaming".to_string()),
                "LOCALAPPDATA" => Some("C:\\Users\\User\\AppData\\Local".to_string()),
                "TEMP" | "TMP" => Some("C:\\Users\\User\\AppData\\Local\\Temp".to_string()),
                "PROGRAMDATA" => Some("C:\\ProgramData".to_string()),
                "PROGRAMFILES" => Some("C:\\Program Files".to_string()),
                "HOMEDRIVE" => Some("C:".to_string()),
                "HOMEPATH" => Some("\\Users\\User".to_string()),
                _ => None,
            };

            if let Some(val) = value {
                let wide: Vec<u16> = val.encode_utf16().chain(std::iter::once(0)).collect();
                let chars = wide.len() as u32 - 1;
                if buf_ptr != 0 && chars < buf_size {
                    let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                    emu.mem_write(buf_ptr, &bytes)?;
                    emu.set_return_value(chars as u64)?;
                } else {
                    emu.set_return_value((chars + 1) as u64)?;
                }
            } else {
                state.last_error = 203; // ERROR_ENVVAR_NOT_FOUND
                emu.set_return_value(0)?;
            }
            Ok(())
        }

        // --- DuplicateHandle ---
        (_, "DuplicateHandle") => {
            let _src_process = emu.read_arg(0)?;
            let src_handle = emu.read_arg(1)?;
            let _dst_process = emu.read_arg(2)?;
            let dst_handle_ptr = emu.read_arg(3)?;
            // Simple: just copy the handle value
            if dst_handle_ptr != 0 {
                emu.write_u64(dst_handle_ptr, src_handle)?;
            }
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }

        // --- GetConsoleWindow ---
        (_, "GetConsoleWindow") => {
            emu.set_return_value(0x12340)?; // Fake HWND for console
            Ok(())
        }

        // --- GetConsoleProcessList ---
        (_, "GetConsoleProcessList") => {
            let list_ptr = emu.read_arg(0)?;
            let count = emu.read_arg(1)?;
            if list_ptr != 0 && count > 0 {
                emu.write_u32(list_ptr, 0x1000)?; // Our process ID
            }
            emu.set_return_value(1)?; // 1 process
            Ok(())
        }

        // --- SetConsoleCP / SetConsoleOutputCP ---
        (_, "SetConsoleCP" | "SetConsoleOutputCP") => {
            emu.set_return_value(1)?;
            Ok(())
        }

        // --- VerSetConditionMask ---
        (_, "VerSetConditionMask") => {
            let mask = emu.read_arg(0)?;
            let type_mask = emu.read_arg(1)? as u32;
            let condition = emu.read_arg(2)? as u8;
            // Build the condition mask: each type gets 3 bits of condition
            let shift = match type_mask {
                0x02 => 0,  // VER_MAJORVERSION
                0x01 => 3,  // VER_MINORVERSION
                0x20 => 6,  // VER_SERVICEPACKMAJOR
                0x10 => 9,  // VER_SERVICEPACKMINOR
                0x04 => 12, // VER_BUILDNUMBER
                _ => 0,
            };
            let result = mask | ((condition as u64 & 0x7) << shift);
            emu.set_return_value(result)?;
            Ok(())
        }

        // --- VerifyVersionInfoW: always return TRUE (we're Windows 10) ---
        (_, "VerifyVersionInfoW") => {
            emu.set_return_value(1)?;
            Ok(())
        }

        // --- SHGetFolderPathW: older API for standard folder paths ---
        ("shell32", "SHGetFolderPathW") => {
            let _hwnd = emu.read_arg(0)?;
            let csidl = emu.read_arg(1)? as u32;
            let _token = emu.read_arg(2)?;
            let _flags = emu.read_arg(3)?;
            let path_buf = emu.read_arg(4)?;

            let path = match csidl & 0xFF {
                0x0023 => "C:\\Users\\User\\AppData\\Local",    // CSIDL_LOCAL_APPDATA
                0x001A => "C:\\Users\\User\\AppData\\Roaming",  // CSIDL_APPDATA
                0x0005 => "C:\\Users\\User\\Documents",         // CSIDL_PERSONAL/DOCUMENTS
                0x0024 => "C:\\Windows",                        // CSIDL_WINDOWS
                0x0025 => "C:\\Windows\\System32",              // CSIDL_SYSTEM
                0x0026 => "C:\\Program Files",                  // CSIDL_PROGRAM_FILES
                0x002B => "C:\\Program Files\\Common Files",    // CSIDL_PROGRAM_FILES_COMMON
                0x0027 => "C:\\Program Files",                  // CSIDL_PROGRAM_FILESX86
                _ => "C:\\Users\\User",
            };

            if path_buf != 0 {
                let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
                let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                emu.mem_write(path_buf, &bytes)?;
            }
            emu.set_return_value(0)?; // S_OK
            Ok(())
        }

        // --- SHGetKnownFolderPath: return standard folder paths ---
        ("shell32", "SHGetKnownFolderPath") => {
            let rfid_ptr = emu.read_arg(0)?;
            let _flags = emu.read_arg(1)?;
            let _token = emu.read_arg(2)?;
            let path_ptr_ptr = emu.read_arg(3)?;

            // Read the GUID to determine which folder
            let guid_bytes = emu.mem_read(rfid_ptr, 16)?;
            let data1 = u32::from_le_bytes(guid_bytes[0..4].try_into().unwrap());

            let path = match data1 {
                0x3EB685DB => "C:\\Users\\User\\AppData\\Roaming",       // FOLDERID_RoamingAppData
                0xF1B32785 => "C:\\Users\\User\\AppData\\Local",         // FOLDERID_LocalAppData
                0xFDD39AD0 => "C:\\Users\\User\\Documents",              // FOLDERID_Documents
                0x905e63b6 => "C:\\ProgramData",                          // FOLDERID_ProgramData
                0x62AB5D82 => "C:\\ProgramData",                          // FOLDERID_ProgramData (alt)
                _ => "C:\\Users\\User",
            };

            // Allocate wide string on heap (CoTaskMemAlloc style)
            let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
            let byte_size = wide.len() * 2;
            let str_addr = crate::kernel32::heap_alloc_simple(emu, state, byte_size as u64)?;
            let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
            emu.mem_write(str_addr, &bytes)?;

            if path_ptr_ptr != 0 {
                emu.write_u64(path_ptr_ptr, str_addr)?;
            }
            emu.set_return_value(0)?; // S_OK
            Ok(())
        }

        // --- COM stubs ---
        (_, "CoInitialize" | "CoInitializeEx") => {
            emu.set_return_value(0)?; // S_OK
            Ok(())
        }
        (_, "CoTaskMemFree") => {
            // No-op (we don't free heap memory)
            emu.set_return_value(0)?;
            Ok(())
        }
        (_, "CoUninitialize") => {
            Ok(())
        }
        (_, "CoCreateInstance") => {
            // CoCreateInstance(rclsid, pUnkOuter, dwClsContext, riid, ppv) -> HRESULT
            let _rclsid = emu.read_arg(0)?;
            let _punk = emu.read_arg(1)?;
            let _ctx = emu.read_arg(2)?;
            let _riid = emu.read_arg(3)?;
            let ppv = emu.read_arg(4)?;
            if ppv != 0 {
                emu.write_u64(ppv, 0)?;
            }
            emu.set_return_value(0x80004002u64)?; // E_NOINTERFACE
            Ok(())
        }

        // --- SHELL32: folder browsing ---
        ("shell32", "SHBrowseForFolderW") => {
            // BROWSEINFOW struct pointer in RCX
            let bi_ptr = emu.read_arg(0)?;
            let title_ptr = if bi_ptr != 0 {
                // lpszTitle is at offset 16 in BROWSEINFOW
                let bytes = emu.mem_read(bi_ptr + 16, 8)?;
                u64::from_le_bytes(bytes[..8].try_into().unwrap())
            } else {
                0
            };
            let title = if title_ptr != 0 {
                emu.read_wide_string(title_ptr, 256)?
            } else {
                "Select a folder".to_string()
            };

            log::info!("[SHELL32] SHBrowseForFolderW: title=\"{}\"", title);

            // Use macOS native folder picker via osascript
            let escaped = title.replace('\\', "\\\\").replace('"', "\\\"");
            let script = format!(
                r#"POSIX path of (choose folder with prompt "{}")"#,
                escaped
            );
            match std::process::Command::new("osascript")
                .arg("-e")
                .arg(&script)
                .output()
            {
                Ok(output) if output.status.success() => {
                    let posix_path = String::from_utf8_lossy(&output.stdout).trim().to_string();
                    log::info!("[SHELL32] SHBrowseForFolderW: user selected '{}'", posix_path);

                    // Convert POSIX path to Windows path.
                    // Try to match against mounted drives, otherwise use C:\ prefix.
                    let win_path = posix_to_win_path(&state.fs, &posix_path);
                    log::info!("[SHELL32] SHBrowseForFolderW: Windows path = '{}'", win_path);

                    // Allocate a fake PIDL: 4-byte header + wide string path
                    let wide: Vec<u16> = win_path.encode_utf16().chain(std::iter::once(0)).collect();
                    let pidl_size = 4 + wide.len() * 2;
                    let pidl = crate::kernel32::heap_alloc_simple(emu, state, pidl_size as u64)?;
                    // Write size as u16 at offset 0 (SHITEMID.cb)
                    emu.mem_write(pidl, &(pidl_size as u16).to_le_bytes())?;
                    // Write the wide string path at offset 4
                    let path_bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                    emu.mem_write(pidl + 4, &path_bytes)?;

                    // Store the path for SHGetPathFromIDListW to retrieve
                    state.browse_folder_result = Some((pidl, win_path));

                    emu.set_return_value(pidl)?;
                }
                _ => {
                    log::info!("[SHELL32] SHBrowseForFolderW: user cancelled");
                    emu.set_return_value(0)?; // NULL = cancelled
                }
            }
            Ok(())
        }
        ("shell32", "SHGetPathFromIDListW") => {
            let pidl = emu.read_arg(0)?;
            let path_buf = emu.read_arg(1)?;

            log::info!("[SHELL32] SHGetPathFromIDListW(pidl=0x{:x}, buf=0x{:x})", pidl, path_buf);

            if let Some((stored_pidl, ref path)) = state.browse_folder_result {
                if pidl == stored_pidl && path_buf != 0 {
                    // Write the Windows path as UTF-16LE to the buffer (MAX_PATH = 260 chars)
                    let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
                    let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                    emu.mem_write(path_buf, &bytes)?;
                    log::info!("[SHELL32] SHGetPathFromIDListW: wrote '{}'", path);
                    emu.set_return_value(1)?; // TRUE
                    return Ok(());
                }
            }
            emu.set_return_value(0)?; // FALSE
            Ok(())
        }

        // --- GDI32: GetDeviceCaps ---
        ("gdi32" | "gdi32full", "GetDeviceCaps") => {
            let _hdc = emu.read_arg(0)?;
            let index = emu.read_arg(1)? as i32;
            let val = match index {
                8 => 1920,   // HORZRES
                10 => 1080,  // VERTRES
                12 => 96,    // LOGPIXELSX
                88 => 96,    // LOGPIXELSY
                14 => 32,    // BITSPIXEL
                104 => 32,   // SIZEPALETTE (DT_RASDISPLAY = 1)
                _ => 0,
            };
            emu.set_return_value(val)?;
            Ok(())
        }

        // --- USER32: EnumDisplaySettingsW ---
        (_, "EnumDisplaySettingsW") => {
            let _device = emu.read_arg(0)?;
            let mode_num = emu.read_arg(1)? as i32;
            let devmode_ptr = emu.read_arg(2)?;

            if devmode_ptr != 0 && (mode_num == -1 || mode_num == 0) {
                // DEVMODEW: fill in key fields
                // dmSize at offset 0x44 (WORD)
                emu.write_u16(devmode_ptr + 0x44, 0x00DC)?; // sizeof(DEVMODEW)
                // dmPelsWidth at offset 0x6C (DWORD)
                emu.write_u32(devmode_ptr + 0x6C, 1920)?;
                // dmPelsHeight at offset 0x70 (DWORD)
                emu.write_u32(devmode_ptr + 0x70, 1080)?;
                // dmBitsPerPel at offset 0x68 (DWORD)
                emu.write_u32(devmode_ptr + 0x68, 32)?;
                // dmDisplayFrequency at offset 0x78 (DWORD)
                emu.write_u32(devmode_ptr + 0x78, 60)?;
                // dmFields at offset 0x46 (DWORD)
                emu.write_u32(devmode_ptr + 0x46, 0x1C0000)?; // DM_PELSWIDTH | DM_PELSHEIGHT | DM_BITSPERPEL
                emu.set_return_value(1)?;
            } else {
                emu.set_return_value(0)?;
            }
            Ok(())
        }

        // --- ADVAPI32: GetUserNameW ---
        (_, "GetUserNameW") => {
            let buf_ptr = emu.read_arg(0)?;
            let size_ptr = emu.read_arg(1)?;
            let username = "User";
            let wide: Vec<u16> = username.encode_utf16().chain(std::iter::once(0)).collect();
            if buf_ptr != 0 && size_ptr != 0 {
                let buf_size = emu.read_u32(size_ptr)? as usize;
                if buf_size >= wide.len() {
                    let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                    emu.mem_write(buf_ptr, &bytes)?;
                    emu.write_u32(size_ptr, wide.len() as u32)?;
                    emu.set_return_value(1)?;
                } else {
                    emu.write_u32(size_ptr, wide.len() as u32)?;
                    state.last_error = 122; // ERROR_INSUFFICIENT_BUFFER
                    emu.set_return_value(0)?;
                }
            } else {
                emu.set_return_value(0)?;
            }
            Ok(())
        }

        // --- WINMM stubs ---
        (_, "timeBeginPeriod" | "timeEndPeriod") => {
            emu.set_return_value(0)?; // TIMERR_NOERROR
            Ok(())
        }
        (_, "timeGetDevCaps") => {
            let caps_ptr = emu.read_arg(0)?;
            if caps_ptr != 0 {
                emu.write_u32(caps_ptr, 1)?;     // wPeriodMin = 1ms
                emu.write_u32(caps_ptr + 4, 1000000)?; // wPeriodMax
            }
            emu.set_return_value(0)?; // TIMERR_NOERROR
            Ok(())
        }

        // --- dwmapi stubs ---
        (_, "DwmSetWindowAttribute" | "DwmIsCompositionEnabled") => {
            emu.set_return_value(0)?; // S_OK
            Ok(())
        }

        // --- COMCTL32 ---
        (_, "Ordinal_17") => {
            // InitCommonControlsEx
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }

        // dbghelp.dll: ImageNtHeader — return pointer to PE NT headers
        (_, "ImageNtHeader") => {
            let base = emu.read_arg(0)?;
            // Read e_lfanew from DOS header at offset 0x3C
            let e_lfanew = emu.read_u32(base + 0x3C)? as u64;
            let nt_hdr = base + e_lfanew;
            log::info!("[API] ImageNtHeader(base={:#x}) -> {:#x}", base, nt_hdr);
            emu.set_return_value(nt_hdr)?;
            Ok(())
        }

        // ====================================================================
        // COM / OLE stubs (combase.dll, ole32.dll, oleaut32.dll)
        // ====================================================================
        (_, "CoInitialize") => {
            log::info!("[COM] CoInitialize()");
            emu.set_return_value(0)?; // S_OK
            Ok(())
        }
        (_, "CoInitializeEx") => {
            let _reserved = emu.read_arg(0)?;
            let coinit = emu.read_arg(1)?;
            log::info!("[COM] CoInitializeEx(coinit={:#x})", coinit);
            emu.set_return_value(0)?; // S_OK
            Ok(())
        }
        (_, "CoUninitialize") => {
            log::info!("[COM] CoUninitialize()");
            Ok(())
        }
        (_, "CoCreateInstance") => {
            let _rclsid = emu.read_arg(0)?;
            let _punk_outer = emu.read_arg(1)?;
            let _cls_context = emu.read_arg(2)?;
            let _riid = emu.read_arg(3)?;
            let ppv = emu.read_arg(4)?;
            log::warn!("[COM] CoCreateInstance(clsid={:#x}, riid={:#x}) -> E_NOINTERFACE", _rclsid, _riid);
            if ppv != 0 {
                emu.write_u64(ppv, 0)?;
            }
            emu.set_return_value(0x80004002u64)?; // E_NOINTERFACE
            Ok(())
        }
        (_, "CoCreateGuid") => {
            let guid_ptr = emu.read_arg(0)?;
            if guid_ptr != 0 {
                // Generate a pseudo-random GUID
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u64;
                emu.write_u64(guid_ptr, ts)?;
                emu.write_u64(guid_ptr + 8, ts.wrapping_mul(0x517cc1b727220a95))?;
            }
            emu.set_return_value(0)?; // S_OK
            Ok(())
        }
        (_, "CoTaskMemAlloc") => {
            let size = emu.read_arg(0)?;
            let addr = crate::kernel32::heap_alloc_simple(emu, state, size)?;
            log::debug!("[COM] CoTaskMemAlloc({}) -> {:#x}", size, addr);
            emu.set_return_value(addr)?;
            Ok(())
        }
        (_, "CoTaskMemFree") => {
            let _ptr = emu.read_arg(0)?;
            log::debug!("[COM] CoTaskMemFree({:#x})", _ptr);
            Ok(())
        }
        (_, "CoTaskMemRealloc") => {
            let _ptr = emu.read_arg(0)?;
            let size = emu.read_arg(1)?;
            let addr = crate::kernel32::heap_alloc_simple(emu, state, size)?;
            emu.set_return_value(addr)?;
            Ok(())
        }
        (_, "OleInitialize") => {
            log::info!("[OLE] OleInitialize()");
            emu.set_return_value(0)?; // S_OK
            Ok(())
        }
        (_, "OleUninitialize") => {
            log::info!("[OLE] OleUninitialize()");
            Ok(())
        }
        (_, "PropVariantClear" | "VariantClear") => {
            let pvar = emu.read_arg(0)?;
            if pvar != 0 {
                // Clear variant type to VT_EMPTY
                emu.write_u16(pvar, 0)?;
            }
            emu.set_return_value(0)?; // S_OK
            Ok(())
        }
        (_, "VariantInit") => {
            let pvar = emu.read_arg(0)?;
            if pvar != 0 {
                // Zero out 16-byte VARIANT
                emu.mem_write(pvar, &[0u8; 16])?;
            }
            Ok(())
        }
        (_, "SysAllocString") => {
            let olestr = emu.read_arg(0)?;
            if olestr == 0 {
                emu.set_return_value(0)?;
                return Ok(());
            }
            // Read wide string, compute length
            let mut len = 0u64;
            loop {
                let ch = emu.read_u16(olestr + len * 2)?;
                if ch == 0 { break; }
                len += 1;
            }
            let byte_len = len * 2;
            // BSTR: 4-byte length prefix + string data + null terminator
            let alloc_size = 4 + byte_len + 2;
            let ptr = crate::kernel32::heap_alloc_simple(emu, state, alloc_size)?;
            emu.write_u32(ptr, byte_len as u32)?;
            // Copy string data
            let buf = emu.mem_read(olestr, (byte_len + 2) as usize)?;
            emu.mem_write(ptr + 4, &buf)?;
            emu.set_return_value(ptr + 4)?; // BSTR points past length prefix
            Ok(())
        }
        (_, "SysAllocStringLen") => {
            let olestr = emu.read_arg(0)?;
            let cch = emu.read_arg(1)? as u64;
            let byte_len = cch * 2;
            let alloc_size = 4 + byte_len + 2;
            let ptr = crate::kernel32::heap_alloc_simple(emu, state, alloc_size)?;
            emu.write_u32(ptr, byte_len as u32)?;
            if olestr != 0 {
                let buf = emu.mem_read(olestr, byte_len as usize)?;
                emu.mem_write(ptr + 4, &buf)?;
            }
            emu.write_u16(ptr + 4 + byte_len, 0)?; // null terminator
            emu.set_return_value(ptr + 4)?;
            Ok(())
        }
        (_, "SysFreeString") => {
            // No-op (we don't track individual BSTR allocations)
            emu.set_return_value(0)?;
            Ok(())
        }
        (_, "SysStringLen") => {
            let bstr = emu.read_arg(0)?;
            if bstr == 0 {
                emu.set_return_value(0)?;
            } else {
                let byte_len = emu.read_u32(bstr - 4)? as u64;
                emu.set_return_value(byte_len / 2)?; // return char count
            }
            Ok(())
        }
        (_, "StringFromGUID2") => {
            let _rguid = emu.read_arg(0)?;
            let lpsz = emu.read_arg(1)?;
            let cch_max = emu.read_arg(2)? as u64;
            if lpsz != 0 && cch_max >= 39 {
                // Write a placeholder GUID string
                let guid_str = "{00000000-0000-0000-0000-000000000000}";
                let wide: Vec<u16> = guid_str.encode_utf16().chain(std::iter::once(0)).collect();
                let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                emu.mem_write(lpsz, &bytes)?;
                emu.set_return_value(39)?; // chars written
            } else {
                emu.set_return_value(0)?;
            }
            Ok(())
        }

        // ====================================================================
        // version.dll stubs
        // ====================================================================
        (_, "GetFileVersionInfoSizeW" | "GetFileVersionInfoSizeA") => {
            let _filename = emu.read_arg(0)?;
            let handle_ptr = emu.read_arg(1)?;
            if handle_ptr != 0 {
                emu.write_u32(handle_ptr, 0)?;
            }
            emu.set_return_value(0)?; // 0 = no version info
            state.last_error = 1813; // ERROR_RESOURCE_TYPE_NOT_FOUND
            Ok(())
        }
        (_, "GetFileVersionInfoW" | "GetFileVersionInfoA") => {
            emu.set_return_value(0)?; // FALSE
            Ok(())
        }
        (_, "VerQueryValueW" | "VerQueryValueA") => {
            emu.set_return_value(0)?; // FALSE
            Ok(())
        }
        (_, "GetFileVersionInfoSizeExW") => {
            let handle_ptr = emu.read_arg(2)?;
            if handle_ptr != 0 {
                emu.write_u32(handle_ptr, 0)?;
            }
            emu.set_return_value(0)?;
            state.last_error = 1813;
            Ok(())
        }

        // ====================================================================
        // shlwapi.dll stubs
        // ====================================================================
        (_, "PathCombineW") => {
            let dest = emu.read_arg(0)?;
            let dir = emu.read_arg(1)?;
            let file = emu.read_arg(2)?;
            if dest != 0 && dir != 0 {
                // Read directory wide string
                let dir_str = emu.read_wide_string(dir, 260)?;
                let file_str = if file != 0 { emu.read_wide_string(file, 260)? } else { String::new() };
                let combined = if file_str.is_empty() {
                    dir_str
                } else if dir_str.ends_with('\\') {
                    format!("{}{}", dir_str, file_str)
                } else {
                    format!("{}\\{}", dir_str, file_str)
                };
                let wide: Vec<u16> = combined.encode_utf16().chain(std::iter::once(0)).collect();
                let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                emu.mem_write(dest, &bytes)?;
                emu.set_return_value(dest)?;
            } else {
                emu.set_return_value(0)?;
            }
            Ok(())
        }
        (_, "PathIsRelativeW") => {
            let path = emu.read_arg(0)?;
            if path != 0 {
                let s = emu.read_wide_string(path, 1024)?;
                let is_relative = !(s.starts_with('\\') || (s.len() >= 2 && s.as_bytes()[1] == b':'));
                emu.set_return_value(if is_relative { 1 } else { 0 })?;
            } else {
                emu.set_return_value(1)?;
            }
            Ok(())
        }
        (_, "PathIsRelativeA") => {
            let path = emu.read_arg(0)?;
            if path != 0 {
                let s = emu.read_string(path, 1024)?;
                let is_relative = !(s.starts_with('\\') || (s.len() >= 2 && s.as_bytes()[1] == b':'));
                emu.set_return_value(if is_relative { 1 } else { 0 })?;
            } else {
                emu.set_return_value(1)?;
            }
            Ok(())
        }
        (_, "PathFileExistsW") => {
            let path = emu.read_arg(0)?;
            if path != 0 {
                let win_path = emu.read_wide_string(path, 1024)?;
                let exists = if let Ok(host_path) = state.fs.resolve_path(&win_path) {
                    host_path.exists()
                } else { false };
                emu.set_return_value(if exists { 1 } else { 0 })?;
            } else {
                emu.set_return_value(0)?;
            }
            Ok(())
        }
        (_, "PathFileExistsA") => {
            let path = emu.read_arg(0)?;
            if path != 0 {
                let win_path = emu.read_string(path, 1024)?;
                let exists = if let Ok(host_path) = state.fs.resolve_path(&win_path) {
                    host_path.exists()
                } else { false };
                emu.set_return_value(if exists { 1 } else { 0 })?;
            } else {
                emu.set_return_value(0)?;
            }
            Ok(())
        }
        (_, "PathAppendW") => {
            // Just return TRUE - path already contains the string
            emu.set_return_value(1)?;
            Ok(())
        }
        (_, "PathRemoveFileSpecW") => {
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        (_, "StrChrW") => {
            let str_ptr = emu.read_arg(0)?;
            let ch = emu.read_arg(1)? as u16;
            if str_ptr != 0 {
                let mut offset = 0u64;
                loop {
                    let c = emu.read_u16(str_ptr + offset * 2)?;
                    if c == 0 { emu.set_return_value(0)?; break; }
                    if c == ch { emu.set_return_value(str_ptr + offset * 2)?; break; }
                    offset += 1;
                }
            } else {
                emu.set_return_value(0)?;
            }
            Ok(())
        }

        // ====================================================================
        // bcrypt.dll stubs
        // ====================================================================
        (_, "BCryptOpenAlgorithmProvider") => {
            let ph_algorithm = emu.read_arg(0)?;
            if ph_algorithm != 0 {
                emu.write_u64(ph_algorithm, 0xBC01)?; // fake handle
            }
            emu.set_return_value(0)?; // STATUS_SUCCESS
            Ok(())
        }
        (_, "BCryptCloseAlgorithmProvider") => {
            emu.set_return_value(0)?; // STATUS_SUCCESS
            Ok(())
        }
        (_, "BCryptGenRandom") => {
            let _h_algorithm = emu.read_arg(0)?;
            let pb_buffer = emu.read_arg(1)?;
            let cb_buffer = emu.read_arg(2)? as usize;
            if pb_buffer != 0 && cb_buffer > 0 {
                // Fill with pseudo-random data
                let ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos() as u64;
                let mut buf = vec![0u8; cb_buffer];
                let mut state_val = ts;
                for chunk in buf.chunks_mut(8) {
                    state_val = state_val.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                    let bytes = state_val.to_le_bytes();
                    for (i, b) in chunk.iter_mut().enumerate() {
                        *b = bytes[i % 8];
                    }
                }
                emu.mem_write(pb_buffer, &buf)?;
            }
            emu.set_return_value(0)?; // STATUS_SUCCESS
            Ok(())
        }
        (_, "BCryptGetProperty") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        (_, "BCryptCreateHash" | "BCryptDestroyHash" | "BCryptHashData" | "BCryptFinishHash") => {
            emu.set_return_value(0)?; // STATUS_SUCCESS
            Ok(())
        }

        // ====================================================================
        // crypt32.dll stubs
        // ====================================================================
        (_, "CryptProtectData" | "CryptUnprotectData") => {
            // Return FALSE — no DPAPI support
            emu.set_return_value(0)?;
            state.last_error = 13; // ERROR_INVALID_DATA
            Ok(())
        }
        (_, "CertOpenStore" | "CertOpenSystemStoreW" | "CertOpenSystemStoreA") => {
            emu.set_return_value(0)?; // NULL store handle
            Ok(())
        }
        (_, "CertCloseStore") => {
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        (_, "CertEnumCertificatesInStore") => {
            emu.set_return_value(0)?; // NULL — no certificates
            Ok(())
        }

        // ====================================================================
        // ws2_32.dll — Winsock stubs
        // ====================================================================
        (_, "WSAStartup") => {
            let _version = emu.read_arg(0)?;
            let wsa_data = emu.read_arg(1)?;
            log::info!("[WS2] WSAStartup(version={:#x})", _version);
            if wsa_data != 0 {
                // Fill WSADATA: wVersion, wHighVersion
                emu.write_u16(wsa_data, 0x0202)?;     // wVersion = 2.2
                emu.write_u16(wsa_data + 2, 0x0202)?;  // wHighVersion = 2.2
            }
            emu.set_return_value(0)?; // success
            Ok(())
        }
        (_, "WSACleanup") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        (_, "WSAGetLastError") => {
            emu.set_return_value(state.last_error as u64)?;
            Ok(())
        }
        (_, "WSASetLastError") => {
            let err = emu.read_arg(0)? as u32;
            state.last_error = err;
            Ok(())
        }
        (_, "socket") if dll_name == "ws2_32" => {
            let af = emu.read_arg(0)? as i32;
            let sock_type = emu.read_arg(1)? as i32;
            let protocol = emu.read_arg(2)? as i32;
            log::info!("[WS2] socket(af={}, type={}, proto={})", af, sock_type, protocol);
            // Map to macOS socket
            let fd = unsafe { libc::socket(af, sock_type, protocol) };
            if fd < 0 {
                state.last_error = 10093; // WSANOTINITIALISED
                emu.set_return_value(u64::MAX)?; // INVALID_SOCKET
            } else {
                emu.set_return_value(fd as u64)?;
            }
            Ok(())
        }
        (_, "closesocket") => {
            let fd = emu.read_arg(0)? as i32;
            unsafe { libc::close(fd); }
            emu.set_return_value(0)?;
            Ok(())
        }
        (_, "connect") if dll_name == "ws2_32" => {
            let fd = emu.read_arg(0)? as i32;
            let name_ptr = emu.read_arg(1)?;
            let namelen = emu.read_arg(2)? as usize;
            log::info!("[WS2] connect(fd={}, namelen={})", fd, namelen);
            if name_ptr != 0 && namelen > 0 && namelen <= 128 {
                let buf = emu.mem_read(name_ptr, namelen)?;
                let ret = unsafe {
                    libc::connect(fd, buf.as_ptr() as *const libc::sockaddr, namelen as u32)
                };
                if ret < 0 {
                    let errno = unsafe { *libc::__error() };
                    state.last_error = posix_to_wsa_error(errno);
                    emu.set_return_value(u64::MAX)?; // SOCKET_ERROR
                } else {
                    emu.set_return_value(0)?;
                }
            } else {
                state.last_error = 10014; // WSAEFAULT
                emu.set_return_value(u64::MAX)?;
            }
            Ok(())
        }
        (_, "send") if dll_name == "ws2_32" => {
            let fd = emu.read_arg(0)? as i32;
            let buf_ptr = emu.read_arg(1)?;
            let len = emu.read_arg(2)? as usize;
            let _flags = emu.read_arg(3)? as i32;
            if buf_ptr != 0 && len > 0 {
                let buf = emu.mem_read(buf_ptr, len)?;
                let ret = unsafe { libc::send(fd, buf.as_ptr() as *const libc::c_void, len, 0) };
                if ret < 0 {
                    let errno = unsafe { *libc::__error() };
                    state.last_error = posix_to_wsa_error(errno);
                    emu.set_return_value(u64::MAX)?;
                } else {
                    emu.set_return_value(ret as u64)?;
                }
            } else {
                emu.set_return_value(u64::MAX)?;
            }
            Ok(())
        }
        (_, "recv") if dll_name == "ws2_32" => {
            let fd = emu.read_arg(0)? as i32;
            let buf_ptr = emu.read_arg(1)?;
            let len = emu.read_arg(2)? as usize;
            let _flags = emu.read_arg(3)? as i32;
            if buf_ptr != 0 && len > 0 {
                let mut buf = vec![0u8; len];
                let ret = unsafe { libc::recv(fd, buf.as_mut_ptr() as *mut libc::c_void, len, 0) };
                if ret < 0 {
                    let errno = unsafe { *libc::__error() };
                    state.last_error = posix_to_wsa_error(errno);
                    emu.set_return_value(u64::MAX)?;
                } else {
                    emu.mem_write(buf_ptr, &buf[..ret as usize])?;
                    emu.set_return_value(ret as u64)?;
                }
            } else {
                emu.set_return_value(u64::MAX)?;
            }
            Ok(())
        }
        (_, "bind") if dll_name == "ws2_32" => {
            let fd = emu.read_arg(0)? as i32;
            let name_ptr = emu.read_arg(1)?;
            let namelen = emu.read_arg(2)? as usize;
            if name_ptr != 0 && namelen > 0 && namelen <= 128 {
                let buf = emu.mem_read(name_ptr, namelen)?;
                let ret = unsafe {
                    libc::bind(fd, buf.as_ptr() as *const libc::sockaddr, namelen as u32)
                };
                if ret < 0 {
                    let errno = unsafe { *libc::__error() };
                    state.last_error = posix_to_wsa_error(errno);
                    emu.set_return_value(u64::MAX)?;
                } else {
                    emu.set_return_value(0)?;
                }
            } else {
                emu.set_return_value(u64::MAX)?;
            }
            Ok(())
        }
        (_, "listen") if dll_name == "ws2_32" => {
            let fd = emu.read_arg(0)? as i32;
            let backlog = emu.read_arg(1)? as i32;
            let ret = unsafe { libc::listen(fd, backlog) };
            if ret < 0 {
                emu.set_return_value(u64::MAX)?;
            } else {
                emu.set_return_value(0)?;
            }
            Ok(())
        }
        (_, "accept") if dll_name == "ws2_32" => {
            let fd = emu.read_arg(0)? as i32;
            let addr_ptr = emu.read_arg(1)?;
            let addrlen_ptr = emu.read_arg(2)?;
            let mut addrlen: libc::socklen_t = 0;
            if addrlen_ptr != 0 {
                addrlen = emu.read_u32(addrlen_ptr)? as libc::socklen_t;
            }
            let mut addr_buf = vec![0u8; addrlen as usize];
            let ret = unsafe {
                libc::accept(fd, addr_buf.as_mut_ptr() as *mut libc::sockaddr, &mut addrlen)
            };
            if ret < 0 {
                let errno = unsafe { *libc::__error() };
                state.last_error = posix_to_wsa_error(errno);
                emu.set_return_value(u64::MAX)?;
            } else {
                if addr_ptr != 0 {
                    emu.mem_write(addr_ptr, &addr_buf[..addrlen as usize])?;
                }
                if addrlen_ptr != 0 {
                    emu.write_u32(addrlen_ptr, addrlen as u32)?;
                }
                emu.set_return_value(ret as u64)?;
            }
            Ok(())
        }
        (_, "setsockopt") if dll_name == "ws2_32" => {
            let fd = emu.read_arg(0)? as i32;
            let level = emu.read_arg(1)? as i32;
            let optname = emu.read_arg(2)? as i32;
            let optval_ptr = emu.read_arg(3)?;
            let optlen = emu.read_arg(4)? as usize;
            if optval_ptr != 0 && optlen > 0 && optlen <= 256 {
                let buf = emu.mem_read(optval_ptr, optlen)?;
                let ret = unsafe {
                    libc::setsockopt(fd, level, optname, buf.as_ptr() as *const libc::c_void, optlen as u32)
                };
                emu.set_return_value(if ret < 0 { u64::MAX } else { 0 })?;
            } else {
                emu.set_return_value(u64::MAX)?;
            }
            Ok(())
        }
        (_, "getsockopt") if dll_name == "ws2_32" => {
            emu.set_return_value(0)?;
            Ok(())
        }
        (_, "select") if dll_name == "ws2_32" => {
            // Return 0 (timeout) for now
            emu.set_return_value(0)?;
            Ok(())
        }
        (_, "ioctlsocket") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        (_, "getaddrinfo" | "GetAddrInfoW") => {
            let _node = emu.read_arg(0)?;
            let _service = emu.read_arg(1)?;
            let _hints = emu.read_arg(2)?;
            let res_ptr = emu.read_arg(3)?;
            log::info!("[WS2] getaddrinfo()");
            if res_ptr != 0 {
                emu.write_u64(res_ptr, 0)?;
            }
            emu.set_return_value(11001u64)?; // WSAHOST_NOT_FOUND
            Ok(())
        }
        (_, "freeaddrinfo" | "FreeAddrInfoW") => {
            Ok(())
        }
        (_, "gethostname") => {
            let name_ptr = emu.read_arg(0)?;
            let namelen = emu.read_arg(1)? as usize;
            if name_ptr != 0 && namelen > 0 {
                let hostname = b"VDK-HOST\0";
                let write_len = hostname.len().min(namelen);
                emu.mem_write(name_ptr, &hostname[..write_len])?;
                emu.set_return_value(0)?;
            } else {
                emu.set_return_value(u64::MAX)?;
            }
            Ok(())
        }
        (_, "htons" | "htonl" | "ntohs" | "ntohl") => {
            let val = emu.read_arg(0)?;
            let result = match func_name.as_str() {
                "htons" | "ntohs" => (val as u16).swap_bytes() as u64,
                "htonl" | "ntohl" => (val as u32).swap_bytes() as u64,
                _ => val,
            };
            emu.set_return_value(result)?;
            Ok(())
        }
        (_, "inet_addr") => {
            let _addr_str = emu.read_arg(0)?;
            emu.set_return_value(0xFFFFFFFFu64)?; // INADDR_NONE
            Ok(())
        }
        (_, "WSASocketW") => {
            let af = emu.read_arg(0)? as i32;
            let sock_type = emu.read_arg(1)? as i32;
            let protocol = emu.read_arg(2)? as i32;
            log::info!("[WS2] WSASocketW(af={}, type={}, proto={})", af, sock_type, protocol);
            let fd = unsafe { libc::socket(af, sock_type, protocol) };
            if fd < 0 {
                state.last_error = 10093;
                emu.set_return_value(u64::MAX)?;
            } else {
                emu.set_return_value(fd as u64)?;
            }
            Ok(())
        }
        (_, "WSAIoctl") => {
            emu.set_return_value(u64::MAX)?;
            state.last_error = 10045; // WSAEOPNOTSUPP
            Ok(())
        }
        (_, "WSARecv" | "WSASend") => {
            emu.set_return_value(u64::MAX)?;
            state.last_error = 10093;
            Ok(())
        }
        (_, "__WSAFDIsSet") => {
            emu.set_return_value(0)?;
            Ok(())
        }

        // ====================================================================
        // winhttp.dll stubs
        // ====================================================================
        (_, "WinHttpOpen") => {
            log::info!("[WINHTTP] WinHttpOpen()");
            emu.set_return_value(0xA001)?; // fake handle
            Ok(())
        }
        (_, "WinHttpCloseHandle") => {
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        (_, "WinHttpConnect") => {
            emu.set_return_value(0xA002)?; // fake handle
            Ok(())
        }
        (_, "WinHttpOpenRequest") => {
            emu.set_return_value(0xA003)?; // fake handle
            Ok(())
        }
        (_, "WinHttpSendRequest") => {
            emu.set_return_value(0)?; // FALSE — no network
            state.last_error = 12029; // ERROR_WINHTTP_CANNOT_CONNECT
            Ok(())
        }
        (_, "WinHttpReceiveResponse" | "WinHttpQueryDataAvailable" | "WinHttpReadData") => {
            emu.set_return_value(0)?; // FALSE
            state.last_error = 12029;
            Ok(())
        }
        (_, "WinHttpSetOption" | "WinHttpSetTimeouts") => {
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        (_, "WinHttpQueryHeaders") => {
            emu.set_return_value(0)?; // FALSE
            state.last_error = 12150; // ERROR_WINHTTP_HEADER_NOT_FOUND
            Ok(())
        }

        // ====================================================================
        // uxtheme.dll stubs
        // ====================================================================
        (_, "IsThemeActive") => {
            emu.set_return_value(0)?; // FALSE — no themes
            Ok(())
        }
        (_, "IsAppThemed") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        (_, "OpenThemeData") => {
            emu.set_return_value(0)?; // NULL — theme not available
            Ok(())
        }
        (_, "CloseThemeData") => {
            emu.set_return_value(0)?; // S_OK
            Ok(())
        }
        (_, "SetWindowTheme") => {
            emu.set_return_value(0)?; // S_OK
            Ok(())
        }
        (_, "GetThemeSysColor" | "GetThemeSysSize") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        (_, "DrawThemeBackground" | "DrawThemeText" | "DrawThemeParentBackground") => {
            emu.set_return_value(0x80004005u64)?; // E_FAIL — no theme
            Ok(())
        }
        (_, "BufferedPaintInit" | "BufferedPaintUnInit") => {
            emu.set_return_value(0)?; // S_OK
            Ok(())
        }

        // ====================================================================
        // wtsapi32.dll stubs
        // ====================================================================
        (_, "WTSQuerySessionInformationW") => {
            let ppbuf = emu.read_arg(3)?;
            let pbytes = emu.read_arg(4)?;
            if ppbuf != 0 { emu.write_u64(ppbuf, 0)?; }
            if pbytes != 0 { emu.write_u32(pbytes, 0)?; }
            emu.set_return_value(0)?; // FALSE
            Ok(())
        }
        (_, "WTSFreeMemory") => {
            Ok(())
        }

        // ====================================================================
        // cfgmgr32.dll stubs
        // ====================================================================
        (_, "CM_Get_Device_ID_ListW" | "CM_Get_Device_ID_List_SizeW") => {
            // Return CR_SUCCESS with 0 devices
            let buf_len_ptr = if func_name.contains("Size") { emu.read_arg(1)? } else { 0 };
            if buf_len_ptr != 0 {
                emu.write_u32(buf_len_ptr, 2)?; // just double-null
            }
            emu.set_return_value(0)?; // CR_SUCCESS
            Ok(())
        }

        // ====================================================================
        // imm32.dll stubs
        // ====================================================================
        (_, "ImmGetContext") => {
            emu.set_return_value(0)?; // NULL — no IME context
            Ok(())
        }
        (_, "ImmReleaseContext") => {
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        (_, "ImmGetDefaultIMEWnd") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        (_, "ImmDisableIME") => {
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        (_, "ImmAssociateContextEx") => {
            emu.set_return_value(0)?;
            Ok(())
        }

        // ====================================================================
        // psapi.dll stubs (mostly forwards to kernelbase)
        // ====================================================================
        (_, "EnumProcessModules" | "EnumProcessModulesEx") => {
            let _hprocess = emu.read_arg(0)?;
            let lphmodule = emu.read_arg(1)?;
            let cb = emu.read_arg(2)? as u64;
            let lpcb_needed = emu.read_arg(3)?;
            if lphmodule != 0 && cb >= 8 {
                // Return just the main module
                emu.write_u64(lphmodule, state.pe_image_base)?;
            }
            if lpcb_needed != 0 {
                emu.write_u32(lpcb_needed, 8)?; // 1 module * 8 bytes
            }
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        (_, "GetModuleInformation") => {
            let ppv = emu.read_arg(2)?;
            if ppv != 0 {
                // MODULEINFO: lpBaseOfDll, SizeOfImage, EntryPoint
                emu.write_u64(ppv, state.pe_image_base)?;
                emu.write_u32(ppv + 8, state.pe_image_size as u32)?;
                emu.write_u64(ppv + 16, state.pe_entry_point)?;
            }
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }

        // ====================================================================
        // cabinet.dll stub
        // ====================================================================
        (_, "FDICreate" | "FDIDestroy" | "FDICopy") => {
            emu.set_return_value(0)?;
            Ok(())
        }

        // ====================================================================
        // comdlg32.dll stubs
        // ====================================================================
        (_, "GetOpenFileNameW" | "GetOpenFileNameA") => {
            log::info!("[COMDLG32] GetOpenFileName() -> cancelled");
            emu.set_return_value(0)?; // FALSE — user cancelled
            Ok(())
        }
        (_, "GetSaveFileNameW" | "GetSaveFileNameA") => {
            log::info!("[COMDLG32] GetSaveFileName() -> cancelled");
            emu.set_return_value(0)?;
            Ok(())
        }
        (_, "CommDlgExtendedError") => {
            emu.set_return_value(0)?; // no error
            Ok(())
        }

        // ====================================================================
        // shell32 additional stubs
        // ====================================================================
        (_, "ShellExecuteW" | "ShellExecuteA") => {
            log::info!("[SHELL32] ShellExecute() -> stub");
            emu.set_return_value(42)?; // > 32 means success
            Ok(())
        }
        (_, "SHGetSpecialFolderPathW") => {
            let buf = emu.read_arg(1)?;
            let csidl = emu.read_arg(2)? as u32;
            let folder = match csidl {
                0x0023 => "C:\\Users\\User\\AppData\\Roaming",  // CSIDL_APPDATA
                0x001C => "C:\\Users\\User\\AppData\\Local",     // CSIDL_LOCAL_APPDATA
                0x0005 => "C:\\Users\\User\\Documents",          // CSIDL_PERSONAL
                0x0027 => "C:\\Users\\User\\AppData\\Local\\Temp",
                0x0024 => "C:\\Windows",                          // CSIDL_WINDOWS
                0x0025 => "C:\\Windows\\System32",                // CSIDL_SYSTEM
                0x0026 => "C:\\Program Files",                    // CSIDL_PROGRAM_FILES
                _ => "C:\\Users\\User",
            };
            if buf != 0 {
                let wide: Vec<u16> = folder.encode_utf16().chain(std::iter::once(0)).collect();
                let bytes: Vec<u8> = wide.iter().flat_map(|c| c.to_le_bytes()).collect();
                emu.mem_write(buf, &bytes)?;
            }
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        (_, "SHFileOperationW") => {
            emu.set_return_value(0)?; // success
            Ok(())
        }
        (_, "CommandLineToArgvW") => {
            let cmd_line = emu.read_arg(0)?;
            let argc_ptr = emu.read_arg(1)?;
            if argc_ptr != 0 {
                emu.write_u32(argc_ptr, 1)?; // 1 argument
            }
            // Allocate array with single pointer to the command line
            let arr = crate::kernel32::heap_alloc_simple(emu, state, 16)?;
            emu.write_u64(arr, cmd_line)?;
            emu.set_return_value(arr)?;
            Ok(())
        }
        (_, "DragAcceptFiles") => {
            Ok(())
        }
        (_, "ExtractIconExW" | "ExtractIconExA") => {
            emu.set_return_value(0)?;
            Ok(())
        }

        // --- GDI32: Pixel format functions (needed for OpenGL) ---
        ("gdi32" | "gdi32full", "ChoosePixelFormat") => {
            // Return pixel format index 1 (success)
            emu.set_return_value(1)?;
            Ok(())
        }
        ("gdi32" | "gdi32full", "DescribePixelFormat") => {
            let _hdc = emu.read_arg(0)?;
            let _format = emu.read_arg(1)?;
            let n_bytes = emu.read_arg(2)? as usize;
            let ppfd = emu.read_arg(3)?;
            if ppfd != 0 && n_bytes >= 40 {
                // Fill PIXELFORMATDESCRIPTOR with reasonable values
                let zeros = vec![0u8; n_bytes.min(40)];
                emu.mem_write(ppfd, &zeros)?;
                emu.write_u16(ppfd, 40)?;        // nSize
                emu.write_u16(ppfd + 2, 1)?;     // nVersion
                // dwFlags: PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER
                emu.write_u32(ppfd + 4, 0x25)?;
                emu.write_u8(ppfd + 8, 0)?;      // iPixelType = PFD_TYPE_RGBA
                emu.write_u8(ppfd + 9, 32)?;     // cColorBits
                emu.write_u8(ppfd + 22, 24)?;    // cDepthBits
                emu.write_u8(ppfd + 23, 8)?;     // cStencilBits
            }
            emu.set_return_value(1)?; // max pixel format index
            Ok(())
        }
        ("gdi32" | "gdi32full", "SetPixelFormat") => {
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        ("gdi32" | "gdi32full", "SwapBuffers") => {
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }

        // --- OpenGL32: WGL functions ---
        ("opengl32", "wglCreateContext") => {
            log::info!("[GL] wglCreateContext");
            emu.set_return_value(0xA001)?; // fake HGLRC
            Ok(())
        }
        ("opengl32", "wglDeleteContext") => {
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        ("opengl32", "wglMakeCurrent") => {
            log::info!("[GL] wglMakeCurrent");
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        ("opengl32", "wglGetProcAddress") => {
            let name_ptr = emu.read_arg(0)?;
            let name = emu.read_string(name_ptr, 256)?;
            // Dynamically register a thunk for this GL extension function
            match emu.register_thunk_runtime("opengl32.dll", &name) {
                Ok(addr) => {
                    log::debug!("[GL] wglGetProcAddress(\"{}\") -> {:#x}", name, addr);
                    emu.set_return_value(addr)?;
                }
                Err(e) => {
                    log::warn!("[GL] wglGetProcAddress(\"{}\"): failed to register: {:?}", name, e);
                    emu.set_return_value(0)?;
                }
            }
            Ok(())
        }
        ("opengl32", "wglShareLists") => {
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        ("opengl32", "wglChoosePixelFormatARB") => {
            // Args: HDC, attribIList, attribFList, nMaxFormats, piFormats, nNumFormats
            let _hdc = emu.read_arg(0)?;
            let _attrib_i_list = emu.read_arg(1)?;
            let _attrib_f_list = emu.read_arg(2)?;
            let _n_max_formats = emu.read_arg(3)? as u32;
            let pi_formats = emu.read_arg(4)?;
            let n_num_formats = emu.read_arg(5)?;
            // Return pixel format 1
            if pi_formats != 0 {
                emu.write_u32(pi_formats, 1)?;
            }
            if n_num_formats != 0 {
                emu.write_u32(n_num_formats, 1)?;
            }
            log::debug!("[GL] wglChoosePixelFormatARB -> format 1");
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        ("opengl32", "wglCreateContextAttribsARB") => {
            // Args: HDC, hShareContext, attribList
            log::info!("[GL] wglCreateContextAttribsARB");
            emu.set_return_value(0xA002)?; // fake HGLRC
            Ok(())
        }
        ("opengl32", "wglSwapIntervalEXT") => {
            emu.set_return_value(1)?; // TRUE
            Ok(())
        }
        ("opengl32", "wglGetExtensionsStringARB" | "wglGetExtensionsStringEXT") => {
            // Return pointer to a string with key WGL extensions
            let base = crate::gdi::ensure_wgl_extensions_string(emu, state);
            emu.set_return_value(base)?;
            Ok(())
        }

        // --- OpenGL32: Core GL functions ---
        ("opengl32", "glGetString") => {
            crate::gdi::gl_get_string(emu, state)
        }
        ("opengl32", "glGetStringi") => {
            crate::gdi::gl_get_stringi(emu, state)
        }
        ("opengl32", "glGetIntegerv") => {
            crate::gdi::gl_get_integerv(emu, state)
        }
        ("opengl32", "glGetError") => {
            emu.set_return_value(0)?; // GL_NO_ERROR
            Ok(())
        }
        ("opengl32", "glGetFloatv") => {
            // Zero out the buffer for safety
            let _pname = emu.read_arg(0)?;
            let params = emu.read_arg(1)?;
            if params != 0 {
                let zeros = [0u8; 64];
                let _ = emu.mem_write(params, &zeros);
            }
            emu.set_return_value(0)?;
            Ok(())
        }

        // GL state functions (no-ops)
        ("opengl32", "glEnable" | "glDisable" | "glClear" | "glClearColor" |
         "glClearDepth" | "glClearStencil" | "glViewport" | "glScissor" |
         "glDepthFunc" | "glDepthMask" | "glDepthRange" | "glBlendFunc" |
         "glBlendEquation" | "glColorMask" | "glStencilFunc" | "glStencilOp" |
         "glStencilMask" | "glCullFace" | "glFrontFace" | "glPolygonMode" |
         "glPolygonOffset" | "glLineWidth" | "glPointSize" | "glPixelStorei" |
         "glFlush" | "glFinish" | "glHint" | "glReadBuffer" | "glDrawBuffer") => {
            emu.set_return_value(0)?;
            Ok(())
        }

        // GL object generation — return sequential IDs
        ("opengl32", "glGenTextures" | "glGenBuffers" | "glGenVertexArrays" |
         "glGenFramebuffers" | "glGenRenderbuffers" | "glGenSamplers" |
         "glCreateProgram" | "glGenQueries") => {
            crate::gdi::gl_gen_objects(emu, state, &func_name)
        }
        ("opengl32", "glCreateShader") => {
            let _type = emu.read_arg(0)?;
            let id = state.gl_next_id();
            emu.set_return_value(id)?;
            Ok(())
        }

        // GL bind/delete/use (no-ops)
        ("opengl32", "glBindTexture" | "glBindBuffer" | "glBindVertexArray" |
         "glBindFramebuffer" | "glBindRenderbuffer" | "glBindSampler" |
         "glActiveTexture" | "glDeleteTextures" | "glDeleteBuffers" |
         "glDeleteVertexArrays" | "glDeleteFramebuffers" | "glDeleteRenderbuffers" |
         "glDeleteSamplers" | "glDeleteShader" | "glDeleteProgram" |
         "glDeleteQueries" | "glUseProgram" | "glAttachShader" | "glDetachShader" |
         "glLinkProgram" | "glCompileShader" | "glBufferData" | "glBufferSubData" |
         "glTexImage2D" | "glTexSubImage2D" | "glTexParameteri" | "glTexParameterf" |
         "glTexStorage2D" | "glTexStorage3D" | "glSamplerParameteri" |
         "glSamplerParameterf" | "glFramebufferTexture2D" | "glFramebufferRenderbuffer" |
         "glRenderbufferStorage" | "glVertexAttribPointer" | "glVertexAttribIPointer" |
         "glEnableVertexAttribArray" | "glDisableVertexAttribArray" |
         "glDrawArrays" | "glDrawElements" | "glDrawElementsBaseVertex" |
         "glDrawRangeElements" | "glMultiDrawElements" | "glUniform1i" |
         "glUniform1f" | "glUniform2f" | "glUniform3f" | "glUniform4f" |
         "glUniform1iv" | "glUniform2fv" | "glUniform3fv" | "glUniform4fv" |
         "glUniformMatrix4fv" | "glUniformMatrix3fv" | "glGenerateMipmap" |
         "glBlendFuncSeparate" | "glBlendEquationSeparate" | "glStencilFuncSeparate" |
         "glStencilOpSeparate" | "glStencilMaskSeparate" |
         "glVertexAttrib4f" | "glPatchParameteri") => {
            emu.set_return_value(0)?;
            Ok(())
        }

        // GL queries that return TRUE/success
        ("opengl32", "glIsEnabled" | "glIsTexture" | "glIsBuffer" |
         "glIsFramebuffer" | "glIsRenderbuffer" | "glIsProgram" | "glIsShader") => {
            emu.set_return_value(1)?;
            Ok(())
        }

        // GL shader source / get (need minimal implementation)
        ("opengl32", "glShaderSource") => {
            emu.set_return_value(0)?;
            Ok(())
        }
        ("opengl32", "glGetShaderiv") => {
            let _shader = emu.read_arg(0)?;
            let pname = emu.read_arg(1)? as u32;
            let params = emu.read_arg(2)?;
            if params != 0 {
                match pname {
                    0x8B81 => emu.write_u32(params, 1)?, // GL_COMPILE_STATUS = TRUE
                    0x8B84 => emu.write_u32(params, 0)?, // GL_INFO_LOG_LENGTH = 0
                    _ => emu.write_u32(params, 0)?,
                }
            }
            emu.set_return_value(0)?;
            Ok(())
        }
        ("opengl32", "glGetProgramiv") => {
            let _program = emu.read_arg(0)?;
            let pname = emu.read_arg(1)? as u32;
            let params = emu.read_arg(2)?;
            if params != 0 {
                match pname {
                    0x8B82 => emu.write_u32(params, 1)?, // GL_LINK_STATUS = TRUE
                    0x8B84 => emu.write_u32(params, 0)?, // GL_INFO_LOG_LENGTH = 0
                    0x8B86 => emu.write_u32(params, 0)?, // GL_ACTIVE_UNIFORMS = 0
                    _ => emu.write_u32(params, 0)?,
                }
            }
            emu.set_return_value(0)?;
            Ok(())
        }
        ("opengl32", "glGetUniformLocation") => {
            // Return a fake uniform location
            let id = state.gl_next_id();
            emu.set_return_value(id)?;
            Ok(())
        }
        ("opengl32", "glGetAttribLocation") => {
            let id = state.gl_next_id();
            emu.set_return_value(id)?;
            Ok(())
        }
        ("opengl32", "glCheckFramebufferStatus") => {
            emu.set_return_value(0x8CD5)?; // GL_FRAMEBUFFER_COMPLETE
            Ok(())
        }
        ("opengl32", "glMapBufferRange") => {
            let _target = emu.read_arg(0)? as u32;
            let _offset = emu.read_arg(1)?;
            let length = emu.read_arg(2)?;
            let _access = emu.read_arg(3)? as u32;
            // Allocate heap memory for the mapped buffer
            let addr = crate::kernel32::heap_alloc_simple(emu, state, length)?;
            log::debug!("[GL] glMapBufferRange(length={:#x}) -> {:#x}", length, addr);
            emu.set_return_value(addr)?;
            Ok(())
        }
        ("opengl32", "glMapBuffer") => {
            let _target = emu.read_arg(0)? as u32;
            let _access = emu.read_arg(1)? as u32;
            // We don't know the buffer size, allocate a generous 64MB
            let addr = crate::kernel32::heap_alloc_simple(emu, state, 0x4000000)?;
            log::debug!("[GL] glMapBuffer -> {:#x}", addr);
            emu.set_return_value(addr)?;
            Ok(())
        }
        ("opengl32", "glMapNamedBufferRange") => {
            let _buffer = emu.read_arg(0)? as u32;
            let _offset = emu.read_arg(1)?;
            let length = emu.read_arg(2)?;
            let _access = emu.read_arg(3)? as u32;
            let addr = crate::kernel32::heap_alloc_simple(emu, state, length)?;
            log::debug!("[GL] glMapNamedBufferRange(length={:#x}) -> {:#x}", length, addr);
            emu.set_return_value(addr)?;
            Ok(())
        }
        ("opengl32", "glMapNamedBuffer") => {
            let _buffer = emu.read_arg(0)? as u32;
            let _access = emu.read_arg(1)? as u32;
            let addr = crate::kernel32::heap_alloc_simple(emu, state, 0x4000000)?;
            log::debug!("[GL] glMapNamedBuffer -> {:#x}", addr);
            emu.set_return_value(addr)?;
            Ok(())
        }
        ("opengl32", "glUnmapBuffer" | "glUnmapNamedBuffer") => {
            emu.set_return_value(1)?; // GL_TRUE
            Ok(())
        }
        ("opengl32", "glFenceSync") => {
            emu.set_return_value(1)?; // fake sync object
            Ok(())
        }
        ("opengl32", "glClientWaitSync") => {
            emu.set_return_value(0x911A)?; // GL_ALREADY_SIGNALED
            Ok(())
        }
        ("opengl32", "glDeleteSync") => {
            emu.set_return_value(0)?;
            Ok(())
        }

        // Catch-all for remaining GL functions — return 0, don't warn
        ("opengl32", _) if func_name.starts_with("gl") || func_name.starts_with("wgl") => {
            log::debug!("[GL] stub {}!{} -> 0", dll_name, func_name);
            emu.set_return_value(0)?;
            Ok(())
        }

        // Default: stub -- log warning, return 0
        _ => {
            log::warn!("[STUB] {}!{} -- returning 0", dll_name, func_name);
            emu.set_return_value(0)?;
            Ok(())
        }
    }
}
