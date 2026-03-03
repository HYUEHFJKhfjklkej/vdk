use crate::{WinApiError, WinState};
use vdk_cpu::Emulator;
use vdk_cpu::Prot;

// ---------------------------------------------------------------------------
// Memory allocation (using existing bump allocator)
// ---------------------------------------------------------------------------

/// malloc(size_t size) -> void*
pub fn malloc(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let size = emu.read_arg(0)?;
    log::debug!("[MSVCRT] malloc({})", size);
    // malloc(0) should return a unique pointer, not NULL
    let alloc_size = if size == 0 { 1 } else { size };
    alloc_heap(emu, state, alloc_size, false)
}

/// calloc(size_t count, size_t size) -> void*
pub fn calloc(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let count = emu.read_arg(0)?;
    let size = emu.read_arg(1)?;
    let total = count.saturating_mul(size);
    if total == 0 {
        emu.set_return_value(0)?;
        return Ok(());
    }
    alloc_heap(emu, state, total, true)
}

/// realloc(void* ptr, size_t size) -> void*
pub fn realloc(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let ptr = emu.read_arg(0)?;
    let size = emu.read_arg(1)?;
    if ptr == 0 {
        // realloc(NULL, size) = malloc(size)
        if size == 0 {
            emu.set_return_value(0)?;
            return Ok(());
        }
        return alloc_heap(emu, state, size, false);
    }
    if size == 0 {
        // realloc(ptr, 0) = free(ptr)
        emu.set_return_value(0)?;
        return Ok(());
    }
    // Allocate new block and copy old data
    let old_size = state.heap_allocs.get(&ptr).copied().unwrap_or(0);
    let new_addr = crate::kernel32::heap_alloc_simple(emu, state, size)?;
    if old_size > 0 {
        let copy_size = std::cmp::min(old_size, size) as usize;
        let data = emu.mem_read(ptr, copy_size)?;
        emu.mem_write(new_addr, &data)?;
    }
    state.heap_allocs.remove(&ptr);
    emu.set_return_value(new_addr)?;
    Ok(())
}

/// free(void* ptr) — no-op for bump allocator
pub fn free(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0)?;
    Ok(())
}

fn alloc_heap(
    emu: &mut Emulator,
    state: &mut WinState,
    size: u64,
    zero: bool,
) -> Result<(), WinApiError> {
    // Use the unified heap allocator to avoid page-remapping bugs
    let flags = if zero { 0x00000008 } else { 0 }; // HEAP_ZERO_MEMORY
    let addr = crate::kernel32::heap_alloc_simple(emu, state, size)?;
    if !zero {
        // heap_alloc_simple always zeros (HEAP_ZERO_MEMORY), but for malloc
        // we don't need zeroing. The memory is already zero from mmap anyway.
    }
    emu.set_return_value(addr)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// CRT initialization stubs
// ---------------------------------------------------------------------------

/// __set_app_type(int type)
pub fn set_app_type(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _app_type = emu.read_arg(0)?;
    emu.set_return_value(0)?;
    Ok(())
}

/// __setusermatherr(void* handler)
pub fn setusermatherr(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0)?;
    Ok(())
}

/// __wgetmainargs(int* argc, wchar_t*** argv, wchar_t*** envp, int doWildcard, void* startinfo) -> int
pub fn wgetmainargs(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let argc_ptr = emu.read_arg(0)?;
    let argv_ptr = emu.read_arg(1)?;
    let envp_ptr = emu.read_arg(2)?;

    log::info!("[MSVCRT] __wgetmainargs: argc_ptr={:#x}, argv_ptr={:#x}, envp_ptr={:#x}", argc_ptr, argv_ptr, envp_ptr);

    // Allocate memory for argv array and strings
    let align = 16u64;
    let offset = (state.heap_offset + align - 1) & !(align - 1);
    let base = state.process_heap + offset;

    let page_base = base & !0xFFFF;
    let _ = emu.mem_map(page_base, 0x10000, Prot::READ | Prot::WRITE);

    // Write "program.exe\0" as wide string
    let prog = "program.exe";
    let wide: Vec<u16> = prog.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes: Vec<u8> = wide.iter().flat_map(|&w| w.to_le_bytes()).collect();
    let prog_addr = base;
    emu.mem_write(prog_addr, &bytes)?;

    // argv array: [pointer_to_prog, NULL]
    let argv_arr_addr = (base + bytes.len() as u64 + 7) & !7;
    emu.write_u64(argv_arr_addr, prog_addr)?;
    emu.write_u64(argv_arr_addr + 8, 0)?;

    // envp array: [NULL]
    let envp_arr_addr = argv_arr_addr + 16;
    emu.write_u64(envp_arr_addr, 0)?;

    state.heap_offset = (envp_arr_addr + 8) - state.process_heap;

    log::info!("[MSVCRT] __wgetmainargs: prog_addr={:#x}, argv_arr_addr={:#x}, envp_arr_addr={:#x}", prog_addr, argv_arr_addr, envp_arr_addr);

    if argc_ptr != 0 {
        emu.write_u32(argc_ptr, 1)?;
        log::info!("[MSVCRT] wrote argc=1 to {:#x}", argc_ptr);
    }
    if argv_ptr != 0 {
        emu.write_u64(argv_ptr, argv_arr_addr)?;
        log::info!("[MSVCRT] wrote argv={:#x} to {:#x}", argv_arr_addr, argv_ptr);
    }
    if envp_ptr != 0 {
        emu.write_u64(envp_ptr, envp_arr_addr)?;
    }

    emu.set_return_value(0)?;
    Ok(())
}

/// __getmainargs(int* argc, char*** argv, char*** envp, int doWildcard, void* startinfo) -> int
pub fn getmainargs(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let argc_ptr = emu.read_arg(0)?;
    let argv_ptr = emu.read_arg(1)?;
    let envp_ptr = emu.read_arg(2)?;

    let align = 16u64;
    let offset = (state.heap_offset + align - 1) & !(align - 1);
    let base = state.process_heap + offset;

    let page_base = base & !0xFFFF;
    let _ = emu.mem_map(page_base, 0x10000, Prot::READ | Prot::WRITE);

    // Write "program.exe\0" as ASCII
    let prog = b"program.exe\0";
    let prog_addr = base;
    emu.mem_write(prog_addr, prog)?;

    // argv array: [pointer_to_prog, NULL]
    let argv_arr_addr = (base + prog.len() as u64 + 7) & !7;
    emu.write_u64(argv_arr_addr, prog_addr)?;
    emu.write_u64(argv_arr_addr + 8, 0)?;

    // envp array: [NULL]
    let envp_arr_addr = argv_arr_addr + 16;
    emu.write_u64(envp_arr_addr, 0)?;

    state.heap_offset = (envp_arr_addr + 8) - state.process_heap;

    if argc_ptr != 0 {
        emu.write_u32(argc_ptr, 1)?;
    }
    if argv_ptr != 0 {
        emu.write_u64(argv_ptr, argv_arr_addr)?;
    }
    if envp_ptr != 0 {
        emu.write_u64(envp_ptr, envp_arr_addr)?;
    }

    emu.set_return_value(0)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Process control
// ---------------------------------------------------------------------------

/// exit(int code)
pub fn exit_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let code = emu.read_arg(0)? as i32;
    log::info!("[MSVCRT] exit({})", code);
    std::process::exit(code);
}

/// abort()
pub fn abort_crt(_emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    log::info!("[MSVCRT] abort()");
    std::process::exit(3);
}

/// _cexit() — cleanup without termination
pub fn cexit(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0)?;
    Ok(())
}

/// _onexit(func) -> func or NULL
pub fn onexit(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let func = emu.read_arg(0)?;
    emu.set_return_value(func)?;
    Ok(())
}

/// _amsg_exit(int errnum) — runtime error exit
pub fn amsg_exit(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let errnum = emu.read_arg(0)? as i32;
    log::error!("[MSVCRT] _amsg_exit({})", errnum);
    std::process::exit(255);
}

// ---------------------------------------------------------------------------
// Exception handling
// ---------------------------------------------------------------------------

/// __C_specific_handler — SEH handler (stub)
pub fn c_specific_handler(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    log::warn!("[MSVCRT] __C_specific_handler called (stub)");
    emu.set_return_value(1)?; // EXCEPTION_EXECUTE_HANDLER
    Ok(())
}

/// _CxxThrowException — C++ throw.
/// Dispatches the exception through .pdata to find a catch handler.
/// Calls the catch funclet via call_pe_callback, gets the continuation
/// address from RAX, then redirects execution there.
pub fn cxx_throw_exception(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let exception_object = emu.read_arg(0)?;
    let throw_info = emu.read_arg(1)?;
    log::info!("[MSVCRT] _CxxThrowException(obj={:#x}, info={:#x})", exception_object, throw_info);

    let handler_info = match crate::seh::dispatch_cpp_exception(emu, state) {
        Ok(Some(info)) => info,
        Ok(None) => {
            log::error!("[MSVCRT] _CxxThrowException: no catch handler found — terminating");
            state.exit_code = Some(3);
            std::process::exit(3);
        }
        Err(e) => {
            log::error!("[MSVCRT] _CxxThrowException: exception dispatch failed: {} — terminating", e);
            state.exit_code = Some(3);
            std::process::exit(3);
        }
    };

    log::info!(
        "[MSVCRT] Calling catch funclet at {:#x} (established_frame={:#x}, cont={:?})",
        handler_info.handler_va, handler_info.established_frame,
        handler_info.continuation_va.map(|v| format!("{:#x}", v)),
    );

    // Call the catch funclet: RCX = exception object, RDX = established frame.
    // MSVC catch funclets return the continuation address in RAX.
    let funclet_result = emu.call_pe_callback(
        handler_info.handler_va,
        &[exception_object, handler_info.established_frame],
    );

    match funclet_result {
        Ok(continuation_va) => {
            // The funclet returned a continuation address in RAX.
            // Use it if valid, otherwise use the one from metadata.
            let cont = if continuation_va != 0 {
                continuation_va
            } else if let Some(meta_cont) = handler_info.continuation_va {
                meta_cont
            } else {
                log::warn!("[MSVCRT] Funclet returned 0 and no continuation known — exiting");
                state.exit_code = Some(0);
                std::process::exit(0);
            };

            log::info!("[MSVCRT] Funclet returned continuation {:#x}", cont);

            // Set up saved_state to jump to the continuation address.
            // The continuation expects RSP = established_frame (stack is unwound).
            let return_rsp = handler_info.established_frame - 8;
            let _ = emu.mem_write(return_rsp, &cont.to_le_bytes());
            emu.saved_state.rsp = return_rsp;
            emu.saved_state.rax = 0;
            Ok(())
        }
        Err(e) => {
            log::error!("[MSVCRT] Catch funclet failed: {} — terminating", e);
            state.exit_code = Some(3);
            std::process::exit(3);
        }
    }
}

/// __CxxFrameHandler — C++ exception frame handler.
pub fn cxx_frame_handler(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    log::warn!("[MSVCRT] __CxxFrameHandler called (stub)");
    emu.set_return_value(1)?; // EXCEPTION_EXECUTE_HANDLER
    Ok(())
}

// ---------------------------------------------------------------------------
// I/O functions
// ---------------------------------------------------------------------------

/// __iob_func() -> FILE* array (stdin=0, stdout=1, stderr=2)
pub fn iob_func(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    // Allocate a fake FILE array (3 entries × 48 bytes each for x64 MSVC)
    let align = 16u64;
    let offset = (state.heap_offset + align - 1) & !(align - 1);
    let addr = state.process_heap + offset;
    let total_size: u64 = 48 * 3;

    let page_base = addr & !0xFFFF;
    let _ = emu.mem_map(page_base, 0x10000, Prot::READ | Prot::WRITE);

    let zeros = vec![0u8; total_size as usize];
    emu.mem_write(addr, &zeros)?;

    state.heap_offset = offset + total_size;
    emu.set_return_value(addr)?;
    Ok(())
}

/// fputs(const char* str, FILE* stream) -> int
pub fn fputs_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let str_ptr = emu.read_arg(0)?;
    let _stream = emu.read_arg(1)?;

    if str_ptr != 0 {
        let s = emu.read_string(str_ptr, 4096)?;
        print!("{}", s);
        emu.set_return_value(0)?; // success (non-negative)
    } else {
        emu.set_return_value(u64::MAX)?; // EOF = -1
    }
    Ok(())
}

/// fputc(int c, FILE* stream) -> int
pub fn fputc_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let ch = emu.read_arg(0)? as u8;
    let _stream = emu.read_arg(1)?;

    print!("{}", ch as char);
    emu.set_return_value(ch as u64)?;
    Ok(())
}

/// fflush(FILE* stream) -> int
pub fn fflush_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    use std::io::Write;
    let _ = std::io::stdout().flush();
    let _ = std::io::stderr().flush();
    emu.set_return_value(0)?;
    Ok(())
}

/// fprintf(FILE* stream, const char* format, ...) -> int
pub fn fprintf_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _stream = emu.read_arg(0)?;
    let format_ptr = emu.read_arg(1)?;

    if format_ptr != 0 {
        let format = emu.read_string(format_ptr, 4096)?;
        eprint!("{}", format);
        emu.set_return_value(format.len() as u64)?;
    } else {
        emu.set_return_value(0)?;
    }
    Ok(())
}

/// fwrite(const void* buffer, size_t size, size_t count, FILE* stream) -> size_t
pub fn fwrite_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let buffer_ptr = emu.read_arg(0)?;
    let size = emu.read_arg(1)?;
    let count = emu.read_arg(2)?;
    let _stream = emu.read_arg(3)?;

    let total = (size * count) as usize;
    if buffer_ptr != 0 && total > 0 {
        let data = emu.mem_read(buffer_ptr, total)?;
        let text = String::from_utf8_lossy(&data);
        eprint!("{}", text);
    }

    emu.set_return_value(count)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// C library string/memory functions
// ---------------------------------------------------------------------------

/// memcpy(void* dst, const void* src, size_t n) -> void*
pub fn memcpy_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let dst = emu.read_arg(0)?;
    let src = emu.read_arg(1)?;
    let n = emu.read_arg(2)? as usize;

    if n > 0 && dst != 0 && src != 0 {
        let data = emu.mem_read(src, n)?;
        emu.mem_write(dst, &data)?;
    }
    emu.set_return_value(dst)?; // memcpy returns dst
    Ok(())
}

/// memmove(void* dst, const void* src, size_t n) -> void*
pub fn memmove_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let dst = emu.read_arg(0)?;
    let src = emu.read_arg(1)?;
    let n = emu.read_arg(2)? as usize;

    if n > 0 && dst != 0 && src != 0 {
        let data = emu.mem_read(src, n)?;
        emu.mem_write(dst, &data)?;
    }
    emu.set_return_value(dst)?;
    Ok(())
}

/// memset(void* dst, int ch, size_t n) -> void*
pub fn memset_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let dst = emu.read_arg(0)?;
    let ch = emu.read_arg(1)? as u8;
    let n = emu.read_arg(2)? as usize;

    if n > 0 && dst != 0 {
        let data = vec![ch; n];
        emu.mem_write(dst, &data)?;
    }
    emu.set_return_value(dst)?;
    Ok(())
}

/// memcmp(const void* s1, const void* s2, size_t n) -> int
pub fn memcmp_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let s1 = emu.read_arg(0)?;
    let s2 = emu.read_arg(1)?;
    let n = emu.read_arg(2)? as usize;

    if n == 0 || s1 == 0 || s2 == 0 {
        emu.set_return_value(0)?;
        return Ok(());
    }
    let d1 = emu.mem_read(s1, n)?;
    let d2 = emu.mem_read(s2, n)?;
    let result = d1.cmp(&d2) as i32;
    emu.set_return_value(result as u64)?;
    Ok(())
}

/// strlen(const char* s) -> size_t
pub fn strlen_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let s = emu.read_arg(0)?;
    if s == 0 {
        emu.set_return_value(0)?;
        return Ok(());
    }
    let str = emu.read_string(s, 65536)?;
    emu.set_return_value(str.len() as u64)?;
    Ok(())
}

/// wcslen(const wchar_t* s) -> size_t
pub fn wcslen_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let s = emu.read_arg(0)?;
    if s == 0 {
        emu.set_return_value(0)?;
        return Ok(());
    }
    let str = emu.read_wide_string(s, 65536)?;
    emu.set_return_value(str.encode_utf16().count() as u64)?;
    Ok(())
}

/// strcmp(const char* s1, const char* s2) -> int
pub fn strcmp_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let s1_ptr = emu.read_arg(0)?;
    let s2_ptr = emu.read_arg(1)?;
    let s1 = if s1_ptr != 0 { emu.read_string(s1_ptr, 4096)? } else { String::new() };
    let s2 = if s2_ptr != 0 { emu.read_string(s2_ptr, 4096)? } else { String::new() };
    let result = s1.cmp(&s2) as i32;
    emu.set_return_value(result as u64)?;
    Ok(())
}

/// strncmp(const char* s1, const char* s2, size_t n) -> int
pub fn strncmp_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let s1_ptr = emu.read_arg(0)?;
    let s2_ptr = emu.read_arg(1)?;
    let n = emu.read_arg(2)? as usize;

    if n == 0 {
        emu.set_return_value(0)?;
        return Ok(());
    }

    let s1 = if s1_ptr != 0 { emu.read_string(s1_ptr, n)? } else { String::new() };
    let s2 = if s2_ptr != 0 { emu.read_string(s2_ptr, n)? } else { String::new() };

    let cmp_len = std::cmp::min(n, std::cmp::min(s1.len(), s2.len()));
    let result = s1[..std::cmp::min(cmp_len, s1.len())]
        .cmp(&s2[..std::cmp::min(cmp_len, s2.len())]) as i32;
    emu.set_return_value(result as u64)?;
    Ok(())
}

/// signal(int sig, void* handler) -> void*
pub fn signal_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _sig = emu.read_arg(0)?;
    let _handler = emu.read_arg(1)?;
    emu.set_return_value(0)?; // SIG_DFL
    Ok(())
}

/// vfprintf(FILE* stream, const char* format, va_list args) -> int
pub fn vfprintf_crt(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _stream = emu.read_arg(0)?;
    let format_ptr = emu.read_arg(1)?;

    if format_ptr != 0 {
        let format = emu.read_string(format_ptr, 4096)?;
        eprint!("{}", format);
        emu.set_return_value(format.len() as u64)?;
    } else {
        emu.set_return_value(0)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Native x86_64 code for _initterm
// ---------------------------------------------------------------------------

/// Generate native x86_64 machine code for _initterm.
///
/// ```c
/// void _initterm(PFV *pfbegin, PFV *pfend) {
///     while (pfbegin < pfend) {
///         if (*pfbegin != NULL)
///             (*pfbegin)();
///         ++pfbegin;
///     }
/// }
/// ```
///
/// Uses Windows x64 calling convention: RCX=pfbegin, RDX=pfend.
pub fn generate_initterm_code() -> Vec<u8> {
    vec![
        // Prologue: save callee-saved registers
        0x53,                           // push rbx
        0x56,                           // push rsi
        0x57,                           // push rdi
        0x48, 0x83, 0xEC, 0x20,       // sub rsp, 0x20  (shadow space)
        // Move args to callee-saved registers
        0x48, 0x89, 0xCE,             // mov rsi, rcx  (pfbegin)
        0x48, 0x89, 0xD7,             // mov rdi, rdx  (pfend)
        // .loop:  (offset 13)
        0x48, 0x39, 0xFE,             // cmp rsi, rdi
        0x73, 0x10,                    // jae .done  (+16 → offset 34)
        0x48, 0x8B, 0x06,             // mov rax, [rsi]
        0x48, 0x83, 0xC6, 0x08,       // add rsi, 8
        0x48, 0x85, 0xC0,             // test rax, rax
        0x74, 0xEF,                    // jz .loop  (-17 → offset 13)
        0xFF, 0xD0,                    // call rax
        0xEB, 0xEB,                    // jmp .loop (-21 → offset 13)
        // .done:  (offset 34)
        0x48, 0x83, 0xC4, 0x20,       // add rsp, 0x20
        0x5F,                           // pop rdi
        0x5E,                           // pop rsi
        0x5B,                           // pop rbx
        0x31, 0xC0,                    // xor eax, eax
        0xC3,                           // ret
    ]
}

/// _initterm(pfbegin, pfend) — Rust implementation for debugging.
/// Iterates function pointer table and calls each non-null entry via call_pe_callback.
pub fn initterm(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let pfbegin = emu.read_arg(0)?;
    let pfend = emu.read_arg(1)?;
    log::info!("[MSVCRT] _initterm({:#x}, {:#x})", pfbegin, pfend);

    let mut cursor = pfbegin;
    let mut idx = 0;
    while cursor < pfend {
        let fptr_bytes = emu.mem_read(cursor, 8)?;
        let fptr = u64::from_le_bytes(fptr_bytes[..8].try_into().unwrap());
        cursor += 8;
        if fptr == 0 {
            log::debug!("[MSVCRT] _initterm[{}]: NULL (skip)", idx);
            idx += 1;
            continue;
        }
        log::info!("[MSVCRT] _initterm[{}]: calling {:#x}", idx, fptr);
        match emu.call_pe_callback(fptr, &[]) {
            Ok(r) => log::info!("[MSVCRT] _initterm[{}]: returned {}", idx, r),
            Err(e) => log::warn!("[MSVCRT] _initterm[{}]: FAILED: {}", idx, e),
        }
        idx += 1;
    }

    emu.set_return_value(0)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// CRT data variable allocation
// ---------------------------------------------------------------------------

/// Allocate memory for CRT data imports (_commode, _fmode, _wcmdln, __winitenv).
/// Returns a map of variable name → allocated address.
pub fn allocate_crt_data(
    emu: &mut Emulator,
    state: &mut WinState,
) -> Result<std::collections::HashMap<String, u64>, WinApiError> {
    let align = 16u64;
    let offset = (state.heap_offset + align - 1) & !(align - 1);
    let base = state.process_heap + offset;

    let page_base = base & !0xFFFF;
    let _ = emu.mem_map(page_base, 0x10000, Prot::READ | Prot::WRITE);

    let mut vars = std::collections::HashMap::new();
    let mut cursor = base;

    // _commode (int): 0 = no auto-commit
    vars.insert("_commode".to_string(), cursor);
    emu.write_u32(cursor, 0)?;
    cursor += 8;

    // _fmode (int): 0x4000 = _O_TEXT
    vars.insert("_fmode".to_string(), cursor);
    emu.write_u32(cursor, 0x4000)?;
    cursor += 8;

    // _wcmdln (wchar_t*): pointer to wide command line string
    let wcmdln_str = cursor;
    let cmd = "program.exe";
    let wide: Vec<u16> = cmd.encode_utf16().chain(std::iter::once(0)).collect();
    let bytes: Vec<u8> = wide.iter().flat_map(|&w| w.to_le_bytes()).collect();
    emu.mem_write(wcmdln_str, &bytes)?;
    cursor += bytes.len() as u64;
    cursor = (cursor + 7) & !7; // align to 8

    // _wcmdln variable (pointer to the string above)
    vars.insert("_wcmdln".to_string(), cursor);
    emu.write_u64(cursor, wcmdln_str)?;
    cursor += 8;

    // __winitenv (wchar_t**): pointer to NULL (empty env)
    let null_ptr_addr = cursor;
    emu.write_u64(null_ptr_addr, 0)?;
    cursor += 8;

    vars.insert("__winitenv".to_string(), cursor);
    emu.write_u64(cursor, null_ptr_addr)?;
    cursor += 8;

    // _acmdln (char*): pointer to ASCII command line
    let acmdln_str = cursor;
    let cmd_a = b"program.exe\0";
    emu.mem_write(acmdln_str, cmd_a)?;
    cursor += cmd_a.len() as u64;
    cursor = (cursor + 7) & !7;

    vars.insert("_acmdln".to_string(), cursor);
    emu.write_u64(cursor, acmdln_str)?;
    cursor += 8;

    // __initenv (char**): pointer to NULL
    let null_ptr_addr2 = cursor;
    emu.write_u64(null_ptr_addr2, 0)?;
    cursor += 8;

    vars.insert("__initenv".to_string(), cursor);
    emu.write_u64(cursor, null_ptr_addr2)?;
    cursor += 8;

    state.heap_offset = cursor - state.process_heap;

    Ok(vars)
}
