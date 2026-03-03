use crate::handle_table::HandleObject;
use crate::types::*;
use crate::WinApiError;
use crate::WinState;
use vdk_cpu::Emulator;
use vdk_cpu::Prot;
use vdk_mem::{AllocationType, Protection};

// ---------------------------------------------------------------------------
// Module / library management
// ---------------------------------------------------------------------------

pub fn get_module_handle_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let name_ptr = emu.read_arg(0)?;
    if name_ptr == 0 {
        let base = state.get_module_base("main.exe").unwrap_or(0x140000000);
        emu.set_return_value(base)?;
    } else {
        let name = emu.read_string(name_ptr, 256)?;
        let base = state.get_module_base(&name).unwrap_or(0);
        if base == 0 {
            state.last_error = ERROR_FILE_NOT_FOUND;
        }
        emu.set_return_value(base)?;
    }
    Ok(())
}

pub fn get_module_handle_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let name_ptr = emu.read_arg(0)?;
    if name_ptr == 0 {
        let base = state.get_module_base("main.exe").unwrap_or(0x140000000);
        emu.set_return_value(base)?;
    } else {
        let name = emu.read_wide_string(name_ptr, 256)?;
        let base = state.get_module_base(&name).unwrap_or(0);
        if base == 0 {
            state.last_error = ERROR_FILE_NOT_FOUND;
        }
        emu.set_return_value(base)?;
    }
    Ok(())
}

/// DLLs that should fail to load (optional rendering/GPU libraries).
fn should_fail_load(name: &str) -> bool {
    let lower = name.to_lowercase();
    let lower = lower.trim_end_matches(".dll");
    matches!(lower,
        "vulkan-1" | "d3d9" | "d3d10" | "d3d10core" |
        "d3d11" | "d3d12" | "dxgi" | "d3dcompiler_47" | "d3dcompiler_43"
    )
}

/// Resolve api-ms-win-* names to actual DLL names.
fn resolve_apiset_for_load(name: &str) -> Option<&'static str> {
    let lower = name.to_lowercase();
    if lower.starts_with("api-ms-win-core-") || lower.starts_with("ext-ms-win-") {
        // Most api-ms-win-core-* map to kernelbase or kernel32
        Some("kernelbase")
    } else if lower.starts_with("api-ms-win-crt-") {
        Some("ucrtbase")
    } else if lower.starts_with("api-ms-win-appmodel-") {
        None // not available
    } else {
        None
    }
}

pub fn load_library_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let name_ptr = emu.read_arg(0)?;
    let name = emu.read_string(name_ptr, 256)?;
    log::info!("[API] LoadLibraryA(\"{}\")", name);

    // Try api-ms-win-* redirection first
    if let Some(target) = resolve_apiset_for_load(&name) {
        let base = state.get_module_base(target).unwrap_or(0);
        if base != 0 {
            emu.set_return_value(base)?;
            return Ok(());
        }
    }

    // Check if already loaded/known
    let base = state.get_module_base(&name).unwrap_or(0);
    if base != 0 {
        emu.set_return_value(base)?;
    } else if should_fail_load(&name) {
        log::warn!("[API] LoadLibraryA(\"{}\"): not available, returning NULL", name);
        state.last_error = 126; // ERROR_MOD_NOT_FOUND
        emu.set_return_value(0)?;
    } else {
        // Give a fake base for system DLLs
        let fake_base = 0x6_0000_0000u64 + (state.modules.len() as u64 * 0x10000);
        state.register_module(&name, fake_base);
        emu.set_return_value(fake_base)?;
    }
    Ok(())
}

pub fn load_library_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let name_ptr = emu.read_arg(0)?;
    let name = emu.read_wide_string(name_ptr, 256)?;
    log::info!("[API] LoadLibraryW(\"{}\")", name);

    // Try api-ms-win-* redirection first
    if let Some(target) = resolve_apiset_for_load(&name) {
        let base = state.get_module_base(target).unwrap_or(0);
        if base != 0 {
            emu.set_return_value(base)?;
            return Ok(());
        }
    }

    let base = state.get_module_base(&name).unwrap_or(0);
    if base != 0 {
        emu.set_return_value(base)?;
    } else if should_fail_load(&name) {
        log::warn!("[API] LoadLibraryW(\"{}\"): not available, returning NULL", name);
        state.last_error = 126; // ERROR_MOD_NOT_FOUND
        emu.set_return_value(0)?;
    } else {
        let fake_base = 0x6_0000_0000u64 + (state.modules.len() as u64 * 0x10000);
        state.register_module(&name, fake_base);
        emu.set_return_value(fake_base)?;
    }
    Ok(())
}

pub fn get_proc_address(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _hmodule = emu.read_arg(0)?;
    let name_ptr = emu.read_arg(1)?;

    // Check if name_ptr is an ordinal (low 16 bits only, high bits zero)
    if name_ptr < 0x10000 {
        log::warn!("[API] GetProcAddress: ordinal {} not supported", name_ptr);
        state.last_error = ERROR_FILE_NOT_FOUND;
        emu.set_return_value(0)?;
        return Ok(());
    }

    let func_name = emu.read_string(name_ptr, 256)?;

    // Search through all thunks for a matching function name
    let dlls = ["kernel32.dll", "kernelbase.dll", "ntdll.dll", "advapi32.dll", "user32.dll", "opengl32.dll", "gdi32.dll"];
    let mut found_addr = 0u64;
    for dll in &dlls {
        if let Some(addr) = emu.thunks.get_addr(dll, &func_name) {
            found_addr = addr;
            break;
        }
    }

    // Dynamically register thunks for OpenGL/WGL functions
    if found_addr == 0 && (func_name.starts_with("wgl") || func_name.starts_with("gl")) {
        match emu.register_thunk_runtime("opengl32.dll", &func_name) {
            Ok(addr) => {
                log::info!("[API] GetProcAddress: registered GL thunk for \"{}\" at {:#x}", func_name, addr);
                found_addr = addr;
            }
            Err(e) => {
                log::warn!("[API] GetProcAddress: failed to register GL thunk for \"{}\": {:?}", func_name, e);
            }
        }
    }

    if found_addr == 0 {
        log::warn!("[API] GetProcAddress: \"{}\" not found", func_name);
        state.last_error = ERROR_FILE_NOT_FOUND;
    }

    emu.set_return_value(found_addr)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Virtual memory
// ---------------------------------------------------------------------------

pub fn virtual_alloc(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let address = emu.read_arg(0)?;
    let size = emu.read_arg(1)?;
    let alloc_type_raw = emu.read_arg(2)? as u32;
    let protect_raw = emu.read_arg(3)? as u32;

    let alloc_type = AllocationType::from_bits_truncate(alloc_type_raw);
    let protection = Protection::from_bits_truncate(protect_raw);

    let addr_opt = if address == 0 { None } else { Some(address) };

    match state.address_space.alloc(addr_opt, size, alloc_type, protection) {
        Ok(base) => {
            // Map in emulator as well
            let aligned_size = ((size + 0xFFF) & !0xFFF) as usize;
            let perms = protection_to_permission(protection);
            // Ignore errors if already mapped
            let _ = emu.mem_map(base, aligned_size, perms);
            // Zero the memory
            let zeros = vec![0u8; aligned_size];
            let _ = emu.mem_write(base, &zeros);
            emu.set_return_value(base)?;
        }
        Err(e) => {
            log::warn!("[API] VirtualAlloc failed: {}", e);
            state.last_error = 0x1E7; // ERROR_INVALID_ADDRESS
            emu.set_return_value(0)?;
        }
    }
    Ok(())
}

pub fn virtual_free(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let address = emu.read_arg(0)?;
    let _size = emu.read_arg(1)?;
    let _free_type = emu.read_arg(2)? as u32;

    match state.address_space.free(address) {
        Ok(()) => {
            emu.set_return_value(TRUE as u64)?;
        }
        Err(_) => {
            state.last_error = 0x1E7;
            emu.set_return_value(FALSE as u64)?;
        }
    }
    Ok(())
}

pub fn virtual_query(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let address = emu.read_arg(0)?;
    let buffer_ptr = emu.read_arg(1)?;
    let _length = emu.read_arg(2)?;

    if buffer_ptr != 0 {
        // MEMORY_BASIC_INFORMATION (48 bytes on x64):
        // +0x00: BaseAddress (PVOID)
        // +0x08: AllocationBase (PVOID)
        // +0x10: AllocationProtect (DWORD)
        // +0x14: PartitionId (WORD)
        // +0x18: RegionSize (SIZE_T)
        // +0x20: State (DWORD) — MEM_COMMIT = 0x1000
        // +0x24: Protect (DWORD) — PAGE_READWRITE = 0x04
        // +0x28: Type (DWORD) — MEM_PRIVATE = 0x20000
        let page_base = address & !0xFFF;
        let mut buf = vec![0u8; 48];
        buf[0x00..0x08].copy_from_slice(&page_base.to_le_bytes());
        buf[0x08..0x10].copy_from_slice(&page_base.to_le_bytes());
        buf[0x10..0x14].copy_from_slice(&0x04u32.to_le_bytes()); // PAGE_READWRITE
        buf[0x18..0x20].copy_from_slice(&0x1000u64.to_le_bytes()); // RegionSize = 4KB
        buf[0x20..0x24].copy_from_slice(&0x1000u32.to_le_bytes()); // MEM_COMMIT
        buf[0x24..0x28].copy_from_slice(&0x04u32.to_le_bytes());   // PAGE_READWRITE
        buf[0x28..0x2C].copy_from_slice(&0x20000u32.to_le_bytes()); // MEM_PRIVATE
        emu.mem_write(buffer_ptr, &buf)?;
    }
    emu.set_return_value(48)?; // Returns size of MEMORY_BASIC_INFORMATION
    Ok(())
}

pub fn virtual_protect(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let address = emu.read_arg(0)?;
    let size = emu.read_arg(1)?;
    let new_protect_raw = emu.read_arg(2)? as u32;
    let old_protect_ptr = emu.read_arg(3)?;

    let new_protection = Protection::from_bits_truncate(new_protect_raw);

    match state.address_space.protect(address, size, new_protection) {
        Ok(old_protection) => {
            if old_protect_ptr != 0 {
                emu.write_u32(old_protect_ptr, old_protection.bits())?;
            }
            emu.set_return_value(TRUE as u64)?;
        }
        Err(_) => {
            state.last_error = 0x1E7;
            emu.set_return_value(FALSE as u64)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Error handling
// ---------------------------------------------------------------------------

pub fn get_last_error(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(state.last_error as u64)?;
    Ok(())
}

pub fn set_last_error(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let code = emu.read_arg(0)? as u32;
    state.last_error = code;
    emu.set_return_value(0)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Heap management
// ---------------------------------------------------------------------------

pub fn heap_alloc(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _heap = emu.read_arg(0)?;
    let flags = emu.read_arg(1)? as u32;
    let size = emu.read_arg(2)?;

    let addr = heap_alloc_internal(emu, state, size, flags)?;
    emu.set_return_value(addr)?;
    Ok(())
}

fn heap_alloc_internal(emu: &mut Emulator, state: &mut WinState, size: u64, flags: u32) -> Result<u64, WinApiError> {
    // Simple bump allocator: allocate from the process heap region
    let align = 16u64;
    let alloc_size = std::cmp::max((size + align - 1) & !(align - 1), align);
    let offset = (state.heap_offset + align - 1) & !(align - 1);
    let alloc_addr = state.process_heap + offset;

    // Only map pages beyond what's already mapped (avoids zeroing existing data
    // when mmap with MAP_FIXED replaces an existing mapping).
    let need_end = (alloc_addr + alloc_size + 0x3FFF) & !0x3FFF; // 16KB aligned
    if need_end > state.heap_mapped_end {
        let map_base = state.heap_mapped_end;
        let map_size = (need_end - map_base) as usize;
        let _ = emu.mem_map(map_base, map_size, Prot::READ | Prot::WRITE);
        state.heap_mapped_end = need_end;
    }

    state.heap_offset = offset + alloc_size;

    // Track this allocation for HeapReAlloc/HeapSize
    state.heap_allocs.insert(alloc_addr, size);

    // Zero memory if HEAP_ZERO_MEMORY flag is set
    if flags & HEAP_ZERO_MEMORY != 0 {
        let zeros = vec![0u8; alloc_size as usize];
        emu.mem_write(alloc_addr, &zeros)?;
    }

    Ok(alloc_addr)
}

/// Public helper: allocate heap memory without setting return value.
/// Used by dispatch.rs for SHGetKnownFolderPath etc.
pub fn heap_alloc_simple(emu: &mut Emulator, state: &mut WinState, size: u64) -> Result<u64, WinApiError> {
    heap_alloc_internal(emu, state, size, HEAP_ZERO_MEMORY)
}

pub fn heap_free(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _heap = emu.read_arg(0)?;
    let _flags = emu.read_arg(1)?;
    let ptr = emu.read_arg(2)?;
    state.heap_allocs.remove(&ptr);
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

pub fn heap_realloc(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _heap = emu.read_arg(0)?;
    let flags = emu.read_arg(1)? as u32;
    let old_ptr = emu.read_arg(2)?;
    let new_size = emu.read_arg(3)?;

    if old_ptr == 0 {
        // Like HeapAlloc
        let addr = heap_alloc_internal(emu, state, new_size, flags)?;
        emu.set_return_value(addr)?;
        return Ok(());
    }

    let old_size = state.heap_allocs.get(&old_ptr).copied().unwrap_or(0);

    // Allocate new block
    let new_addr = heap_alloc_internal(emu, state, new_size, flags)?;

    // Copy old data to new location
    // If old_size is unknown (0), still copy new_size bytes as a safety net
    let copy_size = if old_size > 0 {
        std::cmp::min(old_size, new_size) as usize
    } else {
        log::trace!("[HEAP] HeapReAlloc: old_ptr {:#x} not tracked, copying {} bytes", old_ptr, new_size);
        new_size as usize
    };
    if copy_size > 0 {
        if let Ok(data) = emu.mem_read(old_ptr, copy_size) {
            let _ = emu.mem_write(new_addr, &data);
        }
    }

    // Remove old tracking
    state.heap_allocs.remove(&old_ptr);

    emu.set_return_value(new_addr)?;
    Ok(())
}

pub fn heap_size(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _heap = emu.read_arg(0)?;
    let _flags = emu.read_arg(1)?;
    let ptr = emu.read_arg(2)?;

    let size = state.heap_allocs.get(&ptr).copied().unwrap_or(0);
    emu.set_return_value(size)?;
    Ok(())
}

pub fn get_process_heap(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(state.process_heap)?;
    Ok(())
}

pub fn heap_create(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _options = emu.read_arg(0)?;
    let _initial_size = emu.read_arg(1)?;
    let _max_size = emu.read_arg(2)?;

    // Create a new heap region at a different base
    let heap_base = state.process_heap + 0x1000_0000 + (state.handles.insert(HandleObject::Heap { base: 0 }) as u64 * 0x10000);
    // Update the handle with the actual base
    // For simplicity, just return a handle value that points to a distinct region
    emu.set_return_value(heap_base)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Standard handles and console I/O
// ---------------------------------------------------------------------------

pub fn get_std_handle(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let which = emu.read_arg(0)? as u32;
    let handle = match which {
        STD_INPUT_HANDLE => 0x10u64,
        STD_OUTPUT_HANDLE => 0x14u64,
        STD_ERROR_HANDLE => 0x18u64,
        _ => INVALID_HANDLE_VALUE,
    };
    emu.set_return_value(handle)?;
    Ok(())
}

pub fn write_console_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let buffer_ptr = emu.read_arg(1)?;
    let chars_to_write = emu.read_arg(2)? as usize;
    let chars_written_ptr = emu.read_arg(3)?;

    let data = emu.mem_read(buffer_ptr, chars_to_write)?;
    let text = String::from_utf8_lossy(&data);
    print!("{}", text);

    if chars_written_ptr != 0 {
        emu.write_u32(chars_written_ptr, chars_to_write as u32)?;
    }

    state.last_error = ERROR_SUCCESS;
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

pub fn write_console_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _handle = emu.read_arg(0)?;
    let buffer_ptr = emu.read_arg(1)?;
    let chars_to_write = emu.read_arg(2)? as usize;
    let chars_written_ptr = emu.read_arg(3)?;

    // Read UTF-16LE data
    let data = emu.mem_read(buffer_ptr, chars_to_write * 2)?;
    let mut utf16_units = Vec::with_capacity(chars_to_write);
    for i in (0..data.len()).step_by(2) {
        if i + 1 < data.len() {
            utf16_units.push(u16::from_le_bytes([data[i], data[i + 1]]));
        }
    }
    let text = String::from_utf16_lossy(&utf16_units);
    print!("{}", text);

    if chars_written_ptr != 0 {
        emu.write_u32(chars_written_ptr, chars_to_write as u32)?;
    }

    state.last_error = ERROR_SUCCESS;
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// File I/O
// ---------------------------------------------------------------------------

pub fn create_file_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let name_ptr = emu.read_arg(0)?;
    let access = emu.read_arg(1)? as u32;
    let _share_mode = emu.read_arg(2)?;
    let _security_attrs = emu.read_arg(3)?;
    let creation_disposition = emu.read_arg(4)? as u32;

    let filename = emu.read_string(name_ptr, 260)?;
    create_file_impl(emu, state, &filename, access, creation_disposition)
}

pub fn create_file_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let name_ptr = emu.read_arg(0)?;
    let access = emu.read_arg(1)? as u32;
    let _share_mode = emu.read_arg(2)?;
    let _security_attrs = emu.read_arg(3)?;
    let creation_disposition = emu.read_arg(4)? as u32;

    let filename = emu.read_wide_string(name_ptr, 260)?;
    create_file_impl(emu, state, &filename, access, creation_disposition)
}

fn create_file_impl(
    emu: &mut Emulator,
    state: &mut WinState,
    filename: &str,
    _access: u32,
    creation_disposition: u32,
) -> Result<(), WinApiError> {
    log::info!("[API] CreateFile(\"{}\")", filename);

    match creation_disposition {
        OPEN_EXISTING => {
            if !state.fs.file_exists(filename) {
                state.last_error = ERROR_FILE_NOT_FOUND;
                emu.set_return_value(INVALID_HANDLE_VALUE)?;
                return Ok(());
            }
        }
        CREATE_ALWAYS => {
            // Create or truncate
            let _ = state.fs.write_file(filename, &[]);
        }
        _ => {
            // For other dispositions, just check existence and create if needed
            if !state.fs.file_exists(filename) {
                let _ = state.fs.write_file(filename, &[]);
            }
        }
    }

    let handle = state.handles.insert(HandleObject::File {
        path: filename.to_string(),
        position: 0,
    });
    state.last_error = ERROR_SUCCESS;
    emu.set_return_value(handle)?;
    Ok(())
}

pub fn read_file(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let handle = emu.read_arg(0)?;
    let buffer_ptr = emu.read_arg(1)?;
    let bytes_to_read = emu.read_arg(2)? as usize;
    let bytes_read_ptr = emu.read_arg(3)?;

    let (path, position) = match state.handles.get(handle) {
        Some(HandleObject::File { path, position }) => (path.clone(), *position),
        _ => {
            state.last_error = 6; // ERROR_INVALID_HANDLE
            emu.set_return_value(FALSE as u64)?;
            return Ok(());
        }
    };

    match state.fs.read_file(&path) {
        Ok(data) => {
            let start = position as usize;
            let end = std::cmp::min(start + bytes_to_read, data.len());
            let actual_read = if start < data.len() {
                let slice = &data[start..end];
                emu.mem_write(buffer_ptr, slice)?;
                slice.len()
            } else {
                0
            };

            // Update position
            if let Some(HandleObject::File { ref mut position, .. }) = state.handles.get_mut(handle) {
                *position += actual_read as u64;
            }

            if bytes_read_ptr != 0 {
                emu.write_u32(bytes_read_ptr, actual_read as u32)?;
            }

            state.last_error = ERROR_SUCCESS;
            emu.set_return_value(TRUE as u64)?;
        }
        Err(_) => {
            if bytes_read_ptr != 0 {
                emu.write_u32(bytes_read_ptr, 0)?;
            }
            state.last_error = ERROR_FILE_NOT_FOUND;
            emu.set_return_value(FALSE as u64)?;
        }
    }
    Ok(())
}

pub fn write_file(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let handle = emu.read_arg(0)?;
    let buffer_ptr = emu.read_arg(1)?;
    let bytes_to_write = emu.read_arg(2)? as usize;
    let bytes_written_ptr = emu.read_arg(3)?;

    // Check for stdout/stderr handles -- write to console
    match state.handles.get(handle) {
        Some(HandleObject::StdOut) | Some(HandleObject::StdErr) => {
            let data = emu.mem_read(buffer_ptr, bytes_to_write)?;
            let text = String::from_utf8_lossy(&data);
            print!("{}", text);

            if bytes_written_ptr != 0 {
                emu.write_u32(bytes_written_ptr, bytes_to_write as u32)?;
            }
            state.last_error = ERROR_SUCCESS;
            emu.set_return_value(TRUE as u64)?;
            return Ok(());
        }
        _ => {}
    }

    let path = match state.handles.get(handle) {
        Some(HandleObject::File { path, .. }) => path.clone(),
        _ => {
            state.last_error = 6; // ERROR_INVALID_HANDLE
            emu.set_return_value(FALSE as u64)?;
            return Ok(());
        }
    };

    let data = emu.mem_read(buffer_ptr, bytes_to_write)?;

    // Read existing file contents and append at current position
    let mut existing = state.fs.read_file(&path).unwrap_or_default();
    let position = match state.handles.get(handle) {
        Some(HandleObject::File { position, .. }) => *position as usize,
        _ => 0,
    };

    if position >= existing.len() {
        existing.resize(position, 0);
        existing.extend_from_slice(&data);
    } else {
        let end = position + data.len();
        if end > existing.len() {
            existing.resize(end, 0);
        }
        existing[position..position + data.len()].copy_from_slice(&data);
    }

    match state.fs.write_file(&path, &existing) {
        Ok(()) => {
            if let Some(HandleObject::File { position: ref mut pos, .. }) = state.handles.get_mut(handle) {
                *pos += bytes_to_write as u64;
            }
            if bytes_written_ptr != 0 {
                emu.write_u32(bytes_written_ptr, bytes_to_write as u32)?;
            }
            state.last_error = ERROR_SUCCESS;
            emu.set_return_value(TRUE as u64)?;
        }
        Err(_) => {
            if bytes_written_ptr != 0 {
                emu.write_u32(bytes_written_ptr, 0)?;
            }
            state.last_error = 5; // ERROR_ACCESS_DENIED
            emu.set_return_value(FALSE as u64)?;
        }
    }
    Ok(())
}

pub fn close_handle(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let handle = emu.read_arg(0)?;
    match state.handles.remove(handle) {
        Some(_) => {
            emu.set_return_value(TRUE as u64)?;
        }
        None => {
            state.last_error = 6; // ERROR_INVALID_HANDLE
            emu.set_return_value(FALSE as u64)?;
        }
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// Process control
// ---------------------------------------------------------------------------

pub fn exit_process(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let exit_code = emu.read_arg(0)? as u32;
    log::info!("[API] ExitProcess({})", exit_code);
    // Exit the process directly. Using std::process::exit() ensures
    // clean shutdown without needing longjmp across the trampoline boundary.
    std::process::exit(exit_code as i32);
}

// ---------------------------------------------------------------------------
// System information
// ---------------------------------------------------------------------------

pub fn get_system_info(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let info_ptr = emu.read_arg(0)?;

    // SYSTEM_INFO struct layout (48 bytes for x64):
    // +0x00: WORD wProcessorArchitecture (9 = AMD64)
    // +0x02: WORD wReserved
    // +0x04: DWORD dwPageSize (4096)
    // +0x08: LPVOID lpMinimumApplicationAddress
    // +0x10: LPVOID lpMaximumApplicationAddress
    // +0x18: DWORD_PTR dwActiveProcessorMask
    // +0x20: DWORD dwNumberOfProcessors
    // +0x24: DWORD dwProcessorType
    // +0x28: DWORD dwAllocationGranularity (65536)
    // +0x2C: WORD wProcessorLevel
    // +0x2E: WORD wProcessorRevision

    let mut buf = vec![0u8; 48];

    // wProcessorArchitecture = PROCESSOR_ARCHITECTURE_AMD64 (9)
    buf[0..2].copy_from_slice(&9u16.to_le_bytes());
    // dwPageSize = 4096
    buf[4..8].copy_from_slice(&4096u32.to_le_bytes());
    // lpMinimumApplicationAddress = 0x10000
    buf[8..16].copy_from_slice(&0x10000u64.to_le_bytes());
    // lpMaximumApplicationAddress = 0x7FFFFFFEFFFF
    buf[16..24].copy_from_slice(&0x7FFF_FFFE_FFFFu64.to_le_bytes());
    // dwActiveProcessorMask = 0xF (4 processors)
    buf[24..32].copy_from_slice(&0xFu64.to_le_bytes());
    // dwNumberOfProcessors = 4
    buf[32..36].copy_from_slice(&4u32.to_le_bytes());
    // dwProcessorType = PROCESSOR_INTEL_PENTIUM (586)
    buf[36..40].copy_from_slice(&586u32.to_le_bytes());
    // dwAllocationGranularity = 65536
    buf[40..44].copy_from_slice(&65536u32.to_le_bytes());
    // wProcessorLevel = 6 (Pentium Pro class)
    buf[44..46].copy_from_slice(&6u16.to_le_bytes());
    // wProcessorRevision
    buf[46..48].copy_from_slice(&0x4601u16.to_le_bytes());

    emu.mem_write(info_ptr, &buf)?;
    emu.set_return_value(0)?; // GetSystemInfo returns void, but we need to set RAX
    Ok(())
}

pub fn get_version_ex(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let info_ptr = emu.read_arg(0)?;

    // Read dwOSVersionInfoSize to determine which struct variant
    let os_info_size = emu.read_u32(info_ptr)?;

    // OSVERSIONINFOW struct (minimum 276 bytes):
    // +0x00: DWORD dwOSVersionInfoSize
    // +0x04: DWORD dwMajorVersion  (10 for Windows 10)
    // +0x08: DWORD dwMinorVersion  (0)
    // +0x0C: DWORD dwBuildNumber   (19041)
    // +0x10: DWORD dwPlatformId    (2 = VER_PLATFORM_WIN32_NT)
    // +0x14: WCHAR szCSDVersion[128]

    emu.write_u32(info_ptr + 0x00, os_info_size)?;
    emu.write_u32(info_ptr + 0x04, 10)?;    // Windows 10
    emu.write_u32(info_ptr + 0x08, 0)?;     // Minor version
    emu.write_u32(info_ptr + 0x0C, 19041)?; // Build number
    emu.write_u32(info_ptr + 0x10, 2)?;     // VER_PLATFORM_WIN32_NT

    // Zero out szCSDVersion (128 WCHARs = 256 bytes)
    let zeros = vec![0u8; 256];
    emu.mem_write(info_ptr + 0x14, &zeros)?;

    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Timing
// ---------------------------------------------------------------------------

pub fn query_performance_counter(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let counter_ptr = emu.read_arg(0)?;

    // Return a monotonically increasing value based on system time
    let counter: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64 / 100) // 100ns units
        .unwrap_or(0);

    emu.write_u64(counter_ptr, counter)?;
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

pub fn query_performance_frequency(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let freq_ptr = emu.read_arg(0)?;
    // 10 MHz
    emu.write_u64(freq_ptr, 10_000_000)?;
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

pub fn get_tick_count(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let millis: u64 = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    emu.set_return_value(millis & 0xFFFF_FFFF)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Process / thread identity
// ---------------------------------------------------------------------------

pub fn get_current_process_id(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0x1000)?;
    Ok(())
}

pub fn get_current_thread_id(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(1)?;
    Ok(())
}

pub fn get_current_process(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    // Pseudo-handle for current process
    emu.set_return_value(0xFFFF_FFFF_FFFF_FFFF)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Critical sections (single-threaded stubs)
// ---------------------------------------------------------------------------

pub fn initialize_critical_section(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    // No-op for single-threaded emulation
    // Some variants (InitializeCriticalSectionAndSpinCount, Ex) return BOOL
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

pub fn enter_critical_section(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    // No-op
    emu.set_return_value(0)?;
    Ok(())
}

pub fn leave_critical_section(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    // No-op
    emu.set_return_value(0)?;
    Ok(())
}

pub fn delete_critical_section(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    // No-op
    emu.set_return_value(0)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// String conversion
// ---------------------------------------------------------------------------

pub fn multi_byte_to_wide_char(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _code_page = emu.read_arg(0)? as u32;
    let _flags = emu.read_arg(1)? as u32;
    let mb_str_ptr = emu.read_arg(2)?;
    let mb_count = emu.read_arg(3)? as i32;
    let wide_str_ptr = emu.read_arg(4)?;
    let wide_count = emu.read_arg(5)? as i32;

    // Read the multi-byte string
    let mb_data = if mb_count == -1 {
        // Null-terminated
        let s = emu.read_string(mb_str_ptr, 4096)?;
        let mut bytes = s.into_bytes();
        bytes.push(0); // include null terminator
        bytes
    } else {
        emu.mem_read(mb_str_ptr, mb_count as usize)?
    };

    // Convert using encoding_rs (assume UTF-8 or Windows-1252 for code page 0/65001)
    // For simplicity, treat as UTF-8
    let text = if mb_count == -1 {
        let end = mb_data.iter().position(|&b| b == 0).unwrap_or(mb_data.len());
        String::from_utf8_lossy(&mb_data[..end]).into_owned()
    } else {
        String::from_utf8_lossy(&mb_data).into_owned()
    };

    let utf16: Vec<u16> = text.encode_utf16().collect();
    let needed = if mb_count == -1 {
        utf16.len() + 1 // include null terminator
    } else {
        utf16.len()
    };

    if wide_count == 0 {
        // Query mode: return required buffer size
        emu.set_return_value(needed as u64)?;
        return Ok(());
    }

    if (needed as i32) > wide_count {
        state.last_error = 122; // ERROR_INSUFFICIENT_BUFFER
        emu.set_return_value(0)?;
        return Ok(());
    }

    // Write UTF-16LE to buffer
    let mut bytes = Vec::with_capacity(needed * 2);
    for unit in &utf16 {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    if mb_count == -1 {
        bytes.extend_from_slice(&0u16.to_le_bytes()); // null terminator
    }
    emu.mem_write(wide_str_ptr, &bytes)?;

    state.last_error = ERROR_SUCCESS;
    emu.set_return_value(needed as u64)?;
    Ok(())
}

pub fn wide_char_to_multi_byte(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _code_page = emu.read_arg(0)? as u32;
    let _flags = emu.read_arg(1)? as u32;
    let wide_str_ptr = emu.read_arg(2)?;
    let wide_count = emu.read_arg(3)? as i32;
    let mb_str_ptr = emu.read_arg(4)?;
    let mb_count = emu.read_arg(5)? as i32;

    // Read wide string
    let text = if wide_count == -1 {
        emu.read_wide_string(wide_str_ptr, 4096)?
    } else {
        let data = emu.mem_read(wide_str_ptr, wide_count as usize * 2)?;
        let mut units = Vec::new();
        for i in (0..data.len()).step_by(2) {
            if i + 1 < data.len() {
                units.push(u16::from_le_bytes([data[i], data[i + 1]]));
            }
        }
        String::from_utf16_lossy(&units)
    };

    // Convert to UTF-8 bytes
    let mut utf8_bytes = text.as_bytes().to_vec();
    if wide_count == -1 {
        utf8_bytes.push(0); // null terminator
    }

    let needed = utf8_bytes.len();

    if mb_count == 0 {
        // Query mode
        emu.set_return_value(needed as u64)?;
        return Ok(());
    }

    if needed > mb_count as usize {
        state.last_error = 122; // ERROR_INSUFFICIENT_BUFFER
        emu.set_return_value(0)?;
        return Ok(());
    }

    emu.mem_write(mb_str_ptr, &utf8_bytes)?;

    state.last_error = ERROR_SUCCESS;
    emu.set_return_value(needed as u64)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// String length
// ---------------------------------------------------------------------------

pub fn lstrlen_a(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let str_ptr = emu.read_arg(0)?;
    if str_ptr == 0 {
        emu.set_return_value(0)?;
        return Ok(());
    }
    let s = emu.read_string(str_ptr, 4096)?;
    emu.set_return_value(s.len() as u64)?;
    Ok(())
}

pub fn lstrlen_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let str_ptr = emu.read_arg(0)?;
    if str_ptr == 0 {
        emu.set_return_value(0)?;
        return Ok(());
    }
    let s = emu.read_wide_string(str_ptr, 4096)?;
    emu.set_return_value(s.encode_utf16().count() as u64)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Thread Local Storage (TLS)
// ---------------------------------------------------------------------------

pub fn tls_alloc(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let index = state.next_tls_index;
    state.next_tls_index += 1;
    state.tls_values.insert(index, 0);
    emu.set_return_value(index as u64)?;
    Ok(())
}

pub fn tls_free(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let index = emu.read_arg(0)? as u32;
    state.tls_values.remove(&index);
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

pub fn tls_get_value(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let index = emu.read_arg(0)? as u32;
    let value = state.tls_values.get(&index).copied().unwrap_or(0);
    state.last_error = ERROR_SUCCESS;
    emu.set_return_value(value)?;
    Ok(())
}

pub fn tls_set_value(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let index = emu.read_arg(0)? as u32;
    let value = emu.read_arg(1)?;
    state.tls_values.insert(index, value);
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Command line
// ---------------------------------------------------------------------------

pub fn get_command_line_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    if let Some(addr) = state.command_line_a {
        emu.set_return_value(addr)?;
        return Ok(());
    }

    // Allocate memory for the command line string
    let cmd_str = state.pe_command_line.clone()
        .unwrap_or_else(|| state.exe_path.clone());
    let cmd = format!("{}\0", cmd_str);
    let cmd_bytes = cmd.as_bytes();

    // Use heap bump allocator
    let align = 16u64;
    let offset = (state.heap_offset + align - 1) & !(align - 1);
    let addr = state.process_heap + offset;
    state.heap_offset = offset + cmd_bytes.len() as u64;

    // Ensure memory is mapped
    let page_base = addr & !0xFFFF;
    let _ = emu.mem_map(page_base, 0x10000, Prot::READ | Prot::WRITE);

    emu.mem_write(addr, cmd_bytes)?;
    state.command_line_a = Some(addr);
    emu.set_return_value(addr)?;
    Ok(())
}

pub fn get_command_line_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    if let Some(addr) = state.command_line_w {
        emu.set_return_value(addr)?;
        return Ok(());
    }

    let cmd = state.pe_command_line.clone()
        .unwrap_or_else(|| state.exe_path.clone());

    // Use heap bump allocator
    let align = 16u64;
    let offset = (state.heap_offset + align - 1) & !(align - 1);
    let addr = state.process_heap + offset;

    // Encode as UTF-16LE with null terminator
    let utf16: Vec<u16> = cmd.encode_utf16().collect();
    let byte_len = (utf16.len() + 1) * 2;
    state.heap_offset = offset + byte_len as u64;

    // Ensure memory is mapped
    let page_base = addr & !0xFFFF;
    let _ = emu.mem_map(page_base, 0x10000, Prot::READ | Prot::WRITE);

    let mut bytes = Vec::with_capacity(byte_len);
    for unit in &utf16 {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    bytes.extend_from_slice(&0u16.to_le_bytes());

    emu.mem_write(addr, &bytes)?;
    state.command_line_w = Some(addr);
    emu.set_return_value(addr)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Module file name
// ---------------------------------------------------------------------------

pub fn get_module_file_name_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _hmodule = emu.read_arg(0)?;
    let buffer_ptr = emu.read_arg(1)?;
    let buffer_size = emu.read_arg(2)? as usize;

    let path = &state.exe_path;
    if buffer_ptr != 0 && buffer_size > 0 {
        let bytes = path.as_bytes();
        let write_len = std::cmp::min(bytes.len(), buffer_size - 1);
        emu.mem_write(buffer_ptr, &bytes[..write_len])?;
        emu.mem_write(buffer_ptr + write_len as u64, &[0])?;
        emu.set_return_value(write_len as u64)?;
    } else {
        emu.set_return_value(0)?;
    }
    Ok(())
}

pub fn get_module_file_name_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _hmodule = emu.read_arg(0)?;
    let buffer_ptr = emu.read_arg(1)?;
    let buffer_size = emu.read_arg(2)? as usize; // in WCHARs

    let path = &state.exe_path;
    if buffer_ptr != 0 && buffer_size > 0 {
        let wide: Vec<u16> = path.encode_utf16().chain(std::iter::once(0)).collect();
        let write_chars = std::cmp::min(wide.len(), buffer_size);
        let bytes: Vec<u8> = wide[..write_chars].iter().flat_map(|c| c.to_le_bytes()).collect();
        emu.mem_write(buffer_ptr, &bytes)?;
        emu.set_return_value((write_chars - 1) as u64)?; // not counting null
    } else {
        emu.set_return_value(0)?;
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// GetSystemTimeAsFileTime
// ---------------------------------------------------------------------------

pub fn get_system_time_as_file_time(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let ft_ptr = emu.read_arg(0)?;
    if ft_ptr != 0 {
        // Windows FILETIME: 100-nanosecond intervals since January 1, 1601
        // Unix epoch is January 1, 1970 = 11644473600 seconds after 1601
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default();
        let win_time = (now.as_secs() + 11_644_473_600) * 10_000_000
            + now.subsec_nanos() as u64 / 100;
        emu.write_u32(ft_ptr, win_time as u32)?; // dwLowDateTime
        emu.write_u32(ft_ptr + 4, (win_time >> 32) as u32)?; // dwHighDateTime
    }
    emu.set_return_value(0)?; // void return
    Ok(())
}

// ---------------------------------------------------------------------------
// GetFileType
// ---------------------------------------------------------------------------

pub fn get_file_type(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let handle = emu.read_arg(0)?;
    let file_type = match state.handles.get(handle) {
        Some(HandleObject::StdIn) | Some(HandleObject::StdOut) | Some(HandleObject::StdErr) => {
            0x0002 // FILE_TYPE_CHAR
        }
        Some(HandleObject::File { .. }) => {
            0x0001 // FILE_TYPE_DISK
        }
        _ => 0x0000, // FILE_TYPE_UNKNOWN
    };
    emu.set_return_value(file_type)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// IsValidCodePage
// ---------------------------------------------------------------------------

pub fn is_valid_code_page(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let code_page = emu.read_arg(0)? as u32;
    let valid = matches!(code_page, 65001 | 1252 | 437 | 850 | 1250 | 1251 | 28591 | 20127);
    emu.set_return_value(if valid { 1 } else { 0 })?;
    Ok(())
}

// ---------------------------------------------------------------------------
// GetCurrentThread / EncodePointer / DecodePointer
// ---------------------------------------------------------------------------

pub fn get_current_thread(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0xFFFFFFFFFFFFFFFE)?; // -2 pseudo-handle
    Ok(())
}

pub fn encode_pointer(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let ptr = emu.read_arg(0)?;
    // XOR with a fixed cookie (simple obfuscation)
    emu.set_return_value(ptr ^ 0xDEAD_BEEF_CAFE_BABE)?;
    Ok(())
}

pub fn decode_pointer(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let ptr = emu.read_arg(0)?;
    emu.set_return_value(ptr ^ 0xDEAD_BEEF_CAFE_BABE)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// InitializeSListHead / InitializeConditionVariable
// ---------------------------------------------------------------------------

pub fn initialize_slist_head(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let ptr = emu.read_arg(0)?;
    if ptr != 0 {
        // SLIST_HEADER is 16 bytes, zero it
        emu.mem_write(ptr, &[0u8; 16])?;
    }
    emu.set_return_value(0)?;
    Ok(())
}

pub fn initialize_condition_variable(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let ptr = emu.read_arg(0)?;
    if ptr != 0 {
        // CONDITION_VARIABLE is 8 bytes
        emu.mem_write(ptr, &[0u8; 8])?;
    }
    emu.set_return_value(0)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// SRW Lock (single-threaded stubs)
// ---------------------------------------------------------------------------

pub fn initialize_srw_lock(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let ptr = emu.read_arg(0)?;
    if ptr != 0 {
        emu.mem_write(ptr, &[0u8; 8])?;
    }
    emu.set_return_value(0)?;
    Ok(())
}

pub fn acquire_srw_lock_exclusive(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    // Single-threaded: always succeeds, no-op
    emu.set_return_value(0)?;
    Ok(())
}

pub fn release_srw_lock_exclusive(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0)?;
    Ok(())
}

pub fn acquire_srw_lock_shared(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0)?;
    Ok(())
}

pub fn release_srw_lock_shared(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0)?;
    Ok(())
}

pub fn try_acquire_srw_lock_exclusive(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(1)?; // TRUE = acquired
    Ok(())
}

// ---------------------------------------------------------------------------
// GetModuleHandleExW
// ---------------------------------------------------------------------------

pub fn get_module_handle_ex_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let flags = emu.read_arg(0)? as u32;
    let name_ptr = emu.read_arg(1)?;
    let phmodule = emu.read_arg(2)?;

    let base = if (flags & 0x00000004) != 0 {
        // GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS: name_ptr is an address, find module containing it
        let addr = name_ptr;
        let mut found = 0u64;
        for (_name, &mod_base) in &state.modules {
            // Simple heuristic: check if address is within reasonable range of module base
            if addr >= mod_base && addr < mod_base + 0x1000_0000 {
                found = mod_base;
                break;
            }
        }
        if found == 0 {
            // Default to main exe
            found = state.get_module_base("main.exe").unwrap_or(0x140000000);
        }
        found
    } else if name_ptr == 0 {
        state.get_module_base("main.exe").unwrap_or(0x140000000)
    } else {
        let name = emu.read_wide_string(name_ptr, 256)?;
        state.get_module_base(&name).unwrap_or(0)
    };

    if phmodule != 0 {
        emu.write_u64(phmodule, base)?;
    }

    if base != 0 {
        emu.set_return_value(1)?; // TRUE
    } else {
        state.last_error = ERROR_FILE_NOT_FOUND;
        emu.set_return_value(0)?; // FALSE
    }
    Ok(())
}

// ---------------------------------------------------------------------------
// GetThreadTimes
// ---------------------------------------------------------------------------

pub fn get_thread_times(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _hthread = emu.read_arg(0)?;
    let creation_ptr = emu.read_arg(1)?;
    let exit_ptr = emu.read_arg(2)?;
    let kernel_ptr = emu.read_arg(3)?;
    let user_ptr = emu.read_arg(4)?;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let ft = (now.as_secs() + 11_644_473_600) * 10_000_000;

    for ptr in [creation_ptr, exit_ptr, kernel_ptr, user_ptr] {
        if ptr != 0 {
            emu.write_u32(ptr, ft as u32)?;
            emu.write_u32(ptr + 4, (ft >> 32) as u32)?;
        }
    }
    emu.set_return_value(1)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// CreateThread (single-threaded: run inline or skip)
// ---------------------------------------------------------------------------

pub fn create_thread(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _security = emu.read_arg(0)?;
    let _stack_size = emu.read_arg(1)?;
    let start_address = emu.read_arg(2)?;
    let parameter = emu.read_arg(3)?;
    let creation_flags = emu.read_arg(4)? as u32;
    let thread_id_ptr = emu.read_arg(5)?;

    let tid = 2u32; // Fake thread ID
    if thread_id_ptr != 0 {
        emu.write_u32(thread_id_ptr, tid)?;
    }

    log::info!("[API] CreateThread(start={:#x}, param={:#x}, flags={:#x})", start_address, parameter, creation_flags);

    // Return a fake thread handle (don't actually create a thread)
    let handle = state.handles.insert(HandleObject::Thread { id: tid });
    emu.set_return_value(handle)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// RaiseException
// ---------------------------------------------------------------------------

pub fn raise_exception(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let code = emu.read_arg(0)? as u32;
    let flags = emu.read_arg(1)? as u32;

    // C++ exception code: 0xE06D7363 = "msc" (MSVC C++ exception)
    if code == 0xE06D7363 {
        log::warn!("[API] RaiseException: C++ exception (code={:#x}, flags={:#x}) — attempting SEH dispatch", code, flags);

        // Try to find and dispatch to a catch handler via _CxxThrowException path
        let exception_object = emu.read_arg(0)?;
        match crate::seh::dispatch_cpp_exception(emu, state) {
            Ok(Some(handler_info)) => {
                log::info!("[API] RaiseException: calling catch funclet at {:#x}", handler_info.handler_va);
                match emu.call_pe_callback(handler_info.handler_va, &[exception_object, handler_info.established_frame]) {
                    Ok(cont_va) => {
                        let cont = if cont_va != 0 { cont_va }
                            else if let Some(mc) = handler_info.continuation_va { mc }
                            else { std::process::exit(0); };
                        let return_rsp = handler_info.established_frame - 8;
                        let _ = emu.mem_write(return_rsp, &cont.to_le_bytes());
                        emu.saved_state.rsp = return_rsp;
                        emu.saved_state.rax = 0;
                        return Ok(());
                    }
                    Err(e) => {
                        log::error!("[API] RaiseException: funclet failed: {}", e);
                        std::process::exit(3);
                    }
                }
            }
            Ok(None) => {
                log::error!("[API] RaiseException: no catch handler found, terminating");
                std::process::exit(3);
            }
            Err(e) => {
                log::error!("[API] RaiseException: SEH dispatch error: {}, terminating", e);
                std::process::exit(3);
            }
        }
    }

    // EXCEPTION_NONCONTINUABLE = 1
    if (flags & 1) != 0 {
        log::error!("[API] RaiseException: non-continuable exception code={:#x}", code);
        std::process::exit(code as i32);
    }

    // Continuable exception — log and return (best we can do without SEH)
    log::warn!("[API] RaiseException: continuable exception code={:#x}, flags={:#x}", code, flags);
    emu.set_return_value(0)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// RtlPcToFileHeader
// ---------------------------------------------------------------------------

pub fn rtl_pc_to_file_header(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let pc = emu.read_arg(0)?;
    let base_ptr = emu.read_arg(1)?;

    // Find module containing this PC
    let mut found_base = 0u64;
    for (_name, &mod_base) in &state.modules {
        if pc >= mod_base && pc < mod_base + 0x1000_0000 {
            found_base = mod_base;
            break;
        }
    }

    if base_ptr != 0 {
        emu.write_u64(base_ptr, found_base)?;
    }
    emu.set_return_value(found_base)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Event / Semaphore / Synchronization
// ---------------------------------------------------------------------------

pub fn create_event_ex_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _security = emu.read_arg(0)?;
    let name_ptr = emu.read_arg(1)?;
    let _flags = emu.read_arg(2)?;
    let _access = emu.read_arg(3)?;

    let name = if name_ptr != 0 {
        emu.read_wide_string(name_ptr, 256)?
    } else {
        String::new()
    };

    let handle = state.handles.insert(HandleObject::Event { name, signaled: false });
    emu.set_return_value(handle)?;
    Ok(())
}

pub fn create_semaphore_ex_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let _security = emu.read_arg(0)?;
    let initial_count = emu.read_arg(1)? as u32;
    let max_count = emu.read_arg(2)? as u32;
    let _name_ptr = emu.read_arg(3)?;
    let _flags = emu.read_arg(4)?;
    let _access = emu.read_arg(5)?;

    let handle = state.handles.insert(HandleObject::Semaphore {
        count: initial_count,
        max_count,
    });
    emu.set_return_value(handle)?;
    Ok(())
}

pub fn set_event(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    // Single-threaded: no-op, return TRUE
    emu.set_return_value(1)?;
    Ok(())
}

pub fn release_semaphore(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(1)?;
    Ok(())
}

pub fn wait_for_single_object_ex(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    // Return WAIT_OBJECT_0 (0) immediately
    emu.set_return_value(0)?;
    Ok(())
}

pub fn sleep_condition_variable_srw(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    // Return TRUE immediately (single-threaded: condition is always met)
    emu.set_return_value(1)?;
    Ok(())
}

pub fn wake_all_condition_variable(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0)?;
    Ok(())
}

pub fn wake_condition_variable(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Misc: ExitThread, SwitchToThread, GetConsoleOutputCP, etc.
// ---------------------------------------------------------------------------

pub fn exit_thread(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let code = emu.read_arg(0)? as u32;
    log::info!("[API] ExitThread({})", code);
    // For main thread, just exit the process
    std::process::exit(code as i32);
}

pub fn switch_to_thread(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0)?;
    Ok(())
}

pub fn get_console_output_cp(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(65001)?; // UTF-8
    Ok(())
}

pub fn get_file_size_ex(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let handle = emu.read_arg(0)?;
    let size_ptr = emu.read_arg(1)?;

    let size = match state.handles.get(handle) {
        Some(HandleObject::File { path, .. }) => {
            // Try to get the host path and stat it
            if let Ok(host_path) = state.fs.resolve_path(path) {
                std::fs::metadata(&host_path).map(|m| m.len()).unwrap_or(0)
            } else {
                0
            }
        }
        _ => 0,
    };

    if size_ptr != 0 {
        emu.write_u64(size_ptr, size)?;
    }
    emu.set_return_value(1)?;
    Ok(())
}

pub fn get_file_information_by_handle(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let handle = emu.read_arg(0)?;
    let info_ptr = emu.read_arg(1)?;

    match state.handles.get(handle) {
        Some(HandleObject::File { path, .. }) => {
            let (size, is_dir) = if let Ok(host_path) = state.fs.resolve_path(path) {
                let meta = std::fs::metadata(&host_path).ok();
                (
                    meta.as_ref().map(|m| m.len()).unwrap_or(0),
                    meta.as_ref().map(|m| m.is_dir()).unwrap_or(false),
                )
            } else {
                (0, false)
            };

            if info_ptr != 0 {
                // BY_HANDLE_FILE_INFORMATION structure (52 bytes)
                let mut info = vec![0u8; 52];
                // dwFileAttributes (offset 0): FILE_ATTRIBUTE_NORMAL=0x80, DIRECTORY=0x10
                let attrs: u32 = if is_dir { 0x10 } else { 0x80 };
                info[0..4].copy_from_slice(&attrs.to_le_bytes());
                // nFileSizeHigh (offset 28) + nFileSizeLow (offset 32)
                info[28..32].copy_from_slice(&((size >> 32) as u32).to_le_bytes());
                info[32..36].copy_from_slice(&(size as u32).to_le_bytes());
                // nNumberOfLinks (offset 36)
                info[36..40].copy_from_slice(&1u32.to_le_bytes());
                // nFileIndexHigh/Low (offset 40/44): unique file ID (use handle as fake)
                info[44..48].copy_from_slice(&(handle as u32).to_le_bytes());
                emu.mem_write(info_ptr, &info)?;
            }
            emu.set_return_value(1)?; // TRUE
        }
        _ => {
            state.last_error = 6; // ERROR_INVALID_HANDLE
            emu.set_return_value(0)?;
        }
    }
    Ok(())
}

pub fn set_file_pointer_ex(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let handle = emu.read_arg(0)?;
    let distance = emu.read_arg(1)? as i64;
    let new_pos_ptr = emu.read_arg(2)?;
    let method = emu.read_arg(3)? as u32;

    let (current_pos, file_size) = match state.handles.get(handle) {
        Some(HandleObject::File { position, path }) => {
            let size = if let Ok(host_path) = state.fs.resolve_path(path) {
                std::fs::metadata(&host_path).map(|m| m.len()).unwrap_or(0)
            } else {
                0
            };
            (*position, size)
        }
        _ => (0, 0),
    };

    let new_pos = match method {
        0 => distance as u64,                            // FILE_BEGIN
        1 => (current_pos as i64 + distance) as u64,    // FILE_CURRENT
        2 => (file_size as i64 + distance) as u64,      // FILE_END
        _ => current_pos,
    };

    if let Some(HandleObject::File { position, .. }) = state.handles.get_mut(handle) {
        *position = new_pos;
    }

    if new_pos_ptr != 0 {
        emu.write_u64(new_pos_ptr, new_pos)?;
    }
    emu.set_return_value(1)?;
    Ok(())
}

/// SetFilePointer(hFile, lDistanceToMove, lpDistanceToMoveHigh, dwMoveMethod) -> DWORD
pub fn set_file_pointer(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let handle = emu.read_arg(0)?;
    let distance_low = emu.read_arg(1)? as i32;
    let distance_high_ptr = emu.read_arg(2)?;
    let method = emu.read_arg(3)? as u32;

    let distance_high = if distance_high_ptr != 0 {
        emu.read_u32(distance_high_ptr)? as i32
    } else {
        if distance_low < 0 { -1i32 } else { 0i32 }
    };
    let distance = ((distance_high as i64) << 32) | (distance_low as u32 as i64);

    let (current_pos, file_size) = match state.handles.get(handle) {
        Some(HandleObject::File { position, path }) => {
            let size = if let Ok(host_path) = state.fs.resolve_path(path) {
                std::fs::metadata(&host_path).map(|m| m.len()).unwrap_or(0)
            } else {
                0
            };
            (*position, size)
        }
        _ => (0, 0),
    };

    let new_pos = match method {
        0 => distance as u64,
        1 => (current_pos as i64 + distance) as u64,
        2 => (file_size as i64 + distance) as u64,
        _ => current_pos,
    };

    if let Some(HandleObject::File { position, .. }) = state.handles.get_mut(handle) {
        *position = new_pos;
    }

    if distance_high_ptr != 0 {
        emu.write_u32(distance_high_ptr, (new_pos >> 32) as u32)?;
    }

    // Return low 32 bits of the new position
    emu.set_return_value(new_pos & 0xFFFFFFFF)?;
    Ok(())
}

pub fn flush_file_buffers(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(1)?;
    Ok(())
}

pub fn get_file_attributes_ex_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let name_ptr = emu.read_arg(0)?;
    let _info_level = emu.read_arg(1)?;
    let data_ptr = emu.read_arg(2)?;

    let name = emu.read_wide_string(name_ptr, 256)?;
    log::info!("[API] GetFileAttributesExW(\"{}\")", name);

    // Check if file exists in virtual FS
    let win_path = name.replace('/', "\\");
    let exists = state.fs.file_exists(&win_path);

    if exists && data_ptr != 0 {
        // WIN32_FILE_ATTRIBUTE_DATA: 36 bytes
        let zeros = vec![0u8; 36];
        emu.mem_write(data_ptr, &zeros)?;
        emu.write_u32(data_ptr, 0x80)?; // FILE_ATTRIBUTE_NORMAL
        emu.set_return_value(1)?;
    } else {
        state.last_error = ERROR_FILE_NOT_FOUND;
        emu.set_return_value(0)?;
    }
    Ok(())
}

/// GetFileAttributesW(lpFileName) -> DWORD
pub fn get_file_attributes_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let name_ptr = emu.read_arg(0)?;
    let name = emu.read_wide_string(name_ptr, 256)?;
    log::info!("[API] GetFileAttributesW(\"{}\")", name);

    let win_path = name.replace('/', "\\");

    // Check if it's a directory
    if let Ok(host_path) = state.fs.resolve_path(&win_path) {
        if let Ok(meta) = std::fs::metadata(&host_path) {
            if meta.is_dir() {
                emu.set_return_value(0x10)?; // FILE_ATTRIBUTE_DIRECTORY
            } else {
                emu.set_return_value(0x80)?; // FILE_ATTRIBUTE_NORMAL
            }
            return Ok(());
        }
    }
    if state.fs.file_exists(&win_path) {
        emu.set_return_value(0x80)?; // FILE_ATTRIBUTE_NORMAL
    } else {
        state.last_error = ERROR_FILE_NOT_FOUND;
        emu.set_return_value(0xFFFFFFFF_u64)?; // INVALID_FILE_ATTRIBUTES
    }
    Ok(())
}

/// GetFileAttributesA(lpFileName) -> DWORD
pub fn get_file_attributes_a(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let name_ptr = emu.read_arg(0)?;
    let name = emu.read_string(name_ptr, 256)?;
    log::info!("[API] GetFileAttributesA(\"{}\")", name);

    let win_path = name.replace('/', "\\");
    if let Ok(host_path) = state.fs.resolve_path(&win_path) {
        if let Ok(meta) = std::fs::metadata(&host_path) {
            if meta.is_dir() {
                emu.set_return_value(0x10)?;
            } else {
                emu.set_return_value(0x80)?;
            }
            return Ok(());
        }
    }
    if state.fs.file_exists(&win_path) {
        emu.set_return_value(0x80)?;
    } else {
        state.last_error = ERROR_FILE_NOT_FOUND;
        emu.set_return_value(0xFFFFFFFF_u64)?;
    }
    Ok(())
}

pub fn delete_file_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let name_ptr = emu.read_arg(0)?;
    let name = emu.read_wide_string(name_ptr, 256)?;
    log::info!("[API] DeleteFileW(\"{}\")", name);
    state.last_error = ERROR_FILE_NOT_FOUND;
    emu.set_return_value(0)?;
    Ok(())
}

pub fn create_directory_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let name_ptr = emu.read_arg(0)?;
    let name = emu.read_wide_string(name_ptr, 256)?;
    log::info!("[API] CreateDirectoryW(\"{}\")", name);
    emu.set_return_value(1)?;
    Ok(())
}

pub fn remove_directory_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let name_ptr = emu.read_arg(0)?;
    let name = emu.read_wide_string(name_ptr, 256)?;
    log::info!("[API] RemoveDirectoryW(\"{}\")", name);
    emu.set_return_value(1)?;
    Ok(())
}

pub fn get_drive_type_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(3)?; // DRIVE_FIXED
    Ok(())
}

pub fn global_free(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0)?; // NULL = success
    Ok(())
}

// ---------------------------------------------------------------------------
// Time/Locale APIs
// ---------------------------------------------------------------------------

pub fn system_time_to_tz_specific_local_time(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _tz = emu.read_arg(0)?;
    let universal = emu.read_arg(1)?;
    let local = emu.read_arg(2)?;
    // Simplified: copy universal to local (UTC = local)
    if universal != 0 && local != 0 {
        let data = emu.mem_read(universal, 16)?;
        emu.mem_write(local, &data)?;
    }
    emu.set_return_value(1)?;
    Ok(())
}

pub fn file_time_to_system_time(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let ft_ptr = emu.read_arg(0)?;
    let st_ptr = emu.read_arg(1)?;

    if ft_ptr != 0 && st_ptr != 0 {
        // Write a reasonable default SYSTEMTIME
        let st = [
            2026u16, 3, 2, 3, 15, 0, 0, 0, // year, month, dow, day, hour, min, sec, ms
        ];
        let bytes: Vec<u8> = st.iter().flat_map(|v| v.to_le_bytes()).collect();
        emu.mem_write(st_ptr, &bytes)?;
    }
    emu.set_return_value(1)?;
    Ok(())
}

pub fn get_time_zone_information(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let tz_ptr = emu.read_arg(0)?;
    if tz_ptr != 0 {
        // TIME_ZONE_INFORMATION is 172 bytes, zero it
        let zeros = vec![0u8; 172];
        emu.mem_write(tz_ptr, &zeros)?;
    }
    emu.set_return_value(0)?; // TIME_ZONE_ID_UNKNOWN
    Ok(())
}

pub fn get_date_format_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _locale = emu.read_arg(0)?;
    let _flags = emu.read_arg(1)?;
    let _date = emu.read_arg(2)?;
    let _format = emu.read_arg(3)?;
    let buf_ptr = emu.read_arg(4)?;
    let buf_size = emu.read_arg(5)? as usize;

    let date_str: Vec<u16> = "2026-03-03".encode_utf16().chain(std::iter::once(0)).collect();
    if buf_ptr != 0 && buf_size > 0 {
        let write_len = std::cmp::min(date_str.len(), buf_size);
        let bytes: Vec<u8> = date_str[..write_len].iter().flat_map(|c| c.to_le_bytes()).collect();
        emu.mem_write(buf_ptr, &bytes)?;
        emu.set_return_value(write_len as u64)?;
    } else {
        emu.set_return_value(date_str.len() as u64)?;
    }
    Ok(())
}

pub fn get_time_format_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _locale = emu.read_arg(0)?;
    let _flags = emu.read_arg(1)?;
    let _time = emu.read_arg(2)?;
    let _format = emu.read_arg(3)?;
    let buf_ptr = emu.read_arg(4)?;
    let buf_size = emu.read_arg(5)? as usize;

    let time_str: Vec<u16> = "15:00:00".encode_utf16().chain(std::iter::once(0)).collect();
    if buf_ptr != 0 && buf_size > 0 {
        let write_len = std::cmp::min(time_str.len(), buf_size);
        let bytes: Vec<u8> = time_str[..write_len].iter().flat_map(|c| c.to_le_bytes()).collect();
        emu.mem_write(buf_ptr, &bytes)?;
        emu.set_return_value(write_len as u64)?;
    } else {
        emu.set_return_value(time_str.len() as u64)?;
    }
    Ok(())
}

pub fn compare_string_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    // Return CSTR_EQUAL (2)
    emu.set_return_value(2)?;
    Ok(())
}

pub fn get_locale_info_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _locale = emu.read_arg(0)?;
    let _type = emu.read_arg(1)?;
    let buf_ptr = emu.read_arg(2)?;
    let buf_size = emu.read_arg(3)? as usize;

    if buf_ptr != 0 && buf_size > 0 {
        // Write "en-US\0" as default
        let locale: Vec<u16> = "en-US".encode_utf16().chain(std::iter::once(0)).collect();
        let write_len = std::cmp::min(locale.len(), buf_size);
        let bytes: Vec<u8> = locale[..write_len].iter().flat_map(|c| c.to_le_bytes()).collect();
        emu.mem_write(buf_ptr, &bytes)?;
        emu.set_return_value(write_len as u64)?;
    } else {
        emu.set_return_value(6)?; // length of "en-US\0"
    }
    Ok(())
}

pub fn is_valid_locale(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(1)?; // TRUE
    Ok(())
}

pub fn get_user_default_lcid(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(0x0409)?; // en-US
    Ok(())
}

pub fn enum_system_locales_w(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    // Don't call the callback, just return TRUE
    emu.set_return_value(1)?;
    Ok(())
}

pub fn set_std_handle(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(1)?;
    Ok(())
}

pub fn get_native_system_info(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    // Same as GetSystemInfo
    get_system_info(emu, state)
}

pub fn virtual_alloc_ex(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    // VirtualAllocEx(hProcess, lpAddress, dwSize, flAllocationType, flProtect)
    // Ignore hProcess (arg0), shift other args
    let _hprocess = emu.read_arg(0)?;
    let addr = emu.read_arg(1)?;
    let size = emu.read_arg(2)?;
    let _alloc_type = emu.read_arg(3)?;
    let _protect = emu.read_arg(4)?;

    // Simplified: delegate to our heap allocator
    if addr != 0 {
        // If specific address requested, just return it
        emu.set_return_value(addr)?;
    } else {
        let align = 16u64;
        let offset = (state.heap_offset + align - 1) & !(align - 1);
        let result = state.process_heap + offset;
        state.heap_offset = offset + size;
        let page_base = result & !0x3FFF;
        let page_end = (result + size + 0x3FFF) & !0x3FFF;
        let _ = emu.mem_map(page_base, (page_end - page_base) as usize, Prot::READ | Prot::WRITE);
        emu.set_return_value(result)?;
    }
    Ok(())
}

pub fn virtual_free_ex(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    emu.set_return_value(1)?;
    Ok(())
}

pub fn free_library_and_exit_thread(emu: &mut Emulator, _state: &mut WinState) -> Result<(), WinApiError> {
    let _hlib = emu.read_arg(0)?;
    let exit_code = emu.read_arg(1)? as u32;
    log::info!("[API] FreeLibraryAndExitThread(exit_code={})", exit_code);
    // For single-threaded: just return (the "thread" ends)
    emu.set_return_value(0)?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn protection_to_permission(prot: Protection) -> Prot {
    let mut perms = Prot::NONE;
    if prot.is_readable() {
        perms = perms | Prot::READ;
    }
    if prot.is_writable() {
        perms = perms | Prot::WRITE;
    }
    if prot.is_executable() {
        perms = perms | Prot::EXEC;
    }
    // Ensure at least READ is set for committed memory
    if perms == Prot::NONE {
        perms = Prot::READ;
    }
    // Enforce W^X: macOS disallows simultaneous W+X
    if perms.contains(Prot::WRITE) && perms.contains(Prot::EXEC) {
        perms = Prot::READ | Prot::WRITE;
    }
    perms
}

// ---------------------------------------------------------------------------
// FindFirstFileW / FindNextFileW / FindClose
// ---------------------------------------------------------------------------

/// Fill a WIN32_FIND_DATAW structure at `data_ptr` with info for `filename`.
pub fn fill_find_data(emu: &mut Emulator, state: &WinState, data_ptr: u64, dir_path: &str, filename: &str) -> Result<(), WinApiError> {
    // WIN32_FIND_DATAW layout (592 bytes):
    // 0x00: DWORD dwFileAttributes
    // 0x04: FILETIME ftCreationTime (8 bytes)
    // 0x0C: FILETIME ftLastAccessTime (8 bytes)
    // 0x14: FILETIME ftLastWriteTime (8 bytes)
    // 0x1C: DWORD nFileSizeHigh
    // 0x20: DWORD nFileSizeLow
    // 0x24: DWORD dwReserved0
    // 0x28: DWORD dwReserved1
    // 0x2C: WCHAR cFileName[260] (520 bytes)
    // 0x234: WCHAR cAlternateFileName[14] (28 bytes)

    // Zero the structure
    let zeros = vec![0u8; 592];
    emu.mem_write(data_ptr, &zeros)?;

    // Build full path and get file info
    let full_path = format!("{}/{}", dir_path.trim_end_matches('/').trim_end_matches('\\'), filename);
    let file_size = state.fs.file_size(&full_path).unwrap_or(0) as u64;
    let is_dir = state.fs.is_directory(&full_path).unwrap_or(false);

    // dwFileAttributes
    let attrs: u32 = if is_dir { 0x10 } else { 0x80 }; // FILE_ATTRIBUTE_DIRECTORY or FILE_ATTRIBUTE_NORMAL
    emu.write_u32(data_ptr, attrs)?;

    // File time (fake: 2024-01-01 as FILETIME)
    let filetime: u64 = 133_480_512_000_000_000; // 2024-01-01 00:00:00 UTC
    for off in [0x04u64, 0x0C, 0x14] {
        emu.mem_write(data_ptr + off, &filetime.to_le_bytes())?;
    }

    // nFileSizeHigh / nFileSizeLow
    emu.write_u32(data_ptr + 0x1C, (file_size >> 32) as u32)?;
    emu.write_u32(data_ptr + 0x20, file_size as u32)?;

    // cFileName (wide, at offset 0x2C)
    let wide: Vec<u16> = filename.encode_utf16().chain(std::iter::once(0)).collect();
    let max_chars = std::cmp::min(wide.len(), 260);
    let bytes: Vec<u8> = wide[..max_chars].iter().flat_map(|c| c.to_le_bytes()).collect();
    emu.mem_write(data_ptr + 0x2C, &bytes)?;

    Ok(())
}

/// Match a filename against a simple wildcard pattern (supports * and ?).
pub fn wildcard_match(pattern: &str, name: &str) -> bool {
    let pattern = pattern.to_lowercase();
    let name = name.to_lowercase();
    wildcard_match_impl(pattern.as_bytes(), name.as_bytes())
}

fn wildcard_match_impl(pattern: &[u8], name: &[u8]) -> bool {
    if pattern.is_empty() {
        return name.is_empty();
    }
    if pattern[0] == b'*' {
        // Try matching * with 0 or more characters
        for i in 0..=name.len() {
            if wildcard_match_impl(&pattern[1..], &name[i..]) {
                return true;
            }
        }
        return false;
    }
    if name.is_empty() {
        return false;
    }
    if pattern[0] == b'?' || pattern[0] == name[0] {
        return wildcard_match_impl(&pattern[1..], &name[1..]);
    }
    false
}

pub fn find_first_file_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let pattern_ptr = emu.read_arg(0)?;
    let data_ptr = emu.read_arg(1)?;

    let pattern = emu.read_wide_string(pattern_ptr, 260)?;
    let pattern = pattern.replace('\\', "/");

    log::info!("[API] FindFirstFileW(\"{}\")", pattern);

    // Split into directory and filename pattern
    let (dir_path, file_pattern) = match pattern.rfind('/') {
        Some(pos) => (&pattern[..pos], &pattern[pos + 1..]),
        None => (".", pattern.as_str()),
    };

    // List directory and filter by pattern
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
        .filter(|name| name != "." && name != ".." && wildcard_match(file_pattern, name))
        .collect();

    if matching.is_empty() {
        state.last_error = ERROR_FILE_NOT_FOUND;
        emu.set_return_value(INVALID_HANDLE_VALUE)?;
        return Ok(());
    }

    // Fill first result
    fill_find_data(emu, state, data_ptr, dir_path, &matching[0])?;

    // Create handle with remaining entries
    let handle = state.handles.insert(HandleObject::FindSearch {
        entries: matching.iter().map(|s| format!("{}|{}", dir_path, s)).collect(),
        index: 1,
    });

    log::info!("[API] FindFirstFileW: found {} matches, first=\"{}\"",
        matching.len() - 0, &matching[0]);

    state.last_error = ERROR_SUCCESS;
    emu.set_return_value(handle)?;
    Ok(())
}

pub fn find_next_file_w(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let handle = emu.read_arg(0)?;
    let data_ptr = emu.read_arg(1)?;

    let (dir_path, filename, has_more) = {
        match state.handles.get_mut(handle) {
            Some(HandleObject::FindSearch { entries, index }) => {
                if *index >= entries.len() {
                    (String::new(), String::new(), false)
                } else {
                    let entry = &entries[*index];
                    let (dir, name) = entry.split_once('|').unwrap_or((".", entry.as_str()));
                    let dir = dir.to_string();
                    let name = name.to_string();
                    *index += 1;
                    (dir, name, true)
                }
            }
            _ => (String::new(), String::new(), false),
        }
    };

    if !has_more {
        state.last_error = ERROR_NO_MORE_FILES;
        emu.set_return_value(FALSE as u64)?;
        return Ok(());
    }

    fill_find_data(emu, state, data_ptr, &dir_path, &filename)?;
    state.last_error = ERROR_SUCCESS;
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}

pub fn find_close(emu: &mut Emulator, state: &mut WinState) -> Result<(), WinApiError> {
    let handle = emu.read_arg(0)?;
    state.handles.remove(handle);
    emu.set_return_value(TRUE as u64)?;
    Ok(())
}
