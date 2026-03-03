//! Minimal x64 SEH (Structured Exception Handling) support.
//!
//! Implements enough of the Windows x64 exception dispatch mechanism to support
//! MSVC C++ exceptions (throw/catch) in PE code. Uses the PE's .pdata section
//! (RUNTIME_FUNCTION table) and UNWIND_INFO to find exception handlers.

use vdk_cpu::Emulator;
use crate::state::WinState;

/// Result of exception dispatch: info needed to call the catch funclet.
pub struct ExceptionHandlerInfo {
    /// VA of the catch funclet to call.
    pub handler_va: u64,
    /// Established frame pointer (RDX argument for the funclet).
    pub established_frame: u64,
    /// If known, the continuation address after the catch block.
    pub continuation_va: Option<u64>,
}

/// Attempt to dispatch a C++ exception by walking the stack and finding
/// a catch handler via .pdata / UNWIND_INFO.
///
/// Uses proper x64 frame unwinding via UNWIND_CODEs to compute each
/// function's established frame pointer, which the catch funclet needs.
///
/// Returns Ok(Some(info)) if a handler was found.
/// Returns Ok(None) if no handler was found.
pub fn dispatch_cpp_exception(
    emu: &mut Emulator,
    state: &WinState,
) -> Result<Option<ExceptionHandlerInfo>, crate::WinApiError> {
    let image_base = state.pe_image_base;
    if image_base == 0 || state.pdata_va == 0 {
        log::debug!("[SEH] No .pdata available");
        return Ok(None);
    }

    let pe_start = image_base;
    let pe_end = image_base + 0x2000000; // generous upper bound

    // saved_state.rsp is the PE-side RSP at thunk entry.
    // The PE code did: call <RaiseException thunk>
    // So [RSP] = return address to caller of RaiseException
    // The caller's RSP = RSP + 8
    let pe_rsp = emu.saved_state.rsp;
    let mut current_rip = emu.read_u64(pe_rsp).ok().unwrap_or(0);
    let mut current_rsp = pe_rsp + 8;

    log::debug!("[SEH] Unwinding from RIP={:#x}, RSP={:#x}", current_rip, current_rsp);

    // Unwind frame by frame using .pdata / UNWIND_INFO
    for frame_idx in 0..64 {
        if current_rip < pe_start || current_rip >= pe_end {
            log::debug!("[SEH] Frame {}: RIP {:#x} outside PE range, stopping", frame_idx, current_rip);
            break;
        }

        let rva = (current_rip - image_base) as u32;

        let rf = match lookup_runtime_function(emu, state, rva) {
            Some(rf) => rf,
            None => {
                log::debug!("[SEH] Frame {}: no RUNTIME_FUNCTION for RVA {:#x}", frame_idx, rva);
                break;
            }
        };

        let unwind_va = image_base + rf.unwind_info as u64;
        let header = match emu.read_u32(unwind_va) {
            Ok(v) => v,
            Err(_) => break,
        };

        let flags = ((header as u8) >> 3) & 0x1F;
        let count_of_codes = ((header >> 16) & 0xFF) as u32;
        let frame_register = ((header >> 24) & 0x0F) as u8;
        let frame_offset = (((header >> 28) & 0x0F) as u64) * 16;

        // Compute the established frame for this function
        let established_frame = if frame_register != 0 {
            // Function uses a frame register — read it from saved state
            // Since frame registers are callee-saved, they're preserved through calls
            get_register_value(emu, frame_register) - frame_offset
        } else {
            // No frame register — established frame = current RSP
            current_rsp
        };

        log::debug!(
            "[SEH] Frame {}: func RVA {:#x}..{:#x}, RSP={:#x}, established_frame={:#x}, flags={:#x}, frame_reg={}",
            frame_idx, rf.begin_address, rf.end_address, current_rsp, established_frame, flags, frame_register,
        );

        // Check for exception handler (UNW_FLAG_EHANDLER = 1)
        if (flags & 1) != 0 {
            if let Some(catch_info) = find_catch_handler(emu, image_base, unwind_va, rf.begin_address) {
                log::info!(
                    "[SEH] Found catch handler at {:#x} for frame {} (func RVA {:#x}..{:#x}), established_frame={:#x}",
                    catch_info.handler_va, frame_idx, rf.begin_address, rf.end_address, established_frame,
                );

                // Check if this is a rethrow handler (calls _CxxThrowException
                // inside the funclet). If so, skip it and keep looking.
                let throw_rva = if let Some(rf0) = lookup_runtime_function(emu, state,
                    (emu.read_u64(pe_rsp).ok().unwrap_or(0).wrapping_sub(image_base)) as u32)
                {
                    rf0.begin_address
                } else {
                    0
                };

                if is_rethrow_funclet(emu, catch_info.handler_va, image_base, throw_rva) {
                    log::info!("[SEH] Skipping rethrow handler at {:#x}, continuing search", catch_info.handler_va);
                    // Don't return — fall through to unwind and check next frame
                } else {
                    // Try to extract continuation from funclet JMP if not in metadata.
                    let continuation_va = catch_info.continuation_va
                        .or_else(|| find_funclet_continuation(emu, catch_info.handler_va));

                    return Ok(Some(ExceptionHandlerInfo {
                        handler_va: catch_info.handler_va,
                        established_frame,
                        continuation_va,
                    }));
                }
            }
        }

        // Unwind this frame to get the caller's RSP and RIP
        let unwind_result = unwind_frame(emu, unwind_va, count_of_codes, current_rsp);
        match unwind_result {
            Some((caller_rsp, caller_rip)) => {
                log::debug!("[SEH] Unwound to caller RIP={:#x}, RSP={:#x}", caller_rip, caller_rsp);
                current_rip = caller_rip;
                current_rsp = caller_rsp;
            }
            None => {
                log::debug!("[SEH] Frame {}: failed to unwind", frame_idx);
                break;
            }
        }
    }

    log::warn!("[SEH] No catch handler found after unwinding");
    Ok(None)
}

/// Check if a catch funclet is a "rethrow" handler that calls _CxxThrowException
/// and then has dead continuation code. We detect this by looking for an E8 (CALL)
/// instruction whose target matches the known _CxxThrowException RVA, followed
/// by code that ends with a JMP (dead continuation).
fn is_rethrow_funclet(emu: &Emulator, funclet_va: u64, image_base: u64, throw_func_rva: u32) -> bool {
    if throw_func_rva == 0 {
        return false;
    }

    // Read funclet code (up to 128 bytes)
    let mut code = [0u8; 128];
    for i in 0..128 {
        code[i] = match emu.read_u8(funclet_va + i as u64) {
            Ok(v) => v,
            Err(_) => break,
        };
    }

    // Look for CALL rel32 (E8) whose target matches throw_func_rva
    for i in 0..123 {
        if code[i] == 0xE8 {
            let rel32 = i32::from_le_bytes([code[i+1], code[i+2], code[i+3], code[i+4]]);
            let call_addr = funclet_va + i as u64 + 5;
            let target = call_addr.wrapping_add(rel32 as i64 as u64);
            let target_rva = target.wrapping_sub(image_base) as u32;

            if target_rva == throw_func_rva {
                log::debug!("[SEH] Funclet at {:#x} calls _CxxThrowException at +{:#x} (rethrow handler)",
                    funclet_va, i);
                return true;
            }
        }

        // Stop at INT3 padding
        if code[i] == 0xCC && i + 1 < 128 && code[i + 1] == 0xCC {
            break;
        }
    }

    false
}

/// Try to extract the continuation address from a catch funclet's trailing JMP.
/// Scans the funclet code (up to 256 bytes) looking for the last E9 (JMP rel32)
/// instruction before INT3 padding. Returns the absolute target VA.
fn find_funclet_continuation(emu: &Emulator, funclet_va: u64) -> Option<u64> {
    // Read up to 256 bytes of the funclet
    let mut code = [0u8; 256];
    for i in 0..256 {
        code[i] = emu.read_u8(funclet_va + i as u64).ok()?;
    }

    // Find the first E9 (JMP rel32) followed by CC (INT3) padding.
    // This is the funclet's final jump to the continuation address.
    let mut jmp_offset_opt: Option<usize> = None;
    for i in 0..251 {
        if code[i] == 0xE9 && i + 5 < 256 {
            if code[i + 5] == 0xCC {
                jmp_offset_opt = Some(i);
                break; // take the first match
            }
        }
    }

    let jmp_offset = jmp_offset_opt?;
    let rel32 = i32::from_le_bytes([
        code[jmp_offset + 1],
        code[jmp_offset + 2],
        code[jmp_offset + 3],
        code[jmp_offset + 4],
    ]);

    // JMP target = address_after_jmp + rel32
    let jmp_addr = funclet_va + jmp_offset as u64;
    let target = (jmp_addr + 5).wrapping_add(rel32 as i64 as u64);

    log::debug!(
        "[SEH] Funclet at {:#x}: found JMP rel32 at +{:#x}, rel={:#x}, target={:#x}",
        funclet_va, jmp_offset, rel32, target,
    );

    Some(target)
}

/// Get a register value from the saved state by x64 register number.
fn get_register_value(emu: &Emulator, reg_num: u8) -> u64 {
    match reg_num {
        0 => emu.saved_state.rax,
        1 => emu.saved_state.rcx,
        2 => emu.saved_state.rdx,
        3 => emu.saved_state.rbx,
        4 => emu.saved_state.rsp,
        5 => emu.saved_state.rbp,
        6 => emu.saved_state.rsi,
        7 => emu.saved_state.rdi,
        8 => emu.saved_state.r8,
        9 => emu.saved_state.r9,
        10 => emu.saved_state.r10,
        11 => emu.saved_state.r11,
        12 => emu.saved_state.r12,
        13 => emu.saved_state.r13,
        14 => emu.saved_state.r14,
        15 => emu.saved_state.r15,
        _ => 0,
    }
}

/// Set a register value in the saved state by x64 register number.
fn set_register_value(emu: &mut Emulator, reg_num: u8, value: u64) {
    match reg_num {
        0 => emu.saved_state.rax = value,
        1 => emu.saved_state.rcx = value,
        2 => emu.saved_state.rdx = value,
        3 => emu.saved_state.rbx = value,
        4 => emu.saved_state.rsp = value,
        5 => emu.saved_state.rbp = value,
        6 => emu.saved_state.rsi = value,
        7 => emu.saved_state.rdi = value,
        8 => emu.saved_state.r8 = value,
        9 => emu.saved_state.r9 = value,
        10 => emu.saved_state.r10 = value,
        11 => emu.saved_state.r11 = value,
        12 => emu.saved_state.r12 = value,
        13 => emu.saved_state.r13 = value,
        14 => emu.saved_state.r14 = value,
        15 => emu.saved_state.r15 = value,
        _ => {}
    }
}

/// Unwind a single frame using UNWIND_CODEs.
/// Restores callee-saved registers in saved_state for PUSH_NONVOL and SAVE_NONVOL.
/// Returns (caller_rsp, caller_rip) or None.
fn unwind_frame(
    emu: &mut Emulator,
    unwind_va: u64,
    count_of_codes: u32,
    current_rsp: u64,
) -> Option<(u64, u64)> {
    // Re-read header for frame register info (needed for SET_FPREG)
    let header = emu.read_u32(unwind_va).ok()?;
    let frame_register = ((header >> 24) & 0x0F) as u8;
    let frame_offset = (((header >> 28) & 0x0F) as u64) * 16;

    // Process UNWIND_CODEs in order (reverse of prolog execution).
    // Track running_rsp as absolute value — SET_FPREG may reset it.
    let codes_base = unwind_va + 4;
    let mut running_rsp = current_rsp;
    let mut i = 0u32;

    while i < count_of_codes {
        let code_word = read_u16(emu, codes_base + (i as u64) * 2)?;
        let op = (code_word >> 8) & 0x0F;
        let info = (code_word >> 12) & 0x0F;

        match op {
            0 => {
                // UWOP_PUSH_NONVOL: undo push — restore register from stack
                let reg = info as u8;
                if let Ok(value) = emu.read_u64(running_rsp) {
                    set_register_value(emu, reg, value);
                }
                running_rsp += 8;
                i += 1;
            }
            1 => {
                // UWOP_ALLOC_LARGE
                if info == 0 {
                    let next = read_u16(emu, codes_base + ((i + 1) as u64) * 2)? as u64;
                    running_rsp += next * 8;
                    i += 2;
                } else {
                    let lo = read_u16(emu, codes_base + ((i + 1) as u64) * 2)? as u64;
                    let hi = read_u16(emu, codes_base + ((i + 2) as u64) * 2)? as u64;
                    running_rsp += lo | (hi << 16);
                    i += 3;
                }
            }
            2 => {
                // UWOP_ALLOC_SMALL: allocate info*8 + 8 bytes
                running_rsp += (info as u64) * 8 + 8;
                i += 1;
            }
            3 => {
                // UWOP_SET_FPREG: during unwind, RSP = frame_reg - frame_offset
                if frame_register != 0 {
                    let frame_val = get_register_value(emu, frame_register);
                    running_rsp = frame_val - frame_offset;
                }
                i += 1;
            }
            4 => {
                // UWOP_SAVE_NONVOL: restore register from [current_rsp + scaled_offset]
                let reg = info as u8;
                let slot_offset = read_u16(emu, codes_base + ((i + 1) as u64) * 2)? as u64 * 8;
                if let Ok(value) = emu.read_u64(current_rsp + slot_offset) {
                    set_register_value(emu, reg, value);
                }
                i += 2;
            }
            5 => {
                // UWOP_SAVE_NONVOL_FAR: restore register from large offset
                let reg = info as u8;
                let lo = read_u16(emu, codes_base + ((i + 1) as u64) * 2)? as u64;
                let hi = read_u16(emu, codes_base + ((i + 2) as u64) * 2)? as u64;
                let slot_offset = lo | (hi << 16);
                if let Ok(value) = emu.read_u64(current_rsp + slot_offset) {
                    set_register_value(emu, reg, value);
                }
                i += 3;
            }
            8 => {
                // UWOP_SAVE_XMM128: 2 slots (skip, we don't track XMM)
                i += 2;
            }
            9 => {
                // UWOP_SAVE_XMM128_FAR: 3 slots
                i += 3;
            }
            10 => {
                // UWOP_PUSH_MACHFRAME: machine frame
                if info == 0 {
                    running_rsp += 40;
                } else {
                    running_rsp += 48;
                }
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    // After reversing the entire prolog, return address is at [running_rsp]
    let caller_rip = emu.read_u64(running_rsp).ok()?;
    let caller_rsp = running_rsp + 8;

    Some((caller_rsp, caller_rip))
}

/// Information about a found catch handler.
struct CatchHandlerInfo {
    handler_va: u64,
    continuation_va: Option<u64>,
}

/// RUNTIME_FUNCTION entry from .pdata
struct RuntimeFunction {
    begin_address: u32,
    end_address: u32,
    unwind_info: u32,
}

/// Binary search .pdata for a RUNTIME_FUNCTION containing the given RVA.
fn lookup_runtime_function(emu: &Emulator, state: &WinState, rva: u32) -> Option<RuntimeFunction> {
    let count = state.pdata_size / 12;
    let pdata_base = state.pdata_va;

    let mut lo: u32 = 0;
    let mut hi: u32 = count;

    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let entry_va = pdata_base + (mid as u64) * 12;

        let begin = emu.read_u32(entry_va).ok()?;
        let end = emu.read_u32(entry_va + 4).ok()?;

        if rva < begin {
            hi = mid;
        } else if rva >= end {
            lo = mid + 1;
        } else {
            let unwind = emu.read_u32(entry_va + 8).ok()?;
            return Some(RuntimeFunction {
                begin_address: begin,
                end_address: end,
                unwind_info: unwind,
            });
        }
    }
    None
}

/// Parse UNWIND_INFO and FuncInfo to find a catch handler address.
/// Returns the handler VA and optionally a continuation address.
fn find_catch_handler(
    emu: &Emulator,
    image_base: u64,
    unwind_va: u64,
    func_begin_rva: u32,
) -> Option<CatchHandlerInfo> {
    let header = emu.read_u32(unwind_va).ok()?;
    let count_of_codes = ((header >> 16) & 0xFF) as u32;

    let codes_bytes = count_of_codes * 2;
    let codes_aligned = (codes_bytes + 3) & !3;

    let handler_rva_offset = 4 + codes_aligned as u64;
    let handler_rva = emu.read_u32(unwind_va + handler_rva_offset).ok()?;

    let exc_data_offset = handler_rva_offset + 4;
    let exc_data_word = emu.read_u32(unwind_va + exc_data_offset).ok()?;

    log::debug!(
        "[SEH] UNWIND_INFO at {:#x}: codes={}, handler_rva={:#x}, exc_data_word={:#x}",
        unwind_va, count_of_codes, handler_rva, exc_data_word,
    );

    let func_info_rva = exc_data_word;
    let func_info_va = image_base + func_info_rva as u64;

    let magic = emu.read_u32(func_info_va).ok()?;

    // FuncInfo v3 magic: 0x19930520, 0x19930521, 0x19930522 are all valid
    if (0x19930520..=0x19930522).contains(&magic) {
        return find_catch_in_funcinfo_v3(emu, image_base, func_info_va);
    }

    // Try __CxxFrameHandler4 compressed format
    log::debug!("[SEH] Trying v4 parse at {:#x} (first dword={:#x})", func_info_va, magic);
    find_catch_in_funcinfo_v4(emu, image_base, func_info_va, func_begin_rva)
}

/// Parse __CxxFrameHandler3's FuncInfo to find catch handlers.
fn find_catch_in_funcinfo_v3(
    emu: &Emulator,
    image_base: u64,
    func_info_va: u64,
) -> Option<CatchHandlerInfo> {
    let n_try_blocks = emu.read_u32(func_info_va + 0x0C).ok()?;
    let try_block_map_rva = emu.read_u32(func_info_va + 0x10).ok()?;

    if n_try_blocks == 0 || try_block_map_rva == 0 {
        return None;
    }

    let try_map_va = image_base + try_block_map_rva as u64;
    let mut best_handler: Option<CatchHandlerInfo> = None;

    for i in 0..n_try_blocks {
        let entry_va = try_map_va + (i as u64) * 20;
        let n_catches = emu.read_u32(entry_va + 0x0C).ok()? as i32;
        let handler_array_rva = emu.read_u32(entry_va + 0x10).ok()?;

        if n_catches <= 0 || handler_array_rva == 0 {
            continue;
        }

        let handler_array_va = image_base + handler_array_rva as u64;

        for j in 0..n_catches as u32 {
            let ht_va = handler_array_va + (j as u64) * 20;
            let p_type_rva = emu.read_u32(ht_va + 0x04).ok()?;
            let handler_addr_rva = emu.read_u32(ht_va + 0x0C).ok()?;

            if handler_addr_rva == 0 {
                continue;
            }

            let handler_va = image_base + handler_addr_rva as u64;

            if p_type_rva == 0 {
                log::debug!("[SEH] Found v3 catch(...) handler at {:#x}", handler_va);
                return Some(CatchHandlerInfo {
                    handler_va,
                    continuation_va: None,
                });
            }

            if best_handler.is_none() {
                best_handler = Some(CatchHandlerInfo {
                    handler_va,
                    continuation_va: None,
                });
            }
        }
    }

    best_handler
}

/// Read a .NET-style compressed unsigned integer from memory.
/// Returns (value, bytes_consumed).
fn read_compressed_uint(emu: &Emulator, va: u64) -> Option<(u32, u64)> {
    let b0 = emu.read_u8(va).ok()? as u32;

    if (b0 & 1) == 0 {
        return Some((b0 >> 1, 1));
    }
    if (b0 & 3) == 1 {
        let b1 = emu.read_u8(va + 1).ok()? as u32;
        return Some(((b0 >> 2) | (b1 << 6), 2));
    }
    if (b0 & 7) == 3 {
        let b1 = emu.read_u8(va + 1).ok()? as u32;
        let b2 = emu.read_u8(va + 2).ok()? as u32;
        return Some(((b0 >> 3) | (b1 << 5) | (b2 << 13), 3));
    }
    if (b0 & 0xF) == 7 {
        let b1 = emu.read_u8(va + 1).ok()? as u32;
        let b2 = emu.read_u8(va + 2).ok()? as u32;
        let b3 = emu.read_u8(va + 3).ok()? as u32;
        return Some(((b0 >> 4) | (b1 << 4) | (b2 << 12) | (b3 << 20), 4));
    }
    if (b0 & 0xF) == 0xF {
        let val = emu.read_u32(va + 1).ok()?;
        return Some((val, 5));
    }
    None
}

/// Read a u16 from emulator memory.
fn read_u16(emu: &Emulator, va: u64) -> Option<u16> {
    // Read as u32 and take low 16 bits, since we may not have read_u16
    let lo = emu.read_u8(va).ok()? as u16;
    let hi = emu.read_u8(va + 1).ok()? as u16;
    Some(lo | (hi << 8))
}

/// Parse __CxxFrameHandler4's compressed FuncInfo to find catch handlers.
fn find_catch_in_funcinfo_v4(
    emu: &Emulator,
    image_base: u64,
    func_info_va: u64,
    func_begin_rva: u32,
) -> Option<CatchHandlerInfo> {
    let header = emu.read_u8(func_info_va).ok()?;
    let _is_catch = (header & 0x01) != 0;
    let _is_separated = (header & 0x02) != 0;
    let has_bbt = (header & 0x04) != 0;
    let has_unwind_map = (header & 0x08) != 0;
    let has_try_block_map = (header & 0x10) != 0;

    log::debug!("[SEH] v4 header={:#x}: hasBBT={}, hasUnwindMap={}, hasTryBlockMap={}",
        header, has_bbt, has_unwind_map, has_try_block_map);

    let mut cursor = func_info_va + 1;

    if has_bbt {
        let (_, consumed) = read_compressed_uint(emu, cursor)?;
        cursor += consumed;
    }

    if has_unwind_map {
        let _unwind_map_rva = emu.read_u32(cursor).ok()?;
        cursor += 4;
    }

    if !has_try_block_map {
        return None;
    }

    let try_block_map_rva = emu.read_u32(cursor).ok()?;
    cursor += 4;

    if try_block_map_rva == 0 {
        return None;
    }

    let try_map_va = image_base + try_block_map_rva as u64;
    log::debug!("[SEH] v4 tryBlockMap RVA={:#x}, VA={:#x}", try_block_map_rva, try_map_va);

    // Map starts with compressed count
    let mut map_cursor = try_map_va;
    let (n_try_blocks, consumed) = read_compressed_uint(emu, map_cursor)?;
    map_cursor += consumed;

    log::debug!("[SEH] v4 nTryBlocks={}", n_try_blocks);

    if n_try_blocks == 0 {
        return None;
    }

    let mut best_handler: Option<CatchHandlerInfo> = None;

    for i in 0..n_try_blocks {
        let (try_low, consumed) = read_compressed_uint(emu, map_cursor)?;
        map_cursor += consumed;
        let (try_high, consumed) = read_compressed_uint(emu, map_cursor)?;
        map_cursor += consumed;
        let (catch_high, consumed) = read_compressed_uint(emu, map_cursor)?;
        map_cursor += consumed;

        let handler_array_rva = emu.read_u32(map_cursor).ok()?;
        map_cursor += 4;

        log::debug!("[SEH] v4 TryBlock[{}]: tryLow={}, tryHigh={}, catchHigh={}, handlerArrayRVA={:#x}",
            i, try_low, try_high, catch_high, handler_array_rva);

        if handler_array_rva == 0 {
            continue;
        }

        let handler_arr_va = image_base + handler_array_rva as u64;

        let mut ha_cursor = handler_arr_va;
        let (n_handlers, consumed) = read_compressed_uint(emu, ha_cursor)?;
        ha_cursor += consumed;

        for j in 0..n_handlers {
            let ht_header = emu.read_u8(ha_cursor).ok()?;
            ha_cursor += 1;

            let has_adjectives = (ht_header & 0x01) != 0;
            let has_type_desc = (ht_header & 0x02) != 0;
            let has_catch_obj = (ht_header & 0x04) != 0;
            let cont_is_rva = (ht_header & 0x08) != 0;
            let cont_count = ((ht_header >> 4) & 0x03) as u32;

            if has_adjectives {
                let (_, consumed) = read_compressed_uint(emu, ha_cursor)?;
                ha_cursor += consumed;
            }

            let is_catch_all = !has_type_desc;
            if has_type_desc {
                ha_cursor += 4; // 4-byte RVA
            }

            if has_catch_obj {
                let (_, consumed) = read_compressed_uint(emu, ha_cursor)?;
                ha_cursor += consumed;
            }

            // dispOfHandler — 4-byte absolute image RVA
            let handler_rva = emu.read_u32(ha_cursor).ok()?;
            ha_cursor += 4;
            let handler_va = image_base + handler_rva as u64;

            // Read continuation addresses
            let mut continuation_va = None;
            for k in 0..cont_count {
                if cont_is_rva {
                    let cont_rva = emu.read_u32(ha_cursor).ok()?;
                    ha_cursor += 4;
                    if k == 0 {
                        continuation_va = Some(image_base + cont_rva as u64);
                    }
                } else {
                    // Function-relative compressed offset
                    let (offset, consumed) = read_compressed_uint(emu, ha_cursor)?;
                    ha_cursor += consumed;
                    if k == 0 {
                        let cont_rva = func_begin_rva.wrapping_add(offset);
                        continuation_va = Some(image_base + cont_rva as u64);
                    }
                }
            }

            log::debug!(
                "[SEH] v4 Handler[{}.{}]: catch_all={}, handler_rva={:#x}, cont={:?}",
                i, j, is_catch_all, handler_rva,
                continuation_va.map(|v| format!("{:#x}", v)),
            );

            if handler_rva == 0 {
                continue;
            }

            if is_catch_all {
                log::debug!("[SEH] Found v4 catch(...) handler at {:#x}", handler_va);
                return Some(CatchHandlerInfo { handler_va, continuation_va });
            }

            if best_handler.is_none() {
                best_handler = Some(CatchHandlerInfo { handler_va, continuation_va });
            }
        }
    }

    if let Some(ref h) = best_handler {
        log::debug!("[SEH] Using v4 typed catch handler at {:#x}", h.handler_va);
    }

    best_handler
}
