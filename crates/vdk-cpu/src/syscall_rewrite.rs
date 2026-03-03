use crate::CpuError;

/// Scan loaded DLL sections for NT syscall stubs and rewrite them to jump
/// to our syscall trampoline instead of executing the `syscall` instruction.
///
/// Windows 10+ ntdll/win32u uses a 24-byte syscall stub:
/// ```text
/// +0:  4C 8B D1                    mov r10, rcx
/// +3:  B8 xx xx xx xx              mov eax, <syscall_number>
/// +8:  F6 04 25 08 03 FE 7F 01    test byte ptr [0x7FFE0308], 1
/// +16: 75 03                       jne +3
/// +18: 0F 05                       syscall
/// +20: C3                          ret
/// +21: CD 2E                       int 2e
/// +23: C3                          ret
/// ```
///
/// We also support the legacy 11-byte pattern (older Windows):
/// ```text
/// +0: 4C 8B D1           mov r10, rcx
/// +3: B8 xx xx xx xx     mov eax, <syscall_number>
/// +8: 0F 05              syscall
/// +10: C3                ret
/// ```
///
/// Both are rewritten to:
/// ```text
/// B8 xx xx xx xx     mov eax, <syscall_number>
/// E9 xx xx xx xx     jmp rel32 -> shared_syscall_trampoline
/// CC CC ...          int3 padding (remaining bytes)
/// ```
///
/// Returns the number of syscall stubs rewritten.
pub fn rewrite_syscalls(
    sections: &[(u64, usize, bool)],
    syscall_trampoline_addr: u64,
) -> Result<usize, CpuError> {
    let mut count = 0;

    for &(section_va, section_size, is_exec) in sections {
        if !is_exec || section_size < 11 {
            continue;
        }

        let code = unsafe {
            std::slice::from_raw_parts_mut(section_va as *mut u8, section_size)
        };

        let mut i = 0;
        while i < code.len() {
            // Try matching syscall stub patterns
            if let Some(stub_len) = match_syscall_stub(code, i) {
                let syscall_num_bytes = [code[i + 4], code[i + 5], code[i + 6], code[i + 7]];
                let syscall_num = u32::from_le_bytes(syscall_num_bytes);
                let stub_addr = section_va + i as u64;

                let rewritten = if stub_len >= 19 {
                    // 24-byte stub: use absolute indirect jump (no distance limit)
                    // B8 xx xx xx xx        ; mov eax, SSN (5 bytes)
                    // FF 25 00 00 00 00     ; jmp qword ptr [rip+0] (6 bytes)
                    // <8 bytes addr>        ; absolute trampoline address
                    // CC ...                ; int3 padding
                    code[i] = 0xB8;
                    code[i + 1] = syscall_num_bytes[0];
                    code[i + 2] = syscall_num_bytes[1];
                    code[i + 3] = syscall_num_bytes[2];
                    code[i + 4] = syscall_num_bytes[3];
                    code[i + 5] = 0xFF;
                    code[i + 6] = 0x25;
                    code[i + 7] = 0x00;
                    code[i + 8] = 0x00;
                    code[i + 9] = 0x00;
                    code[i + 10] = 0x00;
                    let addr_bytes = syscall_trampoline_addr.to_le_bytes();
                    code[i + 11..i + 19].copy_from_slice(&addr_bytes);
                    for j in 19..stub_len {
                        code[i + j] = 0xCC;
                    }
                    true
                } else {
                    // 11-byte stub: use rel32 jmp (requires ±2GB range)
                    let jmp_ip = stub_addr + 5;
                    let rel32 = syscall_trampoline_addr as i64 - (jmp_ip as i64 + 5);
                    if rel32 < i32::MIN as i64 || rel32 > i32::MAX as i64 {
                        log::warn!(
                            "Syscall stub at {:#x} too far from trampoline for rel32 jump",
                            stub_addr
                        );
                        false
                    } else {
                        code[i] = 0xB8;
                        code[i + 1] = syscall_num_bytes[0];
                        code[i + 2] = syscall_num_bytes[1];
                        code[i + 3] = syscall_num_bytes[2];
                        code[i + 4] = syscall_num_bytes[3];
                        code[i + 5] = 0xE9;
                        let rel32_bytes = (rel32 as i32).to_le_bytes();
                        code[i + 6] = rel32_bytes[0];
                        code[i + 7] = rel32_bytes[1];
                        code[i + 8] = rel32_bytes[2];
                        code[i + 9] = rel32_bytes[3];
                        code[i + 10] = 0xCC;
                        true
                    }
                };

                if rewritten {
                    log::debug!(
                        "Rewrote syscall stub at {:#x}: syscall #{:#x} ({}B stub)",
                        stub_addr, syscall_num, stub_len
                    );
                    count += 1;
                }

                i += stub_len;
            } else {
                i += 1;
            }
        }
    }

    log::info!("Rewrote {} syscall stubs", count);
    Ok(count)
}

/// Match a syscall stub pattern starting at offset `i` in `code`.
/// Returns the stub length if matched, or None.
fn match_syscall_stub(code: &[u8], i: usize) -> Option<usize> {
    // Windows 10+ 24-byte pattern:
    // 4C 8B D1 B8 xx xx xx xx F6 04 25 08 03 FE 7F 01 75 03 0F 05 C3 CD 2E C3
    if i + 24 <= code.len()
        && code[i] == 0x4C
        && code[i + 1] == 0x8B
        && code[i + 2] == 0xD1
        && code[i + 3] == 0xB8
        // +4..+7: syscall number (any)
        && code[i + 8] == 0xF6
        && code[i + 9] == 0x04
        && code[i + 10] == 0x25
        && code[i + 11] == 0x08
        && code[i + 12] == 0x03
        && code[i + 13] == 0xFE
        && code[i + 14] == 0x7F
        && code[i + 15] == 0x01
        && code[i + 16] == 0x75
        && code[i + 17] == 0x03
        && code[i + 18] == 0x0F
        && code[i + 19] == 0x05
        && code[i + 20] == 0xC3
        && code[i + 21] == 0xCD
        && code[i + 22] == 0x2E
        && code[i + 23] == 0xC3
    {
        return Some(24);
    }

    // Legacy 11-byte pattern:
    // 4C 8B D1 B8 xx xx xx xx 0F 05 C3
    if i + 11 <= code.len()
        && code[i] == 0x4C
        && code[i + 1] == 0x8B
        && code[i + 2] == 0xD1
        && code[i + 3] == 0xB8
        && code[i + 8] == 0x0F
        && code[i + 9] == 0x05
        && code[i + 10] == 0xC3
    {
        return Some(11);
    }

    None
}
