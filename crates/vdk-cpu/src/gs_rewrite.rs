use iced_x86::{Decoder, DecoderOptions, Instruction, Register};

use crate::CpuError;

/// Scan executable sections of a PE image for GS-segment-prefixed instructions
/// and rewrite them to direct memory accesses relative to `teb_base`.
///
/// For example: `mov rax, gs:[0x60]` → `mov rax, [rip+disp]` pointing to TEB+0x60
///
/// This is necessary because we can't set GS_BASE on macOS/Rosetta 2 —
/// instead we rewrite GS-relative accesses to absolute TEB addresses.
pub fn rewrite_gs_accesses(
    _base_address: u64,
    sections: &[(u64, usize, bool)], // (va, size, is_executable)
    teb_base: u64,
) -> Result<usize, CpuError> {
    let mut count = 0;

    for &(section_va, section_size, is_exec) in sections {
        if !is_exec {
            continue;
        }

        let code_ptr = section_va as *const u8;
        let code_slice = unsafe {
            std::slice::from_raw_parts(code_ptr, section_size)
        };

        let mut decoder = Decoder::with_ip(
            64,
            code_slice,
            section_va,
            DecoderOptions::NONE,
        );

        let mut insn = Instruction::default();
        while decoder.can_decode() {
            decoder.decode_out(&mut insn);

            // Check if instruction uses GS segment prefix
            if insn.segment_prefix() != Register::GS {
                continue;
            }

            // We handle the common pattern: mov reg, gs:[disp]
            // These are typically 9 bytes (65 48 8B 05 xx xx xx xx + modrm)
            // or similar forms.
            //
            // Strategy: patch to `mov reg, [rip+disp32]` where disp32 points
            // to teb_base + gs_offset.
            //
            // However, RIP-relative addressing depends on the instruction
            // position and size. For simplicity, we replace the GS prefix
            // with a NOP and rewrite the memory operand to use an absolute
            // address via a different approach:
            //
            // Simple approach: replace `gs:` prefix (0x65) with a regular
            // prefix and patch the displacement to be teb_base-relative.
            //
            // For now, handle the most common case:
            // 65 48 8B xx [disp32] -> rewrite displacement

            let ip = insn.ip();
            let len = insn.len();
            let insn_bytes = unsafe {
                std::slice::from_raw_parts_mut(ip as *mut u8, len)
            };

            // Find and handle the GS prefix byte (0x65)
            if let Some(gs_pos) = insn_bytes.iter().position(|&b| b == 0x65) {
                // Check if this is a memory access with displacement we can patch
                if let Some(gs_disp) = get_gs_displacement(&insn) {
                    let target_addr = teb_base.wrapping_add(gs_disp);

                    // Try to rewrite as RIP-relative
                    // We need: prefix + opcode + modrm(rip-relative) + disp32
                    // RIP-relative modrm: mod=00, rm=101 (RBP = RIP-relative)
                    if try_rewrite_rip_relative(insn_bytes, gs_pos, ip, len, target_addr) {
                        count += 1;
                        log::debug!(
                            "Rewrote GS access at {:#x}: gs:[{:#x}] -> [{:#x}]",
                            ip, gs_disp, target_addr
                        );
                    } else {
                        log::warn!(
                            "Cannot rewrite GS access at {:#x} (len={}, disp={:#x})",
                            ip, len, gs_disp
                        );
                    }
                }
            }
        }
    }

    log::info!("Rewrote {} GS-segment accesses", count);
    Ok(count)
}

/// Extract the GS displacement from an instruction if it's a simple gs:[disp] access.
fn get_gs_displacement(insn: &Instruction) -> Option<u64> {
    // Check memory operands
    for i in 0..insn.op_count() {
        if insn.op_kind(i) == iced_x86::OpKind::Memory {
            if insn.segment_prefix() == Register::GS {
                // For gs:[disp32] the base register should be None/RIP
                // and the displacement is the GS offset
                let disp = insn.memory_displacement64();
                return Some(disp);
            }
        }
    }
    None
}

/// Try to rewrite a GS-prefixed instruction to use RIP-relative addressing.
/// Returns true if successful.
fn try_rewrite_rip_relative(
    insn_bytes: &mut [u8],
    gs_pos: usize,
    ip: u64,
    len: usize,
    target_addr: u64,
) -> bool {
    // Strategy: replace gs:[disp32] instructions with [rip+disp32] equivalents.
    //
    // gs:[disp32] uses: ModRM mod=00 rm=100 (SIB) + SIB=0x25 (no base, no index) + disp32
    // [rip+disp32] uses: ModRM mod=00 rm=101 + disp32
    //
    // This saves 2 bytes (GS prefix + SIB byte removed, no base/index needed).

    let after_gs = gs_pos + 1;

    // Determine if there's a REX prefix after GS
    let has_rex = after_gs < len && (insn_bytes[after_gs] & 0xF0) == 0x40;

    let opcode_pos = if has_rex { after_gs + 1 } else { after_gs };
    if opcode_pos + 2 >= len {
        return false;
    }

    let opcode = insn_bytes[opcode_pos];
    let modrm = insn_bytes[opcode_pos + 1];
    let modrm_mod = (modrm >> 6) & 3;
    let modrm_rm = modrm & 7;
    let modrm_reg = (modrm >> 3) & 7;

    // Must be mod=00 rm=100 (SIB follows with no base)
    if modrm_mod != 0 || modrm_rm != 4 {
        return false;
    }

    let sib_pos = opcode_pos + 2;
    if sib_pos >= len {
        return false;
    }
    let sib = insn_bytes[sib_pos];

    if sib != 0x25 {
        // Indexed SIB (e.g., gs:[rcx*8+disp32]) — cannot rewrite to RIP-relative
        return false;
    }

    // Confirm disp32 follows
    let disp_pos = sib_pos + 1;
    if disp_pos + 4 > len {
        return false;
    }

    // Check for trailing immediate bytes after the disp32 (e.g., cmp gs:[disp32], imm8)
    let disp_end = disp_pos + 4;
    let imm_len = len - disp_end;

    // New instruction: [REX] opcode ModRM(rip-rel) disp32 [imm...]
    // New ModRM: same reg, mod=00, rm=101 (RIP-relative)
    let new_modrm = (modrm_reg << 3) | 0x05;

    let new_insn_len = if has_rex {
        1 + 1 + 1 + 4 + imm_len  // REX + opcode + modrm + disp32 + imm
    } else {
        1 + 1 + 4 + imm_len  // opcode + modrm + disp32 + imm
    };

    if new_insn_len > len {
        return false;
    }

    // Calculate RIP-relative displacement
    let new_insn_start = ip + gs_pos as u64;
    let rip_at_end = new_insn_start + new_insn_len as u64;
    let rip_disp = target_addr as i64 - rip_at_end as i64;

    if rip_disp < i32::MIN as i64 || rip_disp > i32::MAX as i64 {
        return false; // Too far for RIP-relative
    }

    // Read any immediate bytes before overwriting
    let mut imm_bytes = Vec::new();
    for j in disp_end..len {
        imm_bytes.push(insn_bytes[j]);
    }

    // Write new instruction
    let mut w = gs_pos;
    if has_rex {
        insn_bytes[w] = insn_bytes[after_gs]; // REX byte
        w += 1;
    }
    insn_bytes[w] = opcode;
    w += 1;
    insn_bytes[w] = new_modrm;
    w += 1;
    insn_bytes[w..w + 4].copy_from_slice(&(rip_disp as i32).to_le_bytes());
    w += 4;
    // Copy immediate bytes
    for &b in &imm_bytes {
        insn_bytes[w] = b;
        w += 1;
    }
    // NOP remaining bytes
    while w < len {
        insn_bytes[w] = 0x90;
        w += 1;
    }

    true
}
