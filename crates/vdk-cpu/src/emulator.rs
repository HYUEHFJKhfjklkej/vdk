use std::ptr;

use crate::prot::Prot;
use crate::register::RegisterX86;
use crate::{calling_convention, stack, CpuError, ThunkTable};

// setjmp/longjmp are not exposed by the `libc` crate on all platforms,
// so we declare them ourselves.
extern "C" {
    #[cfg(target_arch = "x86_64")]
    fn setjmp(buf: *mut u8) -> i32;
    fn longjmp(buf: *mut u8, val: i32) -> !;
}

#[cfg(not(target_arch = "x86_64"))]
#[allow(dead_code)]
unsafe fn setjmp(_buf: *mut u8) -> i32 { 0 }

/// Size of jmp_buf on macOS (both x86_64 and aarch64).
/// _JBLEN = 48 ints on aarch64, 37 ints on x86_64. Use the larger.
const JMP_BUF_SIZE: usize = 48 * std::mem::size_of::<i32>();

/// Saved CPU state for register-based dispatch.
/// Layout must be stable — trampoline.rs writes to this via known offsets.
#[repr(C)]
pub struct SavedState {
    pub rax: u64, // 0x00
    pub rcx: u64, // 0x08
    pub rdx: u64, // 0x10
    pub rbx: u64, // 0x18
    pub rsp: u64, // 0x20
    pub rbp: u64, // 0x28
    pub rsi: u64, // 0x30
    pub rdi: u64, // 0x38
    pub r8: u64,  // 0x40
    pub r9: u64,  // 0x48
    pub r10: u64, // 0x50
    pub r11: u64, // 0x58
    pub r12: u64, // 0x60
    pub r13: u64, // 0x68
    pub r14: u64, // 0x70
    pub r15: u64, // 0x78
    pub rip: u64, // 0x80
}

impl SavedState {
    pub fn new() -> Self {
        Self {
            rax: 0, rcx: 0, rdx: 0, rbx: 0,
            rsp: 0, rbp: 0, rsi: 0, rdi: 0,
            r8: 0, r9: 0, r10: 0, r11: 0,
            r12: 0, r13: 0, r14: 0, r15: 0,
            rip: 0,
        }
    }
}

/// Tracks a mapped memory region.
struct MappedRegion {
    addr: u64,
    size: usize,
}

pub struct Emulator {
    pub thunks: ThunkTable,
    stop_requested: bool,
    mapped_regions: Vec<MappedRegion>,
    pub saved_state: Box<SavedState>,
    gs_base: u64,
    /// setjmp buffer for ExitProcess longjmp
    pub(crate) jmp_buf: Vec<u8>,
    /// Rust stack pointer saved before jumping to PE code
    #[allow(dead_code)]
    pub(crate) rust_rsp: u64,
}

/// Get the system page size (16KB on Apple Silicon, 4KB on x86_64).
fn system_page_size() -> usize {
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) as usize }
}

/// Align a size up to the system page boundary.
fn page_align_up(size: usize) -> usize {
    let page = system_page_size();
    (size + page - 1) & !(page - 1)
}

fn prot_to_libc(prot: Prot) -> libc::c_int {
    let mut flags = libc::PROT_NONE;
    if prot.contains(Prot::READ) {
        flags |= libc::PROT_READ;
    }
    if prot.contains(Prot::WRITE) {
        flags |= libc::PROT_WRITE;
    }
    if prot.contains(Prot::EXEC) {
        flags |= libc::PROT_EXEC;
    }
    flags
}

impl Emulator {
    pub fn new() -> Result<Self, CpuError> {
        Ok(Self {
            thunks: ThunkTable::new(),
            stop_requested: false,
            mapped_regions: Vec::new(),
            saved_state: Box::new(SavedState::new()),
            gs_base: 0,
            jmp_buf: vec![0u8; JMP_BUF_SIZE],
            rust_rsp: 0,
        })
    }

    // ── Memory operations ───────────────────────────────────────────────

    pub fn mem_map(
        &mut self,
        address: u64,
        size: usize,
        perms: Prot,
    ) -> Result<(), CpuError> {
        let aligned = page_align_up(size) as u64;

        // Check if the requested range is already fully covered by existing mappings.
        // MAP_FIXED replaces existing mappings with fresh zero-filled pages, which
        // would destroy previously written data (e.g. heap allocations).
        if self.is_range_mapped(address, aligned as usize) {
            return Ok(());
        }

        let prot = prot_to_libc(perms);

        let result = unsafe {
            libc::mmap(
                address as *mut libc::c_void,
                aligned as usize,
                prot,
                libc::MAP_PRIVATE | libc::MAP_ANON | libc::MAP_FIXED,
                -1,
                0,
            )
        };

        if result == libc::MAP_FAILED {
            return Err(CpuError::MmapFailed {
                addr: address,
                size: aligned as usize,
            });
        }

        self.mapped_regions.push(MappedRegion {
            addr: address,
            size: aligned as usize,
        });

        Ok(())
    }

    /// Check if a memory range is already fully covered by an existing mapping.
    fn is_range_mapped(&self, address: u64, size: usize) -> bool {
        let req_end = address + size as u64;
        self.mapped_regions.iter().any(|r| {
            r.addr <= address && (r.addr + r.size as u64) >= req_end
        })
    }

    pub fn mem_write(&mut self, address: u64, data: &[u8]) -> Result<(), CpuError> {
        unsafe {
            ptr::copy_nonoverlapping(
                data.as_ptr(),
                address as *mut u8,
                data.len(),
            );
        }
        Ok(())
    }

    pub fn mem_read(&self, address: u64, size: usize) -> Result<Vec<u8>, CpuError> {
        let slice = unsafe {
            std::slice::from_raw_parts(address as *const u8, size)
        };
        Ok(slice.to_vec())
    }

    pub fn mem_protect(
        &mut self,
        address: u64,
        size: usize,
        perms: Prot,
    ) -> Result<(), CpuError> {
        let page = system_page_size() as u64;
        let aligned_addr = address & !(page - 1);
        let end = address + size as u64;
        let aligned_end = (end + page - 1) & !(page - 1);
        let aligned_size = aligned_end - aligned_addr;
        let prot = prot_to_libc(perms);
        let ret = unsafe {
            libc::mprotect(
                aligned_addr as *mut libc::c_void,
                aligned_size as usize,
                prot,
            )
        };
        if ret != 0 {
            return Err(CpuError::MmapFailed {
                addr: address,
                size: aligned_size as usize,
            });
        }
        Ok(())
    }

    // ── Register operations ─────────────────────────────────────────────

    pub fn reg_read(&self, reg: RegisterX86) -> Result<u64, CpuError> {
        let s = &self.saved_state;
        Ok(match reg {
            RegisterX86::RAX => s.rax,
            RegisterX86::RCX => s.rcx,
            RegisterX86::RDX => s.rdx,
            RegisterX86::RBX => s.rbx,
            RegisterX86::RSP => s.rsp,
            RegisterX86::RBP => s.rbp,
            RegisterX86::RSI => s.rsi,
            RegisterX86::RDI => s.rdi,
            RegisterX86::R8 => s.r8,
            RegisterX86::R9 => s.r9,
            RegisterX86::R10 => s.r10,
            RegisterX86::R11 => s.r11,
            RegisterX86::R12 => s.r12,
            RegisterX86::R13 => s.r13,
            RegisterX86::R14 => s.r14,
            RegisterX86::R15 => s.r15,
            RegisterX86::RIP => s.rip,
            RegisterX86::GsBase => self.gs_base,
        })
    }

    pub fn reg_write(&mut self, reg: RegisterX86, value: u64) -> Result<(), CpuError> {
        let s = &mut self.saved_state;
        match reg {
            RegisterX86::RAX => s.rax = value,
            RegisterX86::RCX => s.rcx = value,
            RegisterX86::RDX => s.rdx = value,
            RegisterX86::RBX => s.rbx = value,
            RegisterX86::RSP => s.rsp = value,
            RegisterX86::RBP => s.rbp = value,
            RegisterX86::RSI => s.rsi = value,
            RegisterX86::RDI => s.rdi = value,
            RegisterX86::R8 => s.r8 = value,
            RegisterX86::R9 => s.r9 = value,
            RegisterX86::R10 => s.r10 = value,
            RegisterX86::R11 => s.r11 = value,
            RegisterX86::R12 => s.r12 = value,
            RegisterX86::R13 => s.r13 = value,
            RegisterX86::R14 => s.r14 = value,
            RegisterX86::R15 => s.r15 = value,
            RegisterX86::RIP => s.rip = value,
            RegisterX86::GsBase => self.gs_base = value,
        }
        Ok(())
    }

    /// Read argument by index (0-3 from registers, 4+ from stack).
    ///
    /// Uses the Microsoft x64 calling convention: first four integer/pointer
    /// arguments are passed in RCX, RDX, R8, R9. Subsequent arguments live on
    /// the stack starting at RSP + 0x28 (return address + 32-byte shadow space).
    pub fn read_arg(&self, index: usize) -> Result<u64, CpuError> {
        if index < calling_convention::ARG_REGS.len() {
            self.reg_read(calling_convention::ARG_REGS[index])
        } else {
            let rsp = self.reg_read(RegisterX86::RSP)?;
            // In Microsoft x64 ABI, stack args start at RSP+0x28
            // (after return address + 32-byte shadow space)
            let offset = 0x28 + ((index - 4) * 8) as u64;
            let data = self.mem_read(rsp + offset, 8)?;
            Ok(u64::from_le_bytes(data.try_into().unwrap()))
        }
    }

    /// Set return value (RAX).
    pub fn set_return_value(&mut self, value: u64) -> Result<(), CpuError> {
        self.reg_write(calling_convention::RET_REG, value)
    }

    // ── Stack ───────────────────────────────────────────────────────────

    /// Set up the stack: map memory and initialise RSP / RBP.
    pub fn setup_stack(&mut self) -> Result<u64, CpuError> {
        let stack_base = stack::DEFAULT_STACK_BASE;
        let stack_size = stack::DEFAULT_STACK_SIZE;

        // Map stack + one extra page above. Some PE code reads from TEB.StackBase
        // (which points to stack_base + stack_size), and Windows CRT functions
        // may access memory at that boundary. The extra page prevents SIGSEGV.
        let guard_page = 0x4000u64; // 16KB Apple Silicon page
        self.mem_map(
            stack_base,
            (stack_size + guard_page) as usize,
            Prot::READ | Prot::WRITE,
        )?;

        // RSP points near the top, leaving 0x28 bytes of shadow space.
        let rsp = stack_base + stack_size - 0x28;
        self.reg_write(RegisterX86::RSP, rsp)?;
        self.reg_write(RegisterX86::RBP, rsp)?;
        Ok(rsp)
    }

    // ── Thunks ──────────────────────────────────────────────────────────

    /// Map the thunk page (RW initially so we can write trampolines).
    /// Must call finalize_thunk_page() after all thunks are written to switch to RX.
    pub fn setup_thunk_page(&mut self) -> Result<(), CpuError> {
        let size = std::cmp::max(0x10000, page_align_up(self.thunks.total_size()));
        self.mem_map(
            crate::thunks::THUNK_PAGE_BASE,
            size,
            Prot::READ | Prot::WRITE,
        )?;
        Ok(())
    }

    /// Make the thunk page read+execute only (no more writes).
    pub fn finalize_thunk_page(&mut self) -> Result<(), CpuError> {
        let size = std::cmp::max(0x10000, page_align_up(self.thunks.total_size()));
        self.mem_protect(
            crate::thunks::THUNK_PAGE_BASE,
            size,
            Prot::READ | Prot::EXEC,
        )
    }

    /// Write a thunk at its address.
    pub fn write_thunk(&mut self, addr: u64, bytes: &[u8]) -> Result<(), CpuError> {
        self.mem_write(addr, bytes)
    }

    /// Register a thunk and write it to memory. Returns the thunk address.
    pub fn register_thunk(&mut self, dll_name: &str, func_name: &str) -> Result<u64, CpuError> {
        let (addr, bytes) = self.thunks.register(dll_name, func_name);
        self.mem_write(addr, &bytes)?;
        Ok(addr)
    }

    /// Register a thunk at runtime (after thunk page was finalized to RX).
    /// Temporarily makes the thunk page writable, writes the thunk, restores RX.
    pub fn register_thunk_runtime(&mut self, dll_name: &str, func_name: &str) -> Result<u64, CpuError> {
        let (addr, bytes) = self.thunks.register(dll_name, func_name);
        let page_size = std::cmp::max(0x10000, page_align_up(self.thunks.total_size()));
        // Make writable
        self.mem_protect(crate::thunks::THUNK_PAGE_BASE, page_size, Prot::READ | Prot::WRITE)?;
        // Write thunk
        self.mem_write(addr, &bytes)?;
        // Restore executable
        self.mem_protect(crate::thunks::THUNK_PAGE_BASE, page_size, Prot::READ | Prot::EXEC)?;
        Ok(addr)
    }

    // ── Execution ───────────────────────────────────────────────────────

    /// Run the PE entry point natively.
    /// On x86_64: uses inline asm to switch to PE stack and call entry.
    /// On other architectures: stub that returns an error.
    #[cfg(target_arch = "x86_64")]
    pub fn run(
        &mut self,
        entry_point: u64,
        _until: u64,
        _max_instructions: usize,
    ) -> Result<(), CpuError> {
        self.stop_requested = false;

        // setjmp returns 0 on initial call, non-zero from longjmp
        let val = unsafe { setjmp(self.jmp_buf.as_mut_ptr()) };
        if val != 0 {
            // Returned via longjmp (ExitProcess)
            return Ok(());
        }

        let pe_rsp = self.saved_state.rsp;

        unsafe {
            std::arch::asm!(
                // Save callee-saved registers
                "push rbx",
                "push rbp",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                // Save Rust RSP
                "mov r15, rsp",
                // Switch to PE stack
                "mov rsp, {pe_rsp}",
                // Push a return address that we'll catch
                "lea rax, [rip + 2f]",
                "push rax",
                "sub rsp, 0x20",
                // Clear argument registers (PE entry: HINSTANCE, DWORD, LPSTR, int)
                "xor ecx, ecx",
                "xor edx, edx",
                "xor r8d, r8d",
                "xor r9d, r9d",
                // Jump to entry point
                "jmp {entry}",
                "2:",
                // PE returned normally — restore Rust stack
                "mov rsp, r15",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbp",
                "pop rbx",
                entry = in(reg) entry_point,
                pe_rsp = in(reg) pe_rsp,
                // Clobber all caller-saved registers
                out("rax") _,
                out("rcx") _,
                out("rdx") _,
                out("rsi") _,
                out("rdi") _,
                out("r8") _,
                out("r9") _,
                out("r10") _,
                out("r11") _,
                options(nostack),
            );
        }

        Ok(())
    }

    /// Stub for non-x86_64 targets — compile check only.
    #[cfg(not(target_arch = "x86_64"))]
    pub fn run(
        &mut self,
        _entry_point: u64,
        _until: u64,
        _max_instructions: usize,
    ) -> Result<(), CpuError> {
        Err(CpuError::ExecutionStopped {
            reason: "Native PE execution requires x86_64 target. Build with: cargo build --target x86_64-apple-darwin".to_string(),
        })
    }

    /// Call a PE callback function from Rust (e.g. DllMain, WndProc).
    ///
    /// This is reentrant: saves/restores SavedState and RUST_STACK_PTR so that
    /// the callback can itself call imported functions (which go through the
    /// trampoline back into Rust).
    ///
    /// Arguments follow the Microsoft x64 ABI: RCX, RDX, R8, R9, then stack.
    /// Returns the value from RAX after the callback returns.
    #[cfg(target_arch = "x86_64")]
    pub fn call_pe_callback(&mut self, target: u64, args: &[u64]) -> Result<u64, CpuError> {
        // 1. Save current SavedState
        let saved_copy = SavedState {
            rax: self.saved_state.rax,
            rcx: self.saved_state.rcx,
            rdx: self.saved_state.rdx,
            rbx: self.saved_state.rbx,
            rsp: self.saved_state.rsp,
            rbp: self.saved_state.rbp,
            rsi: self.saved_state.rsi,
            rdi: self.saved_state.rdi,
            r8: self.saved_state.r8,
            r9: self.saved_state.r9,
            r10: self.saved_state.r10,
            r11: self.saved_state.r11,
            r12: self.saved_state.r12,
            r13: self.saved_state.r13,
            r14: self.saved_state.r14,
            r15: self.saved_state.r15,
            rip: self.saved_state.rip,
        };

        // 2. Pack call parameters into a struct on the stack so that inline asm
        //    only needs two register inputs (params_ptr, target).
        #[repr(C)]
        struct CallParams {
            target: u64,
            pe_rsp: u64,
            arg0: u64,
            arg1: u64,
            arg2: u64,
            arg3: u64,
        }

        let params = CallParams {
            target,
            pe_rsp: self.saved_state.rsp,
            arg0: if !args.is_empty() { args[0] } else { 0 },
            arg1: if args.len() > 1 { args[1] } else { 0 },
            arg2: if args.len() > 2 { args[2] } else { 0 },
            arg3: if args.len() > 3 { args[3] } else { 0 },
        };

        let params_ptr = &params as *const CallParams as u64;
        let mut result: u64;

        let rust_stack_global = crate::trampoline::rust_stack_ptr_global_addr();

        unsafe {
            // Save old RUST_STACK_PTR so we can restore it after the callback.
            let old_rust_stack = crate::trampoline::get_rust_stack();

            std::arch::asm!(
                // Save callee-saved registers
                "push rbx",
                "push rbp",
                "push r12",
                "push r13",
                "push r14",
                "push r15",
                // Save Rust RSP in r15 (after pushes!)
                "mov r15, rsp",
                // Update RUST_STACK_PTR to current RSP (after pushes)
                // so nested trampoline calls use stack below our saved regs
                "mov [{rust_stack_global}], rsp",
                // Load params from struct (rdi = params_ptr)
                // struct layout: target(0), pe_rsp(8), arg0(16), arg1(24), arg2(32), arg3(40)
                "mov rax, [rdi + 0]",   // target
                "mov rsp, [rdi + 8]",   // switch to PE stack
                // Allocate shadow space (0x20) FIRST — above return address
                "sub rsp, 0x20",
                // Push return address (simulates `call` instruction)
                "lea r10, [rip + 2f]",
                "push r10",
                // Set up args (Windows x64 ABI: RCX, RDX, R8, R9)
                "mov rcx, [rdi + 16]",  // arg0
                "mov rdx, [rdi + 24]",  // arg1
                "mov r8,  [rdi + 32]",  // arg2
                "mov r9,  [rdi + 40]",  // arg3
                // Jump to target (in rax)
                "jmp rax",
                "2:",
                // PE returned — restore Rust stack
                "mov rsp, r15",
                "pop r15",
                "pop r14",
                "pop r13",
                "pop r12",
                "pop rbp",
                "pop rbx",
                // params_ptr in rdi
                in("rdi") params_ptr,
                rust_stack_global = in(reg) rust_stack_global,
                out("rax") result,
                out("rcx") _,
                out("rdx") _,
                out("rsi") _,
                out("r8") _,
                out("r9") _,
                out("r10") _,
                out("r11") _,
                options(nostack),
            );

            // Restore old RUST_STACK_PTR
            crate::trampoline::set_rust_stack(old_rust_stack);
        }

        // 3. Restore SavedState
        self.saved_state.rax = saved_copy.rax;
        self.saved_state.rcx = saved_copy.rcx;
        self.saved_state.rdx = saved_copy.rdx;
        self.saved_state.rbx = saved_copy.rbx;
        self.saved_state.rsp = saved_copy.rsp;
        self.saved_state.rbp = saved_copy.rbp;
        self.saved_state.rsi = saved_copy.rsi;
        self.saved_state.rdi = saved_copy.rdi;
        self.saved_state.r8 = saved_copy.r8;
        self.saved_state.r9 = saved_copy.r9;
        self.saved_state.r10 = saved_copy.r10;
        self.saved_state.r11 = saved_copy.r11;
        self.saved_state.r12 = saved_copy.r12;
        self.saved_state.r13 = saved_copy.r13;
        self.saved_state.r14 = saved_copy.r14;
        self.saved_state.r15 = saved_copy.r15;
        self.saved_state.rip = saved_copy.rip;

        Ok(result)
    }

    #[cfg(not(target_arch = "x86_64"))]
    pub fn call_pe_callback(&mut self, _target: u64, _args: &[u64]) -> Result<u64, CpuError> {
        Err(CpuError::ExecutionStopped {
            reason: "call_pe_callback requires x86_64 target".to_string(),
        })
    }

    /// Stop execution (called from ExitProcess handler).
    pub fn stop(&mut self) -> Result<(), CpuError> {
        self.stop_requested = true;
        // longjmp back to the setjmp in run()
        unsafe {
            longjmp(self.jmp_buf.as_mut_ptr(), 1);
        }
    }

    /// Whether a stop has been requested.
    pub fn is_stop_requested(&self) -> bool {
        self.stop_requested
    }

    /// Get a pointer to the saved state (for trampoline setup).
    pub fn saved_state_ptr(&mut self) -> *mut SavedState {
        &mut *self.saved_state as *mut SavedState
    }

    // ── String helpers ──────────────────────────────────────────────────

    /// Read a null-terminated UTF-8 string from memory.
    pub fn read_string(&self, address: u64, max_len: usize) -> Result<String, CpuError> {
        let data = self.mem_read(address, max_len)?;
        let end = data.iter().position(|&b| b == 0).unwrap_or(data.len());
        Ok(String::from_utf8_lossy(&data[..end]).into_owned())
    }

    /// Read a null-terminated UTF-16LE string from memory.
    pub fn read_wide_string(&self, address: u64, max_chars: usize) -> Result<String, CpuError> {
        let data = self.mem_read(address, max_chars * 2)?;
        let mut chars = Vec::new();
        for i in (0..data.len()).step_by(2) {
            if i + 1 >= data.len() {
                break;
            }
            let c = u16::from_le_bytes([data[i], data[i + 1]]);
            if c == 0 {
                break;
            }
            chars.push(c);
        }
        Ok(String::from_utf16_lossy(&chars))
    }

    /// Write a null-terminated UTF-16LE string to memory. Returns the
    /// number of bytes written (including the null terminator).
    pub fn write_wide_string(&mut self, address: u64, s: &str) -> Result<usize, CpuError> {
        let encoded: Vec<u16> = s.encode_utf16().collect();
        let mut bytes = Vec::with_capacity((encoded.len() + 1) * 2);
        for c in &encoded {
            bytes.extend_from_slice(&c.to_le_bytes());
        }
        bytes.extend_from_slice(&0u16.to_le_bytes()); // null terminator
        self.mem_write(address, &bytes)?;
        Ok(bytes.len())
    }

    // ── Primitive read/write helpers ────────────────────────────────────

    /// Read a `u8` from memory.
    pub fn read_u8(&self, address: u64) -> Result<u8, CpuError> {
        let data = self.mem_read(address, 1)?;
        Ok(data[0])
    }

    /// Read a `u16` from memory (little-endian).
    pub fn read_u16(&self, address: u64) -> Result<u16, CpuError> {
        let data = self.mem_read(address, 2)?;
        Ok(u16::from_le_bytes(data.try_into().unwrap()))
    }

    /// Read a `u32` from memory (little-endian).
    pub fn read_u32(&self, address: u64) -> Result<u32, CpuError> {
        let data = self.mem_read(address, 4)?;
        Ok(u32::from_le_bytes(data.try_into().unwrap()))
    }

    /// Read a `u64` from memory (little-endian).
    pub fn read_u64(&self, address: u64) -> Result<u64, CpuError> {
        let data = self.mem_read(address, 8)?;
        Ok(u64::from_le_bytes(data.try_into().unwrap()))
    }

    /// Write a `u8` to memory.
    pub fn write_u8(&mut self, address: u64, value: u8) -> Result<(), CpuError> {
        self.mem_write(address, &[value])
    }

    /// Write a `u16` to memory (little-endian).
    pub fn write_u16(&mut self, address: u64, value: u16) -> Result<(), CpuError> {
        self.mem_write(address, &value.to_le_bytes())
    }

    /// Write a `u32` to memory (little-endian).
    pub fn write_u32(&mut self, address: u64, value: u32) -> Result<(), CpuError> {
        self.mem_write(address, &value.to_le_bytes())
    }

    /// Write a `u64` to memory (little-endian).
    pub fn write_u64(&mut self, address: u64, value: u64) -> Result<(), CpuError> {
        self.mem_write(address, &value.to_le_bytes())
    }
}

impl Drop for Emulator {
    fn drop(&mut self) {
        for region in &self.mapped_regions {
            unsafe {
                libc::munmap(region.addr as *mut libc::c_void, region.size);
            }
        }
    }
}
