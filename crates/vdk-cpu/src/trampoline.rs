use crate::emulator::SavedState;
use crate::CpuError;

/// Global pointers used by the shared trampoline (set once before execution).
/// These must remain valid for the lifetime of the emulator.
static mut SAVED_STATE_PTR: *mut SavedState = std::ptr::null_mut();
static mut RUST_STACK_PTR: u64 = 0;
static mut DISPATCH_FN_PTR: u64 = 0;

/// The extern "C" dispatch function signature used by the trampoline.
/// Takes thunk_id as argument, returns nothing (return value is set via SavedState).
pub type DispatchFn = extern "C" fn(thunk_id: u64);

/// Initialize global trampoline state.
///
/// # Safety
/// Must be called before any PE code runs. The saved_state pointer must remain
/// valid for the lifetime of the emulator.
pub unsafe fn init_globals(
    saved_state: *mut SavedState,
    dispatch_fn: DispatchFn,
) {
    unsafe {
        SAVED_STATE_PTR = saved_state;
        DISPATCH_FN_PTR = dispatch_fn as *const () as u64;
    }
}

/// Set the Rust stack pointer (must be called right before `run()`).
///
/// # Safety
/// Must be a valid stack pointer on the Rust/system stack.
pub unsafe fn set_rust_stack(rsp: u64) {
    unsafe {
        RUST_STACK_PTR = rsp;
    }
}

/// Get the current Rust stack pointer value.
///
/// # Safety
/// Must be called while trampoline globals are initialized.
pub unsafe fn get_rust_stack() -> u64 {
    unsafe { RUST_STACK_PTR }
}

/// Get the address of the RUST_STACK_PTR global (for inline asm).
pub fn rust_stack_ptr_global_addr() -> u64 {
    rust_stack_ptr_addr()
}

fn saved_state_ptr_addr() -> u64 {
    &raw const SAVED_STATE_PTR as *const _ as u64
}

fn rust_stack_ptr_addr() -> u64 {
    &raw const RUST_STACK_PTR as *const _ as u64
}

fn dispatch_fn_ptr_addr() -> u64 {
    &raw const DISPATCH_FN_PTR as *const _ as u64
}

/// Generate the shared trampoline code.
/// This is x86_64 machine code that:
/// 1. Saves thunk ID from RAX into R10
/// 2. Loads SavedState pointer
/// 3. Saves all GP registers into SavedState
/// 4. Switches to Rust stack
/// 5. Calls dispatch function with thunk_id in RDI (System V ABI)
/// 6. Reloads SavedState ptr, loads return value from RAX field
/// 7. Restores PE stack from RSP field
/// 8. Returns to PE code
pub fn generate_shared_trampoline() -> Vec<u8> {
    let mut code = Vec::with_capacity(256);

    // At entry: RAX = thunk_id, stack = PE stack (return addr on top)

    // Save thunk ID: mov r10, rax
    code.extend_from_slice(&[0x49, 0x89, 0xC2]); // mov r10, rax

    // Load SavedState ptr into R11: mov r11, imm64
    code.push(0x49); code.push(0xBB); // REX.WB + MOV R11, imm64
    code.extend_from_slice(&saved_state_ptr_addr().to_le_bytes());
    // Dereference: mov r11, [r11]
    code.extend_from_slice(&[0x4D, 0x8B, 0x1B]); // mov r11, [r11]

    // Save registers to SavedState (r11 = ptr)
    // rax (0x00) — save thunk_id (from r10)
    code.extend_from_slice(&[0x4D, 0x89, 0x13]); // mov [r11], r10 (rax slot = thunk_id)
    // rcx (0x08)
    code.extend_from_slice(&[0x49, 0x89, 0x4B, 0x08]); // mov [r11+0x08], rcx
    // rdx (0x10)
    code.extend_from_slice(&[0x49, 0x89, 0x53, 0x10]); // mov [r11+0x10], rdx
    // rbx (0x18)
    code.extend_from_slice(&[0x49, 0x89, 0x5B, 0x18]); // mov [r11+0x18], rbx
    // rsp (0x20) — save PE stack (including return address)
    code.extend_from_slice(&[0x49, 0x89, 0x63, 0x20]); // mov [r11+0x20], rsp
    // rbp (0x28)
    code.extend_from_slice(&[0x49, 0x89, 0x6B, 0x28]); // mov [r11+0x28], rbp
    // rsi (0x30)
    code.extend_from_slice(&[0x49, 0x89, 0x73, 0x30]); // mov [r11+0x30], rsi
    // rdi (0x38)
    code.extend_from_slice(&[0x49, 0x89, 0x7B, 0x38]); // mov [r11+0x38], rdi
    // r8 (0x40)
    code.extend_from_slice(&[0x4D, 0x89, 0x43, 0x40]); // mov [r11+0x40], r8
    // r9 (0x48)
    code.extend_from_slice(&[0x4D, 0x89, 0x4B, 0x48]); // mov [r11+0x48], r9
    // r10 (0x50) — already used for thunk_id, save it
    code.extend_from_slice(&[0x4D, 0x89, 0x53, 0x50]); // mov [r11+0x50], r10
    // r11 (0x58) — can't save r11 itself meaningfully
    // r12 (0x60)
    code.extend_from_slice(&[0x4D, 0x89, 0x63, 0x60]); // mov [r11+0x60], r12
    // r13 (0x68)
    code.extend_from_slice(&[0x4D, 0x89, 0x6B, 0x68]); // mov [r11+0x68], r13
    // r14 (0x70)
    code.extend_from_slice(&[0x4D, 0x89, 0x73, 0x70]); // mov [r11+0x70], r14
    // r15 (0x78)
    code.extend_from_slice(&[0x4D, 0x89, 0x7B, 0x78]); // mov [r11+0x78], r15

    // Switch to Rust stack: load from global
    // mov rax, imm64 (address of RUST_STACK_PTR)
    code.push(0x48); code.push(0xB8);
    code.extend_from_slice(&rust_stack_ptr_addr().to_le_bytes());
    // mov rsp, [rax]
    code.extend_from_slice(&[0x48, 0x8B, 0x20]); // mov rsp, [rax]

    // Align stack to 16 bytes (System V ABI requirement)
    code.extend_from_slice(&[0x48, 0x83, 0xE4, 0xF0]); // and rsp, -16

    // Call dispatch: move thunk_id to RDI (first arg in System V)
    code.extend_from_slice(&[0x4C, 0x89, 0xD7]); // mov rdi, r10

    // Load dispatch function address
    // mov rax, imm64 (address of DISPATCH_FN_PTR)
    code.push(0x48); code.push(0xB8);
    code.extend_from_slice(&dispatch_fn_ptr_addr().to_le_bytes());
    // mov rax, [rax]
    code.extend_from_slice(&[0x48, 0x8B, 0x00]); // mov rax, [rax]
    // call rax
    code.extend_from_slice(&[0xFF, 0xD0]); // call rax

    // After dispatch returns, reload SavedState ptr
    // mov r11, imm64 (address of SAVED_STATE_PTR)
    code.push(0x49); code.push(0xBB);
    code.extend_from_slice(&saved_state_ptr_addr().to_le_bytes());
    // mov r11, [r11]
    code.extend_from_slice(&[0x4D, 0x8B, 0x1B]); // mov r11, [r11]

    // Restore callee-saved registers from SavedState
    // rbx (0x18)
    code.extend_from_slice(&[0x49, 0x8B, 0x5B, 0x18]); // mov rbx, [r11+0x18]
    // rbp (0x28)
    code.extend_from_slice(&[0x49, 0x8B, 0x6B, 0x28]); // mov rbp, [r11+0x28]
    // rsi (0x30)
    code.extend_from_slice(&[0x49, 0x8B, 0x73, 0x30]); // mov rsi, [r11+0x30]
    // rdi (0x38)
    code.extend_from_slice(&[0x49, 0x8B, 0x7B, 0x38]); // mov rdi, [r11+0x38]
    // r12 (0x60)
    code.extend_from_slice(&[0x4D, 0x8B, 0x63, 0x60]); // mov r12, [r11+0x60]
    // r13 (0x68)
    code.extend_from_slice(&[0x4D, 0x8B, 0x6B, 0x68]); // mov r13, [r11+0x68]
    // r14 (0x70)
    code.extend_from_slice(&[0x4D, 0x8B, 0x73, 0x70]); // mov r14, [r11+0x70]
    // r15 (0x78)
    code.extend_from_slice(&[0x4D, 0x8B, 0x7B, 0x78]); // mov r15, [r11+0x78]

    // Load return value: mov rax, [r11+0x00]
    code.extend_from_slice(&[0x49, 0x8B, 0x03]); // mov rax, [r11]

    // Restore PE stack: mov rsp, [r11+0x20]
    code.extend_from_slice(&[0x49, 0x8B, 0x63, 0x20]); // mov rsp, [r11+0x20]

    // ret (back to PE code)
    code.push(0xC3);

    code
}

/// Write the shared trampoline into the thunk page at the given address.
pub fn write_shared_trampoline(
    emu: &mut crate::Emulator,
    trampoline_addr: u64,
) -> Result<usize, CpuError> {
    let code = generate_shared_trampoline();
    let len = code.len();
    emu.mem_write(trampoline_addr, &code)?;
    Ok(len)
}

/// Syscall dispatch function pointer.
/// This is separate from the thunk dispatch — it handles NT syscalls.
static mut SYSCALL_DISPATCH_FN_PTR: u64 = 0;

/// Initialize the syscall dispatch function.
///
/// # Safety
/// Must be called before any PE code runs.
pub unsafe fn init_syscall_dispatch(dispatch_fn: DispatchFn) {
    unsafe {
        SYSCALL_DISPATCH_FN_PTR = dispatch_fn as *const () as u64;
    }
}

fn syscall_dispatch_fn_ptr_addr() -> u64 {
    &raw const SYSCALL_DISPATCH_FN_PTR as *const _ as u64
}

/// Generate the syscall trampoline code.
///
/// At entry: EAX = syscall number, stack = PE stack (return addr on top,
/// placed there by the `call` from the rewritten stub).
///
/// The trampoline:
/// 1. Saves all GP registers into SavedState
/// 2. Switches to Rust stack
/// 3. Calls syscall dispatch with syscall_number in RDI
/// 4. Restores PE stack and RAX (return value)
/// 5. Returns to caller
///
/// Note: The rewritten syscall stubs use `jmp` so the return address
/// is already on the stack from the original caller of the Nt* function.
pub fn generate_syscall_trampoline() -> Vec<u8> {
    let mut code = Vec::with_capacity(256);

    // At entry: EAX = syscall number, RSP = PE stack with return addr on top

    // Save syscall number: mov r10, rax
    code.extend_from_slice(&[0x49, 0x89, 0xC2]); // mov r10, rax

    // Load SavedState ptr into R11: mov r11, imm64
    code.push(0x49); code.push(0xBB); // REX.WB + MOV R11, imm64
    code.extend_from_slice(&saved_state_ptr_addr().to_le_bytes());
    // Dereference: mov r11, [r11]
    code.extend_from_slice(&[0x4D, 0x8B, 0x1B]); // mov r11, [r11]

    // Save registers to SavedState
    // rax (0x00) — save syscall number
    code.extend_from_slice(&[0x4D, 0x89, 0x13]); // mov [r11], r10
    // rcx (0x08)
    code.extend_from_slice(&[0x49, 0x89, 0x4B, 0x08]);
    // rdx (0x10)
    code.extend_from_slice(&[0x49, 0x89, 0x53, 0x10]);
    // rbx (0x18)
    code.extend_from_slice(&[0x49, 0x89, 0x5B, 0x18]);
    // rsp (0x20)
    code.extend_from_slice(&[0x49, 0x89, 0x63, 0x20]);
    // rbp (0x28)
    code.extend_from_slice(&[0x49, 0x89, 0x6B, 0x28]);
    // rsi (0x30)
    code.extend_from_slice(&[0x49, 0x89, 0x73, 0x30]);
    // rdi (0x38)
    code.extend_from_slice(&[0x49, 0x89, 0x7B, 0x38]);
    // r8 (0x40)
    code.extend_from_slice(&[0x4D, 0x89, 0x43, 0x40]);
    // r9 (0x48)
    code.extend_from_slice(&[0x4D, 0x89, 0x4B, 0x48]);
    // r10 (0x50)
    code.extend_from_slice(&[0x4D, 0x89, 0x53, 0x50]);
    // r12 (0x60)
    code.extend_from_slice(&[0x4D, 0x89, 0x63, 0x60]);
    // r13 (0x68)
    code.extend_from_slice(&[0x4D, 0x89, 0x6B, 0x68]);
    // r14 (0x70)
    code.extend_from_slice(&[0x4D, 0x89, 0x73, 0x70]);
    // r15 (0x78)
    code.extend_from_slice(&[0x4D, 0x89, 0x7B, 0x78]);

    // Switch to Rust stack
    code.push(0x48); code.push(0xB8);
    code.extend_from_slice(&rust_stack_ptr_addr().to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8B, 0x20]); // mov rsp, [rax]

    // Align stack to 16 bytes
    code.extend_from_slice(&[0x48, 0x83, 0xE4, 0xF0]); // and rsp, -16

    // Call syscall dispatch: move syscall_number to RDI (System V first arg)
    code.extend_from_slice(&[0x4C, 0x89, 0xD7]); // mov rdi, r10

    // Load syscall dispatch function address
    code.push(0x48); code.push(0xB8);
    code.extend_from_slice(&syscall_dispatch_fn_ptr_addr().to_le_bytes());
    code.extend_from_slice(&[0x48, 0x8B, 0x00]); // mov rax, [rax]
    code.extend_from_slice(&[0xFF, 0xD0]); // call rax

    // Reload SavedState ptr
    code.push(0x49); code.push(0xBB);
    code.extend_from_slice(&saved_state_ptr_addr().to_le_bytes());
    code.extend_from_slice(&[0x4D, 0x8B, 0x1B]); // mov r11, [r11]

    // Restore callee-saved registers from SavedState
    // rbx (0x18)
    code.extend_from_slice(&[0x49, 0x8B, 0x5B, 0x18]); // mov rbx, [r11+0x18]
    // rbp (0x28)
    code.extend_from_slice(&[0x49, 0x8B, 0x6B, 0x28]); // mov rbp, [r11+0x28]
    // rsi (0x30)
    code.extend_from_slice(&[0x49, 0x8B, 0x73, 0x30]); // mov rsi, [r11+0x30]
    // rdi (0x38)
    code.extend_from_slice(&[0x49, 0x8B, 0x7B, 0x38]); // mov rdi, [r11+0x38]
    // r12 (0x60)
    code.extend_from_slice(&[0x4D, 0x8B, 0x63, 0x60]); // mov r12, [r11+0x60]
    // r13 (0x68)
    code.extend_from_slice(&[0x4D, 0x8B, 0x6B, 0x68]); // mov r13, [r11+0x68]
    // r14 (0x70)
    code.extend_from_slice(&[0x4D, 0x8B, 0x73, 0x70]); // mov r14, [r11+0x70]
    // r15 (0x78)
    code.extend_from_slice(&[0x4D, 0x8B, 0x7B, 0x78]); // mov r15, [r11+0x78]

    // Load return value: mov rax, [r11+0x00]
    code.extend_from_slice(&[0x49, 0x8B, 0x03]); // mov rax, [r11]

    // Restore PE stack: mov rsp, [r11+0x20]
    code.extend_from_slice(&[0x49, 0x8B, 0x63, 0x20]); // mov rsp, [r11+0x20]

    // ret (back to Nt* caller)
    code.push(0xC3);

    code
}

/// Write the syscall trampoline into memory at the given address.
/// Returns the size of the written trampoline code.
pub fn write_syscall_trampoline(
    emu: &mut crate::Emulator,
    trampoline_addr: u64,
) -> Result<usize, CpuError> {
    let code = generate_syscall_trampoline();
    let len = code.len();
    emu.mem_write(trampoline_addr, &code)?;
    log::info!(
        "Syscall trampoline: {} bytes at {:#x}",
        len,
        trampoline_addr
    );
    Ok(len)
}
