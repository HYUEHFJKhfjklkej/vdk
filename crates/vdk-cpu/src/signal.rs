use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static HANDLER_INSTALLED: AtomicBool = AtomicBool::new(false);
static PE_IMAGE_BASE: AtomicU64 = AtomicU64::new(0);
static PE_IMAGE_END: AtomicU64 = AtomicU64::new(0);

/// Register the PE image range so the signal handler can detect
/// crashes at the image boundary (e.g., CRT cleanup jumping past the image).
/// In that case, the handler exits gracefully instead of aborting.
pub fn set_pe_image_range(base: u64, size: u64) {
    PE_IMAGE_BASE.store(base, Ordering::SeqCst);
    PE_IMAGE_END.store(base + size, Ordering::SeqCst);
}

/// Install signal handlers for SIGSEGV, SIGBUS, SIGFPE.
/// These print diagnostic info and abort.
pub fn install_signal_handlers() {
    if HANDLER_INSTALLED.swap(true, Ordering::SeqCst) {
        return; // Already installed
    }

    unsafe {
        let mut sa: libc::sigaction = std::mem::zeroed();
        sa.sa_sigaction = signal_handler as *const () as usize;
        sa.sa_flags = libc::SA_SIGINFO;
        libc::sigemptyset(&mut sa.sa_mask);

        libc::sigaction(libc::SIGSEGV, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGBUS, &sa, std::ptr::null_mut());
        libc::sigaction(libc::SIGFPE, &sa, std::ptr::null_mut());
    }
}

extern "C" fn signal_handler(
    sig: libc::c_int,
    info: *mut libc::siginfo_t,
    ctx: *mut libc::c_void,
) {
    let sig_name = match sig {
        libc::SIGSEGV => "SIGSEGV",
        libc::SIGBUS => "SIGBUS",
        libc::SIGFPE => "SIGFPE",
        _ => "UNKNOWN",
    };

    let fault_addr = unsafe {
        if !info.is_null() {
            (*info).si_addr as u64
        } else {
            0
        }
    };

    eprintln!(
        "\n[VDK] Fatal signal: {} at address {:#x}",
        sig_name, fault_addr
    );

    // Extract instruction pointer from context
    #[cfg(target_os = "macos")]
    {
        if !ctx.is_null() {
            unsafe {
                let uctx = ctx as *const libc::ucontext_t;
                let mctx = (*uctx).uc_mcontext;
                if !mctx.is_null() {
                    #[cfg(target_arch = "x86_64")]
                    {
                        // On macOS x86_64: __darwin_mcontext64.__ss.__rip
                        let ss = &(*mctx).__ss;

                        // Check if this crash is at the PE image boundary
                        // (CRT cleanup accessing past the image). Exit gracefully.
                        let pe_end = PE_IMAGE_END.load(Ordering::SeqCst);
                        if pe_end != 0 {
                            let rip = ss.__rip;
                            // Crash at or just past image end — likely CRT cleanup
                            let at_image_boundary = (rip >= pe_end && rip < pe_end + 0x1000)
                                || (fault_addr >= pe_end && fault_addr < pe_end + 0x1000);
                            if at_image_boundary {
                                eprintln!("[VDK] PE cleanup crash at boundary {:#x} (image ends at {:#x}), exiting gracefully.", fault_addr, pe_end);
                                std::process::exit(0);
                            }
                        }

                        eprintln!("[VDK] RIP={:#x}  RSP={:#x}  RBP={:#x}", ss.__rip, ss.__rsp, ss.__rbp);
                        eprintln!("[VDK] RAX={:#x}  RCX={:#x}  RDX={:#x}", ss.__rax, ss.__rcx, ss.__rdx);
                        eprintln!("[VDK] R8={:#x}   R9={:#x}   R10={:#x}", ss.__r8, ss.__r9, ss.__r10);
                        eprintln!("[VDK] R11={:#x}  R12={:#x}  R13={:#x}", ss.__r11, ss.__r12, ss.__r13);
                        eprintln!("[VDK] R14={:#x}  R15={:#x}  RDI={:#x}", ss.__r14, ss.__r15, ss.__rdi);
                        eprintln!("[VDK] RSI={:#x}  RBX={:#x}", ss.__rsi, ss.__rbx);

                        // Dump stack (return addresses)
                        let rsp = ss.__rsp;
                        eprintln!("[VDK] Stack dump (return addresses):");
                        for i in 0..16u64 {
                            let addr = rsp + i * 8;
                            let val = *(addr as *const u64);
                            // Only print values that look like PE code addresses (0x490xxxxxx)
                            if (val >> 28) == 0x49 || (val >> 28) == 0x20 || (val >> 32) == 0x4a {
                                eprintln!("[VDK]   RSP+{:#x}: {:#x}", i * 8, val);
                            }
                        }

                        // Dump memory at RCX if accessible and aligned
                        if ss.__rcx >= 0x3_0000_0000 && ss.__rcx < 0x4_0000_0000
                            && (ss.__rcx & 7) == 0
                        {
                            eprintln!("[VDK] Memory at RCX ({:#x}):", ss.__rcx);
                            let p = ss.__rcx as *const u64;
                            for i in -2..8isize {
                                let val = *p.offset(i);
                                eprintln!("[VDK]   {:+#x}: {:#x}", i * 8, val);
                            }
                        }

                        // Dump R14 (array metadata) if aligned
                        if ss.__r14 >= 0x3_0000_0000 && ss.__r14 < 0x4_0000_0000
                            && (ss.__r14 & 7) == 0
                        {
                            eprintln!("[VDK] R14 ({:#x}) array metadata:", ss.__r14);
                            let r14p = ss.__r14 as *const u64;
                            for i in 0..4isize {
                                let val = *r14p.offset(i);
                                eprintln!("[VDK]   +{:#x}: {:#x}", i * 8, val);
                            }
                        }
                    }
                }
            }
        }
    }

    eprintln!("[VDK] This likely means the PE code accessed unmapped memory.");
    std::process::abort();
}
