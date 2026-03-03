use std::path::PathBuf;

use anyhow::{Context, Result};
use clap::Parser;

/// VDK — Virtual Development Kit
///
/// Load and run Windows PE executables (EXE/DLL) in an emulated environment.
#[derive(Parser)]
#[command(name = "vdk", version, about)]
struct Cli {
    /// Path to the PE file to load.
    pe_file: PathBuf,

    /// Show PE file information without running.
    #[arg(long)]
    info: bool,

    /// Trace API calls.
    #[arg(long)]
    trace_api: bool,

    /// Path to the sysroot directory (default: ./sysroot).
    #[arg(long, default_value = "sysroot")]
    sysroot: PathBuf,

    /// Path to the registry JSON file (default: ./registry/default.json).
    #[arg(long, default_value = "registry/default.json")]
    registry: PathBuf,

    /// Disable loading real DLLs from sysroot (use thunks only).
    #[arg(long)]
    no_dll: bool,

    /// Extra arguments to pass to the PE executable.
    #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
    pe_args: Vec<String>,
}

fn main() -> Result<()> {
    env_logger::init();
    let cli = Cli::parse();

    let pe_data = std::fs::read(&cli.pe_file)
        .with_context(|| format!("Failed to read PE file: {}", cli.pe_file.display()))?;

    let pe = vdk_pe::PeFile::parse(&pe_data)
        .with_context(|| format!("Failed to parse PE file: {}", cli.pe_file.display()))?;

    if cli.info {
        print_pe_info(&pe);
        return Ok(());
    }

    run_pe(&cli, &pe)?;

    Ok(())
}

fn print_pe_info(pe: &vdk_pe::PeFile) {
    println!("=== PE File Info ===");
    println!(
        "  Format:       {}",
        if pe.is_64bit() { "PE32+ (64-bit)" } else { "PE32 (32-bit)" }
    );
    println!(
        "  Type:         {}",
        if pe.is_dll() { "DLL" } else { "EXE" }
    );
    println!("  Image Base:   {:#x}", pe.optional_header.image_base);
    println!("  Entry Point:  {:#x}", pe.entry_point());
    println!(
        "  Size of Image: {:#x}",
        pe.optional_header.size_of_image
    );
    println!("  Sections:     {}", pe.sections.len());

    for section in &pe.sections {
        println!(
            "    {:<8} VA={:#010x}  VSize={:#08x}  RawSize={:#08x}  Flags={:#010x}",
            section.name,
            section.virtual_address,
            section.virtual_size,
            section.size_of_raw_data,
            section.characteristics,
        );
    }

    if let Some(ref imports) = pe.imports {
        println!("  Imports:");
        for entry in &imports.entries {
            println!("    {}:", entry.dll_name);
            for func in &entry.functions {
                match &func.name {
                    vdk_pe::ImportName::Name(name) => {
                        println!("      {}", name);
                    }
                    vdk_pe::ImportName::Ordinal(ord) => {
                        println!("      Ordinal({})", ord);
                    }
                }
            }
        }
    }

    if let Some(ref exports) = pe.exports {
        println!("  Exports ({}):", exports.name);
        for export in &exports.functions {
            let name = export.name.as_deref().unwrap_or("<unnamed>");
            println!(
                "    [{}] {} @ RVA {:#x}",
                export.ordinal, name, export.rva
            );
        }
    }

    if !pe.relocations.is_empty() {
        let total_entries: usize = pe.relocations.iter().map(|b| b.entries.len()).sum();
        println!(
            "  Relocations:  {} blocks, {} entries",
            pe.relocations.len(),
            total_entries
        );
    }
}

/// Global emulator and state pointers for the dispatch callback.
/// These are set once before PE execution and remain valid for its lifetime.
static mut GLOBAL_EMU: *mut vdk_cpu::Emulator = std::ptr::null_mut();
static mut GLOBAL_STATE: *mut vdk_win::WinState = std::ptr::null_mut();

/// The dispatch function called from the thunk trampoline.
/// This is extern "C" because it's called from raw x86_64 machine code.
extern "C" fn trampoline_dispatch(thunk_id: u64) {
    let (emu, state) = unsafe {
        (&mut *GLOBAL_EMU, &mut *GLOBAL_STATE)
    };

    // Store the thunk ID in RAX (dispatch reads it from there)
    emu.saved_state.rax = thunk_id;

    if let Err(e) = vdk_win::dispatch_api(emu, state) {
        log::error!("API dispatch error: {}", e);
        // Set return value to 0 on error
        emu.saved_state.rax = 0;
    }
}

/// The dispatch function called from the syscall trampoline.
/// The syscall number is passed in RDI (System V ABI first arg).
extern "C" fn syscall_dispatch(syscall_number: u64) {
    let (emu, state) = unsafe {
        (&mut *GLOBAL_EMU, &mut *GLOBAL_STATE)
    };

    // The syscall trampoline already saved the syscall number into SavedState.rax
    // and the args into the appropriate registers. We just need to dispatch.
    // Ensure RAX has the syscall number for dispatch_syscall.
    emu.saved_state.rax = syscall_number;

    if let Err(e) = vdk_win::dispatch_syscall(emu, state) {
        log::error!("Syscall dispatch error for #{:#x}: {}", syscall_number, e);
        emu.saved_state.rax = 0xC000_0001; // STATUS_UNSUCCESSFUL
    }
}

fn run_pe(cli: &Cli, pe: &vdk_pe::PeFile) -> Result<()> {
    // Install signal handlers
    vdk_cpu::signal::install_signal_handlers();

    // Set up filesystem
    let sysroot = cli.sysroot.canonicalize().unwrap_or_else(|_| cli.sysroot.clone());
    let mut fs = vdk_fs::VirtualFs::new(sysroot.clone());

    // Mount the PE's parent directory as D:\ so the exe can find its resources
    let pe_dir = cli.pe_file.parent()
        .and_then(|p| p.canonicalize().ok())
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_default());
    fs.drives_mut().mount('D', pe_dir);

    // Set up registry
    let registry = if cli.registry.exists() {
        vdk_registry::Registry::load_from_file(&cli.registry)
            .unwrap_or_else(|_| vdk_registry::Registry::new())
    } else {
        vdk_registry::Registry::new()
    };

    // Set up Windows state
    let mut state = vdk_win::WinState::new(fs, registry);
    state.trace_api = cli.trace_api;

    // Set the exe path to D:\<filename> so GetModuleFileNameW returns the correct path
    let exe_name = cli.pe_file.file_name()
        .unwrap_or_default()
        .to_string_lossy();
    state.exe_path = format!("D:\\{}", exe_name);

    // Set command line for the PE
    if !cli.pe_args.is_empty() {
        let mut parts = vec![format!("D:\\{}", exe_name)];
        parts.extend(cli.pe_args.iter().cloned());
        state.pe_command_line = Some(parts.join(" "));
    }

    // Create emulator
    let mut emu = vdk_cpu::Emulator::new()
        .context("Failed to create CPU emulator")?;

    // Set up stack
    emu.setup_stack()
        .context("Failed to set up stack")?;

    // Set up thunk page (RW initially so we can write trampolines)
    emu.setup_thunk_page()
        .context("Failed to set up thunk page")?;

    // Write shared trampoline at the start of the thunk page
    unsafe {
        // Set global pointers for dispatch
        GLOBAL_EMU = &mut emu as *mut _;
        GLOBAL_STATE = &mut state as *mut _;

        // Initialize trampoline globals
        vdk_cpu::trampoline::init_globals(
            emu.saved_state_ptr(),
            trampoline_dispatch,
        );

        // Initialize syscall dispatch
        vdk_cpu::trampoline::init_syscall_dispatch(syscall_dispatch);
    }

    let trampoline_size = vdk_cpu::trampoline::write_shared_trampoline(
        &mut emu,
        vdk_cpu::THUNK_PAGE_BASE,
    ).context("Failed to write shared trampoline")?;

    log::info!("Shared trampoline: {} bytes at {:#x}", trampoline_size, vdk_cpu::THUNK_PAGE_BASE);

    // Write syscall trampoline after the shared trampoline (still within TRAMPOLINE_RESERVE)
    let syscall_trampoline_addr = vdk_cpu::THUNK_PAGE_BASE + trampoline_size as u64;
    let syscall_trampoline_size = vdk_cpu::trampoline::write_syscall_trampoline(
        &mut emu,
        syscall_trampoline_addr,
    ).context("Failed to write syscall trampoline")?;

    log::info!(
        "Syscall trampoline: {} bytes at {:#x}",
        syscall_trampoline_size,
        syscall_trampoline_addr
    );

    // --- DLL loading from sysroot ---
    let mut dll_loader = vdk_loader::DllLoader::new(&sysroot);
    let has_sysroot_dlls = !cli.no_dll && dll_loader.dll_exists("ntdll.dll");

    if has_sysroot_dlls {
        log::info!("Loading system DLLs from sysroot: {}", sysroot.display());

        // Preload system DLLs
        dll_loader
            .preload_system_dlls(&mut emu, &mut state.address_space)
            .context("Failed to preload system DLLs")?;

        // Register loaded DLLs as modules in WinState
        for (name, dll) in &dll_loader.loaded_dlls {
            state.register_module(name, dll.base_address);
            // Also register without .dll extension
            if let Some(stem) = name.strip_suffix(".dll") {
                state.register_module(stem, dll.base_address);
            }
        }

        // Rewrite syscall stubs in ntdll.dll and win32u.dll
        for name in &["ntdll.dll", "win32u.dll"] {
            if let Some(dll) = dll_loader.loaded_dlls.get(*name) {
                let count = vdk_cpu::syscall_rewrite::rewrite_syscalls(
                    &dll.sections,
                    syscall_trampoline_addr,
                ).context(format!("Failed to rewrite syscalls in {}", name))?;
                if count > 0 {
                    log::info!("Rewrote {} syscall stubs in {}", count, name);
                }
            }
        }

        // Rewrite GS accesses in all loaded DLLs
        for (name, dll) in &dll_loader.loaded_dlls {
            let gs_count = vdk_cpu::gs_rewrite::rewrite_gs_accesses(
                dll.base_address,
                &dll.sections,
                vdk_env::TEB_BASE,
            ).unwrap_or(0);
            if gs_count > 0 {
                log::info!("Rewrote {} GS accesses in {}", gs_count, name);
            }
        }

        // Apply section permissions for all loaded DLLs
        // (must be done after all writes: relocations, import patching, GS rewriting, syscall rewriting)
        for (_name, dll) in &dll_loader.loaded_dlls {
            for &(va, size, is_exec) in &dll.sections {
                if size == 0 {
                    continue;
                }
                let perms = if is_exec {
                    vdk_cpu::Prot::READ | vdk_cpu::Prot::EXEC
                } else {
                    vdk_cpu::Prot::READ | vdk_cpu::Prot::WRITE
                };
                let _ = emu.mem_protect(va, size, perms);
            }
        }

        // Initialize graphics subsystem if user32 or gdi32 are loaded
        if dll_loader.loaded_dlls.contains_key("user32.dll")
            || dll_loader.loaded_dlls.contains_key("gdi32.dll")
        {
            state.init_graphics();
        }
    }

    // Load main PE — imports are resolved through loaded DLLs when available
    let pe_name = cli.pe_file.file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();

    let loaded = if has_sysroot_dlls {
        // Use the DLL-aware import resolver
        // Check if the preferred base is within ±2GB of TEB for GS-relative rewriting
        let preferred_base = pe.optional_header.image_base;
        let teb = vdk_env::TEB_BASE;
        let distance = if preferred_base > teb {
            preferred_base - teb
        } else {
            teb - preferred_base
        };
        let base = if distance > 0x7000_0000 {
            // Too far from TEB for RIP-relative GS rewrites — relocate PE
            let relocated_base = 0x4_9000_0000u64;
            log::info!(
                "PE preferred base {:#x} is {:.1}GB from TEB — relocating to {:#x}",
                preferred_base,
                distance as f64 / (1024.0 * 1024.0 * 1024.0),
                relocated_base,
            );
            relocated_base
        } else {
            preferred_base
        };
        log::info!("Loading PE '{}' at base {:#x}", pe_name, base);

        let actual_base = vdk_loader::mapper::map_pe(
            &mut emu,
            &mut state.address_space,
            pe,
            base,
        ).context("Failed to map PE")?;

        let reloc_count = vdk_loader::relocator::apply_relocations(&mut emu, pe, actual_base)?;
        if reloc_count > 0 {
            log::info!("  Applied {} relocations", reloc_count);
        }

        // Resolve the main EXE's imports using thunks (Rust dispatch), NOT real DLL exports.
        // DLLs aren't initialized (no DllMain) so calling their code directly would crash.
        // Inter-DLL imports are already resolved during dll_loader.preload_system_dlls().
        let import_count = vdk_loader::import_resolver::resolve_imports_with_dlls(
            &mut emu,
            pe,
            actual_base,
            None, // Use thunks for all imports
        ).context("Failed to resolve imports")?;
        log::info!("  Resolved {} imports (DLL-aware)", import_count);

        let entry_point = if pe.optional_header.address_of_entry_point != 0 {
            actual_base + pe.optional_header.address_of_entry_point as u64
        } else {
            0
        };

        vdk_loader::LoadedPe {
            base_address: actual_base,
            entry_point,
            size_of_image: pe.optional_header.size_of_image,
            is_dll: pe.is_dll(),
            name: pe_name.clone(),
        }
    } else {
        // Original path: thunks only
        vdk_loader::load_pe(
            &mut emu,
            &mut state.address_space,
            pe,
            &pe_name,
            None,
        ).context("Failed to load PE")?
    };

    // Register the main module
    state.register_module(&pe_name, loaded.base_address);
    state.register_module("main.exe", loaded.base_address);

    // Register PE-imported DLL names as fake modules so GetModuleHandle works
    if let Some(imports) = &pe.imports {
        let mut fake_idx = 0u64;
        for entry in &imports.entries {
            let dll_lower = entry.dll_name.to_lowercase();
            if state.get_module_base(&dll_lower).is_none() {
                let fake_base = 0x6_0000_0000u64 + fake_idx * 0x10000;
                state.register_module(&entry.dll_name, fake_base);
                if let Some(stem) = dll_lower.strip_suffix(".dll") {
                    state.register_module(stem, fake_base);
                }
                fake_idx += 1;
            }
        }
    }

    // Set PE image base and .pdata info for SEH exception handling
    state.pe_image_base = loaded.base_address;
    state.pe_image_size = pe.optional_header.size_of_image as u64;
    state.pe_entry_point = loaded.base_address + pe.optional_header.address_of_entry_point as u64;
    // Register PE image range with signal handler for graceful cleanup crash detection
    vdk_cpu::signal::set_pe_image_range(loaded.base_address, pe.optional_header.size_of_image as u64);
    for section in &pe.sections {
        let name = section.name.trim_end_matches('\0');
        if name == ".pdata" {
            state.pdata_va = loaded.base_address + section.virtual_address as u64;
            state.pdata_size = section.virtual_size;
            log::info!("SEH: .pdata at {:#x}, {} entries", state.pdata_va, section.virtual_size / 12);
        }
        if name == ".rsrc" {
            state.rsrc_va = loaded.base_address + section.virtual_address as u64;
            state.rsrc_size = section.virtual_size;
            log::info!("Resources: .rsrc at {:#x}, size {:#x}", state.rsrc_va, state.rsrc_size);
        }
    }

    // Pre-map heap: 256MB lazy-allocated (macOS demand-pages, so no physical memory until touched)
    // Must happen BEFORE patch_crt_imports which allocates CRT data on the heap.
    {
        let heap_base = state.process_heap;
        let heap_size: usize = 256 * 1024 * 1024; // 256MB
        emu.mem_map(heap_base, heap_size, vdk_cpu::Prot::READ | vdk_cpu::Prot::WRITE)?;
        state.heap_mapped_end = heap_base + heap_size as u64;
        log::info!("Pre-mapped heap: {:#x}..{:#x} (256MB)", heap_base, heap_base + heap_size as u64);
    }

    // Patch CRT imports: native _initterm code + data import variables
    patch_crt_imports(&mut emu, &mut state, pe, loaded.base_address)?;

    // Set up PEB/TEB
    setup_env(&mut emu, loaded.base_address)?;

    // Initialize TLS (Thread Local Storage) from PE's TLS directory
    initialize_tls(&mut emu, pe, loaded.base_address)?;

    // Rewrite GS-segment accesses in the main executable
    let sections: Vec<(u64, usize, bool)> = pe.sections.iter().map(|s| {
        let va = loaded.base_address + s.virtual_address as u64;
        let size = s.virtual_size as usize;
        let is_exec = s.characteristics & 0x2000_0000 != 0;
        (va, size, is_exec)
    }).collect();

    vdk_cpu::gs_rewrite::rewrite_gs_accesses(
        loaded.base_address,
        &sections,
        vdk_env::TEB_BASE,
    ).context("Failed to rewrite GS accesses")?;

    // Patch __security_cookie check: find `int 0x29` (__fastfail) instructions
    // in the PE and replace them with `ret; nop` to bypass GS cookie failures.
    // This is needed because our single-threaded emulation can't fully support
    // Windows structured exception handling.
    patch_security_checks(&mut emu, pe, loaded.base_address);
    patch_fstring_release(&mut emu, pe, loaded.base_address);

    // Apply section permissions now that all writes are done
    vdk_loader::mapper::protect_pe_sections(&mut emu, pe, loaded.base_address);

    // Finalize thunk page (RW → RX)
    emu.finalize_thunk_page()
        .context("Failed to finalize thunk page")?;

    // Update the global emu pointer (it may have moved if Box reallocated)
    unsafe {
        GLOBAL_EMU = &mut emu as *mut _;
        GLOBAL_STATE = &mut state as *mut _;
    }

    // Set the Rust stack pointer for the trampoline
    #[cfg(target_arch = "x86_64")]
    unsafe {
        let rust_rsp: u64;
        std::arch::asm!("mov {}, rsp", out(reg) rust_rsp);
        vdk_cpu::trampoline::set_rust_stack(rust_rsp);
    }

    // DllMain for sysroot system DLLs is skipped — they require full ntdll
    // process initialization (LdrpInitializeProcess) which we don't implement.
    // These DLLs are loaded for their exports only (inter-DLL import resolution).
    // Only non-system DLLs loaded later (e.g., application DLLs) would get DllMain calls.
    if has_sysroot_dlls {
        // System DLLs that must NOT have DllMain called (crash without full init)
        let skip_dllmain: &[&str] = &[
            // All sysroot DLLs need to skip DllMain — they require full
            // ntdll LdrpInitializeProcess which we don't implement.
            "ntdll.dll", "kernel32.dll", "kernelbase.dll",
            "user32.dll", "gdi32.dll", "gdi32full.dll", "win32u.dll",
            "msvcrt.dll", "ucrtbase.dll", "msvcp_win.dll", "vcruntime140.dll",
            "advapi32.dll", "sechost.dll", "rpcrt4.dll",
            "imm32.dll", "bcrypt.dll", "crypt32.dll", "bcryptprimitives.dll",
            "version.dll", "shlwapi.dll", "psapi.dll", "dbghelp.dll",
            "cabinet.dll", "wtsapi32.dll", "cfgmgr32.dll",
            "combase.dll", "ole32.dll", "oleaut32.dll",
            "shell32.dll", "comctl32.dll", "comdlg32.dll", "uxtheme.dll",
            "ws2_32.dll", "winhttp.dll",
        ];
        for dll_name in dll_loader.load_order.iter() {
            if let Some(dll) = dll_loader.loaded_dlls.get(dll_name) {
                if dll.entry_point != 0 {
                    if skip_dllmain.iter().any(|s| s.eq_ignore_ascii_case(dll_name)) {
                        log::debug!("Skipping DllMain for {} (system DLL)", dll_name);
                    } else {
                        log::info!("Calling DllMain for {} at {:#x}", dll_name, dll.entry_point);
                        match emu.call_pe_callback(dll.entry_point, &[dll.base_address, 1, 0]) {
                            Ok(r) => log::info!("  DllMain returned {}", r),
                            Err(e) => log::warn!("  DllMain failed for {}: {}", dll_name, e),
                        }
                    }
                }
            }
        }
    }

    // Run the PE entry point
    log::info!("Starting PE execution at {:#x}", loaded.entry_point);
    emu.run(loaded.entry_point, 0, 0)
        .context("PE execution failed")?;

    // Report exit
    match state.exit_code {
        Some(code) => {
            println!("Process exited with code {}", code);
            std::process::exit(code as i32);
        }
        None => {
            println!("Emulation completed");
        }
    }

    Ok(())
}

/// Initialize Thread Local Storage (TLS) from the PE's TLS directory.
/// This copies the TLS template data and sets `_tls_index` to 0.
fn initialize_tls(
    emu: &mut vdk_cpu::Emulator,
    pe: &vdk_pe::PeFile,
    base_address: u64,
) -> Result<()> {
    use vdk_pe::IMAGE_DIRECTORY_ENTRY_TLS;

    if pe.optional_header.data_directories.len() <= IMAGE_DIRECTORY_ENTRY_TLS {
        return Ok(());
    }
    let dir = &pe.optional_header.data_directories[IMAGE_DIRECTORY_ENTRY_TLS];
    if dir.virtual_address == 0 || dir.size == 0 {
        return Ok(());
    }

    let tls_dir_va = base_address + dir.virtual_address as u64;

    // Read the IMAGE_TLS_DIRECTORY64 structure (40 bytes)
    let tls_bytes = emu.mem_read(tls_dir_va, 40)
        .context("Failed to read TLS directory")?;

    let start_raw_data = u64::from_le_bytes(tls_bytes[0..8].try_into().unwrap());
    let end_raw_data = u64::from_le_bytes(tls_bytes[8..16].try_into().unwrap());
    let addr_of_index = u64::from_le_bytes(tls_bytes[16..24].try_into().unwrap());
    let _addr_of_callbacks = u64::from_le_bytes(tls_bytes[24..32].try_into().unwrap());

    let tls_data_size = end_raw_data.saturating_sub(start_raw_data);

    log::info!(
        "TLS: template {:#x}..{:#x} ({} bytes), _tls_index at {:#x}",
        start_raw_data, end_raw_data, tls_data_size, addr_of_index
    );

    // The TLS directory addresses have already been relocated by the PE loader,
    // so they are absolute runtime addresses.
    let actual_start = start_raw_data;
    let actual_index = addr_of_index;

    // Copy TLS template data to the TLS data area (TEB + 0xA00)
    let tls_data_addr = vdk_env::TEB_BASE + 0x0A00;
    if tls_data_size > 0 && tls_data_size <= 0x1000 {
        let template = emu.mem_read(actual_start, tls_data_size as usize)
            .context("Failed to read TLS template data")?;
        emu.mem_write(tls_data_addr, &template)
            .context("Failed to write TLS data to TEB")?;
        log::info!(
            "TLS: copied {} bytes from {:#x} to {:#x}",
            tls_data_size, actual_start, tls_data_addr
        );
    }

    // Write _tls_index = 0 (main executable always gets index 0)
    emu.mem_write(actual_index, &0u32.to_le_bytes())
        .context("Failed to write _tls_index")?;

    Ok(())
}

/// Set up PEB/TEB structures in emulated memory.
fn setup_env(emu: &mut vdk_cpu::Emulator, image_base: u64) -> Result<()> {
    use vdk_cpu::Prot;

    // Create PEB
    let mut peb = vdk_env::Peb::new();
    peb.image_base_address = image_base;
    peb.ldr = vdk_env::LDR_DATA_BASE;
    peb.process_parameters = vdk_env::PROCESS_PARAMS_BASE;

    let peb_bytes = peb.to_bytes();
    emu.mem_map(vdk_env::PEB_BASE, vdk_env::PEB_SIZE, Prot::READ | Prot::WRITE)?;
    emu.mem_write(vdk_env::PEB_BASE, &peb_bytes)?;

    // Create TEB
    let mut teb = vdk_env::Teb::new(vdk_env::TEB_BASE, vdk_env::PEB_BASE);
    // Set stack boundaries so CRT functions (_chkstk, etc.) know the stack range
    let stack_base = vdk_cpu::stack::DEFAULT_STACK_BASE;
    let stack_size = vdk_cpu::stack::DEFAULT_STACK_SIZE;
    teb.stack_base = stack_base + stack_size;  // top of stack (highest address)
    teb.stack_limit = stack_base;              // bottom of stack (lowest address)
    let teb_bytes = teb.to_bytes();
    emu.mem_map(vdk_env::TEB_BASE, vdk_env::TEB_SIZE, Prot::READ | Prot::WRITE)?;
    emu.mem_write(vdk_env::TEB_BASE, &teb_bytes)?;

    // Set GS_BASE to TEB (for gs:[0x30] -> TEB self, gs:[0x60] -> PEB)
    // Note: on native x86_64, GS_BASE is handled by rewriting GS accesses
    emu.reg_write(vdk_cpu::RegisterX86::GsBase, vdk_env::TEB_BASE)?;

    // Create LDR data
    let ldr = vdk_env::LdrData::new();
    let (ldr_header, entries) = ldr.to_bytes();
    // Map enough space for LDR header + entries (will be page-aligned by mem_map)
    emu.mem_map(vdk_env::LDR_DATA_BASE, 0x4000, Prot::READ | Prot::WRITE)?;
    emu.mem_write(vdk_env::LDR_DATA_BASE, &ldr_header)?;
    for (addr, data) in &entries {
        emu.mem_write(*addr, data)?;
    }

    // Create process parameters
    let params = vdk_env::ProcessParameters::new(
        "C:\\program.exe",
        "\"C:\\program.exe\"",
        "C:\\",
    );
    let params_bytes = params.to_bytes();
    emu.mem_map(vdk_env::PROCESS_PARAMS_BASE, vdk_env::PROCESS_PARAMS_SIZE, Prot::READ | Prot::WRITE)?;
    emu.mem_write(vdk_env::PROCESS_PARAMS_BASE, &params_bytes)?;

    // Map KUSER_SHARED_DATA at 0x7FFE0000 (Windows SharedUserData page).
    // Many Windows DLLs reference this address directly with hardcoded pointers.
    // Requires -pagezero_size linker flag to allow mapping below 4GB on macOS.
    setup_shared_user_data(emu)?;

    Ok(())
}

/// Windows KUSER_SHARED_DATA at 0x7FFE0000.
/// This is a read-only page with system information that Windows DLLs access directly.
const KUSER_SHARED_DATA: u64 = 0x7FFE0000;
const KUSER_SHARED_DATA_SIZE: usize = 0x4000; // 16KB (Apple Silicon page alignment)

fn setup_shared_user_data(emu: &mut vdk_cpu::Emulator) -> Result<()> {
    use vdk_cpu::Prot;

    emu.mem_map(KUSER_SHARED_DATA, KUSER_SHARED_DATA_SIZE, Prot::READ | Prot::WRITE)?;

    // Initialize key fields of KUSER_SHARED_DATA
    let mut data = vec![0u8; KUSER_SHARED_DATA_SIZE];

    // +0x000: TickCountLowDeprecated (ULONG)
    data[0x000..0x004].copy_from_slice(&100u32.to_le_bytes());
    // +0x004: TickCountMultiplier (ULONG) — typically 0x0FA00000
    data[0x004..0x008].copy_from_slice(&0x0FA00000u32.to_le_bytes());

    // +0x026C: NtMajorVersion = 10
    data[0x026C..0x0270].copy_from_slice(&10u32.to_le_bytes());
    // +0x0270: NtMinorVersion = 0
    data[0x0270..0x0274].copy_from_slice(&0u32.to_le_bytes());

    // +0x0274: NtSystemRoot = "C:\Windows" (wide string)
    let sysroot_wide: Vec<u16> = "C:\\Windows".encode_utf16().collect();
    for (i, ch) in sysroot_wide.iter().enumerate() {
        let off = 0x0274 + i * 2;
        if off + 2 <= data.len() {
            data[off..off + 2].copy_from_slice(&ch.to_le_bytes());
        }
    }

    // +0x0308: SystemCall (ULONG) — 0 means use `syscall` instruction (not int 2e)
    data[0x0308..0x030C].copy_from_slice(&0u32.to_le_bytes());

    // +0x0320: TickCount.LowPart
    data[0x0320..0x0324].copy_from_slice(&1000u32.to_le_bytes());

    // +0x0378: NtBuildNumber = 19041 (Windows 10 20H1)
    data[0x0378..0x037C].copy_from_slice(&19041u32.to_le_bytes());

    // +0x037C: NtProductType = 1 (WinNt)
    data[0x037C..0x0380].copy_from_slice(&1u32.to_le_bytes());

    // +0x0380: ProductTypeIsValid = TRUE
    data[0x0380] = 1;

    // +0x0382: NativeProcessorArchitecture = 9 (AMD64)
    data[0x0382..0x0384].copy_from_slice(&9u16.to_le_bytes());

    emu.mem_write(KUSER_SHARED_DATA, &data)?;

    log::info!("Mapped KUSER_SHARED_DATA at {:#x}", KUSER_SHARED_DATA);
    Ok(())
}

/// Patch GS cookie security checks in the PE.
/// Finds `__report_gsfailure` function entries and replaces them with `ret`
/// so GS cookie failures silently continue execution instead of terminating.
/// Also patches `int 0x29` (__fastfail) to `nop; nop`.
///
/// This is needed because our single-threaded emulation doesn't support
/// Windows structured exception handling (SEH), and the trampoline mechanism
/// can trigger false GS cookie failures.
fn patch_security_checks(
    emu: &mut vdk_cpu::Emulator,
    pe: &vdk_pe::PeFile,
    base: u64,
) {
    let mut patched = 0;
    for section in &pe.sections {
        if section.characteristics & 0x2000_0000 == 0 {
            continue; // Not executable
        }
        let va = base + section.virtual_address as u64;
        let size = section.virtual_size as usize;
        let code = match emu.mem_read(va, size) {
            Ok(c) => c,
            Err(_) => continue,
        };

        // Pattern 1: Patch `int 0x29` (__fastfail) to `nop; nop`
        for i in 0..code.len().saturating_sub(1) {
            if code[i] == 0xCD && code[i + 1] == 0x29 {
                let addr = va + i as u64;
                let _ = emu.mem_write(addr, &[0x90, 0x90]);
                patched += 1;
                log::debug!("Patched __fastfail (int 0x29) at {:#x}", addr);
            }
        }

        // Pattern 2: Find __report_gsfailure entries and patch to `ret`
        // Pattern: 48 83 EC 38 48 83 64 24 20 00 45 33 C9 45 33 C0 33 D2 33 C9
        //          sub rsp,38h; and [rsp+20h],0; xor r9d,r9d; xor r8d,r8d; xor edx,edx; xor ecx,ecx
        let gsfailure_pattern: &[u8] = &[
            0x48, 0x83, 0xEC, 0x38,
            0x48, 0x83, 0x64, 0x24, 0x20, 0x00,
            0x45, 0x33, 0xC9,
            0x45, 0x33, 0xC0,
            0x33, 0xD2,
            0x33, 0xC9,
        ];
        for i in 0..code.len().saturating_sub(gsfailure_pattern.len()) {
            if code[i..i + gsfailure_pattern.len()] == *gsfailure_pattern {
                let addr = va + i as u64;
                // Replace first byte with `ret` (0xC3)
                let _ = emu.mem_write(addr, &[0xC3]);
                patched += 1;
                log::info!("Patched __report_gsfailure at {:#x}", addr);
            }
        }

        // Pattern 3: Find __report_gsfailure with __fastfail entry
        // Pattern: 48 83 EC 28 B9 17 00 00 00 (sub rsp,28h; mov ecx,17h)
        // This is the function containing IsProcessorFeaturePresent(PF_FASTFAIL_AVAILABLE)
        let gsfailure2_pattern: &[u8] = &[
            0x48, 0x83, 0xEC, 0x28,
            0xB9, 0x17, 0x00, 0x00, 0x00,
        ];
        for i in 0..code.len().saturating_sub(gsfailure2_pattern.len()) {
            if code[i..i + gsfailure2_pattern.len()] == *gsfailure2_pattern {
                let addr = va + i as u64;
                let _ = emu.mem_write(addr, &[0xC3]);
                patched += 1;
                log::info!("Patched __report_gsfailure2 at {:#x}", addr);
            }
        }
    }
    if patched > 0 {
        log::info!("Patched {} security check locations total", patched);
    }
}

/// Patch FString::Release() to handle NULL Chars pointer.
///
/// GZDoom's FString stores a `Chars` pointer at offset 0. Release() loads
/// `[rcx]` (= Chars) into rbp then reads `[rbp-4]` for the refcount.
/// When Chars is NULL (moved-from or uninitialized FString), this crashes.
///
/// We use a code cave approach:
/// 1. Allocate a NullString (empty string with RefCount=-1) in section padding.
/// 2. Write a code cave that checks for NULL and sets Chars = NullString.
/// 3. Patch Release() to jump to the cave after loading Chars.
///
/// This ensures that after Release(), this->Chars is always a valid pointer,
/// preventing crashes in callers that access Chars without NULL checks.
fn patch_fstring_release(
    emu: &mut vdk_cpu::Emulator,
    pe: &vdk_pe::PeFile,
    base: u64,
) {
    // Original FString::Release() signature (first 19 bytes):
    //   +0x00: 48 89 6c 24 20  mov [rsp+0x20], rbp
    //   +0x05: 56              push rsi
    //   +0x06: 48 83 ec 20     sub rsp, 0x20
    //   +0x0a: 48 8b 29        mov rbp, [rcx]       ; Chars
    //   +0x0d: 48 8b f1        mov rsi, rcx          ; this
    //   +0x10: 8b 45 fc        mov eax, [rbp-4]     ; refcount (CRASHES if rbp=0)
    let pattern: &[u8] = &[
        0x48, 0x89, 0x6C, 0x24, 0x20,  // mov [rsp+0x20], rbp
        0x56,                            // push rsi
        0x48, 0x83, 0xEC, 0x20,         // sub rsp, 0x20
        0x48, 0x8B, 0x29,               // mov rbp, [rcx]
        0x48, 0x8B, 0xF1,               // mov rsi, rcx
        0x8B, 0x45, 0xFC,               // mov eax, [rbp-4]
    ];

    // Step 1: Find FString::Release() in executable sections
    let mut release_va: Option<u64> = None;
    for section in &pe.sections {
        if section.characteristics & 0x2000_0000 == 0 {
            continue;
        }
        let va = base + section.virtual_address as u64;
        let size = section.virtual_size as usize;
        let code = match emu.mem_read(va, size) {
            Ok(c) => c,
            Err(_) => continue,
        };
        for i in 0..code.len().saturating_sub(pattern.len()) {
            if code[i..i + pattern.len()] == *pattern {
                release_va = Some(va + i as u64);
                break;
            }
        }
        if release_va.is_some() {
            break;
        }
    }

    let release_va = match release_va {
        Some(v) => v,
        None => {
            log::debug!("FString::Release() pattern not found (not a GZDoom binary?)");
            return;
        }
    };

    // Step 2: Find writable space for NullString data (in .data BSS area).
    // NullString must be in a writable section so refcount updates don't SIGBUS.
    let mut nullstr_base: Option<u64> = None;
    for section in &pe.sections {
        // Look for writable, non-executable sections (typically .data)
        let is_write = section.characteristics & 0x8000_0000 != 0;
        let is_exec = section.characteristics & 0x2000_0000 != 0;
        if is_write && !is_exec {
            let va = base + section.virtual_address as u64;
            let vsize = section.virtual_size as usize;
            let raw_size = section.size_of_raw_data as usize;
            // Use BSS area (virtual_size > raw_data_size means zero-fill)
            if vsize > raw_size && (vsize - raw_size) >= 64 {
                // Place NullString at start of BSS area
                nullstr_base = Some(va + raw_size as u64);
                break;
            }
        }
    }

    let nullstr_base = match nullstr_base {
        Some(v) => v,
        None => {
            log::warn!("No writable BSS space found for NullString");
            return;
        }
    };

    // Step 3a: Find executable padding for the code cave.
    let mut cave_base: Option<u64> = None;
    for section in &pe.sections {
        if section.characteristics & 0x2000_0000 == 0 {
            continue;
        }
        let va = base + section.virtual_address as u64;
        let vsize = section.virtual_size as usize;
        let raw_size = section.size_of_raw_data as usize;
        if raw_size > vsize {
            let padding_start = va + vsize as u64;
            let padding_size = raw_size - vsize;
            if padding_size >= 64 {
                cave_base = Some(padding_start);
                break;
            }
        }
    }

    let cave_base = match cave_base {
        Some(v) => v,
        None => {
            log::warn!("No code cave space found for FString NULL fix");
            return;
        }
    };

    // Step 3b: Write NullString data in writable BSS area.
    // Layout: [Len:u32=0][AllocLen:u32=0][RefCount:i32=-1]['\0' + padding]
    // The Chars pointer will point to nullstr_base + 12.
    let nullstr_data: [u8; 16] = [
        0x00, 0x00, 0x00, 0x00, // Len = 0
        0x00, 0x00, 0x00, 0x00, // AllocLen = 0
        0xFF, 0xFF, 0xFF, 0xFF, // RefCount = -1 (not reference counted)
        0x00, 0x00, 0x00, 0x00, // '\0' + padding
    ];
    let nullstr_chars = nullstr_base + 12;

    if let Err(e) = emu.mem_write(nullstr_base, &nullstr_data) {
        log::warn!("Failed to write NullString data at {:#x}: {}", nullstr_base, e);
        return;
    }

    // Step 4: Write code cave in executable section padding.
    //
    // Entry: rbp = [rcx] (Chars, possibly NULL), rcx = this (FString*)
    // Code:
    //   test rbp, rbp              ; check NULL
    //   jnz .not_null              ; skip fix if valid
    //   lea rbp, [rip + NullStr]   ; rbp = NullString Chars
    //   mov [rcx], rbp             ; this->Chars = NullString
    // .not_null:
    //   mov rsi, rcx               ; displaced instruction
    //   mov eax, [rbp-4]           ; displaced instruction (now safe)
    //   jmp back_to_release+0x13   ; return to cmp eax, 1
    let cave_code = cave_base + 16;

    let mut cave = Vec::new();
    // test rbp, rbp
    cave.extend_from_slice(&[0x48, 0x85, 0xED]);                   // 3 bytes @ +0
    // jnz .not_null (skip lea+mov = 10 bytes)
    cave.extend_from_slice(&[0x75, 0x0A]);                          // 2 bytes @ +3
    // lea rbp, [rip + offset_to_nullstr_chars]
    let lea_next_ip = cave_code + 5 + 7; // after jnz(2) + lea(7), from start offset 5
    let lea_disp = (nullstr_chars as i64 - lea_next_ip as i64) as i32;
    cave.extend_from_slice(&[0x48, 0x8D, 0x2D]);                   // 3 bytes @ +5
    cave.extend_from_slice(&lea_disp.to_le_bytes());                // 4 bytes @ +8
    // mov [rcx], rbp
    cave.extend_from_slice(&[0x48, 0x89, 0x29]);                   // 3 bytes @ +12
    // .not_null:
    // mov rsi, rcx (displaced from Release+0x0d)
    cave.extend_from_slice(&[0x48, 0x8B, 0xF1]);                   // 3 bytes @ +15
    // mov eax, [rbp-4] (displaced from Release+0x10)
    cave.extend_from_slice(&[0x8B, 0x45, 0xFC]);                   // 3 bytes @ +18
    // jmp back to release_va + 0x13 (cmp eax, 1)
    let jmp_next_ip = cave_code + 21 + 5; // cave_code + 26
    let jmp_target = release_va + 0x13;
    let jmp_disp = (jmp_target as i64 - jmp_next_ip as i64) as i32;
    cave.push(0xE9);                                                // 1 byte @ +21
    cave.extend_from_slice(&jmp_disp.to_le_bytes());                // 4 bytes @ +22
    // Total: 26 bytes

    if let Err(e) = emu.mem_write(cave_code, &cave) {
        log::warn!("Failed to write code cave at {:#x}: {}", cave_code, e);
        return;
    }

    // Step 5: Patch Release() at +0x0a (9 bytes).
    // Original: 48 8b 29  48 8b f1  8b 45 fc
    //           (mov rbp,[rcx]; mov rsi,rcx; mov eax,[rbp-4])
    // New:      48 8b 29  e9 XXXXXXXX  90
    //           (mov rbp,[rcx]; jmp code_cave; nop)
    let patch_addr = release_va + 0x0a;
    let jmp_from_next = patch_addr + 3 + 5; // after mov(3) + jmp(5) = release_va + 0x12
    let cave_disp = (cave_code as i64 - jmp_from_next as i64) as i32;

    let mut patch = Vec::new();
    patch.extend_from_slice(&[0x48, 0x8B, 0x29]);  // mov rbp, [rcx]
    patch.push(0xE9);                                // jmp rel32
    patch.extend_from_slice(&cave_disp.to_le_bytes());
    patch.push(0x90);                                // nop

    if let Err(e) = emu.mem_write(patch_addr, &patch) {
        log::warn!("Failed to patch FString::Release at {:#x}: {}", patch_addr, e);
        return;
    }

    log::info!(
        "Patched FString::Release() at {:#x} with NULL→NullString fix (cave at {:#x})",
        release_va, cave_code
    );
}

/// Patch CRT imports in the PE's IAT:
/// 1. Allocate storage for CRT data imports (_commode, _fmode, etc.)
///    and patch their IAT entries to point to the allocated data.
/// Note: _initterm is handled via Rust dispatch (call_pe_callback) rather than
/// native x86_64 code, because the native approach has issues with Rosetta 2.
fn patch_crt_imports(
    emu: &mut vdk_cpu::Emulator,
    state: &mut vdk_win::WinState,
    pe: &vdk_pe::PeFile,
    base: u64,
) -> Result<()> {
    let imports = match pe.imports {
        Some(ref imports) => imports,
        None => return Ok(()),
    };

    // --- 2. CRT data variables ---
    let crt_vars = vdk_win::msvcrt::allocate_crt_data(emu, state)
        .map_err(|e| anyhow::anyhow!("Failed to allocate CRT data: {}", e))?;

    // Known CRT data imports (not functions — the IAT should point to data, not thunks)
    let data_imports: &[&str] = &[
        "_commode", "_fmode", "_wcmdln", "__winitenv",
        "_acmdln", "__initenv",
    ];

    // Scan all imports and patch IAT entries
    let mut patched = 0;
    for entry in &imports.entries {
        let dll_lower = entry.dll_name.to_lowercase();
        let dll_stem = dll_lower.trim_end_matches(".dll");
        let is_crt = matches!(
            dll_stem,
            "msvcrt" | "ucrtbase" | "msvcr100" | "msvcr110" | "msvcr120" | "msvcr140"
                | "api-ms-win-crt-runtime-l1-1-0"
                | "api-ms-win-crt-heap-l1-1-0"
                | "api-ms-win-crt-stdio-l1-1-0"
                | "api-ms-win-crt-math-l1-1-0"
        );
        if !is_crt {
            continue;
        }

        for func in &entry.functions {
            let func_name = match &func.name {
                vdk_pe::ImportName::Name(n) => n.as_str(),
                _ => continue,
            };
            let iat_addr = base + func.iat_rva as u64;

            // Patch data imports
            if data_imports.contains(&func_name) {
                if let Some(&var_addr) = crt_vars.get(func_name) {
                    emu.write_u64(iat_addr, var_addr)?;
                    log::info!(
                        "Patched IAT for {}!{} → data at {:#x}",
                        entry.dll_name,
                        func_name,
                        var_addr,
                    );
                    patched += 1;
                }
            }
        }
    }

    if patched > 0 {
        log::info!("Patched {} CRT import(s) in IAT", patched);
    }

    Ok(())
}
