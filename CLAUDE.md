# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What is VDK

VDK (Virtual Development Kit) is a Windows PE emulator that runs x86_64 Windows executables on macOS via native execution through Rosetta 2. PE code runs natively in the same process; Windows API calls are intercepted via thunks/trampolines that dispatch to Rust handler functions.

For detailed architecture diagrams, memory layout, and execution flow, see [ARCHITECTURE.md](ARCHITECTURE.md).

## Build & Run

```bash
# Build (must target x86_64 for Rosetta 2 execution)
cargo build --target x86_64-apple-darwin

# Run a PE executable
./target/x86_64-apple-darwin/debug/vdk tests/hello.exe

# Useful flags
./target/x86_64-apple-darwin/debug/vdk tests/hello.exe --trace-api   # log all API calls
./target/x86_64-apple-darwin/debug/vdk tests/hello.exe --no-dll      # skip real DLL loading
./target/x86_64-apple-darwin/debug/vdk tests/hello.exe --info        # show PE headers and exit

# Debug logging
RUST_LOG=debug ./target/x86_64-apple-darwin/debug/vdk tests/hello.exe
```

Requires: `rustup target add x86_64-apple-darwin`

## Workspace Crates

| Crate | Purpose |
|-------|---------|
| `vdk-pe` | PE file parsing (headers, sections, imports, exports, relocations) |
| `vdk-cpu` | Emulator core: native execution, thunks, trampoline, GS/syscall rewriting |
| `vdk-mem` | Virtual address space tracking (VirtualAlloc regions, protection) |
| `vdk-loader` | PE/DLL mapping, relocations, import resolution, DllLoader |
| `vdk-win` | Windows API emulation (~200 APIs across kernel32, user32, ntoskrnl, msvcrt, advapi32, gdi, console) |
| `vdk-fs` | Virtual filesystem with Windows path translation (C:\ mounted to sysroot/) |
| `vdk-registry` | Windows registry emulation (JSON backend at registry/default.json) |
| `vdk-env` | Windows structures: PEB, TEB, LDR, ProcessParameters, KUSER_SHARED_DATA |

The main binary is at `src/main.rs` — it orchestrates the full loading and execution pipeline.

## Execution Architecture

### Thunk-based API interception
- Each imported Windows API gets a 16-byte thunk stub at `THUNK_PAGE_BASE` (0x2_0000_0000)
- Thunk: `mov rax, <id>; jmp shared_trampoline`
- Shared trampoline saves all GP registers into `SavedState`, switches to Rust stack, calls `trampoline_dispatch`
- `dispatch_api` in vdk-win routes by (dll_name, func_name) to the appropriate Rust handler
- Handler reads args from SavedState (Windows x64 ABI: RCX, RDX, R8, R9, stack), sets return value in RAX
- **Callee-saved registers (RBX, RBP, RSI, RDI, R12-R15) MUST be restored** — compilers cache IAT pointers in them

### Real DLL loading
- 12 system DLLs in `sysroot/Windows/System32/` loaded at 0x4A_xxxx_xxxx
- Syscall stubs in ntdll/win32u rewritten to jump to syscall trampoline
- GS-prefix accesses rewritten to RIP-relative (avoids GS segment management)
- DllMain is NOT called — main EXE imports resolve to thunks, not real DLL code
- Inter-DLL imports resolve to actual DLL export addresses

### Memory layout (all 16KB aligned for Apple Silicon)
```
0x7FFE_0000       KUSER_SHARED_DATA
0x6_0000_0000+    Fake modules (LoadLibrary)
0x5_0001_0000     ProcessParams
0x5_0000_8000     LDR data + entries
0x5_0000_4000     TEB
0x5_0000_0000     PEB
0x4_A000_0000     System DLLs (16MB spacing)
0x4_0000_0000     Stack
0x3_0000_0000     Heap (VirtualAlloc)
0x2_0000_0000     Thunk page (trampoline + stubs)
```

### PE callback mechanism (call_pe_callback)
- `Emulator::call_pe_callback(target, args)` calls PE functions from within a Rust API handler (e.g., DispatchMessageW calling WndProc)
- Saves/restores `SavedState` and `RUST_STACK_PTR` for nested trampoline re-entry
- Shadow space must be allocated BEFORE pushing the return address (sub rsp, 0x20; push ret_addr; jmp target)
- The WndProc can call imported functions normally — they go through thunks back into Rust dispatch

### Test PE executables
- `tests/hello.exe` — console app: GetStdHandle, WriteConsoleA, ExitProcess
- `tests/tetris.exe` — console Tetris with full keyboard/cursor/color APIs
- `tests/pe32plus_gui.exe` — GUI app with window creation, message loop, GDI drawing (RoundRect, Ellipse, LineTo, DrawTextW)

All PEs run through the real Windows DLL loading pipeline by default (ntdll, kernel32, user32, gdi32, msvcrt, etc. from `sysroot/Windows/System32/`). Use `--no-dll` to skip real DLL loading.

## Key Constraints (Apple Silicon / macOS)

- **16KB pages**: All mmap addresses and sizes must be 0x4000 aligned
- **W^X enforcement**: Map as RW, write content, then mprotect to RX — never simultaneous W+X
- **PAGEZERO shrink**: `-pagezero_size 0x1000` linker flag (in .cargo/config.toml) enables mapping at 0x7FFE0000
- **DLL placement**: Must be within ±1.8GB of TEB for RIP-relative GS rewrites

## Architecture Priority: Use Real Windows DLLs, Don't Reimplement

The primary goal is to run PE executables using **real Windows DLLs** loaded from `sysroot/Windows/System32/`, not to reimplement every Windows API in Rust. Rust handlers in `vdk-win` are a fallback for APIs that cannot be run natively (e.g., graphics that need win32k.sys, actual process/thread creation, or kernel-mode calls). Whenever possible, prefer routing execution through the real DLL code rather than writing new Rust stubs.

## Adding a New Windows API

1. Add the handler function in the appropriate module under `crates/vdk-win/src/` (kernel32.rs, user32.rs, etc.)
2. Register it in the match statement in `crates/vdk-win/src/dispatch.rs`
3. Read arguments with `emu.read_arg(n)` (n=0 for RCX, 1 for RDX, 2 for R8, 3 for R9, 4+ from stack)
4. Set return value with `emu.set_return_value(val)`
5. Use `state.trace_api` to conditionally log the call

## Cross-compiling Test PE Files

```bash
brew install mingw-w64
x86_64-w64-mingw32-gcc -O2 -fno-builtin -nostdlib \
  -e WinMainCRTStartup -Wl,--subsystem,console -lkernel32 \
  -o tests/test.exe test.c
```

For `-nostdlib` builds, you must provide memset/memcpy/memmove/strlen implementations.

There is also `tools/gen_test_pe.rs` which generates minimal PE files by hand-encoding headers and bytecode.
