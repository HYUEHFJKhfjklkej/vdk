# VDK Architecture

VDK (Virtual Development Kit) runs Windows PE executables natively on macOS Apple Silicon via Rosetta 2. PE code executes in the same process; Windows API calls are intercepted through thunks/trampolines that dispatch to Rust handlers.

## How It Works

```
Windows PE (.exe)
    │
    ├── Code runs natively via Rosetta 2 (x86_64 → ARM64 translation)
    │
    ├── API calls (kernel32, user32, etc.) go through thunks
    │   └── Thunk → Trampoline → Rust dispatch → Handler
    │       └── Handler reads args, does work, sets return value
    │
    └── Real DLLs loaded from sysroot/Windows/System32/
        ├── Syscall stubs rewritten to trampoline
        ├── GS-segment accesses rewritten to RIP-relative
        └── Inter-DLL imports resolved to real exports
```

## Crate Dependencies

```
                    ┌─────────┐
                    │   vdk   │  (main binary — orchestrator)
                    └────┬────┘
                         │
         ┌───────┬───────┼───────┬───────┐
         ▼       ▼       ▼       ▼       ▼
    ┌─────────┐┌──────┐┌──────┐┌─────┐┌──────┐
    │vdk-win  ││vdk-  ││vdk-  ││vdk- ││vdk-  │
    │(WinAPI) ││loader││env   ││fs   ││regis-│
    └────┬────┘└──┬───┘└──────┘└─────┘│try   │
         │        │                    └──────┘
    ┌────┴────┐   │
    │ vdk-cpu │◄──┘
    │(emulator│
    │  core)  │
    └────┬────┘
         │
    ┌────┴────┐   ┌──────┐
    │ vdk-pe  │   │vdk-  │
    │(PE parse│   │mem   │
    └─────────┘   └──────┘
```

## Memory Layout

All addresses are 16KB aligned (Apple Silicon requirement).

```
Address             Region
─────────────────────────────────────────
0x7FFE_0000         KUSER_SHARED_DATA
0x6_0000_0000+      Fake modules (LoadLibrary stubs)
0x5_0001_0000       ProcessParameters
0x5_0000_8000       LDR data + module entries
0x5_0000_4000       TEB (Thread Environment Block)
0x5_0000_0000       PEB (Process Environment Block)
0x4_A000_0000+      System DLLs (16MB spacing)
0x4_9000_0000       Main PE image (relocated)
0x4_0000_0000       Stack (256MB)
0x3_0000_0000       Heap (256MB pre-mapped)
0x2_0000_0000       Thunk page (trampoline + stubs)
```

## PE Loading Pipeline

```
1.  Parse PE file (vdk-pe)
2.  Create emulator, stack, thunk page (vdk-cpu)
3.  Load system DLLs from sysroot/
    ├── Map & relocate each DLL
    ├── Resolve inter-DLL imports (real exports)
    ├── Rewrite syscall stubs → trampoline
    └── Rewrite GS-segment accesses → RIP-relative
4.  Map main PE image
    ├── Apply relocations
    └── Resolve imports → thunks (Rust dispatch)
5.  Pre-map heap (256MB at 0x3_0000_0000)
6.  Patch CRT imports (_fmode, _commode, _acmdln)
7.  Setup environment (PEB, TEB, LDR, KUSER_SHARED_DATA)
8.  Initialize TLS from PE .tls directory
9.  Apply section permissions (W^X: code→RX, data→RW)
10. Execute PE entry point
```

## Thunk/Trampoline Mechanism

Each imported Windows API gets a 16-byte thunk stub:

```x86
; Thunk stub (at THUNK_PAGE + 0x200 + id*16)
mov rax, <thunk_id>        ; unique API identifier
jmp shared_trampoline      ; jump to shared code
nop                        ; padding to 16 bytes
```

The shared trampoline (at THUNK_PAGE_BASE):

```
1. Save all GP registers into SavedState struct
2. Switch RSP to Rust stack (RUST_STACK_PTR)
3. Call trampoline_dispatch(thunk_id)
   └── dispatch_api() matches (dll_name, func_name) → Rust handler
       └── Handler: read args from SavedState, do work, set RAX
4. Restore callee-saved registers (RBX, RBP, RSI, RDI, R12-R15)
5. Load return value from SavedState.RAX
6. Return to PE code
```

## API Call Flow Example

```
PE code: call [iat_GetFileAttributesW]
         │
         ▼
Thunk:   mov rax, 42; jmp trampoline
         │
         ▼
Trampoline: save regs → switch to Rust stack → call dispatch
         │
         ▼
Dispatch: match ("kernel32", "GetFileAttributesW")
         │
         ▼
Handler:  arg0 = emu.read_arg(0)  → "C:\Windows\System32"
          resolve path via VirtualFs → /Users/.../sysroot/Windows/System32
          stat() on host path
          emu.set_return_value(FILE_ATTRIBUTE_DIRECTORY)
         │
         ▼
Trampoline: restore regs, RAX = result → ret to PE code
```

## PE Callback Mechanism (call_pe_callback)

For calling PE functions from Rust handlers (WndProc, DllMain, _initterm):

```rust
emu.call_pe_callback(target_addr, &[hwnd, msg, wparam, lparam])
```

This saves the current SavedState, sets up the PE stack with shadow space,
pushes a trampoline return address, and jumps to the target. When the PE
function calls imported APIs, they go through thunks back to Rust dispatch
normally (reentrant). On return, the original SavedState is restored.

## Real DLL Patching

### Syscall Rewriting
Windows 10 ntdll syscall stubs (24 bytes) are rewritten to jump to the
syscall trampoline instead of executing `syscall`. This routes kernel calls
through Rust dispatch.

### GS-Segment Rewriting
Instructions like `mov rax, gs:[0x60]` (read TEB field) are rewritten to
`mov rax, [rip+offset]` pointing to our TEB at 0x5_0000_4000. This avoids
needing to set GS_BASE, which isn't possible on macOS/Rosetta 2.

### Section Permissions (W^X)
macOS enforces Write XOR Execute. Sections are initially mapped RW for
patching, then executable sections get RX. Data sections stay RW because
PE code writes to .pdata (CRT exception table patching).

## Key Subsystems

| Module | What it does |
|--------|-------------|
| **Console** | Raw terminal via termios, VK code mapping, ANSI colors |
| **Window/Dialog** | minifb framebuffer, dialog template parsing, WndProc callbacks |
| **GDI** | 8x8 bitmap font, drawing primitives (rect, line, ellipse) |
| **Filesystem** | Drive map (C:→sysroot, D:→tests), path translation |
| **Registry** | JSON backend, case-insensitive lookup, flat format support |
| **SEH** | .pdata-based exception handling, __C_specific_handler |
| **OpenGL** | Stub GL 4.5 context for GZDoom (glGetString, extensions) |

## macOS/Apple Silicon Constraints

- **16KB pages**: All mmap addresses and sizes must be 0x4000 aligned
- **W^X**: Never map as RWX; map RW, write, then mprotect to RX
- **PAGEZERO shrink**: `-pagezero_size 0x1000` to map KUSER_SHARED_DATA at 0x7FFE0000
- **DLL placement**: Must be within ±1.8GB of TEB for RIP-relative GS rewrites
- **Rosetta 2**: x86_64 code runs natively; GS segment not accessible
