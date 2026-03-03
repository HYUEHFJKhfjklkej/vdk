#!/usr/bin/env rust-script
//! Generates a minimal x86_64 Windows PE executable that:
//!   1. Calls GetStdHandle(-11) to get stdout
//!   2. Calls WriteConsoleA(stdout, "Hello from VDK!\n", 16, &written, 0)
//!   3. Calls ExitProcess(0)
//!
//! Usage: rustc tools/gen_test_pe.rs -o tools/gen_test_pe && ./tools/gen_test_pe

use std::io::Write;

fn main() {
    let mut pe = PeBuilder::new();
    pe.build();
    let data = pe.data;

    let path = "tests/hello.exe";
    std::fs::create_dir_all("tests").unwrap();
    let mut f = std::fs::File::create(path).unwrap();
    f.write_all(&data).unwrap();
    println!("Written {} bytes to {}", data.len(), path);
}

struct PeBuilder {
    data: Vec<u8>,
}

impl PeBuilder {
    fn new() -> Self {
        Self { data: Vec::new() }
    }

    fn build(&mut self) {
        // Layout:
        //   0x000: DOS Header (64 bytes)
        //   0x040: DOS stub (skip)
        //   0x080: PE Signature + COFF Header (24 bytes)
        //   0x098: Optional Header (112 bytes standard + 128 bytes data dirs = 240 bytes)
        //   0x188: Section Table (1 section = 40 bytes)
        //   0x1B0: padding to 0x200
        //   0x200: .text section (code + data), size 0x200
        //   0x400: end (total file = 1024 bytes)

        let pe_offset: u32 = 0x80;
        let text_file_offset: u32 = 0x200;
        let text_rva: u32 = 0x1000;
        let image_base: u64 = 0x0000_0001_4000_0000;
        let size_of_image: u32 = 0x3000;

        // --- DOS Header ---
        self.data.resize(0x200 + 0x200, 0u8); // pre-allocate entire file

        // e_magic = "MZ"
        self.write_u16(0x00, 0x5A4D);
        // e_lfanew = PE offset
        self.write_u32(0x3C, pe_offset);

        // --- PE Signature ---
        let p = pe_offset as usize;
        self.write_u32(p, 0x0000_4550); // "PE\0\0"

        // --- COFF Header (20 bytes) ---
        let coff = p + 4;
        self.write_u16(coff + 0, 0x8664);   // Machine: AMD64
        self.write_u16(coff + 2, 1);         // NumberOfSections
        self.write_u32(coff + 4, 0);         // TimeDateStamp
        self.write_u32(coff + 8, 0);         // PointerToSymbolTable
        self.write_u32(coff + 12, 0);        // NumberOfSymbols
        self.write_u16(coff + 16, 240);      // SizeOfOptionalHeader
        self.write_u16(coff + 18, 0x0022);   // Characteristics: EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

        // --- Optional Header (PE32+) ---
        let opt = coff + 20;
        self.write_u16(opt + 0, 0x020B);     // Magic: PE32+
        self.write_u8(opt + 2, 14);          // MajorLinkerVersion
        self.write_u8(opt + 3, 0);           // MinorLinkerVersion
        self.write_u32(opt + 4, 0x200);      // SizeOfCode
        self.write_u32(opt + 8, 0);          // SizeOfInitializedData
        self.write_u32(opt + 12, 0);         // SizeOfUninitializedData

        // Entry point: RVA into .text section
        // Code starts at beginning of .text
        let entry_rva = text_rva;
        self.write_u32(opt + 16, entry_rva); // AddressOfEntryPoint

        self.write_u32(opt + 20, text_rva);  // BaseOfCode
        self.write_u64(opt + 24, image_base); // ImageBase
        self.write_u32(opt + 32, 0x1000);    // SectionAlignment
        self.write_u32(opt + 36, 0x200);     // FileAlignment
        self.write_u16(opt + 40, 6);         // MajorOperatingSystemVersion
        self.write_u16(opt + 42, 0);         // MinorOperatingSystemVersion
        self.write_u16(opt + 44, 0);         // MajorImageVersion
        self.write_u16(opt + 46, 0);         // MinorImageVersion
        self.write_u16(opt + 48, 6);         // MajorSubsystemVersion
        self.write_u16(opt + 50, 0);         // MinorSubsystemVersion
        self.write_u32(opt + 52, 0);         // Win32VersionValue
        self.write_u32(opt + 56, size_of_image); // SizeOfImage
        self.write_u32(opt + 60, 0x200);     // SizeOfHeaders
        self.write_u32(opt + 64, 0);         // CheckSum
        self.write_u16(opt + 68, 3);         // Subsystem: CONSOLE
        self.write_u16(opt + 70, 0x8160);    // DllCharacteristics: DYNAMIC_BASE|NX_COMPAT|TERMINAL_SERVER_AWARE|HIGH_ENTROPY_VA
        self.write_u64(opt + 72, 0x100000);  // SizeOfStackReserve
        self.write_u64(opt + 80, 0x1000);    // SizeOfStackCommit
        self.write_u64(opt + 88, 0x100000);  // SizeOfHeapReserve
        self.write_u64(opt + 96, 0x1000);    // SizeOfHeapCommit
        self.write_u32(opt + 104, 0);        // LoaderFlags
        self.write_u32(opt + 108, 16);       // NumberOfRvaAndSizes

        // Data Directories (16 * 8 = 128 bytes)
        let dd = opt + 112;
        // Import Directory — we'll place it in .text section at RVA text_rva + 0x100
        let import_dir_rva = text_rva + 0x100;
        let import_dir_size = 40 * 2; // 2 entries (1 real + 1 null terminator) = 80 bytes
        self.write_u32(dd + 8, import_dir_rva);      // Import Table RVA
        self.write_u32(dd + 12, import_dir_size as u32); // Import Table Size

        // --- Section Table ---
        let sec = opt + 240; // After optional header
        // .text section
        self.write_bytes(sec, b".text\0\0\0"); // Name
        self.write_u32(sec + 8, 0x200);        // VirtualSize
        self.write_u32(sec + 12, text_rva);    // VirtualAddress
        self.write_u32(sec + 16, 0x200);       // SizeOfRawData
        self.write_u32(sec + 20, text_file_offset); // PointerToRawData
        self.write_u32(sec + 24, 0);           // PointerToRelocations
        self.write_u32(sec + 28, 0);           // PointerToLinenumbers
        self.write_u16(sec + 32, 0);           // NumberOfRelocations
        self.write_u16(sec + 34, 0);           // NumberOfLinenumbers
        self.write_u32(sec + 36, 0x6000_0020); // Characteristics: CODE|EXECUTE|READ

        // --- .text section content (at file offset 0x200) ---
        let text_base = text_file_offset as usize;

        // Code at offset 0x000 within .text (RVA = text_rva + 0x00)
        // We need to call imported functions. The IAT will be at text_rva + 0x180.
        // IAT layout (3 entries of 8 bytes each):
        //   [0] GetStdHandle
        //   [1] WriteConsoleA
        //   [2] ExitProcess
        //   [3] 0 (terminator)

        let iat_rva = text_rva + 0x180;
        let get_std_handle_iat = iat_rva;
        let write_console_a_iat = iat_rva + 8;
        let exit_process_iat = iat_rva + 16;

        // String data at text_rva + 0xC0
        let hello_str_rva = text_rva + 0xC0;
        let hello_msg = b"Hello from VDK!\n";
        for (i, &b) in hello_msg.iter().enumerate() {
            self.data[text_base + 0xC0 + i] = b;
        }

        // DLL name "kernel32.dll" at text_rva + 0xE0
        let dll_name_rva = text_rva + 0xE0;
        let dll_name = b"kernel32.dll\0";
        for (i, &b) in dll_name.iter().enumerate() {
            self.data[text_base + 0xE0 + i] = b;
        }

        // Import Hint/Name entries at text_rva + 0xF0
        // GetStdHandle
        let hint_get_std_handle_rva = text_rva + 0xF0;
        self.write_u16(text_base + 0xF0, 0); // Hint
        let name = b"GetStdHandle\0";
        for (i, &b) in name.iter().enumerate() {
            self.data[text_base + 0xF2 + i] = b;
        }

        // WriteConsoleA at text_rva + 0x100... wait, that's where import dir is.
        // Let me reorganize. Let the import directory be at +0x100, hint/names further.

        // Reorganize layout within .text section:
        //   0x00-0x7F:  code
        //   0x80-0x8F:  hello string
        //   0x90-0x9F:  dll name
        //   0xA0-0xDF:  hint/name entries
        //   0xE0-0xFF:  (reserved)
        //   0x100-0x14F: import directory (2 entries * 20 bytes = 40 bytes, + null = 60)
        //   0x150-0x17F: ILT (Import Lookup Table)
        //   0x180-0x1BF: IAT (Import Address Table)
        //   0x1C0-0x1FF: padding

        // Clear previous writes
        for i in 0xC0..0x200 {
            self.data[text_base + i] = 0;
        }

        // Hello string at +0x80
        let hello_off = 0x80;
        let _hello_str_rva = text_rva + hello_off as u32;
        for (i, &b) in hello_msg.iter().enumerate() {
            self.data[text_base + hello_off + i] = b;
        }

        // DLL name at +0x90
        let dll_off = 0x90;
        let dll_name_rva = text_rva + dll_off as u32;
        for (i, &b) in dll_name.iter().enumerate() {
            self.data[text_base + dll_off + i] = b;
        }

        // Hint/Name entries at +0xA0
        // Entry 0: GetStdHandle at +0xA0
        let hn0_off = 0xA0;
        let hn0_rva = text_rva + hn0_off as u32;
        self.write_u16(text_base + hn0_off, 0); // Hint
        let n = b"GetStdHandle\0";
        for (i, &b) in n.iter().enumerate() {
            self.data[text_base + hn0_off + 2 + i] = b;
        }

        // Entry 1: WriteConsoleA at +0xB4 (0xA0 + 2 + 13 = 0xAF, align to even = 0xB0)
        let hn1_off = 0xB0;
        let hn1_rva = text_rva + hn1_off as u32;
        self.write_u16(text_base + hn1_off, 0);
        let n = b"WriteConsoleA\0";
        for (i, &b) in n.iter().enumerate() {
            self.data[text_base + hn1_off + 2 + i] = b;
        }

        // Entry 2: ExitProcess at +0xC2 -> round to 0xC2 is ok (already even offset in buffer)
        let hn2_off = 0xC0;
        let hn2_rva = text_rva + hn2_off as u32;
        self.write_u16(text_base + hn2_off, 0);
        let n = b"ExitProcess\0";
        for (i, &b) in n.iter().enumerate() {
            self.data[text_base + hn2_off + 2 + i] = b;
        }

        // ILT (Import Lookup Table) at +0x150
        let ilt_off = 0x150;
        let ilt_rva = text_rva + ilt_off as u32;
        self.write_u64(text_base + ilt_off + 0, hn0_rva as u64);   // GetStdHandle
        self.write_u64(text_base + ilt_off + 8, hn1_rva as u64);   // WriteConsoleA
        self.write_u64(text_base + ilt_off + 16, hn2_rva as u64);  // ExitProcess
        self.write_u64(text_base + ilt_off + 24, 0);                // Terminator

        // IAT at +0x180
        let iat_off = 0x180;
        let iat_rva = text_rva + iat_off as u32;
        self.write_u64(text_base + iat_off + 0, hn0_rva as u64);   // GetStdHandle (will be patched)
        self.write_u64(text_base + iat_off + 8, hn1_rva as u64);   // WriteConsoleA
        self.write_u64(text_base + iat_off + 16, hn2_rva as u64);  // ExitProcess
        self.write_u64(text_base + iat_off + 24, 0);                // Terminator

        // Import Directory at +0x100
        let idir_off = 0x100;
        // Entry for kernel32.dll
        self.write_u32(text_base + idir_off + 0, ilt_rva);         // OriginalFirstThunk (ILT)
        self.write_u32(text_base + idir_off + 4, 0);               // TimeDateStamp
        self.write_u32(text_base + idir_off + 8, 0);               // ForwarderChain
        self.write_u32(text_base + idir_off + 12, dll_name_rva);   // Name RVA
        self.write_u32(text_base + idir_off + 16, iat_rva);        // FirstThunk (IAT)
        // Null terminator entry
        for i in 0..20 {
            self.data[text_base + idir_off + 20 + i] = 0;
        }

        // Update import directory data directory entry
        let import_dir_rva_val = text_rva + idir_off as u32;
        self.write_u32(dd + 8, import_dir_rva_val);
        self.write_u32(dd + 12, 40);

        // Now generate the code at +0x00
        // We use RIP-relative addressing to call through IAT.
        //
        // x86_64 assembly:
        //
        //   ; GetStdHandle(STD_OUTPUT_HANDLE = -11)
        //   sub rsp, 0x38              ; shadow space + alignment
        //   mov ecx, 0xFFFFFFF5        ; STD_OUTPUT_HANDLE = -11
        //   call [rip + get_std_handle_iat]  ; call through IAT
        //   mov rbx, rax               ; save handle
        //
        //   ; WriteConsoleA(handle, "Hello from VDK!\n", 16, &written, 0)
        //   mov rcx, rbx               ; hConsoleOutput
        //   lea rdx, [rip + hello_str] ; lpBuffer
        //   mov r8d, 16                ; nNumberOfCharsToWrite
        //   lea r9, [rsp + 0x30]       ; lpNumberOfCharsWritten (on stack)
        //   mov qword [rsp+0x20], 0    ; lpReserved = NULL
        //   call [rip + write_console_iat] ; call through IAT
        //
        //   ; ExitProcess(0)
        //   xor ecx, ecx
        //   call [rip + exit_process_iat]
        //   int3

        let mut code = Vec::new();

        // sub rsp, 0x38
        code.extend_from_slice(&[0x48, 0x83, 0xEC, 0x38]);

        // mov ecx, 0xFFFFFFF5 (= -11 as u32)
        code.extend_from_slice(&[0xB9, 0xF5, 0xFF, 0xFF, 0xFF]);

        // call [rip + disp32] — GetStdHandle IAT
        // Current code offset after this instruction: 9 + 6 = 15
        // This instruction is at code offset 9, length 6 (FF 15 + 4 bytes disp)
        // RIP after instruction = text_rva + 15
        // Target = text_rva + iat_off
        // disp = target - rip_after = (text_rva + iat_off) - (text_rva + 15) = iat_off - 15
        let rip_after_1 = 9 + 6;
        let disp1 = (iat_off as i32) - (rip_after_1 as i32);
        code.extend_from_slice(&[0xFF, 0x15]);
        code.extend_from_slice(&disp1.to_le_bytes());

        // mov rbx, rax
        code.extend_from_slice(&[0x48, 0x89, 0xC3]);
        let after_mov_rbx = code.len(); // 18

        // mov rcx, rbx
        code.extend_from_slice(&[0x48, 0x89, 0xD9]);

        // lea rdx, [rip + hello_str]
        // This instruction starts at after_mov_rbx + 3 = 21, length 7
        // RIP after = 21 + 3 + 7 = err, let me be more careful
        let lea_rdx_offset = code.len(); // 21
        let rip_after_lea = lea_rdx_offset + 7;
        let hello_rva_off = hello_off as i32;
        let disp_hello = hello_rva_off - (rip_after_lea as i32);
        code.extend_from_slice(&[0x48, 0x8D, 0x15]); // lea rdx, [rip+disp32]
        code.extend_from_slice(&disp_hello.to_le_bytes());

        // mov r8d, 16
        code.extend_from_slice(&[0x41, 0xB8, 0x10, 0x00, 0x00, 0x00]);

        // lea r9, [rsp + 0x30]
        code.extend_from_slice(&[0x4C, 0x8D, 0x4C, 0x24, 0x30]);

        // mov qword [rsp+0x20], 0
        code.extend_from_slice(&[0x48, 0xC7, 0x44, 0x24, 0x20, 0x00, 0x00, 0x00, 0x00]);

        // call [rip + disp32] — WriteConsoleA IAT
        let call2_offset = code.len();
        let rip_after_2 = call2_offset + 6;
        let write_iat_off = (iat_off + 8) as i32;
        let disp2 = write_iat_off - (rip_after_2 as i32);
        code.extend_from_slice(&[0xFF, 0x15]);
        code.extend_from_slice(&disp2.to_le_bytes());

        // xor ecx, ecx
        code.extend_from_slice(&[0x31, 0xC9]);

        // call [rip + disp32] — ExitProcess IAT
        let call3_offset = code.len();
        let rip_after_3 = call3_offset + 6;
        let exit_iat_off = (iat_off + 16) as i32;
        let disp3 = exit_iat_off - (rip_after_3 as i32);
        code.extend_from_slice(&[0xFF, 0x15]);
        code.extend_from_slice(&disp3.to_le_bytes());

        // int3 (should not reach here)
        code.push(0xCC);

        // Write code into .text section
        for (i, &b) in code.iter().enumerate() {
            self.data[text_base + i] = b;
        }

        println!("Code size: {} bytes", code.len());
        println!("IAT at file offset {:#x}, RVA {:#x}", text_base + iat_off, iat_rva);
    }

    fn write_u8(&mut self, offset: usize, value: u8) {
        self.data[offset] = value;
    }

    fn write_u16(&mut self, offset: usize, value: u16) {
        let bytes = value.to_le_bytes();
        self.data[offset] = bytes[0];
        self.data[offset + 1] = bytes[1];
    }

    fn write_u32(&mut self, offset: usize, value: u32) {
        let bytes = value.to_le_bytes();
        for i in 0..4 {
            self.data[offset + i] = bytes[i];
        }
    }

    fn write_u64(&mut self, offset: usize, value: u64) {
        let bytes = value.to_le_bytes();
        for i in 0..8 {
            self.data[offset + i] = bytes[i];
        }
    }

    fn write_bytes(&mut self, offset: usize, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            self.data[offset + i] = b;
        }
    }
}
