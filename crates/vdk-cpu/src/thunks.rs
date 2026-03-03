use std::collections::HashMap;

/// Each thunk stub is 16 bytes: mov rax, <id>; jmp rel32; nop
/// Layout: 48 B8 <8-byte id> E9 <4-byte rel32> 90
pub const THUNK_SIZE: usize = 16;
pub const THUNK_PAGE_BASE: u64 = 0x2_0000_0000;

/// Reserved space at the start of the thunk page for the shared trampoline.
pub const TRAMPOLINE_RESERVE: usize = 0x200; // 512 bytes

pub struct ThunkTable {
    next_id: u64,
    /// Maps thunk ID to (dll_name, function_name)
    id_to_name: HashMap<u64, (String, String)>,
    /// Maps (dll_name_lowercase, func_name) to thunk address
    name_to_addr: HashMap<(String, String), u64>,
    /// Maps thunk address to thunk ID (reverse lookup)
    addr_to_id: HashMap<u64, u64>,
    /// Total number of thunks allocated
    count: usize,
    /// Address of the shared trampoline
    trampoline_addr: u64,
}

impl ThunkTable {
    pub fn new() -> Self {
        Self {
            next_id: 1,
            id_to_name: HashMap::new(),
            name_to_addr: HashMap::new(),
            addr_to_id: HashMap::new(),
            count: 0,
            trampoline_addr: THUNK_PAGE_BASE, // shared trampoline at start
        }
    }

    /// Set the address of the shared trampoline (after it's written).
    pub fn set_trampoline_addr(&mut self, addr: u64) {
        self.trampoline_addr = addr;
    }

    /// Register a new thunk for a DLL function. Returns (thunk_address, thunk_bytes).
    pub fn register(&mut self, dll_name: &str, func_name: &str) -> (u64, Vec<u8>) {
        let key = (dll_name.to_lowercase(), func_name.to_string());
        if let Some(&addr) = self.name_to_addr.get(&key) {
            // Already registered, return existing address
            let id = self.addr_to_id[&addr];
            return (addr, self.encode_thunk(id, addr));
        }

        let id = self.next_id;
        self.next_id += 1;
        // Thunks start after the reserved trampoline area
        let addr = THUNK_PAGE_BASE + TRAMPOLINE_RESERVE as u64
            + (self.count as u64) * (THUNK_SIZE as u64);
        self.count += 1;

        self.id_to_name
            .insert(id, (dll_name.to_string(), func_name.to_string()));
        self.name_to_addr.insert(key, addr);
        self.addr_to_id.insert(addr, id);

        (addr, self.encode_thunk(id, addr))
    }

    /// Encode thunk bytes: mov rax, <id>; jmp shared_trampoline; nop
    fn encode_thunk(&self, id: u64, thunk_addr: u64) -> Vec<u8> {
        let mut bytes = Vec::with_capacity(THUNK_SIZE);
        // mov rax, imm64 (10 bytes)
        bytes.push(0x48); // REX.W
        bytes.push(0xB8); // MOV RAX, imm64
        bytes.extend_from_slice(&id.to_le_bytes());
        // jmp rel32 (5 bytes)
        // rel32 = target - (thunk_addr + 10 + 5) = target - (thunk_addr + 15)
        let jmp_offset = self.trampoline_addr as i64 - (thunk_addr as i64 + 15);
        bytes.push(0xE9); // JMP rel32
        bytes.extend_from_slice(&(jmp_offset as i32).to_le_bytes());
        // nop (1 byte) to pad to 16
        bytes.push(0x90);
        bytes
    }

    /// Look up what function a thunk ID corresponds to
    pub fn lookup(&self, id: u64) -> Option<&(String, String)> {
        self.id_to_name.get(&id)
    }

    /// Look up thunk address by DLL and function name
    pub fn get_addr(&self, dll_name: &str, func_name: &str) -> Option<u64> {
        let key = (dll_name.to_lowercase(), func_name.to_string());
        self.name_to_addr.get(&key).copied()
    }

    /// Total bytes needed for all thunks (including trampoline reserve)
    pub fn total_size(&self) -> usize {
        TRAMPOLINE_RESERVE + self.count * THUNK_SIZE
    }

    /// Number of registered thunks
    pub fn count(&self) -> usize {
        self.count
    }
}
