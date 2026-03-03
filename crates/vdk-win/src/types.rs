pub type HANDLE = u64;
pub type DWORD = u32;
pub type BOOL = u32;
pub type HMODULE = u64;
pub type HKEY = u64;

// Boolean values
pub const TRUE: BOOL = 1;
pub const FALSE: BOOL = 0;

// Invalid handle
pub const INVALID_HANDLE_VALUE: HANDLE = u64::MAX;

// Standard handles
pub const STD_INPUT_HANDLE: DWORD = 0xFFFFFFF6; // -10
pub const STD_OUTPUT_HANDLE: DWORD = 0xFFFFFFF5; // -11
pub const STD_ERROR_HANDLE: DWORD = 0xFFFFFFF4; // -12

// Heap flags
pub const HEAP_ZERO_MEMORY: DWORD = 0x00000008;

// Registry key constants
pub const HKEY_LOCAL_MACHINE: HKEY = 0x80000002;
pub const HKEY_CURRENT_USER: HKEY = 0x80000001;
pub const HKEY_CLASSES_ROOT: HKEY = 0x80000000;

pub const ERROR_SUCCESS: DWORD = 0;
pub const ERROR_FILE_NOT_FOUND: DWORD = 2;
pub const ERROR_NO_MORE_FILES: DWORD = 18;
pub const ERROR_MORE_DATA: DWORD = 234;
pub const ERROR_NO_MORE_ITEMS: DWORD = 259;

// File creation flags
pub const GENERIC_READ: DWORD = 0x80000000;
pub const GENERIC_WRITE: DWORD = 0x40000000;
pub const OPEN_EXISTING: DWORD = 3;
pub const CREATE_ALWAYS: DWORD = 2;
