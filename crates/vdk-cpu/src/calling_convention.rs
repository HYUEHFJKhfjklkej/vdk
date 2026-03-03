use crate::register::RegisterX86;

/// Microsoft x64 ABI argument registers (in order)
pub const ARG_REGS: [RegisterX86; 4] = [
    RegisterX86::RCX,
    RegisterX86::RDX,
    RegisterX86::R8,
    RegisterX86::R9,
];

/// Return value register
pub const RET_REG: RegisterX86 = RegisterX86::RAX;
