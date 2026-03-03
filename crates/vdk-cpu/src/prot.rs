bitflags::bitflags! {
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct Prot: u32 {
        const NONE  = 0;
        const READ  = 1;
        const WRITE = 2;
        const EXEC  = 4;
        const ALL   = 7; // READ | WRITE | EXEC
    }
}
