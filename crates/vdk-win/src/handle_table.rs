use std::collections::HashMap;

#[derive(Debug, Clone)]
pub enum HandleObject {
    File { path: String, position: u64 },
    StdIn,
    StdOut,
    StdErr,
    Heap { base: u64 },
    RegistryKey { hive: vdk_registry::Hive, path: String },
    Module { name: String, base: u64 },
    Thread { id: u32 },
    Event { name: String, signaled: bool },
    Semaphore { count: u32, max_count: u32 },
    FindSearch { entries: Vec<String>, index: usize },
}

pub struct HandleTable {
    next_handle: u64,
    handles: HashMap<u64, HandleObject>,
}

impl HandleTable {
    pub fn new() -> Self {
        let mut ht = Self {
            next_handle: 0x100,
            handles: HashMap::new(),
        };
        // Pre-register standard handles
        ht.handles.insert(0x10, HandleObject::StdIn);
        ht.handles.insert(0x14, HandleObject::StdOut);
        ht.handles.insert(0x18, HandleObject::StdErr);
        ht
    }

    pub fn insert(&mut self, obj: HandleObject) -> u64 {
        let h = self.next_handle;
        self.next_handle += 4;
        self.handles.insert(h, obj);
        h
    }

    pub fn get(&self, handle: u64) -> Option<&HandleObject> {
        self.handles.get(&handle)
    }

    pub fn get_mut(&mut self, handle: u64) -> Option<&mut HandleObject> {
        self.handles.get_mut(&handle)
    }

    pub fn remove(&mut self, handle: u64) -> Option<HandleObject> {
        self.handles.remove(&handle)
    }
}

impl Default for HandleTable {
    fn default() -> Self {
        Self::new()
    }
}
