use crate::console::ConsoleState;
use crate::handle_table::HandleTable;
use crate::window::WindowManager;
use crate::gdi::GdiSubsystem;
use vdk_fs::VirtualFs;
use vdk_mem::AddressSpace;
use vdk_registry::Registry;
use std::collections::HashMap;

pub struct WinState {
    pub handles: HandleTable,
    pub address_space: AddressSpace,
    pub fs: VirtualFs,
    pub registry: Registry,
    pub last_error: u32,
    pub trace_api: bool,
    pub process_heap: u64,
    pub heap_offset: u64,
    pub next_tls_index: u32,
    pub tls_values: HashMap<u32, u64>,
    pub command_line_a: Option<u64>,
    pub command_line_w: Option<u64>,
    pub modules: HashMap<String, u64>,
    pub exit_code: Option<u32>,
    pub window_manager: Option<WindowManager>,
    pub gdi: Option<GdiSubsystem>,
    pub console: ConsoleState,
    /// Track heap allocations: address -> size (for HeapReAlloc/HeapSize)
    pub heap_allocs: HashMap<u64, u64>,
    /// Track the highest mapped heap address (to avoid re-mapping existing pages)
    pub heap_mapped_end: u64,
    /// The Windows-style path to the main executable (e.g., "C:\\gzdoom\\gzdoom.exe")
    pub exe_path: String,
    /// Command line string to return from GetCommandLineA/W.
    /// If None, defaults to the exe_path.
    pub pe_command_line: Option<String>,
    /// PE image base (for .pdata RVA lookups).
    pub pe_image_base: u64,
    /// PE image size.
    pub pe_image_size: u64,
    /// PE entry point address.
    pub pe_entry_point: u64,
    /// .pdata virtual address (absolute, = image_base + section RVA).
    pub pdata_va: u64,
    /// .pdata size in bytes.
    pub pdata_size: u32,
    /// .rsrc section virtual address (absolute) and size for resource parsing.
    pub rsrc_va: u64,
    pub rsrc_size: u32,
    /// Next OpenGL object ID (for glGen* / glCreate*)
    gl_object_id: u64,
    /// Address in heap where GL strings are stored (allocated on first use)
    pub gl_string_base: u64,
    /// Result of the last SHBrowseForFolderW call: (pidl_address, windows_path)
    pub browse_folder_result: Option<(u64, String)>,
}

impl WinState {
    pub fn new(fs: VirtualFs, registry: Registry) -> Self {
        Self {
            handles: HandleTable::new(),
            address_space: AddressSpace::new(),
            fs,
            registry,
            last_error: 0,
            trace_api: false,
            process_heap: 0x3_0000_0000,
            heap_offset: 0,
            next_tls_index: 0,
            tls_values: HashMap::new(),
            command_line_a: None,
            command_line_w: None,
            modules: HashMap::new(),
            exit_code: None,
            window_manager: None,
            gdi: None,
            console: ConsoleState::new(),
            heap_allocs: HashMap::new(),
            heap_mapped_end: 0x3_0000_0000,
            exe_path: "C:\\program.exe".to_string(),
            pe_command_line: None,
            pe_image_base: 0,
            pe_image_size: 0,
            pe_entry_point: 0,
            pdata_va: 0,
            pdata_size: 0,
            rsrc_va: 0,
            rsrc_size: 0,
            gl_object_id: 1,
            gl_string_base: 0,
            browse_folder_result: None,
        }
    }

    /// Get the next unique GL object ID.
    pub fn gl_next_id(&mut self) -> u64 {
        let id = self.gl_object_id;
        self.gl_object_id += 1;
        id
    }

    /// Initialize the graphics subsystem (WindowManager + GDI).
    /// Call this when DLLs that need graphics are loaded.
    pub fn init_graphics(&mut self) {
        if self.window_manager.is_none() {
            self.window_manager = Some(WindowManager::new());
        }
        if self.gdi.is_none() {
            self.gdi = Some(GdiSubsystem::new());
        }
    }

    /// Link the GDI framebuffer to the WindowManager's framebuffer.
    /// Must be called after a window is shown and the framebuffer is allocated.
    pub fn link_gdi_framebuffer(&mut self) {
        if let Some(ref mut wm) = self.window_manager {
            if let Some(ref mut gdi) = self.gdi {
                if !wm.framebuffer.is_empty() {
                    unsafe {
                        gdi.set_framebuffer(
                            &mut wm.framebuffer as *mut Vec<u32>,
                            wm.fb_width,
                            wm.fb_height,
                        );
                    }
                }
            }
        }
    }

    pub fn register_module(&mut self, name: &str, base: u64) {
        self.modules.insert(name.to_lowercase(), base);
    }

    pub fn get_module_base(&self, name: &str) -> Option<u64> {
        self.modules.get(&name.to_lowercase()).copied()
    }
}
