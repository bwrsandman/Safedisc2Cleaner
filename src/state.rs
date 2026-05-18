#![cfg(windows)]

use windows_sys::Win32::Foundation::HANDLE;

// Mirrors the global DATA segment layout from variables.asm + openfilename_data.asm.
// All fields are accessed only from the GUI thread or the single unwrap worker thread,
// so a plain Mutex<State> is used. Raw handles are stored as isize (HANDLE).

pub struct State {
    // File I/O.  `lp_file_data` is a heap buffer sized to `alloc_size`
    // (which is >> the on-disk file size to leave room for added section/IAT).
    // `file_size` tracks the logical PE size currently written.
    pub lp_file_data: Vec<u8>,
    pub alloc_size: u32,
    pub file_size: u32,
    pub h_file_in: HANDLE,
    pub h_file_out: HANDLE,
    pub h_file_handle: [HANDLE; 2],
    pub bytes_read: u32,

    // PE header offsets (byte offsets into lp_file_data).
    pub pe_hdr_off: u32,
    pub section_hdrs_off: u32,
    pub num_sections: u32,
    pub image_base: u32,
    pub ep_byte: u32, // VA of entry point (low byte = SD stub fingerprint)

    // File path buffers
    pub sz_target_path: [u8; 256],
    pub buf_filename2: [u8; 256],

    // SafeDisc version info
    pub sd_ver_major: u32,
    pub sd_ver_minor: u32,
    pub sd_ver_build: u32,
    pub ver_str_buf: [u8; 128],
    pub ver_str_end: u32,

    // SafeDisc section info
    pub sd_text_rva: u32,
    pub sd_text_size: u32,
    pub sd_data_rva: u32,
    pub sd_data_size: u32,
    pub sd_section_off: u32, // byte offset into lp_file_data of .sdat end

    // SafeDisc runtime addresses
    pub safedisc_base: u32,
    pub safedisc_keys_va: u32,

    // Process/Thread handles (PROCESS_INFORMATION)
    pub process_info: u32, // hProcess
    pub h_thread: u32,     // hThread
    pub dw_process_id: u32,
    pub dw_thread_id: u32,

    // Thread context (CONTEXT struct, 176 bytes at ctx_struct)
    pub ctx_struct: u32, // ContextFlags field (0x1001F = full context)
    pub ctx_eax: u32,
    pub _ctx_pad1: [u8; 4],
    pub ctx_eip: u32,
    pub _ctx_pad2: [u8; 8],
    pub ctx_esp_area: [u8; 828], // rest of CONTEXT + saved ESP

    // API node walking
    pub api_node_va: u32,
    pub api_entry_va: u32,
    pub api_entry_size: u32,
    pub next_api_va: u32,
    pub api_node_save: u32,
    pub api_chain_head: u32,

    // Runtime breakpoint VA
    pub cur_bp_va: u32,
    pub proc_ep_va: u32,
    pub proc_loader_va: u32,

    // PE directory info
    pub pe_dir_size: u32, // import directory RVA (then file offset after adjust)
    pub import_base_adj: u32,
    pub import_sec_off: u32,
    pub import_sec_size: u32,
    pub import_sec_va: u32,

    // Import walking state
    pub cur_import_ptr: u32,
    pub iat_entry_count: u32,
    pub iat_entry_idx: u32,
    pub import_dll_ptrs: [u32; 16],

    // Import section bounds (for fix_calls)
    pub import_lo_rvas: [u32; 16],
    pub import_hi_rvas: [u32; 16],
    pub buf_256b4: [u32; 7], // kernel32 IAT low bounds
    pub buf_256b8: [u32; 7], // kernel32 IAT high bounds
    pub buf_256d4: [u32; 7], // user32 IAT low bounds
    pub buf_256f0: [u32; 7], // user32 IAT high bounds

    // Section bitmap for import validation
    pub section_map: [u32; 64],
    pub section_idx: u32,
    pub sd_imports_ptr: u32,
    pub sd_text_rva2: u32, // alias used by fix_calls (same as sd_text_rva in context)
    pub sd_data_rva2: u32,
    pub dw_import_misc: u32,
    pub buf_import_tbl: [u32; 256],
    pub buf_import_rvas: [u32; 256],

    // Sort / IAT permutation
    pub sort_iat_base: u32,
    pub sort_iat_count: u32,
    pub sort_shift_bits: u32,
    pub sort_index_tbl: Vec<u32>, // 16KB = 4096 u32
    pub sorted_iat: Vec<u32>,     // 16KB

    // Key material
    pub buf_proc_mem: [u8; 1040],
    pub buf_key_data: [u8; 576],
    pub buf_api_export: [u8; 64],
    pub buf_key_table: [u32; 12],
    pub buf_key_table2: [u32; 12],
    pub dw_b380: u32,
    pub dw_b384: u32,
    pub dw_b388: u32,
    pub dw_b38c: u32,
    pub buf_b39c: [u32; 12],
    pub buf_xor_key1: [u32; 256],
    pub buf_xor_key2: [u32; 256],
    pub buf_xor_key3: [u32; 256],
    pub buf_xor_key4: [u32; 256],
    pub buf_api_decrypt: [u8; 4608],
    pub buf_dec_ptrs: [u32; 128],

    // API struct / EP stub scratch buffer.  walk_api_chain reads 0x190 bytes;
    // inject_sd2xx prelude reads 0x1000 bytes of the entry stub area to find
    // the loader offset.  Size to fit the larger 0x1000 case.
    pub api_struct: [u8; 0x1000],

    // Offsets into api_struct
    pub api_s_field1_off: usize, // +0x04
    pub api_s_next_off: usize,   // +0x08
    pub api_s_flags_off: usize,  // +0x14
    pub api_s_field6_off: usize, // +0x2C
    pub api_rva_off: usize,
    pub api_va_off: usize,
    pub api_s_field9_off: usize,
    pub api_chain_ptr_off: usize,
    pub api_lib_idx_off: usize,
    pub api_lib_key_off: usize,
    pub api_iat_idx_off: usize,
    pub api_struct_data_off: usize,

    // TEA key input buffer
    pub buf_tea_input: [u8; 8],

    // Fix_opcodes state
    pub buf_timestamps: [u8; 96], // 24 bytes state + message
    pub fo_tea_key1: u32,
    pub fo_tea_key2: u32,
    pub buf_context_ext: u32,
    pub dw_data_sec_e8: u32,
    pub data_sec_rawoff: u32,

    // Misc small buffers
    pub buf_tiny1: [u8; 12],
    pub buf_2bytes: u16,
    pub buf_section1: Vec<u8>, // 16KB
    pub buf_section2: Vec<u8>, // 16KB

    // Chain walking
    pub buf_chain_node1: [u8; 44],
    pub buf_chain_node2: [u8; 36],
    pub buf_chain_data: [u8; 168],

    // Self-modifying patch data (runtime-patched byte arrays from patches_data.asm)
    pub patches: Vec<u8>, // copy of PATCHES_DATA, patched at runtime

    // File time preservation
    pub ft_creation: [u64; 1],
    pub ft_access: [u64; 1],
    pub ft_write: [u64; 1],

    // GUI state
    pub h_wnd_main: HANDLE,
    pub h_instance: HANDLE,
    pub h_heap: HANDLE,
    pub lp_file_copy: Vec<u8>,
    pub h_library: HANDLE,
    pub b_about_open: u32,
    pub b_closing: u32,
    pub b_thread_running: u32,
    pub dw_thread_id_ui: u32,

    // Dialog state flags
    pub is_dll: u32,      // L_0041054E
    pub is_exe_flag: u32, // L_0041054A
    pub ui_ver_a: u32,    // radio: version A selected
    pub ui_opt_a: u32,    // radio: option A selected
    pub ui_nocd: u32,     // checkbox: no-CD mode

    // Misc runtime addresses
    pub dw_198F0: u32,
    pub last_section_off: u32,
    pub saved_esp: u32,
    pub proc_sd_off1: u32,
    pub proc_sd_off2: u32,
    pub api_count: [u32; 4],
    pub api_proc_idx: u32,
    pub api_walk_idx: u32,

    // Various small dwords
    pub dw_bec: u32,
    pub dw_bf4: u32,
    pub dw_bf8: u32,
    pub dw_ba4: u32,
    pub dw_ba8: u32,
    pub dw_bac: u32,
    pub dw_b37c: u32,
    pub dw_c3cc: u32,
    pub dw_d5d0: u32,
    pub buf_d5d4: [u32; 2],
    pub buf_d5dc: [u32; 2],
    pub buf_d5e4: [u32; 2],
    pub buf_d5ec: [u32; 2],
    pub buf_d5f4: [u32; 2],
    pub buf_d5fc: [u32; 5],
    pub l_00410556: u32, // patches_data runtime patch target
    pub l_0041054a: u32,
    pub l_0041054e: u32,
    pub l_00410552: u32,
    pub l_004105b4: u32, // hThread handle (alias)
    pub copy_file_size: u32,
    pub saved_sec_flags: u32,
    pub saved_esp2: u32,
}

impl State {
    pub fn new() -> Self {
        use crate::data::PATCHES_DATA;
        let mut s = Self {
            lp_file_data: Vec::new(),
            alloc_size: 0,
            file_size: 0,
            h_file_in: 0,
            h_file_out: 0,
            h_file_handle: [0; 2],
            bytes_read: 0,
            pe_hdr_off: 0,
            section_hdrs_off: 0,
            num_sections: 0,
            image_base: 0,
            ep_byte: 0,
            sz_target_path: [0; 256],
            buf_filename2: [0; 256],
            sd_ver_major: 0,
            sd_ver_minor: 0,
            sd_ver_build: 0,
            ver_str_buf: [0; 128],
            ver_str_end: 0,
            sd_text_rva: 0,
            sd_text_size: 0,
            sd_data_rva: 0,
            sd_data_size: 0,
            sd_section_off: 0,
            safedisc_base: 0,
            safedisc_keys_va: 0,
            process_info: 0,
            h_thread: 0,
            dw_process_id: 0,
            dw_thread_id: 0,
            ctx_struct: 0x1001F,
            ctx_eax: 0,
            _ctx_pad1: [0; 4],
            ctx_eip: 0,
            _ctx_pad2: [0; 8],
            ctx_esp_area: [0; 828],
            api_node_va: 0,
            api_entry_va: 0,
            api_entry_size: 0,
            next_api_va: 0,
            api_node_save: 0,
            api_chain_head: 0,
            cur_bp_va: 0,
            proc_ep_va: 0,
            proc_loader_va: 0,
            pe_dir_size: 0,
            import_base_adj: 0,
            import_sec_off: 0,
            import_sec_size: 0,
            import_sec_va: 0,
            cur_import_ptr: 0,
            iat_entry_count: 0,
            iat_entry_idx: 0,
            import_dll_ptrs: [0; 16],
            import_lo_rvas: [0; 16],
            import_hi_rvas: [0; 16],
            buf_256b4: [0; 7],
            buf_256b8: [0; 7],
            buf_256d4: [0; 7],
            buf_256f0: [0; 7],
            section_map: [0; 64],
            section_idx: 0,
            sd_imports_ptr: 0,
            sd_text_rva2: 0,
            sd_data_rva2: 0,
            dw_import_misc: 0,
            buf_import_tbl: [0; 256],
            buf_import_rvas: [0; 256],
            sort_iat_base: 0,
            sort_iat_count: 0,
            sort_shift_bits: 0,
            sort_index_tbl: vec![0u32; 4096],
            sorted_iat: vec![0u32; 4096],
            buf_proc_mem: [0; 1040],
            buf_key_data: [0; 576],
            buf_api_export: [0; 64],
            buf_key_table: [0; 12],
            buf_key_table2: [0; 12],
            dw_b380: 0,
            dw_b384: 0,
            dw_b388: 0,
            dw_b38c: 0,
            buf_b39c: [0; 12],
            buf_xor_key1: [0; 256],
            buf_xor_key2: [0; 256],
            buf_xor_key3: [0; 256],
            buf_xor_key4: [0; 256],
            buf_api_decrypt: [0; 4608],
            buf_dec_ptrs: [0; 128],
            api_struct: [0; 0x1000],
            api_s_field1_off: 0x04,
            api_s_next_off: 0x08,
            api_s_flags_off: 0x14,
            api_s_field6_off: 0x2C,
            api_rva_off: 0x30,
            api_va_off: 0x34,
            api_s_field9_off: 0x40,
            api_chain_ptr_off: 0x44,
            api_lib_idx_off: 0x50,
            api_lib_key_off: 0x54,
            api_iat_idx_off: 0x70,
            api_struct_data_off: 0x78,
            buf_tea_input: [0; 8],
            buf_timestamps: [0; 96],
            fo_tea_key1: 0,
            fo_tea_key2: 0,
            buf_context_ext: 0,
            dw_data_sec_e8: 0,
            data_sec_rawoff: 0,
            buf_tiny1: [0; 12],
            buf_2bytes: 0,
            buf_section1: vec![0u8; 16384],
            buf_section2: vec![0u8; 16384],
            buf_chain_node1: [0; 44],
            buf_chain_node2: [0; 36],
            buf_chain_data: [0; 168],
            patches: PATCHES_DATA.to_vec(),
            ft_creation: [0],
            ft_access: [0],
            ft_write: [0],
            h_wnd_main: 0,
            h_instance: 0,
            h_heap: 0,
            lp_file_copy: Vec::new(),
            h_library: 0,
            b_about_open: 0,
            b_closing: 0,
            b_thread_running: 0,
            dw_thread_id_ui: 0,
            is_dll: 0,
            is_exe_flag: 0,
            ui_ver_a: 0,
            ui_opt_a: 0,
            ui_nocd: 0,
            dw_198F0: 0,
            last_section_off: 0,
            saved_esp: 0,
            proc_sd_off1: 0,
            proc_sd_off2: 0,
            api_count: [0; 4],
            api_proc_idx: 0,
            api_walk_idx: 0,
            dw_bec: 0,
            dw_bf4: 0,
            dw_bf8: 0,
            dw_ba4: 0,
            dw_ba8: 0,
            dw_bac: 0,
            dw_b37c: 0,
            dw_c3cc: 0,
            dw_d5d0: 0,
            buf_d5d4: [0; 2],
            buf_d5dc: [0; 2],
            buf_d5e4: [0; 2],
            buf_d5ec: [0; 2],
            buf_d5f4: [0; 2],
            buf_d5fc: [0; 5],
            l_00410556: 0,
            l_0041054a: 0,
            l_0041054e: 0,
            l_00410552: 1,
            l_004105b4: 0,
            copy_file_size: 0,
            saved_sec_flags: 0,
            saved_esp2: 0,
        };
        // Init self-modifying patch addresses to their default values
        // (mirrors cleanup_and_reset in patches.asm)
        s.reset_patches();
        s
    }

    pub fn reset_patches(&mut self) {
        use crate::data::*;
        // Restore runtime-patched immediates in patches[] to their initial values
        write_u32(&mut self.patches, L_0040F42E_OFF, 0x0344F8);
        write_u32(&mut self.patches, L_0040F438_OFF, 0x02F768);
        write_u32(&mut self.patches, L_0040F445_OFF, 0x034520);
        write_u32(&mut self.patches, L_0040F455_OFF, 0x064FF0);
        write_u32(&mut self.patches, L_0040F467_OFF, 0x035000);
        write_u32(&mut self.patches, L_0040F477_OFF, 0x066000);
        write_u32(&mut self.patches, L_0040F4C9_OFF, 0x07F000);
        write_u32(&mut self.patches, L_0040F51B_OFF, 0x0C6880);
        self.l_00410552 = 1;
        self.l_00410556 = 0;
        self.l_0041054a = 0;
        self.l_0041054e = 0;
        self.l_004105b4 = 0;
    }

    // Accessor helpers for api_struct fields
    pub fn api_s_field1(&self) -> u32 {
        read_u32(&self.api_struct, self.api_s_field1_off)
    }
    pub fn api_s_next(&self) -> u32 {
        read_u32(&self.api_struct, self.api_s_next_off)
    }
    pub fn api_s_flags(&self) -> u32 {
        read_u32(&self.api_struct, self.api_s_flags_off)
    }
    pub fn api_rva(&self) -> u32 {
        read_u32(&self.api_struct, self.api_rva_off)
    }
    pub fn api_va(&self) -> u32 {
        read_u32(&self.api_struct, self.api_va_off)
    }
    pub fn api_s_field9(&self) -> u32 {
        read_u32(&self.api_struct, self.api_s_field9_off)
    }
    pub fn api_chain_ptr(&self) -> u32 {
        read_u32(&self.api_struct, self.api_chain_ptr_off)
    }
    pub fn api_lib_idx(&self) -> u32 {
        read_u32(&self.api_struct, self.api_lib_idx_off)
    }
    pub fn api_lib_key(&self) -> u32 {
        read_u32(&self.api_struct, self.api_lib_key_off)
    }
    pub fn api_iat_idx(&self) -> u32 {
        read_u32(&self.api_struct, self.api_iat_idx_off)
    }
    pub fn api_struct_data(&self) -> u32 {
        read_u32(&self.api_struct, self.api_struct_data_off)
    }
}


fn read_u32(buf: &[u8], off: usize) -> u32 {
    u32::from_le_bytes(buf[off..off + 4].try_into().unwrap())
}

fn write_u32(buf: &mut [u8], off: usize, val: u32) {
    buf[off..off + 4].copy_from_slice(&val.to_le_bytes());
}
