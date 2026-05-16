; ---- log_data.asm ----------------------------------------------------------
; Data for log.asm.  Format strings, scratch buffer, log file handle.
; Strings here match the Rust port's log labels exactly.

hLogFile LABEL DWORD
	dd	0h
log_bytes_written LABEL DWORD
	dd	0h
log_buf LABEL DWORD
	db	1024 dup(?)
log_buf2 LABEL DWORD
	db	1024 dup(?)
log_readback_buf LABEL DWORD
	db	32 dup(?)
sz_log_filename LABEL DWORD
	db	'safedisc2cleaner-asm.log', 00h
fmt_log_msg LABEL DWORD
	db	'[%08u] %s', 0Dh, 0Ah, 00h
fmt_log_hex LABEL DWORD
	db	'    %s = 0x%08x', 0Dh, 0Ah, 00h
fmt_log_bytes_hdr LABEL DWORD
	db	'    %s =', 00h
fmt_log_bytes_one LABEL DWORD
	db	' %02x', 00h

; ---- Checkpoint label strings ----------------------------------------------
sz_log_unwrap_clicked LABEL DWORD
	db	'=== Unwrap clicked ===', 00h
sz_log_inject_sd230_start LABEL DWORD
	db	'inject_sd230: start', 00h
sz_log_resumed_bp1_wait LABEL DWORD
	db	'waiting for BP1 (safedisc_base in EAX)', 00h
sz_log_bp1_hit LABEL DWORD
	db	'BP1 hit', 00h
sz_log_bp1_timeout LABEL DWORD
	db	'BP1 timeout (target never reached loader)', 00h
sz_log_bp2_wait LABEL DWORD
	db	'waiting for BP2 (safedisc_keys_va in EAX)', 00h
sz_log_bp2_hit LABEL DWORD
	db	'BP2 hit', 00h
sz_log_bp2_timeout LABEL DWORD
	db	'BP2 timeout', 00h
sz_log_bp3_wait LABEL DWORD
	db	'waiting for BP3 (keys init done)', 00h
sz_log_bp3_hit LABEL DWORD
	db	'BP3 hit -- keys ready to read', 00h
sz_log_bp3_timeout LABEL DWORD
	db	'BP3 timeout -- target keys-init code did not reach stub', 00h
sz_log_spawn_fail LABEL DWORD
	db	'spawn_target: CreateProcessA failed', 00h

; ---- Hex value labels ------------------------------------------------------
sz_log_ep_base LABEL DWORD
	db	'ep_base', 00h
sz_log_proc_ep_va LABEL DWORD
	db	'proc_ep_va', 00h
sz_log_bp1_addr LABEL DWORD
	db	'BP1 (loader_va)', 00h
sz_log_bp2_addr LABEL DWORD
	db	'BP2 addr', 00h
sz_log_bp3_addr LABEL DWORD
	db	'BP3 addr (keys+0xE7ED)', 00h
sz_log_sd_base LABEL DWORD
	db	'safedisc_base (ctx_eax)', 00h
sz_log_probe_4e57 LABEL DWORD
	db	'probe at sd_base+0x4E57 (want 0xC483)', 00h
sz_log_raw_ctx_eax LABEL DWORD
	db	'raw ctx_eax', 00h
sz_log_keys_va LABEL DWORD
	db	'safedisc_keys_va (& ~0xF)', 00h
sz_log_f467_pre LABEL DWORD
	db	'L_0040F467 pre-add', 00h
sz_log_f467_post LABEL DWORD
	db	'L_0040F467 post-add (=stub PUSH operand)', 00h
sz_log_stub_dest LABEL DWORD
	db	'stub dest addr (keys+0xE7E0)', 00h
sz_log_stub_readback LABEL DWORD
	db	'stub bytes read back from target', 00h
sz_log_eip_at_timeout LABEL DWORD
	db	'current EIP at timeout', 00h
sz_log_eax_at_timeout LABEL DWORD
	db	'current EAX at timeout', 00h
sz_log_file_size LABEL DWORD
	db	'file_size', 00h
sz_log_image_base LABEL DWORD
	db	'image_base', 00h
sz_log_ep_byte LABEL DWORD
	db	'ep_byte (VA)', 00h
sz_log_num_sections LABEL DWORD
	db	'num_sections', 00h
sz_log_is_dll LABEL DWORD
	db	'is_dll', 00h
sz_log_sd_ver_major LABEL DWORD
	db	'sd_ver_major', 00h
sz_log_sd_ver_minor LABEL DWORD
	db	'sd_ver_minor', 00h
sz_log_sd_ver_build LABEL DWORD
	db	'sd_ver_build', 00h
sz_log_get_last_error LABEL DWORD
	db	'GetLastError', 00h
sz_log_process_info LABEL DWORD
	db	'spawn_target: process_info', 00h
sz_log_h_thread LABEL DWORD
	db	'spawn_target: h_thread', 00h
sz_log_dw_process_id LABEL DWORD
	db	'spawn_target: dwProcessId', 00h

; ---- Additional strings -----------------------------------------------------
sz_log_scan_ver_err LABEL DWORD
	db	'scan_version returned error', 00h
fmt_log_target_path LABEL DWORD
	db	'target: %s', 00h
fmt_log_dispatch LABEL DWORD
	db	'dispatch -> %s', 00h

; Dispatch destination strings (used as %s in fmt_log_dispatch)
sz_disp_sd202exe LABEL DWORD
	db	'Sd202Exe', 00h
sz_disp_sd205exe LABEL DWORD
	db	'Sd205Exe', 00h
sz_disp_sd202dll LABEL DWORD
	db	'Sd202Dll', 00h
sz_disp_sd205dll LABEL DWORD
	db	'Sd205Dll', 00h
sz_disp_sd211 LABEL DWORD
	db	'Sd211', 00h
sz_disp_sd211dll LABEL DWORD
	db	'Sd211Dll', 00h
sz_disp_sd211dllv2 LABEL DWORD
	db	'Sd211DllV2', 00h
sz_disp_sd230 LABEL DWORD
	db	'Sd230', 00h
sz_disp_sd240 LABEL DWORD
	db	'Sd240', 00h
sz_disp_sd251 LABEL DWORD
	db	'Sd251', 00h
sz_disp_sd260nocd LABEL DWORD
	db	'Sd260Nocd', 00h

; ---- inject_sd205_dll checkpoints -------------------------------------------
sz_log_inject_sd205_dll_start LABEL DWORD
	db	'inject_sd205_dll: start', 00h
sz_log_sd205d_bp2_addr LABEL DWORD
	db	'BP2 addr (sd_base+0x19CD)', 00h
sz_log_sd205d_keys_raw LABEL DWORD
	db	'safedisc_keys_va (raw ctx_eax)', 00h
sz_log_sd205d_f42e_post LABEL DWORD
	db	'L_0040F42E post-add', 00h
sz_log_sd205d_f445_post LABEL DWORD
	db	'L_0040F445 post-add', 00h
sz_log_sd205d_f438_post LABEL DWORD
	db	'L_0040F438 post-add', 00h
sz_log_sd205d_f43d LABEL DWORD
	db	'L_0040F43D (sd_base+0x4D02 - (keys+0xF813))', 00h
sz_log_sd205d_stub_dst LABEL DWORD
	db	'stub dest addr (keys+0xF7FE)', 00h
sz_log_sd205d_bp3_addr LABEL DWORD
	db	'BP3 addr (stub+0x25)', 00h
sz_log_jumptbl_warn LABEL DWORD
	db	'stxt774 entry bad opcodes at ecx', 00h
sz_log_sd205d_f445_va LABEL DWORD
	db	'L_0040F445 src VA', 00h
sz_log_l4105e0_first16 LABEL DWORD
	db	'L_004105E0 src (first 16 of 0x100 read)', 00h
sz_log_dw_bec_val LABEL DWORD
	db	'dw_bec (sd_base+0x4C56C)', 00h
sz_log_key_pre LABEL DWORD
	db	'key_block pre-decrypt (read from dw_bec)', 00h
sz_log_key_post LABEL DWORD
	db	'key_block post-decrypt (written to dw_bec)', 00h

; ---- remove_obso_data + set_output_size diagnostics ------------------------
sz_log_rod_enter LABEL DWORD
	db	'remove_obso_data: enter', 00h
sz_log_rod_sd_data_rva LABEL DWORD
	db	'  sd_data_rva', 00h
sz_log_rod_file_size_pre LABEL DWORD
	db	'  file_size pre-zero', 00h
sz_log_rod_num_sections LABEL DWORD
	db	'  num_sections', 00h
sz_log_sos_enter LABEL DWORD
	db	'set_output_size: enter', 00h
sz_log_sos_last_off LABEL DWORD
	db	'  last_off', 00h
sz_log_sos_va LABEL DWORD
	db	'  last_sec_VA', 00h
sz_log_sos_vsz LABEL DWORD
	db	'  last_sec_VSize', 00h
sz_log_sos_rsz LABEL DWORD
	db	'  last_sec_SzRaw', 00h
sz_log_sos_ui_ver_a LABEL DWORD
	db	'  ui_ver_a', 00h
sz_log_sos_ptr_raw LABEL DWORD
	db	'  last_sec_PtrRaw', 00h
sz_log_sos_new_file_size LABEL DWORD
	db	'  new file_size', 00h
sz_log_sos_hfile LABEL DWORD
	db	'  CreateFileA hFile', 00h
sz_log_sos_lpfd LABEL DWORD
	db	'  lp_file_data', 00h
sz_log_sos_fsize_final LABEL DWORD
	db	'  file_size final', 00h
sz_log_sos_wf_rc LABEL DWORD
	db	'  WriteFile rc', 00h
sz_log_sos_bytes_written LABEL DWORD
	db	'  bytes_written', 00h
sz_log_sos_wf_lasterr LABEL DWORD
	db	'  GetLastError after WriteFile', 00h

; ---- demangle_imports / fix_calls_v3 diagnostics --------------------------
sz_log_after_demangle LABEL DWORD
	db	'after demangle_imports:', 00h
sz_log_import_base_adj LABEL DWORD
	db	'  import_base_adj', 00h
sz_log_dw_import_misc LABEL DWORD
	db	'  dw_import_misc', 00h
sz_log_sd_data_rva_lbl LABEL DWORD
	db	'  sd_data_rva', 00h
sz_log_bpm_dw0 LABEL DWORD
	db	'  buf_proc_mem_dw0', 00h
sz_log_import_lo_rvas LABEL DWORD
	db	'  import_lo_rvas[0..16]', 00h
sz_log_import_hi_rvas LABEL DWORD
	db	'  import_hi_rvas[0..16]', 00h
sz_log_section_map LABEL DWORD
	db	'  section_map[0..16]', 00h

; ---- fix_calls_v3 diagnostics ---------------------------------------------
sz_log_fc3_exec_buf LABEL DWORD
	db	'fix_calls: exec_buf', 00h
sz_log_fc3_bkd16 LABEL DWORD
	db	'fix_calls: buf_key_data first 16', 00h
sz_log_fc3_shellcode0 LABEL DWORD
	db	'fix_calls: shellcode at +0', 00h
sz_log_fc3_shellcode115 LABEL DWORD
	db	'fix_calls: shellcode at +0x115', 00h
sz_log_fc3_seen LABEL DWORD
	db	'fix_calls: seen', 00h
sz_log_fc3_accepted LABEL DWORD
	db	'fix_calls: accepted', 00h
fc3_seen_count LABEL DWORD
	dd	0
fc3_accepted_count LABEL DWORD
	dd	0
