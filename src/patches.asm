; inject_sd211 inject_sd230 inject_sd240 inject_sd251 inject_sd260_nocd (big_decrypt)
; inject_sd202_exe inject_sd205_exe inject_sd202_dll (inject_phase1)
; inject_sd205_dll inject_sd211_dll inject_sd211_dll_v2 (file_write)
INCLUDE big_decrypt.asm
; check_bit_table (pe_loader)
; decrypt_imports_v1 decrypt_imports_v2 decrypt_imports_v3 decrypt_imports_v4 demangle_api (import_resolve)
; demangle_imports fix_opcodes fix_calls_v1 fix_calls_v2 fix_calls_v3 fix_calls_v4 fix_calls_v5 fix_calls_loop (relocations)
INCLUDE pe_loader.asm

; Resolves one SafeDisc-obfuscated indirect call site in the target image.
; Input: eax=jump table entry, ebx=base, ecx=call site ptr.
; Converts FF 15 [thunk] (call through IAT) -> FF 15 [real_import_ptr] in-place.
patch_thunk_call:
	sub	eax, ebx
	add	ebx, eax
	add	ecx, eax
	cmp	word ptr [ecx-2h], 15FFh	; must be FF 15 (indirect call)
	jnz	fix_calls_loop
	push	edx
	push	ecx
	mov	eax, ebx
	sub	eax, [sd_imports_ptr]
	xor	edx, edx
	mov	ecx, eax
	mov	edx, offset buf_key_data
	add	edx, 115h
	db	0FFh				; call edx -- encoded to defeat linear disassembly
	db	0D2h
	xor	eax, ecx
	mov	ecx, eax
	sub	edx, 115h
	db	0FFh				; call edx
	db	0D2h
	xor	edx, edx
	xor	eax, ecx
	mov	ecx, 4h
	div	ecx
	mov	eax, edx			; eax = byte index within 4-byte group
	pop	ecx
	pop	edx
	cmp	eax, 2h
	jnc	fix_calls_loop			; only first 2 bytes of each group are valid thunks
	mov	edi, 40h
	mov	eax, [ecx]			; read thunk target address
	sub	eax, [image_base]		; VA -> RVA
; walk section table backwards to find which section this RVA belongs to
scan_section_tbl:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh			; all sections checked, no match
	jz	fix_calls_loop
	cmp	dword ptr [edi+import_lo_rvas], 0h
	jz	scan_section_tbl
	cmp	eax, [edi+import_lo_rvas]		; below section start?
	jl	scan_section_tbl
	cmp	eax, [edi+import_hi_rvas]		; above section end?
	ja	scan_section_tbl
	mov	[section_idx], edi
	shr	dword ptr [section_idx], byte ptr 2h
	sub	eax, [edi+import_lo_rvas]
	shr	eax, byte ptr 2h		; dword index within section
	call	check_bit_table			; verify slot is marked in decryption bitmap
	jz	fix_calls_loop
; scan bitmap for the real export slot -- loops until matching set bit found
find_real_slot:
	push	edx
	push	ecx
	push	eax
	mov	ecx, [edi+import_hi_rvas]
	sub	ecx, [edi+import_lo_rvas]
	shr	ecx, byte ptr 2h		; section size in dwords
	mov	eax, ebx
	sub	eax, [sd_imports_ptr]
	add	eax, [buf_proc_mem]
	xor	edx, edx
	div	ecx
	pop	eax
	sub	eax, edx
	xor	edx, edx
	add	eax, ecx
	div	ecx
	mov	eax, edx
	pop	ecx
	pop	edx
	pusha
	push	eax
	mov	ecx, eax
	shr	ecx, byte ptr 3h		; byte index into bitmap
	mov	edi, offset section_map
	mov	edx, [section_idx]
	mov	edx, [edi+edx*4]
	mov	eax, offset buf_import_rvas
	mov	edx, [eax+edx*4]
	add	edx, [sd_data_rva]
	add	edx, [lpFileData]		; ptr to bitmap byte for this section
	xor	eax, eax
	mov	al, byte ptr [edx+ecx]
	mov	ecx, [esp]
	and	ecx, 7h
	mov	edx, 1h
	shl	edx, cl
	and	eax, edx			; test bit for this slot
	test	eax, eax
	jnz	patch_call_done
	add	esp, 4h
	popa
	jmp	find_real_slot
patch_call_done:
	add	esp, 4h
	popa
	shl	eax, byte ptr 2h
	add	eax, [edi+import_lo_rvas]
	add	eax, [image_base]		; slot RVA -> VA of real import ptr
	mov	[ecx], eax			; patch FF 15 operand in-place
	jmp	fix_calls_loop
; Rebuild EXE: SD 2.02 variant A -- v1 import decrypt, 1 bogus section removed.
rebuild_exe_a:
	pusha
	mov	eax, offset sz_preparing
	call	set_status_text
	popa
	mov	esi, [pPEHdr]
	mov	eax, [proc_loader_va]
	mov	[ep_byte], eax
	mov	eax, [esi+80h]
	mov	[pe_dir_size], eax
	xor	eax, eax
	mov	[esi+0D8h], eax			; clear DataDirectory[11] (BoundImport)
	mov	[esi+0DCh], eax			; clear DataDirectory[12] (IAT)
	call	decrypt_imports_v1
	call	demangle_api
	call	fix_calls_v1
	pusha
	mov	eax, offset sz_removing_data
	call	set_status_text
	popa
	mov	edi, [pPEHdr]
	mov	eax, 28h
	imul	dword ptr [num_sections]
	sub	eax, 28h
	mov	ebx, [eax+edi+10Ch]
	mov	[data_sec_rawoff], ebx
	mov	ebx, 4h
	mov	eax, [file_size]
	sub	eax, [data_sec_rawoff]
	xor	edx, edx
	idiv	ebx
	mov	ecx, eax
	mov	ebx, eax
	imul	ebx, ebx, 4h
	mov	edi, [data_sec_rawoff]
	add	edi, [lpFileData]
	mov	esi, edi
	xor	eax, eax
	rep	stosd
	cmp	edx, 0h
	jz	write_stub_a
	mov	edi, esi
	add	edi, ebx
	mov	ecx, edx
	mov	esi, offset L_00410562
	rep	movsb
; zero the last section header, align, then copy 0x50 bytes of stub code into that slot
write_stub_a:
	mov	edi, [pSectionHdrs]
	mov	eax, 28h
	imul	dword ptr [num_sections]
	sub	ax, 28h
	add	edi, eax
	xor	eax, eax
	mov	ecx, 8h
	rep	stosd
	and	di, 0FFFFFFF0h
	mov	ecx, 50h
	mov	esi, offset L_0040C450		; stub shellcode
	rep	movsb
	mov	esi, [pPEHdr]
	mov	dword ptr [esi+8h], 'seYe'	; IMAGE_FILE_HEADER.TimeDateStamp = 'eYes' (little-endian author signature)
	sub	word ptr [esi+6h], 1h		; NumberOfSections -= 1 (drop bogus SafeDisc section)
	mov	eax, 28h
	imul	dword ptr [num_sections]
	sub	eax, 50h
	jmp	set_output_size
; Rebuild EXE: SD 2.30 variant B -- v1 import decrypt, jump table validation, 2 sections removed.
rebuild_exe_b:
	pusha
	mov	eax, offset sz_preparing
	call	set_status_text
	popa
	mov	esi, [pPEHdr]
	mov	eax, [proc_loader_va]
	mov	[ep_byte], eax
	mov	eax, [esi+80h]
	mov	[pe_dir_size], eax
	xor	eax, eax
	mov	[esi+0D8h], eax
	mov	[esi+0DCh], eax
	mov	eax, [sd_text_rva]
	cmp	[buf_import_tbl], eax		; verify jump table sentinel matches known EP
	jnz	err_jumptable
	call	decrypt_imports_v1
	call	demangle_api
	call	fix_calls_v2
	pusha
	mov	eax, offset sz_fixing_jumptbl
	call	set_status_text
	popa
	mov	esi, [pSectionHdrs]
	mov	ebx, [esi+14h]
	mov	edx, [esi+0Ch]
	add	ebx, [lpFileData]
	sub	ebx, edx
	xor	edx, edx
	mov	eax, [sd_text_size]
	sub	eax, 8h
	mov	ecx, 1Dh
	div	ecx
	mov	edx, [image_base]
	mov	esi, offset buf_import_tbl
	add	esi, 4h
fix_calls_b:
	mov	ecx, [esi]
	add	ecx, ebx
	cmp	byte ptr [ecx-6h], 0E9h
	jz	fix_call_b_ok
	pusha
	mov	eax, offset sz_log_jumptbl_warn
	mov	ebx, ecx
	call	log_hex
	popa
	jmp	fix_call_b_next
fix_call_b_ok:
	mov	word ptr [ecx-6h], 15FFh	; rewrite E9 (jmp) -> FF 15 (indirect call)
	mov	edi, [esi+4h]
	add	edi, edx
	mov	[ecx-4h], edi			; write real IAT slot address
fix_call_b_next:
	add	esi, 8h
	dec	eax
	jnz	fix_calls_b
	jmp	remove_obso_data
; Rebuild EXE: SD 2.40 variant C -- v2 import decrypt, rebase 256-entry table, 2 sections removed.
rebuild_exe_c:
	pusha
	mov	eax, offset sz_preparing
	call	set_status_text
	popa
	mov	esi, [pPEHdr]
	mov	eax, [proc_loader_va]
	mov	[ep_byte], eax
	mov	eax, [esi+80h]
	mov	[pe_dir_size], eax
	xor	eax, eax
	mov	[esi+0D8h], eax
	mov	[esi+0DCh], eax
	mov	eax, [sd_text_rva]
	cmp	[buf_import_tbl], eax
	jnz	err_jumptable
	; rebase the 256-entry import pointer table: subtract (original_base + current_load_base)
	mov	edi, offset buf_import_rvas
	mov	ebx, [sd_text_rva]
	add	ebx, [image_base]
	mov	ecx, 100h
rebase_tbl_c:
	sub	[edi], ebx
	add	edi, 4h
	dec	ecx
	jnz	rebase_tbl_c
	sub	[dw_import_misc], ebx
	call	decrypt_imports_v2
	call	demangle_imports
	pusha
	mov	eax, offset sz_log_after_demangle
	call	log_msg
	mov	eax, offset sz_log_import_base_adj
	mov	ebx, [import_base_adj]
	call	log_hex
	mov	eax, offset sz_log_dw_import_misc
	mov	ebx, [dw_import_misc]
	call	log_hex
	mov	eax, offset sz_log_sd_data_rva_lbl
	mov	ebx, [sd_data_rva]
	call	log_hex
	mov	eax, offset sz_log_bpm_dw0
	mov	ebx, [buf_proc_mem]
	call	log_hex
	mov	eax, offset sz_log_import_lo_rvas
	mov	ebx, offset import_lo_rvas
	mov	ecx, 40h
	call	log_bytes
	mov	eax, offset sz_log_import_hi_rvas
	mov	ebx, offset import_hi_rvas
	mov	ecx, 40h
	call	log_bytes
	mov	eax, offset sz_log_section_map
	mov	ebx, offset section_map
	mov	ecx, 40h
	call	log_bytes
	popa
	call	fix_calls_v3
	pusha
	mov	eax, offset sz_fixing_jumptbl
	call	set_status_text
	popa
	mov	esi, [pSectionHdrs]
	mov	ebx, [esi+14h]
	mov	edx, [esi+0Ch]
	add	ebx, [lpFileData]
	sub	ebx, edx
	xor	edx, edx
	mov	eax, [sd_text_size]
	sub	eax, 8h
	mov	ecx, 1Dh
	div	ecx
	mov	ebp, [sd_text_rva]
	add	ebp, ebx
	mov	edx, [image_base]
	mov	esi, offset buf_import_tbl
	add	esi, 4h
fix_calls_c:
	mov	ecx, [esi]
	test	ecx, ecx
	jz	remove_obso_data
	add	ecx, ebx
	cmp	ecx, ebx
	jl	fix_call_c_next
	jz	fix_call_c_next
	cmp	ecx, ebp
	ja	fix_call_c_next
	cmp	byte ptr [ecx-6h], 0E9h
	jz	fix_call_c_ok
	pusha
	mov	eax, offset sz_log_jumptbl_warn
	mov	ebx, ecx
	call	log_hex
	popa
	jmp	fix_call_c_next
fix_call_c_ok:
	mov	word ptr [ecx-6h], 15FFh
	mov	edi, [esi+4h]
	add	edi, edx
	mov	[ecx-4h], edi
fix_call_c_next:
	add	esi, 8h
	dec	eax
	jnz	fix_calls_c
	jmp	remove_obso_data
; Rebuild EXE: SD 2.51 variant D -- v3 import decrypt, adds fix_indirect_d for FF 25 -> E8 rewrite.
rebuild_exe_d:
	pusha
	mov	eax, offset sz_preparing
	call	set_status_text
	popa
	mov	esi, [pPEHdr]
	mov	eax, [proc_loader_va]
	mov	[ep_byte], eax
	mov	eax, [esi+80h]
	mov	[pe_dir_size], eax
	xor	eax, eax
	mov	[esi+0D8h], eax
	mov	[esi+0DCh], eax
	mov	eax, [sd_text_rva]
	cmp	[buf_import_tbl], eax
	jnz	err_jumptable
	mov	edi, offset buf_import_rvas
	mov	ebx, [sd_text_rva]
	add	ebx, [image_base]
	mov	ecx, 100h
rebase_tbl_d:
	sub	[edi], ebx
	add	edi, 4h
	dec	ecx
	jnz	rebase_tbl_d
	sub	[dw_import_misc], ebx
	call	decrypt_imports_v3
	call	demangle_imports
	call	fix_calls_v4
	pusha
	mov	eax, offset sz_fixing_jumptbl
	call	set_status_text
	popa
	mov	esi, [pSectionHdrs]
	mov	ebx, [esi+14h]
	mov	edx, [esi+0Ch]
	add	ebx, [lpFileData]
	sub	ebx, edx
	xor	edx, edx
	mov	eax, [sd_text_size]
	sub	eax, 8h
	mov	ecx, 1Dh
	div	ecx
	mov	ebp, [sd_text_rva]
	add	ebp, ebx
	mov	edx, [image_base]
	mov	esi, offset buf_import_tbl
	add	esi, 4h
fix_calls_d:
	mov	ecx, [esi]
	test	ecx, ecx
	jz	remove_obso_data
	add	ecx, ebx
	cmp	ecx, ebx
	jl	fix_call_d_next
	jz	fix_call_d_next
	cmp	ecx, ebp
	ja	fix_call_d_next
	cmp	byte ptr [ecx-6h], 0E9h
	jz	fix_call_d_ok
	cmp	byte ptr [ecx-5h], 0E9h
	jz	fix_indirect_d
	pusha
	mov	eax, offset sz_log_jumptbl_warn
	mov	ebx, ecx
	call	log_hex
	popa
	jmp	fix_call_d_next
fix_call_d_ok:
	mov	word ptr [ecx-6h], 15FFh
	mov	edi, [esi+4h]
	add	edi, edx
	mov	[ecx-4h], edi
fix_call_d_next:
	add	esi, 8h
	dec	eax
	jnz	fix_calls_d
	jmp	remove_obso_data
; call site has E9 (jmp) at -5, not -6: scan backwards for the matching FF 25 [ptr],
; then rewrite the E9 as E8 (direct call) pointing to that FF 25's offset.
fix_indirect_d:
	pusha
	mov	eax, ebx
	sub	eax, ecx
	mov	ebx, [esi+4h]
	add	ebx, edx
scan_ff25_d:
	cmp	[eax+ecx], ebx
	jz	check_ff25_d
	inc	eax
	jmp	scan_ff25_d
check_ff25_d:
	cmp	word ptr [eax+ecx-2h], 25FFh	; confirm FF 25 (indirect jmp through ptr)
	jz	patch_to_call_d
	inc	eax
	jmp	scan_ff25_d
patch_to_call_d:
	sub	eax, 2h
	mov	byte ptr [ecx-5h], 0E8h	; E9 (jmp) -> E8 (call)
	mov	[ecx-4h], eax
	popa
	jmp	fix_call_d_next
; Rebuild EXE: SD 2.60 variant E -- v4 import decrypt, adds fix_indirect_e for FF 25 -> E8.
rebuild_exe_e:
	pusha
	mov	eax, offset sz_preparing
	call	set_status_text
	popa
	mov	esi, [pPEHdr]
	mov	eax, [proc_loader_va]
	mov	[ep_byte], eax
	mov	eax, [esi+80h]
	mov	[pe_dir_size], eax
	xor	eax, eax
	mov	[esi+0D8h], eax
	mov	[esi+0DCh], eax
	mov	[L_00410556], eax
	mov	eax, [sd_text_rva]
	cmp	[buf_import_tbl], eax
	jnz	err_jumptable
	mov	edi, offset buf_import_rvas
	mov	ebx, [sd_text_rva]
	add	ebx, [image_base]
	mov	ecx, 100h
rebase_tbl_e:
	sub	[edi], ebx
	add	edi, 4h
	dec	ecx
	jnz	rebase_tbl_e
	sub	[dw_import_misc], ebx
	call	decrypt_imports_v4
	call	demangle_imports
	call	fix_calls_v5
	pusha
	mov	eax, offset sz_fixing_jumptbl
	call	set_status_text
	popa
	mov	eax, [L_00410556]
	test	eax, eax
	jnz	rebuild_exe_f
	mov	esi, [pSectionHdrs]
	mov	ebx, [esi+14h]
	mov	edx, [esi+0Ch]
	add	ebx, [lpFileData]
	sub	ebx, edx
	xor	edx, edx
	mov	eax, [sd_text_size]
	sub	eax, 8h
	mov	ecx, 1Dh
	div	ecx
	mov	ebp, [sd_text_rva]
	add	ebp, ebx
	mov	edx, [image_base]
	mov	esi, offset buf_import_tbl
	add	esi, 4h
fix_calls_e:
	mov	ecx, [esi]
	test	ecx, ecx
	jz	remove_obso_data
	add	ecx, ebx
	cmp	ecx, ebx
	jl	fix_call_e_next
	jz	fix_call_e_next
	cmp	ecx, ebp
	ja	fix_call_e_next
	cmp	byte ptr [ecx-6h], 0E9h
	jz	fix_call_e_ok
	cmp	byte ptr [ecx-5h], 0E9h
	jz	fix_indirect_e
	pusha
	mov	eax, offset sz_log_jumptbl_warn
	mov	ebx, ecx
	call	log_hex
	popa
	jmp	fix_call_e_next
fix_call_e_ok:
	mov	word ptr [ecx-6h], 15FFh
	mov	edi, [esi+4h]
	add	edi, edx
	mov	[ecx-4h], edi
fix_call_e_next:
	add	esi, 8h
	dec	eax
	jnz	fix_calls_e
	jmp	remove_obso_data
fix_indirect_e:
	pusha
	mov	eax, ebx
	sub	eax, ecx
	mov	ebx, [esi+4h]
	add	ebx, edx
scan_ff25_e:
	cmp	[eax+ecx], ebx
	jz	check_ff25_e
	inc	eax
	jmp	scan_ff25_e
check_ff25_e:
	cmp	word ptr [eax+ecx-2h], 25FFh
	jz	patch_to_call_e
	inc	eax
	jmp	scan_ff25_e
patch_to_call_e:
	sub	eax, 2h
	mov	byte ptr [ecx-5h], 0E8h
	mov	[ecx-4h], eax
	popa
	jmp	fix_call_e_next
; Rebuild EXE: SD 2.60 no-CD variant F -- shares import decrypt with E, scan direction reversed for FF 25.
rebuild_exe_f:
	mov	esi, [pSectionHdrs]
	mov	ebx, [esi+14h]
	mov	edx, [esi+0Ch]
	mov	eax, [esi+34h]
	mov	[saved_sec_flags], eax
	add	ebx, [lpFileData]
	sub	ebx, edx
	xor	edx, edx
	mov	eax, [sd_text_size]
	sub	eax, 8h
	mov	ecx, 1Dh
	div	ecx
	mov	ebp, [sd_text_rva]
	add	ebp, ebx
	mov	edx, [image_base]
	mov	esi, offset buf_import_tbl
	add	esi, 4h
fix_calls_f:
	mov	ecx, [esi]
	test	ecx, ecx
	jz	remove_obso_data
	add	ecx, ebx
	cmp	ecx, ebx
	jl	fix_call_f_next
	jz	fix_call_f_next
	cmp	ecx, ebp
	ja	fix_call_f_next
	cmp	byte ptr [ecx-6h], 0E9h
	jz	fix_call_f_ok
	cmp	byte ptr [ecx-5h], 0E9h
	jz	fix_indirect_f
	pusha
	mov	eax, offset sz_log_jumptbl_warn
	mov	ebx, ecx
	call	log_hex
	popa
	jmp	fix_call_f_next
fix_call_f_ok:
	mov	word ptr [ecx-6h], 15FFh
	mov	edi, [esi+4h]
	add	edi, edx
	mov	[ecx-4h], edi
fix_call_f_next:
	add	esi, 8h
	dec	eax
	jnz	fix_calls_f
	jmp	remove_obso_data
fix_indirect_f:
	pusha
	mov	eax, ebx
	sub	eax, ecx
	mov	ebx, [esi+4h]
	add	ebx, edx
	add	eax, [saved_sec_flags]
scan_ff25_f:
	cmp	[eax+ecx], ebx
	jz	check_ff25_f
	dec	eax
	jmp	scan_ff25_f
check_ff25_f:
	cmp	word ptr [eax+ecx-2h], 25FFh
	jz	patch_to_call_f
	dec	eax
	jmp	scan_ff25_f
patch_to_call_f:
	sub	eax, 2h
	mov	byte ptr [ecx-5h], 0E8h
	mov	[ecx-4h], eax
	popa
	jmp	fix_call_f_next
; Rebuild EXE: SD 2.60 no-CD variant G -- same as E+F but adds fix_opcodes pass before fix_calls_v5.
rebuild_exe_g:
	pusha
	mov	eax, offset sz_preparing
	call	set_status_text
	popa
	mov	esi, [pPEHdr]
	mov	eax, [proc_loader_va]
	mov	[ep_byte], eax
	mov	eax, [esi+80h]
	mov	[pe_dir_size], eax
	xor	eax, eax
	mov	[esi+0D8h], eax
	mov	[esi+0DCh], eax
	mov	[L_00410556], eax
	mov	edi, offset buf_import_rvas
	mov	ebx, [sd_text_rva]
	add	ebx, [image_base]
	mov	ecx, 100h
rebase_tbl_g:
	sub	[edi], ebx
	add	edi, 4h
	dec	ecx
	jnz	rebase_tbl_g
	sub	[dw_import_misc], ebx
	call	decrypt_imports_v4
	call	demangle_imports
	call	fix_opcodes
	call	fix_calls_v5
	pusha
	mov	eax, offset sz_fixing_jumptbl
	call	set_status_text
	popa
	jmp	rebuild_exe_f
; Worker thread: loads target file, identifies SD version, dispatches to inject_* or rebuild_*.
; ESP is saved so cleanup_and_reset can unwind regardless of nested pusha/popa.
; UnwrapThreadProc -- worker thread entry. Reads selected file, detects
; SafeDisc version via BogObj marker + EP byte fingerprint, dispatches to
; version-specific inject_*/rebuild_*, then cleans up.
UnwrapThreadProc:
	pusha
	mov	eax, offset sz_log_unwrap_clicked
	call	log_msg
	popa
	pusha
	mov	[saved_esp], esp		; save entry ESP for cleanup unwind
	xor	ebp, ebp
	xor	ebp, 2121A425h			; junk ebp init (anti-disassembly)
	mov	dword ptr [ctx_struct], 1001Fh
	xor	eax, eax
	mov	[api_node_va], eax
	add	ebp, 2121A426h
	; snapshot dialog checkbox state before file dialog takes focus
	push	IDC_RADIO_VER_A			; SD version radio group
	push	dword ptr [hWndMain]
	call	IsDlgButtonChecked
	mov	[ui_ver_a], eax		; save: SD version A selected
	push	IDC_RADIO_OPT_A			; option radio group
	push	dword ptr [hWndMain]
	call	IsDlgButtonChecked
	mov	[ui_opt_a], eax		; save: option A selected
	push	IDC_CHK_OPT			; no-CD checkbox
	push	dword ptr [hWndMain]
	call	IsDlgButtonChecked
	mov	[ui_nocd], eax		; save: no-CD mode
	push	offset L_004104FE		; OPENFILENAME struct
	call	GetOpenFileNameA
	test	eax, eax
	jz	cleanup_and_reset		; user cancelled
	pusha
	mov	dword ptr [bClosing], 1h	; disable close button while processing
	mov	eax, offset sz_reading_file
	call	set_status_text
	popa
	push	offset sz_target_path
	call	CharLowerA			; normalize path case
	push	dword ptr 80h			; FILE_ATTRIBUTE_NORMAL
	push	offset sz_target_path
	call	SetFileAttributesA		; clear read-only before writing output
	push	dword ptr 0h
	push	dword ptr 80h			; FILE_ATTRIBUTE_NORMAL
	push	dword ptr 3h			; OPEN_EXISTING
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 80000000h		; GENERIC_READ
	push	offset sz_target_path
	call	CreateFileA
	cmp	eax, 0FFFFFFFFh
	jz	err_open_file
	mov	[hFileIn], eax		; save source file handle
	push	offset ft_write
	push	offset ft_access
	push	offset ft_creation
	push	eax
	call	GetFileTime			; preserve timestamps -- restored on output file after write
	mov	eax, [hFileIn]
	push	dword ptr 0h
	push	eax
	call	GetFileSize
	mov	[file_size], eax		; file size
	add	eax, 10000h
	and	eax, 3FFF0000h			; round up to 64KB boundary for alloc
	mov	[alloc_size], eax		; alloc size (saved for VirtualFree)
	push	dword ptr 4h			; PAGE_READWRITE
	push	dword ptr 1000h			; MEM_COMMIT
	push	eax
	push	dword ptr 0h
	call	VirtualAlloc
	mov	[lpFileData], eax		; base of file buffer
	test	eax, eax
	jz	err_alloc_mem
	push	dword ptr 0h
	push	offset bytes_read		; bytes read output
	push	dword ptr [file_size]
	push	eax
	push	dword ptr [hFileIn]
	call	ReadFile
	push	dword ptr [hFileIn]
	call	CloseHandle
	mov	eax, [file_size]
	cmp	[bytes_read], eax		; verify full file was read
	jnz	err_read_file
	; validate MZ/PE signatures
	mov	esi, [lpFileData]
	mov	ebx, esi
	add	ebx, [file_size]
	sub	ebx, 4h				; ebx = last safe dword address
	cmp	word ptr [esi], 5A4Dh		; MZ signature
	jnz	err_invalid_pe
	add	esi, [esi+3Ch]			; follow e_lfanew to PE header
	cmp	esi, ebx
	ja	err_invalid_pe
	cmp	dword ptr [esi], 4550h		; PE\0\0 signature
	jnz	err_invalid_pe
	mov	[pPEHdr], esi		; save PE header ptr
	mov	edi, [esi+54h]
	add	edi, [lpFileData]		; export table ptr (used by demangle_api)
	movzx	ecx, word ptr [esi+6h]
	mov	[num_sections], ecx		; NumberOfSections
	mov	eax, [esi+34h]
	mov	[image_base], eax		; ImageBase
	add	eax, [esi+28h]
	mov	[ep_byte], eax		; VA of entry point (low byte fingerprints SD stub version)
	add	esi, 0F8h
	mov	[pSectionHdrs], esi		; ptr to first section header
	; detect .exe vs .dll from file extension (scans buf_filename2 = lowercase copy of path)
	mov	edi, offset buf_filename2
	mov	al, 2Eh				; '.'
find_ext_dot:
	cmp	byte ptr [edi-4h], al
	jz	found_ext_dot
	dec	edi
	jmp	find_ext_dot
found_ext_dot:
	mov	[dw_198F0], edi
	cmp	word ptr [edi-2h], 6C6Ch	; "ll" -> .dll
	jnz	check_dll_ext
	mov	dword ptr [L_0041054E], 1h	; set is_dll flag
	jmp	scan_bogobj
check_dll_ext:
	cmp	word ptr [edi-2h], 6578h	; "xe" -> .exe
	jnz	err_bad_ext
	mov	[L_0041054A], eax
; scan for SafeDisc BogObj marker: signature 'BoG_' (0x5F476F42) at dword-aligned offsets
scan_bogobj:
	pusha
	mov	eax, offset sz_scanning_ver
	call	set_status_text
	mov	eax, offset fmt_log_target_path
	mov	ebx, offset sz_target_path
	call	log_str
	mov	eax, offset sz_log_file_size
	mov	ebx, [file_size]
	call	log_hex
	mov	eax, offset sz_log_image_base
	mov	ebx, [image_base]
	call	log_hex
	mov	eax, offset sz_log_ep_byte
	mov	ebx, [ep_byte]
	call	log_hex
	mov	eax, offset sz_log_num_sections
	mov	ebx, [num_sections]
	call	log_hex
	mov	eax, offset sz_log_is_dll
	mov	ebx, [L_0041054E]
	call	log_hex
	popa
	mov	edi, [lpFileData]
	mov	esi, edi
	add	esi, [file_size]
	sub	esi, 100h			; stop 256 bytes before end
	add	edi, 4h
scan_bogobj_loop:
	cmp	dword ptr [edi], '_GoB'		; 'BoG_' in memory -- SafeDisc marker
	jz	found_bogobj
scan_bogobj_next:
	add	edi, 4h
	cmp	edi, esi
	jl	scan_bogobj_loop
	jmp	err_not_sd2
found_bogobj:
	cmp	dword ptr [edi+10h], 3E79h	; secondary SD2 magic value
	jnz	scan_bogobj_next
	mov	eax, [edi+20h]
	cmp	eax, 0h
	jz	scan_bogobj_next
	mov	[sd_ver_major], eax		; major version (must be 2)
	mov	eax, [edi+24h]
	mov	[sd_ver_minor], eax		; minor version (2/5/10/11/30/40/51/60 decimal)
	mov	eax, [edi+28h]
	mov	[sd_ver_build], eax		; patch level (used for sub-version dispatch)
	pusha
	mov	eax, offset sz_log_sd_ver_major
	mov	ebx, [sd_ver_major]
	call	log_hex
	mov	eax, offset sz_log_sd_ver_minor
	mov	ebx, [sd_ver_minor]
	call	log_hex
	mov	eax, offset sz_log_sd_ver_build
	mov	ebx, [sd_ver_build]
	call	log_hex
	popa
	push	dword ptr [sd_ver_build]
	push	dword ptr [sd_ver_minor]
	push	dword ptr [sd_ver_major]
	push	offset fmt_version
	push	offset ver_str_buf		; version string buffer (e.g. "2.11.0038")
	call	_wsprintfA
	; pad version string to 12 chars with spaces so title bar width stays constant
	mov	esi, offset ver_str_end
find_verstr_end:
	dec	esi
	cmp	byte ptr [esi], 0h
	jz	find_verstr_end
	inc	esi
	mov	[ver_str_end], esi
	sub	esi, offset ver_str_buf
	mov	ecx, 0Ch
	sub	ecx, esi			; remaining chars to fill
	cmp	ecx, 0h
	jl	err_not_sd2
	mov	edi, [ver_str_end]
	mov	esi, offset sz_spaces
	rep	movsb
	mov	eax, [sd_ver_major]
	cmp	eax, 1h
	jz	err_is_sd1			; major == 1: SafeDisc 1, not supported
	cmp	eax, 3h
	jnl	err_nosupp			; major >= 3: SafeDisc 3+, not supported
	; extract last section fields from PE header (SafeDisc appends its section at the end)
	mov	esi, [lpFileData]
	mov	edi, [pPEHdr]
	mov	eax, 28h
	imul	dword ptr [num_sections]
	sub	eax, 28h			; offset of last section header
	mov	ebx, [eax+edi+0DCh]
	mov	[sd_text_rva], ebx		; last section VirtualAddress
	mov	ebx, [eax+edi+0D8h]
	mov	[sd_text_size], ebx		; last section SizeOfRawData
	mov	ebx, [eax+edi+0E4h]
	mov	[sd_data_rva], ebx		; last section PointerToRawData
	mov	ebx, [eax+edi+0E0h]
	mov	[sd_data_size], ebx		; last section VirtualSize
	mov	ebx, [eax+edi+10Ch]
	add	ebx, [eax+edi+108h]
	add	esi, ebx
	mov	[sd_section_base], esi		; ptr to SafeDisc shellcode start in file buffer
	; dispatch on minor version: 2->SD2.02, 5->SD2.05, 10->SD2.10, etc.
	mov	eax, [sd_ver_minor]
	cmp	eax, 2h
	jz	ver_sd202
	cmp	eax, 5h
	jz	ver_sd205
	cmp	eax, 0Ah
	jz	ver_sd210
	cmp	eax, 0Bh
	jz	ver_sd211
	cmp	eax, 1Eh
	jz	ver_sd230
	cmp	eax, 28h
	jz	ver_sd240
	cmp	eax, 33h
	jz	ver_sd251
	cmp	eax, 3Ch
	jz	ver_sd260
	cmp	eax, 46h
	jnl	err_nosupp
	jmp	err_unknown_ver
; Version dispatch blocks follow. Each checks:
;   sd_ver_build = patch level (sub-version within minor)
;   ep_byte low byte = EP VA low byte, fingerprints the SD stub (FDh/4Ah/52h/56h by version)
;   L_0041054E = is_dll flag (1 = DLL, 0 = EXE)
; Matching block copies version string into message, shows warning, then jumps to inject_*.
ver_sd202:
	mov	eax, [sd_ver_build]
	cmp	eax, 28h
	jnz	ver_sd202_other
	mov	eax, [ep_byte]
	cmp	al, 0FDh			; SD 2.02 stub EP byte
	jz	ver_sd202_fd
	cmp	al, 4Ah				; SD 2.11 stub EP byte found in 2.02 binary -> route there
	jz	ver_sd211_exe
	jmp	err_cleaned			; EP byte not recognized: file already cleaned
ver_sd202_fd:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	dll_unsupported
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_clean_prompt
	rep	movsb
	mov	dword ptr [buf_disc_cast], 'tsac'	; 'cast' in memory -- SafeDisc -> SafeCast variant
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_infected_with
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	dword ptr [buf_disc_cast], 'csid'	; 'disc' in memory -- restore
	jmp	inject_sd202_exe
dll_unsupported:
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_safecast_unsupported
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_safecast_prefix
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	cleanup_and_reset
ver_sd202_other:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	dll_unsupported
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_unknown_rev
	rep	movsb
	mov	dword ptr [buf_disc_cast2], 'tsac'	; 'cast' in memory
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_safe_prefix
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	dword ptr [buf_disc_cast2], 'csid'	; 'disc' in memory -- restore
	jmp	inject_sd202_exe
ver_sd205:
	mov	eax, [sd_ver_build]
	cmp	eax, 1Eh
	jnz	ver_sd205_other
	mov	eax, [ep_byte]
	cmp	al, 0FDh
	jnz	err_cleaned
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_clean_prompt
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_infected_with
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	inject_sd202_dll
	jmp	inject_sd205_exe
ver_sd205_other:
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_unknown_rev
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_safe_prefix
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	inject_sd202_dll
	jmp	inject_sd205_exe
ver_sd210:
	pusha
	mov	eax, offset fmt_log_dispatch
	mov	ebx, offset sz_disp_sd205dll
	call	log_str
	popa
	mov	eax, [sd_ver_build]
	cmp	eax, 1Eh
	jnz	ver_sd210_other
	mov	eax, [ep_byte]
	cmp	al, 0FDh
	jnz	err_cleaned
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	dll_sd_unsupp
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_clean_prompt
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_infected_with
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	inject_sd205_dll
dll_sd_unsupp:
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_dll_unsupported
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_dll_protected
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	cleanup_and_reset
ver_sd210_other:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	dll_sd_unsupp
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_unknown_rev
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_safe_prefix
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	inject_sd205_dll
ver_sd211:
	mov	eax, [sd_ver_build]
	cmp	eax, 0Ah
	jz	ver_sd211_4a
	cmp	eax, 14h
	jz	ver_sd211_4a
	cmp	eax, 28h
	jz	ver_sd211_4a
	cmp	eax, 3Ch
	jnz	ver_sd211_other
ver_sd211_4a:
	mov	eax, [ep_byte]
	cmp	al, 4Ah
	jnz	err_cleaned
ver_sd211_exe:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	ver_sd211_dll
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_clean_prompt
	rep	movsb
	mov	dword ptr [buf_disc_cast], 'tsac'	; 'cast' in memory -- SafeDisc -> SafeCast variant
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_infected_with
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	dword ptr [buf_disc_cast], 'csid'	; 'disc' in memory -- restore
	mov	eax, [sd_ver_build]
	cmp	eax, 0Ah
	jz	inject_sd211_dll
	cmp	eax, 14h
	jz	inject_sd211_dll
	jmp	inject_sd211
ver_sd211_other:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	dll_unsupported
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_unknown_rev
	rep	movsb
	mov	dword ptr [buf_disc_cast2], 'tsac'	; 'cast' in memory
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_safe_prefix
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	dword ptr [buf_disc_cast2], 'csid'	; 'disc' in memory -- restore
	mov	eax, [sd_ver_build]
	cmp	eax, 1Eh
	jnl	inject_sd211
	jmp	inject_sd211_dll
ver_sd211_dll:
	mov	eax, [sd_ver_build]
	cmp	eax, 0Ah
	jnz	dll_unsupported
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_clean_prompt
	rep	movsb
	mov	dword ptr [buf_disc_cast], 'tsac'	; 'cast' in memory -- SafeDisc -> SafeCast variant
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_infected_with
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	dword ptr [buf_disc_cast], 'csid'	; 'disc' in memory -- restore
	jmp	inject_sd211_dll_v2
ver_sd230:
	pusha
	mov	eax, offset fmt_log_dispatch
	mov	ebx, offset sz_disp_sd230
	call	log_str
	popa
	mov	eax, [sd_ver_build]
	cmp	eax, 1Eh
	jz	ver_sd230_4a
	cmp	eax, 1Fh
	jz	ver_sd230_4a
	cmp	eax, 21h
	jnz	ver_sd230_other
ver_sd230_4a:
	mov	eax, [ep_byte]
	cmp	al, 4Ah
	jnz	err_cleaned
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	ver_sd230_dll
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_clean_prompt
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_infected_with
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	inject_sd230
ver_sd230_dll:
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_dll_unsupported
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_dll_protected
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	cleanup_and_reset
ver_sd230_other:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	ver_sd230_dll
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_unknown_rev
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_safe_prefix
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	inject_sd230
ver_sd240:
	mov	eax, [sd_ver_build]
	cmp	eax, 0Ah
	jz	ver_sd240_52
	cmp	eax, 0Bh
	jnz	ver_sd240_other
ver_sd240_52:
	mov	eax, [ep_byte]
	cmp	al, 52h
	jnz	err_cleaned
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	ver_sd240_dll
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_clean_prompt
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_infected_with
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	inject_sd240
ver_sd240_dll:
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_dll_unsupported
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_dll_protected
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	cleanup_and_reset
ver_sd240_other:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	ver_sd240_dll
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_unknown_rev
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_safe_prefix
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	inject_sd240
ver_sd251:
	mov	eax, [sd_ver_build]
	cmp	eax, 14h
	jz	ver_sd251_56
	cmp	eax, 15h
	jnz	ver_sd251_other
ver_sd251_56:
	mov	eax, [ep_byte]
	cmp	al, 56h
	jnz	err_cleaned
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	ver_sd251_dll
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_clean_prompt
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_infected_with
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	inject_sd251
ver_sd251_dll:
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_dll_unsupported
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_dll_protected
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	cleanup_and_reset
ver_sd251_other:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	ver_sd251_dll
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_unknown_rev
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_safe_prefix
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	inject_sd251
ver_sd260:
	mov	eax, [sd_ver_build]
	cmp	eax, 34h
	jnz	ver_sd260_other
	mov	eax, [ep_byte]
	cmp	al, 56h
	jnz	err_cleaned
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	ver_sd260_dll
	mov	eax, [ui_nocd]
	test	eax, eax
	jz	ver_sd260_nocd
	mov	dword ptr [dw_bac], 1h
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_nocd_prompt
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_infected_nocd
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	inject_sd260_nocd
ver_sd260_nocd:
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_unwrap_prompt
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_infected_unwrap
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	inject_sd260_nocd
ver_sd260_dll:
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_dll_unsupported
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_dll_protected
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	cleanup_and_reset
ver_sd260_other:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	ver_sd260_dll
	jmp	err_unknown_ver
; Zero the SafeDisc data section, write alignment padding, then copy stub shellcode into that slot.
remove_obso_data:
	pusha
	mov	eax, offset sz_log_rod_enter
	call	log_msg
	mov	eax, offset sz_log_rod_sd_data_rva
	mov	ebx, [sd_data_rva]
	call	log_hex
	mov	eax, offset sz_log_rod_file_size_pre
	mov	ebx, [file_size]
	call	log_hex
	mov	eax, offset sz_log_rod_num_sections
	mov	ebx, [num_sections]
	call	log_hex
	popa
	pusha
	mov	eax, offset sz_removing_data
	call	set_status_text
	popa
	mov	ebx, 4h
	mov	eax, [file_size]
	sub	eax, [sd_data_rva]		; bytes from SD data start to EOF
	xor	edx, edx
	idiv	ebx				; eax = dword count, edx = remainder bytes
	mov	ecx, eax
	mov	ebx, eax
	imul	ebx, ebx, 4h
	mov	edi, [sd_data_rva]
	add	edi, [lpFileData]
	mov	esi, edi
	xor	eax, eax
	rep	stosd				; zero all complete dwords
	cmp	edx, 0h
	jz	pad_last_section
	mov	edi, esi
	add	edi, ebx
	mov	ecx, edx
	mov	esi, offset L_00410562		; alignment padding source
	rep	movsb
pad_last_section:
	mov	edi, [pSectionHdrs]
	mov	eax, 28h
	imul	dword ptr [num_sections]
	sub	ax, 50h
	add	edi, eax
	xor	eax, eax
	mov	ecx, 8h
	rep	stosd				; zero 2nd-to-last section header slot
	and	di, 0FFFFFFF0h			; align to 16 bytes
	mov	ecx, 50h
	mov	esi, offset L_0040C450		; stub shellcode (0x50 bytes)
	rep	movsb
	mov	esi, [pPEHdr]
	mov	dword ptr [esi+8h], 'seYe'	; IMAGE_FILE_HEADER.TimeDateStamp = 'eYes' (little-endian author signature)
	sub	word ptr [esi+6h], 2h		; NumberOfSections -= 2 (drop two bogus SafeDisc sections)
	mov	eax, 28h
	imul	dword ptr [num_sections]
	sub	eax, 78h
; Compute output file size and patch the PE entry point field.
set_output_size:
	mov	[last_section_off], eax
	pusha
	mov	eax, offset sz_log_sos_enter
	call	log_msg
	mov	eax, offset sz_log_sos_last_off
	mov	ebx, [last_section_off]
	call	log_hex
	popa
	mov	ebx, [eax+esi+104h]		; last section VirtualAddress
	mov	ecx, [eax+esi+100h]		; last section VirtualSize (may be 0)
	pusha
	mov	eax, offset sz_log_sos_va
	mov	ebx, [last_section_off]
	add	ebx, esi
	mov	ebx, [ebx+104h]
	call	log_hex
	mov	eax, offset sz_log_sos_vsz
	mov	ebx, [last_section_off]
	add	ebx, esi
	mov	ebx, [ebx+100h]
	call	log_hex
	mov	eax, offset sz_log_sos_rsz
	mov	ebx, [last_section_off]
	add	ebx, esi
	mov	ebx, [ebx+108h]
	call	log_hex
	popa
	test	ecx, ecx
	jnz	set_ep_field
	mov	ecx, [eax+esi+108h]		; fallback: use SizeOfRawData
set_ep_field:
	add	ebx, ecx
	mov	[esi+50h], ebx			; patch AddressOfEntryPoint in optional header
	mov	eax, [ui_ver_a]
	pusha
	mov	eax, offset sz_log_sos_ui_ver_a
	mov	ebx, [ui_ver_a]
	call	log_hex
	popa
	cmp	eax, 1h
	jz	create_output_exe		; SD version A radio -> keep full file
	; truncate output at end of last SD section (strip trailing SD data)
	mov	esi, [pPEHdr]
	mov	eax, [last_section_off]
	mov	ebx, [eax+esi+10Ch]
	add	ebx, [eax+esi+108h]
	mov	[file_size], ebx
	pusha
	mov	eax, offset sz_log_sos_ptr_raw
	mov	ebx, [last_section_off]
	add	ebx, esi
	mov	ebx, [ebx+10Ch]
	call	log_hex
	mov	eax, offset sz_log_sos_new_file_size
	mov	ebx, [file_size]
	call	log_hex
	popa
create_output_exe:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	create_output_dll
	push	dword ptr 0h
	push	dword ptr 80h
	push	dword ptr 2h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 40000000h
	push	offset sz_out_exe
	call	CreateFileA
	jmp	write_and_close
create_output_dll:
	push	dword ptr 0h
	push	dword ptr 80h
	push	dword ptr 2h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 40000000h
	push	offset sz_out_dll
	call	CreateFileA
write_and_close:
	mov	[hFileOut], eax
	pusha
	mov	eax, offset sz_log_sos_hfile
	mov	ebx, [hFileOut]
	call	log_hex
	mov	eax, offset sz_log_sos_lpfd
	mov	ebx, [lpFileData]
	call	log_hex
	mov	eax, offset sz_log_sos_fsize_final
	mov	ebx, [file_size]
	call	log_hex
	popa
	push	eax
	push	dword ptr 0h
	push	offset bytes_read
	push	dword ptr [file_size]
	push	dword ptr [lpFileData]
	push	eax
	call	WriteFile
	mov	ecx, eax			; save WriteFile rc before pusha clobbers eax
	call	GetLastError
	mov	edx, eax			; save GetLastError value
	pusha
	mov	eax, offset sz_log_sos_wf_rc
	mov	ebx, ecx
	call	log_hex
	mov	eax, offset sz_log_sos_bytes_written
	mov	ebx, [bytes_read]
	call	log_hex
	mov	eax, offset sz_log_sos_wf_lasterr
	mov	ebx, edx
	call	log_hex
	popa
	push	offset ft_write
	push	offset ft_access
	push	offset ft_creation
	push	dword ptr [hFileOut]
	call	SetFileTime
	call	CloseHandle
	mov	eax, offset sz_done
	call	set_status_text
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	success_dll_msg
	push	dword ptr 0h
	push	offset sz_Woohoo
	push	offset sz_done_exe
	push	dword ptr 0h
	call	MessageBoxA
	jmp	cleanup_and_reset
success_dll_msg:
	push	dword ptr 0h
	push	offset sz_Woohoo
	push	offset sz_done_dll
	push	dword ptr 0h
	call	MessageBoxA
; Free all resources and restore state so a new file can be processed.
; On both success and error paths, this is the single exit point for UnwrapThreadProc.
cleanup_and_reset:
	; if a process was spawned (inject path), restore the original EP bytes we overwrote
	cmp	dword ptr [L_0041054A], 0h
	jz	free_resources
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1		; 7 original bytes to restore
	push	dword ptr [proc_ep_va]
	push	dword ptr [process_info]	; hProcess
	call	WriteProcessMemory
free_resources:
	push	dword ptr [hHeap]
	call	HeapDestroy
	push	dword ptr 8000h			; MEM_RELEASE
	push	dword ptr [alloc_size]
	push	dword ptr [lpFileData]
	call	VirtualFree
	push	dword ptr [hFileIn]
	call	CloseHandle
	; zero all state buffers and runtime variables
	xor	eax, eax
	mov	ecx, 9Ch
	mov	edi, offset sz_target_path	; 0x9C dwords = path buffer + adjacent vars
	rep	stosd
	mov	ecx, 20h
	mov	edi, offset ver_str_buf
	rep	stosd
	mov	ecx, 4h
	mov	edi, offset buf_api_status
	rep	stosd
	mov	ecx, 24DFh
	mov	edi, offset L_0041056C		; OPENFILENAME + startup_info + process_info area
	rep	stosd
	mov	ecx, 2F1Ah
	mov	edi, offset dw_bec		; large runtime data region
	rep	stosd
	mov	ecx, 29Ah
	mov	edi, offset L_0040D128		; shellcode staging area
	rep	stosd
	; reset self-modifying patches in the inject shellcode back to original offsets
	mov	[L_0040F411], eax
	mov	[L_0040F41D], eax
	mov	[L_0040F43D], eax
	mov	[L_00410556], eax
	mov	[L_0041054A], eax		; clear bIsEXE flag
	mov	[L_0041054E], eax		; clear is_dll flag
	mov	[api_node_va], eax
	mov	byte ptr [buf_main_dll_nl], al
	mov	byte ptr [buf_ctx_loop_nl], al
	mov	byte ptr [L_00410567], al
	mov	dword ptr [L_0040F42E], 344F8h
	mov	dword ptr [L_0040F438], 2F768h
	mov	dword ptr [L_0040F445], 34520h
	mov	dword ptr [L_0040F455], 64FF0h
	mov	dword ptr [L_0040F467], 35000h
	mov	dword ptr [L_0040F477], 66000h
	mov	dword ptr [L_0040F4C9], 7F000h
	mov	dword ptr [L_0040F51B], 0C6880h
	mov	dword ptr [L_00410552], 1h
	mov	dword ptr [L_0041055A], offset buf_tea_input
	mov	dword ptr [L_0041055E], offset buf_dec_ptrs
	mov	eax, offset sz_status_idle
	call	set_status_text
	mov	dword ptr [bClosing], 0h
	mov	esp, [saved_esp]		; restore ESP to pre-pusha value saved at thread entry
	popa
	push	dword ptr [dwThreadId]
	call	CloseHandle
	mov	dword ptr [bThreadRunning], 0h
	jmp	dlg_return_false
; show_error(eax) -- display error MessageBox then clean up and reset
show_error:
	push	dword ptr 0h
	push	offset sz_app_title
	push	eax
	push	dword ptr 0h
	call	MessageBoxA
	jmp	cleanup_and_reset
err_open_file:
	mov	eax, offset sz_err_open
	jmp	show_error
	mov	eax, offset sz_err_no_ep	; unreachable -- dead code after jmp show_error above
	jmp	show_error
err_invalid_pe:
	mov	eax, offset sz_err_not_pe
	jmp	show_error
err_alloc_mem:
	mov	eax, offset sz_err_no_mem
	jmp	show_error
err_read_file:
	mov	eax, offset sz_err_read
	jmp	show_error
err_api_ptrs:
	mov	eax, offset sz_err_no_api
	jmp	show_error
err_loadlib:
	mov	eax, offset sz_err_loadlib
	jmp	show_error
err_decrypt_api:
	mov	eax, offset sz_err_dec_api
	jmp	show_error
err_jumptable:
	mov	eax, offset sz_err_jumptbl
	jmp	show_error
err_main_dll:
	mov	eax, offset sz_err_main_dll
	jmp	show_error
err_2nd_dll:
	mov	eax, offset sz_err_2nd_dll
	jmp	show_error
err_ctx_loop:
	mov	eax, offset sz_err_ctx_loop
	jmp	show_error
err_tea_key:
	mov	eax, offset sz_err_tea_key
	jmp	show_error
err_init_keys:
	mov	eax, offset sz_err_init_keys
	jmp	show_error
err_heap_create:
	mov	eax, offset sz_err_heap_create
	jmp	show_error
err_heap_alloc:
	mov	eax, offset sz_err_heap_alloc
	jmp	show_error
err_not_done:
	mov	eax, offset sz_err_not_done
	jmp	show_error
err_loader:
	mov	eax, offset sz_dialog_strings
	jmp	show_error
err_is_sd1:
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_detected
	rep	movsb
	mov	eax, offset sz_safedisc_prefix
	jmp	show_error
err_cleaned:
	mov	eax, offset sz_already_cleaned
	jmp	show_error
err_bad_ext:
	mov	eax, offset sz_bad_extension
	jmp	show_error
err_nosupp:
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_files_unsupported
	rep	movsb
	mov	eax, offset sz_safedisc_prefix3
	jmp	show_error
err_unknown_ver:
	mov	ecx, 0Ch
	mov	esi, offset ver_str_buf
	mov	edi, offset msg_ver_unsupported
	rep	movsb
	mov	eax, offset sz_safedisc_prefix2
	jmp	show_error
err_not_sd2:
	mov	eax, offset sz_not_sd2
	jmp	show_error
