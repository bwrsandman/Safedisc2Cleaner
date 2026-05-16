; spawn_target
INCLUDE entry.asm
; read_proc_sections decrypt_key_table rva_to_fileofs find_api_table_v1 find_api_table_v2 copy_key_data xor_decrypt_struct walk_api_chain_v1 walk_api_chain_v2 walk_api_chain_v3
INCLUDE pe_scan.asm
; gather_api_info decrypt_api_entries
INCLUDE inject_phase1.asm
; read_and_rebuild
INCLUDE file_write.asm

patch_stack_frame:
	pusha
	mov	[safedisc_base], eax
	popa
	add	dword ptr [esp], 2h
	mov	eax, [esp]
	mov	dword ptr [eax], 558B0D75h
	mov	dword ptr [eax+4h], 458B520Ch
	mov	eax, [safedisc_base]
	mov	[ebp-8h], eax
	cmp	dword ptr [ebp-8h], 0h
	ret
load_via_library:
	push	dword ptr 0h
	push	dword ptr 80h
	push	dword ptr 2h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 40000000h
	push	offset sz_target_path
	call	CreateFileA
	push	eax
	push	dword ptr 0h
	push	offset bytes_read
	push	dword ptr [file_size]
	push	dword ptr [lpFileData]
	push	eax
	call	WriteFile
	call	CloseHandle
	mov	eax, [proc_loader_va]
	sub	eax, [image_base]
	mov	esi, [pPEHdr]
	mov	[esi+28h], eax
	push	offset sz_target_path
	call	LoadLibraryA
	mov	[hLibrary], eax
	test	eax, eax
	jz	err_loadlib
	mov	esi, [pPEHdr]
	mov	[esi+34h], eax
	mov	[image_base], eax
	mov	esi, [pSectionHdrs]
	mov	edi, [lpFileData]
	mov	ebx, [num_sections]
	dec	ebx
find_section_loop:
	cmp	dword ptr [esi], 'adr.'		; '.rda' in memory
	jz	section_loop_next
	cmp	dword ptr [esi], 'adi.'		; '.ida' in memory
	jz	section_loop_next
	mov	eax, [esi+0Ch]
	add	eax, [image_base]
	mov	edx, [esi+14h]
	add	edx, edi
	pusha
	mov	ecx, [esi+10h]
	mov	edi, edx
	mov	esi, eax
	rep	movsb
	popa
section_loop_next:
	add	esi, 28h
	dec	ebx
	jnz	find_section_loop
	mov	esi, [pPEHdr]
	mov	eax, 28h
	imul	dword ptr [num_sections]
	sub	eax, 28h
	mov	ebx, [eax+esi+10Ch]
	add	ebx, edi
	mov	ecx, [ebx+9h]
	mov	edx, [ebx+0Dh]
	mov	[esi+80h], ecx
	mov	[esi+84h], edx
	mov	ebx, [eax+esi+10Ch]
	add	ebx, [eax+esi+108h]
	add	edi, ebx
	mov	esi, [safedisc_base]
	add	esi, 28F70h
	mov	ecx, 10h
	push	edi
	mov	edi, offset buf_proc_mem
	rep	movsb
	pop	edi
	mov	esi, [safedisc_base]
	add	esi, 1000h
	mov	ecx, 2D000h
	push	edi
	rep	movsb
	pop	edi
	lea	edx, [edi+2D000h]
	mov	esi, edi
	mov	ebx, edi
	call	find_api_table_v1
	mov	esi, ebx
	mov	edi, offset buf_api_export
	mov	ecx, 20h
	rep	movsb
	push	dword ptr [hLibrary]
	call	FreeLibrary
	push	dword ptr 0h
	push	dword ptr 80h
	push	dword ptr 2h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 40000000h
	push	offset sz_target_path
	call	CreateFileA
	mov	[hFileHandle], eax
	push	eax
	push	dword ptr 0h
	push	offset bytes_read
	push	dword ptr [file_size]
	push	dword ptr [lpFileCopy]
	push	eax
	call	WriteFile
	push	offset ft_write
	push	offset ft_access
	push	offset ft_creation
	push	dword ptr [hFileHandle]
	call	SetFileTime
	call	CloseHandle
	jmp	rebuild_exe_a
; inject_sd211 -- SafeDisc 2.1.1 EXE injection: spawn target suspended,
; read entry stub, install INT3 breakpoint, poll thread context until hit,
; extract decrypted loader VA + keys, then hand off to gather_api_info
inject_sd211:
	call	spawn_target
	mov	eax, [ep_byte]
	sub	eax, 4Ah
	push	dword ptr 0h
	push	dword ptr 1000h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	edi, offset api_struct
	mov	ecx, 0BAh
	mov	eax, [edi+ecx]
	mov	ebx, [ep_byte]
	sub	ebx, 4Ah
	lea	ebx, [ecx+ebx+4h]
	add	ebx, eax
	mov	[proc_loader_va], ebx
	dec	ecx
	add	ecx, [ep_byte]
	sub	ecx, 4Ah
	mov	[proc_ep_va], ecx
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ecx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [ep_byte]
	sub	eax, 4Ah
	add	eax, 0E0Bh
	mov	ebx, eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset buf_2bytes
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	cmp	word ptr [buf_2bytes], 4589h
	jz	sd211_adj_ep
	add	ebx, 15Fh
sd211_adj_ep:
	mov	[cur_bp_va], ebx
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr [L_004105B4]
	call	ResumeThread
sd211_wait_ep1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_main_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd211_ep1_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd211_wait_ep1
sd211_ep1_hit:
	mov	ebx, [ctx_eax]
	mov	[safedisc_base], ebx
	mov	eax, [ep_byte]
	sub	eax, 4Ah
	add	eax, 91h
	push	dword ptr 0h
	push	dword ptr 1h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	pusha
	mov	eax, offset sz_waiting
	call	set_status_text
	popa
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3EE
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	[cur_bp_va], ebx
sd211_wait_ep2:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_not_done
	mov	eax, [ctx_eip]
	cmp	eax, [proc_ep_va]
	jz	sd211_ep2_hit
	push	dword ptr 400h
	call	Sleep
	jmp	sd211_wait_ep2
sd211_ep2_hit:
	mov	eax, [safedisc_base]
	add	eax, 28F48h
	jmp	read_and_rebuild
; inject_sd230 -- SafeDisc 2.3.0 EXE injection: 5-phase XOR key derivation
; (sd230_xor1..5) blends key_table pairs into buf_xor_key2/3 ; 3-stage breakpoint sequence
inject_sd230:
	pusha
	mov	eax, offset sz_log_inject_sd230_start
	call	log_msg
	popa
	mov	byte ptr [buf_main_dll_nl], 0Ah
	mov	dword ptr [buf_api_status], ' ...'	; '... ' in memory (status suffix)
	call	spawn_target
	mov	eax, [ep_byte]
	sub	eax, 4Ah
	push	dword ptr 0h
	push	dword ptr 1000h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	edi, offset api_struct
	mov	ecx, 0BAh
	mov	eax, [edi+ecx]
	mov	ebx, [ep_byte]
	sub	ebx, 4Ah
	lea	ebx, [ecx+ebx+4h]
	add	ebx, eax
	mov	[proc_loader_va], ebx
	dec	ecx
	add	ecx, [ep_byte]
	sub	ecx, 4Ah
	mov	[proc_ep_va], ecx
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ecx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [ep_byte]
	sub	eax, 4Ah
	add	eax, 0E0Bh
	mov	[cur_bp_va], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	pusha
	mov	eax, offset sz_log_ep_base
	mov	ebx, [ep_byte]
	sub	ebx, 4Ah
	call	log_hex
	mov	eax, offset sz_log_proc_ep_va
	mov	ebx, [proc_ep_va]
	call	log_hex
	mov	eax, offset sz_log_bp1_addr
	mov	ebx, [cur_bp_va]
	call	log_hex
	popa
	push	dword ptr [L_004105B4]
	call	ResumeThread
	pusha
	mov	eax, offset sz_log_resumed_bp1_wait
	call	log_msg
	popa
sd230_wait_ep1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_main_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd230_ep1_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd230_wait_ep1
sd230_ep1_hit:
	pusha
	mov	eax, offset sz_log_bp1_hit
	call	log_msg
	popa
	mov	ebx, [ctx_eax]
	mov	[safedisc_base], ebx
	pusha
	mov	eax, offset sz_log_sd_base
	mov	ebx, [safedisc_base]
	call	log_hex
	popa
	add	ebx, 4E57h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset buf_2bytes
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	pusha
	mov	eax, offset sz_log_probe_4e57
	xor	ebx, ebx
	mov	bx, word ptr [buf_2bytes]
	call	log_hex
	popa
	cmp	word ptr [buf_2bytes], 0C483h
	jz	sd230_write_bp2
	add	ebx, 50h
sd230_write_bp2:
	pusha
	mov	eax, offset sz_log_bp2_addr
	call	log_hex
	popa
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3EE
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	[cur_bp_va], ebx
	pusha
	mov	eax, offset sz_log_bp2_wait
	call	log_msg
	popa
sd230_wait_ep2:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_2nd_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd230_ep2_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd230_wait_ep2
sd230_ep2_hit:
	pusha
	mov	eax, offset sz_log_bp2_hit
	call	log_msg
	mov	eax, offset sz_log_raw_ctx_eax
	mov	ebx, [ctx_eax]
	call	log_hex
	popa
	mov	ebx, [ctx_eax]
	and	bx, 0FFFFFFF0h
	mov	[safedisc_keys_va], ebx
	pusha
	mov	eax, offset sz_log_keys_va
	mov	ebx, [safedisc_keys_va]
	call	log_hex
	mov	eax, offset sz_log_f467_pre
	mov	ebx, [L_0040F467]
	call	log_hex
	popa
	pusha
	mov	eax, offset sz_creating_keys
	call	set_status_text
	popa
	mov	eax, [safedisc_keys_va]
	mov	ebx, eax
	add	[L_0040F467], eax
	pusha
	mov	eax, offset sz_log_f467_post
	mov	ebx, [L_0040F467]
	call	log_hex
	popa
	add	ebx, 0E7E0h
	pusha
	mov	eax, offset sz_log_stub_dest
	call	log_hex
	popa
	push	dword ptr 0h
	push	dword ptr 0Fh
	push	offset L_0040F466
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F400
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	add	ebx, 0Dh
	mov	[cur_bp_va], ebx
	pusha
	mov	eax, offset sz_log_bp3_addr
	mov	ebx, [cur_bp_va]
	call	log_hex
	; Read back stub bytes to verify what's actually in target memory
	push	dword ptr 0h
	push	dword ptr 0Fh
	push	offset log_readback_buf
	mov	eax, [cur_bp_va]
	sub	eax, 0Dh				; back to stub base
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, offset sz_log_stub_readback
	mov	ebx, offset log_readback_buf
	mov	ecx, 0Fh
	call	log_bytes
	mov	eax, offset sz_log_bp3_wait
	call	log_msg
	popa
sd230_wait_keys:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_init_keys
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd230_keys_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd230_wait_keys
sd230_keys_hit:
	pusha
	mov	eax, offset sz_log_bp3_hit
	call	log_msg
	popa
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset buf_key_table2
	push	dword ptr [L_0040F467]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [safedisc_keys_va]
	add	ebx, 26039h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_c3cc
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [dw_c3cc]
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key2
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key3
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key4
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	; Phase 1: seed primary key bank with constant 0x59416F75 (512 dwords)
	mov	edi, offset buf_xor_key2
	mov	eax, 59416F75h			; key bank seed constant
	mov	ecx, 1FFh
sd230_xor1:
	xor	[edi+ecx*4], eax
	dec	ecx
	jns	sd230_xor1
	mov	esi, offset buf_key_table2
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
sd230_xor2:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	sd230_xor2
	mov	edi, offset buf_xor_key3
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
sd230_xor3:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	sd230_xor3
	mov	edi, offset buf_xor_key2
	mov	ecx, 7F0h
sd230_xor4:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	sd230_xor4
	add	esi, 10h
	mov	ecx, 7F0h
sd230_xor5:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	sd230_xor5
	mov	edi, offset buf_api_decrypt
	mov	ecx, 40h
	mov	eax, 0A5A5A5A5h
	rep	stosd
	mov	eax, 2E900h
	add	eax, [safedisc_keys_va]
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset api_node_va
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [safedisc_keys_va]
	call	walk_api_chain_v1
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 100h
	push	offset buf_api_decrypt
	push	dword ptr [api_chain_ptr]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	ebx, [safedisc_base]
	add	ebx, 63200h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_d5d0
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset dw_d5d0
	push	dword ptr [dw_d5d0]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [buf_d5dc]
	add	ebx, 20h
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset dw_d5d0
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key2
	push	dword ptr [buf_d5dc]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key3
	push	dword ptr [buf_d5ec]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key4
	push	dword ptr [buf_d5fc]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [safedisc_base]
	add	[L_0040F455], eax
	add	eax, 2BE86h
	push	dword ptr 0h
	push	dword ptr 13h
	push	offset L_0040F453
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F406
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	pusha
	mov	eax, offset sz_decrypting
	call	set_status_text
	popa
sd230_wait_api:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_ctx_loop
	mov	eax, [ctx_eip]
	cmp	eax, [proc_ep_va]
	jz	sd230_api_hit
	push	dword ptr 400h
	call	Sleep
	jmp	sd230_wait_api
sd230_api_hit:
	call	read_proc_sections
	pusha
	mov	eax, offset sz_gather_rebuild
	call	set_status_text
	popa
	mov	eax, [safedisc_base]
	add	eax, 64FF0h
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset buf_proc_mem
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 4397Eh
	push	dword ptr 0h
	push	dword ptr 22Ah
	push	offset buf_key_data
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 1000h
	push	dword ptr 0h
	push	dword ptr 60000h
	push	ebx
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	lea	edx, [ebx+60000h]
	mov	esi, ebx
	call	find_api_table_v2
	mov	esi, ebx
	mov	edi, offset buf_api_export
	mov	ecx, 40h
	rep	movsb
	mov	eax, [safedisc_base]
	add	eax, 58458h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_import_tbl
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 63194h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset cur_bp_va
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_import_rvas
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 63190h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_import_misc
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 56D18h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset api_node_va
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	cmp	dword ptr [api_node_va], 0h
	jz	rebuild_exe_d
	pusha
	mov	eax, offset sz_decrypting_api
	call	set_status_text
	popa
	mov	eax, [safedisc_base]
	add	eax, 24029h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [pPEHdr]
	mov	word ptr [eax-4h], 0h
sd230_read_api_loop:
	mov	eax, [pPEHdr]
	mov	word ptr [eax-2h], 0AD2Bh
	inc	word ptr [eax-4h]
	mov	eax, [api_node_va]
	add	eax, [image_base]
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	call	xor_decrypt_struct
	mov	eax, [api_s_next]
	mov	[next_api_va], eax
	mov	eax, [api_rva]
	add	eax, [image_base]
	mov	ebx, [api_va]
	mov	[L_0040F3E8], eax
	mov	[api_entry_va], eax
	mov	[api_entry_size], ebx
	lea	eax, [eax+ebx+10h]
	mov	[L_0040F3E3], eax
	mov	eax, [safedisc_base]
	add	eax, 24020h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 0Dh
	push	offset L_0040F3E2
	push	dword ptr [proc_ep_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
sd230_wait_api_ep:
	push	dword ptr 1h
	call	Sleep
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_decrypt_api
	mov	eax, [ctx_eip]
	mov	ebx, [safedisc_base]
	add	ebx, 24020h
	cmp	eax, ebx
	jz	sd230_api_ep_hit
	jmp	sd230_wait_api_ep
sd230_api_ep_hit:
	mov	eax, [ctx_esp_area]
	push	dword ptr 0h
	push	dword ptr 8h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [api_s_field1]
	cmp	eax, [api_entry_va]
	jz	sd230_decrypt_api
	mov	eax, [safedisc_base]
	add	eax, 24029h
	mov	[ctx_eip], eax
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	sd230_wait_api_ep
sd230_decrypt_api:
	call	rva_to_fileofs
	push	dword ptr 0h
	push	dword ptr [api_entry_size]
	push	edx
	push	dword ptr [api_entry_va]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [next_api_va]
	test	eax, eax
	jz	sd230_api_done
	mov	[api_node_va], eax
	mov	eax, [api_node_save]
	mov	[ctx_esp_area], eax
	mov	eax, [proc_ep_va]
	mov	[ctx_eip], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	sd230_read_api_loop
sd230_api_done:
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [api_entry_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 24020h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	dword ptr [L_0041054A], 0h
	jmp	rebuild_exe_d
; inject_sd240 -- SafeDisc 2.4.0 EXE injection: 5-const XOR seed
; (0x9CFE94E0 ^ 0xD78A3FE9 ^ 0xA167D52E ^ 0xAB3E1BFC ^ 0x3D42A236) feeds key derivation
inject_sd240:
	mov	byte ptr [buf_main_dll_nl], 0Ah
	call	spawn_target
	mov	eax, [ep_byte]
	sub	eax, 52h
	push	dword ptr 0h
	push	dword ptr 1000h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	edi, offset api_struct
	mov	ecx, 0F2h
	mov	eax, [edi+ecx]
	mov	ebx, [ep_byte]
	sub	ebx, 52h
	lea	ebx, [ecx+ebx+4h]
	add	ebx, eax
	mov	[proc_loader_va], ebx
	dec	ecx
	add	ecx, [ep_byte]
	sub	ecx, 52h
	mov	[proc_ep_va], ecx
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ecx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [ep_byte]
	sub	eax, 52h
	add	eax, 0E43h
	mov	[cur_bp_va], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr [L_004105B4]
	call	ResumeThread
sd240_wait_ep1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_main_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd240_ep1_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd240_wait_ep1
sd240_ep1_hit:
	mov	ebx, [ctx_eax]
	mov	[safedisc_base], ebx
	add	ebx, 5327h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	esi, [safedisc_base]
	lea	eax, [esi+24CF8h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	lea	eax, [esi+25209h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	lea	eax, [esi+252F5h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3EE
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	[cur_bp_va], ebx
sd240_wait_ep2:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_2nd_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd240_ep2_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd240_wait_ep2
sd240_ep2_hit:
	mov	ebx, [ctx_eax]
	and	bx, 0FFFFFFF0h
	mov	[safedisc_keys_va], ebx
	pusha
	mov	eax, offset sz_creating_keys
	call	set_status_text
	popa
	mov	eax, [safedisc_base]
	mov	ebx, [safedisc_keys_va]
	add	[L_0040F477], eax
	add	ebx, 12859h
	push	dword ptr 0h
	push	dword ptr 52h
	push	offset L_0040F475
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F400
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	add	ebx, 4Bh
	mov	[cur_bp_va], ebx
sd240_wait_ep3:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_init_keys
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd240_ep3_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd240_wait_ep3
sd240_ep3_hit:
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset buf_key_table2
	push	dword ptr [L_0040F477]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset buf_b39c
	push	dword ptr [dw_b37c]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [safedisc_keys_va]
	add	ebx, 2B039h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_c3cc
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [dw_c3cc]
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key2
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key3
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key4
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	edi, offset buf_xor_key2
	mov	eax, 9CFE94E0h
	xor	eax, 0D78A3FE9h
	xor	eax, 0A167D52Eh
	xor	eax, 0AB3E1BFCh
	xor	eax, 3D42A236h
	mov	ecx, 1FFh
sd240_read_api_loop:
	xor	[edi+ecx*4], eax
	dec	ecx
	jns	sd240_read_api_loop
	mov	eax, [dw_b380]
	xor	eax, [dw_b384]
	xor	eax, [dw_b388]
	xor	eax, [dw_b38c]
	mov	ecx, 1FFh
sd240_wait_api_ep:
	xor	[edi+ecx*4], eax
	dec	ecx
	jns	sd240_wait_api_ep
	mov	esi, offset buf_key_table2
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
sd240_api_ep_hit:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	sd240_api_ep_hit
	mov	edi, offset buf_xor_key3
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
sd240_decrypt_api:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	sd240_decrypt_api
	mov	edi, offset buf_xor_key2
	mov	ecx, 7F0h
sd240_api_loop:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	sd240_api_loop
	add	esi, 10h
	mov	ecx, 7F0h
sd240_api_done:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	sd240_api_done
	mov	esi, offset buf_b39c
	mov	ecx, 7F8h
	lodsd
	xchg	eax, ebx
	lodsd
sd240_xor1:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	sd240_xor1
	mov	ecx, 7F8h
	lodsd
	xchg	eax, ebx
	lodsd
sd240_xor2:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	sd240_xor2
	mov	ecx, 7F0h
sd240_xor3:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	sd240_xor3
	add	esi, 10h
	mov	ecx, 7F0h
sd240_xor4:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	sd240_xor4
	mov	edi, offset buf_api_decrypt
	mov	ecx, 80h
	mov	eax, 0A5A5A5A5h
	rep	stosd
	mov	eax, 2F3F8h
	mov	[api_node_va], eax
	mov	ebx, [safedisc_keys_va]
	call	walk_api_chain_v2
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [api_s_field5]
	shl	eax, byte ptr 2h
	push	dword ptr 0h
	push	eax
	push	offset buf_api_decrypt
	push	dword ptr [api_chain_ptr]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	edi, offset buf_api_decrypt
	mov	ecx, 80h
	mov	eax, 0A5A5A5A5h
	rep	stosd
	mov	eax, 5B400h
	mov	[api_node_va], eax
	mov	ebx, [safedisc_base]
	call	walk_api_chain_v2
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [api_s_field5]
	shl	eax, byte ptr 2h
	push	dword ptr 0h
	push	eax
	push	offset buf_api_decrypt
	push	dword ptr [api_chain_ptr]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	ebx, [safedisc_base]
	add	ebx, 65280h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_d5d0
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset dw_d5d0
	push	dword ptr [dw_d5d0]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [buf_d5dc]
	add	ebx, 20h
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset dw_d5d0
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key2
	push	dword ptr [buf_d5d4]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key3
	push	dword ptr [buf_d5e4]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key4
	push	dword ptr [buf_d5f4]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [safedisc_keys_va]
	add	eax, 3700h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_0040F3F4
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 7ED0h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_0040F3F4
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	pusha
	mov	eax, offset sz_decrypting
	call	set_status_text
	popa
	mov	ebx, [safedisc_base]
	add	ebx, 1FC5h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F408
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
sd240_xor5:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_tea_key
	mov	eax, [ctx_eip]
	cmp	eax, ebx
	jz	sd240_xor6
	push	dword ptr 1h
	call	Sleep
	jmp	sd240_xor5
sd240_xor6:
	mov	eax, [ctx_eax]
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset buf_proc_mem
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3FC
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
sd240_xor7:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_ctx_loop
	mov	eax, [ctx_eip]
	cmp	eax, [proc_ep_va]
	jz	sd240_copy_key
	push	dword ptr 400h
	call	Sleep
	jmp	sd240_xor7
sd240_copy_key:
	call	read_proc_sections
	pusha
	mov	eax, offset sz_gather_rebuild
	call	set_status_text
	popa
	mov	eax, [safedisc_base]
	add	eax, 4493Eh
	push	dword ptr 0h
	push	dword ptr 22Ah
	push	offset buf_key_data
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 5AF34h
	push	dword ptr 0h
	push	dword ptr 100h
	push	offset buf_xor_key1
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	call	copy_key_data
	mov	esi, ebx
	mov	edi, offset buf_api_export
	mov	ecx, 40h
	rep	movsb
	mov	eax, [safedisc_base]
	add	eax, 5A4C8h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_import_tbl
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 65214h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset cur_bp_va
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_import_rvas
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 65210h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_import_misc
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 58D18h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset api_node_va
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	cmp	dword ptr [api_node_va], 0h
	jz	rebuild_exe_e
	mov	dword ptr [proc_sd_off1], 25706h
	mov	dword ptr [proc_sd_off2], 256FDh
	mov	eax, [ui_opt_a]
	cmp	eax, 1h
	jz	decrypt_api_entries
	jmp	gather_api_info
; inject_sd251 -- SafeDisc 2.5.1 EXE injection: calls decrypt_key_table()
; before walking API chain (vs inline derivation in earlier versions)
inject_sd251:
	mov	byte ptr [buf_main_dll_nl], 0Ah
	call	spawn_target
	mov	eax, [ep_byte]
	sub	eax, 56h
	push	dword ptr 0h
	push	dword ptr 1000h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	edi, offset api_struct
	mov	ecx, 0F6h
	mov	eax, [edi+ecx]
	mov	ebx, [ep_byte]
	sub	ebx, 56h
	lea	ebx, [ecx+ebx+4h]
	add	ebx, eax
	mov	[proc_loader_va], ebx
	dec	ecx
	add	ecx, [ep_byte]
	sub	ecx, 56h
	mov	[proc_ep_va], ecx
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ecx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [ep_byte]
	sub	eax, 56h
	add	eax, 0E4Eh
	mov	[cur_bp_va], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr [L_004105B4]
	call	ResumeThread
sd251_wait_ep1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_main_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd251_ep1_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd251_wait_ep1
sd251_ep1_hit:
	mov	ebx, [ctx_eax]
	mov	[safedisc_base], ebx
	add	ebx, 571Ch
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	esi, [safedisc_base]
	lea	eax, [esi+27208h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	lea	eax, [esi+27719h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	lea	eax, [esi+27805h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3EE
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	[cur_bp_va], ebx
sd251_adj_ep:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_2nd_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd251_wait_ep2
	push	dword ptr 100h
	call	Sleep
	jmp	sd251_adj_ep
sd251_wait_ep2:
	mov	ebx, [ctx_eax]
	and	bx, 0FFFFFFF0h
	mov	[safedisc_keys_va], ebx
	pusha
	mov	eax, offset sz_creating_keys
	call	set_status_text
	popa
	mov	eax, [safedisc_base]
	mov	ebx, [safedisc_keys_va]
	add	[L_0040F4C9], eax
	add	ebx, 12859h
	push	dword ptr 0h
	push	dword ptr 52h
	push	offset L_0040F4C7
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F400
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	add	ebx, 4Bh
	mov	[cur_bp_va], ebx
sd251_ep2_hit:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_init_keys
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd251_keys_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd251_ep2_hit
sd251_keys_hit:
	push	dword ptr 0h
	push	dword ptr 80h
	push	offset buf_key_table
	push	dword ptr [L_0040F4C9]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset buf_b39c
	push	dword ptr [dw_b37c]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [safedisc_keys_va]
	add	ebx, 2B039h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_c3cc
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [dw_c3cc]
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key2
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key3
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key4
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	call	decrypt_key_table
	mov	edi, offset buf_api_decrypt
	mov	ecx, 80h
	mov	eax, 0A5A5A5A5h
	rep	stosd
	mov	eax, 2F3F8h
	mov	[api_node_va], eax
	mov	ebx, [safedisc_keys_va]
	call	walk_api_chain_v2
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [api_s_field5]
	shl	eax, byte ptr 2h
	push	dword ptr 0h
	push	eax
	push	offset buf_api_decrypt
	push	dword ptr [api_chain_ptr]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	edi, offset buf_api_decrypt
	mov	ecx, 80h
	mov	eax, 0A5A5A5A5h
	rep	stosd
	mov	eax, 72720h
	mov	[api_node_va], eax
	mov	ebx, [safedisc_base]
	call	walk_api_chain_v2
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [api_s_field5]
	shl	eax, byte ptr 2h
	push	dword ptr 0h
	push	eax
	push	offset buf_api_decrypt
	push	dword ptr [api_chain_ptr]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	ebx, [safedisc_base]
	add	ebx, 7D42Ch
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_d5d0
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset dw_d5d0
	push	dword ptr [dw_d5d0]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [buf_d5dc]
	add	ebx, 20h
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset dw_d5d0
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key2
	push	dword ptr [buf_d5d4]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key3
	push	dword ptr [buf_d5e4]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key4
	push	dword ptr [buf_d5f4]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	pusha
	mov	eax, offset sz_decrypting
	call	set_status_text
	popa
	mov	ebx, [safedisc_base]
	add	ebx, 22A5h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
sd251_wait_api:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_tea_key
	mov	eax, [ctx_eip]
	cmp	eax, ebx
	jz	sd251_api_hit
	push	dword ptr 1h
	call	Sleep
	jmp	sd251_wait_api
sd251_api_hit:
	mov	eax, [ctx_eax]
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset buf_proc_mem
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [ep_byte]
	sub	ebx, 56h
	add	ebx, 0A7h
	push	dword ptr 0h
	push	dword ptr 1h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	ebx, [safedisc_base]
	add	ebx, 22A5h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3FC
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
sd251_decrypt_api:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_ctx_loop
	mov	eax, [ctx_eip]
	cmp	eax, [proc_ep_va]
	jz	sd251_copy_key
	push	dword ptr 400h
	call	Sleep
	jmp	sd251_decrypt_api
sd251_copy_key:
	call	read_proc_sections
	pusha
	mov	eax, offset sz_gather_rebuild
	call	set_status_text
	popa
	mov	eax, [safedisc_base]
	add	eax, 58A5Eh
	push	dword ptr 0h
	push	dword ptr 22Ah
	push	offset buf_key_data
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 72254h
	push	dword ptr 0h
	push	dword ptr 100h
	push	offset buf_xor_key1
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	call	copy_key_data
	mov	esi, ebx
	mov	edi, offset buf_api_export
	mov	ecx, 40h
	rep	movsb
	mov	eax, [safedisc_base]
	add	eax, 71570h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_import_tbl
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 7D3BCh
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset cur_bp_va
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_import_rvas
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 7D3B8h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_import_misc
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 6FDC0h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset api_node_va
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	cmp	dword ptr [api_node_va], 0h
	jz	rebuild_exe_e
	mov	dword ptr [proc_sd_off1], 27C16h
	mov	dword ptr [proc_sd_off2], 27C0Dh
	mov	eax, [ui_opt_a]
	cmp	eax, 1h
	jz	decrypt_api_entries
	jmp	gather_api_info
; inject_sd260_nocd -- SafeDisc 2.6.0 no-CD variant: optional magic table lookup
; (magic_const_table) for key derivation; spawns dialog for user-supplied image path
inject_sd260_nocd:
	mov	byte ptr [buf_main_dll_nl], 0Ah
	call	spawn_target
	mov	eax, [ep_byte]
	sub	eax, 56h
	push	dword ptr 0h
	push	dword ptr 1000h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	edi, offset api_struct
	mov	ecx, 105h
	mov	eax, [edi+ecx]
	mov	ebx, [ep_byte]
	sub	ebx, 56h
	lea	ebx, [ecx+ebx+4h]
	add	ebx, eax
	mov	[proc_loader_va], ebx
	dec	ecx
	add	ecx, [ep_byte]
	sub	ecx, 56h
	mov	[proc_ep_va], ecx
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ecx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [ep_byte]
	sub	eax, 56h
	add	eax, 0FB0h
	mov	[cur_bp_va], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr [L_004105B4]
	call	ResumeThread
sd260_wait_ep1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_main_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd260_ep1_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd260_wait_ep1
sd260_ep1_hit:
	mov	ebx, [ctx_eax]
	mov	[safedisc_base], ebx
	add	ebx, 5FC5h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	esi, [safedisc_base]
	lea	eax, [esi+5C648h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	lea	eax, [esi+5CBC9h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	lea	eax, [esi+5CCC7h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3EE
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	[cur_bp_va], ebx
sd260_wait_ep2:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_2nd_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd260_ep2_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd260_wait_ep2
sd260_ep2_hit:
	mov	ebx, [safedisc_base]
	add	ebx, 0C3804h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset safedisc_keys_va
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 0B2928h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_ba4
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [dw_ba4]
	test	eax, eax
	jz	sd260_wait_ep3
	mov	dword ptr [dw_bac], 1h
	jmp	sd260_adj_bp
sd260_wait_ep3:
	mov	eax, [safedisc_base]
	add	eax, 0B6838h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_ba8
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [dw_ba8]
	test	eax, eax
	jz	sd260_adj_bp
	mov	dword ptr [dw_bac], 1h
sd260_adj_bp:
	cmp	dword ptr [dw_bac], 0h
	jnz	sd260_wait_ep4
	pusha
	mov	eax, offset sz_creating_keys
	call	set_status_text
	popa
sd260_wait_ep4:
	mov	eax, [safedisc_base]
	mov	ebx, [safedisc_keys_va]
	add	[L_0040F51B], eax
	add	ebx, 13805h
	push	dword ptr 0h
	push	dword ptr 52h
	push	offset L_0040F519
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F400
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	add	ebx, 4Bh
	mov	[cur_bp_va], ebx
sd260_ep4_hit:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_init_keys
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd260_xor_key
	push	dword ptr 100h
	call	Sleep
	jmp	sd260_ep4_hit
sd260_xor_key:
	push	dword ptr 0h
	push	dword ptr 80h
	push	offset buf_key_table
	push	dword ptr [L_0040F51B]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset buf_b39c
	push	dword ptr [dw_b37c]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [safedisc_keys_va]
	add	ebx, 2BE19h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_c3cc
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [dw_c3cc]
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key2
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key3
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key4
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [buf_key_table]
	test	eax, eax
	jz	sd260_xor1
	call	decrypt_key_table
	jmp	sd260_xor_done
sd260_xor1:
	mov	eax, [file_size]
	mov	ecx, [buf_b39c]
	mov	ebx, offset L_0040DFA0
sd260_xor2:
	cmp	eax, [ebx]
	jnz	sd260_xor3
	cmp	ecx, [ebx+4h]
	jz	sd260_xor4
sd260_xor3:
	add	ebx, 408h
	cmp	dword ptr [ebx], 0h
	jz	sd260_wait_api
	jmp	sd260_xor2
sd260_xor4:
	add	ebx, 8h
	mov	esi, offset buf_xor_key4
	mov	edi, offset buf_xor_key2
	mov	ecx, 400h
	rep	movsb
	mov	esi, ebx
	mov	edi, offset buf_xor_key3
	mov	ecx, 400h
	rep	movsb
	mov	esi, offset buf_xor_key4
	mov	edi, offset L_0040D390
	mov	ecx, 400h
	rep	movsb
	mov	esi, ebx
	mov	edi, offset L_0040D790
	mov	ecx, 400h
	rep	movsb
sd260_xor_done:
	mov	edi, offset buf_api_decrypt
	mov	ecx, 80h
	mov	eax, 0A5A5A5A5h
	rep	stosd
	mov	eax, 303F8h
	add	eax, [safedisc_keys_va]
	mov	[api_node_va], eax
	mov	ebx, [safedisc_keys_va]
	call	walk_api_chain_v3
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [api_s_field5]
	shl	eax, byte ptr 2h
	push	dword ptr 0h
	push	eax
	push	offset buf_api_decrypt
	push	dword ptr [api_chain_ptr]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	edi, offset buf_api_decrypt
	mov	ecx, 80h
	mov	eax, 0A5A5A5A5h
	rep	stosd
	mov	eax, 0B9788h
	add	eax, [safedisc_base]
	mov	[api_node_va], eax
	mov	ebx, [safedisc_base]
	call	walk_api_chain_v3
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [api_s_field5]
	shl	eax, byte ptr 2h
	push	dword ptr 0h
	push	eax
	push	offset buf_api_decrypt
	push	dword ptr [api_chain_ptr]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	ebx, [safedisc_base]
	add	ebx, 0C47B0h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_d5d0
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset dw_d5d0
	push	dword ptr [dw_d5d0]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [buf_d5dc]
	add	ebx, 20h
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset dw_d5d0
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key2
	push	dword ptr [buf_d5d4]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key3
	push	dword ptr [buf_d5e4]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_xor_key4
	push	dword ptr [buf_d5f4]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	cmp	dword ptr [dw_bac], 0h
	jz	sd260_finalize
sd260_wait_api:
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
sd260_api_hit:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_loader
	mov	eax, [ctx_eip]
	cmp	eax, [proc_ep_va]
	jz	sd260_api_loop1
	push	dword ptr 400h
	call	Sleep
	jmp	sd260_api_hit
sd260_api_loop1:
	push	dword ptr 0h
	push	offset sd260_rebuild1
	push	dword ptr 0h
	push	offset sz_ParamDlg
	push	dword ptr [hInstance]
	call	DialogBoxParamA
sd260_api_loop2:
	push	dword ptr 0h
	push	dword ptr [sd_sub_hwnd]
	call	EndDialog
	pusha
	mov	eax, offset sz_creating_loader
	call	set_status_text
	popa
	cmp	byte ptr [buf_misc100], 0h
	jz	sd260_api_loop3
	mov	dword ptr [L_0040C706], 40228868h
	mov	word ptr [L_0040C70A], 6A00h
	mov	byte ptr [L_0040DDDE], 67h
sd260_api_loop3:
	mov	edi, offset buf_filename2
	mov	al, 5Ch
sd260_api_loop4:
	cmp	byte ptr [edi-1h], al
	jz	sd260_api_loop5
	dec	edi
	jmp	sd260_api_loop4
sd260_api_loop5:
	mov	ecx, offset buf_filename2
	sub	ecx, edi
	mov	esi, edi
	mov	edi, offset buf_filename2
	rep	movsb
	mov	esi, offset buf_filename2
	mov	edi, offset L_0040D128
	mov	ecx, 100h
	rep	movsb
	mov	edi, offset buf_filename2
	mov	al, 2Eh
sd260_api_loop6:
	cmp	byte ptr [edi], al
	jz	sd260_api_loop7
	inc	edi
	jmp	sd260_api_loop6
sd260_api_loop7:
	mov	esi, offset sz_nocd_suffix
	mov	ecx, 11h
	rep	movsb
	cmp	byte ptr [buf_misc100], 0h
	jz	sd260_api_done
	mov	byte ptr [L_0040D228], 22h
	mov	esi, offset L_0040D128
	mov	edi, offset L_0040D229
	mov	ecx, 100h
	rep	movsb
	mov	edi, offset L_0040D228
	xor	al, al
sd260_api_loop8:
	cmp	byte ptr [edi], al
	jz	sd260_api_loop9
	inc	edi
	jmp	sd260_api_loop8
sd260_api_loop9:
	mov	word ptr [edi], 2022h
	add	edi, 2h
	mov	esi, offset buf_misc100
	mov	ecx, 64h
	rep	movsb
sd260_api_done:
	push	dword ptr 0h
	push	dword ptr 80h
	push	dword ptr 2h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 40000000h
	push	offset buf_filename2
	call	CreateFileA
	push	eax
	push	dword ptr 0h
	push	offset bytes_read
	push	dword ptr 1E00h
	push	offset L_0040C1A0
	push	eax
	call	WriteFile
	call	CloseHandle
	mov	dword ptr [L_0040C706], 8868006Ah
	mov	word ptr [L_0040C70A], 4021h
	mov	byte ptr [L_0040DDDE], 69h
	mov	eax, offset sz_done
	call	set_status_text
	push	dword ptr 0h
	push	offset sz_Woohoo
	push	offset sz_done_nocd
	push	dword ptr 0h
	call	MessageBoxA
	jmp	cleanup_and_reset
sd260_finalize:
	pusha
	mov	eax, offset sz_decrypting
	call	set_status_text
	popa
	mov	ebx, [safedisc_base]
	add	ebx, 2B6Fh
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
sd260_fin_loop1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_tea_key
	mov	eax, [ctx_eip]
	cmp	eax, ebx
	jz	sd260_fin_loop2
	push	dword ptr 1h
	call	Sleep
	jmp	sd260_fin_loop1
sd260_fin_loop2:
	mov	eax, [ctx_eax]
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset buf_proc_mem
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	ebx, [ep_byte]
	add	ebx, 53h
	push	dword ptr 0h
	push	dword ptr 1h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	ebx, [safedisc_base]
	add	ebx, 2B6Fh
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3FC
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
sd260_fin_loop3:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_ctx_loop
	mov	eax, [ctx_eip]
	cmp	eax, [proc_ep_va]
	jz	sd260_copy_key
	push	dword ptr 400h
	call	Sleep
	jmp	sd260_fin_loop3
sd260_copy_key:
	call	read_proc_sections
	pusha
	mov	eax, offset sz_gather_rebuild
	call	set_status_text
	popa
	mov	eax, [safedisc_base]
	add	eax, 96A7Eh
	push	dword ptr 0h
	push	dword ptr 22Ah
	push	offset buf_key_data
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 0B92BCh
	push	dword ptr 0h
	push	dword ptr 100h
	push	offset buf_xor_key1
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	call	copy_key_data
	mov	esi, ebx
	mov	edi, offset buf_api_export
	mov	ecx, 40h
	rep	movsb
	mov	eax, [safedisc_base]
	add	eax, 0B85D8h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_import_tbl
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 0C4610h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset cur_bp_va
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_import_rvas
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 0C460Ch
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_import_misc
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 0B5820h
	push	dword ptr 0h
	push	dword ptr 1100h
	push	offset buf_section1
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 1C79h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset buf_tiny1
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 0B3968h
	push	dword ptr 0h
	push	dword ptr 1F00h
	push	offset buf_section2
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	jmp	rebuild_exe_g
sd260_rebuild1:
	enter	word ptr 0h, byte ptr 0h
	cmp	dword ptr [ebp+0Ch], 110h
	jz	sd260_xor_final
	cmp	dword ptr [ebp+0Ch], 10h
	jz	sd260_api_loop2
	cmp	dword ptr [ebp+0Ch], 111h
	jz	sd260_rebuild3
sd260_rebuild2:
	xor	eax, eax
	leave
	ret	word ptr 10h
sd260_rebuild3:
	cmp	dword ptr [ebp+10h], 7D1h
	jz	sd260_xor_final2
	jmp	sd260_rebuild2
sd260_xor_final:
	pusha
	mov	eax, [ebp+8h]
	mov	[sd_sub_hwnd], eax
	push	eax
	push	dword ptr 80h
	push	dword ptr 80h
	push	dword ptr [ebp+8h]
	call	SendMessageA
	push	offset rc_sd_dlg
	push	dword ptr [ebp+8h]
	call	GetWindowRect
	call	GetDesktopWindow
	push	offset rc_sd_desk
	push	eax
	call	GetWindowRect
	push	dword ptr 0h
	mov	eax, [rc_sd_dlg_bottom]
	sub	eax, [rc_sd_dlg_top]
	mov	[sd_dlg_h], eax
	push	eax
	mov	eax, [rc_sd_dlg_right]
	sub	eax, [rc_sd_dlg]
	mov	[sd_dlg_w], eax
	push	eax
	mov	eax, [rc_sd_desk_bottom]
	sub	eax, [sd_dlg_h]
	shr	eax, 1
	push	eax
	mov	eax, [rc_sd_desk_right]
	sub	eax, [sd_dlg_w]
	shr	eax, 1
	push	eax
	push	dword ptr [ebp+8h]
	call	MoveWindow
	popa
	mov	eax, 1h
	leave
	ret	word ptr 10h
sd260_xor_final2:
	pusha
	push	dword ptr 64h
	push	offset buf_misc100
	push	dword ptr 7D2h
	push	dword ptr [ebp+8h]
	call	GetDlgItemTextA
	popa
	jmp	sd260_api_loop2
