; write_load_library -- DLL injection path:
; 1) write current file buffer to disk
; 2) rewrite EP to decrypted loader
; 3) LoadLibraryA triggers patch_lib_frame hook
; 4) wll_sections_init: copy in-memory sections back, extract API entries via hook
write_load_library:
	; CreateFileA(sz_target_path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL)
	push	dword ptr 0h
	push	dword ptr 80h			; FILE_ATTRIBUTE_NORMAL
	push	dword ptr 2h			; CREATE_ALWAYS
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 40000000h		; GENERIC_WRITE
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
	mov	[esi+28h], eax			; OptionalHeader.AddressOfEntryPoint = loader RVA
	push	offset sz_target_path
	call	LoadLibraryA
	mov	[hLibrary], eax
	test	eax, eax
	jz	err_loadlib
	jmp	wll_sections_init
; patch_lib_frame -- in-DLL JIT hook installed after LoadLibraryA;
; patches loader code at SafeDisc_base + 0x19CDh to trampoline into fw_getip1/2
patch_lib_frame:
	pusha
	mov	[safedisc_base], eax
	add	eax, 19CDh
	push	eax
	push	offset cur_bp_va
	push	dword ptr 4h			; PAGE_READWRITE
	push	dword ptr 1000h			; size
	push	eax
	call	VirtualProtect
	pop	eax
	mov	edi, eax
	mov	ecx, 6h
	mov	esi, offset fw_getip1
	rep	movsb
	push	offset last_section_off
	push	dword ptr [cur_bp_va]
	push	dword ptr 1000h
	push	eax
	call	VirtualProtect
	popa
	add	dword ptr [esp], 2h
	mov	eax, [esp]
	mov	dword ptr [eax], 558B0D75h
	mov	dword ptr [eax+4h], 458B520Ch
	mov	eax, [safedisc_base]
	mov	[ebp-8h], eax
	cmp	dword ptr [ebp-8h], 0h
	ret
fw_getip1:
	push	offset fw_getip2
	ret
fw_getip2:
	pusha
	mov	[safedisc_keys_va], eax
	mov	ebx, eax
	add	eax, 2D680h
	mov	[L_0040F41D], eax
	add	ebx, 0E80Dh
	push	ebx
	push	offset cur_bp_va
	push	dword ptr 4h
	push	dword ptr 1000h
	push	ebx
	call	VirtualProtect
	pop	ebx
	mov	edi, ebx
	db	0B9h, 10h, 00h, 00h
fw_getip2_cont:
	db	00h
	mov	esi, offset L_0040F41C
	rep	movsb
	push	offset last_section_off
	push	dword ptr [cur_bp_va]
	push	dword ptr 1000h
	push	ebx
	call	VirtualProtect
	popa
	mov	[ebp-108h], eax
	mov	eax, [safedisc_base]
	add	eax, 19D3h
	db	0FFh
	loopne	wll_section_start
	mov	esi, [safedisc_keys_va]
	add	esi, 2D660h
	mov	edi, offset L_004105C0
	mov	ecx, 100h
	rep	movsb
	call	decrypt_key_block
	mov	edi, [safedisc_base]
	add	edi, 500F0h
	mov	esi, offset L_004105C0
	mov	ecx, 10h
	rep	movsb
	popa
	mov	eax, [safedisc_keys_va]
	add	eax, 0E82Dh
	db	0FFh
	db	0E0h
wll_sections_init:
	db	8Bh
	xor	eax, offset pPEHdr
	mov	[esi+34h], eax
	mov	[image_base], eax
	mov	esi, [pSectionHdrs]
	mov	edi, [lpFileData]
	db	8Bh, 1Dh, 0BCh, 9Bh
wll_section_start:
	db	41h, 00h
	dec	ebx
wll_section_loop:
	cmp	dword ptr [esi], 'adr.'		; '.rda' in memory
	jz	wll_section_next
	cmp	dword ptr [esi], 'adi.'		; '.ida' in memory
	jz	wll_section_next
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
wll_section_next:
	add	esi, 28h
	dec	ebx
	jnz	wll_section_loop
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
	push	edi
	mov	edi, [image_base]
	add	edi, ecx
wll_find_import:
	mov	esi, [edi+0Ch]
	add	esi, [image_base]
	cmp	dword ptr [esi], 'NREK'		; 'KERN' in memory -- kernel32.dll prefix
	jz	wll_import_found
	cmp	dword ptr [esi], 'RESU'		; 'USER' in memory -- user32.dll prefix
	jz	wll_import_found
	cmp	dword ptr [esi], 'nrek'		; 'kern' in memory -- kernel32.dll prefix (lowercase)
	jz	wll_import_found
	cmp	dword ptr [esi], 'resu'		; 'user' in memory -- user32.dll prefix (lowercase)
	jz	wll_import_found
	add	edi, 14h
	jmp	wll_find_import
wll_import_found:
	mov	eax, [edi+10h]
	add	eax, [image_base]
	mov	eax, [eax]
	add	eax, 0Eh
	mov	ebx, [eax]
	add	eax, 4h
	add	eax, ebx
	sub	eax, 195F0h
	mov	[safedisc_base], eax
	mov	esi, eax
	add	esi, 500F0h
	mov	ecx, 10h
	mov	edi, offset buf_proc_mem
	rep	movsb
	mov	esi, [safedisc_base]
	add	esi, 1AA7Eh
	mov	ecx, 240h
	mov	edi, offset buf_key_data
	rep	movsb
	pop	edi
	mov	esi, [safedisc_base]
	add	esi, 1000h
	mov	ecx, 50000h
	push	edi
	rep	movsb
	pop	edi
	lea	edx, [edi+50000h]
	mov	esi, edi
	mov	ebx, edi
	call	find_api_table_v1
	mov	esi, ebx
	mov	edi, offset buf_api_export
	mov	ecx, 20h
	rep	movsb
	mov	edi, offset buf_import_tbl
	mov	esi, [safedisc_base]
	add	esi, 4A2A0h
	mov	ecx, 400h
	rep	movsb
	mov	eax, [safedisc_base]
	add	eax, 4AC78h
	mov	eax, [eax]
	mov	[api_node_va], eax
	test	eax, eax
	jz	wll_done
	mov	eax, [pPEHdr]
	mov	word ptr [eax-4h], 0h
wll_api_loop:
	mov	eax, [pPEHdr]
	mov	word ptr [eax-2h], 0AD2Bh
	inc	word ptr [eax-4h]
	mov	esi, [api_node_va]
	add	esi, [image_base]
	mov	ecx, 190h
	mov	edi, offset api_struct
	rep	movsb
	push	offset api_struct
	call	xor_decrypt_chain
	pop	eax
	mov	eax, [api_va]
	mov	[next_api_va], eax
	mov	eax, [api_entry_va2]
	add	eax, [image_base]
	mov	ebx, [api_entry_size2]
	mov	[L_0040F3DD], eax
	mov	[api_entry_va], eax
	mov	[api_entry_size], ebx
	lea	eax, [eax+ebx+10h]
	mov	[L_0040F3D8], eax
	mov	edi, [safedisc_base]
	add	edi, 2A04Ch
	mov	esi, offset wll_api_hook
	mov	ecx, 6h
	rep	movsb
	push	eax
	mov	eax, [L_0040F3DD]
	db	0FFh
	db	0E0h
wll_api_hook:
	db	68h
	mov	byte ptr [ds:0C3004034h], al
	mov	esp, [ebp+14h]
	popa
	mov	[last_section_off], eax
	mov	eax, [api_entry_va]
	cmp	[esp+4h], eax
	jz	wll_hook_handler
	mov	eax, [last_section_off]
	popf
	ret
wll_hook_handler:
	mov	edx, [api_entry_va]
	sub	edx, [image_base]
	mov	eax, [pSectionHdrs]
wll_rva_loop:
	mov	ebx, [eax+0Ch]
	mov	ecx, [eax+10h]
	add	ecx, ebx
	cmp	edx, ecx
	jna	wll_rva_check_end
	add	eax, 28h
	jmp	wll_rva_loop
wll_rva_check_end:
	cmp	edx, ebx
	jnc	wll_rva_check_start
	add	eax, 28h
	jmp	wll_rva_loop
wll_rva_check_start:
	cmp	[eax+34h], edx
	jnz	wll_rva_found
	add	eax, 28h
	jmp	wll_rva_loop
wll_rva_found:
	sub	edx, [eax+0Ch]
	add	edx, [eax+14h]
	add	edx, [lpFileData]
	mov	ecx, [api_entry_size]
	db	8Bh
wll_api_read:
	db	0FAh
	mov	esi, [api_entry_va]
	rep	movsb
	mov	eax, [next_api_va]
	test	eax, eax
	jz	wll_done
	mov	[api_node_va], eax
	jmp	wll_api_loop
wll_done:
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
	jmp	rebuild_exe_b
inject_sd205_dll:
	pusha
	mov	eax, offset sz_log_inject_sd205_dll_start
	call	log_msg
	popa
	mov	byte ptr [buf_ctx_loop_nl], 0Ah
	mov	dword ptr [buf_api_status], ' ...'	; '... ' in memory (status suffix)
	call	spawn_target
	mov	eax, [ep_byte]
	sub	eax, 1FDh
	push	dword ptr 0h
	push	dword ptr 1000h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	edi, offset api_struct
	mov	ecx, 27Ch
	mov	eax, [edi+ecx]
	mov	ebx, [ep_byte]
	sub	ebx, 1FDh
	lea	ebx, [ecx+ebx+4h]
	add	ebx, eax
	mov	[proc_loader_va], ebx
	dec	ecx
	add	ecx, [ep_byte]
	sub	ecx, 1FDh
	mov	[proc_ep_va], ecx
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ecx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [ep_byte]
	sub	eax, 1FDh
	add	eax, 0F4Bh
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
	sub	ebx, 1FDh
	call	log_hex
	mov	eax, offset sz_log_proc_ep_va
	mov	ebx, [proc_ep_va]
	call	log_hex
	mov	eax, offset sz_log_bp1_addr
	mov	ebx, [cur_bp_va]
	call	log_hex
	mov	eax, offset sz_log_resumed_bp1_wait
	call	log_msg
	popa
	push	dword ptr [L_004105B4]
	call	ResumeThread
sd205d_wait_ep1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_main_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd205d_ep1_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd205d_wait_ep1
sd205d_ep1_hit:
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
	mov	ebx, [safedisc_base]
	add	ebx, 19CDh
	pusha
	mov	eax, offset sz_log_sd205d_bp2_addr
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
sd205d_wait_ep2:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_2nd_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd205d_ep2_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd205d_wait_ep2
sd205d_ep2_hit:
	pusha
	mov	eax, offset sz_log_bp2_hit
	call	log_msg
	popa
	mov	ebx, [ctx_eax]
	mov	[safedisc_keys_va], ebx
	pusha
	mov	eax, offset sz_log_sd205d_keys_raw
	mov	ebx, [safedisc_keys_va]
	call	log_hex
	popa
	pusha
	mov	eax, offset sz_creating_keys
	call	set_status_text
	popa
	mov	eax, ebx
	add	[L_0040F42E], eax
	add	[L_0040F445], eax
	add	[L_0040F438], eax
	pusha
	mov	eax, offset sz_log_sd205d_f42e_post
	mov	ebx, [L_0040F42E]
	call	log_hex
	mov	eax, offset sz_log_sd205d_f445_post
	mov	ebx, [L_0040F445]
	call	log_hex
	mov	eax, offset sz_log_sd205d_f438_post
	mov	ebx, [L_0040F438]
	call	log_hex
	popa
	add	ebx, 0F7FEh
	add	ebx, 15h
	mov	ecx, [safedisc_base]
	add	ecx, 4D02h
	sub	ecx, ebx
	mov	[L_0040F43D], ecx
	pusha
	mov	eax, offset sz_log_sd205d_f43d
	mov	ebx, [L_0040F43D]
	call	log_hex
	popa
	mov	ebx, eax
	add	ebx, 0F7FEh
	pusha
	mov	eax, offset sz_log_sd205d_stub_dst
	call	log_hex
	popa
	push	dword ptr 0h
	push	dword ptr 27h
	push	offset L_0040F42C
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3FE
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	add	ebx, 25h
	mov	[cur_bp_va], ebx
	pusha
	mov	eax, offset sz_log_sd205d_bp3_addr
	mov	ebx, [cur_bp_va]
	call	log_hex
	; Read back stub for verification
	push	dword ptr 0h
	push	dword ptr 27h
	push	offset log_readback_buf
	mov	eax, [cur_bp_va]
	sub	eax, 25h
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, offset sz_log_stub_readback
	mov	ebx, offset log_readback_buf
	mov	ecx, 27h
	call	log_bytes
	mov	eax, offset sz_log_bp3_wait
	call	log_msg
	popa
sd205d_wait_ep3:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_init_keys
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd205d_ep3_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd205d_wait_ep3
sd205d_ep3_hit:
	pusha
	mov	eax, offset sz_log_bp3_hit
	call	log_msg
	popa
	mov	ebx, [L_0040F445]
	push	dword ptr 0h
	push	dword ptr 100h
	push	offset L_004105E0
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	pusha
	mov	eax, offset sz_log_sd205d_f445_va
	mov	ebx, [L_0040F445]
	call	log_hex
	mov	eax, offset sz_log_l4105e0_first16
	mov	ebx, offset L_004105E0
	mov	ecx, 10h
	call	log_bytes
	popa
	mov	ebx, [safedisc_base]
	add	ebx, 4C56Ch
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_bec
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	pusha
	mov	eax, offset sz_log_dw_bec_val
	mov	ebx, [dw_bec]
	call	log_hex
	popa
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_004105C0
	push	dword ptr [dw_bec]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	pusha
	mov	eax, offset sz_log_key_pre
	mov	ebx, offset L_004105C0
	mov	ecx, 10h
	call	log_bytes
	popa
	call	decrypt_key_block
	pusha
	mov	eax, offset sz_log_key_post
	mov	ebx, offset L_004105C0
	mov	ecx, 10h
	call	log_bytes
	popa
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_004105C0
	push	dword ptr [dw_bec]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F404
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	pusha
	mov	eax, offset sz_decrypting
	call	set_status_text
	popa
sd205d_wait_ep4:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_ctx_loop
	mov	eax, [ctx_eip]
	cmp	eax, [proc_ep_va]
	jz	sd205d_api_loop
	push	dword ptr 400h
	call	Sleep
	jmp	sd205d_wait_ep4
sd205d_api_loop:
	call	read_proc_sections
	pusha
	mov	eax, offset sz_gather_rebuild
	call	set_status_text
	popa
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset buf_proc_mem
	push	dword ptr [dw_bec]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 1BDBEh
	push	dword ptr 0h
	push	dword ptr 22Ah
	push	offset buf_key_data
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 1000h
	push	dword ptr 0h
	push	dword ptr 50000h
	push	ebx
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	lea	edx, [ebx+50000h]
	mov	esi, ebx
	call	find_api_table_v2
	mov	esi, ebx
	mov	edi, offset buf_api_export
	mov	ecx, 40h
	rep	movsb
	mov	eax, [safedisc_base]
	add	eax, 472A0h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_import_tbl
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 4C55Ch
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
	add	eax, 4C558h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset dw_import_misc
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 47D00h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset api_node_va
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	cmp	dword ptr [api_node_va], 0h
	jz	rebuild_exe_c
	pusha
	mov	eax, offset sz_decrypting_api
	call	set_status_text
	popa
	mov	eax, [safedisc_base]
	add	eax, 2A356h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [pPEHdr]
	mov	word ptr [eax-4h], 0h
sd205d_api_next:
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
	mov	[L_0040F3DD], eax
	mov	[api_entry_va], eax
	mov	[api_entry_size], ebx
	lea	eax, [eax+ebx+10h]
	mov	[L_0040F3D8], eax
	mov	eax, [safedisc_base]
	add	eax, 2A1C7h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 0Ch
	push	offset L_0040F3D7
	push	dword ptr [proc_ep_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
sd205d_xor1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_decrypt_api
	mov	eax, [ctx_eip]
	mov	ebx, [safedisc_base]
	add	ebx, 2A1C7h
	cmp	eax, ebx
	jz	sd205d_xor2
	push	dword ptr 100h
	call	Sleep
	jmp	sd205d_xor1
sd205d_xor2:
	mov	eax, [ctx_esp_area]
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [api_s_field1]
	cmp	eax, [api_entry_va]
	jz	sd205d_xor3
	mov	eax, [safedisc_base]
	add	eax, 2A356h
	mov	[ctx_eip], eax
	push	dword ptr [L_004105B4]
	call	SuspendThread
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	push	dword ptr [L_004105B4]
	call	ResumeThread
	jmp	sd205d_xor1
sd205d_xor3:
	call	rva_to_fileofs
	push	dword ptr 0h
	push	dword ptr [api_entry_size]
	push	edx
	push	dword ptr [api_entry_va]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [next_api_va]
	test	eax, eax
	jz	sd205d_done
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
	push	dword ptr [L_004105B4]
	call	SuspendThread
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	push	dword ptr [L_004105B4]
	call	ResumeThread
	jmp	sd205d_api_next
sd205d_done:
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [api_entry_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 2A1C7h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	dword ptr [L_0041054A], 0h
	jmp	rebuild_exe_c
inject_sd211_dll:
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
	push	dword ptr [L_004105B4]
	call	ResumeThread
sd211d_wait_ep1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_main_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd211d_ep1_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd211d_wait_ep1
sd211d_ep1_hit:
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
sd211d_wait_ep2:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_not_done
	mov	eax, [ctx_eip]
	cmp	eax, [proc_ep_va]
	jz	sd211d_ep2_hit
	push	dword ptr 400h
	call	Sleep
	jmp	sd211d_wait_ep2
sd211d_ep2_hit:
	mov	eax, [safedisc_base]
	add	eax, 28F70h
read_and_rebuild:
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset buf_proc_mem
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	cmp	dword ptr [buf_proc_mem], 3020100h
	jz	err_not_done
	call	read_proc_sections
	pusha
	mov	eax, offset sz_gather_rebuild
	call	set_status_text
	popa
	mov	eax, [safedisc_base]
	add	eax, 1000h
	push	dword ptr 0h
	push	dword ptr 50000h
	push	ebx
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	lea	edx, [ebx+50000h]
	mov	esi, ebx
	call	find_api_table_v1
	mov	esi, ebx
	mov	edi, offset buf_api_export
	mov	ecx, 20h
	rep	movsb
	jmp	rebuild_exe_a
inject_sd211_dll_v2:
	pusha
	mov	eax, offset sz_loading
	call	set_status_text
	popa
	mov	esi, [pPEHdr]
	mov	eax, 28h
	imul	dword ptr [num_sections]
	sub	eax, 28h
	mov	ebx, [eax+esi+10Ch]
	mov	[data_sec_rawoff], ebx
	mov	ebx, [eax+esi+104h]
	mov	[dw_data_sec_e8], ebx
	mov	edi, [lpFileData]
	add	edi, [data_sec_rawoff]
	add	edi, 0BAh
	mov	eax, [edi]
	mov	ebx, [dw_data_sec_e8]
	add	ebx, [image_base]
	add	ebx, 0BAh
	lea	eax, [eax+ebx+4h]
	mov	[proc_loader_va], eax
	pusha
	mov	ebx, [file_size]
	mov	[copy_file_size], ebx
	push	dword ptr 0h
	push	ebx
	push	dword ptr 1h
	call	HeapCreate
	mov	[hHeap], eax
	test	eax, eax
	jz	err_heap_create
	mov	eax, [hHeap]
	mov	ebx, [copy_file_size]
	push	ebx
	push	dword ptr 0h
	push	eax
	call	HeapAlloc
	mov	ebp, eax
	mov	[lpFileCopy], ebp
	test	ebp, ebp
	jz	err_heap_alloc
	mov	esi, [lpFileData]
	mov	edi, [lpFileCopy]
	mov	ecx, [file_size]
	rep	movsb
	popa
	mov	edi, [lpFileData]
	add	edi, [data_sec_rawoff]
	add	edi, 0B1h
	mov	eax, [L_0040F40A]
	mov	[edi], eax
	mov	ax, word ptr [L_0040F40E]
	mov	word ptr [edi+4h], ax
	mov	edi, [lpFileData]
	add	edi, [data_sec_rawoff]
	add	edi, 0E0Bh
	mov	ecx, 0Bh
	mov	esi, offset sd211_dll2_getip1
	rep	movsb
	jmp	load_via_library
sd211_dll2_getip1:
	call	sd211_dll2_getip2
sd211_dll2_getip2:
	push	offset patch_stack_frame
	ret
