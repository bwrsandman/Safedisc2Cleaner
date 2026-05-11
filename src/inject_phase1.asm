; gather_api_info -- traverse SafeDisc API node chain in target process,
; decrypt each 0x190-byte node, filter real-vs-stub entries by leading opcode pattern,
; record decrypted RVAs to buf_dec_ptrs
gather_api_info:
	pusha
	mov	eax, offset sz_status_gathering_info
	call	set_status_text
	popa
	mov	eax, [api_node_va]
	mov	[api_chain_head], eax
	mov	dword ptr [api_count], 0h
	mov	dword ptr [L_00410552], 0h
gai_loop:
	inc	dword ptr [api_count]
	mov	eax, [api_node_va]
	add	eax, [image_base]
	push	dword ptr 0h
	push	dword ptr 190h			; sizeof API_NODE
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	call	xor_decrypt_struct
	cmp	dword ptr [L_00410556], 0h
	jnz	gai_store
	pusha
	mov	edi, [L_0041055A]
	mov	esi, offset api_struct
	mov	ecx, 80h
	rep	movsb
	mov	[L_0041055A], edi
	popa
gai_store:
	mov	eax, [api_s_next]
	mov	[next_api_va], eax
	mov	eax, [api_va]
	mov	ebx, [api_entry_sz3]
	mov	[api_entry_va], eax
	mov	[api_entry_size], ebx
	call	rva_to_fileofs
	mov	eax, edx
	; filter stub entry points by leading opcode (skip = injected stub, not real export)
	cmp	word ptr [eax], 0B850h		; PUSH eax + MOV eax,imm32
	jz	gai_next
	cmp	word ptr [eax], 0BB53h		; PUSH ebx + MOV ebx,imm32
	jz	gai_next
	cmp	word ptr [eax], 0B951h		; PUSH ecx + MOV ecx,imm32
	jz	gai_next
	cmp	word ptr [eax], 0BA52h		; PUSH edx + MOV edx,imm32
	jz	gai_next
	cmp	byte ptr [eax], 0E9h		; JMP rel32
	jz	gai_next
	cmp	byte ptr [eax], 68h		; PUSH imm32
	jz	gai_next
	mov	eax, [api_count]
	mov	ebx, [L_0041055E]
	mov	[ebx], eax
	add	ebx, 4h
	mov	[L_0041055E], ebx
gai_next:
	mov	dword ptr [L_00410556], 1h
	mov	eax, [next_api_va]
	test	eax, eax
	jz	gai_done
	mov	[api_node_va], eax
	jmp	gai_loop
gai_done:
	mov	eax, [api_count]
	add	eax, 0AD2D0000h
	mov	edi, [pPEHdr]
	mov	[edi-4h], eax
	xor	eax, eax
	mov	ebx, [L_0041055E]
	mov	[ebx], eax
	mov	ebx, offset buf_dec_ptrs
	mov	[L_0041055E], ebx
	pusha
	mov	dword ptr [api_proc_idx], 1h
	push	dword ptr [api_count]
	push	dword ptr [api_proc_idx]
	push	offset fmt_progress
	push	offset buf_api_status
	call	_wsprintfA
	xor	eax, eax
	mov	[api_proc_idx], eax
	mov	eax, offset sz_decrypting_api
	call	set_status_text
	popa
	mov	eax, [buf_chain_node1]
	mov	[next_api_va], eax
	mov	eax, [buf_chain_node2]
	mov	ebx, [buf_chain_data]
	mov	[L_0040F3E8], eax
	mov	[api_entry_va], eax
	mov	[dw_bf4], eax
	mov	[api_entry_size], ebx
	mov	[dw_bf8], ebx
	mov	eax, [proc_loader_va]
	mov	[L_0040F3E3], eax
	mov	eax, [buf_dec_ptrs]
	cmp	eax, 1h
	jz	gai_api_warn
	mov	eax, [safedisc_base]
	add	eax, [proc_sd_off1]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [safedisc_base]
	add	eax, [proc_sd_off2]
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
gai_wait_api_ep:
	push	dword ptr 1h
	call	Sleep
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_decrypt_api
	mov	eax, [ctx_eip]
	mov	ebx, [safedisc_base]
	add	ebx, [proc_sd_off2]
	cmp	eax, ebx
	jz	gai_api_ep_hit
	jmp	gai_wait_api_ep
gai_api_ep_hit:
	mov	eax, [ctx_esp_area]
	push	dword ptr 0h
	push	dword ptr 8h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [api_s_field1]
	cmp	eax, [api_entry_va]
	jz	gai_api_read
	mov	eax, [safedisc_base]
	add	eax, [proc_sd_off1]
	mov	[ctx_eip], eax
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	gai_wait_api_ep
gai_api_read:
	call	rva_to_fileofs
	push	dword ptr 0h
	push	dword ptr [api_entry_size]
	push	edx
	push	dword ptr [api_entry_va]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [api_entry_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [safedisc_base]
	add	eax, [proc_sd_off2]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
gai_api_next:
	inc	dword ptr [api_proc_idx]
	mov	dword ptr [L_0041054A], 0h
	mov	eax, [next_api_va]
	test	eax, eax
	jz	rebuild_exe_e
	xor	eax, eax
	mov	[api_node_va], eax
	push	dword ptr 30h
	call	Sleep
	cmp	dword ptr [proc_sd_off1], 27C16h
	jz	gai_new_proc_v2
	jmp	gai_new_proc_v1
gai_api_warn:
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [proc_ep_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	add	dword ptr [L_0041055E], 4h
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_err_dec_piece
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	gai_api_next
gai_new_proc_v1:
	mov	dword ptr [L_0040F477], 66000h
	pusha
	inc	dword ptr [api_proc_idx]
	push	dword ptr [api_count]
	push	dword ptr [api_proc_idx]
	push	offset fmt_progress
	push	offset buf_api_status
	call	_wsprintfA
	dec	dword ptr [api_proc_idx]
	mov	eax, offset sz_decrypting_api
	call	set_status_text
	popa
	push	offset process_info
	push	offset startup_info
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 4h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 0h
	push	offset sz_target_path
	call	CreateProcessA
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
gnp1_wait_ep1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_main_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	gnp1_ep1_hit
	push	dword ptr 100h
	call	Sleep
	jmp	gnp1_wait_ep1
gnp1_ep1_hit:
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
gnp1_wait_ep2:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_2nd_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	gnp1_ep2_hit
	push	dword ptr 100h
	call	Sleep
	jmp	gnp1_wait_ep2
gnp1_ep2_hit:
	mov	ebx, [ctx_eax]
	and	bx, 0FFFFFFF0h
	mov	[safedisc_keys_va], ebx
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
gnp1_wait_ep3:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_init_keys
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	gnp1_ep3_hit
	push	dword ptr 100h
	call	Sleep
	jmp	gnp1_wait_ep3
gnp1_ep3_hit:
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
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F408
	push	dword ptr [cur_bp_va]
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
gai_wait_final:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_ctx_loop
	mov	eax, [ctx_eip]
	cmp	eax, [proc_ep_va]
	jz	gai_chain_final
	push	dword ptr 400h
	call	Sleep
	jmp	gai_wait_final
gai_new_proc_v2:
	mov	dword ptr [L_0040F4C9], 7F000h
	pusha
	inc	dword ptr [api_proc_idx]
	push	dword ptr [api_count]
	push	dword ptr [api_proc_idx]
	push	offset fmt_progress
	push	offset buf_api_status
	call	_wsprintfA
	dec	dword ptr [api_proc_idx]
	mov	eax, offset sz_decrypting_api
	call	set_status_text
	popa
	push	offset process_info
	push	offset startup_info
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 4h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 0h
	push	offset sz_target_path
	call	CreateProcessA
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
gnp2_wait_ep1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_main_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	gnp2_ep1_hit
	push	dword ptr 100h
	call	Sleep
	jmp	gnp2_wait_ep1
gnp2_ep1_hit:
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
gnp2_wait_ep2:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_2nd_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	gnp2_ep2_hit
	push	dword ptr 100h
	call	Sleep
	jmp	gnp2_wait_ep2
gnp2_ep2_hit:
	mov	ebx, [ctx_eax]
	and	bx, 0FFFFFFF0h
	mov	[safedisc_keys_va], ebx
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
gnp2_wait_ep3:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_init_keys
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	gnp2_ep3_hit
	push	dword ptr 100h
	call	Sleep
	jmp	gnp2_wait_ep3
gnp2_ep3_hit:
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
	mov	ebx, [ep_byte]
	sub	ebx, 56h
	add	ebx, 0A7h
	push	dword ptr 0h
	push	dword ptr 1h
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
gai_wait_chain:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_ctx_loop
	mov	eax, [ctx_eip]
	cmp	eax, [proc_ep_va]
	jz	gai_chain_final
	push	dword ptr 400h
	call	Sleep
	jmp	gai_wait_chain
gai_chain_final:
	mov	dword ptr [api_walk_idx], 0h
	mov	eax, [api_chain_head]
gai_walk_chain:
	add	eax, [image_base]
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	call	xor_decrypt_struct
	mov	eax, [api_s_next]
	mov	ebx, [api_walk_idx]
	inc	ebx
	mov	[api_walk_idx], ebx
	cmp	ebx, [api_proc_idx]
	jg	gai_chain_found
	mov	[api_node_va], eax
	jmp	gai_walk_chain
gai_chain_found:
	mov	eax, [api_s_next]
	mov	[next_api_va], eax
	mov	eax, [api_va]
	mov	ebx, [api_entry_sz3]
	mov	[L_0040F3E8], eax
	mov	[api_entry_va], eax
	mov	[api_entry_size], ebx
	mov	eax, [proc_loader_va]
	mov	[L_0040F3E3], eax
	mov	eax, [L_0041055E]
	mov	eax, [eax]
	cmp	eax, [api_walk_idx]
	jz	gai_all_done
	mov	eax, [safedisc_base]
	add	eax, [proc_sd_off1]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [safedisc_base]
	add	eax, [proc_sd_off2]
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
gai_wait_ep2:
	push	dword ptr 1h
	call	Sleep
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_decrypt_api
	mov	eax, [ctx_eip]
	mov	ebx, [safedisc_base]
	add	ebx, [proc_sd_off2]
	cmp	eax, ebx
	jz	gai_ep2_hit
	jmp	gai_wait_ep2
gai_ep2_hit:
	mov	eax, [ctx_esp_area]
	push	dword ptr 0h
	push	dword ptr 8h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [api_s_field1]
	cmp	eax, [api_entry_va]
	jz	gai_check_api
	mov	eax, [safedisc_base]
	add	eax, [proc_sd_off1]
	mov	[ctx_eip], eax
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	gai_wait_ep2
gai_check_api:
	call	rva_to_fileofs
	push	dword ptr 0h
	push	dword ptr [api_entry_size]
	push	edx
	push	dword ptr [api_entry_va]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [api_entry_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [safedisc_base]
	add	eax, [proc_sd_off2]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
gai_api_loop:
	inc	dword ptr [api_proc_idx]
	mov	dword ptr [L_0041054A], 0h
	mov	eax, [next_api_va]
	test	eax, eax
	jz	rebuild_exe_e
	xor	eax, eax
	mov	[api_node_va], eax
	push	dword ptr 30h
	call	Sleep
	cmp	dword ptr [proc_sd_off1], 27C16h
	jz	gai_new_proc_v2
	jmp	gai_new_proc_v1
gai_all_done:
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [proc_ep_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	add	dword ptr [L_0041055E], 4h
	call	rva_to_fileofs
	cmp	dword ptr [edx], 774D3845h
	jnz	gai_check
	mov	esi, offset L_0040B000
	mov	edi, edx
	mov	ecx, 290h
	rep	movsb
	jmp	gai_api_loop
gai_check:
	cmp	dword ptr [edx], 9A501349h
	jnz	gai_api_warn2
	mov	esi, offset L_0040B290
	mov	edi, edx
	mov	ecx, 0F10h
	rep	movsb
	jmp	gai_api_loop
gai_api_warn2:
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_err_dec_piece
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	gai_api_loop
decrypt_api_entries:
	mov	dword ptr [buf_api_status], ' ...'	; '... ' in memory (status suffix)
	mov	eax, offset sz_decrypting_api
	call	set_status_text
	mov	eax, [safedisc_base]
	add	eax, [proc_sd_off1]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [pPEHdr]
	mov	word ptr [eax-4h], 0h
dae_loop:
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
	mov	eax, [api_va]
	mov	ebx, [api_entry_sz3]
	mov	[L_0040F3E8], eax
	mov	[api_entry_va], eax
	mov	[api_entry_size], ebx
	mov	eax, [proc_loader_va]
	mov	[L_0040F3E3], eax
	mov	eax, [safedisc_base]
	add	eax, [proc_sd_off2]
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
dae_wait_ep:
	push	dword ptr 1h
	call	Sleep
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_decrypt_api
	mov	eax, [ctx_eip]
	mov	ebx, [safedisc_base]
	add	ebx, [proc_sd_off2]
	cmp	eax, ebx
	jz	dae_ep_hit
	jmp	dae_wait_ep
dae_ep_hit:
	mov	eax, [ctx_esp_area]
	push	dword ptr 0h
	push	dword ptr 8h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [api_s_field1]
	cmp	eax, [api_entry_va]
	jz	dae_check
	mov	eax, [safedisc_base]
	add	eax, [proc_sd_off1]
	mov	[ctx_eip], eax
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	dae_wait_ep
dae_check:
	call	rva_to_fileofs
	push	dword ptr 0h
	push	dword ptr [api_entry_size]
	push	edx
	push	dword ptr [api_entry_va]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [next_api_va]
	test	eax, eax
	jz	dae_done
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
	jmp	dae_loop
dae_done:
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [api_entry_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [safedisc_base]
	add	eax, [proc_sd_off2]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	dword ptr [L_0041054A], 0h
	cmp	dword ptr [proc_sd_off1], 27C16h
	jz	rebuild_exe_e
	jmp	rebuild_exe_e
inject_sd202_exe:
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
	mov	ecx, 268h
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
	add	eax, 0EFBh
	mov	[cur_bp_va], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr [L_004105B4]
	call	ResumeThread
sd202_wait_ep1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_main_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd202_ep1_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd202_wait_ep1
sd202_ep1_hit:
	mov	ebx, [ctx_eax]
	mov	[safedisc_base], ebx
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
sd202_wait_ep2:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_not_done
	mov	eax, [ctx_eip]
	cmp	eax, [proc_ep_va]
	jz	sd202_ep2_hit
	push	dword ptr 400h
	call	Sleep
	jmp	sd202_wait_ep2
sd202_ep2_hit:
	mov	eax, [safedisc_base]
	add	eax, 2B290h
	jmp	read_and_rebuild
inject_sd205_exe:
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
	push	dword ptr [L_004105B4]
	call	ResumeThread
sd205_wait_ep1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_main_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd205_ep1_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd205_wait_ep1
sd205_ep1_hit:
	mov	ebx, [ctx_eax]
	mov	[safedisc_base], ebx
	add	ebx, 19CDh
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
sd205_wait_ep2:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_2nd_dll
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd205_ep2_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd205_wait_ep2
sd205_ep2_hit:
	mov	ebx, [ctx_eax]
	mov	[safedisc_keys_va], ebx
	pusha
	mov	eax, offset sz_creating_keys
	call	set_status_text
	popa
	mov	eax, ebx
	add	eax, 2D680h
	mov	[L_0040F411], eax
	add	ebx, 0E80Dh
	push	dword ptr 0h
	push	dword ptr 0Ch
	push	offset L_0040F410
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3FE
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	add	ebx, 0Ah
	mov	[cur_bp_va], ebx
sd205_wait_ep3:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_init_keys
	mov	eax, [ctx_eip]
	cmp	eax, [cur_bp_va]
	jz	sd205_ep3_hit
	push	dword ptr 100h
	call	Sleep
	jmp	sd205_wait_ep3
sd205_ep3_hit:
	mov	[ctx_eax], eax
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	mov	ebx, [safedisc_keys_va]
	add	ebx, 2D660h
	push	dword ptr 0h
	push	dword ptr 100h
	push	offset L_004105C0
	push	ebx
	push	dword ptr [process_info]
	call	ReadProcessMemory
	call	decrypt_key_block
	mov	ebx, [safedisc_base]
	add	ebx, 500F0h
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_004105C0
	push	ebx
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F402
	push	dword ptr [cur_bp_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	pusha
	mov	eax, offset sz_decrypting
	call	set_status_text
	popa
sd205_wait_ep4:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_ctx_loop
	mov	eax, [ctx_eip]
	cmp	eax, [proc_ep_va]
	jz	sd205_ep4_hit
	push	dword ptr 400h
	call	Sleep
	jmp	sd205_wait_ep4
sd205_ep4_hit:
	call	read_proc_sections
	pusha
	mov	eax, offset sz_gather_rebuild
	call	set_status_text
	popa
	pusha
	mov	eax, [pSectionHdrs]
	mov	edx, ecx
sd205_find_key:
	mov	ebx, [eax+0Ch]
	mov	ecx, [eax+10h]
	add	ecx, ebx
	cmp	edx, ecx
	jna	sd205_find_key2
	add	eax, 28h
	jmp	sd205_find_key
sd205_find_key2:
	cmp	edx, ebx
	jnc	sd205_find_key3
	add	eax, 28h
	jmp	sd205_find_key
sd205_find_key3:
	cmp	[eax+34h], edx
	jnz	sd205_find_key4
	add	eax, 28h
	jmp	sd205_find_key
sd205_find_key4:
	mov	edi, [eax+14h]
	sub	edi, ebx
	xchg	edi, ebx
	add	ebx, [lpFileData]
	mov	edi, ebx
	add	edi, edx
sd205_wait_api:
	mov	esi, [edi+0Ch]
	add	esi, ebx
	cmp	dword ptr [esi], 'NREK'		; 'KERN' in memory
	jz	sd205_api_loop
	cmp	dword ptr [esi], 'RESU'		; 'USER' in memory
	jz	sd205_api_loop
	cmp	dword ptr [esi], 'nrek'		; 'kern' in memory
	jz	sd205_api_loop
	cmp	dword ptr [esi], 'resu'		; 'user' in memory
	jz	sd205_api_loop
	add	edi, 14h
	jmp	sd205_wait_api
sd205_api_loop:
	mov	eax, [edi+10h]
	add	eax, [image_base]
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [api_struct]
	pusha
	push	dword ptr 0h
	push	dword ptr 20h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	popa
	add	eax, 12h
	mov	ebx, [api_s_field3]
	add	eax, ebx
	sub	eax, 195F0h
	mov	[safedisc_base], eax
	popa
	mov	eax, [safedisc_base]
	add	eax, 500F0h
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset buf_proc_mem
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 1AA7Eh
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
	call	find_api_table_v1
	mov	esi, ebx
	mov	edi, offset buf_api_export
	mov	ecx, 20h
	rep	movsb
	mov	eax, [safedisc_base]
	add	eax, 4A2A0h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset buf_import_tbl
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 4AC78h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset api_node_va
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	cmp	dword ptr [api_node_va], 0h
	jz	rebuild_exe_b
	pusha
	mov	eax, offset sz_decrypting_api
	call	set_status_text
	popa
	mov	eax, [safedisc_base]
	add	eax, 2A059h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [pPEHdr]
	mov	word ptr [eax-4h], 0h
sd205_api_next:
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
	pusha
	push	dword ptr 0h
	push	dword ptr 14h
	push	offset api_sd_extra1
	push	dword ptr [api_entry_va]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	popa
	cmp	byte ptr [api_sd_extra1], 0E9h
	jz	sd205_store_dec
	cmp	byte ptr [api_sd_extra1], 68h
	jnz	sd205_api_done
	cmp	byte ptr [api_sd_extra2], 0C3h
	jz	sd205_store_dec
sd205_api_done:
	cmp	word ptr [api_sd_data], 0C324h
	jnz	sd205_done
sd205_store_dec:
	mov	eax, [safedisc_base]
	add	eax, 2A050h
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
sd205_xor1:
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	err_decrypt_api
	mov	eax, [ctx_eip]
	mov	ebx, [safedisc_base]
	add	ebx, 2A050h
	cmp	eax, ebx
	jz	sd205_xor2
	push	dword ptr 100h
	call	Sleep
	jmp	sd205_xor1
sd205_xor2:
	mov	eax, [ctx_esp_area]
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [api_s_field1]
	cmp	eax, [api_entry_va]
	jz	sd205_xor3
	mov	eax, [safedisc_base]
	add	eax, 2A059h
	mov	[ctx_eip], eax
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	sd205_xor1
sd205_xor3:
	call	rva_to_fileofs
	push	dword ptr 0h
	push	dword ptr [api_entry_size]
	push	edx
	push	dword ptr [api_entry_va]
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	eax, [next_api_va]
	test	eax, eax
	jz	sd205_rebuild
	mov	[api_node_va], eax
	mov	eax, [proc_ep_va]
	mov	[ctx_eip], eax
	mov	eax, [api_node_save]
	mov	[ctx_esp_area], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	sd205_api_next
sd205_rebuild:
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [api_entry_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [safedisc_base]
	add	eax, 2A050h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	dword ptr [L_0041054A], 0h
	jmp	rebuild_exe_b
sd205_done:
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	dword ptr [proc_ep_va]
	push	dword ptr [process_info]
	call	WriteProcessMemory
	mov	eax, [proc_ep_va]
	mov	[ctx_eip], eax
	push	offset ctx_struct
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	pusha
	push	dword ptr 0h
	push	offset sz_app_title
	push	offset sz_err_dec_piece
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	eax, [next_api_va]
	mov	[api_node_va], eax
	test	eax, eax
	jz	sd205_rebuild
	jmp	sd205_api_next
inject_sd202_dll:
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
	add	edi, 27Ch
	mov	eax, [edi]
	mov	ebx, [dw_data_sec_e8]
	add	ebx, [image_base]
	add	ebx, 27Ch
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
	add	edi, 273h
	mov	eax, [L_0040F40A]
	mov	[edi], eax
	mov	ax, word ptr [L_0040F40E]
	mov	word ptr [edi+4h], ax
	mov	edi, [lpFileData]
	add	edi, [data_sec_rawoff]
	add	edi, 0F4Bh
	mov	ecx, 0Bh
	mov	esi, offset sd202_dll_getip1
	rep	movsb
	jmp	write_load_library
sd202_dll_getip1:
	call	sd202_dll_getip2
sd202_dll_getip2:
	push	offset patch_lib_frame
	ret
