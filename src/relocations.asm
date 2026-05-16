; sort_import_tbl -- reorder kernel32/user32 IAT entries by sort_index_tbl permutation
; copies IAT -> sorted_iat, remaps via sort_index_tbl, copies back
sort_import_tbl:
	pusha
	xor	eax, eax
	mov	esi, [sort_iat_base]
	mov	edi, offset sorted_iat
	mov	ecx, [sort_iat_count]
	rep	movsd
	mov	esi, offset sort_index_tbl
	mov	edi, [sort_iat_base]
sit_loop:
	xor	ebp, ebp
sit_search:
	cmp	eax, [esi+ebp*4]
	jz	sit_found
	inc	ebp
	jmp	sit_search
sit_found:
	mov	ecx, [edi+ebp*4]
	mov	[eax*4+sorted_iat], ecx
	inc	eax
	cmp	eax, [sort_iat_count]
	jc	sit_loop
	mov	esi, offset sorted_iat
	mov	ecx, [sort_iat_count]
	rep	movsd
	popa
	ret
; patch_import_tbl -- walk IMAGE_IMPORT_DESCRIPTOR list, record kernel32/user32 IAT RVA bounds
; kernel32 ranges -> buf_256b4 / buf_256b8 ; user32 ranges -> buf_256d4 / buf_256f0
patch_import_tbl:
	pusha
	xor	ebp, ebp
	xor	ecx, ecx
	mov	ebx, [lpFileData]
	mov	edx, [pe_dir_size]
	add	edx, ebx
	sub	ebx, [import_base_adj]
pit_loop:
	mov	eax, [edx]
	or	eax, [edx+0Ch]
	jnz	pit_dll_name
	popa
	ret
pit_dll_name:
	mov	esi, [edx+0Ch]
	add	esi, ebx
	cmp	dword ptr [esi], 'NREK'		; 'KERN' in memory
	jz	pit_kernel32
	cmp	dword ptr [esi], 'nrek'		; 'kern' in memory
	jz	pit_kernel32
	cmp	dword ptr [esi], 'RESU'		; 'USER' in memory
	jz	pit_user32
	cmp	dword ptr [esi], 'resu'		; 'user' in memory
	jnz	pit_next
pit_user32:
	mov	esi, [edx]
	add	esi, ebx
	mov	edi, [edx+10h]
	mov	[ecx+buf_256d4], edi
	add	edi, ebx
pit_user32_iat:
	mov	eax, [esi]
	mov	[edi], eax
	add	esi, 4h
	add	edi, 4h
	or	eax, eax
	jnz	pit_user32_iat
	sub	edi, ebx
	sub	edi, 4h
	mov	[ecx+buf_256f0], edi
	add	ecx, 4h
	add	edx, 14h
	jmp	pit_loop
pit_kernel32:
	mov	esi, [edx]
	add	esi, ebx
	mov	edi, [edx+10h]
	mov	[ebp+buf_256b4], edi
	add	edi, ebx
pit_kernel32_iat:
	mov	eax, [esi]
	mov	[edi], eax
	add	esi, 4h
	add	edi, 4h
	or	eax, eax
	jnz	pit_kernel32_iat
	sub	edi, ebx
	sub	edi, 4h
	mov	[ebp+buf_256b8], edi
	add	ebp, 4h
pit_next:
	add	edx, 14h
	jmp	pit_loop
demangle_imports:
	pusha
	mov	eax, offset sz_demangling
	call	set_status_text
	popa
	pusha
	mov	eax, [lpFileData]
	mov	edi, offset import_dll_ptrs
dm_lib_loop:
	mov	esi, [edi]
	test	esi, esi
	jnz	dm_lib_found
	call	collect_import_ptrs
	popa
	ret
dm_lib_next:
	add	edi, 4h
	jmp	dm_lib_loop
dm_lib_found:
	mov	ebx, [esi]
	sub	ebx, [import_base_adj]
	add	ebx, eax
	mov	[sort_iat_base], ebx
	xor	edx, edx
dm_count_loop:
	inc	edx
	cmp	dword ptr [ebx+edx*4], 0h
	jnz	dm_count_loop
	mov	[sort_iat_count], edx
	call	sort_by_rol
	call	build_import_map
	jmp	dm_lib_next
sort_by_rol:
	pusha
	xor	ebp, ebp
	xor	edx, edx
	mov	esi, [sort_iat_count]
	mov	eax, esi
sbr_log2:
	inc	edx
	shr	eax, 1
	jnz	sbr_log2
	mov	[sort_shift_bits], edx
	mov	edi, [buf_proc_mem]
	mov	ebx, offset sort_index_tbl
	xor	eax, eax
sbr_init:
	mov	[ebx+eax*4], eax
	inc	eax
	cmp	eax, esi
	jc	sbr_init
sbr_loop:
	imul	edi, edi, 35E85A6Dh
	add	edi, 361962E9h
	mov	edx, [sort_shift_bits]
	mov	ecx, edx
	mov	eax, edi
	shr	eax, cl
	mov	ecx, 20h
	sub	ecx, edx
	imul	eax, esi
	shr	eax, cl
	cmp	eax, ebp
	jz	sbr_done
	push	dword ptr [ebx+ebp*4]
	mov	edx, [ebx+eax*4]
	mov	[ebx+ebp*4], edx
	pop	dword ptr [ebx+eax*4]
sbr_done:
	inc	ebp
	cmp	ebp, esi
	jc	sbr_loop
	popa
	ret
build_import_map:
	pusha
	xor	eax, eax
	mov	esi, [sort_iat_base]
	mov	edi, offset sorted_iat
	mov	ecx, [sort_iat_count]
	rep	movsd
	mov	esi, offset sort_index_tbl
	mov	edi, [sort_iat_base]
bim_outer:
	xor	ebp, ebp
bim_search:
	cmp	eax, [esi+ebp*4]
	jz	bim_found
	inc	ebp
	jmp	bim_search
bim_found:
	mov	ecx, [edi+ebp*4]
	mov	[eax*4+sorted_iat], ecx
	inc	eax
	cmp	eax, [sort_iat_count]
	jc	bim_outer
	mov	esi, offset sorted_iat
	mov	ecx, [sort_iat_count]
	rep	movsd
	popa
	ret
collect_import_ptrs:
	pusha
	xor	ebp, ebp
	xor	ecx, ecx
	mov	ebx, [lpFileData]
	mov	edx, offset import_dll_ptrs
	sub	ebx, [import_base_adj]
cip_loop:
	mov	eax, [edx]
	test	eax, eax
	jnz	cip_found
	popa
	ret
cip_found:
	mov	esi, [eax]
	add	esi, ebx
	mov	edi, [eax+10h]
	mov	[ecx+import_lo_rvas], edi
	add	edi, ebx
cip_iat_loop:
	mov	eax, [esi]
	mov	[edi], eax
	add	esi, 4h
	add	edi, 4h
	or	eax, eax
	jnz	cip_iat_loop
	sub	edi, ebx
	sub	edi, 4h
	mov	[ecx+import_hi_rvas], edi
	add	ecx, 4h
	add	edx, 4h
	jmp	cip_loop
; fix_opcodes -- scan code section for E8 (CALL rel32) sites and apply MD5-hash-matched
; offset adjustments + opcode XOR-decryption from precomputed table
fix_opcodes:
	pusha
	mov	eax, offset sz_fixing_opcodes
	call	set_status_text
	popa
	mov	esi, [pPEHdr]
	mov	ebx, [esi+104h]
	mov	ecx, [esi+108h]
	mov	edi, [esi+10Ch]
	add	edi, [lpFileData]
fo_scan:
	mov	al, byte ptr [edi]
	cmp	al, 0E8h
	jz	fo_call_e8
	cmp	al, 0CCh
	jz	fo_skip
	cmp	al, 0CDh
	jz	fo_skip
	cmp	al, 0Fh
	jz	fo_skip
fo_next:
	inc	edi
	inc	ebx
	dec	ecx
	test	ecx, ecx
	jnz	fo_scan
	ret
fo_call_e8:
	pusha
	mov	eax, ebx
	add	eax, 5h
	pusha
	mov	esi, offset md5_init_state1
	mov	edi, offset buf_timestamps
	mov	ecx, 18h
	rep	movsd
	mov	[fo_tea_key1], eax
	push	offset fo_tea_key1
	push	offset buf_timestamps
	call	load_and_decrypt
	popa
	mov	eax, offset buf_timestamps
	mov	esi, offset buf_section1
	jmp	fo_patch
fo_check_tgt:
	add	esi, 21h
	cmp	dword ptr [esi], 0h
	jz	fo_end
fo_patch:
	mov	ecx, [eax]
	cmp	ecx, [esi+4h]
	jnz	fo_check_tgt
	mov	ecx, [eax+4h]
	cmp	ecx, [esi+8h]
	jnz	fo_check_tgt
	mov	ecx, [eax+8h]
	cmp	ecx, [esi+0Ch]
	jnz	fo_check_tgt
	mov	ecx, [eax+0Ch]
	cmp	ecx, [esi+10h]
	jnz	fo_check_tgt
	mov	eax, [esi+4h]
	xor	eax, [esi+15h]
	xor	eax, 0C40C5h
	sub	eax, 0F73h
	inc	edi
	mov	[edi], eax
fo_end:
	popa
	jmp	fo_next
fo_skip:
	pusha
	mov	eax, ebx
	pusha
	cmp	byte ptr [edi], 0CDh
	jnz	fo_fixup
	inc	eax
fo_fixup:
	mov	esi, offset md5_init_state2
	mov	edi, offset buf_timestamps
	mov	ecx, 18h
	rep	movsd
	mov	[buf_context_ext], eax
	mov	ebx, [buf_tiny1]
	xor	ebx, 72B94563h
	xor	ebx, 2845A680h
	xor	eax, ebx
	xor	eax, 334650Fh
	mov	[fo_tea_key2], eax
	mov	eax, [buf_tiny1]
	mov	[fo_tea_key1], eax
	push	offset fo_tea_key1
	push	offset buf_timestamps
	call	load_and_decrypt
	popa
	mov	eax, offset buf_timestamps
	mov	esi, offset buf_section2
	jmp	fo_cont
fo_result:
	add	esi, 1Ah
	cmp	dword ptr [esi], 0h
	jz	fo_done
fo_cont:
	mov	ecx, [eax]
	cmp	ecx, [esi]
	jnz	fo_result
	mov	ecx, [eax+4h]
	cmp	ecx, [esi+4h]
	jnz	fo_result
	mov	ecx, [eax+8h]
	cmp	ecx, [esi+8h]
	jnz	fo_result
	mov	ecx, [eax+0Ch]
	cmp	ecx, [esi+0Ch]
	jnz	fo_result
	movzx	ecx, byte ptr [esi+10h]
	mov	ebx, ecx
	add	esi, 13h
fo_adj:
	lodsb
	xor	eax, ebx
	stosb
	loop	fo_adj
fo_done:
	popa
	jmp	fo_next
; fix_calls_v1 -- scan code sections for 0xFF 0x15 (CALL [mem32]) sites,
; resolve target via kernel32/user32 IAT bounds in buf_256b4..buf_256f0, patch operand
fix_calls_v1:
	pusha
	mov	eax, offset sz_fixing_calls
	call	set_status_text
	popa
	mov	ecx, [num_sections]
	sub	ecx, 2h
	mov	esi, [pSectionHdrs]
fc1_a:
	push	esi
	push	ecx
	mov	ebx, [esi+14h]
	mov	edx, [esi+10h]
	mov	[sd_imports_ptr], ebx
	add	dword ptr [sd_imports_ptr], 2h
	mov	ecx, [esi+14h]
	add	ecx, [lpFileData]
	mov	esi, ecx
	add	edx, ebx
	add	ebx, 2h
	add	ecx, 2h
	sub	edx, 4h
fc1_b:
	inc	esi
	mov	eax, esi
	sub	eax, [lpFileData]
	cmp	eax, edx
	jl	fc1_c
	pop	ecx
	pop	esi
	add	esi, 28h
	dec	ecx
	jnz	fc1_a
	ret
fc1_c:
	sub	eax, ebx
	add	ebx, eax
	add	ecx, eax
	cmp	word ptr [ecx-2h], 15FFh	; CALL [imm32] = 0xFF 0x15
	jnz	fc1_b
	push	edx
	push	ecx
	mov	eax, ebx
	sub	eax, [sd_imports_ptr]
	add	eax, [buf_proc_mem]
	xor	edx, edx
	mov	ecx, 4h
	div	ecx
	mov	eax, edx
	pop	ecx
	pop	edx
	cmp	eax, 3h
	sbb	eax, eax
	neg	eax
	cmp	eax, 1h
	jnz	fc1_b
	mov	edi, 8h
	mov	eax, [ecx]
	sub	eax, [image_base]
fc1_d:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh
	jz	fc1_e
	cmp	eax, [edi+buf_256b4]
	jl	fc1_d
	cmp	eax, [edi+buf_256b8]
	ja	fc1_d
	sub	eax, [edi+buf_256b4]
	shr	eax, byte ptr 2h
	push	edx
	push	ecx
	push	eax
	mov	ecx, [edi+buf_256b8]
	sub	ecx, [edi+buf_256b4]
	shr	ecx, byte ptr 2h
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
	shl	eax, byte ptr 2h
	add	eax, [edi+buf_256b4]
	add	eax, [image_base]
	mov	[ecx], eax
	jmp	fc1_b
fc1_e:
	mov	edi, 8h
fc1_f:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh
	jz	fc1_b
	cmp	eax, [edi+buf_256d4]
	jl	fc1_f
	cmp	eax, [edi+buf_256f0]
	ja	fc1_f
	sub	eax, [edi+buf_256d4]
	shr	eax, byte ptr 2h
	push	edx
	push	ecx
	push	eax
	mov	ecx, [edi+buf_256f0]
	sub	ecx, [edi+buf_256d4]
	shr	ecx, byte ptr 2h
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
	shl	eax, byte ptr 2h
	add	eax, [edi+buf_256d4]
	add	eax, [image_base]
	mov	[ecx], eax
	jmp	fc1_b
fix_calls_v2:
	pusha
	mov	eax, offset sz_fixing_calls
	call	set_status_text
	popa
	mov	ecx, [num_sections]
	sub	ecx, 2h
	mov	esi, [pSectionHdrs]
fc2_a:
	push	esi
	push	ecx
	mov	ebx, [esi+14h]
	mov	edx, [esi+10h]
	mov	[sd_imports_ptr], ebx
	add	dword ptr [sd_imports_ptr], 2h
	mov	ecx, [esi+14h]
	add	ecx, [lpFileData]
	mov	esi, ecx
	add	edx, ebx
	add	ebx, 2h
	add	ecx, 2h
	sub	edx, 4h
fc2_b:
	inc	esi
	mov	eax, esi
	sub	eax, [lpFileData]
	cmp	eax, edx
	jl	fc2_c
	pop	ecx
	pop	esi
	add	esi, 28h
	dec	ecx
	jnz	fc2_a
	ret
fc2_c:
	sub	eax, ebx
	add	ebx, eax
	add	ecx, eax
	cmp	word ptr [ecx-2h], 15FFh
	jnz	fc2_b
	push	edx
	push	ecx
	mov	eax, ebx
	sub	eax, [sd_imports_ptr]
	xor	edx, edx
	mov	ecx, eax
	mov	edx, offset buf_key_data
	add	edx, 115h
	db	0FFh
	db	0D2h
	xor	eax, ecx
	mov	ecx, eax
	sub	edx, 115h
	db	0FFh
	db	0D2h
	xor	edx, edx
	xor	eax, ecx
	mov	ecx, 4h
	div	ecx
	mov	eax, edx
	pop	ecx
	pop	edx
	cmp	eax, 2h
	jnc	fc2_b
	mov	edi, 8h
	mov	eax, [ecx]
	sub	eax, [image_base]
fc2_d:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh
	jz	fc2_e
	cmp	eax, [edi+buf_256b4]
	jl	fc2_d
	cmp	eax, [edi+buf_256b8]
	ja	fc2_d
	sub	eax, [edi+buf_256b4]
	shr	eax, byte ptr 2h
	push	edx
	push	ecx
	push	eax
	mov	ecx, [edi+buf_256b8]
	sub	ecx, [edi+buf_256b4]
	shr	ecx, byte ptr 2h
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
	shl	eax, byte ptr 2h
	add	eax, [edi+buf_256b4]
	add	eax, [image_base]
	mov	[ecx], eax
	jmp	fc2_b
fc2_e:
	mov	edi, 8h
fc2_f:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh
	jz	fc2_b
	cmp	eax, [edi+buf_256d4]
	jl	fc2_f
	cmp	eax, [edi+buf_256f0]
	ja	fc2_f
	sub	eax, [edi+buf_256d4]
	shr	eax, byte ptr 2h
	push	edx
	push	ecx
	push	eax
	mov	ecx, [edi+buf_256f0]
	sub	ecx, [edi+buf_256d4]
	shr	ecx, byte ptr 2h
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
	shl	eax, byte ptr 2h
	add	eax, [edi+buf_256d4]
	add	eax, [image_base]
	mov	[ecx], eax
	jmp	fc2_b
fix_calls_v3:
	pusha
	mov	eax, offset sz_fixing_calls
	call	set_status_text
	popa
	; Reset diagnostic counters
	mov	dword ptr [fc3_seen_count], 0
	mov	dword ptr [fc3_accepted_count], 0
	; Log shellcode buffer info
	pusha
	mov	eax, offset sz_log_fc3_exec_buf
	mov	ebx, offset buf_key_data
	call	log_hex
	mov	eax, offset sz_log_fc3_bkd16
	mov	ebx, offset buf_key_data
	mov	ecx, 10h
	call	log_bytes
	mov	eax, offset sz_log_fc3_shellcode0
	mov	ebx, offset buf_key_data
	mov	ecx, 20h
	call	log_bytes
	mov	eax, offset sz_log_fc3_shellcode115
	mov	ebx, offset buf_key_data
	add	ebx, 115h
	mov	ecx, 20h
	call	log_bytes
	popa
	pusha
	xor	eax, eax
	mov	edi, offset section_map
	mov	esi, [dw_import_misc]
	add	esi, [sd_data_rva]
	add	esi, [lpFileData]
fc3_a:
	lea	ebx, [eax+eax*2]
	mov	bl, byte ptr [esi+ebx*2+2h]
	and	ebx, 1h
	test	ebx, ebx
	jz	fc3_b
	stosd
fc3_b:
	inc	eax
	cmp	eax, 40h
	jnz	fc3_a
	popa
	mov	ecx, [num_sections]
	sub	ecx, 2h
	mov	esi, [pSectionHdrs]
fc3_c:
	push	esi
	push	ecx
	mov	ebx, [esi+14h]
	mov	edx, [esi+10h]
	mov	[sd_imports_ptr], ebx
	add	dword ptr [sd_imports_ptr], 2h
	mov	ecx, [esi+14h]
	add	ecx, [lpFileData]
	mov	esi, ecx
	add	edx, ebx
	add	ebx, 2h
	add	ecx, 2h
	sub	edx, 4h
fc3_d:
	inc	esi
	mov	eax, esi
	sub	eax, [lpFileData]
	cmp	eax, edx
	jl	fc3_e
	pop	ecx
	pop	esi
	add	esi, 28h
	dec	ecx
	jnz	fc3_c
	; Log final counts before ret
	pusha
	mov	eax, offset sz_log_fc3_seen
	mov	ebx, [fc3_seen_count]
	call	log_hex
	mov	eax, offset sz_log_fc3_accepted
	mov	ebx, [fc3_accepted_count]
	call	log_hex
	popa
	ret
fc3_e:
	sub	eax, ebx
	add	ebx, eax
	add	ecx, eax
	cmp	word ptr [ecx-2h], 15FFh
	jnz	fc3_d
	pushfd
	inc	dword ptr [fc3_seen_count]
	popfd
	push	edx
	push	ecx
	mov	eax, ebx
	sub	eax, [sd_imports_ptr]
	xor	edx, edx
	mov	ecx, eax
	mov	edx, offset buf_key_data
	add	edx, 115h
	db	0FFh
	db	0D2h
	xor	eax, ecx
	mov	ecx, eax
	sub	edx, 115h
	db	0FFh
	db	0D2h
	xor	edx, edx
	xor	eax, ecx
	mov	ecx, 4h
	div	ecx
	mov	eax, edx
	pop	ecx
	pop	edx
	cmp	eax, 2h
	jnc	fc3_d
	pushfd
	inc	dword ptr [fc3_accepted_count]
	popfd
	mov	edi, 40h
	mov	eax, [ecx]
	sub	eax, [image_base]
fc3_f:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh
	jz	fc3_d
	cmp	dword ptr [edi+import_lo_rvas], 0h
	jz	fc3_f
	cmp	eax, [edi+import_lo_rvas]
	jl	fc3_f
	cmp	eax, [edi+import_hi_rvas]
	ja	fc3_f
	mov	[section_idx], edi
	shr	dword ptr [section_idx], byte ptr 2h
	sub	eax, [edi+import_lo_rvas]
	shr	eax, byte ptr 2h
fc3_g:
	push	edx
	push	ecx
	push	eax
	mov	ecx, [edi+import_hi_rvas]
	sub	ecx, [edi+import_lo_rvas]
	shr	ecx, byte ptr 2h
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
	shr	ecx, byte ptr 3h
	mov	edi, offset section_map
	mov	edx, [section_idx]
	mov	edx, [edi+edx*4]
	mov	eax, offset buf_import_rvas
	mov	edx, [eax+edx*4]
	add	edx, [sd_data_rva]
	add	edx, [lpFileData]
	xor	eax, eax
	mov	al, byte ptr [edx+ecx]
	test	al, al
	jz	fc3_h
	mov	ecx, [esp]
	and	ecx, 7h
	mov	edx, 1h
	shl	edx, cl
	and	eax, edx
	test	eax, eax
	jnz	fc3_h
	add	esp, 4h
	popa
	test	eax, eax
	jz	fc3_i
	jmp	fc3_g
fc3_h:
	add	esp, 4h
	popa
fc3_i:
	shl	eax, byte ptr 2h
	add	eax, [edi+import_lo_rvas]
	add	eax, [image_base]
	mov	[ecx], eax
	jmp	fc3_d
fix_calls_v4:
	pusha
	mov	eax, offset sz_fixing_calls
	call	set_status_text
	popa
	pusha
	xor	eax, eax
	mov	edi, offset section_map
	mov	esi, [dw_import_misc]
	add	esi, [sd_data_rva]
	add	esi, [lpFileData]
fc4_a:
	inc	eax
	lea	ebx, [eax+eax*2]
	dec	eax
	mov	bl, byte ptr [esi+ebx*2]
	and	ebx, 1h
	test	ebx, ebx
	jz	fc4_b
	stosd
fc4_b:
	inc	eax
	cmp	eax, 40h
	jnz	fc4_a
	popa
	mov	ecx, [num_sections]
	sub	ecx, 2h
	mov	esi, [pSectionHdrs]
fc4_c:
	push	esi
	push	ecx
	mov	ebx, [esi+14h]
	mov	edx, [esi+10h]
	mov	[sd_imports_ptr], ebx
	add	dword ptr [sd_imports_ptr], 2h
	mov	ecx, [esi+14h]
	add	ecx, [lpFileData]
	mov	esi, ecx
	add	edx, ebx
	add	ebx, 2h
	add	ecx, 2h
	sub	edx, 4h
fc4_d:
	inc	esi
	mov	eax, esi
	sub	eax, [lpFileData]
	cmp	eax, edx
	jl	fc4_e
	pop	ecx
	pop	esi
	add	esi, 28h
	dec	ecx
	jnz	fc4_c
	ret
fc4_e:
	sub	eax, ebx
	add	ebx, eax
	add	ecx, eax
	cmp	word ptr [ecx-2h], 15FFh
	jnz	fc4_d
	push	edx
	push	ecx
	mov	eax, ebx
	sub	eax, [sd_imports_ptr]
	xor	edx, edx
	mov	ecx, eax
	mov	edx, offset buf_key_data
	add	edx, 115h
	db	0FFh
	db	0D2h
	xor	eax, ecx
	mov	ecx, eax
	sub	edx, 115h
	db	0FFh
	db	0D2h
	xor	edx, edx
	xor	eax, ecx
	mov	ecx, 4h
	div	ecx
	mov	eax, edx
	pop	ecx
	pop	edx
	cmp	eax, 2h
	jnc	fc4_d
	mov	edi, 40h
	mov	eax, [ecx]
	sub	eax, [image_base]
fc4_f:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh
	jz	fc4_d
	cmp	dword ptr [edi+import_lo_rvas], 0h
	jz	fc4_f
	cmp	eax, [edi+import_lo_rvas]
	jl	fc4_f
	cmp	eax, [edi+import_hi_rvas]
	ja	fc4_f
	mov	[section_idx], edi
	shr	dword ptr [section_idx], byte ptr 2h
	sub	eax, [edi+import_lo_rvas]
	shr	eax, byte ptr 2h
	call	check_bit_table
	jz	fc4_d
fc4_g:
	push	edx
	push	ecx
	push	eax
	mov	ecx, [edi+import_hi_rvas]
	sub	ecx, [edi+import_lo_rvas]
	shr	ecx, byte ptr 2h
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
	shr	ecx, byte ptr 3h
	mov	edi, offset section_map
	mov	edx, [section_idx]
	mov	edx, [edi+edx*4]
	mov	eax, offset buf_import_rvas
	mov	edx, [eax+edx*4]
	add	edx, [sd_data_rva]
	add	edx, [lpFileData]
	xor	eax, eax
	mov	al, byte ptr [edx+ecx]
	test	al, al
	jz	fc4_h
	mov	ecx, [esp]
	and	ecx, 7h
	mov	edx, 1h
	shl	edx, cl
	and	eax, edx
	test	eax, eax
	jnz	fc4_h
	add	esp, 4h
	popa
	jmp	fc4_g
fc4_h:
	add	esp, 4h
	popa
	shl	eax, byte ptr 2h
	add	eax, [edi+import_lo_rvas]
	add	eax, [image_base]
	mov	[ecx], eax
	jmp	fc4_d
fix_calls_v5:
	pusha
	mov	eax, offset sz_fixing_calls
	call	set_status_text
	popa
	pusha
	xor	eax, eax
	mov	edi, offset section_map
	mov	esi, [dw_import_misc]
	add	esi, [sd_data_rva]
	add	esi, [lpFileData]
fc5_a:
	lea	ebx, [eax+eax*2]
	mov	bl, byte ptr [esi+ebx*2+2h]
	and	ebx, 1h
	test	ebx, ebx
	jz	fc5_b
	stosd
fc5_b:
	inc	eax
	cmp	eax, 40h
	jnz	fc5_a
	popa
	mov	ecx, [num_sections]
	sub	ecx, 2h
	mov	esi, [pSectionHdrs]
fc5_c:
	push	esi
	push	ecx
	mov	ebx, [esi+14h]
	mov	edx, [esi+10h]
	test	ebx, ebx
	jz	fix_calls_done
	mov	[sd_imports_ptr], ebx
	add	dword ptr [sd_imports_ptr], 2h
	mov	ecx, [esi+14h]
	add	ecx, [lpFileData]
	mov	esi, ecx
	add	edx, ebx
	add	ebx, 2h
	add	ecx, 2h
	sub	edx, 4h
fix_calls_loop:
	inc	esi
	mov	eax, esi
	sub	eax, [lpFileData]
	cmp	eax, edx
	jl	patch_thunk_call
fix_calls_done:
	pop	ecx
	pop	esi
	add	esi, 28h
	dec	ecx
	jnz	fc5_c
	ret
