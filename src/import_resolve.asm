; xor_decrypt_str -- byte-wise XOR with mutating key (complement of xor_crypt_str_v2)
; args: [ebp+8]=str, [ebp+0Ch]=length (< 8); key0=0x56, key = (key*0x32 + 0x34) & 0xFF
xor_decrypt_str:
	push	ebp
	mov	ebp, esp
	sub	esp, 8h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	xds_invalid
	cmp	dword ptr [ebp+0Ch], 8h
	jc	xds_init
xds_invalid:
	xor	ax, ax
	jmp	xds_ret
xds_init:
	mov	byte ptr [ebp-8h], 56h
	mov	dword ptr [ebp-4h], 0h
	jmp	xdstr_loop
xds_next:
	mov	eax, [ebp-4h]
	add	eax, 1h
	mov	[ebp-4h], eax
xdstr_loop:
	mov	ecx, [ebp-4h]
	cmp	ecx, [ebp+0Ch]
	jnc	xds_done
	mov	edx, [ebp+8h]
	mov	al, byte ptr [edx]
	xor	al, byte ptr [ebp-8h]
	mov	ecx, [ebp+8h]
	mov	byte ptr [ecx], al
	mov	edx, [ebp+8h]
	add	edx, 1h
	mov	[ebp+8h], edx
	mov	eax, [ebp-8h]
	and	eax, 0FFh
	imul	eax, eax, 32h
	add	eax, 34h
	mov	byte ptr [ebp-8h], al
	jmp	xds_next
xds_done:
	mov	ax, 1h
xds_ret:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret
; decrypt_imports_v1 -- locate import descriptor section by RVA,
; scan IMAGE_IMPORT_DESCRIPTOR list for kernel32/user32 by name prefix,
; patch first IAT entry with corresponding ptr from buf_api_export
decrypt_imports_v1:
	pusha
	mov	eax, offset sz_dec_imports
	call	set_status_text
	popa
	pusha
	mov	eax, [pSectionHdrs]
	mov	edx, [pe_dir_size]		; import directory RVA
di1_find_sec:
	mov	ebx, [eax+0Ch]			; VirtualAddress
	mov	ecx, [eax+10h]			; SizeOfRawData
	add	ecx, ebx
	cmp	edx, ecx
	jna	di1_check_hi
	add	eax, 28h
	jmp	di1_find_sec
di1_check_hi:
	cmp	edx, ebx
	jnc	di1_check_lo
	add	eax, 28h
	jmp	di1_find_sec
di1_check_lo:
	cmp	[eax+34h], edx
	jnz	di1_sec_found
	add	eax, 28h
	jmp	di1_find_sec
di1_sec_found:
	sub	ebx, [eax+14h]			; VirtualAddress - PointerToRawData = RVA->fileofs adj
	mov	[import_base_adj], ebx
	sub	[pe_dir_size], ebx		; convert RVA to file offset
	mov	edx, [eax+0Ch]
	mov	ebx, [eax+10h]
	mov	ecx, [eax+14h]
	mov	[import_sec_off], edx		; .VirtualAddress
	mov	[import_sec_size], ebx		; .SizeOfRawData
	mov	[import_sec_va], ecx		; .PointerToRawData
	mov	eax, [buf_proc_mem]
	rol	eax, byte ptr 8h
	xor	al, 0ABh
	mov	byte ptr [L_00410567], al
	mov	ebp, offset buf_api_export
	mov	ebx, [lpFileData]
	mov	edx, [pe_dir_size]
	add	edx, ebx
	sub	ebx, [import_base_adj]
di1_dll_loop:
	; walk IMAGE_IMPORT_DESCRIPTOR (0x14 bytes): +0=OriginalFirstThunk, +0Ch=Name, +10h=FirstThunk
	mov	eax, [edx]
	or	eax, [edx+0Ch]
	jnz	di1_dll_name
	popa
	ret
di1_dll_name:
	mov	esi, [edx+0Ch]			; Name RVA
	add	esi, ebx
	cmp	dword ptr [esi], 'NREK'		; 'KERN' in memory
	jz	di1_patch_iat
	cmp	dword ptr [esi], 'RESU'		; 'USER' in memory
	jz	di1_patch_iat
	cmp	dword ptr [esi], 'nrek'		; 'kern' in memory
	jz	di1_patch_iat
	cmp	dword ptr [esi], 'resu'		; 'user' in memory
	jnz	di1_dll_next
di1_patch_iat:
	mov	eax, [ebp+0h]
	add	ebp, 4h
	mov	esi, [edx]
	add	esi, ebx
	mov	ecx, [esi]
	or	ecx, ecx
	jnz	di1_dll_next
	mov	[esi], eax
di1_iat_next:
	mov	edi, [esi]
	or	edi, edi
	jnz	di1_decrypt
di1_dll_next:
	add	edx, 14h
	jmp	di1_dll_loop
di1_decrypt:
	xor	edi, [buf_proc_mem]
	mov	[esi], edi
	add	esi, 4h
	add	edi, ebx
	mov	word ptr [edi], 0h
	add	edi, 2h
	mov	cl, byte ptr [L_00410567]
di1_decrypt_loop:
	mov	al, byte ptr [edi]
	mov	ch, al
	xor	al, cl
	mov	byte ptr [edi], al
	jz	di1_iat_next
	mov	cl, ch
	inc	edi
	jmp	di1_decrypt_loop
decrypt_imports_v2:
	pusha
	mov	eax, offset sz_dec_imports
	call	set_status_text
	popa
	pusha
	mov	eax, offset import_dll_ptrs
	mov	[cur_import_ptr], eax
	mov	eax, [pSectionHdrs]
	mov	edx, [pe_dir_size]
di2_find_sec:
	mov	ebx, [eax+0Ch]
	mov	ecx, [eax+10h]
	add	ecx, ebx
	cmp	edx, ecx
	jna	di2_check_hi
	add	eax, 28h
	jmp	di2_find_sec
di2_check_hi:
	cmp	edx, ebx
	jnc	di2_check_lo
	add	eax, 28h
	jmp	di2_find_sec
di2_check_lo:
	cmp	[eax+34h], edx
	jnz	di2_sec_found
	add	eax, 28h
	jmp	di2_find_sec
di2_sec_found:
	sub	ebx, [eax+14h]
	mov	[import_base_adj], ebx
	sub	[pe_dir_size], ebx
	mov	edx, [eax+0Ch]
	mov	ebx, [eax+10h]
	mov	ecx, [eax+14h]
	mov	[import_sec_off], edx
	mov	[import_sec_size], ebx
	mov	[import_sec_va], ecx
	mov	eax, [buf_proc_mem]
	rol	eax, byte ptr 8h
	xor	al, 0ABh
	mov	byte ptr [L_00410567], al
	mov	ebp, offset buf_api_export
	mov	ebx, [lpFileData]
	mov	edx, [pe_dir_size]
	add	edx, ebx
	sub	ebx, [import_base_adj]
di2_dll_loop:
	mov	eax, [edx]
	or	eax, [edx+0Ch]
	jnz	di2_dll_name
	popa
	ret
di2_dll_name:
	mov	esi, [edx]
	add	esi, ebx
	cmp	dword ptr [esi], 0h
	jnz	di2_dll_next
	mov	eax, [cur_import_ptr]
	mov	[eax], edx
	add	eax, 4h
	mov	[cur_import_ptr], eax
	mov	eax, [ebp+0h]
	add	ebp, 4h
	mov	[esi], eax
	xor	ecx, ecx
	xor	eax, eax
di2_count_iat:
	cmp	[esi+ecx*4], eax
	jz	di2_store_count
	inc	ecx
	jmp	di2_count_iat
di2_store_count:
	mov	[iat_entry_count], ecx
	mov	[iat_entry_idx], eax
di2_patch_iat:
	mov	edi, [esi]
	or	edi, edi
	jnz	di2_decrypt_iat
di2_dll_next:
	add	edx, 14h
	jmp	di2_dll_loop
di2_decrypt_iat:
	mov	eax, [buf_proc_mem]
	mov	ecx, [iat_entry_count]
	add	ecx, [iat_entry_idx]
	rol	eax, cl
	inc	dword ptr [iat_entry_idx]
	xor	edi, eax
	mov	[esi], edi
	add	esi, 4h
	add	edi, ebx
	mov	word ptr [edi], 0h
	add	edi, 2h
	mov	cl, byte ptr [L_00410567]
di2_decrypt_name:
	mov	al, byte ptr [edi]
	mov	ch, al
	xor	al, cl
	mov	byte ptr [edi], al
	jz	di2_patch_iat
	mov	cl, ch
	inc	edi
	jmp	di2_decrypt_name
decrypt_imports_v3:
	pusha
	mov	eax, offset sz_dec_imports
	call	set_status_text
	popa
	pusha
	mov	eax, offset import_dll_ptrs
	mov	[cur_import_ptr], eax
	mov	eax, [pSectionHdrs]
	mov	edx, [pe_dir_size]
di3_find_sec:
	mov	ebx, [eax+0Ch]
	mov	ecx, [eax+10h]
	add	ecx, ebx
	cmp	edx, ecx
	jna	di3_check_hi
	add	eax, 28h
	jmp	di3_find_sec
di3_check_hi:
	cmp	edx, ebx
	jnc	di3_check_lo
	add	eax, 28h
	jmp	di3_find_sec
di3_check_lo:
	cmp	[eax+34h], edx
	jnz	di3_sec_found
	add	eax, 28h
	jmp	di3_find_sec
di3_sec_found:
	sub	ebx, [eax+14h]
	mov	[import_base_adj], ebx
	sub	[pe_dir_size], ebx
	mov	edx, [eax+0Ch]
	mov	ebx, [eax+10h]
	mov	ecx, [eax+14h]
	mov	[import_sec_off], edx
	mov	[import_sec_size], ebx
	mov	[import_sec_va], ecx
	mov	ebp, offset buf_api_export
	mov	ebx, [lpFileData]
	mov	edx, [pe_dir_size]
	add	edx, ebx
	sub	ebx, [import_base_adj]
di3_dll_loop:
	mov	eax, [edx]
	or	eax, [edx+0Ch]
	jnz	di3_dll_name
	popa
	ret
di3_dll_name:
	mov	esi, [edx]
	add	esi, ebx
	cmp	dword ptr [esi], 0h
	jnz	di3_dll_next
	mov	eax, [cur_import_ptr]
	mov	[eax], edx
	add	eax, 4h
	mov	[cur_import_ptr], eax
	mov	eax, [ebp+0h]
	add	ebp, 4h
	mov	[esi], eax
	xor	ecx, ecx
	xor	eax, eax
di3_count_iat:
	cmp	[esi+ecx*4], eax
	jz	di3_patch_iat
	inc	ecx
	jmp	di3_count_iat
di3_patch_iat:
	mov	[iat_entry_count], ecx
	mov	[iat_entry_idx], eax
	pusha
	push	offset buf_proc_mem
	push	ecx
	push	esi
	call	xor_crypt_v1
	add	esp, 0Ch
	popa
di3_iat_next:
	mov	edi, [esi]
	or	edi, edi
	jnz	di3_decrypt
di3_dll_next:
	add	edx, 14h
	jmp	di3_dll_loop
di3_decrypt:
	add	esi, 4h
	add	edi, ebx
	pusha
	movzx	ecx, byte ptr [edi]
	mov	word ptr [edi], 0h
	add	edi, 2h
	push	offset buf_proc_mem
	push	ecx
	push	edi
	call	xor_crypt_v3
	add	esp, 0Ch
	popa
	jmp	di3_iat_next
decrypt_imports_v4:
	pusha
	mov	eax, offset sz_dec_imports
	call	set_status_text
	popa
	pusha
	mov	eax, offset import_dll_ptrs
	mov	[cur_import_ptr], eax
	mov	eax, [pSectionHdrs]
	mov	edx, [pe_dir_size]
di4_find_sec:
	mov	ebx, [eax+0Ch]
	mov	ecx, [eax+10h]
	add	ecx, ebx
	cmp	edx, ecx
	jna	di4_check_hi
	add	eax, 28h
	jmp	di4_find_sec
di4_check_hi:
	cmp	edx, ebx
	jnc	di4_check_lo
	add	eax, 28h
	jmp	di4_find_sec
di4_check_lo:
	cmp	[eax+34h], edx
	jnz	di4_sec_found
	add	eax, 28h
	jmp	di4_find_sec
di4_sec_found:
	sub	ebx, [eax+14h]
	mov	[import_base_adj], ebx
	sub	[pe_dir_size], ebx
	mov	edx, [eax+0Ch]
	mov	ebx, [eax+10h]
	mov	ecx, [eax+14h]
	mov	[import_sec_off], edx
	mov	[import_sec_size], ebx
	mov	[import_sec_va], ecx
	mov	ebp, offset buf_api_export
	mov	ebx, [lpFileData]
	mov	edx, [pe_dir_size]
	add	edx, ebx
	sub	ebx, [import_base_adj]
di4_dll_loop:
	mov	eax, [edx]
	test	eax, eax
	jnz	di4_dll_name
	mov	dword ptr [L_00410556], 1h
	mov	eax, [edx+10h]
	mov	[edx], eax
di4_dll_name:
	or	eax, [edx+0Ch]
	jnz	di4_patch_iat
	popa
	ret
di4_patch_iat:
	mov	esi, [edx]
	add	esi, ebx
	cmp	dword ptr [esi], 0h
	jnz	di4_decrypt_iat
	pusha
	mov	edi, edx
	mov	eax, [edi+14h]
	sub	eax, 4h
	mov	edx, [edx]
	cmp	eax, edx
	jz	di4_decrypt_name
	popa
	mov	eax, [cur_import_ptr]
	mov	[eax], edx
	add	eax, 4h
	mov	[cur_import_ptr], eax
	mov	eax, [ebp+0h]
	add	ebp, 4h
	mov	[esi], eax
	xor	ecx, ecx
	xor	eax, eax
di4_iat_next:
	cmp	[esi+ecx*4], eax
	jz	di4_count_iat
	inc	ecx
	jmp	di4_iat_next
di4_count_iat:
	mov	[iat_entry_count], ecx
	mov	[iat_entry_idx], eax
	pusha
	push	offset buf_proc_mem
	push	ecx
	push	esi
	call	xor_crypt_v2
	add	esp, 0Ch
	popa
di4_store_count:
	mov	edi, [esi]
	or	edi, edi
	jnz	di4_dll_next
di4_decrypt_iat:
	add	edx, 14h
	jmp	di4_dll_loop
di4_dll_next:
	add	esi, 4h
	add	edi, ebx
	pusha
	movzx	ecx, byte ptr [edi]
	mov	word ptr [edi], 0h
	add	edi, 2h
	push	offset buf_proc_mem
	push	ecx
	push	edi
	call	xor_crypt_v4
	add	esp, 0Ch
	popa
	jmp	di4_store_count
di4_decrypt_name:
	popa
	jmp	di4_decrypt_iat
demangle_api:
	pusha
	mov	eax, offset sz_demangling
	call	set_status_text
	popa
	pusha
	mov	eax, [lpFileData]
	mov	edi, [pe_dir_size]
	add	edi, eax
da_init:
	mov	ebx, [edi]
	or	ebx, [edi+0Ch]
	jnz	da_find_lib
	call	patch_import_tbl
	popa
	ret
da_find_lib:
	mov	esi, [edi+0Ch]
	sub	esi, [import_base_adj]
	add	esi, eax
	cmp	dword ptr [esi], 'NREK'		; 'KERN' in memory
	jz	da_resolve_loop
	cmp	dword ptr [esi], 'RESU'		; 'USER' in memory
	jz	da_resolve_loop
	cmp	dword ptr [esi], 'nrek'		; 'kern' in memory
	jz	da_resolve_loop
	cmp	dword ptr [esi], 'resu'		; 'user' in memory
	jz	da_resolve_loop
da_lib_found:
	add	edi, 14h
	jmp	da_init
da_resolve_loop:
	mov	ebx, [edi]
	sub	ebx, [import_base_adj]
	add	ebx, eax
	mov	[sort_iat_base], ebx
	xor	edx, edx
da_get_addr:
	inc	edx
	cmp	dword ptr [ebx+edx*4], 0h
	jnz	da_get_addr
	mov	[sort_iat_count], edx
	call	da_addr_found
	call	sort_import_tbl
	jmp	da_lib_found
da_addr_found:
	pusha
	xor	ebp, ebp
	xor	edx, edx
	mov	esi, [sort_iat_count]
	mov	eax, esi
da_decrypt_name:
	inc	edx
	shr	eax, 1
	jnz	da_decrypt_name
	mov	[sort_shift_bits], edx
	mov	edi, [buf_proc_mem]
	mov	ebx, offset sort_index_tbl
	xor	eax, eax
da_name_loop:
	mov	[ebx+eax*4], eax
	inc	eax
	cmp	eax, esi
	jc	da_name_loop
da_next_entry:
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
	jz	da_loop_back
	push	dword ptr [ebx+ebp*4]
	mov	edx, [ebx+eax*4]
	mov	[ebx+ebp*4], edx
	pop	dword ptr [ebx+eax*4]
da_loop_back:
	inc	ebp
	cmp	ebp, esi
	jc	da_next_entry
	popa
	ret

; sort_import_tbl patch_import_tbl
INCLUDE relocations.asm
