; read_proc_sections -- copy non-standard PE sections from the suspended target
; back into our file buffer, then rewrite AddressOfEntryPoint to point at the
; decrypted SafeDisc loader so the rebuilt exe runs the unwrapped code directly.
read_proc_sections:
	pusha
	mov	eax, offset sz_reading_sections
	call	set_status_text
	popa
	mov	eax, [ctx_esp_area]
	mov	[api_node_save], eax
	push	dword ptr 1h
	call	Sleep
	mov	esi, [pSectionHdrs]
	mov	edi, [lpFileData]
	mov	ebx, [num_sections]
	dec	ebx
rps_section_loop:
	; iterate IMAGE_SECTION_HEADER entries; SafeDisc shell data lives in non-standard sections
	cmp	dword ptr [esi], 'adr.'		; '.rda' in memory -- skip .rdata
	jz	rps_section_next
	cmp	dword ptr [esi], 'adi.'		; '.ida' in memory -- skip .idata
	jz	rps_section_next
	cmp	dword ptr [esi], 'rsr.'		; '.rsr' in memory -- skip .rsrc
	jz	rps_section_next
	cmp	dword ptr [esi+14h], 0h		; PointerToRawData
	jz	rps_section_next
	mov	eax, [esi+0Ch]			; VirtualAddress
	add	eax, [image_base]
	mov	edx, [esi+14h]			; PointerToRawData
	add	edx, edi
	push	dword ptr 0h
	push	dword ptr [esi+10h]		; SizeOfRawData
	push	edx
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
rps_section_next:
	add	esi, 28h				; sizeof(IMAGE_SECTION_HEADER)
	dec	ebx
	jnz	rps_section_loop
	; rewrite OptionalHeader.AddressOfEntryPoint -> decrypted loader RVA
	mov	eax, [proc_loader_va]
	sub	eax, [image_base]
	mov	esi, [pPEHdr]
	mov	[esi+28h], eax			; OptionalHeader.AddressOfEntryPoint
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
	add	ebx, edi
	ret
decrypt_key_block:
	mov	edi, offset L_004105C0
	mov	eax, 56AC42FEh
	xor	[edi], eax
	xor	[edi+4h], eax
	xor	[edi+8h], eax
	xor	[edi+0Ch], eax
	mov	esi, offset L_004105E0
	lodsd
	xor	[edi], eax
	xor	[edi+8h], eax
	lodsd
	xor	[edi+4h], eax
	xor	[edi+0Ch], eax
	lodsd
	xor	[edi], eax
	xor	[edi+8h], eax
	lodsd
	xor	[edi+4h], eax
	xor	[edi+0Ch], eax
	lodsd
	xor	[edi], eax
	lodsd
	xor	[edi+4h], eax
	lodsd
	xor	[edi+8h], eax
	lodsd
	xor	[edi+0Ch], eax
	lodsd
	xor	[edi], eax
	lodsd
	xor	[edi+4h], eax
	lodsd
	xor	[edi+8h], eax
	lodsd
	xor	[edi+0Ch], eax
	ret
decrypt_key_table:
	mov	edi, offset buf_xor_key2
	mov	eax, 9CFE94E0h
	xor	eax, 0D78A3FE9h
	xor	eax, 0A167D52Eh
	xor	eax, 0AB3E1BFCh
	xor	eax, 3D42A236h
	mov	ecx, 1FFh
dkt_xor1:
	xor	[edi+ecx*4], eax
	dec	ecx
	jns	dkt_xor1
	mov	eax, [dw_b380]
	xor	eax, [dw_b384]
	xor	eax, [dw_b388]
	xor	eax, [dw_b38c]
	mov	ecx, 1FFh
dkt_xor2:
	xor	[edi+ecx*4], eax
	dec	ecx
	jns	dkt_xor2
	mov	edi, offset buf_xor_key3
	mov	esi, offset buf_key_table
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
dkt_xor3:
	xor	[ecx+edi], ebx
	xor	[ecx+edi+4h], eax
	sub	ecx, 8h
	jns	dkt_xor3
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
dkt_xor4:
	xor	[ecx+edi], ebx
	xor	[ecx+edi+4h], eax
	sub	ecx, 8h
	jns	dkt_xor4
	mov	edi, offset buf_xor_key2
	mov	ecx, 7F0h
dkt_xor5:
	mov	eax, [esi]
	xor	[ecx+edi], eax
	mov	eax, [esi+4h]
	xor	[ecx+edi+4h], eax
	mov	eax, [esi+8h]
	xor	[ecx+edi+8h], eax
	mov	eax, [esi+0Ch]
	xor	[ecx+edi+0Ch], eax
	sub	ecx, 10h
	jns	dkt_xor5
	add	esi, 10h
	mov	ecx, 7F0h
dkt_xor6:
	mov	eax, [esi]
	xor	[ecx+edi], eax
	mov	eax, [esi+4h]
	xor	[ecx+edi+4h], eax
	mov	eax, [esi+8h]
	xor	[ecx+edi+8h], eax
	mov	eax, [esi+0Ch]
	xor	[ecx+edi+0Ch], eax
	sub	ecx, 10h
	jns	dkt_xor6
	add	esi, 10h
	mov	edi, offset buf_xor_key3
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
dkt_xor7:
	xor	[ecx+edi], ebx
	xor	[ecx+edi+4h], eax
	sub	ecx, 8h
	jns	dkt_xor7
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
dkt_xor8:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	dkt_xor8
	mov	edi, offset buf_xor_key2
	mov	ecx, 7F0h
dkt_xor9:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	dkt_xor9
	add	esi, 10h
	mov	ecx, 7F0h
dkt_xor10:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	dkt_xor10
	mov	esi, offset buf_b39c
	mov	ecx, 7F8h
	lodsd
	xchg	eax, ebx
	lodsd
dkt_xor11:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	dkt_xor11
	mov	ecx, 7F8h
	lodsd
	xchg	eax, ebx
	lodsd
dkt_xor12:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	dkt_xor12
	mov	ecx, 7F0h
dkt_xor13:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	dkt_xor13
	add	esi, 10h
	mov	ecx, 7F0h
dkt_xor14:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	dkt_xor14
	ret
; rva_to_fileofs -- walk section headers to find section containing [api_entry_va] RVA
; returns: edx = lpFileData + (RVA - section.VirtualAddress) + section.PointerToRawData
rva_to_fileofs:
	mov	edx, [api_entry_va]
	sub	edx, [image_base]		; edx = target RVA
	mov	eax, [pSectionHdrs]
r2f_loop:
	mov	ebx, [eax+0Ch]			; VirtualAddress
	mov	ecx, [eax+10h]			; SizeOfRawData
	add	ecx, ebx			; section end VA
	cmp	edx, ecx
	jna	r2f_check_end
	add	eax, 28h
	jmp	r2f_loop
r2f_check_end:
	cmp	edx, ebx
	jnc	r2f_check_start
	add	eax, 28h
	jmp	r2f_loop
r2f_check_start:
	cmp	[eax+34h], edx			; section custom field bound check
	jnz	r2f_found
	add	eax, 28h
	jmp	r2f_loop
r2f_found:
	sub	edx, [eax+0Ch]			; - VirtualAddress
	add	edx, [eax+14h]			; + PointerToRawData
	add	edx, [lpFileData]		; + base buffer = file offset
	ret
find_api_table_v1:
	inc	esi
	cmp	esi, edx
	jz	err_api_ptrs
	cmp	dword ptr [esi], 'ssb.'		; '.bss' in memory
	jnz	find_api_table_v1
	sub	esi, 100h
	push	ebx
fat1_scan:
	inc	esi
	cmp	edx, esi
	jz	err_api_ptrs
	cmp	dword ptr [esi], 6h
	ja	fat1_scan
	cmp	dword ptr [esi], 1h
	jc	fat1_scan
	cmp	dword ptr [esi-4h], 0h
	jnz	fat1_scan
	xor	ecx, ecx
fat1_validate:
	cmp	ecx, [esi]
	jnc	fat1_extract
	mov	eax, [esi+ecx*8+4h]
	mov	ebx, [esi+ecx*8+8h]
	cmp	eax, ebx
	jnz	fat1_scan
	test	eax, eax
	jz	fat1_scan
	mov	ebx, [esi+ecx*8]
	cmp	eax, ebx
	jz	fat1_scan
	inc	ecx
	jmp	fat1_validate
fat1_extract:
	pop	ebx
	xor	ecx, ecx
fat1_copy:
	cmp	ecx, [esi]
	jnc	fat1_done
	mov	eax, [esi+ecx*8+4h]
	mov	[ebx+ecx*4], eax
	inc	ecx
	jmp	fat1_copy
fat1_done:
	xor	eax, eax
	mov	[ebx+ecx*4], eax
	ret
; xor_decrypt_chain -- decrypt 0x21-dword struct in place
; key starts at struct[0]; each step subtracts 0x2C9AD659 and XORs into struct[i] (i=1..0x20)
xor_decrypt_chain:
	push	ebp
	mov	ebp, esp
	sub	esp, 0Ch
	push	ebx
	push	esi
	push	edi
	mov	dword ptr [ebp-0Ch], 21h	; entry count (33 dwords)
	mov	eax, [ebp+8h]
	mov	ecx, [eax]			; key = struct[0]
	mov	[ebp-8h], ecx
	mov	dword ptr [ebp-4h], 1h		; i = 1
	jmp	xdc_loop
xdc_next:
	mov	edx, [ebp-4h]
	add	edx, 1h
	mov	[ebp-4h], edx
xdc_loop:
	mov	eax, [ebp-4h]
	cmp	eax, [ebp-0Ch]
	jnc	xdc_done
	mov	ecx, [ebp-8h]
	sub	ecx, 2C9AD659h			; key -= constant per iteration
	mov	[ebp-8h], ecx
	mov	edx, [ebp-4h]
	mov	eax, [ebp+8h]
	mov	ecx, [eax+edx*4]
	xor	ecx, [ebp-8h]
	mov	edx, [ebp-4h]
	mov	eax, [ebp+8h]
	mov	[eax+edx*4], ecx
	jmp	xdc_next
xdc_done:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret
find_api_table_v2:
	pusha
	mov	edi, ebx
	xor	eax, eax
	mov	ecx, 20h
	rep	stosd
	popa
	inc	esi
	cmp	esi, edx
	jz	err_api_ptrs
	cmp	dword ptr [esi], 'ssb.'		; '.bss' in memory
	jnz	find_api_table_v2
	sub	esi, 100h
	push	ebx
fat2_scan:
	inc	esi
	cmp	edx, esi
	jz	err_api_ptrs
	cmp	dword ptr [esi], 10h
	ja	fat2_scan
	cmp	dword ptr [esi], 1h
	jc	fat2_scan
	cmp	dword ptr [esi-4h], 0h
	jnz	fat2_scan
	xor	ecx, ecx
fat2_validate:
	cmp	ecx, [esi]
	jnc	fat2_extract
	mov	eax, [esi+ecx*8+4h]
	mov	ebx, [esi+ecx*8+8h]
	cmp	eax, ebx
	jnz	fat2_scan
	test	eax, eax
	jz	fat2_scan
	mov	ebx, [esi+ecx*8]
	cmp	eax, ebx
	jz	fat2_scan
	inc	ecx
	jmp	fat2_validate
fat2_extract:
	pop	ebx
	xor	ecx, ecx
fat2_copy:
	cmp	ecx, [esi]
	jnc	fat2_done
	mov	eax, [esi+ecx*8+4h]
	mov	[ebx+ecx*4], eax
	inc	ecx
	jmp	fat2_copy
fat2_done:
	xor	eax, eax
	mov	[ebx+ecx*4], eax
	ret
copy_key_data:
	pusha
	mov	esi, offset buf_xor_key1
	mov	ecx, [esi]
	add	esi, 8h
	mov	edi, ebx
ckd_loop:
	movsd
	add	esi, 4h
	dec	ecx
	jnz	ckd_loop
	mov	ecx, 10h
	xor	eax, eax
	rep	stosd
	popa
	ret
xor_decrypt_struct:
	pusha
	mov	edi, offset api_struct
	mov	ecx, 1Ah
xdstruct_loop:
	mov	eax, [edi]
	imul	eax, ecx
	xor	[edi+ecx*4], eax
	dec	ecx
	jnz	xdstruct_loop
	popa
	ret
walk_api_chain_v1:
	mov	eax, [api_node_va]
	add	eax, ebx
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	edx, [api_lib_key]
	call	xor_decrypt_struct
	mov	eax, [api_s_next]
	mov	[next_api_va], eax
	mov	eax, [api_s_flags]
	and	eax, 40000000h
	test	eax, eax
	jz	wac1_store
	mov	eax, [api_s_field6]
	mov	[eax*4+buf_api_decrypt], edx
wac1_store:
	mov	eax, [next_api_va]
	mov	[api_node_va], eax
	test	eax, eax
	jnz	walk_api_chain_v1
	mov	eax, [api_result]
	ret
walk_api_chain_v2:
	mov	eax, [api_node_va]
	add	eax, ebx
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	edx, [api_struct_data]
	mov	esi, [api_struct]
	shl	esi, byte ptr 4h
	xor	esi, [api_s_field9]
	call	xor_decrypt_struct
	mov	eax, [api_s_next]
	mov	[next_api_va], eax
	mov	eax, [api_s_flags]
	and	eax, 40000000h
	test	eax, eax
	jz	wac2_store
	mov	eax, [api_lib_idx]
	mov	[eax*4+buf_api_decrypt], edx
wac2_store:
	mov	eax, [next_api_va]
	mov	[api_node_va], eax
	test	eax, eax
	jnz	walk_api_chain_v2
	mov	eax, esi
	ret
walk_api_chain_v3:
	mov	eax, [api_node_va]
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset api_struct
	push	eax
	push	dword ptr [process_info]
	call	ReadProcessMemory
	mov	edx, [api_struct_data]
	mov	esi, [api_va]
	xor	esi, 0FF150003h
	push	edx
	mov	edx, [api_s_next]
	imul	edx, edx, 0Ah
	xor	edx, esi
	mov	esi, edx
	pop	edx
	pusha
	mov	esi, offset api_struct
	mov	edi, [esi+8h]
	mov	ebx, 0FF150003h
	mov	edx, [esi+14h]
	xor	edx, ebx
	mov	ecx, edi
	shl	ecx, byte ptr 2h
	xor	edx, ecx
	mov	[esi+14h], edx
	mov	edx, [esi+44h]
	xor	edx, ebx
	mov	ecx, edi
	imul	ecx, ecx, 0Dh
	xor	edx, ecx
	mov	[esi+44h], edx
	mov	edx, [esi+70h]
	xor	edx, ebx
	mov	ecx, edi
	imul	ecx, ecx, 16h
	xor	edx, ecx
	mov	[esi+70h], edx
	popa
	mov	eax, [api_chain_ptr]
	mov	[next_api_va], eax
	mov	eax, [api_s_flags]
	and	eax, 40000000h
	test	eax, eax
	jz	wac3_store
	mov	eax, [api_iat_idx]
	mov	[eax*4+buf_api_decrypt], edx
wac3_store:
	mov	eax, [next_api_va]
	mov	[api_node_va], eax
	test	eax, eax
	jnz	walk_api_chain_v3
	mov	eax, esi
	ret
