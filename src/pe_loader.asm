; tea_decrypt -- TEA-style 64-bit block decrypt
; arg1 = ptr to {v0, v1} block; arg2 = ptr to 4-dword round key table
; uses round count from L_0040F56F, delta from L_0040F56B
tea_decrypt:
	push	ebp
	mov	ebp, esp
	sub	esp, 10h
	mov	eax, [ebp+8h]
	mov	ecx, [eax]
	mov	[ebp-8h], ecx			; v0 = block[0]
	mov	edx, [ebp+8h]
	mov	eax, [edx+4h]
	mov	[ebp-0Ch], eax			; v1 = block[1]
	mov	ecx, [L_0040F56F]
	mov	[ebp-10h], ecx			; round counter
	mov	edx, [L_0040F56B]
	shl	edx, byte ptr 5h		; sum = delta << 5 (initial schedule)
	mov	[ebp-4h], edx
tea_loop:
	mov	eax, [ebp-10h]
	mov	ecx, [ebp-10h]
	sub	ecx, 1h
	mov	[ebp-10h], ecx
	test	eax, eax
	jna	tea_done
	mov	edx, [ebp-8h]
	shl	edx, byte ptr 4h
	mov	eax, [ebp+0Ch]
	add	edx, [eax+8h]
	mov	ecx, [ebp-8h]
	add	ecx, [ebp-4h]
	xor	edx, ecx
	mov	eax, [ebp-8h]
	shr	eax, byte ptr 5h
	mov	ecx, [ebp+0Ch]
	add	eax, [ecx+0Ch]
	xor	edx, eax
	mov	eax, [ebp-0Ch]
	sub	eax, edx
	mov	[ebp-0Ch], eax
	mov	ecx, [ebp-0Ch]
	shl	ecx, byte ptr 4h
	mov	edx, [ebp+0Ch]
	add	ecx, [edx]
	mov	eax, [ebp-0Ch]
	add	eax, [ebp-4h]
	xor	ecx, eax
	mov	edx, [ebp-0Ch]
	shr	edx, byte ptr 5h
	mov	eax, [ebp+0Ch]
	add	edx, [eax+4h]
	xor	ecx, edx
	mov	edx, [ebp-8h]
	sub	edx, ecx
	mov	[ebp-8h], edx
	mov	eax, [ebp-4h]
	sub	eax, [L_0040F56B]
	mov	[ebp-4h], eax
	jmp	tea_loop
tea_done:
	mov	ecx, [ebp+8h]
	mov	edx, [ebp-8h]
	mov	[ecx], edx
	mov	eax, [ebp+8h]
	mov	ecx, [ebp-0Ch]
	mov	[eax+4h], ecx
	mov	esp, ebp
	pop	ebp
	ret
; check_bit_table -- query per-section import bitmap to validate slot in eax
; returns: clears CF if bit set (valid relocation target)
check_bit_table:
	pusha
	push	eax
	mov	ecx, eax
	shr	ecx, byte ptr 3h		; byte index = bit_idx / 8
	mov	edi, offset section_map
	mov	edx, [section_idx]
	mov	edx, [edi+edx*4]		; section -> import_rva slot
	mov	eax, offset buf_import_rvas
	mov	edx, [eax+edx*4]
	add	edx, [sd_data_rva]
	add	edx, [lpFileData]
	movzx	eax, byte ptr [edx+ecx]
	mov	ecx, [esp]
	and	ecx, 7h
	mov	edx, 1h
	shl	edx, cl
	and	eax, edx
	pop	ebx
	test	eax, eax
	popa
	ret
load_and_decrypt:
	push	ebp
	mov	ebp, esp
	sub	esp, 54h
	push	ebx
	push	esi
	push	edi
	mov	eax, [ebp+8h]
	mov	ecx, [eax]
	mov	[ebp-4h], ecx
	mov	edx, [ebp+8h]
	mov	eax, [edx+4h]
	mov	[ebp-8h], eax
	mov	ecx, [ebp+8h]
	mov	edx, [ecx+8h]
	mov	[ebp-0Ch], edx
	mov	eax, [ebp+8h]
	mov	ecx, [eax+0Ch]
	mov	[ebp-10h], ecx
	push	dword ptr 40h
	mov	edx, [ebp+0Ch]
	push	edx
	lea	eax, [ebp-50h]
	push	eax
	call	read_be_dwords
	add	esp, 0Ch
	mov	eax, 0D76AA478h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-8h]
	and	ecx, [ebp-0Ch]
	mov	edx, [ebp-8h]
	not	edx
	and	edx, [ebp-10h]
	or	ecx, edx
	add	ecx, [ebp-50h]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-4h]
	add	eax, ecx
	mov	[ebp-4h], eax
	mov	ecx, [ebp-4h]
	shl	ecx, byte ptr 7h
	mov	edx, [ebp-4h]
	shr	edx, byte ptr 19h
	or	ecx, edx
	mov	[ebp-4h], ecx
	mov	eax, [ebp-4h]
	add	eax, [ebp-8h]
	mov	[ebp-4h], eax
	mov	eax, 0E8C7B756h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-4h]
	and	ecx, [ebp-8h]
	mov	edx, [ebp-4h]
	not	edx
	and	edx, [ebp-0Ch]
	or	ecx, edx
	add	ecx, [ebp-4Ch]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-10h]
	add	eax, ecx
	mov	[ebp-10h], eax
	mov	ecx, [ebp-10h]
	shl	ecx, byte ptr 0Ch
	mov	edx, [ebp-10h]
	shr	edx, byte ptr 14h
	or	ecx, edx
	mov	[ebp-10h], ecx
	mov	eax, [ebp-10h]
	add	eax, [ebp-4h]
	mov	[ebp-10h], eax
	mov	eax, 242070DBh
	mov	[ebp-54h], eax
	mov	ecx, [ebp-10h]
	and	ecx, [ebp-4h]
	mov	edx, [ebp-10h]
	not	edx
	and	edx, [ebp-8h]
	or	ecx, edx
	add	ecx, [ebp-48h]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-0Ch]
	add	eax, ecx
	mov	[ebp-0Ch], eax
	mov	ecx, [ebp-0Ch]
	shl	ecx, byte ptr 11h
	mov	edx, [ebp-0Ch]
	shr	edx, byte ptr 0Fh
	or	ecx, edx
	mov	[ebp-0Ch], ecx
	mov	eax, [ebp-0Ch]
	add	eax, [ebp-10h]
	mov	[ebp-0Ch], eax
	mov	eax, 0C1BDCEEEh
	mov	[ebp-54h], eax
	mov	ecx, [ebp-0Ch]
	and	ecx, [ebp-10h]
	mov	edx, [ebp-0Ch]
	not	edx
	and	edx, [ebp-4h]
	or	ecx, edx
	add	ecx, [ebp-44h]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-8h]
	add	eax, ecx
	mov	[ebp-8h], eax
	mov	ecx, [ebp-8h]
	shl	ecx, byte ptr 16h
	mov	edx, [ebp-8h]
	shr	edx, byte ptr 0Ah
	or	ecx, edx
	mov	[ebp-8h], ecx
	mov	eax, [ebp-8h]
	add	eax, [ebp-0Ch]
	mov	[ebp-8h], eax
	mov	eax, 0F57C0FAFh
	mov	[ebp-54h], eax
	mov	ecx, [ebp-8h]
	and	ecx, [ebp-0Ch]
	mov	edx, [ebp-8h]
	not	edx
	and	edx, [ebp-10h]
	or	ecx, edx
	add	ecx, [ebp-40h]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-4h]
	add	eax, ecx
	mov	[ebp-4h], eax
	mov	ecx, [ebp-4h]
	shl	ecx, byte ptr 7h
	mov	edx, [ebp-4h]
	shr	edx, byte ptr 19h
	or	ecx, edx
	mov	[ebp-4h], ecx
	mov	eax, [ebp-4h]
	add	eax, [ebp-8h]
	mov	[ebp-4h], eax
	mov	eax, 4787C62Ah
	mov	[ebp-54h], eax
	mov	ecx, [ebp-4h]
	and	ecx, [ebp-8h]
	mov	edx, [ebp-4h]
	not	edx
	and	edx, [ebp-0Ch]
	or	ecx, edx
	add	ecx, [ebp-3Ch]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-10h]
	add	eax, ecx
	mov	[ebp-10h], eax
	mov	ecx, [ebp-10h]
	shl	ecx, byte ptr 0Ch
	mov	edx, [ebp-10h]
	shr	edx, byte ptr 14h
	or	ecx, edx
	mov	[ebp-10h], ecx
	mov	eax, [ebp-10h]
	add	eax, [ebp-4h]
	mov	[ebp-10h], eax
	mov	eax, 0A8304613h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-10h]
	and	ecx, [ebp-4h]
	mov	edx, [ebp-10h]
	not	edx
	and	edx, [ebp-8h]
	or	ecx, edx
	add	ecx, [ebp-38h]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-0Ch]
	add	eax, ecx
	mov	[ebp-0Ch], eax
	mov	ecx, [ebp-0Ch]
	shl	ecx, byte ptr 11h
	mov	edx, [ebp-0Ch]
	shr	edx, byte ptr 0Fh
	or	ecx, edx
	mov	[ebp-0Ch], ecx
	mov	eax, [ebp-0Ch]
	add	eax, [ebp-10h]
	mov	[ebp-0Ch], eax
	mov	eax, 0FD469501h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-0Ch]
	and	ecx, [ebp-10h]
	mov	edx, [ebp-0Ch]
	not	edx
	and	edx, [ebp-4h]
	or	ecx, edx
	add	ecx, [ebp-34h]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-8h]
	add	eax, ecx
	mov	[ebp-8h], eax
	mov	ecx, [ebp-8h]
	shl	ecx, byte ptr 16h
	mov	edx, [ebp-8h]
	shr	edx, byte ptr 0Ah
	or	ecx, edx
	mov	[ebp-8h], ecx
	mov	eax, [ebp-8h]
	add	eax, [ebp-0Ch]
	mov	[ebp-8h], eax
	mov	eax, 698098D8h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-8h]
	and	ecx, [ebp-0Ch]
	mov	edx, [ebp-8h]
	not	edx
	and	edx, [ebp-10h]
	or	ecx, edx
	add	ecx, [ebp-30h]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-4h]
	add	eax, ecx
	mov	[ebp-4h], eax
	mov	ecx, [ebp-4h]
	shl	ecx, byte ptr 7h
	mov	edx, [ebp-4h]
	shr	edx, byte ptr 19h
	or	ecx, edx
	mov	[ebp-4h], ecx
	mov	eax, [ebp-4h]
	add	eax, [ebp-8h]
	mov	[ebp-4h], eax
	mov	eax, 8B44F7AFh
	mov	[ebp-54h], eax
	mov	ecx, [ebp-4h]
	and	ecx, [ebp-8h]
	mov	edx, [ebp-4h]
	not	edx
	and	edx, [ebp-0Ch]
	or	ecx, edx
	add	ecx, [ebp-2Ch]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-10h]
	add	eax, ecx
	mov	[ebp-10h], eax
	mov	ecx, [ebp-10h]
	shl	ecx, byte ptr 0Ch
	mov	edx, [ebp-10h]
	shr	edx, byte ptr 14h
	or	ecx, edx
	mov	[ebp-10h], ecx
	mov	eax, [ebp-10h]
	add	eax, [ebp-4h]
	mov	[ebp-10h], eax
	mov	eax, 0FFFF5BB1h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-10h]
	and	ecx, [ebp-4h]
	mov	edx, [ebp-10h]
	not	edx
	and	edx, [ebp-8h]
	or	ecx, edx
	add	ecx, [ebp-28h]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-0Ch]
	add	eax, ecx
	mov	[ebp-0Ch], eax
	mov	ecx, [ebp-0Ch]
	shl	ecx, byte ptr 11h
	mov	edx, [ebp-0Ch]
	shr	edx, byte ptr 0Fh
	or	ecx, edx
	mov	[ebp-0Ch], ecx
	mov	eax, [ebp-0Ch]
	add	eax, [ebp-10h]
	mov	[ebp-0Ch], eax
	mov	eax, 895CD7BEh
	mov	[ebp-54h], eax
	mov	ecx, [ebp-0Ch]
	and	ecx, [ebp-10h]
	mov	edx, [ebp-0Ch]
	not	edx
	and	edx, [ebp-4h]
	or	ecx, edx
	add	ecx, [ebp-24h]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-8h]
	add	eax, ecx
	mov	[ebp-8h], eax
	mov	ecx, [ebp-8h]
	shl	ecx, byte ptr 16h
	mov	edx, [ebp-8h]
	shr	edx, byte ptr 0Ah
	or	ecx, edx
	mov	[ebp-8h], ecx
	mov	eax, [ebp-8h]
	add	eax, [ebp-0Ch]
	mov	[ebp-8h], eax
	mov	eax, 6B901122h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-8h]
	and	ecx, [ebp-0Ch]
	mov	edx, [ebp-8h]
	not	edx
	and	edx, [ebp-10h]
	or	ecx, edx
	add	ecx, [ebp-20h]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-4h]
	add	eax, ecx
	mov	[ebp-4h], eax
	mov	ecx, [ebp-4h]
	shl	ecx, byte ptr 7h
	mov	edx, [ebp-4h]
	shr	edx, byte ptr 19h
	or	ecx, edx
	mov	[ebp-4h], ecx
	mov	eax, [ebp-4h]
	add	eax, [ebp-8h]
	mov	[ebp-4h], eax
	mov	eax, 0FD987193h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-4h]
	and	ecx, [ebp-8h]
	mov	edx, [ebp-4h]
	not	edx
	and	edx, [ebp-0Ch]
	or	ecx, edx
	add	ecx, [ebp-1Ch]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-10h]
	add	eax, ecx
	mov	[ebp-10h], eax
	mov	ecx, [ebp-10h]
	shl	ecx, byte ptr 0Ch
	mov	edx, [ebp-10h]
	shr	edx, byte ptr 14h
	or	ecx, edx
	mov	[ebp-10h], ecx
	mov	eax, [ebp-10h]
	add	eax, [ebp-4h]
	mov	[ebp-10h], eax
	mov	eax, 0A679438Eh
	mov	[ebp-54h], eax
	mov	ecx, [ebp-10h]
	and	ecx, [ebp-4h]
	mov	edx, [ebp-10h]
	not	edx
	and	edx, [ebp-8h]
	or	ecx, edx
	add	ecx, [ebp-18h]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-0Ch]
	add	eax, ecx
	mov	[ebp-0Ch], eax
	mov	ecx, [ebp-0Ch]
	shl	ecx, byte ptr 11h
	mov	edx, [ebp-0Ch]
	shr	edx, byte ptr 0Fh
	or	ecx, edx
	mov	[ebp-0Ch], ecx
	mov	eax, [ebp-0Ch]
	add	eax, [ebp-10h]
	mov	[ebp-0Ch], eax
	mov	eax, 49B40821h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-0Ch]
	and	ecx, [ebp-10h]
	mov	edx, [ebp-0Ch]
	not	edx
	and	edx, [ebp-4h]
	or	ecx, edx
	add	ecx, [ebp-14h]
	add	ecx, [ebp-54h]
	mov	eax, [ebp-8h]
	add	eax, ecx
	mov	[ebp-8h], eax
	mov	ecx, [ebp-8h]
	shl	ecx, byte ptr 16h
	mov	edx, [ebp-8h]
	shr	edx, byte ptr 0Ah
	or	ecx, edx
	mov	[ebp-8h], ecx
	mov	eax, [ebp-8h]
	add	eax, [ebp-0Ch]
	mov	[ebp-8h], eax
	mov	eax, 0F61E2562h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-8h]
	and	ecx, [ebp-10h]
	mov	edx, [ebp-10h]
	not	edx
	mov	eax, [ebp-0Ch]
	and	eax, edx
	or	ecx, eax
	add	ecx, [ebp-4Ch]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-4h]
	add	edx, ecx
	mov	[ebp-4h], edx
	mov	eax, [ebp-4h]
	shl	eax, byte ptr 5h
	mov	ecx, [ebp-4h]
	shr	ecx, byte ptr 1Bh
	or	eax, ecx
	mov	[ebp-4h], eax
	mov	edx, [ebp-4h]
	add	edx, [ebp-8h]
	mov	[ebp-4h], edx
	mov	eax, 0C040B340h
	mov	[ebp-54h], eax
	mov	eax, [ebp-4h]
	and	eax, [ebp-0Ch]
	mov	ecx, [ebp-0Ch]
	not	ecx
	mov	edx, [ebp-8h]
	and	edx, ecx
	or	eax, edx
	add	eax, [ebp-38h]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-10h]
	add	ecx, eax
	mov	[ebp-10h], ecx
	mov	edx, [ebp-10h]
	shl	edx, byte ptr 9h
	mov	eax, [ebp-10h]
	shr	eax, byte ptr 17h
	or	edx, eax
	mov	[ebp-10h], edx
	mov	ecx, [ebp-10h]
	add	ecx, [ebp-4h]
	mov	[ebp-10h], ecx
	mov	eax, 265E5A51h
	mov	[ebp-54h], eax
	mov	edx, [ebp-10h]
	and	edx, [ebp-8h]
	mov	eax, [ebp-8h]
	not	eax
	mov	ecx, [ebp-4h]
	and	ecx, eax
	or	edx, ecx
	add	edx, [ebp-24h]
	add	edx, [ebp-54h]
	mov	eax, [ebp-0Ch]
	add	eax, edx
	mov	[ebp-0Ch], eax
	mov	ecx, [ebp-0Ch]
	shl	ecx, byte ptr 0Eh
	mov	edx, [ebp-0Ch]
	shr	edx, byte ptr 12h
	or	ecx, edx
	mov	[ebp-0Ch], ecx
	mov	eax, [ebp-0Ch]
	add	eax, [ebp-10h]
	mov	[ebp-0Ch], eax
	mov	eax, 0E9B6C7AAh
	mov	[ebp-54h], eax
	mov	ecx, [ebp-0Ch]
	and	ecx, [ebp-4h]
	mov	edx, [ebp-4h]
	not	edx
	mov	eax, [ebp-10h]
	and	eax, edx
	or	ecx, eax
	add	ecx, [ebp-50h]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-8h]
	add	edx, ecx
	mov	[ebp-8h], edx
	mov	eax, [ebp-8h]
	shl	eax, byte ptr 14h
	mov	ecx, [ebp-8h]
	shr	ecx, byte ptr 0Ch
	or	eax, ecx
	mov	[ebp-8h], eax
	mov	edx, [ebp-8h]
	add	edx, [ebp-0Ch]
	mov	[ebp-8h], edx
	mov	eax, 0D62F105Dh
	mov	[ebp-54h], eax
	mov	eax, [ebp-8h]
	and	eax, [ebp-10h]
	mov	ecx, [ebp-10h]
	not	ecx
	mov	edx, [ebp-0Ch]
	and	edx, ecx
	or	eax, edx
	add	eax, [ebp-3Ch]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-4h]
	add	ecx, eax
	mov	[ebp-4h], ecx
	mov	edx, [ebp-4h]
	shl	edx, byte ptr 5h
	mov	eax, [ebp-4h]
	shr	eax, byte ptr 1Bh
	or	edx, eax
	mov	[ebp-4h], edx
	mov	ecx, [ebp-4h]
	add	ecx, [ebp-8h]
	mov	[ebp-4h], ecx
	mov	eax, 2441453h
	mov	[ebp-54h], eax
	mov	edx, [ebp-4h]
	and	edx, [ebp-0Ch]
	mov	eax, [ebp-0Ch]
	not	eax
	mov	ecx, [ebp-8h]
	and	ecx, eax
	or	edx, ecx
	add	edx, [ebp-28h]
	add	edx, [ebp-54h]
	mov	eax, [ebp-10h]
	add	eax, edx
	mov	[ebp-10h], eax
	mov	ecx, [ebp-10h]
	shl	ecx, byte ptr 9h
	mov	edx, [ebp-10h]
	shr	edx, byte ptr 17h
	or	ecx, edx
	mov	[ebp-10h], ecx
	mov	eax, [ebp-10h]
	add	eax, [ebp-4h]
	mov	[ebp-10h], eax
	mov	eax, 0D8A1E681h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-10h]
	and	ecx, [ebp-8h]
	mov	edx, [ebp-8h]
	not	edx
	mov	eax, [ebp-4h]
	and	eax, edx
	or	ecx, eax
	add	ecx, [ebp-14h]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-0Ch]
	add	edx, ecx
	mov	[ebp-0Ch], edx
	mov	eax, [ebp-0Ch]
	shl	eax, byte ptr 0Eh
	mov	ecx, [ebp-0Ch]
	shr	ecx, byte ptr 12h
	or	eax, ecx
	mov	[ebp-0Ch], eax
	mov	edx, [ebp-0Ch]
	add	edx, [ebp-10h]
	mov	[ebp-0Ch], edx
	mov	eax, 0E7D3FBC8h
	mov	[ebp-54h], eax
	mov	eax, [ebp-0Ch]
	and	eax, [ebp-4h]
	mov	ecx, [ebp-4h]
	not	ecx
	mov	edx, [ebp-10h]
	and	edx, ecx
	or	eax, edx
	add	eax, [ebp-40h]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-8h]
	add	ecx, eax
	mov	[ebp-8h], ecx
	mov	edx, [ebp-8h]
	shl	edx, byte ptr 14h
	mov	eax, [ebp-8h]
	shr	eax, byte ptr 0Ch
	or	edx, eax
	mov	[ebp-8h], edx
	mov	ecx, [ebp-8h]
	add	ecx, [ebp-0Ch]
	mov	[ebp-8h], ecx
	mov	eax, 21E1CDE6h
	mov	[ebp-54h], eax
	mov	edx, [ebp-8h]
	and	edx, [ebp-10h]
	mov	eax, [ebp-10h]
	not	eax
	mov	ecx, [ebp-0Ch]
	and	ecx, eax
	or	edx, ecx
	add	edx, [ebp-2Ch]
	add	edx, [ebp-54h]
	mov	eax, [ebp-4h]
	add	eax, edx
	mov	[ebp-4h], eax
	mov	ecx, [ebp-4h]
	shl	ecx, byte ptr 5h
	mov	edx, [ebp-4h]
	shr	edx, byte ptr 1Bh
	or	ecx, edx
	mov	[ebp-4h], ecx
	mov	eax, [ebp-4h]
	add	eax, [ebp-8h]
	mov	[ebp-4h], eax
	mov	eax, 0C33707D6h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-4h]
	and	ecx, [ebp-0Ch]
	mov	edx, [ebp-0Ch]
	not	edx
	mov	eax, [ebp-8h]
	and	eax, edx
	or	ecx, eax
	add	ecx, [ebp-18h]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-10h]
	add	edx, ecx
	mov	[ebp-10h], edx
	mov	eax, [ebp-10h]
	shl	eax, byte ptr 9h
	mov	ecx, [ebp-10h]
	shr	ecx, byte ptr 17h
	or	eax, ecx
	mov	[ebp-10h], eax
	mov	edx, [ebp-10h]
	add	edx, [ebp-4h]
	mov	[ebp-10h], edx
	mov	eax, 0F4D50D87h
	mov	[ebp-54h], eax
	mov	eax, [ebp-10h]
	and	eax, [ebp-8h]
	mov	ecx, [ebp-8h]
	not	ecx
	mov	edx, [ebp-4h]
	and	edx, ecx
	or	eax, edx
	add	eax, [ebp-44h]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-0Ch]
	add	ecx, eax
	mov	[ebp-0Ch], ecx
	mov	edx, [ebp-0Ch]
	shl	edx, byte ptr 0Eh
	mov	eax, [ebp-0Ch]
	shr	eax, byte ptr 12h
	or	edx, eax
	mov	[ebp-0Ch], edx
	mov	ecx, [ebp-0Ch]
	add	ecx, [ebp-10h]
	mov	[ebp-0Ch], ecx
	mov	eax, 455A14EDh
	mov	[ebp-54h], eax
	mov	edx, [ebp-0Ch]
	and	edx, [ebp-4h]
	mov	eax, [ebp-4h]
	not	eax
	mov	ecx, [ebp-10h]
	and	ecx, eax
	or	edx, ecx
	add	edx, [ebp-30h]
	add	edx, [ebp-54h]
	mov	eax, [ebp-8h]
	add	eax, edx
	mov	[ebp-8h], eax
	mov	ecx, [ebp-8h]
	shl	ecx, byte ptr 14h
	mov	edx, [ebp-8h]
	shr	edx, byte ptr 0Ch
	or	ecx, edx
	mov	[ebp-8h], ecx
	mov	eax, [ebp-8h]
	add	eax, [ebp-0Ch]
	mov	[ebp-8h], eax
	mov	eax, 0A9E3E905h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-8h]
	and	ecx, [ebp-10h]
	mov	edx, [ebp-10h]
	not	edx
	mov	eax, [ebp-0Ch]
	and	eax, edx
	or	ecx, eax
	add	ecx, [ebp-1Ch]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-4h]
	add	edx, ecx
	mov	[ebp-4h], edx
	mov	eax, [ebp-4h]
	shl	eax, byte ptr 5h
	mov	ecx, [ebp-4h]
	shr	ecx, byte ptr 1Bh
	or	eax, ecx
	mov	[ebp-4h], eax
	mov	edx, [ebp-4h]
	add	edx, [ebp-8h]
	mov	[ebp-4h], edx
	mov	eax, 0FCEFA3F8h
	mov	[ebp-54h], eax
	mov	eax, [ebp-4h]
	and	eax, [ebp-0Ch]
	mov	ecx, [ebp-0Ch]
	not	ecx
	mov	edx, [ebp-8h]
	and	edx, ecx
	or	eax, edx
	add	eax, [ebp-48h]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-10h]
	add	ecx, eax
	mov	[ebp-10h], ecx
	mov	edx, [ebp-10h]
	shl	edx, byte ptr 9h
	mov	eax, [ebp-10h]
	shr	eax, byte ptr 17h
	or	edx, eax
	mov	[ebp-10h], edx
	mov	ecx, [ebp-10h]
	add	ecx, [ebp-4h]
	mov	[ebp-10h], ecx
	mov	eax, 676F02D9h
	mov	[ebp-54h], eax
	mov	edx, [ebp-10h]
	and	edx, [ebp-8h]
	mov	eax, [ebp-8h]
	not	eax
	mov	ecx, [ebp-4h]
	and	ecx, eax
	or	edx, ecx
	add	edx, [ebp-34h]
	add	edx, [ebp-54h]
	mov	eax, [ebp-0Ch]
	add	eax, edx
	mov	[ebp-0Ch], eax
	mov	ecx, [ebp-0Ch]
	shl	ecx, byte ptr 0Eh
	mov	edx, [ebp-0Ch]
	shr	edx, byte ptr 12h
	or	ecx, edx
	mov	[ebp-0Ch], ecx
	mov	eax, [ebp-0Ch]
	add	eax, [ebp-10h]
	mov	[ebp-0Ch], eax
	mov	eax, 8D2A4C8Ah
	mov	[ebp-54h], eax
	mov	ecx, [ebp-0Ch]
	and	ecx, [ebp-4h]
	mov	edx, [ebp-4h]
	not	edx
	mov	eax, [ebp-10h]
	and	eax, edx
	or	ecx, eax
	add	ecx, [ebp-20h]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-8h]
	add	edx, ecx
	mov	[ebp-8h], edx
	mov	eax, [ebp-8h]
	shl	eax, byte ptr 14h
	mov	ecx, [ebp-8h]
	shr	ecx, byte ptr 0Ch
	or	eax, ecx
	mov	[ebp-8h], eax
	mov	edx, [ebp-8h]
	add	edx, [ebp-0Ch]
	mov	[ebp-8h], edx
	mov	eax, 0FFFA3942h
	mov	[ebp-54h], eax
	mov	eax, [ebp-8h]
	xor	eax, [ebp-0Ch]
	xor	eax, [ebp-10h]
	add	eax, [ebp-3Ch]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-4h]
	add	ecx, eax
	mov	[ebp-4h], ecx
	mov	edx, [ebp-4h]
	shl	edx, byte ptr 4h
	mov	eax, [ebp-4h]
	shr	eax, byte ptr 1Ch
	or	edx, eax
	mov	[ebp-4h], edx
	mov	ecx, [ebp-4h]
	add	ecx, [ebp-8h]
	mov	[ebp-4h], ecx
	mov	eax, 8771F681h
	mov	[ebp-54h], eax
	mov	edx, [ebp-4h]
	xor	edx, [ebp-8h]
	xor	edx, [ebp-0Ch]
	add	edx, [ebp-30h]
	add	edx, [ebp-54h]
	mov	eax, [ebp-10h]
	add	eax, edx
	mov	[ebp-10h], eax
	mov	ecx, [ebp-10h]
	shl	ecx, byte ptr 0Bh
	mov	edx, [ebp-10h]
	shr	edx, byte ptr 15h
	or	ecx, edx
	mov	[ebp-10h], ecx
	mov	eax, [ebp-10h]
	add	eax, [ebp-4h]
	mov	[ebp-10h], eax
	mov	eax, 6D9D6122h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-10h]
	xor	ecx, [ebp-4h]
	xor	ecx, [ebp-8h]
	add	ecx, [ebp-24h]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-0Ch]
	add	edx, ecx
	mov	[ebp-0Ch], edx
	mov	eax, [ebp-0Ch]
	shl	eax, byte ptr 10h
	mov	ecx, [ebp-0Ch]
	shr	ecx, byte ptr 10h
	or	eax, ecx
	mov	[ebp-0Ch], eax
	mov	edx, [ebp-0Ch]
	add	edx, [ebp-10h]
	mov	[ebp-0Ch], edx
	mov	eax, 0FDE5380Ch
	mov	[ebp-54h], eax
	mov	eax, [ebp-0Ch]
	xor	eax, [ebp-10h]
	xor	eax, [ebp-4h]
	add	eax, [ebp-18h]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-8h]
	add	ecx, eax
	mov	[ebp-8h], ecx
	mov	edx, [ebp-8h]
	shl	edx, byte ptr 17h
	mov	eax, [ebp-8h]
	shr	eax, byte ptr 9h
	or	edx, eax
	mov	[ebp-8h], edx
	mov	ecx, [ebp-8h]
	add	ecx, [ebp-0Ch]
	mov	[ebp-8h], ecx
	mov	eax, 0A4BEEA44h
	mov	[ebp-54h], eax
	mov	edx, [ebp-8h]
	xor	edx, [ebp-0Ch]
	xor	edx, [ebp-10h]
	add	edx, [ebp-4Ch]
	add	edx, [ebp-54h]
	mov	eax, [ebp-4h]
	add	eax, edx
	mov	[ebp-4h], eax
	mov	ecx, [ebp-4h]
	shl	ecx, byte ptr 4h
	mov	edx, [ebp-4h]
	shr	edx, byte ptr 1Ch
	or	ecx, edx
	mov	[ebp-4h], ecx
	mov	eax, [ebp-4h]
	add	eax, [ebp-8h]
	mov	[ebp-4h], eax
	mov	eax, 4BDECFA9h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-4h]
	xor	ecx, [ebp-8h]
	xor	ecx, [ebp-0Ch]
	add	ecx, [ebp-40h]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-10h]
	add	edx, ecx
	mov	[ebp-10h], edx
	mov	eax, [ebp-10h]
	shl	eax, byte ptr 0Bh
	mov	ecx, [ebp-10h]
	shr	ecx, byte ptr 15h
	or	eax, ecx
	mov	[ebp-10h], eax
	mov	edx, [ebp-10h]
	add	edx, [ebp-4h]
	mov	[ebp-10h], edx
	mov	eax, 0F6BB4B60h
	mov	[ebp-54h], eax
	mov	eax, [ebp-10h]
	xor	eax, [ebp-4h]
	xor	eax, [ebp-8h]
	add	eax, [ebp-34h]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-0Ch]
	add	ecx, eax
	mov	[ebp-0Ch], ecx
	mov	edx, [ebp-0Ch]
	shl	edx, byte ptr 10h
	mov	eax, [ebp-0Ch]
	shr	eax, byte ptr 10h
	or	edx, eax
	mov	[ebp-0Ch], edx
	mov	ecx, [ebp-0Ch]
	add	ecx, [ebp-10h]
	mov	[ebp-0Ch], ecx
	mov	eax, 0BEBFBC70h
	mov	[ebp-54h], eax
	mov	edx, [ebp-0Ch]
	xor	edx, [ebp-10h]
	xor	edx, [ebp-4h]
	add	edx, [ebp-28h]
	add	edx, [ebp-54h]
	mov	eax, [ebp-8h]
	add	eax, edx
	mov	[ebp-8h], eax
	mov	ecx, [ebp-8h]
	shl	ecx, byte ptr 17h
	mov	edx, [ebp-8h]
	shr	edx, byte ptr 9h
	or	ecx, edx
	mov	[ebp-8h], ecx
	mov	eax, [ebp-8h]
	add	eax, [ebp-0Ch]
	mov	[ebp-8h], eax
	mov	eax, 289B7EC6h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-8h]
	xor	ecx, [ebp-0Ch]
	xor	ecx, [ebp-10h]
	add	ecx, [ebp-1Ch]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-4h]
	add	edx, ecx
	mov	[ebp-4h], edx
	mov	eax, [ebp-4h]
	shl	eax, byte ptr 4h
	mov	ecx, [ebp-4h]
	shr	ecx, byte ptr 1Ch
	or	eax, ecx
	mov	[ebp-4h], eax
	mov	edx, [ebp-4h]
	add	edx, [ebp-8h]
	mov	[ebp-4h], edx
	mov	eax, 0EAA127FAh
	mov	[ebp-54h], eax
	mov	eax, [ebp-4h]
	xor	eax, [ebp-8h]
	xor	eax, [ebp-0Ch]
	add	eax, [ebp-50h]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-10h]
	add	ecx, eax
	mov	[ebp-10h], ecx
	mov	edx, [ebp-10h]
	shl	edx, byte ptr 0Bh
	mov	eax, [ebp-10h]
	shr	eax, byte ptr 15h
	or	edx, eax
	mov	[ebp-10h], edx
	mov	ecx, [ebp-10h]
	add	ecx, [ebp-4h]
	mov	[ebp-10h], ecx
	mov	eax, 0D4EF3085h
	mov	[ebp-54h], eax
	mov	edx, [ebp-10h]
	xor	edx, [ebp-4h]
	xor	edx, [ebp-8h]
	add	edx, [ebp-44h]
	add	edx, [ebp-54h]
	mov	eax, [ebp-0Ch]
	add	eax, edx
	mov	[ebp-0Ch], eax
	mov	ecx, [ebp-0Ch]
	shl	ecx, byte ptr 10h
	mov	edx, [ebp-0Ch]
	shr	edx, byte ptr 10h
	or	ecx, edx
	mov	[ebp-0Ch], ecx
	mov	eax, [ebp-0Ch]
	add	eax, [ebp-10h]
	mov	[ebp-0Ch], eax
	mov	eax, 4881D05h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-0Ch]
	xor	ecx, [ebp-10h]
	xor	ecx, [ebp-4h]
	add	ecx, [ebp-38h]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-8h]
	add	edx, ecx
	mov	[ebp-8h], edx
	mov	eax, [ebp-8h]
	shl	eax, byte ptr 17h
	mov	ecx, [ebp-8h]
	shr	ecx, byte ptr 9h
	or	eax, ecx
	mov	[ebp-8h], eax
	mov	edx, [ebp-8h]
	add	edx, [ebp-0Ch]
	mov	[ebp-8h], edx
	mov	eax, 0D9D4D039h
	mov	[ebp-54h], eax
	mov	eax, [ebp-8h]
	xor	eax, [ebp-0Ch]
	xor	eax, [ebp-10h]
	add	eax, [ebp-2Ch]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-4h]
	add	ecx, eax
	mov	[ebp-4h], ecx
	mov	edx, [ebp-4h]
	shl	edx, byte ptr 4h
	mov	eax, [ebp-4h]
	shr	eax, byte ptr 1Ch
	or	edx, eax
	mov	[ebp-4h], edx
	mov	ecx, [ebp-4h]
	add	ecx, [ebp-8h]
	mov	[ebp-4h], ecx
	mov	eax, 0E6DB99E5h
	mov	[ebp-54h], eax
	mov	edx, [ebp-4h]
	xor	edx, [ebp-8h]
	xor	edx, [ebp-0Ch]
	add	edx, [ebp-20h]
	add	edx, [ebp-54h]
	mov	eax, [ebp-10h]
	add	eax, edx
	mov	[ebp-10h], eax
	mov	ecx, [ebp-10h]
	shl	ecx, byte ptr 0Bh
	mov	edx, [ebp-10h]
	shr	edx, byte ptr 15h
	or	ecx, edx
	mov	[ebp-10h], ecx
	mov	eax, [ebp-10h]
	add	eax, [ebp-4h]
	mov	[ebp-10h], eax
	mov	eax, 1FA27CF8h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-10h]
	xor	ecx, [ebp-4h]
	xor	ecx, [ebp-8h]
	add	ecx, [ebp-14h]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-0Ch]
	add	edx, ecx
	mov	[ebp-0Ch], edx
	mov	eax, [ebp-0Ch]
	shl	eax, byte ptr 10h
	mov	ecx, [ebp-0Ch]
	shr	ecx, byte ptr 10h
	or	eax, ecx
	mov	[ebp-0Ch], eax
	mov	edx, [ebp-0Ch]
	add	edx, [ebp-10h]
	mov	[ebp-0Ch], edx
	mov	eax, 0C4AC5665h
	mov	[ebp-54h], eax
	mov	eax, [ebp-0Ch]
	xor	eax, [ebp-10h]
	xor	eax, [ebp-4h]
	add	eax, [ebp-48h]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-8h]
	add	ecx, eax
	mov	[ebp-8h], ecx
	mov	edx, [ebp-8h]
	shl	edx, byte ptr 17h
	mov	eax, [ebp-8h]
	shr	eax, byte ptr 9h
	or	edx, eax
	mov	[ebp-8h], edx
	mov	ecx, [ebp-8h]
	add	ecx, [ebp-0Ch]
	mov	[ebp-8h], ecx
	mov	eax, 0F4292244h
	mov	[ebp-54h], eax
	mov	edx, [ebp-10h]
	not	edx
	mov	eax, [ebp-8h]
	or	eax, edx
	mov	ecx, [ebp-0Ch]
	xor	ecx, eax
	add	ecx, [ebp-50h]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-4h]
	add	edx, ecx
	mov	[ebp-4h], edx
	mov	eax, [ebp-4h]
	shl	eax, byte ptr 6h
	mov	ecx, [ebp-4h]
	shr	ecx, byte ptr 1Ah
	or	eax, ecx
	mov	[ebp-4h], eax
	mov	edx, [ebp-4h]
	add	edx, [ebp-8h]
	mov	[ebp-4h], edx
	mov	eax, 432AFF97h
	mov	[ebp-54h], eax
	mov	eax, [ebp-0Ch]
	not	eax
	mov	ecx, [ebp-4h]
	or	ecx, eax
	mov	edx, [ebp-8h]
	xor	edx, ecx
	add	edx, [ebp-34h]
	add	edx, [ebp-54h]
	mov	eax, [ebp-10h]
	add	eax, edx
	mov	[ebp-10h], eax
	mov	ecx, [ebp-10h]
	shl	ecx, byte ptr 0Ah
	mov	edx, [ebp-10h]
	shr	edx, byte ptr 16h
	or	ecx, edx
	mov	[ebp-10h], ecx
	mov	eax, [ebp-10h]
	add	eax, [ebp-4h]
	mov	[ebp-10h], eax
	mov	eax, 0AB9423A7h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-8h]
	not	ecx
	mov	edx, [ebp-10h]
	or	edx, ecx
	mov	eax, [ebp-4h]
	xor	eax, edx
	add	eax, [ebp-18h]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-0Ch]
	add	ecx, eax
	mov	[ebp-0Ch], ecx
	mov	edx, [ebp-0Ch]
	shl	edx, byte ptr 0Fh
	mov	eax, [ebp-0Ch]
	shr	eax, byte ptr 11h
	or	edx, eax
	mov	[ebp-0Ch], edx
	mov	ecx, [ebp-0Ch]
	add	ecx, [ebp-10h]
	mov	[ebp-0Ch], ecx
	mov	eax, 0FC93A039h
	mov	[ebp-54h], eax
	mov	edx, [ebp-4h]
	not	edx
	mov	eax, [ebp-0Ch]
	or	eax, edx
	mov	ecx, [ebp-10h]
	xor	ecx, eax
	add	ecx, [ebp-3Ch]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-8h]
	add	edx, ecx
	mov	[ebp-8h], edx
	mov	eax, [ebp-8h]
	shl	eax, byte ptr 15h
	mov	ecx, [ebp-8h]
	shr	ecx, byte ptr 0Bh
	or	eax, ecx
	mov	[ebp-8h], eax
	mov	edx, [ebp-8h]
	add	edx, [ebp-0Ch]
	mov	[ebp-8h], edx
	mov	eax, 655B59C3h
	mov	[ebp-54h], eax
	mov	eax, [ebp-10h]
	not	eax
	mov	ecx, [ebp-8h]
	or	ecx, eax
	mov	edx, [ebp-0Ch]
	xor	edx, ecx
	add	edx, [ebp-20h]
	add	edx, [ebp-54h]
	mov	eax, [ebp-4h]
	add	eax, edx
	mov	[ebp-4h], eax
	mov	ecx, [ebp-4h]
	shl	ecx, byte ptr 6h
	mov	edx, [ebp-4h]
	shr	edx, byte ptr 1Ah
	or	ecx, edx
	mov	[ebp-4h], ecx
	mov	eax, [ebp-4h]
	add	eax, [ebp-8h]
	mov	[ebp-4h], eax
	mov	eax, 8F0CCC92h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-0Ch]
	not	ecx
	mov	edx, [ebp-4h]
	or	edx, ecx
	mov	eax, [ebp-8h]
	xor	eax, edx
	add	eax, [ebp-44h]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-10h]
	add	ecx, eax
	mov	[ebp-10h], ecx
	mov	edx, [ebp-10h]
	shl	edx, byte ptr 0Ah
	mov	eax, [ebp-10h]
	shr	eax, byte ptr 16h
	or	edx, eax
	mov	[ebp-10h], edx
	mov	ecx, [ebp-10h]
	add	ecx, [ebp-4h]
	mov	[ebp-10h], ecx
	mov	eax, 0FFEFF47Dh
	mov	[ebp-54h], eax
	mov	edx, [ebp-8h]
	not	edx
	mov	eax, [ebp-10h]
	or	eax, edx
	mov	ecx, [ebp-4h]
	xor	ecx, eax
	add	ecx, [ebp-28h]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-0Ch]
	add	edx, ecx
	mov	[ebp-0Ch], edx
	mov	eax, [ebp-0Ch]
	shl	eax, byte ptr 0Fh
	mov	ecx, [ebp-0Ch]
	shr	ecx, byte ptr 11h
	or	eax, ecx
	mov	[ebp-0Ch], eax
	mov	edx, [ebp-0Ch]
	add	edx, [ebp-10h]
	mov	[ebp-0Ch], edx
	mov	eax, 85845DD1h
	mov	[ebp-54h], eax
	mov	eax, [ebp-4h]
	not	eax
	mov	ecx, [ebp-0Ch]
	or	ecx, eax
	mov	edx, [ebp-10h]
	xor	edx, ecx
	add	edx, [ebp-4Ch]
	add	edx, [ebp-54h]
	mov	eax, [ebp-8h]
	add	eax, edx
	mov	[ebp-8h], eax
	mov	ecx, [ebp-8h]
	shl	ecx, byte ptr 15h
	mov	edx, [ebp-8h]
	shr	edx, byte ptr 0Bh
	or	ecx, edx
	mov	[ebp-8h], ecx
	mov	eax, [ebp-8h]
	add	eax, [ebp-0Ch]
	mov	[ebp-8h], eax
	mov	eax, 6FA87E4Fh
	mov	[ebp-54h], eax
	mov	ecx, [ebp-10h]
	not	ecx
	mov	edx, [ebp-8h]
	or	edx, ecx
	mov	eax, [ebp-0Ch]
	xor	eax, edx
	add	eax, [ebp-30h]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-4h]
	add	ecx, eax
	mov	[ebp-4h], ecx
	mov	edx, [ebp-4h]
	shl	edx, byte ptr 6h
	mov	eax, [ebp-4h]
	shr	eax, byte ptr 1Ah
	or	edx, eax
	mov	[ebp-4h], edx
	mov	ecx, [ebp-4h]
	add	ecx, [ebp-8h]
	mov	[ebp-4h], ecx
	mov	eax, 0FE2CE6E0h
	mov	[ebp-54h], eax
	mov	edx, [ebp-0Ch]
	not	edx
	mov	eax, [ebp-4h]
	or	eax, edx
	mov	ecx, [ebp-8h]
	xor	ecx, eax
	add	ecx, [ebp-14h]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-10h]
	add	edx, ecx
	mov	[ebp-10h], edx
	mov	eax, [ebp-10h]
	shl	eax, byte ptr 0Ah
	mov	ecx, [ebp-10h]
	shr	ecx, byte ptr 16h
	or	eax, ecx
	mov	[ebp-10h], eax
	mov	edx, [ebp-10h]
	add	edx, [ebp-4h]
	mov	[ebp-10h], edx
	mov	eax, 0A3014314h
	mov	[ebp-54h], eax
	mov	eax, [ebp-8h]
	not	eax
	mov	ecx, [ebp-10h]
	or	ecx, eax
	mov	edx, [ebp-4h]
	xor	edx, ecx
	add	edx, [ebp-38h]
	add	edx, [ebp-54h]
	mov	eax, [ebp-0Ch]
	add	eax, edx
	mov	[ebp-0Ch], eax
	mov	ecx, [ebp-0Ch]
	shl	ecx, byte ptr 0Fh
	mov	edx, [ebp-0Ch]
	shr	edx, byte ptr 11h
	or	ecx, edx
	mov	[ebp-0Ch], ecx
	mov	eax, [ebp-0Ch]
	add	eax, [ebp-10h]
	mov	[ebp-0Ch], eax
	mov	eax, 4E0811A1h
	mov	[ebp-54h], eax
	mov	ecx, [ebp-4h]
	not	ecx
	mov	edx, [ebp-0Ch]
	or	edx, ecx
	mov	eax, [ebp-10h]
	xor	eax, edx
	add	eax, [ebp-1Ch]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-8h]
	add	ecx, eax
	mov	[ebp-8h], ecx
	mov	edx, [ebp-8h]
	shl	edx, byte ptr 15h
	mov	eax, [ebp-8h]
	shr	eax, byte ptr 0Bh
	or	edx, eax
	mov	[ebp-8h], edx
	mov	ecx, [ebp-8h]
	add	ecx, [ebp-0Ch]
	mov	[ebp-8h], ecx
	mov	eax, 0F7537E82h
	mov	[ebp-54h], eax
	mov	edx, [ebp-10h]
	not	edx
	mov	eax, [ebp-8h]
	or	eax, edx
	mov	ecx, [ebp-0Ch]
	xor	ecx, eax
	add	ecx, [ebp-40h]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-4h]
	add	edx, ecx
	mov	[ebp-4h], edx
	mov	eax, [ebp-4h]
	shl	eax, byte ptr 6h
	mov	ecx, [ebp-4h]
	shr	ecx, byte ptr 1Ah
	or	eax, ecx
	mov	[ebp-4h], eax
	mov	edx, [ebp-4h]
	add	edx, [ebp-8h]
	mov	[ebp-4h], edx
	mov	eax, 0BD3AF235h
	mov	[ebp-54h], eax
	mov	eax, [ebp-0Ch]
	not	eax
	mov	ecx, [ebp-4h]
	or	ecx, eax
	mov	edx, [ebp-8h]
	xor	edx, ecx
	add	edx, [ebp-24h]
	add	edx, [ebp-54h]
	mov	eax, [ebp-10h]
	add	eax, edx
	mov	[ebp-10h], eax
	mov	ecx, [ebp-10h]
	shl	ecx, byte ptr 0Ah
	mov	edx, [ebp-10h]
	shr	edx, byte ptr 16h
	or	ecx, edx
	mov	[ebp-10h], ecx
	mov	eax, [ebp-10h]
	add	eax, [ebp-4h]
	mov	[ebp-10h], eax
	mov	eax, 2AD7D2BBh
	mov	[ebp-54h], eax
	mov	ecx, [ebp-8h]
	not	ecx
	mov	edx, [ebp-10h]
	or	edx, ecx
	mov	eax, [ebp-4h]
	xor	eax, edx
	add	eax, [ebp-48h]
	add	eax, [ebp-54h]
	mov	ecx, [ebp-0Ch]
	add	ecx, eax
	mov	[ebp-0Ch], ecx
	mov	edx, [ebp-0Ch]
	shl	edx, byte ptr 0Fh
	mov	eax, [ebp-0Ch]
	shr	eax, byte ptr 11h
	or	edx, eax
	mov	[ebp-0Ch], edx
	mov	ecx, [ebp-0Ch]
	add	ecx, [ebp-10h]
	mov	[ebp-0Ch], ecx
	mov	eax, 0EB86D391h
	mov	[ebp-54h], eax
	mov	edx, [ebp-4h]
	not	edx
	mov	eax, [ebp-0Ch]
	or	eax, edx
	mov	ecx, [ebp-10h]
	xor	ecx, eax
	add	ecx, [ebp-2Ch]
	add	ecx, [ebp-54h]
	mov	edx, [ebp-8h]
	add	edx, ecx
	mov	[ebp-8h], edx
	mov	eax, [ebp-8h]
	shl	eax, byte ptr 15h
	mov	ecx, [ebp-8h]
	shr	ecx, byte ptr 0Bh
	or	eax, ecx
	mov	[ebp-8h], eax
	mov	edx, [ebp-8h]
	add	edx, [ebp-0Ch]
	mov	[ebp-8h], edx
	mov	eax, [ebp+8h]
	mov	ecx, [eax]
	add	ecx, [ebp-4h]
	mov	edx, [ebp+8h]
	mov	[edx], ecx
	mov	eax, [ebp+8h]
	mov	ecx, [eax+4h]
	add	ecx, [ebp-8h]
	mov	edx, [ebp+8h]
	mov	[edx+4h], ecx
	mov	eax, [ebp+8h]
	mov	ecx, [eax+8h]
	add	ecx, [ebp-0Ch]
	mov	edx, [ebp+8h]
	mov	[edx+8h], ecx
	mov	eax, [ebp+8h]
	mov	ecx, [eax+0Ch]
	add	ecx, [ebp-10h]
	mov	edx, [ebp+8h]
	mov	[edx+0Ch], ecx
	push	dword ptr 40h
	push	dword ptr 0h
	lea	eax, [ebp-50h]
	push	eax
	call	memset_fill
	add	esp, 0Ch
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret	word ptr 8h
; read_be_dwords -- copy bytes as little-endian dwords (despite name)
; args: [ebp+8]=dst dword array, [ebp+0Ch]=src bytes, [ebp+10h]=byte count
read_be_dwords:
	push	ebp
	mov	ebp, esp
	sub	esp, 8h
	mov	dword ptr [ebp-4h], 0h		; dword index
	mov	dword ptr [ebp-8h], 0h		; byte offset
	jmp	read_be_loop
read_be_next:
	mov	eax, [ebp-4h]
	add	eax, 1h
	mov	[ebp-4h], eax
	mov	ecx, [ebp-8h]
	add	ecx, 4h
	mov	[ebp-8h], ecx
read_be_loop:
	mov	edx, [ebp-8h]
	cmp	edx, [ebp+10h]
	jnc	read_be_done
	mov	eax, [ebp+0Ch]
	add	eax, [ebp-8h]
	xor	ecx, ecx
	mov	cl, byte ptr [eax]		; byte 0 -> bits[7:0]
	mov	edx, [ebp+0Ch]
	add	edx, [ebp-8h]
	xor	eax, eax
	mov	al, byte ptr [edx+1h]
	shl	eax, byte ptr 8h		; byte 1 -> bits[15:8]
	or	ecx, eax
	mov	edx, [ebp+0Ch]
	add	edx, [ebp-8h]
	xor	eax, eax
	mov	al, byte ptr [edx+2h]
	shl	eax, byte ptr 10h		; byte 2 -> bits[23:16]
	or	ecx, eax
	mov	edx, [ebp+0Ch]
	add	edx, [ebp-8h]
	xor	eax, eax
	mov	al, byte ptr [edx+3h]
	shl	eax, byte ptr 18h		; byte 3 -> bits[31:24]
	or	ecx, eax
	mov	edx, [ebp-4h]
	mov	eax, [ebp+8h]
	mov	[eax+edx*4], ecx
	jmp	read_be_next
read_be_done:
	mov	esp, ebp
	pop	ebp
	ret

; memset_fill
INCLUDE import_parse.asm
