; memset_fill -- fast memset: dword bulk + byte tail
; args: [ebp+8]=dst, [ebp+0Ch]=byte value, [ebp+10h]=length
memset_fill:
	push	ebp
	mov	ebp, esp
	push	ebx
	push	edi
	mov	ecx, [ebp+10h]
	mov	al, byte ptr [ebp+0Ch]
	mov	edi, [ebp+8h]
	mov	edx, ecx
	mov	bl, al
	mov	bh, bl				; broadcast byte to word
	mov	eax, ebx
	shl	eax, byte ptr 10h
	mov	ax, bx				; broadcast word to dword
	shr	ecx, byte ptr 2h
	rep	stosd				; bulk store dwords
	mov	ecx, edx
	and	ecx, 3h
	rep	stosb				; tail bytes
	pop	edi
	pop	ebx
	pop	ebp
	ret
; xor_crypt_v1 -- XOR + TEA decrypt buffer in 8-byte blocks
; args: [ebp+8]=buf, [ebp+0Ch]=size_bytes, [ebp+10h]=tea_key_ptr
; XOR key state = LCG (seed 0x7A0D9153, mul 0xFA7129CB, alternating adds)
xor_crypt_v1:
	push	ebp
	mov	ebp, esp
	sub	esp, 10h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	xc1_invalid
	cmp	dword ptr [ebp+0Ch], 0h
	jz	xc1_invalid
	cmp	dword ptr [ebp+10h], 0h
	jnz	xc1_init
xc1_invalid:
	xor	ax, ax
	jmp	xc1_ret
xc1_init:
	mov	eax, [ebp+0Ch]
	shr	eax, 1
	mov	[ebp-8h], eax
	mov	ecx, [ebp+8h]
	mov	[ebp-10h], ecx
	mov	dword ptr [ebp-4h], 7A0D9153h
	mov	dword ptr [ebp-0Ch], 0h
	jmp	xc1_loop
xc1_next:
	mov	edx, [ebp-0Ch]
	add	edx, 1h
	mov	[ebp-0Ch], edx
xc1_loop:
	mov	eax, [ebp-0Ch]
	cmp	eax, [ebp-8h]
	jnc	xc1_done
	mov	ecx, [ebp-10h]
	mov	edx, [ecx]
	xor	edx, [ebp-4h]
	mov	eax, [ebp-10h]
	mov	[eax], edx
	mov	ecx, [ebp-4h]
	imul	ecx, ecx, 0FA7129CBh
	add	ecx, 4A0DFA37h
	mov	[ebp-4h], ecx
	mov	edx, [ebp-10h]
	mov	eax, [edx+4h]
	xor	eax, [ebp-4h]
	mov	ecx, [ebp-10h]
	mov	[ecx+4h], eax
	mov	edx, [ebp-4h]
	imul	edx, edx, 0FA7129CBh
	add	edx, 72891EE2h
	mov	[ebp-4h], edx
	mov	eax, [ebp+10h]
	push	eax
	mov	ecx, [ebp-10h]
	push	ecx
	call	tea_decrypt
	add	esp, 8h
	mov	edx, [ebp-10h]
	add	edx, 8h
	mov	[ebp-10h], edx
	jmp	xc1_next
xc1_done:
	mov	ax, 1h
xc1_ret:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret
; xor_crypt_v2 -- same shape as v1; different LCG: seed 0x0A0D91537, mul 0x29CBFA71, sub variant
xor_crypt_v2:
	push	ebp
	mov	ebp, esp
	sub	esp, 10h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	xc2_invalid
	cmp	dword ptr [ebp+0Ch], 0h
	jz	xc2_invalid
	cmp	dword ptr [ebp+10h], 0h
	jnz	xc2_init
xc2_invalid:
	xor	ax, ax
	jmp	xc2_ret
xc2_init:
	mov	eax, [ebp+0Ch]
	shr	eax, 1
	mov	[ebp-8h], eax
	mov	ecx, [ebp+8h]
	mov	[ebp-10h], ecx
	mov	dword ptr [ebp-4h], 0A0D91537h
	mov	dword ptr [ebp-0Ch], 0h
	jmp	xc2_loop
xc2_next:
	mov	edx, [ebp-0Ch]
	add	edx, 1h
	mov	[ebp-0Ch], edx
xc2_loop:
	mov	eax, [ebp-0Ch]
	cmp	eax, [ebp-8h]
	jnc	xc2_done
	mov	ecx, [ebp-10h]
	mov	edx, [ecx]
	xor	edx, [ebp-4h]
	mov	eax, [ebp-10h]
	mov	[eax], edx
	mov	ecx, [ebp-4h]
	imul	ecx, ecx, 29CBFA71h
	add	ecx, 0DFA374Ah
	mov	[ebp-4h], ecx
	mov	edx, [ebp-10h]
	mov	eax, [edx+4h]
	xor	eax, [ebp-4h]
	mov	ecx, [ebp-10h]
	mov	[ecx+4h], eax
	mov	edx, [ebp-4h]
	imul	edx, edx, 29CBFA71h
	sub	edx, 6E11D8D8h
	mov	[ebp-4h], edx
	mov	eax, [ebp+10h]
	push	eax
	mov	ecx, [ebp-10h]
	push	ecx
	call	tea_decrypt
	add	esp, 8h
	mov	edx, [ebp-10h]
	add	edx, 8h
	mov	[ebp-10h], edx
	jmp	xc2_next
xc2_done:
	mov	ax, 1h
xc2_ret:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret
; xor_crypt_v3 -- partial-string fallback when buf < 8 bytes, else like v1
xor_crypt_v3:
	push	ebp
	mov	ebp, esp
	sub	esp, 14h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	xc3_invalid
	cmp	dword ptr [ebp+10h], 0h
	jnz	xc3_init
xc3_invalid:
	xor	ax, ax
	jmp	xc3_ret
xc3_init:
	mov	eax, [ebp+0Ch]
	shr	eax, byte ptr 3h
	mov	[ebp-10h], eax
	cmp	dword ptr [ebp-10h], 0h
	jnz	xc3_main
	mov	ecx, [ebp+0Ch]
	push	ecx
	mov	edx, [ebp+8h]
	push	edx
	call	xor_crypt_str_v2
	add	esp, 8h
	and	eax, 0FFFFh
	test	eax, eax
	jnz	xc3_trivial
	xor	ax, ax
	jmp	xc3_ret
xc3_trivial:
	mov	ax, 1h
	jmp	xc3_ret
xc3_main:
	mov	eax, [ebp+0Ch]
	xor	edx, edx
	mov	ecx, 8h
	div	ecx
	mov	[ebp-0Ch], edx
	cmp	dword ptr [ebp-0Ch], 0h
	jz	xc3_loop_init
	mov	edx, [ebp+0Ch]
	mov	eax, [ebp+8h]
	lea	ecx, [eax+edx-8h]
	mov	[ebp-14h], ecx
	mov	edx, [ebp+10h]
	push	edx
	mov	eax, [ebp-14h]
	push	eax
	call	tea_decrypt
	add	esp, 8h
xc3_loop_init:
	mov	ecx, [ebp+8h]
	mov	[ebp-14h], ecx
	mov	dword ptr [ebp-4h], 7A1E9143h
	mov	dword ptr [ebp-8h], 0h
	jmp	xc3_loop
xc3_next:
	mov	edx, [ebp-8h]
	add	edx, 1h
	mov	[ebp-8h], edx
xc3_loop:
	mov	eax, [ebp-8h]
	cmp	eax, [ebp-10h]
	jnc	xc3_done
	mov	ecx, [ebp-14h]
	mov	edx, [ecx]
	xor	edx, [ebp-4h]
	mov	eax, [ebp-14h]
	mov	[eax], edx
	mov	ecx, [ebp-4h]
	imul	ecx, ecx, 0EA7329DCh
	add	ecx, 4B0EFA27h
	mov	[ebp-4h], ecx
	mov	edx, [ebp-14h]
	mov	eax, [edx+4h]
	xor	eax, [ebp-4h]
	mov	ecx, [ebp-14h]
	mov	[ecx+4h], eax
	mov	edx, [ebp-4h]
	imul	edx, edx, 0EA7329DCh
	sub	edx, 6D77E12Eh
	mov	[ebp-4h], edx
	mov	eax, [ebp+10h]
	push	eax
	mov	ecx, [ebp-14h]
	push	ecx
	call	tea_decrypt
	add	esp, 8h
	mov	edx, [ebp-14h]
	add	edx, 8h
	mov	[ebp-14h], edx
	jmp	xc3_next
xc3_done:
	mov	ax, 1h
xc3_ret:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret
; xor_crypt_str_v2 -- byte-wise XOR with mutating key
; args: [ebp+8]=str, [ebp+0Ch]=length (must be < 8); key0=0x34, key = (key*0x56 + 0x32) & 0xFF
xor_crypt_str_v2:
	push	ebp
	mov	ebp, esp
	sub	esp, 8h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	xcs2_invalid
	cmp	dword ptr [ebp+0Ch], 8h
	jc	xcs2_init
xcs2_invalid:
	xor	ax, ax
	jmp	xcs2_ret
xcs2_init:
	mov	byte ptr [ebp-8h], 34h
	mov	dword ptr [ebp-4h], 0h
	jmp	xcs2_loop
xcs2_next:
	mov	eax, [ebp-4h]
	add	eax, 1h
	mov	[ebp-4h], eax
xcs2_loop:
	mov	ecx, [ebp-4h]
	cmp	ecx, [ebp+0Ch]
	jnc	xcs2_done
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
	imul	eax, eax, 56h
	add	eax, 32h
	mov	byte ptr [ebp-8h], al
	jmp	xcs2_next
xcs2_done:
	mov	ax, 1h
xcs2_ret:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret
; xor_crypt_v4 -- partial-string fallback when buf < 8, else like v2 (variant LCG)
xor_crypt_v4:
	push	ebp
	mov	ebp, esp
	sub	esp, 14h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	xc4_invalid
	cmp	dword ptr [ebp+10h], 0h
	jnz	xc4_init
xc4_invalid:
	xor	ax, ax
	jmp	xc4_ret
xc4_init:
	mov	eax, [ebp+0Ch]
	shr	eax, byte ptr 3h
	mov	[ebp-10h], eax
	cmp	dword ptr [ebp-10h], 0h
	jnz	xc4_main
	mov	ecx, [ebp+0Ch]
	push	ecx
	mov	edx, [ebp+8h]
	push	edx
	call	xor_decrypt_str
	add	esp, 8h
	and	eax, 0FFFFh
	test	eax, eax
	jnz	xc4_trivial
	xor	ax, ax
	jmp	xc4_ret
xc4_trivial:
	mov	ax, 1h
	jmp	xc4_ret
xc4_main:
	mov	eax, [ebp+0Ch]
	xor	edx, edx
	mov	ecx, 8h
	div	ecx
	mov	[ebp-0Ch], edx
	cmp	dword ptr [ebp-0Ch], 0h
	jz	xc4_loop_init
	mov	edx, [ebp+0Ch]
	mov	eax, [ebp+8h]
	lea	ecx, [eax+edx-8h]
	mov	[ebp-14h], ecx
	mov	edx, [ebp+10h]
	push	edx
	mov	eax, [ebp-14h]
	push	eax
	call	tea_decrypt
	add	esp, 8h
xc4_loop_init:
	mov	ecx, [ebp+8h]
	mov	[ebp-14h], ecx
	mov	dword ptr [ebp-4h], 1437A1E9h
	mov	dword ptr [ebp-8h], 0h
	jmp	xc4_loop
xc4_next:
	mov	edx, [ebp-8h]
	add	edx, 1h
	mov	[ebp-8h], edx
xc4_loop:
	mov	eax, [ebp-8h]
	cmp	eax, [ebp-10h]
	jnc	xc4_done
	mov	ecx, [ebp-14h]
	mov	edx, [ecx]
	xor	edx, [ebp-4h]
	mov	eax, [ebp-14h]
	mov	[eax], edx
	mov	ecx, [ebp-4h]
	imul	ecx, ecx, 0E32A79DCh
	add	ecx, 274B0EFAh
	mov	[ebp-4h], ecx
	mov	edx, [ebp-14h]
	mov	eax, [edx+4h]
	xor	eax, [ebp-4h]
	mov	ecx, [ebp-14h]
	mov	[ecx+4h], eax
	mov	edx, [ebp-4h]
	imul	edx, edx, 0E32A79DCh
	add	edx, 292881EDh
	mov	[ebp-4h], edx
	mov	eax, [ebp+10h]
	push	eax
	mov	ecx, [ebp-14h]
	push	ecx
	call	tea_decrypt
	add	esp, 8h
	mov	edx, [ebp-14h]
	add	edx, 8h
	mov	[ebp-14h], edx
	jmp	xc4_next
xc4_done:
	mov	ax, 1h
xc4_ret:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret

; xor_decrypt_str
INCLUDE import_resolve.asm
