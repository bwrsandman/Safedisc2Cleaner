L_0040749C:
	push	ebp
	mov	ebp, esp
	push	ebx
	push	edi
	mov	ecx, [ebp+10h]
	mov	al, byte ptr [ebp+0Ch]
	mov	edi, [ebp+8h]
	mov	edx, ecx
	mov	bl, al
	mov	bh, bl
	mov	eax, ebx
	shl	eax, byte ptr 10h
	mov	ax, bx
	shr	ecx, byte ptr 2h
	rep	stosd
	mov	ecx, edx
	and	ecx, 3h
	rep	stosb
	pop	edi
	pop	ebx
	pop	ebp
	ret
L_004074C8:
	push	ebp
	mov	ebp, esp
	sub	esp, 10h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	L_004074E3
	cmp	dword ptr [ebp+0Ch], 0h
	jz	L_004074E3
	cmp	dword ptr [ebp+10h], 0h
	jnz	L_004074EB
L_004074E3:
	xor	ax, ax
	jmp	L_00407579
L_004074EB:
	mov	eax, [ebp+0Ch]
	shr	eax, 1
	mov	[ebp-8h], eax
	mov	ecx, [ebp+8h]
	mov	[ebp-10h], ecx
	mov	dword ptr [ebp-4h], 7A0D9153h
	mov	dword ptr [ebp-0Ch], 0h
	jmp	L_00407512
L_00407509:
	mov	edx, [ebp-0Ch]
	add	edx, 1h
	mov	[ebp-0Ch], edx
L_00407512:
	mov	eax, [ebp-0Ch]
	cmp	eax, [ebp-8h]
	jnc	L_00407575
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
	call	L_004062FF
	add	esp, 8h
	mov	edx, [ebp-10h]
	add	edx, 8h
	mov	[ebp-10h], edx
	jmp	L_00407509
L_00407575:
	mov	ax, 1h
L_00407579:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret
L_00407580:
	push	ebp
	mov	ebp, esp
	sub	esp, 10h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	L_0040759B
	cmp	dword ptr [ebp+0Ch], 0h
	jz	L_0040759B
	cmp	dword ptr [ebp+10h], 0h
	jnz	L_004075A3
L_0040759B:
	xor	ax, ax
	jmp	L_00407631
L_004075A3:
	mov	eax, [ebp+0Ch]
	shr	eax, 1
	mov	[ebp-8h], eax
	mov	ecx, [ebp+8h]
	mov	[ebp-10h], ecx
	mov	dword ptr [ebp-4h], 0A0D91537h
	mov	dword ptr [ebp-0Ch], 0h
	jmp	L_004075CA
L_004075C1:
	mov	edx, [ebp-0Ch]
	add	edx, 1h
	mov	[ebp-0Ch], edx
L_004075CA:
	mov	eax, [ebp-0Ch]
	cmp	eax, [ebp-8h]
	jnc	L_0040762D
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
	call	L_004062FF
	add	esp, 8h
	mov	edx, [ebp-10h]
	add	edx, 8h
	mov	[ebp-10h], edx
	jmp	L_004075C1
L_0040762D:
	mov	ax, 1h
L_00407631:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret
L_00407638:
	push	ebp
	mov	ebp, esp
	sub	esp, 14h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	L_0040764D
	cmp	dword ptr [ebp+10h], 0h
	jnz	L_00407655
L_0040764D:
	xor	ax, ax
	jmp	L_00407746
L_00407655:
	mov	eax, [ebp+0Ch]
	shr	eax, byte ptr 3h
	mov	[ebp-10h], eax
	cmp	dword ptr [ebp-10h], 0h
	jnz	L_0040768E
	mov	ecx, [ebp+0Ch]
	push	ecx
	mov	edx, [ebp+8h]
	push	edx
	call	L_0040774D
	add	esp, 8h
	and	eax, 0FFFFh
	test	eax, eax
	jnz	L_00407685
	xor	ax, ax
	jmp	L_00407746
L_00407685:
	mov	ax, 1h
	jmp	L_00407746
L_0040768E:
	mov	eax, [ebp+0Ch]
	xor	edx, edx
	mov	ecx, 8h
	div	ecx
	mov	[ebp-0Ch], edx
	cmp	dword ptr [ebp-0Ch], 0h
	jz	L_004076C0
	mov	edx, [ebp+0Ch]
	mov	eax, [ebp+8h]
	lea	ecx, [eax+edx-8h]
	mov	[ebp-14h], ecx
	mov	edx, [ebp+10h]
	push	edx
	mov	eax, [ebp-14h]
	push	eax
	call	L_004062FF
	add	esp, 8h
L_004076C0:
	mov	ecx, [ebp+8h]
	mov	[ebp-14h], ecx
	mov	dword ptr [ebp-4h], 7A1E9143h
	mov	dword ptr [ebp-8h], 0h
	jmp	L_004076DF
L_004076D6:
	mov	edx, [ebp-8h]
	add	edx, 1h
	mov	[ebp-8h], edx
L_004076DF:
	mov	eax, [ebp-8h]
	cmp	eax, [ebp-10h]
	jnc	L_00407742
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
	call	L_004062FF
	add	esp, 8h
	mov	edx, [ebp-14h]
	add	edx, 8h
	mov	[ebp-14h], edx
	jmp	L_004076D6
L_00407742:
	mov	ax, 1h
L_00407746:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret
L_0040774D:
	push	ebp
	mov	ebp, esp
	sub	esp, 8h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	L_00407762
	cmp	dword ptr [ebp+0Ch], 8h
	jc	L_00407767
L_00407762:
	xor	ax, ax
	jmp	L_004077B2
L_00407767:
	mov	byte ptr [ebp-8h], 34h
	mov	dword ptr [ebp-4h], 0h
	jmp	L_0040777D
L_00407774:
	mov	eax, [ebp-4h]
	add	eax, 1h
	mov	[ebp-4h], eax
L_0040777D:
	mov	ecx, [ebp-4h]
	cmp	ecx, [ebp+0Ch]
	jnc	L_004077AE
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
	jmp	L_00407774
L_004077AE:
	mov	ax, 1h
L_004077B2:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret
L_004077B9:
	push	ebp
	mov	ebp, esp
	sub	esp, 14h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	L_004077CE
	cmp	dword ptr [ebp+10h], 0h
	jnz	L_004077D6
L_004077CE:
	xor	ax, ax
	jmp	L_004078C7
L_004077D6:
	mov	eax, [ebp+0Ch]
	shr	eax, byte ptr 3h
	mov	[ebp-10h], eax
	cmp	dword ptr [ebp-10h], 0h
	jnz	L_0040780F
	mov	ecx, [ebp+0Ch]
	push	ecx
	mov	edx, [ebp+8h]
	push	edx
	call	L_004078CE
	add	esp, 8h
	and	eax, 0FFFFh
	test	eax, eax
	jnz	L_00407806
	xor	ax, ax
	jmp	L_004078C7
L_00407806:
	mov	ax, 1h
	jmp	L_004078C7
L_0040780F:
	mov	eax, [ebp+0Ch]
	xor	edx, edx
	mov	ecx, 8h
	div	ecx
	mov	[ebp-0Ch], edx
	cmp	dword ptr [ebp-0Ch], 0h
	jz	L_00407841
	mov	edx, [ebp+0Ch]
	mov	eax, [ebp+8h]
	lea	ecx, [eax+edx-8h]
	mov	[ebp-14h], ecx
	mov	edx, [ebp+10h]
	push	edx
	mov	eax, [ebp-14h]
	push	eax
	call	L_004062FF
	add	esp, 8h
L_00407841:
	mov	ecx, [ebp+8h]
	mov	[ebp-14h], ecx
	mov	dword ptr [ebp-4h], 1437A1E9h
	mov	dword ptr [ebp-8h], 0h
	jmp	L_00407860
L_00407857:
	mov	edx, [ebp-8h]
	add	edx, 1h
	mov	[ebp-8h], edx
L_00407860:
	mov	eax, [ebp-8h]
	cmp	eax, [ebp-10h]
	jnc	L_004078C3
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
	call	L_004062FF
	add	esp, 8h
	mov	edx, [ebp-14h]
	add	edx, 8h
	mov	[ebp-14h], edx
	jmp	L_00407857
L_004078C3:
	mov	ax, 1h
L_004078C7:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret

; L_004078CE
INCLUDE import_resolve.asm
