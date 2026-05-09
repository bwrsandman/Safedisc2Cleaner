L_00407E80:
	pusha
	xor	eax, eax
	mov	esi, [L_0041D610]
	mov	edi, offset L_0042161C
	mov	ecx, [L_0041D614]
	rep	movsd
	mov	esi, offset L_0041D61C
	mov	edi, [L_0041D610]
L_00407EA1:
	xor	ebp, ebp
L_00407EA3:
	cmp	eax, [esi+ebp*4]
	jz	L_00407EAB
	inc	ebp
	jmp	L_00407EA3
L_00407EAB:
	mov	ecx, [edi+ebp*4]
	mov	[eax*4+L_0042161C], ecx
	inc	eax
	cmp	eax, [L_0041D614]
	jc	L_00407EA1
	mov	esi, offset L_0042161C
	mov	ecx, [L_0041D614]
	rep	movsd
	popa
	ret
L_00407ECD:
	pusha
	xor	ebp, ebp
	xor	ecx, ecx
	mov	ebx, [L_00419BB4]
	mov	edx, [L_00419924]
	add	edx, ebx
	sub	ebx, [L_00419928]
L_00407EE6:
	mov	eax, [edx]
	or	eax, [edx+0Ch]
	jnz	L_00407EEF
	popa
	ret
L_00407EEF:
	mov	esi, [edx+0Ch]
	add	esi, ebx
	cmp	dword ptr [esi], 4E52454Bh
	jz	L_00407F44
	cmp	dword ptr [esi], 6E72656Bh
	jz	L_00407F44
	cmp	dword ptr [esi], 52455355h
	jz	L_00407F14
	cmp	dword ptr [esi], 72657375h
	jnz	L_00407F6F
L_00407F14:
	mov	esi, [edx]
	add	esi, ebx
	mov	edi, [edx+10h]
	mov	[ecx+L_004256D4], edi
	add	edi, ebx
L_00407F23:
	mov	eax, [esi]
	mov	[edi], eax
	add	esi, 4h
	add	edi, 4h
	or	eax, eax
	jnz	L_00407F23
	sub	edi, ebx
	sub	edi, 4h
	mov	[ecx+L_004256F0], edi
	add	ecx, 4h
	add	edx, 14h
	jmp	L_00407EE6
L_00407F44:
	mov	esi, [edx]
	add	esi, ebx
	mov	edi, [edx+10h]
	mov	[ebp+L_0042569C], edi
	add	edi, ebx
L_00407F53:
	mov	eax, [esi]
	mov	[edi], eax
	add	esi, 4h
	add	edi, 4h
	or	eax, eax
	jnz	L_00407F53
	sub	edi, ebx
	sub	edi, 4h
	mov	[ebp+L_004256B8], edi
	add	ebp, 4h
L_00407F6F:
	add	edx, 14h
	jmp	L_00407EE6
L_00407F77:
	pusha
	mov	eax, offset L_0040FB27
	call	L_0040A108
	popa
	pusha
	mov	eax, [L_00419BB4]
	mov	edi, offset L_0042570C
L_00407F8E:
	mov	esi, [edi]
	test	esi, esi
	jnz	L_00407FA0
	call	L_00408080
	popa
	ret
L_00407F9B:
	add	edi, 4h
	jmp	L_00407F8E
L_00407FA0:
	mov	ebx, [esi]
	sub	ebx, [L_00419928]
	add	ebx, eax
	mov	[L_0041D610], ebx
	xor	edx, edx
L_00407FB2:
	inc	edx
	cmp	dword ptr [ebx+edx*4], 0h
	jnz	L_00407FB2
	mov	[L_0041D614], edx
	call	L_00407FCB
	call	L_00408033
	jmp	L_00407F9B
L_00407FCB:
	pusha
	xor	ebp, ebp
	xor	edx, edx
	mov	esi, [L_0041D614]
	mov	eax, esi
L_00407FD8:
	inc	edx
	shr	eax, 1
	jnz	L_00407FD8
	mov	[L_0041D618], edx
	mov	edi, [L_004109C0]
	mov	ebx, offset L_0041D61C
	xor	eax, eax
L_00407FF0:
	mov	[ebx+eax*4], eax
	inc	eax
	cmp	eax, esi
	jc	L_00407FF0
L_00407FF8:
	imul	edi, edi, 35E85A6Dh
	add	edi, 361962E9h
	mov	edx, [L_0041D618]
	mov	ecx, edx
	mov	eax, edi
	shr	eax, cl
	mov	ecx, 20h
	sub	ecx, edx
	imul	eax, esi
	shr	eax, cl
	cmp	eax, ebp
	jz	L_0040802C
	push	dword ptr [ebx+ebp*4]
	mov	edx, [ebx+eax*4]
	mov	[ebx+ebp*4], edx
	pop	dword ptr [ebx+eax*4]
L_0040802C:
	inc	ebp
	cmp	ebp, esi
	jc	L_00407FF8
	popa
	ret
L_00408033:
	pusha
	xor	eax, eax
	mov	esi, [L_0041D610]
	mov	edi, offset L_0042161C
	mov	ecx, [L_0041D614]
	rep	movsd
	mov	esi, offset L_0041D61C
	mov	edi, [L_0041D610]
L_00408054:
	xor	ebp, ebp
L_00408056:
	cmp	eax, [esi+ebp*4]
	jz	L_0040805E
	inc	ebp
	jmp	L_00408056
L_0040805E:
	mov	ecx, [edi+ebp*4]
	mov	[eax*4+L_0042161C], ecx
	inc	eax
	cmp	eax, [L_0041D614]
	jc	L_00408054
	mov	esi, offset L_0042161C
	mov	ecx, [L_0041D614]
	rep	movsd
	popa
	ret
L_00408080:
	pusha
	xor	ebp, ebp
	xor	ecx, ecx
	mov	ebx, [L_00419BB4]
	mov	edx, offset L_0042570C
	sub	ebx, [L_00419928]
L_00408096:
	mov	eax, [edx]
	test	eax, eax
	jnz	L_0040809E
	popa
	ret
L_0040809E:
	mov	esi, [eax]
	add	esi, ebx
	mov	edi, [eax+10h]
	mov	[ecx+L_0042561C], edi
	add	edi, ebx
L_004080AD:
	mov	eax, [esi]
	mov	[edi], eax
	add	esi, 4h
	add	edi, 4h
	or	eax, eax
	jnz	L_004080AD
	sub	edi, ebx
	sub	edi, 4h
	mov	[ecx+L_0042565C], edi
	add	ecx, 4h
	add	edx, 4h
	jmp	L_00408096
L_004080CE:
	pusha
	mov	eax, offset L_0040FB39
	call	L_0040A108
	popa
	mov	esi, [L_00419BD0]
	mov	ebx, [esi+104h]
	mov	ecx, [esi+108h]
	mov	edi, [esi+10Ch]
	add	edi, [L_00419BB4]
L_004080F8:
	mov	al, byte ptr [edi]
	cmp	al, 0E8h
	jz	L_0040811E
	cmp	al, 0CCh
	jz	L_00408194
	cmp	al, 0CDh
	jz	L_00408194
	cmp	al, 0Fh
	jz	L_00408194
L_00408116:
	inc	edi
	inc	ebx
	dec	ecx
	test	ecx, ecx
	jnz	L_004080F8
	ret
L_0040811E:
	pusha
	mov	eax, ebx
	add	eax, 5h
	pusha
	mov	esi, offset L_0040F5AC
	mov	edi, offset L_00419860
	mov	ecx, 18h
	rep	movsd
	mov	[L_00419878], eax
	push	offset L_00419878
	push	offset L_00419860
	call	L_004063F2
	popa
	mov	eax, offset L_00419860
	mov	esi, offset L_00411860
	jmp	L_0040815F
L_00408157:
	add	esi, 21h
	cmp	dword ptr [esi], 0h
	jz	L_00408191
L_0040815F:
	mov	ecx, [eax]
	cmp	ecx, [esi+4h]
	jnz	L_00408157
	mov	ecx, [eax+4h]
	cmp	ecx, [esi+8h]
	jnz	L_00408157
	mov	ecx, [eax+8h]
	cmp	ecx, [esi+0Ch]
	jnz	L_00408157
	mov	ecx, [eax+0Ch]
	cmp	ecx, [esi+10h]
	jnz	L_00408157
	mov	eax, [esi+4h]
	xor	eax, [esi+15h]
	xor	eax, 0C40C5h
	sub	eax, 0F73h
	inc	edi
	mov	[edi], eax
L_00408191:
	popa
	jmp	L_00408116
L_00408194:
	pusha
	mov	eax, ebx
	pusha
	cmp	byte ptr [edi], 0CDh
	jnz	L_0040819E
	inc	eax
L_0040819E:
	mov	esi, offset L_0040F60C
	mov	edi, offset L_00419860
	mov	ecx, 18h
	rep	movsd
	mov	[L_00419880], eax
	mov	ebx, [L_00411854]
	xor	ebx, 72B94563h
	xor	ebx, 2845A680h
	xor	eax, ebx
	xor	eax, 334650Fh
	mov	[L_0041987C], eax
	mov	eax, [L_00411854]
	mov	[L_00419878], eax
	push	offset L_00419878
	push	offset L_00419860
	call	L_004063F2
	popa
	mov	eax, offset L_00419860
	mov	esi, offset L_00415860
	jmp	L_00408200
L_004081F8:
	add	esi, 1Ah
	cmp	dword ptr [esi], 0h
	jz	L_0040822D
L_00408200:
	mov	ecx, [eax]
	cmp	ecx, [esi]
	jnz	L_004081F8
	mov	ecx, [eax+4h]
	cmp	ecx, [esi+4h]
	jnz	L_004081F8
	mov	ecx, [eax+8h]
	cmp	ecx, [esi+8h]
	jnz	L_004081F8
	mov	ecx, [eax+0Ch]
	cmp	ecx, [esi+0Ch]
	jnz	L_004081F8
	movzx	ecx, byte ptr [esi+10h]
	mov	ebx, ecx
	add	esi, 13h
L_00408227:
	lodsb
	xor	eax, ebx
	stosb
	loop	L_00408227
L_0040822D:
	popa
	jmp	L_00408116
L_00408233:
	pusha
	mov	eax, offset L_0040FB53
	call	L_0040A108
	popa
	mov	ecx, [L_00419BBC]
	sub	ecx, 2h
	mov	esi, [L_00419BC0]
L_0040824E:
	push	esi
	push	ecx
	mov	ebx, [esi+14h]
	mov	edx, [esi+10h]
	mov	[L_00419910], ebx
	add	dword ptr [L_00419910], 2h
	mov	ecx, [esi+14h]
	add	ecx, [L_00419BB4]
	mov	esi, ecx
	add	edx, ebx
	add	ebx, 2h
	add	ecx, 2h
	sub	edx, 4h
L_00408279:
	inc	esi
	mov	eax, esi
	sub	eax, [L_00419BB4]
	cmp	eax, edx
	jl	L_0040828F
	pop	ecx
	pop	esi
	add	esi, 28h
	dec	ecx
	jnz	L_0040824E
	ret
L_0040828F:
	sub	eax, ebx
	add	ebx, eax
	add	ecx, eax
	cmp	word ptr [ecx-2h], 15FFh
	jnz	L_00408279
	push	edx
	push	ecx
	mov	eax, ebx
	sub	eax, [L_00419910]
	add	eax, [L_004109C0]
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
	jnz	L_00408279
	mov	edi, 8h
	mov	eax, [ecx]
	sub	eax, [L_00419BC4]
L_004082D3:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh
	jz	L_0040833B
	cmp	eax, [edi+L_0042569C]
	jl	L_004082D3
	cmp	eax, [edi+L_004256B8]
	ja	L_004082D3
	sub	eax, [edi+L_0042569C]
	shr	eax, byte ptr 2h
	push	edx
	push	ecx
	push	eax
	mov	ecx, [edi+L_004256B8]
	sub	ecx, [edi+L_0042569C]
	shr	ecx, byte ptr 2h
	mov	eax, ebx
	sub	eax, [L_00419910]
	add	eax, [L_004109C0]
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
	add	eax, [edi+L_0042569C]
	add	eax, [L_00419BC4]
	mov	[ecx], eax
	jmp	L_00408279
L_0040833B:
	mov	edi, 8h
L_00408340:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh
	jz	L_00408279
	cmp	eax, [edi+L_004256D4]
	jl	L_00408340
	cmp	eax, [edi+L_004256F0]
	ja	L_00408340
	sub	eax, [edi+L_004256D4]
	shr	eax, byte ptr 2h
	push	edx
	push	ecx
	push	eax
	mov	ecx, [edi+L_004256F0]
	sub	ecx, [edi+L_004256D4]
	shr	ecx, byte ptr 2h
	mov	eax, ebx
	sub	eax, [L_00419910]
	add	eax, [L_004109C0]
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
	add	eax, [edi+L_004256D4]
	add	eax, [L_00419BC4]
	mov	[ecx], eax
	jmp	L_00408279
L_004083AC:
	pusha
	mov	eax, offset L_0040FB53
	call	L_0040A108
	popa
	mov	ecx, [L_00419BBC]
	sub	ecx, 2h
	mov	esi, [L_00419BC0]
L_004083C7:
	push	esi
	push	ecx
	mov	ebx, [esi+14h]
	mov	edx, [esi+10h]
	mov	[L_00419910], ebx
	add	dword ptr [L_00419910], 2h
	mov	ecx, [esi+14h]
	add	ecx, [L_00419BB4]
	mov	esi, ecx
	add	edx, ebx
	add	ebx, 2h
	add	ecx, 2h
	sub	edx, 4h
L_004083F2:
	inc	esi
	mov	eax, esi
	sub	eax, [L_00419BB4]
	cmp	eax, edx
	jl	L_00408408
	pop	ecx
	pop	esi
	add	esi, 28h
	dec	ecx
	jnz	L_004083C7
	ret
L_00408408:
	sub	eax, ebx
	add	ebx, eax
	add	ecx, eax
	cmp	word ptr [ecx-2h], 15FFh
	jnz	L_004083F2
	push	edx
	push	ecx
	mov	eax, ebx
	sub	eax, [L_00419910]
	xor	edx, edx
	mov	ecx, eax
	mov	edx, offset L_00410DD0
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
	jnc	L_004083F2
	mov	edi, 8h
	mov	eax, [ecx]
	sub	eax, [L_00419BC4]
L_0040845E:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh
	jz	L_004084C6
	cmp	eax, [edi+L_0042569C]
	jl	L_0040845E
	cmp	eax, [edi+L_004256B8]
	ja	L_0040845E
	sub	eax, [edi+L_0042569C]
	shr	eax, byte ptr 2h
	push	edx
	push	ecx
	push	eax
	mov	ecx, [edi+L_004256B8]
	sub	ecx, [edi+L_0042569C]
	shr	ecx, byte ptr 2h
	mov	eax, ebx
	sub	eax, [L_00419910]
	add	eax, [L_004109C0]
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
	add	eax, [edi+L_0042569C]
	add	eax, [L_00419BC4]
	mov	[ecx], eax
	jmp	L_004083F2
L_004084C6:
	mov	edi, 8h
L_004084CB:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh
	jz	L_004083F2
	cmp	eax, [edi+L_004256D4]
	jl	L_004084CB
	cmp	eax, [edi+L_004256F0]
	ja	L_004084CB
	sub	eax, [edi+L_004256D4]
	shr	eax, byte ptr 2h
	push	edx
	push	ecx
	push	eax
	mov	ecx, [edi+L_004256F0]
	sub	ecx, [edi+L_004256D4]
	shr	ecx, byte ptr 2h
	mov	eax, ebx
	sub	eax, [L_00419910]
	add	eax, [L_004109C0]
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
	add	eax, [edi+L_004256D4]
	add	eax, [L_00419BC4]
	mov	[ecx], eax
	jmp	L_004083F2
L_00408537:
	pusha
	mov	eax, offset L_0040FB53
	call	L_0040A108
	popa
	pusha
	xor	eax, eax
	mov	edi, offset L_00425754
	mov	esi, [L_00411850]
	add	esi, [L_0041991C]
	add	esi, [L_00419BB4]
L_0040855D:
	lea	ebx, [eax+eax*2]
	mov	bl, byte ptr [esi+ebx*2+2h]
	and	ebx, 1h
	test	ebx, ebx
	jz	L_0040856C
	stosd
L_0040856C:
	inc	eax
	cmp	eax, 40h
	jnz	L_0040855D
	popa
	mov	ecx, [L_00419BBC]
	sub	ecx, 2h
	mov	esi, [L_00419BC0]
L_00408582:
	push	esi
	push	ecx
	mov	ebx, [esi+14h]
	mov	edx, [esi+10h]
	mov	[L_00419910], ebx
	add	dword ptr [L_00419910], 2h
	mov	ecx, [esi+14h]
	add	ecx, [L_00419BB4]
	mov	esi, ecx
	add	edx, ebx
	add	ebx, 2h
	add	ecx, 2h
	sub	edx, 4h
L_004085AD:
	inc	esi
	mov	eax, esi
	sub	eax, [L_00419BB4]
	cmp	eax, edx
	jl	L_004085C3
	pop	ecx
	pop	esi
	add	esi, 28h
	dec	ecx
	jnz	L_00408582
	ret
L_004085C3:
	sub	eax, ebx
	add	ebx, eax
	add	ecx, eax
	cmp	word ptr [ecx-2h], 15FFh
	jnz	L_004085AD
	push	edx
	push	ecx
	mov	eax, ebx
	sub	eax, [L_00419910]
	xor	edx, edx
	mov	ecx, eax
	mov	edx, offset L_00410DD0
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
	jnc	L_004085AD
	mov	edi, 40h
	mov	eax, [ecx]
	sub	eax, [L_00419BC4]
L_00408619:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh
	jz	L_004085AD
	cmp	dword ptr [edi+L_0042561C], 0h
	jz	L_00408619
	cmp	eax, [edi+L_0042561C]
	jl	L_00408619
	cmp	eax, [edi+L_0042565C]
	ja	L_00408619
	mov	[L_00419938], edi
	shr	dword ptr [L_00419938], byte ptr 2h
	sub	eax, [edi+L_0042561C]
	shr	eax, byte ptr 2h
L_00408650:
	push	edx
	push	ecx
	push	eax
	mov	ecx, [edi+L_0042565C]
	sub	ecx, [edi+L_0042561C]
	shr	ecx, byte ptr 2h
	mov	eax, ebx
	sub	eax, [L_00419910]
	add	eax, [L_004109C0]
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
	mov	edi, offset L_00425754
	mov	edx, [L_00419938]
	mov	edx, [edi+edx*4]
	mov	eax, offset L_00411450
	mov	edx, [eax+edx*4]
	add	edx, [L_0041991C]
	add	edx, [L_00419BB4]
	xor	eax, eax
	mov	al, byte ptr [edx+ecx]
	test	al, al
	jz	L_004086D3
	mov	ecx, [esp]
	and	ecx, 7h
	mov	edx, 1h
	shl	edx, cl
	and	eax, edx
	test	eax, eax
	jnz	L_004086D3
	add	esp, 4h
	popa
	test	eax, eax
	jz	L_004086D7
	jmp	L_00408650
L_004086D3:
	add	esp, 4h
	popa
L_004086D7:
	shl	eax, byte ptr 2h
	add	eax, [edi+L_0042561C]
	add	eax, [L_00419BC4]
	mov	[ecx], eax
	jmp	L_004085AD
L_004086ED:
	pusha
	mov	eax, offset L_0040FB53
	call	L_0040A108
	popa
	pusha
	xor	eax, eax
	mov	edi, offset L_00425754
	mov	esi, [L_00411850]
	add	esi, [L_0041991C]
	add	esi, [L_00419BB4]
L_00408713:
	inc	eax
	lea	ebx, [eax+eax*2]
	dec	eax
	mov	bl, byte ptr [esi+ebx*2]
	and	ebx, 1h
	test	ebx, ebx
	jz	L_00408723
	stosd
L_00408723:
	inc	eax
	cmp	eax, 40h
	jnz	L_00408713
	popa
	mov	ecx, [L_00419BBC]
	sub	ecx, 2h
	mov	esi, [L_00419BC0]
L_00408739:
	push	esi
	push	ecx
	mov	ebx, [esi+14h]
	mov	edx, [esi+10h]
	mov	[L_00419910], ebx
	add	dword ptr [L_00419910], 2h
	mov	ecx, [esi+14h]
	add	ecx, [L_00419BB4]
	mov	esi, ecx
	add	edx, ebx
	add	ebx, 2h
	add	ecx, 2h
	sub	edx, 4h
L_00408764:
	inc	esi
	mov	eax, esi
	sub	eax, [L_00419BB4]
	cmp	eax, edx
	jl	L_0040877A
	pop	ecx
	pop	esi
	add	esi, 28h
	dec	ecx
	jnz	L_00408739
	ret
L_0040877A:
	sub	eax, ebx
	add	ebx, eax
	add	ecx, eax
	cmp	word ptr [ecx-2h], 15FFh
	jnz	L_00408764
	push	edx
	push	ecx
	mov	eax, ebx
	sub	eax, [L_00419910]
	xor	edx, edx
	mov	ecx, eax
	mov	edx, offset L_00410DD0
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
	jnc	L_00408764
	mov	edi, 40h
	mov	eax, [ecx]
	sub	eax, [L_00419BC4]
L_004087D0:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh
	jz	L_00408764
	cmp	dword ptr [edi+L_0042561C], 0h
	jz	L_004087D0
	cmp	eax, [edi+L_0042561C]
	jl	L_004087D0
	cmp	eax, [edi+L_0042565C]
	ja	L_004087D0
	mov	[L_00419938], edi
	shr	dword ptr [L_00419938], byte ptr 2h
	sub	eax, [edi+L_0042561C]
	shr	eax, byte ptr 2h
	call	L_004063B1
	jz	L_00408764
L_00408812:
	push	edx
	push	ecx
	push	eax
	mov	ecx, [edi+L_0042565C]
	sub	ecx, [edi+L_0042561C]
	shr	ecx, byte ptr 2h
	mov	eax, ebx
	sub	eax, [L_00419910]
	add	eax, [L_004109C0]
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
	mov	edi, offset L_00425754
	mov	edx, [L_00419938]
	mov	edx, [edi+edx*4]
	mov	eax, offset L_00411450
	mov	edx, [eax+edx*4]
	add	edx, [L_0041991C]
	add	edx, [L_00419BB4]
	xor	eax, eax
	mov	al, byte ptr [edx+ecx]
	test	al, al
	jz	L_0040888E
	mov	ecx, [esp]
	and	ecx, 7h
	mov	edx, 1h
	shl	edx, cl
	and	eax, edx
	test	eax, eax
	jnz	L_0040888E
	add	esp, 4h
	popa
	jmp	L_00408812
L_0040888E:
	add	esp, 4h
	popa
	shl	eax, byte ptr 2h
	add	eax, [edi+L_0042561C]
	add	eax, [L_00419BC4]
	mov	[ecx], eax
	jmp	L_00408764
L_004088A8:
	pusha
	mov	eax, offset L_0040FB53
	call	L_0040A108
	popa
	pusha
	xor	eax, eax
	mov	edi, offset L_00425754
	mov	esi, [L_00411850]
	add	esi, [L_0041991C]
	add	esi, [L_00419BB4]
L_004088CE:
	lea	ebx, [eax+eax*2]
	mov	bl, byte ptr [esi+ebx*2+2h]
	and	ebx, 1h
	test	ebx, ebx
	jz	L_004088DD
	stosd
L_004088DD:
	inc	eax
	cmp	eax, 40h
	jnz	L_004088CE
	popa
	mov	ecx, [L_00419BBC]
	sub	ecx, 2h
	mov	esi, [L_00419BC0]
L_004088F3:
	push	esi
	push	ecx
	mov	ebx, [esi+14h]
	mov	edx, [esi+10h]
	test	ebx, ebx
	jz	L_0040892F
	mov	[L_00419910], ebx
	add	dword ptr [L_00419910], 2h
	mov	ecx, [esi+14h]
	add	ecx, [L_00419BB4]
	mov	esi, ecx
	add	edx, ebx
	add	ebx, 2h
	add	ecx, 2h
	sub	edx, 4h
L_00408922:
	inc	esi
	mov	eax, esi
	sub	eax, [L_00419BB4]
	cmp	eax, edx
	jl	L_00408938
L_0040892F:
	pop	ecx
	pop	esi
	add	esi, 28h
	dec	ecx
	jnz	L_004088F3
	ret
