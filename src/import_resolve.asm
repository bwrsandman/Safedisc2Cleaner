L_004078CE:
	push	ebp
	mov	ebp, esp
	sub	esp, 8h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	L_004078E3
	cmp	dword ptr [ebp+0Ch], 8h
	jc	L_004078E8
L_004078E3:
	xor	ax, ax
	jmp	L_00407933
L_004078E8:
	mov	byte ptr [ebp-8h], 56h
	mov	dword ptr [ebp-4h], 0h
	jmp	L_004078FE
L_004078F5:
	mov	eax, [ebp-4h]
	add	eax, 1h
	mov	[ebp-4h], eax
L_004078FE:
	mov	ecx, [ebp-4h]
	cmp	ecx, [ebp+0Ch]
	jnc	L_0040792F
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
	jmp	L_004078F5
L_0040792F:
	mov	ax, 1h
L_00407933:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret
L_0040793A:
	pusha
	mov	eax, offset L_0040FB11
	call	L_0040A108
	popa
	pusha
	mov	eax, [L_00419BC0]
	mov	edx, [L_00419924]
L_00407952:
	mov	ebx, [eax+0Ch]
	mov	ecx, [eax+10h]
	add	ecx, ebx
	cmp	edx, ecx
	jna	L_00407963
	add	eax, 28h
	jmp	L_00407952
L_00407963:
	cmp	edx, ebx
	jnc	L_0040796C
	add	eax, 28h
	jmp	L_00407952
L_0040796C:
	cmp	[eax+34h], edx
	jnz	L_00407976
	add	eax, 28h
	jmp	L_00407952
L_00407976:
	sub	ebx, [eax+14h]
	mov	[L_00419928], ebx
	sub	[L_00419924], ebx
	mov	edx, [eax+0Ch]
	mov	ebx, [eax+10h]
	mov	ecx, [eax+14h]
	mov	[L_0041992C], edx
	mov	[L_00419930], ebx
	mov	[L_00419934], ecx
	mov	eax, [L_004109C0]
	rol	eax, byte ptr 8h
	xor	al, 0ABh
	mov	byte ptr [L_00410567], al
	mov	ebp, offset L_00411010
	mov	ebx, [L_00419BB4]
	mov	edx, [L_00419924]
	add	edx, ebx
	sub	ebx, [L_00419928]
L_004079C8:
	mov	eax, [edx]
	or	eax, [edx+0Ch]
	jnz	L_004079D1
	popa
	ret
L_004079D1:
	mov	esi, [edx+0Ch]
	add	esi, ebx
	cmp	dword ptr [esi], 4E52454Bh
	jz	L_004079F6
	cmp	dword ptr [esi], 52455355h
	jz	L_004079F6
	cmp	dword ptr [esi], 6E72656Bh
	jz	L_004079F6
	cmp	dword ptr [esi], 72657375h
	jnz	L_00407A0E
L_004079F6:
	mov	eax, [ebp+0h]
	add	ebp, 4h
	mov	esi, [edx]
	add	esi, ebx
	mov	ecx, [esi]
	or	ecx, ecx
	jnz	L_00407A0E
	mov	[esi], eax
L_00407A08:
	mov	edi, [esi]
	or	edi, edi
	jnz	L_00407A13
L_00407A0E:
	add	edx, 14h
	jmp	L_004079C8
L_00407A13:
	xor	edi, [L_004109C0]
	mov	[esi], edi
	add	esi, 4h
	add	edi, ebx
	mov	word ptr [edi], 0h
	add	edi, 2h
	mov	cl, byte ptr [L_00410567]
L_00407A2E:
	mov	al, byte ptr [edi]
	mov	ch, al
	xor	al, cl
	mov	byte ptr [edi], al
	jz	L_00407A08
	mov	cl, ch
	inc	edi
	jmp	L_00407A2E
L_00407A3D:
	pusha
	mov	eax, offset L_0040FB11
	call	L_0040A108
	popa
	pusha
	mov	eax, offset L_0042570C
	mov	[L_0041993C], eax
	mov	eax, [L_00419BC0]
	mov	edx, [L_00419924]
L_00407A5F:
	mov	ebx, [eax+0Ch]
	mov	ecx, [eax+10h]
	add	ecx, ebx
	cmp	edx, ecx
	jna	L_00407A70
	add	eax, 28h
	jmp	L_00407A5F
L_00407A70:
	cmp	edx, ebx
	jnc	L_00407A79
	add	eax, 28h
	jmp	L_00407A5F
L_00407A79:
	cmp	[eax+34h], edx
	jnz	L_00407A83
	add	eax, 28h
	jmp	L_00407A5F
L_00407A83:
	sub	ebx, [eax+14h]
	mov	[L_00419928], ebx
	sub	[L_00419924], ebx
	mov	edx, [eax+0Ch]
	mov	ebx, [eax+10h]
	mov	ecx, [eax+14h]
	mov	[L_0041992C], edx
	mov	[L_00419930], ebx
	mov	[L_00419934], ecx
	mov	eax, [L_004109C0]
	rol	eax, byte ptr 8h
	xor	al, 0ABh
	mov	byte ptr [L_00410567], al
	mov	ebp, offset L_00411010
	mov	ebx, [L_00419BB4]
	mov	edx, [L_00419924]
	add	edx, ebx
	sub	ebx, [L_00419928]
L_00407AD5:
	mov	eax, [edx]
	or	eax, [edx+0Ch]
	jnz	L_00407ADE
	popa
	ret
L_00407ADE:
	mov	esi, [edx]
	add	esi, ebx
	cmp	dword ptr [esi], 0h
	jnz	L_00407B1B
	mov	eax, [L_0041993C]
	mov	[eax], edx
	add	eax, 4h
	mov	[L_0041993C], eax
	mov	eax, [ebp+0h]
	add	ebp, 4h
	mov	[esi], eax
	xor	ecx, ecx
	xor	eax, eax
L_00407B02:
	cmp	[esi+ecx*4], eax
	jz	L_00407B0A
	inc	ecx
	jmp	L_00407B02
L_00407B0A:
	mov	[L_0042574C], ecx
	mov	[L_00425750], eax
L_00407B15:
	mov	edi, [esi]
	or	edi, edi
	jnz	L_00407B20
L_00407B1B:
	add	edx, 14h
	jmp	L_00407AD5
L_00407B20:
	mov	eax, [L_004109C0]
	mov	ecx, [L_0042574C]
	add	ecx, [L_00425750]
	rol	eax, cl
	inc	dword ptr [L_00425750]
	xor	edi, eax
	mov	[esi], edi
	add	esi, 4h
	add	edi, ebx
	mov	word ptr [edi], 0h
	add	edi, 2h
	mov	cl, byte ptr [L_00410567]
L_00407B50:
	mov	al, byte ptr [edi]
	mov	ch, al
	xor	al, cl
	mov	byte ptr [edi], al
	jz	L_00407B15
	mov	cl, ch
	inc	edi
	jmp	L_00407B50
L_00407B5F:
	pusha
	mov	eax, offset L_0040FB11
	call	L_0040A108
	popa
	pusha
	mov	eax, offset L_0042570C
	mov	[L_0041993C], eax
	mov	eax, [L_00419BC0]
	mov	edx, [L_00419924]
L_00407B81:
	mov	ebx, [eax+0Ch]
	mov	ecx, [eax+10h]
	add	ecx, ebx
	cmp	edx, ecx
	jna	L_00407B92
	add	eax, 28h
	jmp	L_00407B81
L_00407B92:
	cmp	edx, ebx
	jnc	L_00407B9B
	add	eax, 28h
	jmp	L_00407B81
L_00407B9B:
	cmp	[eax+34h], edx
	jnz	L_00407BA5
	add	eax, 28h
	jmp	L_00407B81
L_00407BA5:
	sub	ebx, [eax+14h]
	mov	[L_00419928], ebx
	sub	[L_00419924], ebx
	mov	edx, [eax+0Ch]
	mov	ebx, [eax+10h]
	mov	ecx, [eax+14h]
	mov	[L_0041992C], edx
	mov	[L_00419930], ebx
	mov	[L_00419934], ecx
	mov	ebp, offset L_00411010
	mov	ebx, [L_00419BB4]
	mov	edx, [L_00419924]
	add	edx, ebx
	sub	ebx, [L_00419928]
L_00407BE8:
	mov	eax, [edx]
	or	eax, [edx+0Ch]
	jnz	L_00407BF1
	popa
	ret
L_00407BF1:
	mov	esi, [edx]
	add	esi, ebx
	cmp	dword ptr [esi], 0h
	jnz	L_00407C3F
	mov	eax, [L_0041993C]
	mov	[eax], edx
	add	eax, 4h
	mov	[L_0041993C], eax
	mov	eax, [ebp+0h]
	add	ebp, 4h
	mov	[esi], eax
	xor	ecx, ecx
	xor	eax, eax
L_00407C15:
	cmp	[esi+ecx*4], eax
	jz	L_00407C1D
	inc	ecx
	jmp	L_00407C15
L_00407C1D:
	mov	[L_0042574C], ecx
	mov	[L_00425750], eax
	pusha
	push	offset L_004109C0
	push	ecx
	push	esi
	call	L_004074C8
	add	esp, 0Ch
	popa
L_00407C39:
	mov	edi, [esi]
	or	edi, edi
	jnz	L_00407C44
L_00407C3F:
	add	edx, 14h
	jmp	L_00407BE8
L_00407C44:
	add	esi, 4h
	add	edi, ebx
	pusha
	movzx	ecx, byte ptr [edi]
	mov	word ptr [edi], 0h
	add	edi, 2h
	push	offset L_004109C0
	push	ecx
	push	edi
	call	L_00407638
	add	esp, 0Ch
	popa
	jmp	L_00407C39
L_00407C67:
	pusha
	mov	eax, offset L_0040FB11
	call	L_0040A108
	popa
	pusha
	mov	eax, offset L_0042570C
	mov	[L_0041993C], eax
	mov	eax, [L_00419BC0]
	mov	edx, [L_00419924]
L_00407C89:
	mov	ebx, [eax+0Ch]
	mov	ecx, [eax+10h]
	add	ecx, ebx
	cmp	edx, ecx
	jna	L_00407C9A
	add	eax, 28h
	jmp	L_00407C89
L_00407C9A:
	cmp	edx, ebx
	jnc	L_00407CA3
	add	eax, 28h
	jmp	L_00407C89
L_00407CA3:
	cmp	[eax+34h], edx
	jnz	L_00407CAD
	add	eax, 28h
	jmp	L_00407C89
L_00407CAD:
	sub	ebx, [eax+14h]
	mov	[L_00419928], ebx
	sub	[L_00419924], ebx
	mov	edx, [eax+0Ch]
	mov	ebx, [eax+10h]
	mov	ecx, [eax+14h]
	mov	[L_0041992C], edx
	mov	[L_00419930], ebx
	mov	[L_00419934], ecx
	mov	ebp, offset L_00411010
	mov	ebx, [L_00419BB4]
	mov	edx, [L_00419924]
	add	edx, ebx
	sub	ebx, [L_00419928]
L_00407CF0:
	mov	eax, [edx]
	test	eax, eax
	jnz	L_00407D05
	mov	dword ptr [L_00410556], 1h
	mov	eax, [edx+10h]
	mov	[edx], eax
L_00407D05:
	or	eax, [edx+0Ch]
	jnz	L_00407D0C
	popa
	ret
L_00407D0C:
	mov	esi, [edx]
	add	esi, ebx
	cmp	dword ptr [esi], 0h
	jnz	L_00407D6A
	pusha
	mov	edi, edx
	mov	eax, [edi+14h]
	sub	eax, 4h
	mov	edx, [edx]
	cmp	eax, edx
	jz	L_00407D92
	popa
	mov	eax, [L_0041993C]
	mov	[eax], edx
	add	eax, 4h
	mov	[L_0041993C], eax
	mov	eax, [ebp+0h]
	add	ebp, 4h
	mov	[esi], eax
	xor	ecx, ecx
	xor	eax, eax
L_00407D40:
	cmp	[esi+ecx*4], eax
	jz	L_00407D48
	inc	ecx
	jmp	L_00407D40
L_00407D48:
	mov	[L_0042574C], ecx
	mov	[L_00425750], eax
	pusha
	push	offset L_004109C0
	push	ecx
	push	esi
	call	L_00407580
	add	esp, 0Ch
	popa
L_00407D64:
	mov	edi, [esi]
	or	edi, edi
	jnz	L_00407D6F
L_00407D6A:
	add	edx, 14h
	jmp	L_00407CF0
L_00407D6F:
	add	esi, 4h
	add	edi, ebx
	pusha
	movzx	ecx, byte ptr [edi]
	mov	word ptr [edi], 0h
	add	edi, 2h
	push	offset L_004109C0
	push	ecx
	push	edi
	call	L_004077B9
	add	esp, 0Ch
	popa
	jmp	L_00407D64
L_00407D92:
	popa
	jmp	L_00407D6A
L_00407D95:
	pusha
	mov	eax, offset L_0040FB27
	call	L_0040A108
	popa
	pusha
	mov	eax, [L_00419BB4]
	mov	edi, [L_00419924]
	add	edi, eax
L_00407DAF:
	mov	ebx, [edi]
	or	ebx, [edi+0Ch]
	jnz	L_00407DBD
	call	L_00407ECD
	popa
	ret
L_00407DBD:
	mov	esi, [edi+0Ch]
	sub	esi, [L_00419928]
	add	esi, eax
	cmp	dword ptr [esi], 4E52454Bh
	jz	L_00407DED
	cmp	dword ptr [esi], 52455355h
	jz	L_00407DED
	cmp	dword ptr [esi], 6E72656Bh
	jz	L_00407DED
	cmp	dword ptr [esi], 72657375h
	jz	L_00407DED
L_00407DE8:
	add	edi, 14h
	jmp	L_00407DAF
L_00407DED:
	mov	ebx, [edi]
	sub	ebx, [L_00419928]
	add	ebx, eax
	mov	[L_0041D610], ebx
	xor	edx, edx
L_00407DFF:
	inc	edx
	cmp	dword ptr [ebx+edx*4], 0h
	jnz	L_00407DFF
	mov	[L_0041D614], edx
	call	L_00407E18
	call	L_00407E80
	jmp	L_00407DE8
L_00407E18:
	pusha
	xor	ebp, ebp
	xor	edx, edx
	mov	esi, [L_0041D614]
	mov	eax, esi
L_00407E25:
	inc	edx
	shr	eax, 1
	jnz	L_00407E25
	mov	[L_0041D618], edx
	mov	edi, [L_004109C0]
	mov	ebx, offset L_0041D61C
	xor	eax, eax
L_00407E3D:
	mov	[ebx+eax*4], eax
	inc	eax
	cmp	eax, esi
	jc	L_00407E3D
L_00407E45:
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
	jz	L_00407E79
	push	dword ptr [ebx+ebp*4]
	mov	edx, [ebx+eax*4]
	mov	[ebx+ebp*4], edx
	pop	dword ptr [ebx+eax*4]
L_00407E79:
	inc	ebp
	cmp	ebp, esi
	jc	L_00407E45
	popa
	ret

; L_00407E80 L_00407ECD
INCLUDE relocations.asm
