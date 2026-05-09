L_0040103B:
	pusha
	mov	eax, offset L_0040FA7B
	call	L_0040A108
	popa
	mov	eax, [L_00419FE0]
	mov	[L_0041990C], eax
	push	dword ptr 1h
	call	Sleep
	mov	esi, [L_00419BC0]
	mov	edi, [L_00419BB4]
	mov	ebx, [L_00419BBC]
	dec	ebx
L_0040106B:
	cmp	dword ptr [esi], 6164722Eh
	jz	L_004010A9
	cmp	dword ptr [esi], 6164692Eh
	jz	L_004010A9
	cmp	dword ptr [esi], 7273722Eh
	jz	L_004010A9
	cmp	dword ptr [esi+14h], 0h
	jz	L_004010A9
	mov	eax, [esi+0Ch]
	add	eax, [L_00419BC4]
	mov	edx, [esi+14h]
	add	edx, edi
	push	dword ptr 0h
	push	dword ptr [esi+10h]
	push	edx
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
L_004010A9:
	add	esi, 28h
	dec	ebx
	jnz	L_0040106B
	mov	eax, [L_00419BE0]
	sub	eax, [L_00419BC4]
	mov	esi, [L_00419BD0]
	mov	[esi+28h], eax
	mov	eax, 28h
	imul	dword ptr [L_00419BBC]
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
L_004010FD:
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
L_00401150:
	mov	edi, offset L_0041B7CC
	mov	eax, 9CFE94E0h
	xor	eax, 0D78A3FE9h
	xor	eax, 0A167D52Eh
	xor	eax, 0AB3E1BFCh
	xor	eax, 3D42A236h
	mov	ecx, 1FFh
L_00401173:
	xor	[edi+ecx*4], eax
	dec	ecx
	jns	L_00401173
	mov	eax, [L_0041B380]
	xor	eax, [L_0041B384]
	xor	eax, [L_0041B388]
	xor	eax, [L_0041B38C]
	mov	ecx, 1FFh
L_00401195:
	xor	[edi+ecx*4], eax
	dec	ecx
	jns	L_00401195
	mov	edi, offset L_0041BBCC
	mov	esi, offset L_0041B31C
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
L_004011AD:
	xor	[ecx+edi], ebx
	xor	[ecx+edi+4h], eax
	sub	ecx, 8h
	jns	L_004011AD
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
L_004011C1:
	xor	[ecx+edi], ebx
	xor	[ecx+edi+4h], eax
	sub	ecx, 8h
	jns	L_004011C1
	mov	edi, offset L_0041B7CC
	mov	ecx, 7F0h
L_004011D7:
	mov	eax, [esi]
	xor	[ecx+edi], eax
	mov	eax, [esi+4h]
	xor	[ecx+edi+4h], eax
	mov	eax, [esi+8h]
	xor	[ecx+edi+8h], eax
	mov	eax, [esi+0Ch]
	xor	[ecx+edi+0Ch], eax
	sub	ecx, 10h
	jns	L_004011D7
	add	esi, 10h
	mov	ecx, 7F0h
L_004011FE:
	mov	eax, [esi]
	xor	[ecx+edi], eax
	mov	eax, [esi+4h]
	xor	[ecx+edi+4h], eax
	mov	eax, [esi+8h]
	xor	[ecx+edi+8h], eax
	mov	eax, [esi+0Ch]
	xor	[ecx+edi+0Ch], eax
	sub	ecx, 10h
	jns	L_004011FE
	add	esi, 10h
	mov	edi, offset L_0041BBCC
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
L_0040122D:
	xor	[ecx+edi], ebx
	xor	[ecx+edi+4h], eax
	sub	ecx, 8h
	jns	L_0040122D
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
L_00401241:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	L_00401241
	mov	edi, offset L_0041B7CC
	mov	ecx, 7F0h
L_00401257:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	L_00401257
	add	esi, 10h
	mov	ecx, 7F0h
L_0040127E:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	L_0040127E
	mov	esi, offset L_0041B39C
	mov	ecx, 7F8h
	lodsd
	xchg	eax, ebx
	lodsd
L_004012AA:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	L_004012AA
	mov	ecx, 7F8h
	lodsd
	xchg	eax, ebx
	lodsd
L_004012BE:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	L_004012BE
	mov	ecx, 7F0h
L_004012CF:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	L_004012CF
	add	esi, 10h
	mov	ecx, 7F0h
L_004012F6:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	L_004012F6
	ret
L_00401316:
	mov	edx, [L_004198FC]
	sub	edx, [L_00419BC4]
	mov	eax, [L_00419BC0]
L_00401327:
	mov	ebx, [eax+0Ch]
	mov	ecx, [eax+10h]
	add	ecx, ebx
	cmp	edx, ecx
	jna	L_00401338
	add	eax, 28h
	jmp	L_00401327
L_00401338:
	cmp	edx, ebx
	jnc	L_00401341
	add	eax, 28h
	jmp	L_00401327
L_00401341:
	cmp	[eax+34h], edx
	jnz	L_0040134B
	add	eax, 28h
	jmp	L_00401327
L_0040134B:
	sub	edx, [eax+0Ch]
	add	edx, [eax+14h]
	add	edx, [L_00419BB4]
	ret
L_00401358:
	inc	esi
	cmp	esi, edx
	jz	L_00409E06
	cmp	dword ptr [esi], 7373622Eh
	jnz	L_00401358
	sub	esi, 100h
	push	ebx
L_00401370:
	inc	esi
	cmp	edx, esi
	jz	L_00409E06
	cmp	dword ptr [esi], 6h
	ja	L_00401370
	cmp	dword ptr [esi], 1h
	jc	L_00401370
	cmp	dword ptr [esi-4h], 0h
	jnz	L_00401370
	xor	ecx, ecx
L_0040138B:
	cmp	ecx, [esi]
	jnc	L_004013A9
	mov	eax, [esi+ecx*8+4h]
	mov	ebx, [esi+ecx*8+8h]
	cmp	eax, ebx
	jnz	L_00401370
	test	eax, eax
	jz	L_00401370
	mov	ebx, [esi+ecx*8]
	cmp	eax, ebx
	jz	L_00401370
	inc	ecx
	jmp	L_0040138B
L_004013A9:
	pop	ebx
	xor	ecx, ecx
L_004013AC:
	cmp	ecx, [esi]
	jnc	L_004013BA
	mov	eax, [esi+ecx*8+4h]
	mov	[ebx+ecx*4], eax
	inc	ecx
	jmp	L_004013AC
L_004013BA:
	xor	eax, eax
	mov	[ebx+ecx*4], eax
	ret
L_004013C0:
	push	ebp
	mov	ebp, esp
	sub	esp, 0Ch
	push	ebx
	push	esi
	push	edi
	mov	dword ptr [ebp-0Ch], 21h
	mov	eax, [ebp+8h]
	mov	ecx, [eax]
	mov	[ebp-8h], ecx
	mov	dword ptr [ebp-4h], 1h
	jmp	L_004013EA
L_004013E1:
	mov	edx, [ebp-4h]
	add	edx, 1h
	mov	[ebp-4h], edx
L_004013EA:
	mov	eax, [ebp-4h]
	cmp	eax, [ebp-0Ch]
	jnc	L_00401415
	mov	ecx, [ebp-8h]
	sub	ecx, 2C9AD659h
	mov	[ebp-8h], ecx
	mov	edx, [ebp-4h]
	mov	eax, [ebp+8h]
	mov	ecx, [eax+edx*4]
	xor	ecx, [ebp-8h]
	mov	edx, [ebp-4h]
	mov	eax, [ebp+8h]
	mov	[eax+edx*4], ecx
	jmp	L_004013E1
L_00401415:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret
L_0040141C:
	pusha
	mov	edi, ebx
	xor	eax, eax
	mov	ecx, 20h
	rep	stosd
	popa
	inc	esi
	cmp	esi, edx
	jz	L_00409E06
	cmp	dword ptr [esi], 7373622Eh
	jnz	L_0040141C
	sub	esi, 100h
	push	ebx
L_00401441:
	inc	esi
	cmp	edx, esi
	jz	L_00409E06
	cmp	dword ptr [esi], 10h
	ja	L_00401441
	cmp	dword ptr [esi], 1h
	jc	L_00401441
	cmp	dword ptr [esi-4h], 0h
	jnz	L_00401441
	xor	ecx, ecx
L_0040145C:
	cmp	ecx, [esi]
	jnc	L_0040147A
	mov	eax, [esi+ecx*8+4h]
	mov	ebx, [esi+ecx*8+8h]
	cmp	eax, ebx
	jnz	L_00401441
	test	eax, eax
	jz	L_00401441
	mov	ebx, [esi+ecx*8]
	cmp	eax, ebx
	jz	L_00401441
	inc	ecx
	jmp	L_0040145C
L_0040147A:
	pop	ebx
	xor	ecx, ecx
L_0040147D:
	cmp	ecx, [esi]
	jnc	L_0040148B
	mov	eax, [esi+ecx*8+4h]
	mov	[ebx+ecx*4], eax
	inc	ecx
	jmp	L_0040147D
L_0040148B:
	xor	eax, eax
	mov	[ebx+ecx*4], eax
	ret
L_00401491:
	pusha
	mov	esi, offset L_0041B3CC
	mov	ecx, [esi]
	add	esi, 8h
	mov	edi, ebx
L_0040149E:
	movsd
	add	esi, 4h
	dec	ecx
	jnz	L_0040149E
	mov	ecx, 10h
	xor	eax, eax
	rep	stosd
	popa
	ret
L_004014B0:
	pusha
	mov	edi, offset L_0041A31C
	mov	ecx, 1Ah
L_004014BB:
	mov	eax, [edi]
	imul	eax, ecx
	xor	[edi+ecx*4], eax
	dec	ecx
	jnz	L_004014BB
	popa
	ret
L_004014C8:
	mov	eax, [L_004198F8]
	add	eax, ebx
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	edx, [L_0041A370]
	call	L_004014B0
	mov	eax, [L_0041A324]
	mov	[L_00419904], eax
	mov	eax, [L_0041A330]
	and	eax, 40000000h
	test	eax, eax
	jz	L_00401516
	mov	eax, [L_0041A348]
	mov	[eax*4+L_0041C3D0], edx
L_00401516:
	mov	eax, [L_00419904]
	mov	[L_004198F8], eax
	test	eax, eax
	jnz	L_004014C8
	mov	eax, [L_0041A384]
	ret
L_0040152A:
	mov	eax, [L_004198F8]
	add	eax, ebx
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	edx, [L_0041A394]
	mov	esi, [L_0041A31C]
	shl	esi, byte ptr 4h
	xor	esi, [L_0041A35C]
	call	L_004014B0
	mov	eax, [L_0041A324]
	mov	[L_00419904], eax
	mov	eax, [L_0041A330]
	and	eax, 40000000h
	test	eax, eax
	jz	L_00401587
	mov	eax, [L_0041A36C]
	mov	[eax*4+L_0041C3D0], edx
L_00401587:
	mov	eax, [L_00419904]
	mov	[L_004198F8], eax
	test	eax, eax
	jnz	L_0040152A
	mov	eax, esi
	ret
L_00401598:
	mov	eax, [L_004198F8]
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	edx, [L_0041A394]
	mov	esi, [L_0041A350]
	xor	esi, 0FF150003h
	push	edx
	mov	edx, [L_0041A324]
	imul	edx, edx, 0Ah
	xor	edx, esi
	mov	esi, edx
	pop	edx
	pusha
	mov	esi, offset L_0041A31C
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
	mov	eax, [L_0041A360]
	mov	[L_00419904], eax
	mov	eax, [L_0041A330]
	and	eax, 40000000h
	test	eax, eax
	jz	L_00401636
	mov	eax, [L_0041A38C]
	mov	[eax*4+L_0041C3D0], edx
L_00401636:
	mov	eax, [L_00419904]
	mov	[L_004198F8], eax
	test	eax, eax
	jnz	L_00401598
	mov	eax, esi
	ret
