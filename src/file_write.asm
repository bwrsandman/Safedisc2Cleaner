L_0040311A:
	push	dword ptr 0h
	push	dword ptr 80h
	push	dword ptr 2h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 40000000h
	push	offset L_00419940
	call	CreateFileA
	push	eax
	push	dword ptr 0h
	push	offset L_00419BD8
	push	dword ptr [L_00419BCC]
	push	dword ptr [L_00419BB4]
	push	eax
	call	WriteFile
	call	CloseHandle
	mov	eax, [L_00419BE0]
	sub	eax, [L_00419BC4]
	mov	esi, [L_00419BD0]
	mov	[esi+28h], eax
	push	offset L_00419940
	call	LoadLibraryA
	mov	[L_00425920], eax
	test	eax, eax
	jz	L_00409E0D
	jmp	L_00403296
L_00403185:
	pusha
	mov	[L_00419BE4], eax
	add	eax, 19CDh
	push	eax
	push	offset L_004198F4
	push	dword ptr 4h
	push	dword ptr 1000h
	push	eax
	call	VirtualProtect
	pop	eax
	mov	edi, eax
	mov	ecx, 6h
	mov	esi, offset L_004031EA
	rep	movsb
	push	offset L_00419908
	push	dword ptr [L_004198F4]
	push	dword ptr 1000h
	push	eax
	call	VirtualProtect
	popa
	add	dword ptr [esp], 2h
	mov	eax, [esp]
	mov	dword ptr [eax], 558B0D75h
	mov	dword ptr [eax+4h], 458B520Ch
	mov	eax, [L_00419BE4]
	mov	[ebp-8h], eax
	cmp	dword ptr [ebp-8h], 0h
	ret
L_004031EA:
	push	offset L_004031F0
	ret
L_004031F0:
	pusha
	mov	[L_00419BE8], eax
	mov	ebx, eax
	add	eax, 2D680h
	mov	[L_0040F41D], eax
	add	ebx, 0E80Dh
	push	ebx
	push	offset L_004198F4
	push	dword ptr 4h
	push	dword ptr 1000h
	push	ebx
	call	VirtualProtect
	pop	ebx
	mov	edi, ebx
	db	0B9h, 10h, 00h, 00h
L_00403222:
	db	00h
	mov	esi, offset L_0040F41C
	rep	movsb
	push	offset L_00419908
	push	dword ptr [L_004198F4]
	push	dword ptr 1000h
	push	ebx
	call	VirtualProtect
	popa
	mov	[ebp-108h], eax
	mov	eax, [L_00419BE4]
	add	eax, 19D3h
	db	0FFh
	loopne	L_004032B4
	mov	esi, [L_00419BE8]
	add	esi, 2D660h
	mov	edi, offset L_004105C0
	mov	ecx, 100h
	rep	movsb
	call	L_004010FD
	mov	edi, [L_00419BE4]
	add	edi, 500F0h
	mov	esi, offset L_004105C0
	mov	ecx, 10h
	rep	movsb
	popa
	mov	eax, [L_00419BE8]
	add	eax, 0E82Dh
	db	0FFh
	db	0E0h
L_00403296:
	db	8Bh
	xor	eax, offset L_00419BD0
	mov	[esi+34h], eax
	mov	[L_00419BC4], eax
	mov	esi, [L_00419BC0]
	mov	edi, [L_00419BB4]
	db	8Bh, 1Dh, 0BCh, 9Bh
L_004032B4:
	db	41h, 00h
	dec	ebx
L_004032B7:
	cmp	dword ptr [esi], 6164722Eh
	jz	L_004032E0
	cmp	dword ptr [esi], 6164692Eh
	jz	L_004032E0
	mov	eax, [esi+0Ch]
	add	eax, [L_00419BC4]
	mov	edx, [esi+14h]
	add	edx, edi
	pusha
	mov	ecx, [esi+10h]
	mov	edi, edx
	mov	esi, eax
	rep	movsb
	popa
L_004032E0:
	add	esi, 28h
	dec	ebx
	jnz	L_004032B7
	mov	esi, [L_00419BD0]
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
	add	edi, ebx
	push	edi
	mov	edi, [L_00419BC4]
	add	edi, ecx
L_0040332E:
	mov	esi, [edi+0Ch]
	add	esi, [L_00419BC4]
	cmp	dword ptr [esi], 4E52454Bh
	jz	L_0040335C
	cmp	dword ptr [esi], 52455355h
	jz	L_0040335C
	cmp	dword ptr [esi], 6E72656Bh
	jz	L_0040335C
	cmp	dword ptr [esi], 72657375h
	jz	L_0040335C
	add	edi, 14h
	jmp	L_0040332E
L_0040335C:
	mov	eax, [edi+10h]
	add	eax, [L_00419BC4]
	mov	eax, [eax]
	add	eax, 0Eh
	mov	ebx, [eax]
	add	eax, 4h
	add	eax, ebx
	sub	eax, 195F0h
	mov	[L_00419BE4], eax
	mov	esi, eax
	add	esi, 500F0h
	mov	ecx, 10h
	mov	edi, offset L_004109C0
	rep	movsb
	mov	esi, [L_00419BE4]
	add	esi, 1AA7Eh
	mov	ecx, 240h
	mov	edi, offset L_00410DD0
	rep	movsb
	pop	edi
	mov	esi, [L_00419BE4]
	add	esi, 1000h
	mov	ecx, 50000h
	push	edi
	rep	movsb
	pop	edi
	lea	edx, [edi+50000h]
	mov	esi, edi
	mov	ebx, edi
	call	L_00401358
	mov	esi, ebx
	mov	edi, offset L_00411010
	mov	ecx, 20h
	rep	movsb
	mov	edi, offset L_00411050
	mov	esi, [L_00419BE4]
	add	esi, 4A2A0h
	mov	ecx, 400h
	rep	movsb
	mov	eax, [L_00419BE4]
	add	eax, 4AC78h
	mov	eax, [eax]
	mov	[L_004198F8], eax
	test	eax, eax
	jz	L_00403521
	mov	eax, [L_00419BD0]
	mov	word ptr [eax-4h], 0h
L_00403416:
	mov	eax, [L_00419BD0]
	mov	word ptr [eax-2h], 0AD2Bh
	inc	word ptr [eax-4h]
	mov	esi, [L_004198F8]
	add	esi, [L_00419BC4]
	mov	ecx, 190h
	mov	edi, offset L_0041A31C
	rep	movsb
	push	offset L_0041A31C
	call	L_004013C0
	pop	eax
	mov	eax, [L_0041A350]
	mov	[L_00419904], eax
	mov	eax, [L_0041A354]
	add	eax, [L_00419BC4]
	mov	ebx, [L_0041A358]
	mov	[L_0040F3DD], eax
	mov	[L_004198FC], eax
	mov	[L_00419900], ebx
	lea	eax, [eax+ebx+10h]
	mov	[L_0040F3D8], eax
	mov	edi, [L_00419BE4]
	add	edi, 2A04Ch
	mov	esi, offset L_0040349C
	mov	ecx, 6h
	rep	movsb
	push	eax
	mov	eax, [L_0040F3DD]
	db	0FFh
	db	0E0h
L_0040349C:
	db	68h
	mov	byte ptr [ds:0C3004034h], al
	mov	esp, [ebp+14h]
	popa
	mov	[L_00419908], eax
	mov	eax, [L_004198FC]
	cmp	[esp+4h], eax
	jz	L_004034BD
	mov	eax, [L_00419908]
	popf
	ret
L_004034BD:
	mov	edx, [L_004198FC]
	sub	edx, [L_00419BC4]
	mov	eax, [L_00419BC0]
L_004034CE:
	mov	ebx, [eax+0Ch]
	mov	ecx, [eax+10h]
	add	ecx, ebx
	cmp	edx, ecx
	jna	L_004034DF
	add	eax, 28h
	jmp	L_004034CE
L_004034DF:
	cmp	edx, ebx
	jnc	L_004034E8
	add	eax, 28h
	jmp	L_004034CE
L_004034E8:
	cmp	[eax+34h], edx
	jnz	L_004034F2
	add	eax, 28h
	jmp	L_004034CE
L_004034F2:
	sub	edx, [eax+0Ch]
	add	edx, [eax+14h]
	add	edx, [L_00419BB4]
	mov	ecx, [L_00419900]
	db	8Bh
L_00403505:
	db	0FAh
	mov	esi, [L_004198FC]
	rep	movsb
	mov	eax, [L_00419904]
	test	eax, eax
	jz	L_00403521
	mov	[L_004198F8], eax
	jmp	L_00403416
L_00403521:
	push	dword ptr [L_00425920]
	call	FreeLibrary
	push	dword ptr 0h
	push	dword ptr 80h
	push	dword ptr 2h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 40000000h
	push	offset L_00419940
	call	CreateFileA
	mov	[L_00425918], eax
	push	eax
	push	dword ptr 0h
	push	offset L_00419BD8
	push	dword ptr [L_00419BCC]
	push	dword ptr [L_00425914]
	push	eax
	call	WriteFile
	push	offset L_00425900
	push	offset L_004258F8
	push	offset L_004258F0
	push	dword ptr [L_00425918]
	call	SetFileTime
	call	CloseHandle
	jmp	L_00408B67
L_0040358B:
	mov	byte ptr [L_004102A5], 0Ah
	mov	dword ptr [L_0040FAE9], 202E2E2Eh
	call	L_start
	mov	eax, [L_00419BC8]
	sub	eax, 1FDh
	push	dword ptr 0h
	push	dword ptr 1000h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	edi, offset L_0041A31C
	mov	ecx, 27Ch
	mov	eax, [edi+ecx]
	mov	ebx, [L_00419BC8]
	sub	ebx, 1FDh
	lea	ebx, [ecx+ebx+4h]
	add	ebx, eax
	mov	[L_00419BE0], ebx
	dec	ecx
	add	ecx, [L_00419BC8]
	sub	ecx, 1FDh
	mov	[L_00419BDC], ecx
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ecx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BC8]
	sub	eax, 1FDh
	add	eax, 0F4Bh
	mov	[L_004198F4], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr [L_004105B4]
	call	ResumeThread
L_00403644:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E22
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00403675
	push	dword ptr 100h
	call	Sleep
	jmp	L_00403644
L_00403675:
	mov	ebx, [L_00419FCC]
	mov	[L_00419BE4], ebx
	add	ebx, 19CDh
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3EE
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	[L_004198F4], ebx
L_004036BC:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E29
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_004036ED
	push	dword ptr 100h
	call	Sleep
	jmp	L_004036BC
L_004036ED:
	mov	ebx, [L_00419FCC]
	mov	[L_00419BE8], ebx
	pusha
	mov	eax, offset L_0040FA50
	call	L_0040A108
	popa
	mov	eax, ebx
	add	[L_0040F42E], eax
	add	[L_0040F445], eax
	add	[L_0040F438], eax
	add	ebx, 0F7FEh
	add	ebx, 15h
	mov	ecx, [L_00419BE4]
	add	ecx, 4D02h
	sub	ecx, ebx
	mov	[L_0040F43D], ecx
	mov	ebx, eax
	add	ebx, 0F7FEh
	push	dword ptr 0h
	push	dword ptr 27h
	push	offset L_0040F42C
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3FE
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	add	ebx, 25h
	mov	[L_004198F4], ebx
L_00403776:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E3E
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_004037A7
	push	dword ptr 100h
	call	Sleep
	jmp	L_00403776
L_004037A7:
	mov	ebx, [L_0040F445]
	push	dword ptr 0h
	push	dword ptr 100h
	push	offset L_004105E0
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	ebx, [L_00419BE4]
	add	ebx, 4C56Ch
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_00419BEC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_004105C0
	push	dword ptr [L_00419BEC]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	call	L_004010FD
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_004105C0
	push	dword ptr [L_00419BEC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F404
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	pusha
	mov	eax, offset L_0040FA61
	call	L_0040A108
	popa
L_00403845:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E30
	mov	eax, [L_00419FD4]
	cmp	eax, [L_00419BDC]
	jz	L_00403876
	push	dword ptr 400h
	call	Sleep
	jmp	L_00403845
L_00403876:
	call	L_0040103B
	pusha
	mov	eax, offset L_0040FAB1
	call	L_0040A108
	popa
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_004109C0
	push	dword ptr [L_00419BEC]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 1BDBEh
	push	dword ptr 0h
	push	dword ptr 22Ah
	push	offset L_00410DD0
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 1000h
	push	dword ptr 0h
	push	dword ptr 50000h
	push	ebx
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	lea	edx, [ebx+50000h]
	mov	esi, ebx
	call	L_0040141C
	mov	esi, ebx
	mov	edi, offset L_00411010
	mov	ecx, 40h
	rep	movsb
	mov	eax, [L_00419BE4]
	add	eax, 472A0h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_00411050
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 4C55Ch
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_004198F4
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_00411450
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 4C558h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_00411850
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 47D00h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_004198F8
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	cmp	dword ptr [L_004198F8], 0h
	jz	L_00408C35
	pusha
	mov	eax, offset L_0040FAD5
	call	L_0040A108
	popa
	mov	eax, [L_00419BE4]
	add	eax, 2A356h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BD0]
	mov	word ptr [eax-4h], 0h
L_004039DB:
	mov	eax, [L_00419BD0]
	mov	word ptr [eax-2h], 0AD2Bh
	inc	word ptr [eax-4h]
	mov	eax, [L_004198F8]
	add	eax, [L_00419BC4]
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	call	L_004014B0
	mov	eax, [L_0041A324]
	mov	[L_00419904], eax
	mov	eax, [L_0041A34C]
	add	eax, [L_00419BC4]
	mov	ebx, [L_0041A350]
	mov	[L_0040F3DD], eax
	mov	[L_004198FC], eax
	mov	[L_00419900], ebx
	lea	eax, [eax+ebx+10h]
	mov	[L_0040F3D8], eax
	mov	eax, [L_00419BE4]
	add	eax, 2A1C7h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 0Ch
	push	offset L_0040F3D7
	push	dword ptr [L_00419BDC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_00403A7F:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E14
	mov	eax, [L_00419FD4]
	mov	ebx, [L_00419BE4]
	add	ebx, 2A1C7h
	cmp	eax, ebx
	jz	L_00403AB8
	push	dword ptr 100h
	call	Sleep
	jmp	L_00403A7F
L_00403AB8:
	mov	eax, [L_00419FE0]
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_0041A320]
	cmp	eax, [L_004198FC]
	jz	L_00403B1C
	mov	eax, [L_00419BE4]
	add	eax, 2A356h
	mov	[L_00419FD4], eax
	push	dword ptr [L_004105B4]
	call	SuspendThread
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	push	dword ptr [L_004105B4]
	call	ResumeThread
	jmp	L_00403A7F
L_00403B1C:
	call	L_00401316
	push	dword ptr 0h
	push	dword ptr [L_00419900]
	push	edx
	push	dword ptr [L_004198FC]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419904]
	test	eax, eax
	jz	L_00403B9D
	mov	[L_004198F8], eax
	mov	eax, [L_0041990C]
	mov	[L_00419FE0], eax
	mov	eax, [L_00419BDC]
	mov	[L_00419FD4], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr [L_004105B4]
	call	SuspendThread
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	push	dword ptr [L_004105B4]
	call	ResumeThread
	jmp	L_004039DB
L_00403B9D:
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [L_004198FC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 2A1C7h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	dword ptr [L_0041054A], 0h
	jmp	L_00408C35
L_00403BE5:
	call	L_start
	mov	eax, [L_00419BC8]
	sub	eax, 4Ah
	push	dword ptr 0h
	push	dword ptr 1000h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	edi, offset L_0041A31C
	mov	ecx, 0BAh
	mov	eax, [edi+ecx]
	mov	ebx, [L_00419BC8]
	sub	ebx, 4Ah
	lea	ebx, [ecx+ebx+4h]
	add	ebx, eax
	mov	[L_00419BE0], ebx
	dec	ecx
	add	ecx, [L_00419BC8]
	sub	ecx, 4Ah
	mov	[L_00419BDC], ecx
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ecx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BC8]
	sub	eax, 4Ah
	add	eax, 0E0Bh
	mov	[L_004198F4], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr [L_004105B4]
	call	ResumeThread
L_00403C83:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E22
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00403CB4
	push	dword ptr 100h
	call	Sleep
	jmp	L_00403C83
L_00403CB4:
	mov	ebx, [L_00419FCC]
	mov	[L_00419BE4], ebx
	mov	eax, [L_00419BC8]
	sub	eax, 4Ah
	add	eax, 91h
	push	dword ptr 0h
	push	dword ptr 1h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	pusha
	mov	eax, offset L_0040FBD6
	call	L_0040A108
	popa
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3EE
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	[L_004198F4], ebx
L_00403D0E:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E56
	mov	eax, [L_00419FD4]
	cmp	eax, [L_00419BDC]
	jz	L_00403D3F
	push	dword ptr 400h
	call	Sleep
	jmp	L_00403D0E
L_00403D3F:
	mov	eax, [L_00419BE4]
	add	eax, 28F70h
L_00403D49:
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_004109C0
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	cmp	dword ptr [L_004109C0], 3020100h
	jz	L_00409E56
	call	L_0040103B
	pusha
	mov	eax, offset L_0040FAB1
	call	L_0040A108
	popa
	mov	eax, [L_00419BE4]
	add	eax, 1000h
	push	dword ptr 0h
	push	dword ptr 50000h
	push	ebx
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	lea	edx, [ebx+50000h]
	mov	esi, ebx
	call	L_00401358
	mov	esi, ebx
	mov	edi, offset L_00411010
	mov	ecx, 20h
	rep	movsb
	jmp	L_00408A62
L_00403DBD:
	pusha
	mov	eax, offset L_0040FBBE
	call	L_0040A108
	popa
	mov	esi, [L_00419BD0]
	mov	eax, 28h
	imul	dword ptr [L_00419BBC]
	sub	eax, 28h
	mov	ebx, [eax+esi+10Ch]
	mov	[L_004198EC], ebx
	mov	ebx, [eax+esi+104h]
	mov	[L_004198E8], ebx
	mov	edi, [L_00419BB4]
	add	edi, [L_004198EC]
	add	edi, 0BAh
	mov	eax, [edi]
	mov	ebx, [L_004198E8]
	add	ebx, [L_00419BC4]
	add	ebx, 0BAh
	lea	eax, [eax+ebx+4h]
	mov	[L_00419BE0], eax
	pusha
	mov	ebx, [L_00419BCC]
	mov	[L_0042590C], ebx
	push	dword ptr 0h
	push	ebx
	push	dword ptr 1h
	call	HeapCreate
	mov	[L_00425910], eax
	test	eax, eax
	jz	L_00409E45
	mov	eax, [L_00425910]
	mov	ebx, [L_0042590C]
	push	ebx
	push	dword ptr 0h
	push	eax
	call	HeapAlloc
	mov	ebp, eax
	mov	[L_00425914], ebp
	test	ebp, ebp
	jz	L_00409E4C
	mov	esi, [L_00419BB4]
	mov	edi, [L_00425914]
	mov	ecx, [L_00419BCC]
	rep	movsb
	popa
	mov	edi, [L_00419BB4]
	add	edi, [L_004198EC]
	add	edi, 0B1h
	mov	eax, [L_0040F40A]
	mov	[edi], eax
	mov	ax, word ptr [L_0040F40E]
	mov	word ptr [edi+4h], ax
	mov	edi, [L_00419BB4]
	add	edi, [L_004198EC]
	add	edi, 0E0Bh
	mov	ecx, 0Bh
	mov	esi, offset L_00403EC6
	rep	movsb
	jmp	L_00403EF9
L_00403EC6:
	call	L_00403ECB
L_00403ECB:
	push	offset L_00403ED1
	ret
