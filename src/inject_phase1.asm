L_0040164B:
	pusha
	mov	eax, offset L_0040FA37
	call	L_0040A108
	popa
	mov	eax, [L_004198F8]
	mov	[L_00419BF0], eax
	mov	dword ptr [L_00419BFC], 0h
	mov	dword ptr [L_00410552], 0h
L_00401675:
	inc	dword ptr [L_00419BFC]
	mov	eax, [L_004198F8]
	add	eax, [L_00419BC4]
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	call	L_004014B0
	cmp	dword ptr [L_00410556], 0h
	jnz	L_004016C6
	pusha
	mov	edi, [L_0041055A]
	mov	esi, offset L_0041A31C
	mov	ecx, 80h
	rep	movsb
	mov	[L_0041055A], edi
	popa
L_004016C6:
	mov	eax, [L_0041A324]
	mov	[L_00419904], eax
	mov	eax, [L_0041A350]
	mov	ebx, [L_0041A374]
	mov	[L_004198FC], eax
	mov	[L_00419900], ebx
	call	L_00401316
	mov	eax, edx
	cmp	word ptr [eax], 0B850h
	jz	L_00401729
	cmp	word ptr [eax], 0BB53h
	jz	L_00401729
	cmp	word ptr [eax], 0B951h
	jz	L_00401729
	cmp	word ptr [eax], 0BA52h
	jz	L_00401729
	cmp	byte ptr [eax], 0E9h
	jz	L_00401729
	cmp	byte ptr [eax], 68h
	jz	L_00401729
	mov	eax, [L_00419BFC]
	mov	ebx, [L_0041055E]
	mov	[ebx], eax
	add	ebx, 4h
	mov	[L_0041055E], ebx
L_00401729:
	mov	dword ptr [L_00410556], 1h
	mov	eax, [L_00419904]
	test	eax, eax
	jz	L_00401746
	mov	[L_004198F8], eax
	jmp	L_00401675
L_00401746:
	mov	eax, [L_00419BFC]
	add	eax, 0AD2D0000h
	mov	edi, [L_00419BD0]
	mov	[edi-4h], eax
	xor	eax, eax
	mov	ebx, [L_0041055E]
	mov	[ebx], eax
	mov	ebx, offset L_00419C14
	mov	[L_0041055E], ebx
	pusha
	mov	dword ptr [L_00419C0C], 1h
	push	dword ptr [L_00419BFC]
	push	dword ptr [L_00419C0C]
	push	offset L_0040F583
	push	offset L_0040FAE9
	call	_wsprintfA
	xor	eax, eax
	mov	[L_00419C0C], eax
	mov	eax, offset L_0040FAD5
	call	L_0040A108
	popa
	mov	eax, [L_00419E1C]
	mov	[L_00419904], eax
	mov	eax, [L_00419E48]
	mov	ebx, [L_00419E6C]
	mov	[L_0040F3E8], eax
	mov	[L_004198FC], eax
	mov	[L_00419BF4], eax
	mov	[L_00419900], ebx
	mov	[L_00419BF8], ebx
	mov	eax, [L_00419BE0]
	mov	[L_0040F3E3], eax
	mov	eax, [L_00419C14]
	cmp	eax, 1h
	jz	L_0040195D
	mov	eax, [L_00419BE4]
	add	eax, [L_00419F14]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, [L_00419F18]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 0Dh
	push	offset L_0040F3E2
	push	dword ptr [L_00419BDC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_00401848:
	push	dword ptr 1h
	call	Sleep
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E14
	mov	eax, [L_00419FD4]
	mov	ebx, [L_00419BE4]
	add	ebx, [L_00419F18]
	cmp	eax, ebx
	jz	L_0040187E
	jmp	L_00401848
L_0040187E:
	mov	eax, [L_00419FE0]
	push	dword ptr 0h
	push	dword ptr 8h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_0041A320]
	cmp	eax, [L_004198FC]
	jz	L_004018C7
	mov	eax, [L_00419BE4]
	add	eax, [L_00419F14]
	mov	[L_00419FD4], eax
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	L_00401848
L_004018C7:
	call	L_00401316
	push	dword ptr 0h
	push	dword ptr [L_00419900]
	push	edx
	push	dword ptr [L_004198FC]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [L_004198FC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, [L_00419F18]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_00401920:
	inc	dword ptr [L_00419C0C]
	mov	dword ptr [L_0041054A], 0h
	mov	eax, [L_00419904]
	test	eax, eax
	jz	L_00408E7E
	xor	eax, eax
	mov	[L_004198F8], eax
	push	dword ptr 30h
	call	Sleep
	cmp	dword ptr [L_00419F14], 27C16h
	jz	L_00401E67
	jmp	L_00401995
L_0040195D:
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [L_00419BDC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	add	dword ptr [L_0041055E], 4h
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_00410330
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00401920
L_00401995:
	mov	dword ptr [L_0040F477], 66000h
	pusha
	inc	dword ptr [L_00419C0C]
	push	dword ptr [L_00419BFC]
	push	dword ptr [L_00419C0C]
	push	offset L_0040F583
	push	offset L_0040FAE9
	call	_wsprintfA
	dec	dword ptr [L_00419C0C]
	mov	eax, offset L_0040FAD5
	call	L_0040A108
	popa
	push	offset L_004105B0
	push	offset L_00410568
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 4h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 0h
	push	offset L_00419940
	call	CreateProcessA
	mov	eax, [L_00419BC8]
	sub	eax, 52h
	push	dword ptr 0h
	push	dword ptr 1000h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	edi, offset L_0041A31C
	mov	ecx, 0F2h
	mov	eax, [edi+ecx]
	mov	ebx, [L_00419BC8]
	sub	ebx, 52h
	lea	ebx, [ecx+ebx+4h]
	add	ebx, eax
	mov	[L_00419BE0], ebx
	dec	ecx
	add	ecx, [L_00419BC8]
	sub	ecx, 52h
	mov	[L_00419BDC], ecx
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ecx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BC8]
	sub	eax, 52h
	add	eax, 0E43h
	mov	[L_004198F4], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr [L_004105B4]
	call	ResumeThread
L_00401A8D:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E22
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00401ABE
	push	dword ptr 100h
	call	Sleep
	jmp	L_00401A8D
L_00401ABE:
	mov	ebx, [L_00419FCC]
	mov	[L_00419BE4], ebx
	add	ebx, 5327h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	esi, [L_00419BE4]
	lea	eax, [esi+24CF8h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	lea	eax, [esi+25209h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	lea	eax, [esi+252F5h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3EE
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	[L_004198F4], ebx
L_00401B5C:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E29
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00401B8D
	push	dword ptr 100h
	call	Sleep
	jmp	L_00401B5C
L_00401B8D:
	mov	ebx, [L_00419FCC]
	and	bx, 0FFFFFFF0h
	mov	[L_00419BE8], ebx
	mov	eax, [L_00419BE4]
	mov	ebx, [L_00419BE8]
	add	[L_0040F477], eax
	add	ebx, 12859h
	push	dword ptr 0h
	push	dword ptr 52h
	push	offset L_0040F475
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F400
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	add	ebx, 4Bh
	mov	[L_004198F4], ebx
L_00401BEC:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E3E
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00401C1D
	push	dword ptr 100h
	call	Sleep
	jmp	L_00401BEC
L_00401C1D:
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset L_0041B34C
	push	dword ptr [L_0040F477]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset L_0041B39C
	push	dword ptr [L_0041B37C]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	ebx, [L_00419BE8]
	add	ebx, 2B039h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_0041C3CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	edi, offset L_0041C3D0
	mov	ecx, 80h
	mov	eax, 0A5A5A5A5h
	rep	stosd
	mov	eax, 2F3F8h
	mov	[L_004198F8], eax
	mov	ebx, [L_00419BE8]
	call	L_0040152A
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_0041A33C]
	shl	eax, byte ptr 2h
	push	dword ptr 0h
	push	eax
	push	offset L_0041C3D0
	push	dword ptr [L_0041A360]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	edi, offset L_0041C3D0
	mov	ecx, 80h
	mov	eax, 0A5A5A5A5h
	rep	stosd
	mov	eax, 5B400h
	mov	[L_004198F8], eax
	mov	ebx, [L_00419BE4]
	call	L_0040152A
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_0041A33C]
	shl	eax, byte ptr 2h
	push	dword ptr 0h
	push	eax
	push	offset L_0041C3D0
	push	dword ptr [L_0041A360]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	ebx, [L_00419BE4]
	add	ebx, 65280h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_0041D5D0
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_0041D5D0
	push	dword ptr [L_0041D5D0]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	ebx, [L_0041D5DC]
	add	ebx, 20h
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset L_0041D5D0
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041B7CC
	push	dword ptr [L_0041D5D4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BBCC
	push	dword ptr [L_0041D5E4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BFCC
	push	dword ptr [L_0041D5F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F408
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BE8]
	add	eax, 3700h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_0040F3F4
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 7ED0h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_0040F3F4
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_00401E32:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E30
	mov	eax, [L_00419FD4]
	cmp	eax, [L_00419BDC]
	jz	L_0040231E
	push	dword ptr 400h
	call	Sleep
	jmp	L_00401E32
L_00401E67:
	mov	dword ptr [L_0040F4C9], 7F000h
	pusha
	inc	dword ptr [L_00419C0C]
	push	dword ptr [L_00419BFC]
	push	dword ptr [L_00419C0C]
	push	offset L_0040F583
	push	offset L_0040FAE9
	call	_wsprintfA
	dec	dword ptr [L_00419C0C]
	mov	eax, offset L_0040FAD5
	call	L_0040A108
	popa
	push	offset L_004105B0
	push	offset L_00410568
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 4h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 0h
	push	offset L_00419940
	call	CreateProcessA
	mov	eax, [L_00419BC8]
	sub	eax, 56h
	push	dword ptr 0h
	push	dword ptr 1000h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	edi, offset L_0041A31C
	mov	ecx, 0F6h
	mov	eax, [edi+ecx]
	mov	ebx, [L_00419BC8]
	sub	ebx, 56h
	lea	ebx, [ecx+ebx+4h]
	add	ebx, eax
	mov	[L_00419BE0], ebx
	dec	ecx
	add	ecx, [L_00419BC8]
	sub	ecx, 56h
	mov	[L_00419BDC], ecx
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ecx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BC8]
	sub	eax, 56h
	add	eax, 0E4Eh
	mov	[L_004198F4], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr [L_004105B4]
	call	ResumeThread
L_00401F5F:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E22
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00401F90
	push	dword ptr 100h
	call	Sleep
	jmp	L_00401F5F
L_00401F90:
	mov	ebx, [L_00419FCC]
	mov	[L_00419BE4], ebx
	add	ebx, 571Ch
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	esi, [L_00419BE4]
	lea	eax, [esi+27208h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	lea	eax, [esi+27719h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	lea	eax, [esi+27805h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3EE
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	[L_004198F4], ebx
L_0040202E:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E29
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_0040205F
	push	dword ptr 100h
	call	Sleep
	jmp	L_0040202E
L_0040205F:
	mov	ebx, [L_00419FCC]
	and	bx, 0FFFFFFF0h
	mov	[L_00419BE8], ebx
	mov	eax, [L_00419BE4]
	mov	ebx, [L_00419BE8]
	add	[L_0040F4C9], eax
	add	ebx, 12859h
	push	dword ptr 0h
	push	dword ptr 52h
	push	offset L_0040F4C7
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F400
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	add	ebx, 4Bh
	mov	[L_004198F4], ebx
L_004020BE:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E3E
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_004020EF
	push	dword ptr 100h
	call	Sleep
	jmp	L_004020BE
L_004020EF:
	push	dword ptr 0h
	push	dword ptr 80h
	push	offset L_0041B31C
	push	dword ptr [L_0040F4C9]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset L_0041B39C
	push	dword ptr [L_0041B37C]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	ebx, [L_00419BE8]
	add	ebx, 2B039h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_0041C3CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	edi, offset L_0041C3D0
	mov	ecx, 80h
	mov	eax, 0A5A5A5A5h
	rep	stosd
	mov	eax, 2F3F8h
	mov	[L_004198F8], eax
	mov	ebx, [L_00419BE8]
	call	L_0040152A
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_0041A33C]
	shl	eax, byte ptr 2h
	push	dword ptr 0h
	push	eax
	push	offset L_0041C3D0
	push	dword ptr [L_0041A360]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	edi, offset L_0041C3D0
	mov	ecx, 80h
	mov	eax, 0A5A5A5A5h
	rep	stosd
	mov	eax, 72720h
	mov	[L_004198F8], eax
	mov	ebx, [L_00419BE4]
	call	L_0040152A
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_0041A33C]
	shl	eax, byte ptr 2h
	push	dword ptr 0h
	push	eax
	push	offset L_0041C3D0
	push	dword ptr [L_0041A360]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	ebx, [L_00419BE4]
	add	ebx, 7D42Ch
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_0041D5D0
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_0041D5D0
	push	dword ptr [L_0041D5D0]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	ebx, [L_0041D5DC]
	add	ebx, 20h
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset L_0041D5D0
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041B7CC
	push	dword ptr [L_0041D5D4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BBCC
	push	dword ptr [L_0041D5E4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BFCC
	push	dword ptr [L_0041D5F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	ebx, [L_00419BC8]
	sub	ebx, 56h
	add	ebx, 0A7h
	push	dword ptr 0h
	push	dword ptr 1h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_004022ED:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E30
	mov	eax, [L_00419FD4]
	cmp	eax, [L_00419BDC]
	jz	L_0040231E
	push	dword ptr 400h
	call	Sleep
	jmp	L_004022ED
L_0040231E:
	mov	dword ptr [L_00419C10], 0h
	mov	eax, [L_00419BF0]
L_0040232D:
	add	eax, [L_00419BC4]
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	call	L_004014B0
	mov	eax, [L_0041A324]
	mov	ebx, [L_00419C10]
	inc	ebx
	mov	[L_00419C10], ebx
	cmp	ebx, [L_00419C0C]
	jg	L_00402371
	mov	[L_004198F8], eax
	jmp	L_0040232D
L_00402371:
	mov	eax, [L_0041A324]
	mov	[L_00419904], eax
	mov	eax, [L_0041A350]
	mov	ebx, [L_0041A374]
	mov	[L_0040F3E8], eax
	mov	[L_004198FC], eax
	mov	[L_00419900], ebx
	mov	eax, [L_00419BE0]
	mov	[L_0040F3E3], eax
	mov	eax, [L_0041055E]
	mov	eax, [eax]
	cmp	eax, [L_00419C10]
	jz	L_00402525
	mov	eax, [L_00419BE4]
	add	eax, [L_00419F14]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, [L_00419F18]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 0Dh
	push	offset L_0040F3E2
	push	dword ptr [L_00419BDC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_0040240D:
	push	dword ptr 1h
	call	Sleep
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E14
	mov	eax, [L_00419FD4]
	mov	ebx, [L_00419BE4]
	add	ebx, [L_00419F18]
	cmp	eax, ebx
	jz	L_00402443
	jmp	L_0040240D
L_00402443:
	mov	eax, [L_00419FE0]
	push	dword ptr 0h
	push	dword ptr 8h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_0041A320]
	cmp	eax, [L_004198FC]
	jz	L_0040248C
	mov	eax, [L_00419BE4]
	add	eax, [L_00419F14]
	mov	[L_00419FD4], eax
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	L_0040240D
L_0040248C:
	call	L_00401316
	push	dword ptr 0h
	push	dword ptr [L_00419900]
	push	edx
	push	dword ptr [L_004198FC]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [L_004198FC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, [L_00419F18]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_004024E5:
	inc	dword ptr [L_00419C0C]
	mov	dword ptr [L_0041054A], 0h
	mov	eax, [L_00419904]
	test	eax, eax
	jz	L_00408E7E
	xor	eax, eax
	mov	[L_004198F8], eax
	push	dword ptr 30h
	call	Sleep
	cmp	dword ptr [L_00419F14], 27C16h
	jz	L_00401E67
	jmp	L_00401995
L_00402525:
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [L_00419BDC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	add	dword ptr [L_0041055E], 4h
	call	L_00401316
	cmp	dword ptr [edx], 774D3845h
	jnz	L_00402563
	mov	esi, offset L_0040B000
	mov	edi, edx
	mov	ecx, 290h
	rep	movsb
	jmp	L_004024E5
L_00402563:
	cmp	dword ptr [edx], 9A501349h
	jnz	L_0040257E
	mov	esi, offset L_0040B290
	mov	edi, edx
	mov	ecx, 0F10h
	rep	movsb
	jmp	L_004024E5
L_0040257E:
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_00410330
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_004024E5
L_00402598:
	mov	dword ptr [L_0040FAE9], 202E2E2Eh
	mov	eax, offset L_0040FAD5
	call	L_0040A108
	mov	eax, [L_00419BE4]
	add	eax, [L_00419F14]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BD0]
	mov	word ptr [eax-4h], 0h
L_004025D7:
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
	mov	eax, [L_0041A350]
	mov	ebx, [L_0041A374]
	mov	[L_0040F3E8], eax
	mov	[L_004198FC], eax
	mov	[L_00419900], ebx
	mov	eax, [L_00419BE0]
	mov	[L_0040F3E3], eax
	mov	eax, [L_00419BE4]
	add	eax, [L_00419F18]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 0Dh
	push	offset L_0040F3E2
	push	dword ptr [L_00419BDC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_00402677:
	push	dword ptr 1h
	call	Sleep
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E14
	mov	eax, [L_00419FD4]
	mov	ebx, [L_00419BE4]
	add	ebx, [L_00419F18]
	cmp	eax, ebx
	jz	L_004026AD
	jmp	L_00402677
L_004026AD:
	mov	eax, [L_00419FE0]
	push	dword ptr 0h
	push	dword ptr 8h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_0041A320]
	cmp	eax, [L_004198FC]
	jz	L_004026F6
	mov	eax, [L_00419BE4]
	add	eax, [L_00419F14]
	mov	[L_00419FD4], eax
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	L_00402677
L_004026F6:
	call	L_00401316
	push	dword ptr 0h
	push	dword ptr [L_00419900]
	push	edx
	push	dword ptr [L_004198FC]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419904]
	test	eax, eax
	jz	L_00402761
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
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	L_004025D7
L_00402761:
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [L_004198FC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, [L_00419F18]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	dword ptr [L_0041054A], 0h
	cmp	dword ptr [L_00419F14], 27C16h
	jz	L_00408E7E
	jmp	L_00408E7E
L_004027BA:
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
	mov	ecx, 268h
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
	add	eax, 0EFBh
	mov	[L_004198F4], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr [L_004105B4]
	call	ResumeThread
L_00402862:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E22
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00402893
	push	dword ptr 100h
	call	Sleep
	jmp	L_00402862
L_00402893:
	mov	ebx, [L_00419FCC]
	mov	[L_00419BE4], ebx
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
L_004028CB:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E56
	mov	eax, [L_00419FD4]
	cmp	eax, [L_00419BDC]
	jz	L_004028FC
	push	dword ptr 400h
	call	Sleep
	jmp	L_004028CB
L_004028FC:
	mov	eax, [L_00419BE4]
	add	eax, 2B290h
	jmp	L_00403D49
L_0040290B:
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
L_004029C4:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E22
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_004029F5
	push	dword ptr 100h
	call	Sleep
	jmp	L_004029C4
L_004029F5:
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
L_00402A3C:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E29
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00402A6D
	push	dword ptr 100h
	call	Sleep
	jmp	L_00402A3C
L_00402A6D:
	mov	ebx, [L_00419FCC]
	mov	[L_00419BE8], ebx
	pusha
	mov	eax, offset L_0040FA50
	call	L_0040A108
	popa
	mov	eax, ebx
	add	eax, 2D680h
	mov	[L_0040F411], eax
	add	ebx, 0E80Dh
	push	dword ptr 0h
	push	dword ptr 0Ch
	push	offset L_0040F410
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3FE
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	add	ebx, 0Ah
	mov	[L_004198F4], ebx
L_00402ACF:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E3E
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00402B00
	push	dword ptr 100h
	call	Sleep
	jmp	L_00402ACF
L_00402B00:
	mov	[L_00419FCC], eax
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	mov	ebx, [L_00419BE8]
	add	ebx, 2D660h
	push	dword ptr 0h
	push	dword ptr 100h
	push	offset L_004105C0
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	call	L_004010FD
	mov	ebx, [L_00419BE4]
	add	ebx, 500F0h
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_004105C0
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F402
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	pusha
	mov	eax, offset L_0040FA61
	call	L_0040A108
	popa
L_00402B85:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E30
	mov	eax, [L_00419FD4]
	cmp	eax, [L_00419BDC]
	jz	L_00402BB6
	push	dword ptr 400h
	call	Sleep
	jmp	L_00402B85
L_00402BB6:
	call	L_0040103B
	pusha
	mov	eax, offset L_0040FAB1
	call	L_0040A108
	popa
	pusha
	mov	eax, [L_00419BC0]
	mov	edx, ecx
L_00402BCF:
	mov	ebx, [eax+0Ch]
	mov	ecx, [eax+10h]
	add	ecx, ebx
	cmp	edx, ecx
	jna	L_00402BE0
	add	eax, 28h
	jmp	L_00402BCF
L_00402BE0:
	cmp	edx, ebx
	jnc	L_00402BE9
	add	eax, 28h
	jmp	L_00402BCF
L_00402BE9:
	cmp	[eax+34h], edx
	jnz	L_00402BF3
	add	eax, 28h
	jmp	L_00402BCF
L_00402BF3:
	mov	edi, [eax+14h]
	sub	edi, ebx
	xchg	edi, ebx
	add	ebx, [L_00419BB4]
	mov	edi, ebx
	add	edi, edx
L_00402C04:
	mov	esi, [edi+0Ch]
	add	esi, ebx
	cmp	dword ptr [esi], 4E52454Bh
	jz	L_00402C2E
	cmp	dword ptr [esi], 52455355h
	jz	L_00402C2E
	cmp	dword ptr [esi], 6E72656Bh
	jz	L_00402C2E
	cmp	dword ptr [esi], 72657375h
	jz	L_00402C2E
	add	edi, 14h
	jmp	L_00402C04
L_00402C2E:
	mov	eax, [edi+10h]
	add	eax, [L_00419BC4]
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_0041A31C]
	pusha
	push	dword ptr 0h
	push	dword ptr 20h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	popa
	add	eax, 12h
	mov	ebx, [L_0041A32A]
	add	eax, ebx
	sub	eax, 195F0h
	mov	[L_00419BE4], eax
	popa
	mov	eax, [L_00419BE4]
	add	eax, 500F0h
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_004109C0
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 1AA7Eh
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
	call	L_00401358
	mov	esi, ebx
	mov	edi, offset L_00411010
	mov	ecx, 20h
	rep	movsb
	mov	eax, [L_00419BE4]
	add	eax, 4A2A0h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_00411050
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 4AC78h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_004198F8
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	cmp	dword ptr [L_004198F8], 0h
	jz	L_00408B67
	pusha
	mov	eax, offset L_0040FAD5
	call	L_0040A108
	popa
	mov	eax, [L_00419BE4]
	add	eax, 2A059h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BD0]
	mov	word ptr [eax-4h], 0h
L_00402D7C:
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
	pusha
	push	dword ptr 0h
	push	dword ptr 14h
	push	offset L_0041A51C
	push	dword ptr [L_004198FC]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	popa
	cmp	byte ptr [L_0041A51C], 0E9h
	jz	L_00402E33
	cmp	byte ptr [L_0041A51C], 68h
	jnz	L_00402E24
	cmp	byte ptr [L_0041A521], 0C3h
	jz	L_00402E33
L_00402E24:
	cmp	word ptr [L_0041A524], 0C324h
	jnz	L_00402FA6
L_00402E33:
	mov	eax, [L_00419BE4]
	add	eax, 2A050h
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
L_00402E6C:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E14
	mov	eax, [L_00419FD4]
	mov	ebx, [L_00419BE4]
	add	ebx, 2A050h
	cmp	eax, ebx
	jz	L_00402EA5
	push	dword ptr 100h
	call	Sleep
	jmp	L_00402E6C
L_00402EA5:
	mov	eax, [L_00419FE0]
	push	dword ptr 0h
	push	dword ptr 190h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_0041A320]
	cmp	eax, [L_004198FC]
	jz	L_00402EF3
	mov	eax, [L_00419BE4]
	add	eax, 2A059h
	mov	[L_00419FD4], eax
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	L_00402E6C
L_00402EF3:
	call	L_00401316
	push	dword ptr 0h
	push	dword ptr [L_00419900]
	push	edx
	push	dword ptr [L_004198FC]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419904]
	test	eax, eax
	jz	L_00402F5E
	mov	[L_004198F8], eax
	mov	eax, [L_00419BDC]
	mov	[L_00419FD4], eax
	mov	eax, [L_0041990C]
	mov	[L_00419FE0], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	L_00402D7C
L_00402F5E:
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [L_004198FC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 2A050h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	dword ptr [L_0041054A], 0h
	jmp	L_00408B67
L_00402FA6:
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	dword ptr [L_00419BDC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BDC]
	mov	[L_00419FD4], eax
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_00410330
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	eax, [L_00419904]
	mov	[L_004198F8], eax
	test	eax, eax
	jz	L_00402F5E
	jmp	L_00402D7C
L_00403006:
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
	add	edi, 27Ch
	mov	eax, [edi]
	mov	ebx, [L_004198E8]
	add	ebx, [L_00419BC4]
	add	ebx, 27Ch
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
	add	edi, 273h
	mov	eax, [L_0040F40A]
	mov	[edi], eax
	mov	ax, word ptr [L_0040F40E]
	mov	word ptr [edi+4h], ax
	mov	edi, [L_00419BB4]
	add	edi, [L_004198EC]
	add	edi, 0F4Bh
	mov	ecx, 0Bh
	mov	esi, offset L_0040310F
	rep	movsb
	jmp	L_0040311A
L_0040310F:
	call	L_00403114
L_00403114:
	push	offset L_00403185
	ret
