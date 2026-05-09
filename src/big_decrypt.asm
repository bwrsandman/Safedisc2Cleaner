; L_start
INCLUDE entry.asm
; L_0040103B L_00401150 L_00401316 L_00401358 L_0040141C L_00401491 L_004014B0 L_004014C8 L_0040152A L_00401598
INCLUDE pe_scan.asm
; L_0040164B L_00402598
INCLUDE inject_phase1.asm
; L_00403D49
INCLUDE file_write.asm

L_00403ED1:
	pusha
	mov	[L_00419BE4], eax
	popa
	add	dword ptr [esp], 2h
	mov	eax, [esp]
	mov	dword ptr [eax], 558B0D75h
	mov	dword ptr [eax+4h], 458B520Ch
	mov	eax, [L_00419BE4]
	mov	[ebp-8h], eax
	cmp	dword ptr [ebp-8h], 0h
	ret
L_00403EF9:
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
	mov	esi, [L_00419BD0]
	mov	[esi+34h], eax
	mov	[L_00419BC4], eax
	mov	esi, [L_00419BC0]
	mov	edi, [L_00419BB4]
	mov	ebx, [L_00419BBC]
	dec	ebx
L_00403F80:
	cmp	dword ptr [esi], 6164722Eh
	jz	L_00403FA9
	cmp	dword ptr [esi], 6164692Eh
	jz	L_00403FA9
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
L_00403FA9:
	add	esi, 28h
	dec	ebx
	jnz	L_00403F80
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
	mov	esi, [L_00419BE4]
	add	esi, 28F70h
	mov	ecx, 10h
	push	edi
	mov	edi, offset L_004109C0
	rep	movsb
	pop	edi
	mov	esi, [L_00419BE4]
	add	esi, 1000h
	mov	ecx, 2D000h
	push	edi
	rep	movsb
	pop	edi
	lea	edx, [edi+2D000h]
	mov	esi, edi
	mov	ebx, edi
	call	L_00401358
	mov	esi, ebx
	mov	edi, offset L_00411010
	mov	ecx, 20h
	rep	movsb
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
	jmp	L_00408A62
L_004040A4:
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
	mov	ebx, eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_00419BB0
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	cmp	word ptr [L_00419BB0], 4589h
	jz	L_00404145
	add	ebx, 15Fh
L_00404145:
	mov	[L_004198F4], ebx
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr [L_004105B4]
	call	ResumeThread
L_0040416B:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E22
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_0040419C
	push	dword ptr 100h
	call	Sleep
	jmp	L_0040416B
L_0040419C:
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
L_004041F6:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E56
	mov	eax, [L_00419FD4]
	cmp	eax, [L_00419BDC]
	jz	L_00404227
	push	dword ptr 400h
	call	Sleep
	jmp	L_004041F6
L_00404227:
	mov	eax, [L_00419BE4]
	add	eax, 28F48h
	jmp	L_00403D49
L_00404236:
	mov	byte ptr [L_0041023B], 0Ah
	mov	dword ptr [L_0040FAE9], 202E2E2Eh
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
L_004042E5:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E22
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00404316
	push	dword ptr 100h
	call	Sleep
	jmp	L_004042E5
L_00404316:
	mov	ebx, [L_00419FCC]
	mov	[L_00419BE4], ebx
	add	ebx, 4E57h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_00419BB0
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	cmp	word ptr [L_00419BB0], 0C483h
	jz	L_0040434B
	add	ebx, 50h
L_0040434B:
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
L_00404380:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E29
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_004043B1
	push	dword ptr 100h
	call	Sleep
	jmp	L_00404380
L_004043B1:
	mov	ebx, [L_00419FCC]
	and	bx, 0FFFFFFF0h
	mov	[L_00419BE8], ebx
	pusha
	mov	eax, offset L_0040FA50
	call	L_0040A108
	popa
	mov	eax, [L_00419BE8]
	mov	ebx, eax
	add	[L_0040F467], eax
	add	ebx, 0E7E0h
	push	dword ptr 0h
	push	dword ptr 0Fh
	push	offset L_0040F466
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F400
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	add	ebx, 0Dh
	mov	[L_004198F4], ebx
L_00404418:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E3E
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00404449
	push	dword ptr 100h
	call	Sleep
	jmp	L_00404418
L_00404449:
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset L_0041B34C
	push	dword ptr [L_0040F467]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	ebx, [L_00419BE8]
	add	ebx, 26039h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_0041C3CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	ebx, [L_0041C3CC]
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041B7CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BBCC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BFCC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	edi, offset L_0041B7CC
	mov	eax, 59416F75h
	mov	ecx, 1FFh
L_004044ED:
	xor	[edi+ecx*4], eax
	dec	ecx
	jns	L_004044ED
	mov	esi, offset L_0041B34C
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
L_00404500:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	L_00404500
	mov	edi, offset L_0041BBCC
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
L_00404519:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	L_00404519
	mov	edi, offset L_0041B7CC
	mov	ecx, 7F0h
L_0040452F:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	L_0040452F
	add	esi, 10h
	mov	ecx, 7F0h
L_00404556:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	L_00404556
	mov	edi, offset L_0041C3D0
	mov	ecx, 40h
	mov	eax, 0A5A5A5A5h
	rep	stosd
	mov	eax, 2E900h
	add	eax, [L_00419BE8]
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_004198F8
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	ebx, [L_00419BE8]
	call	L_004014C8
	push	dword ptr 0h
	push	dword ptr 50h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 100h
	push	offset L_0041C3D0
	push	dword ptr [L_0041A360]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	ebx, [L_00419BE4]
	add	ebx, 63200h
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
	push	dword ptr [L_0041D5DC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BBCC
	push	dword ptr [L_0041D5EC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BFCC
	push	dword ptr [L_0041D5FC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BE4]
	add	[L_0040F455], eax
	add	eax, 2BE86h
	push	dword ptr 0h
	push	dword ptr 13h
	push	offset L_0040F453
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F406
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	pusha
	mov	eax, offset L_0040FA61
	call	L_0040A108
	popa
L_004046DE:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E30
	mov	eax, [L_00419FD4]
	cmp	eax, [L_00419BDC]
	jz	L_0040470F
	push	dword ptr 400h
	call	Sleep
	jmp	L_004046DE
L_0040470F:
	call	L_0040103B
	pusha
	mov	eax, offset L_0040FAB1
	call	L_0040A108
	popa
	mov	eax, [L_00419BE4]
	add	eax, 64FF0h
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_004109C0
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 4397Eh
	push	dword ptr 0h
	push	dword ptr 22Ah
	push	offset L_00410DD0
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 1000h
	push	dword ptr 0h
	push	dword ptr 60000h
	push	ebx
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	lea	edx, [ebx+60000h]
	mov	esi, ebx
	call	L_0040141C
	mov	esi, ebx
	mov	edi, offset L_00411010
	mov	ecx, 40h
	rep	movsb
	mov	eax, [L_00419BE4]
	add	eax, 58458h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_00411050
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 63194h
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
	add	eax, 63190h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_00411850
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 56D18h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_004198F8
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	cmp	dword ptr [L_004198F8], 0h
	jz	L_00408D41
	pusha
	mov	eax, offset L_0040FAD5
	call	L_0040A108
	popa
	mov	eax, [L_00419BE4]
	add	eax, 24029h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BD0]
	mov	word ptr [eax-4h], 0h
L_00404879:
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
	mov	[L_0040F3E8], eax
	mov	[L_004198FC], eax
	mov	[L_00419900], ebx
	lea	eax, [eax+ebx+10h]
	mov	[L_0040F3E3], eax
	mov	eax, [L_00419BE4]
	add	eax, 24020h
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
L_0040491D:
	push	dword ptr 1h
	call	Sleep
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E14
	mov	eax, [L_00419FD4]
	mov	ebx, [L_00419BE4]
	add	ebx, 24020h
	cmp	eax, ebx
	jz	L_00404953
	jmp	L_0040491D
L_00404953:
	mov	eax, [L_00419FE0]
	push	dword ptr 0h
	push	dword ptr 8h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_0041A320]
	cmp	eax, [L_004198FC]
	jz	L_0040499B
	mov	eax, [L_00419BE4]
	add	eax, 24029h
	mov	[L_00419FD4], eax
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	SetThreadContext
	jmp	L_0040491D
L_0040499B:
	call	L_00401316
	push	dword ptr 0h
	push	dword ptr [L_00419900]
	push	edx
	push	dword ptr [L_004198FC]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419904]
	test	eax, eax
	jz	L_00404A06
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
	jmp	L_00404879
L_00404A06:
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [L_004198FC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 24020h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CF
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	dword ptr [L_0041054A], 0h
	jmp	L_00408D41
L_00404A4E:
	mov	byte ptr [L_0041023B], 0Ah
	call	L_start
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
L_00404AF3:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E22
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00404B24
	push	dword ptr 100h
	call	Sleep
	jmp	L_00404AF3
L_00404B24:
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
L_00404BC2:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E29
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00404BF3
	push	dword ptr 100h
	call	Sleep
	jmp	L_00404BC2
L_00404BF3:
	mov	ebx, [L_00419FCC]
	and	bx, 0FFFFFFF0h
	mov	[L_00419BE8], ebx
	pusha
	mov	eax, offset L_0040FA50
	call	L_0040A108
	popa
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
L_00404C5E:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E3E
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00404C8F
	push	dword ptr 100h
	call	Sleep
	jmp	L_00404C5E
L_00404C8F:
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
	mov	ebx, [L_0041C3CC]
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041B7CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BBCC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BFCC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	edi, offset L_0041B7CC
	mov	eax, 9CFE94E0h
	xor	eax, 0D78A3FE9h
	xor	eax, 0A167D52Eh
	xor	eax, 0AB3E1BFCh
	xor	eax, 3D42A236h
	mov	ecx, 1FFh
L_00404D61:
	xor	[edi+ecx*4], eax
	dec	ecx
	jns	L_00404D61
	mov	eax, [L_0041B380]
	xor	eax, [L_0041B384]
	xor	eax, [L_0041B388]
	xor	eax, [L_0041B38C]
	mov	ecx, 1FFh
L_00404D83:
	xor	[edi+ecx*4], eax
	dec	ecx
	jns	L_00404D83
	mov	esi, offset L_0041B34C
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
L_00404D96:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	L_00404D96
	mov	edi, offset L_0041BBCC
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
L_00404DAF:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	L_00404DAF
	mov	edi, offset L_0041B7CC
	mov	ecx, 7F0h
L_00404DC5:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	L_00404DC5
	add	esi, 10h
	mov	ecx, 7F0h
L_00404DEC:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	L_00404DEC
	mov	esi, offset L_0041B39C
	mov	ecx, 7F8h
	lodsd
	xchg	eax, ebx
	lodsd
L_00404E18:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	L_00404E18
	mov	ecx, 7F8h
	lodsd
	xchg	eax, ebx
	lodsd
L_00404E2C:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	L_00404E2C
	mov	ecx, 7F0h
L_00404E3D:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	L_00404E3D
	add	esi, 10h
	mov	ecx, 7F0h
L_00404E64:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	L_00404E64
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
	pusha
	mov	eax, offset L_0040FA61
	call	L_0040A108
	popa
	mov	ebx, [L_00419BE4]
	add	ebx, 1FC5h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F408
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_00405070:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E37
	mov	eax, [L_00419FD4]
	cmp	eax, ebx
	jz	L_0040509A
	push	dword ptr 1h
	call	Sleep
	jmp	L_00405070
L_0040509A:
	mov	eax, [L_00419FCC]
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_004109C0
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3FC
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_004050C9:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E30
	mov	eax, [L_00419FD4]
	cmp	eax, [L_00419BDC]
	jz	L_004050FA
	push	dword ptr 400h
	call	Sleep
	jmp	L_004050C9
L_004050FA:
	call	L_0040103B
	pusha
	mov	eax, offset L_0040FAB1
	call	L_0040A108
	popa
	mov	eax, [L_00419BE4]
	add	eax, 4493Eh
	push	dword ptr 0h
	push	dword ptr 22Ah
	push	offset L_00410DD0
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 5AF34h
	push	dword ptr 0h
	push	dword ptr 100h
	push	offset L_0041B3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	call	L_00401491
	mov	esi, ebx
	mov	edi, offset L_00411010
	mov	ecx, 40h
	rep	movsb
	mov	eax, [L_00419BE4]
	add	eax, 5A4C8h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_00411050
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 65214h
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
	add	eax, 65210h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_00411850
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 58D18h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_004198F8
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	cmp	dword ptr [L_004198F8], 0h
	jz	L_00408E7E
	mov	dword ptr [L_00419F14], 25706h
	mov	dword ptr [L_00419F18], 256FDh
	mov	eax, [L_00425944]
	cmp	eax, 1h
	jz	L_00402598
	jmp	L_0040164B
L_00405232:
	mov	byte ptr [L_0041023B], 0Ah
	call	L_start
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
L_004052D7:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E22
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00405308
	push	dword ptr 100h
	call	Sleep
	jmp	L_004052D7
L_00405308:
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
L_004053A6:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E29
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_004053D7
	push	dword ptr 100h
	call	Sleep
	jmp	L_004053A6
L_004053D7:
	mov	ebx, [L_00419FCC]
	and	bx, 0FFFFFFF0h
	mov	[L_00419BE8], ebx
	pusha
	mov	eax, offset L_0040FA50
	call	L_0040A108
	popa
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
L_00405442:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E3E
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00405473
	push	dword ptr 100h
	call	Sleep
	jmp	L_00405442
L_00405473:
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
	mov	ebx, [L_0041C3CC]
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041B7CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BBCC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BFCC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	call	L_00401150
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
	pusha
	mov	eax, offset L_0040FA61
	call	L_0040A108
	popa
	mov	ebx, [L_00419BE4]
	add	ebx, 22A5h
	push	dword ptr 0h
	push	dword ptr 2h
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
L_004056D9:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E37
	mov	eax, [L_00419FD4]
	cmp	eax, ebx
	jz	L_00405703
	push	dword ptr 1h
	call	Sleep
	jmp	L_004056D9
L_00405703:
	mov	eax, [L_00419FCC]
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_004109C0
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	ebx, [L_00419BC8]
	sub	ebx, 56h
	add	ebx, 0A7h
	push	dword ptr 0h
	push	dword ptr 1h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	ebx, [L_00419BE4]
	add	ebx, 22A5h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3FC
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_00405762:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E30
	mov	eax, [L_00419FD4]
	cmp	eax, [L_00419BDC]
	jz	L_00405793
	push	dword ptr 400h
	call	Sleep
	jmp	L_00405762
L_00405793:
	call	L_0040103B
	pusha
	mov	eax, offset L_0040FAB1
	call	L_0040A108
	popa
	mov	eax, [L_00419BE4]
	add	eax, 58A5Eh
	push	dword ptr 0h
	push	dword ptr 22Ah
	push	offset L_00410DD0
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 72254h
	push	dword ptr 0h
	push	dword ptr 100h
	push	offset L_0041B3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	call	L_00401491
	mov	esi, ebx
	mov	edi, offset L_00411010
	mov	ecx, 40h
	rep	movsb
	mov	eax, [L_00419BE4]
	add	eax, 71570h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_00411050
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 7D3BCh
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
	add	eax, 7D3B8h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_00411850
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 6FDC0h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_004198F8
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	cmp	dword ptr [L_004198F8], 0h
	jz	L_00408E7E
	mov	dword ptr [L_00419F14], 27C16h
	mov	dword ptr [L_00419F18], 27C0Dh
	mov	eax, [L_00425944]
	cmp	eax, 1h
	jz	L_00402598
	jmp	L_0040164B
L_004058CB:
	mov	byte ptr [L_0041023B], 0Ah
	call	L_start
	mov	eax, [L_00419BC8]
	sub	eax, 56h
	push	dword ptr 0h
	push	dword ptr 1000h
	push	offset L_0041A31C
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	edi, offset L_0041A31C
	mov	ecx, 105h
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
	add	eax, 0FB0h
	mov	[L_004198F4], eax
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	push	dword ptr [L_004105B4]
	call	ResumeThread
L_00405970:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E22
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_004059A1
	push	dword ptr 100h
	call	Sleep
	jmp	L_00405970
L_004059A1:
	mov	ebx, [L_00419FCC]
	mov	[L_00419BE4], ebx
	add	ebx, 5FC5h
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	esi, [L_00419BE4]
	lea	eax, [esi+5C648h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	lea	eax, [esi+5CBC9h]
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	eax
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	lea	eax, [esi+5CCC7h]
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
L_00405A3F:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E29
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00405A70
	push	dword ptr 100h
	call	Sleep
	jmp	L_00405A3F
L_00405A70:
	mov	ebx, [L_00419BE4]
	add	ebx, 0C3804h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_00419BE8
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 0B2928h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_00419BA4
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BA4]
	test	eax, eax
	jz	L_00405AC5
	mov	dword ptr [L_00419BAC], 1h
	jmp	L_00405AF7
L_00405AC5:
	mov	eax, [L_00419BE4]
	add	eax, 0B6838h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_00419BA8
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BA8]
	test	eax, eax
	jz	L_00405AF7
	mov	dword ptr [L_00419BAC], 1h
L_00405AF7:
	cmp	dword ptr [L_00419BAC], 0h
	jnz	L_00405B0C
	pusha
	mov	eax, offset L_0040FA50
	call	L_0040A108
	popa
L_00405B0C:
	mov	eax, [L_00419BE4]
	mov	ebx, [L_00419BE8]
	add	[L_0040F51B], eax
	add	ebx, 13805h
	push	dword ptr 0h
	push	dword ptr 52h
	push	offset L_0040F519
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
L_00405B5B:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E3E
	mov	eax, [L_00419FD4]
	cmp	eax, [L_004198F4]
	jz	L_00405B8C
	push	dword ptr 100h
	call	Sleep
	jmp	L_00405B5B
L_00405B8C:
	push	dword ptr 0h
	push	dword ptr 80h
	push	offset L_0041B31C
	push	dword ptr [L_0040F51B]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	push	dword ptr 0h
	push	dword ptr 30h
	push	offset L_0041B39C
	push	dword ptr [L_0041B37C]
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	ebx, [L_00419BE8]
	add	ebx, 2BE19h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_0041C3CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	ebx, [L_0041C3CC]
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041B7CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BBCC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	add	ebx, 555h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_0041BFCC
	push	ebx
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_0041B31C]
	test	eax, eax
	jz	L_00405C4E
	call	L_00401150
	jmp	L_00405CB9
L_00405C4E:
	mov	eax, [L_00419BCC]
	mov	ecx, [L_0041B39C]
	mov	ebx, offset L_0040DFA0
L_00405C5E:
	cmp	eax, [ebx]
	jnz	L_00405C67
	cmp	ecx, [ebx+4h]
	jz	L_00405C78
L_00405C67:
	add	ebx, 408h
	cmp	dword ptr [ebx], 0h
	jz	L_00405E3A
	jmp	L_00405C5E
L_00405C78:
	add	ebx, 8h
	mov	esi, offset L_0041BFCC
	mov	edi, offset L_0041B7CC
	mov	ecx, 400h
	rep	movsb
	mov	esi, ebx
	mov	edi, offset L_0041BBCC
	mov	ecx, 400h
	rep	movsb
	mov	esi, offset L_0041BFCC
	mov	edi, offset L_0040D390
	mov	ecx, 400h
	rep	movsb
	mov	esi, ebx
	mov	edi, offset L_0040D790
	mov	ecx, 400h
	rep	movsb
L_00405CB9:
	mov	edi, offset L_0041C3D0
	mov	ecx, 80h
	mov	eax, 0A5A5A5A5h
	rep	stosd
	mov	eax, 303F8h
	add	eax, [L_00419BE8]
	mov	[L_004198F8], eax
	mov	ebx, [L_00419BE8]
	call	L_00401598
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
	mov	eax, 0B9788h
	add	eax, [L_00419BE4]
	mov	[L_004198F8], eax
	mov	ebx, [L_00419BE4]
	call	L_00401598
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
	add	ebx, 0C47B0h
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
	cmp	dword ptr [L_00419BAC], 0h
	jz	L_00405FDC
L_00405E3A:
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3F0
	push	dword ptr [L_004198F4]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_00405E54:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E60
	mov	eax, [L_00419FD4]
	cmp	eax, [L_00419BDC]
	jz	L_00405E85
	push	dword ptr 400h
	call	Sleep
	jmp	L_00405E54
L_00405E85:
	push	dword ptr 0h
	push	offset L_00406224
	push	dword ptr 0h
	push	offset L_0040F59B
	push	dword ptr [L_00425924]
	call	DialogBoxParamA
L_00405E9E:
	push	dword ptr 0h
	push	dword ptr [L_0042594C]
	call	EndDialog
	pusha
	mov	eax, offset L_0040FC01
	call	L_0040A108
	popa
	cmp	byte ptr [L_00419B40], 0h
	jz	L_00405EDA
	mov	dword ptr [L_0040C706], 40228868h
	mov	word ptr [L_0040C70A], 6A00h
	mov	byte ptr [L_0040DDDE], 67h
L_00405EDA:
	mov	edi, offset L_00419A40
	mov	al, 5Ch
L_00405EE1:
	cmp	byte ptr [edi-1h], al
	jz	L_00405EE9
	dec	edi
	jmp	L_00405EE1
L_00405EE9:
	mov	ecx, offset L_00419A40
	sub	ecx, edi
	mov	esi, edi
	mov	edi, offset L_00419A40
	rep	movsb
	mov	esi, offset L_00419A40
	mov	edi, offset L_0040D128
	mov	ecx, 100h
	rep	movsb
	mov	edi, offset L_00419A40
	mov	al, 2Eh
L_00405F11:
	cmp	byte ptr [edi], al
	jz	L_00405F18
	inc	edi
	jmp	L_00405F11
L_00405F18:
	mov	esi, offset L_0040F762
	mov	ecx, 11h
	rep	movsb
	cmp	byte ptr [L_00419B40], 0h
	jz	L_00405F67
	mov	byte ptr [L_0040D228], 22h
	mov	esi, offset L_0040D128
	mov	edi, offset L_0040D229
	mov	ecx, 100h
	rep	movsb
	mov	edi, offset L_0040D228
	xor	al, al
L_00405F4C:
	cmp	byte ptr [edi], al
	jz	L_00405F53
	inc	edi
	jmp	L_00405F4C
L_00405F53:
	mov	word ptr [edi], 2022h
	add	edi, 2h
	mov	esi, offset L_00419B40
	mov	ecx, 64h
	rep	movsb
L_00405F67:
	push	dword ptr 0h
	push	dword ptr 80h
	push	dword ptr 2h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 40000000h
	push	offset L_00419A40
	call	CreateFileA
	push	eax
	push	dword ptr 0h
	push	offset L_00419BD8
	push	dword ptr 1E00h
	push	offset L_0040C1A0
	push	eax
	call	WriteFile
	call	CloseHandle
	mov	dword ptr [L_0040C706], 8868006Ah
	mov	word ptr [L_0040C70A], 4021h
	mov	byte ptr [L_0040DDDE], 69h
	mov	eax, offset L_0040FBB8
	call	L_0040A108
	push	dword ptr 0h
	push	offset L_0040F66C
	push	offset L_0040F712
	push	dword ptr 0h
	call	MessageBoxA
	jmp	L_00409C61
L_00405FDC:
	pusha
	mov	eax, offset L_0040FA61
	call	L_0040A108
	popa
	mov	ebx, [L_00419BE4]
	add	ebx, 2B6Fh
	push	dword ptr 0h
	push	dword ptr 2h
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
L_00406023:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E37
	mov	eax, [L_00419FD4]
	cmp	eax, ebx
	jz	L_0040604D
	push	dword ptr 1h
	call	Sleep
	jmp	L_00406023
L_0040604D:
	mov	eax, [L_00419FCC]
	push	dword ptr 0h
	push	dword ptr 10h
	push	offset L_004109C0
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	ebx, [L_00419BC8]
	add	ebx, 53h
	push	dword ptr 0h
	push	dword ptr 1h
	push	offset L_0040F3CC
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
	mov	ebx, [L_00419BE4]
	add	ebx, 2B6Fh
	push	dword ptr 0h
	push	dword ptr 2h
	push	offset L_0040F3FC
	push	ebx
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_004060A6:
	push	offset L_00419F1C
	push	dword ptr [L_004105B4]
	call	GetThreadContext
	test	eax, eax
	jz	L_00409E30
	mov	eax, [L_00419FD4]
	cmp	eax, [L_00419BDC]
	jz	L_004060D7
	push	dword ptr 400h
	call	Sleep
	jmp	L_004060A6
L_004060D7:
	call	L_0040103B
	pusha
	mov	eax, offset L_0040FAB1
	call	L_0040A108
	popa
	mov	eax, [L_00419BE4]
	add	eax, 96A7Eh
	push	dword ptr 0h
	push	dword ptr 22Ah
	push	offset L_00410DD0
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 0B92BCh
	push	dword ptr 0h
	push	dword ptr 100h
	push	offset L_0041B3CC
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	call	L_00401491
	mov	esi, ebx
	mov	edi, offset L_00411010
	mov	ecx, 40h
	rep	movsb
	mov	eax, [L_00419BE4]
	add	eax, 0B85D8h
	push	dword ptr 0h
	push	dword ptr 400h
	push	offset L_00411050
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 0C4610h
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
	add	eax, 0C460Ch
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_00411850
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 0B5820h
	push	dword ptr 0h
	push	dword ptr 1100h
	push	offset L_00411860
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 1C79h
	push	dword ptr 0h
	push	dword ptr 4h
	push	offset L_00411854
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	mov	eax, [L_00419BE4]
	add	eax, 0B3968h
	push	dword ptr 0h
	push	dword ptr 1F00h
	push	offset L_00415860
	push	eax
	push	dword ptr [L_004105B0]
	call	ReadProcessMemory
	jmp	L_00409093
L_00406224:
	enter	word ptr 0h, byte ptr 0h
	cmp	dword ptr [ebp+0Ch], 110h
	jz	L_00406259
	cmp	dword ptr [ebp+0Ch], 10h
	jz	L_00405E9E
	cmp	dword ptr [ebp+0Ch], 111h
	jz	L_0040624A
L_00406244:
	xor	eax, eax
	leave
	ret	word ptr 10h
L_0040624A:
	cmp	dword ptr [ebp+10h], 7D1h
	jz	L_004062E4
	jmp	L_00406244
L_00406259:
	pusha
	mov	eax, [ebp+8h]
	mov	[L_0042594C], eax
	push	eax
	push	dword ptr 80h
	push	dword ptr 80h
	push	dword ptr [ebp+8h]
	call	SendMessageA
	push	offset L_00425980
	push	dword ptr [ebp+8h]
	call	GetWindowRect
	call	GetDesktopWindow
	push	offset L_00425990
	push	eax
	call	GetWindowRect
	push	dword ptr 0h
	mov	eax, [L_0042598C]
	sub	eax, [L_00425984]
	mov	[L_0042597C], eax
	push	eax
	mov	eax, [L_00425988]
	sub	eax, [L_00425980]
	mov	[L_00425978], eax
	push	eax
	mov	eax, [L_0042599C]
	sub	eax, [L_0042597C]
	shr	eax, 1
	push	eax
	mov	eax, [L_00425998]
	sub	eax, [L_00425978]
	shr	eax, 1
	push	eax
	push	dword ptr [ebp+8h]
	call	MoveWindow
	popa
	mov	eax, 1h
	leave
	ret	word ptr 10h
L_004062E4:
	pusha
	push	dword ptr 64h
	push	offset L_00419B40
	push	dword ptr 7D2h
	push	dword ptr [ebp+8h]
	call	GetDlgItemTextA
	popa
	jmp	L_00405E9E
