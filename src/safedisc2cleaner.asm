; SafeDisc2Cleaner v1.2.0 — TASM 5.0 reassembly
.386
MODEL FLAT

EXTRN LoadLibraryA:PROC
EXTRN GetFileSize:PROC
EXTRN ResumeThread:PROC
EXTRN GetFileTime:PROC
EXTRN FreeLibrary:PROC
EXTRN CloseHandle:PROC
EXTRN SetThreadContext:PROC
EXTRN GetProcAddress:PROC
EXTRN ReadProcessMemory:PROC
EXTRN ReadFile:PROC
EXTRN GetTickCount:PROC
EXTRN HeapAlloc:PROC
EXTRN HeapCreate:PROC
EXTRN CreateProcessA:PROC
EXTRN CreateThread:PROC
EXTRN GetThreadContext:PROC
EXTRN SetFileTime:PROC
EXTRN SetFileAttributesA:PROC
EXTRN ExitProcess:PROC
EXTRN GetModuleHandleA:PROC
EXTRN CreateFileA:PROC
EXTRN Sleep:PROC
EXTRN SuspendThread:PROC
EXTRN VirtualAlloc:PROC
EXTRN VirtualFree:PROC
EXTRN VirtualProtect:PROC
EXTRN WriteFile:PROC
EXTRN WriteProcessMemory:PROC
EXTRN HeapDestroy:PROC
EXTRN CharLowerA:PROC
EXTRN _wsprintfA:PROC
EXTRN SendMessageA:PROC
EXTRN MoveWindow:PROC
EXTRN MessageBoxA:PROC
EXTRN LoadIconA:PROC
EXTRN IsDlgButtonChecked:PROC
EXTRN GetWindowRect:PROC
EXTRN GetDlgItemTextA:PROC
EXTRN GetDesktopWindow:PROC
EXTRN EndDialog:PROC
EXTRN DialogBoxParamA:PROC
EXTRN SendDlgItemMessageA:PROC
EXTRN CheckRadioButton:PROC
EXTRN CheckDlgButton:PROC
EXTRN GetOpenFileNameA:PROC

CODE SEGMENT USE32 PARA PUBLIC USE32 "CODE"
ASSUME CS:CODE, DS:DATA, ES:DATA, SS:DATA, FS:NOTHING

L_start:
	pusha
	mov	eax, offset L_0040FA23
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
	pusha
	mov	eax, offset L_0040FA37
	call	L_0040A108
	popa
	ret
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
L_004062FF:
	push	ebp
	mov	ebp, esp
	sub	esp, 10h
	mov	eax, [ebp+8h]
	mov	ecx, [eax]
	mov	[ebp-8h], ecx
	mov	edx, [ebp+8h]
	mov	eax, [edx+4h]
	mov	[ebp-0Ch], eax
	mov	ecx, [L_0040F56F]
	mov	[ebp-10h], ecx
	mov	edx, [L_0040F56B]
	shl	edx, byte ptr 5h
	mov	[ebp-4h], edx
L_0040632B:
	mov	eax, [ebp-10h]
	mov	ecx, [ebp-10h]
	sub	ecx, 1h
	mov	[ebp-10h], ecx
	test	eax, eax
	jna	L_0040639C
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
	jmp	L_0040632B
L_0040639C:
	mov	ecx, [ebp+8h]
	mov	edx, [ebp-8h]
	mov	[ecx], edx
	mov	eax, [ebp+8h]
	mov	ecx, [ebp-0Ch]
	mov	[eax+4h], ecx
	mov	esp, ebp
	pop	ebp
	ret
L_004063B1:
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
L_004063F2:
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
	call	L_00407423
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
	call	L_0040749C
	add	esp, 0Ch
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret	word ptr 8h
L_00407423:
	push	ebp
	mov	ebp, esp
	sub	esp, 8h
	mov	dword ptr [ebp-4h], 0h
	mov	dword ptr [ebp-8h], 0h
	jmp	L_0040744B
L_00407439:
	mov	eax, [ebp-4h]
	add	eax, 1h
	mov	[ebp-4h], eax
	mov	ecx, [ebp-8h]
	add	ecx, 4h
	mov	[ebp-8h], ecx
L_0040744B:
	mov	edx, [ebp-8h]
	cmp	edx, [ebp+10h]
	jnc	L_00407498
	mov	eax, [ebp+0Ch]
	add	eax, [ebp-8h]
	xor	ecx, ecx
	mov	cl, byte ptr [eax]
	mov	edx, [ebp+0Ch]
	add	edx, [ebp-8h]
	xor	eax, eax
	mov	al, byte ptr [edx+1h]
	shl	eax, byte ptr 8h
	or	ecx, eax
	mov	edx, [ebp+0Ch]
	add	edx, [ebp-8h]
	xor	eax, eax
	mov	al, byte ptr [edx+2h]
	shl	eax, byte ptr 10h
	or	ecx, eax
	mov	edx, [ebp+0Ch]
	add	edx, [ebp-8h]
	xor	eax, eax
	mov	al, byte ptr [edx+3h]
	shl	eax, byte ptr 18h
	or	ecx, eax
	mov	edx, [ebp-4h]
	mov	eax, [ebp+8h]
	mov	[eax+edx*4], ecx
	jmp	L_00407439
L_00407498:
	mov	esp, ebp
	pop	ebp
	ret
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
L_00408938:
	sub	eax, ebx
	add	ebx, eax
	add	ecx, eax
	cmp	word ptr [ecx-2h], 15FFh
	jnz	L_00408922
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
	jnc	L_00408922
	mov	edi, 40h
	mov	eax, [ecx]
	sub	eax, [L_00419BC4]
L_0040898E:
	sub	edi, 4h
	cmp	edi, 0FFFFFFFCh
	jz	L_00408922
	cmp	dword ptr [edi+L_0042561C], 0h
	jz	L_0040898E
	cmp	eax, [edi+L_0042561C]
	jl	L_0040898E
	cmp	eax, [edi+L_0042565C]
	ja	L_0040898E
	mov	[L_00419938], edi
	shr	dword ptr [L_00419938], byte ptr 2h
	sub	eax, [edi+L_0042561C]
	shr	eax, byte ptr 2h
	call	L_004063B1
	jz	L_00408922
L_004089D0:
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
	mov	ecx, [esp]
	and	ecx, 7h
	mov	edx, 1h
	shl	edx, cl
	and	eax, edx
	test	eax, eax
	jnz	L_00408A48
	add	esp, 4h
	popa
	jmp	L_004089D0
L_00408A48:
	add	esp, 4h
	popa
	shl	eax, byte ptr 2h
	add	eax, [edi+L_0042561C]
	add	eax, [L_00419BC4]
	mov	[ecx], eax
	jmp	L_00408922
L_00408A62:
	pusha
	mov	eax, offset L_0040FAF9
	call	L_0040A108
	popa
	mov	esi, [L_00419BD0]
	mov	eax, [L_00419BE0]
	mov	[L_00419BC8], eax
	mov	eax, [esi+80h]
	mov	[L_00419924], eax
	xor	eax, eax
	mov	[esi+0D8h], eax
	mov	[esi+0DCh], eax
	call	L_0040793A
	call	L_00407D95
	call	L_00408233
	pusha
	mov	eax, offset L_0040FB8E
	call	L_0040A108
	popa
	mov	edi, [L_00419BD0]
	mov	eax, 28h
	imul	dword ptr [L_00419BBC]
	sub	eax, 28h
	mov	ebx, [eax+edi+10Ch]
	mov	[L_004198EC], ebx
	mov	ebx, 4h
	mov	eax, [L_00419BCC]
	sub	eax, [L_004198EC]
	xor	edx, edx
	idiv	ebx
	mov	ecx, eax
	mov	ebx, eax
	imul	ebx, ebx, 4h
	mov	edi, [L_004198EC]
	add	edi, [L_00419BB4]
	mov	esi, edi
	xor	eax, eax
	rep	stosd
	cmp	edx, 0h
	jz	L_00408B12
	mov	edi, esi
	add	edi, ebx
	mov	ecx, edx
	mov	esi, offset L_00410562
	rep	movsb
L_00408B12:
	mov	edi, [L_00419BC0]
	mov	eax, 28h
	imul	dword ptr [L_00419BBC]
	sub	ax, 28h
	add	edi, eax
	xor	eax, eax
	mov	ecx, 8h
	rep	stosd
	and	di, 0FFFFFFF0h
	mov	ecx, 50h
	mov	esi, offset L_0040C450
	rep	movsb
	mov	esi, [L_00419BD0]
	mov	dword ptr [esi+8h], 73655965h
	sub	word ptr [esi+6h], 1h
	mov	eax, 28h
	imul	dword ptr [L_00419BBC]
	sub	eax, 50h
	jmp	L_00409B57
L_00408B67:
	pusha
	mov	eax, offset L_0040FAF9
	call	L_0040A108
	popa
	mov	esi, [L_00419BD0]
	mov	eax, [L_00419BE0]
	mov	[L_00419BC8], eax
	mov	eax, [esi+80h]
	mov	[L_00419924], eax
	xor	eax, eax
	mov	[esi+0D8h], eax
	mov	[esi+0DCh], eax
	mov	eax, [L_00419914]
	cmp	[L_00411050], eax
	jnz	L_00409E1B
	call	L_0040793A
	call	L_00407D95
	call	L_004083AC
	pusha
	mov	eax, offset L_0040FB63
	call	L_0040A108
	popa
	mov	esi, [L_00419BC0]
	mov	ebx, [esi+14h]
	mov	edx, [esi+0Ch]
	add	ebx, [L_00419BB4]
	sub	ebx, edx
	xor	edx, edx
	mov	eax, [L_00419918]
	sub	eax, 8h
	mov	ecx, 1Dh
	div	ecx
	mov	edx, [L_00419BC4]
	mov	esi, offset L_00411050
	add	esi, 4h
L_00408BFB:
	mov	ecx, [esi]
	add	ecx, ebx
	cmp	byte ptr [ecx-6h], 0E9h
	jz	L_00408C1C
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_004101F1
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00408C2A
L_00408C1C:
	mov	word ptr [ecx-6h], 15FFh
	mov	edi, [esi+4h]
	add	edi, edx
	mov	[ecx-4h], edi
L_00408C2A:
	add	esi, 8h
	dec	eax
	jnz	L_00408BFB
	jmp	L_00409ABC
L_00408C35:
	pusha
	mov	eax, offset L_0040FAF9
	call	L_0040A108
	popa
	mov	esi, [L_00419BD0]
	mov	eax, [L_00419BE0]
	mov	[L_00419BC8], eax
	mov	eax, [esi+80h]
	mov	[L_00419924], eax
	xor	eax, eax
	mov	[esi+0D8h], eax
	mov	[esi+0DCh], eax
	mov	eax, [L_00419914]
	cmp	[L_00411050], eax
	jnz	L_00409E1B
	mov	edi, offset L_00411450
	mov	ebx, [L_00419914]
	add	ebx, [L_00419BC4]
	mov	ecx, 100h
L_00408C91:
	sub	[edi], ebx
	add	edi, 4h
	dec	ecx
	jnz	L_00408C91
	sub	[L_00411850], ebx
	call	L_00407A3D
	call	L_00407F77
	call	L_00408537
	pusha
	mov	eax, offset L_0040FB63
	call	L_0040A108
	popa
	mov	esi, [L_00419BC0]
	mov	ebx, [esi+14h]
	mov	edx, [esi+0Ch]
	add	ebx, [L_00419BB4]
	sub	ebx, edx
	xor	edx, edx
	mov	eax, [L_00419918]
	sub	eax, 8h
	mov	ecx, 1Dh
	div	ecx
	mov	ebp, [L_00419914]
	add	ebp, ebx
	mov	edx, [L_00419BC4]
	mov	esi, offset L_00411050
	add	esi, 4h
L_00408CF5:
	mov	ecx, [esi]
	test	ecx, ecx
	jz	L_00409ABC
	add	ecx, ebx
	cmp	ecx, ebx
	jl	L_00408D36
	jz	L_00408D36
	cmp	ecx, ebp
	ja	L_00408D36
	cmp	byte ptr [ecx-6h], 0E9h
	jz	L_00408D28
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_004101F1
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00408D36
L_00408D28:
	mov	word ptr [ecx-6h], 15FFh
	mov	edi, [esi+4h]
	add	edi, edx
	mov	[ecx-4h], edi
L_00408D36:
	add	esi, 8h
	dec	eax
	jnz	L_00408CF5
	jmp	L_00409ABC
L_00408D41:
	pusha
	mov	eax, offset L_0040FAF9
	call	L_0040A108
	popa
	mov	esi, [L_00419BD0]
	mov	eax, [L_00419BE0]
	mov	[L_00419BC8], eax
	mov	eax, [esi+80h]
	mov	[L_00419924], eax
	xor	eax, eax
	mov	[esi+0D8h], eax
	mov	[esi+0DCh], eax
	mov	eax, [L_00419914]
	cmp	[L_00411050], eax
	jnz	L_00409E1B
	mov	edi, offset L_00411450
	mov	ebx, [L_00419914]
	add	ebx, [L_00419BC4]
	mov	ecx, 100h
L_00408D9D:
	sub	[edi], ebx
	add	edi, 4h
	dec	ecx
	jnz	L_00408D9D
	sub	[L_00411850], ebx
	call	L_00407B5F
	call	L_00407F77
	call	L_004086ED
	pusha
	mov	eax, offset L_0040FB63
	call	L_0040A108
	popa
	mov	esi, [L_00419BC0]
	mov	ebx, [esi+14h]
	mov	edx, [esi+0Ch]
	add	ebx, [L_00419BB4]
	sub	ebx, edx
	xor	edx, edx
	mov	eax, [L_00419918]
	sub	eax, 8h
	mov	ecx, 1Dh
	div	ecx
	mov	ebp, [L_00419914]
	add	ebp, ebx
	mov	edx, [L_00419BC4]
	mov	esi, offset L_00411050
	add	esi, 4h
L_00408E01:
	mov	ecx, [esi]
	test	ecx, ecx
	jz	L_00409ABC
	add	ecx, ebx
	cmp	ecx, ebx
	jl	L_00408E48
	jz	L_00408E48
	cmp	ecx, ebp
	ja	L_00408E48
	cmp	byte ptr [ecx-6h], 0E9h
	jz	L_00408E3A
	cmp	byte ptr [ecx-5h], 0E9h
	jz	L_00408E53
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_004101F1
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00408E48
L_00408E3A:
	mov	word ptr [ecx-6h], 15FFh
	mov	edi, [esi+4h]
	add	edi, edx
	mov	[ecx-4h], edi
L_00408E48:
	add	esi, 8h
	dec	eax
	jnz	L_00408E01
	jmp	L_00409ABC
L_00408E53:
	pusha
	mov	eax, ebx
	sub	eax, ecx
	mov	ebx, [esi+4h]
	add	ebx, edx
L_00408E5D:
	cmp	[eax+ecx], ebx
	jz	L_00408E65
	inc	eax
	jmp	L_00408E5D
L_00408E65:
	cmp	word ptr [eax+ecx-2h], 25FFh
	jz	L_00408E71
	inc	eax
	jmp	L_00408E5D
L_00408E71:
	sub	eax, 2h
	mov	byte ptr [ecx-5h], 0E8h
	mov	[ecx-4h], eax
	popa
	jmp	L_00408E48
L_00408E7E:
	pusha
	mov	eax, offset L_0040FAF9
	call	L_0040A108
	popa
	mov	esi, [L_00419BD0]
	mov	eax, [L_00419BE0]
	mov	[L_00419BC8], eax
	mov	eax, [esi+80h]
	mov	[L_00419924], eax
	xor	eax, eax
	mov	[esi+0D8h], eax
	mov	[esi+0DCh], eax
	mov	[L_00410556], eax
	mov	eax, [L_00419914]
	cmp	[L_00411050], eax
	jnz	L_00409E1B
	mov	edi, offset L_00411450
	mov	ebx, [L_00419914]
	add	ebx, [L_00419BC4]
	mov	ecx, 100h
L_00408EDF:
	sub	[edi], ebx
	add	edi, 4h
	dec	ecx
	jnz	L_00408EDF
	sub	[L_00411850], ebx
	call	L_00407C67
	call	L_00407F77
	call	L_004088A8
	pusha
	mov	eax, offset L_0040FB63
	call	L_0040A108
	popa
	mov	eax, [L_00410556]
	test	eax, eax
	jnz	L_00408FCD
	mov	esi, [L_00419BC0]
	mov	ebx, [esi+14h]
	mov	edx, [esi+0Ch]
	add	ebx, [L_00419BB4]
	sub	ebx, edx
	xor	edx, edx
	mov	eax, [L_00419918]
	sub	eax, 8h
	mov	ecx, 1Dh
	div	ecx
	mov	ebp, [L_00419914]
	add	ebp, ebx
	mov	edx, [L_00419BC4]
	mov	esi, offset L_00411050
	add	esi, 4h
L_00408F50:
	mov	ecx, [esi]
	test	ecx, ecx
	jz	L_00409ABC
	add	ecx, ebx
	cmp	ecx, ebx
	jl	L_00408F97
	jz	L_00408F97
	cmp	ecx, ebp
	ja	L_00408F97
	cmp	byte ptr [ecx-6h], 0E9h
	jz	L_00408F89
	cmp	byte ptr [ecx-5h], 0E9h
	jz	L_00408FA2
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_004101F1
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00408F97
L_00408F89:
	mov	word ptr [ecx-6h], 15FFh
	mov	edi, [esi+4h]
	add	edi, edx
	mov	[ecx-4h], edi
L_00408F97:
	add	esi, 8h
	dec	eax
	jnz	L_00408F50
	jmp	L_00409ABC
L_00408FA2:
	pusha
	mov	eax, ebx
	sub	eax, ecx
	mov	ebx, [esi+4h]
	add	ebx, edx
L_00408FAC:
	cmp	[eax+ecx], ebx
	jz	L_00408FB4
	inc	eax
	jmp	L_00408FAC
L_00408FB4:
	cmp	word ptr [eax+ecx-2h], 25FFh
	jz	L_00408FC0
	inc	eax
	jmp	L_00408FAC
L_00408FC0:
	sub	eax, 2h
	mov	byte ptr [ecx-5h], 0E8h
	mov	[ecx-4h], eax
	popa
	jmp	L_00408F97
L_00408FCD:
	mov	esi, [L_00419BC0]
	mov	ebx, [esi+14h]
	mov	edx, [esi+0Ch]
	mov	eax, [esi+34h]
	mov	[L_00425854], eax
	add	ebx, [L_00419BB4]
	sub	ebx, edx
	xor	edx, edx
	mov	eax, [L_00419918]
	sub	eax, 8h
	mov	ecx, 1Dh
	div	ecx
	mov	ebp, [L_00419914]
	add	ebp, ebx
	mov	edx, [L_00419BC4]
	mov	esi, offset L_00411050
	add	esi, 4h
L_00409010:
	mov	ecx, [esi]
	test	ecx, ecx
	jz	L_00409ABC
	add	ecx, ebx
	cmp	ecx, ebx
	jl	L_00409057
	jz	L_00409057
	cmp	ecx, ebp
	ja	L_00409057
	cmp	byte ptr [ecx-6h], 0E9h
	jz	L_00409049
	cmp	byte ptr [ecx-5h], 0E9h
	jz	L_00409062
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_004101F1
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00409057
L_00409049:
	mov	word ptr [ecx-6h], 15FFh
	mov	edi, [esi+4h]
	add	edi, edx
	mov	[ecx-4h], edi
L_00409057:
	add	esi, 8h
	dec	eax
	jnz	L_00409010
	jmp	L_00409ABC
L_00409062:
	pusha
	mov	eax, ebx
	sub	eax, ecx
	mov	ebx, [esi+4h]
	add	ebx, edx
	add	eax, [L_00425854]
L_00409072:
	cmp	[eax+ecx], ebx
	jz	L_0040907A
	dec	eax
	jmp	L_00409072
L_0040907A:
	cmp	word ptr [eax+ecx-2h], 25FFh
	jz	L_00409086
	dec	eax
	jmp	L_00409072
L_00409086:
	sub	eax, 2h
	mov	byte ptr [ecx-5h], 0E8h
	mov	[ecx-4h], eax
	popa
	jmp	L_00409057
L_00409093:
	pusha
	mov	eax, offset L_0040FAF9
	call	L_0040A108
	popa
	mov	esi, [L_00419BD0]
	mov	eax, [L_00419BE0]
	mov	[L_00419BC8], eax
	mov	eax, [esi+80h]
	mov	[L_00419924], eax
	xor	eax, eax
	mov	[esi+0D8h], eax
	mov	[esi+0DCh], eax
	mov	[L_00410556], eax
	mov	edi, offset L_00411450
	mov	ebx, [L_00419914]
	add	ebx, [L_00419BC4]
	mov	ecx, 100h
L_004090E3:
	sub	[edi], ebx
	add	edi, 4h
	dec	ecx
	jnz	L_004090E3
	sub	[L_00411850], ebx
	call	L_00407C67
	call	L_00407F77
	call	L_004080CE
	call	L_004088A8
	pusha
	mov	eax, offset L_0040FB63
	call	L_0040A108
	popa
	jmp	L_00408FCD
L_00409116:
	pusha
	mov	[L_00425858], esp
	xor	ebp, ebp
	xor	ebp, 2121A425h
	mov	dword ptr [L_00419F1C], 1001Fh
	xor	eax, eax
	mov	[L_004198F8], eax
	add	ebp, 2121A426h
	push	dword ptr 401h
	push	dword ptr [L_00425928]
	call	IsDlgButtonChecked
	mov	[L_00425940], eax
	push	dword ptr 3FCh
	push	dword ptr [L_00425928]
	call	IsDlgButtonChecked
	mov	[L_00425944], eax
	push	dword ptr 406h
	push	dword ptr [L_00425928]
	call	IsDlgButtonChecked
	mov	[L_00425948], eax
	push	offset L_004104FE
	call	GetOpenFileNameA
	test	eax, eax
	jz	L_00409C61
	pusha
	mov	dword ptr [L_0042593C], 1h
	mov	eax, offset L_0040F9FB
	call	L_0040A108
	popa
	push	offset L_00419940
	call	CharLowerA
	push	dword ptr 80h
	push	offset L_00419940
	call	SetFileAttributesA
	push	dword ptr 0h
	push	dword ptr 80h
	push	dword ptr 3h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 80000000h
	push	offset L_00419940
	call	CreateFileA
	cmp	eax, 0FFFFFFFFh
	jz	L_00409DE3
	mov	[L_00419BD4], eax
	push	offset L_00425900
	push	offset L_004258F8
	push	offset L_004258F0
	push	eax
	call	GetFileTime
	mov	eax, [L_00419BD4]
	push	dword ptr 0h
	push	eax
	call	GetFileSize
	mov	[L_00419BCC], eax
	add	eax, 10000h
	and	eax, 3FFF0000h
	mov	[L_00419BB8], eax
	push	dword ptr 4h
	push	dword ptr 1000h
	push	eax
	push	dword ptr 0h
	call	VirtualAlloc
	mov	[L_00419BB4], eax
	test	eax, eax
	jz	L_00409DF8
	push	dword ptr 0h
	push	offset L_00419BD8
	push	dword ptr [L_00419BCC]
	push	eax
	push	dword ptr [L_00419BD4]
	call	ReadFile
	push	dword ptr [L_00419BD4]
	call	CloseHandle
	mov	eax, [L_00419BCC]
	cmp	[L_00419BD8], eax
	jnz	L_00409DFF
	mov	esi, [L_00419BB4]
	mov	ebx, esi
	add	ebx, [L_00419BCC]
	sub	ebx, 4h
	cmp	word ptr [esi], 5A4Dh
	jnz	L_00409DF1
	add	esi, [esi+3Ch]
	cmp	esi, ebx
	ja	L_00409DF1
	cmp	dword ptr [esi], 4550h
	jnz	L_00409DF1
	mov	[L_00419BD0], esi
	mov	edi, [esi+54h]
	add	edi, [L_00419BB4]
	movzx	ecx, word ptr [esi+6h]
	mov	[L_00419BBC], ecx
	mov	eax, [esi+34h]
	mov	[L_00419BC4], eax
	add	eax, [esi+28h]
	mov	[L_00419BC8], eax
	add	esi, 0F8h
	mov	[L_00419BC0], esi
	mov	edi, offset L_00419A40
	mov	al, 2Eh
L_004092DC:
	cmp	byte ptr [edi-4h], al
	jz	L_004092E4
	dec	edi
	jmp	L_004092DC
L_004092E4:
	mov	[L_004198F0], edi
	cmp	word ptr [edi-2h], 6C6Ch
	jnz	L_004092FE
	mov	dword ptr [L_0041054E], 1h
	jmp	L_0040930F
L_004092FE:
	cmp	word ptr [edi-2h], 6578h
	jnz	L_00409E8F
	mov	[L_0041054A], eax
L_0040930F:
	pusha
	mov	eax, offset L_0040FA0B
	call	L_0040A108
	popa
	mov	edi, [L_00419BB4]
	mov	esi, edi
	add	esi, [L_00419BCC]
	sub	esi, 100h
	add	edi, 4h
L_00409332:
	cmp	dword ptr [edi], 5F476F42h
	jz	L_00409346
L_0040933A:
	add	edi, 4h
	cmp	edi, esi
	jl	L_00409332
	jmp	L_00409ECF
L_00409346:
	cmp	dword ptr [edi+10h], 3E79h
	jnz	L_0040933A
	mov	eax, [edi+20h]
	cmp	eax, 0h
	jz	L_0040933A
	mov	[L_0042585C], eax
	mov	eax, [edi+24h]
	mov	[L_00425860], eax
	mov	eax, [edi+28h]
	mov	[L_00425864], eax
	push	dword ptr [L_00425864]
	push	dword ptr [L_00425860]
	push	dword ptr [L_0042585C]
	push	offset L_0040F573
	push	offset L_0042586C
	call	_wsprintfA
	mov	esi, offset L_004258EC
L_00409392:
	dec	esi
	cmp	byte ptr [esi], 0h
	jz	L_00409392
	inc	esi
	mov	[L_004258EC], esi
	sub	esi, offset L_0042586C
	mov	ecx, 0Ch
	sub	ecx, esi
	cmp	ecx, 0h
	jl	L_00409ECF
	mov	edi, [L_004258EC]
	mov	esi, offset L_0040F756
	rep	movsb
	mov	eax, [L_0042585C]
	cmp	eax, 1h
	jz	L_00409E6A
	cmp	eax, 3h
	jnl	L_00409E99
	mov	esi, [L_00419BB4]
	mov	edi, [L_00419BD0]
	mov	eax, 28h
	imul	dword ptr [L_00419BBC]
	sub	eax, 28h
	mov	ebx, [eax+edi+0DCh]
	mov	[L_00419914], ebx
	mov	ebx, [eax+edi+0D8h]
	mov	[L_00419918], ebx
	mov	ebx, [eax+edi+0E4h]
	mov	[L_0041991C], ebx
	mov	ebx, [eax+edi+0E0h]
	mov	[L_00419920], ebx
	mov	ebx, [eax+edi+10Ch]
	add	ebx, [eax+edi+108h]
	add	esi, ebx
	mov	[L_00425868], esi
	mov	eax, [L_00425860]
	cmp	eax, 2h
	jz	L_00409494
	cmp	eax, 5h
	jz	L_00409575
	cmp	eax, 0Ah
	jz	L_004095FE
	cmp	eax, 0Bh
	jz	L_004096AA
	cmp	eax, 1Eh
	jz	L_004097DC
	cmp	eax, 28h
	jz	L_00409892
	cmp	eax, 33h
	jz	L_00409943
	cmp	eax, 3Ch
	jz	L_004099F4
	cmp	eax, 46h
	jnl	L_00409E99
	jmp	L_00409EB4
L_00409494:
	mov	eax, [L_00425864]
	cmp	eax, 28h
	jnz	L_0040952C
	mov	eax, [L_00419BC8]
	cmp	al, 0FDh
	jz	L_004094B8
	cmp	al, 4Ah
	jz	L_004096D0
	jmp	L_00409E85
L_004094B8:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_00409501
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FC4B
	rep	movsb
	mov	dword ptr [L_0040FC46], 74736163h
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FC27
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	dword ptr [L_0040FC46], 63736964h
	jmp	L_004027BA
L_00409501:
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FE0E
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FE05
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00409C61
L_0040952C:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_00409501
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FE41
	rep	movsb
	mov	dword ptr [L_0040FE3C], 74736163h
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FE38
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	dword ptr [L_0040FE3C], 63736964h
	jmp	L_004027BA
L_00409575:
	mov	eax, [L_00425864]
	cmp	eax, 1Eh
	jnz	L_004095C5
	mov	eax, [L_00419BC8]
	cmp	al, 0FDh
	jnz	L_00409E85
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FC4B
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FC27
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_00403006
	jmp	L_0040290B
L_004095C5:
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FE41
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FE38
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_00403006
	jmp	L_0040290B
L_004095FE:
	mov	eax, [L_00425864]
	cmp	eax, 1Eh
	jnz	L_00409675
	mov	eax, [L_00419BC8]
	cmp	al, 0FDh
	jnz	L_00409E85
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_0040964A
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FC4B
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FC27
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_0040358B
L_0040964A:
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FDCD
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FDAB
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00409C61
L_00409675:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_0040964A
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FE41
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FE38
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_0040358B
L_004096AA:
	mov	eax, [L_00425864]
	cmp	eax, 0Ah
	jz	L_004096C3
	cmp	eax, 14h
	jz	L_004096C3
	cmp	eax, 28h
	jz	L_004096C3
	cmp	eax, 3Ch
	jnz	L_00409734
L_004096C3:
	mov	eax, [L_00419BC8]
	cmp	al, 4Ah
	jnz	L_00409E85
L_004096D0:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_0040978F
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FC4B
	rep	movsb
	mov	dword ptr [L_0040FC46], 74736163h
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FC27
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	dword ptr [L_0040FC46], 63736964h
	mov	eax, [L_00425864]
	cmp	eax, 0Ah
	jz	L_00403BE5
	cmp	eax, 14h
	jz	L_00403BE5
	jmp	L_004040A4
L_00409734:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_00409501
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FE41
	rep	movsb
	mov	dword ptr [L_0040FE3C], 74736163h
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FE38
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	dword ptr [L_0040FE3C], 63736964h
	mov	eax, [L_00425864]
	cmp	eax, 1Eh
	jnl	L_004040A4
	jmp	L_00403BE5
L_0040978F:
	mov	eax, [L_00425864]
	cmp	eax, 0Ah
	jnz	L_00409501
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FC4B
	rep	movsb
	mov	dword ptr [L_0040FC46], 74736163h
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FC27
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	dword ptr [L_0040FC46], 63736964h
	jmp	L_00403DBD
L_004097DC:
	mov	eax, [L_00425864]
	cmp	eax, 1Eh
	jz	L_004097F0
	cmp	eax, 1Fh
	jz	L_004097F0
	cmp	eax, 21h
	jnz	L_0040985D
L_004097F0:
	mov	eax, [L_00419BC8]
	cmp	al, 4Ah
	jnz	L_00409E85
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_00409832
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FC4B
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FC27
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00404236
L_00409832:
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FDCD
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FDAB
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00409C61
L_0040985D:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_00409832
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FE41
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FE38
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00404236
L_00409892:
	mov	eax, [L_00425864]
	cmp	eax, 0Ah
	jz	L_004098A1
	cmp	eax, 0Bh
	jnz	L_0040990E
L_004098A1:
	mov	eax, [L_00419BC8]
	cmp	al, 52h
	jnz	L_00409E85
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_004098E3
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FC4B
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FC27
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00404A4E
L_004098E3:
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FDCD
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FDAB
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00409C61
L_0040990E:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_004098E3
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FE41
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FE38
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00404A4E
L_00409943:
	mov	eax, [L_00425864]
	cmp	eax, 14h
	jz	L_00409952
	cmp	eax, 15h
	jnz	L_004099BF
L_00409952:
	mov	eax, [L_00419BC8]
	cmp	al, 56h
	jnz	L_00409E85
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_00409994
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FC4B
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FC27
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00405232
L_00409994:
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FDCD
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FDAB
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00409C61
L_004099BF:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_00409994
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FE41
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FE38
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00405232
L_004099F4:
	mov	eax, [L_00425864]
	cmp	eax, 34h
	jnz	L_00409AAD
	mov	eax, [L_00419BC8]
	cmp	al, 56h
	jnz	L_00409E85
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_00409A82
	mov	eax, [L_00425948]
	test	eax, eax
	jz	L_00409A57
	mov	dword ptr [L_00419BAC], 1h
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FFDF
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FFBB
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_004058CB
L_00409A57:
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_00410077
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_00410053
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_004058CB
L_00409A82:
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FDCD
	rep	movsb
	pusha
	push	dword ptr 0h
	push	offset L_0040FC14
	push	offset L_0040FDAB
	push	dword ptr 0h
	call	MessageBoxA
	popa
	jmp	L_00409C61
L_00409AAD:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_00409A82
	jmp	L_00409EB4
L_00409ABC:
	pusha
	mov	eax, offset L_0040FB8E
	call	L_0040A108
	popa
	mov	ebx, 4h
	mov	eax, [L_00419BCC]
	sub	eax, [L_0041991C]
	xor	edx, edx
	idiv	ebx
	mov	ecx, eax
	mov	ebx, eax
	imul	ebx, ebx, 4h
	mov	edi, [L_0041991C]
	add	edi, [L_00419BB4]
	mov	esi, edi
	xor	eax, eax
	rep	stosd
	cmp	edx, 0h
	jz	L_00409B07
	mov	edi, esi
	add	edi, ebx
	mov	ecx, edx
	mov	esi, offset L_00410562
	rep	movsb
L_00409B07:
	mov	edi, [L_00419BC0]
	mov	eax, 28h
	imul	dword ptr [L_00419BBC]
	sub	ax, 50h
	add	edi, eax
	xor	eax, eax
	mov	ecx, 8h
	rep	stosd
	and	di, 0FFFFFFF0h
	mov	ecx, 50h
	mov	esi, offset L_0040C450
	rep	movsb
	mov	esi, [L_00419BD0]
	mov	dword ptr [esi+8h], 73655965h
	sub	word ptr [esi+6h], 2h
	mov	eax, 28h
	imul	dword ptr [L_00419BBC]
	sub	eax, 78h
L_00409B57:
	mov	[L_00419908], eax
	mov	ebx, [eax+esi+104h]
	mov	ecx, [eax+esi+100h]
	test	ecx, ecx
	jnz	L_00409B75
	mov	ecx, [eax+esi+108h]
L_00409B75:
	add	ebx, ecx
	mov	[esi+50h], ebx
	mov	eax, [L_00425940]
	cmp	eax, 1h
	jz	L_00409BA3
	mov	esi, [L_00419BD0]
	mov	eax, [L_00419908]
	mov	ebx, [eax+esi+10Ch]
	add	ebx, [eax+esi+108h]
	mov	[L_00419BCC], ebx
L_00409BA3:
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_00409BCB
	push	dword ptr 0h
	push	dword ptr 80h
	push	dword ptr 2h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 40000000h
	push	offset L_0040F773
	call	CreateFileA
	jmp	L_00409BE7
L_00409BCB:
	push	dword ptr 0h
	push	dword ptr 80h
	push	dword ptr 2h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 40000000h
	push	offset L_0040F782
	call	CreateFileA
L_00409BE7:
	mov	[L_00425908], eax
	push	eax
	push	dword ptr 0h
	push	offset L_00419BD8
	push	dword ptr [L_00419BCC]
	push	dword ptr [L_00419BB4]
	push	eax
	call	WriteFile
	push	offset L_00425900
	push	offset L_004258F8
	push	offset L_004258F0
	push	dword ptr [L_00425908]
	call	SetFileTime
	call	CloseHandle
	mov	eax, offset L_0040FBB8
	call	L_0040A108
	mov	eax, [L_0041054E]
	cmp	eax, 1h
	jz	L_00409C4E
	push	dword ptr 0h
	push	offset L_0040F66C
	push	offset L_0040F673
	push	dword ptr 0h
	call	MessageBoxA
	jmp	L_00409C61
L_00409C4E:
	push	dword ptr 0h
	push	offset L_0040F66C
	push	offset L_0040F69C
	push	dword ptr 0h
	call	MessageBoxA
L_00409C61:
	cmp	dword ptr [L_0041054A], 0h
	jz	L_00409C84
	push	dword ptr 0h
	push	dword ptr 7h
	push	offset L_0040F3D1
	push	dword ptr [L_00419BDC]
	push	dword ptr [L_004105B0]
	call	WriteProcessMemory
L_00409C84:
	push	dword ptr [L_00425910]
	call	HeapDestroy
	push	dword ptr 8000h
	push	dword ptr [L_00419BB8]
	push	dword ptr [L_00419BB4]
	call	VirtualFree
	push	dword ptr [L_00419BD4]
	call	CloseHandle
	xor	eax, eax
	mov	ecx, 9Ch
	mov	edi, offset L_00419940
	rep	stosd
	mov	ecx, 20h
	mov	edi, offset L_0042586C
	rep	stosd
	mov	ecx, 4h
	mov	edi, offset L_0040FAE9
	rep	stosd
	mov	ecx, 24DFh
	mov	edi, offset L_0041056C
	rep	stosd
	mov	ecx, 2F1Ah
	mov	edi, offset L_00419BEC
	rep	stosd
	mov	ecx, 29Ah
	mov	edi, offset L_0040D128
	rep	stosd
	mov	[L_0040F411], eax
	mov	[L_0040F41D], eax
	mov	[L_0040F43D], eax
	mov	[L_00410556], eax
	mov	[L_0041054A], eax
	mov	[L_0041054E], eax
	mov	[L_004198F8], eax
	mov	byte ptr [L_0041023B], al
	mov	byte ptr [L_004102A5], al
	mov	byte ptr [L_00410567], al
	mov	dword ptr [L_0040F42E], 344F8h
	mov	dword ptr [L_0040F438], 2F768h
	mov	dword ptr [L_0040F445], 34520h
	mov	dword ptr [L_0040F455], 64FF0h
	mov	dword ptr [L_0040F467], 35000h
	mov	dword ptr [L_0040F477], 66000h
	mov	dword ptr [L_0040F4C9], 7F000h
	mov	dword ptr [L_0040F51B], 0C6880h
	mov	dword ptr [L_00410552], 1h
	mov	dword ptr [L_0041055A], offset L_00419E14
	mov	dword ptr [L_0041055E], offset L_00419C14
	mov	eax, offset L_0040F9D6
	call	L_0040A108
	mov	dword ptr [L_0042593C], 0h
	mov	esp, [L_00425858]
	popa
	push	dword ptr [L_0042592C]
	call	CloseHandle
	mov	dword ptr [L_00425938], 0h
	jmp	L_00409F67
L_00409DCF:
	push	dword ptr 0h
	push	offset L_0040FC14
	push	eax
	push	dword ptr 0h
	call	MessageBoxA
	jmp	L_00409C61
L_00409DE3:
	mov	eax, offset L_004100E1
	jmp	L_00409DCF
	mov	eax, offset L_00410148
	jmp	L_00409DCF
L_00409DF1:
	mov	eax, offset L_004100F2
	jmp	L_00409DCF
L_00409DF8:
	mov	eax, offset L_0041010F
	jmp	L_00409DCF
L_00409DFF:
	mov	eax, offset L_00410127
	jmp	L_00409DCF
L_00409E06:
	mov	eax, offset L_0041016D
	jmp	L_00409DCF
L_00409E0D:
	mov	eax, offset L_00410192
	jmp	L_00409DCF
L_00409E14:
	mov	eax, offset L_004101A6
	jmp	L_00409DCF
L_00409E1B:
	mov	eax, offset L_004101C3
	jmp	L_00409DCF
L_00409E22:
	mov	eax, offset L_00410217
	jmp	L_00409DCF
L_00409E29:
	mov	eax, offset L_00410269
	jmp	L_00409DCF
L_00409E30:
	mov	eax, offset L_0041028D
	jmp	L_00409DCF
L_00409E37:
	mov	eax, offset L_004102D3
	jmp	L_00409DCF
L_00409E3E:
	mov	eax, offset L_004102EA
	jmp	L_00409DCF
L_00409E45:
	mov	eax, offset L_00410306
	jmp	L_00409DCF
L_00409E4C:
	mov	eax, offset L_0041031A
	jmp	L_00409DCF
L_00409E56:
	mov	eax, offset L_004103BF
	jmp	L_00409DCF
L_00409E60:
	mov	eax, offset L_00410449
	jmp	L_00409DCF
L_00409E6A:
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FC81
	rep	movsb
	mov	eax, offset L_0040FC78
	jmp	L_00409DCF
L_00409E85:
	mov	eax, offset L_0040FCF8
	jmp	L_00409DCF
L_00409E8F:
	mov	eax, offset L_0040FF6F
	jmp	L_00409DCF
L_00409E99:
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FF3B
	rep	movsb
	mov	eax, offset L_0040FF32
	jmp	L_00409DCF
L_00409EB4:
	mov	ecx, 0Ch
	mov	esi, offset L_0042586C
	mov	edi, offset L_0040FEE4
	rep	movsb
	mov	eax, offset L_0040FEDB
	jmp	L_00409DCF
L_00409ECF:
	mov	eax, offset L_0040FD7F
	jmp	L_00409DCF
WinMain:
	xor	ebp, ebp
	xor	ebp, 2121A425h
	push	offset L_0040F73D
	call	LoadLibraryA
	push	offset L_0040F74A
	push	eax
	call	GetProcAddress
	mov	[L_0040F3D2], eax
	xor	eax, eax
	add	ebp, 2121A426h
	call	GetTickCount
	xor	edx, edx
	idiv	dword ptr [L_0040F5A8]
	add	edx, 82h
	mov	byte ptr [ds:439AF0h], dl
	push	dword ptr 0h
	call	GetModuleHandleA
	mov	[L_00425924], eax
	push	dword ptr 0h
	push	offset L_00409F47
	push	dword ptr 0h
	push	offset L_0040F593
	push	dword ptr [L_00425924]
	call	DialogBoxParamA
L_00409F41:
	push	eax
	call	ExitProcess
L_00409F47:
	enter	word ptr 0h, byte ptr 0h
	cmp	dword ptr [ebp+0Ch], 110h
	jz	L_00409FBE
	cmp	dword ptr [ebp+0Ch], 10h
	jz	L_0040A0EA
	cmp	dword ptr [ebp+0Ch], 111h
	jz	L_00409F6D
L_00409F67:
	xor	eax, eax
	leave
	ret	word ptr 10h
L_00409F6D:
	cmp	dword ptr [ebp+10h], 3E9h
	jz	L_00409F92
	cmp	dword ptr [ebp+10h], 3EAh
	jz	L_0040A0AF
	cmp	dword ptr [ebp+10h], 3EBh
	jz	L_0040A0EA
	jmp	L_00409F67
L_00409F92:
	cmp	dword ptr [L_00425938], 1h
	jz	L_00409F67
	push	offset L_0042592C
	push	dword ptr 0h
	push	dword ptr 0h
	push	offset L_00409116
	push	dword ptr 0h
	push	dword ptr 0h
	call	CreateThread
	mov	dword ptr [L_00425938], 1h
	jmp	L_00409F67
L_00409FBE:
	pusha
	mov	eax, [ebp+8h]
	mov	[L_00425928], eax
	push	offset L_0040F9D6
	push	dword ptr 0h
	push	dword ptr 0Ch
	push	dword ptr 3F2h
	push	dword ptr [L_00425928]
	call	SendDlgItemMessageA
	push	dword ptr 80h
	push	dword ptr [L_00425924]
	call	LoadIconA
	push	eax
	push	dword ptr 80h
	push	dword ptr 80h
	push	dword ptr [ebp+8h]
	call	SendMessageA
	push	offset L_00425958
	push	dword ptr [ebp+8h]
	call	GetWindowRect
	call	GetDesktopWindow
	push	offset L_00425968
	push	eax
	call	GetWindowRect
	push	dword ptr 0h
	mov	eax, [L_00425964]
	sub	eax, [L_0042595C]
	mov	[L_00425954], eax
	push	eax
	mov	eax, [L_00425960]
	sub	eax, [L_00425958]
	mov	[L_00425950], eax
	push	eax
	mov	eax, [L_00425974]
	sub	eax, [L_00425954]
	shr	eax, 1
	push	eax
	mov	eax, [L_00425970]
	sub	eax, [L_00425950]
	shr	eax, 1
	push	eax
	push	dword ptr [ebp+8h]
	call	MoveWindow
	push	dword ptr 401h
	push	dword ptr 402h
	push	dword ptr 401h
	push	dword ptr [ebp+8h]
	call	CheckRadioButton
	push	dword ptr 3FDh
	push	dword ptr 3FDh
	push	dword ptr 3FCh
	push	dword ptr [ebp+8h]
	call	CheckRadioButton
	push	dword ptr 0h
	push	dword ptr 406h
	push	dword ptr [ebp+8h]
	call	CheckDlgButton
	popa
	mov	eax, 1h
	leave
	ret	word ptr 10h
L_0040A0AF:
	cmp	dword ptr [L_00425934], 1h
	jz	L_00409F67
	pusha
	mov	dword ptr [L_00425934], 1h
	push	dword ptr 40h
	push	offset L_0040F791
	push	offset L_0040F797
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	dword ptr [L_00425934], 0h
	jmp	L_00409F67
L_0040A0EA:
	cmp	dword ptr [L_0042593C], 1h
	jz	L_00409F67
	pusha
	mov	dword ptr [L_0042593C], 1h
	popa
	jmp	L_00409F41
L_0040A108:
	push	eax
	push	dword ptr 0h
	push	dword ptr 0Ch
	push	dword ptr 3F2h
	push	dword ptr [L_00425928]
	call	SendDlgItemMessageA
	ret

CODE ENDS

DATA SEGMENT PARA PUBLIC USE32 "DATA"

L_0040B000 LABEL DWORD
	db	8Bh, 54h, 24h, 04h, 53h, 8Bh, 02h, 56h, 0A3h, 0ACh, 28h, 8Eh, 00h, 8Dh, 5Ah, 04h
	db	8Bh, 03h, 55h, 83h, 0C2h, 08h, 0A3h, 48h, 62h, 8Fh, 00h, 31h, 0C0h, 31h, 0C9h, 90h
	db	8Bh, 1Ah, 40h, 89h, 99h, 0E0h, 0A4h, 6Fh, 00h, 8Bh, 5Ah, 04h, 89h, 99h, 0E4h, 0A4h
	db	6Fh, 00h, 8Bh, 5Ah, 08h, 89h, 99h, 0E8h, 0A4h, 6Fh, 00h, 0D9h, 42h, 0Ch, 0D9h, 99h
	db	0ECh, 0A4h, 6Fh, 00h, 0D9h, 42h, 10h, 0D9h, 99h, 0F0h, 0A4h, 6Fh, 00h, 0D9h, 42h, 14h
	db	0D9h, 99h, 0F4h, 0A4h, 6Fh, 00h, 0D9h, 42h, 18h, 0D9h, 99h, 0F8h, 0A4h, 6Fh, 00h, 0D9h
	db	42h, 1Ch, 0D9h, 99h, 0FCh, 0A4h, 6Fh, 00h, 0D9h, 42h, 20h, 0D9h, 99h, 00h, 0A5h, 6Fh
	db	00h, 0D9h, 42h, 24h, 0D9h, 99h, 04h, 0A5h, 6Fh, 00h, 0D9h, 42h, 28h, 0D9h, 99h, 08h
	db	0A5h, 6Fh, 00h, 0D9h, 42h, 2Ch, 0D9h, 99h, 0Ch, 0A5h, 6Fh, 00h, 0D9h, 42h, 30h, 0D9h
	db	99h, 10h, 0A5h, 6Fh, 00h, 0D9h, 42h, 34h, 0D9h, 99h, 14h, 0A5h, 6Fh, 00h, 0D9h, 42h
	db	38h, 0D9h, 99h, 18h, 0A5h, 6Fh, 00h, 0D9h, 42h, 3Ch, 0D9h, 99h, 1Ch, 0A5h, 6Fh, 00h
	db	0D9h, 42h, 40h, 0D9h, 99h, 20h, 0A5h, 6Fh, 00h, 0D9h, 42h, 44h, 0D9h, 99h, 24h, 0A5h
	db	6Fh, 00h, 0D9h, 42h, 48h, 0D9h, 99h, 28h, 0A5h, 6Fh, 00h, 0D9h, 42h, 4Ch, 0D9h, 99h
	db	2Ch, 0A5h, 6Fh, 00h, 0D9h, 42h, 50h, 0D9h, 99h, 30h, 0A5h, 6Fh, 00h, 0D9h, 42h, 54h
	db	0D9h, 99h, 34h, 0A5h, 6Fh, 00h, 0D9h, 42h, 58h, 0D9h, 99h, 38h, 0A5h, 6Fh, 00h, 0D9h
	db	42h, 5Ch, 0D9h, 99h, 3Ch, 0A5h, 6Fh, 00h, 0D9h, 42h, 60h, 0D9h, 99h, 40h, 0A5h, 6Fh
	db	00h, 0D9h, 42h, 64h, 0D9h, 99h, 44h, 0A5h, 6Fh, 00h, 0D9h, 42h, 68h, 0D9h, 99h, 48h
	db	0A5h, 6Fh, 00h, 0D9h, 42h, 6Ch, 0D9h, 99h, 4Ch, 0A5h, 6Fh, 00h, 8Bh, 5Ah, 70h, 89h
	db	99h, 50h, 0A5h, 6Fh, 00h, 8Bh, 5Ah, 74h, 89h, 99h, 54h, 0A5h, 6Fh, 00h, 8Ah, 5Ah
	db	78h, 88h, 99h, 58h, 0A5h, 6Fh, 00h, 8Ah, 5Ah, 79h, 88h, 99h, 59h, 0A5h, 6Fh, 00h
	db	8Ah, 5Ah, 7Ah, 88h, 99h, 5Ah, 0A5h, 6Fh, 00h, 8Ah, 5Ah, 7Bh, 88h, 99h, 5Bh, 0A5h
	db	6Fh, 00h, 8Ah, 5Ah, 7Ch, 88h, 99h, 5Ch, 0A5h, 6Fh, 00h, 8Ah, 5Ah, 7Dh, 88h, 99h
	db	5Dh, 0A5h, 6Fh, 00h, 8Ah, 5Ah, 7Eh, 83h, 0EAh, 80h, 88h, 99h, 5Eh, 0A5h, 6Fh, 00h
	db	83h, 0E9h, 80h, 83h, 0F8h, 08h, 0Fh, 8Ch, 0A4h, 0FEh, 0FFh, 0FFh, 31h, 0D2h, 31h, 0C0h
	db	8Bh, 88h, 0E0h, 0A4h, 6Fh, 00h, 85h, 0C9h, 74h, 2Dh, 8Bh, 35h, 04h, 2Ch, 8Fh, 00h
	db	49h, 89h, 0F3h, 8Bh, 5Bh, 04h, 0Fh, 0B6h, 1Ch, 0Bh, 81h, 0E3h, 80h, 00h, 00h, 00h
	db	74h, 04h, 31h, 0DBh, 0EBh, 0Bh, 8Dh, 1Ch, 49h, 0C1h, 0E3h, 05h, 8Dh, 1Ch, 8Bh, 03h
	db	1Eh, 89h, 98h, 0E0h, 0A4h, 6Fh, 00h, 8Bh, 98h, 0E4h, 0A4h, 6Fh, 00h, 85h, 0DBh, 74h
	db	2Dh, 8Bh, 35h, 28h, 0Eh, 88h, 00h, 4Bh, 89h, 0F1h, 8Bh, 49h, 04h, 0Fh, 0B6h, 0Ch
	db	19h, 81h, 0E1h, 80h, 00h, 00h, 00h, 74h, 07h, 31h, 0DBh, 0EBh, 0Bh, 8Dh, 40h, 00h
	db	69h, 0DBh, 9Ch, 01h, 00h, 00h, 03h, 1Eh, 89h, 98h, 0E4h, 0A4h, 6Fh, 00h, 8Bh, 98h
	db	50h, 0A5h, 6Fh, 00h, 85h, 0DBh, 74h, 2Ah, 8Bh, 35h, 0DCh, 30h, 94h, 00h, 4Bh, 89h
	db	0F1h, 8Bh, 49h, 04h, 0Fh, 0B6h, 0Ch, 19h, 81h, 0E1h, 80h, 00h, 00h, 00h, 74h, 04h
	db	31h, 0DBh, 0EBh, 08h, 69h, 0DBh, 0A8h, 05h, 00h, 00h, 03h, 1Eh, 89h, 98h, 50h, 0A5h
	db	6Fh, 00h, 42h, 83h, 0E8h, 80h, 83h, 0FAh, 08h, 0Fh, 8Ch, 51h, 0FFh, 0FFh, 0FFh, 31h
	db	0DBh, 83h, 3Dh, 0ACh, 28h, 8Eh, 00h, 00h, 7Eh, 40h, 31h, 0EDh, 0BEh, 0E0h, 0A4h, 6Fh
	db	00h, 0B9h, 0BEh, 0CDh, 95h, 00h, 56h, 6Ah, 04h, 0E8h, 0A2h, 70h, 03h, 00h, 89h, 85h
	db	0E8h, 0A4h, 6Fh, 00h, 8Bh, 85h, 0E8h, 0A4h, 6Fh, 00h, 85h, 0C0h, 7Ch, 0Dh, 0B9h, 0BEh
	db	0CDh, 95h, 00h, 6Ah, 01h, 50h, 0E8h, 0D5h, 70h, 03h, 00h, 43h, 83h, 0EEh, 80h, 83h
	db	0EDh, 80h, 3Bh, 1Dh, 0ACh, 28h, 8Eh, 00h, 7Ch, 0C7h, 83h, 3Dh, 0A0h, 10h, 60h, 00h
	db	00h, 75h, 06h, 0FFh, 15h, 0A8h, 10h, 60h, 00h, 5Dh, 5Eh, 5Bh, 0C3h, 00h, 00h, 00h
L_0040B290 LABEL DWORD
	db	55h, 89h, 0E5h, 56h, 57h, 81h, 0ECh, 80h, 00h, 00h, 00h, 0B8h, 0CCh, 0CCh, 0CCh, 0CCh
	db	8Dh, 3Ch, 24h, 0B9h, 20h, 00h, 00h, 00h, 0F3h, 0ABh, 0C7h, 05h, 0E0h, 2Bh, 8Eh, 00h
	db	00h, 00h, 00h, 00h, 0C7h, 45h, 84h, 00h, 00h, 00h, 00h, 0C7h, 45h, 88h, 00h, 00h
	db	00h, 00h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh, 00h, 00h, 00h, 00h, 0C7h, 45h, 8Ch, 00h
	db	00h, 00h, 00h, 0C7h, 45h, 90h, 00h, 00h, 00h, 00h, 0C7h, 45h, 94h, 00h, 00h, 00h
	db	00h, 0C7h, 45h, 98h, 00h, 00h, 00h, 00h, 0C7h, 45h, 9Ch, 00h, 00h, 00h, 00h, 0C7h
	db	45h, 0A0h, 00h, 00h, 00h, 00h, 0C7h, 45h, 0A4h, 00h, 00h, 00h, 00h, 0C7h, 45h, 0A8h
	db	00h, 00h, 00h, 00h, 0C7h, 85h, 7Ch, 0FFh, 0FFh, 0FFh, 00h, 00h, 00h, 00h, 0C7h, 45h
	db	0ACh, 00h, 00h, 00h, 00h, 0C7h, 45h, 0B0h, 00h, 00h, 00h, 00h, 0C7h, 45h, 0B4h, 00h
	db	00h, 00h, 00h, 0C7h, 45h, 0B8h, 00h, 00h, 00h, 00h, 0C7h, 45h, 0BCh, 00h, 00h, 00h
	db	00h, 0C7h, 45h, 0C0h, 00h, 00h, 00h, 00h, 0C7h, 45h, 0C4h, 00h, 00h, 00h, 00h, 0C7h
	db	45h, 0C8h, 00h, 00h, 00h, 00h, 0C7h, 45h, 0CCh, 00h, 00h, 00h, 00h, 0C7h, 45h, 0D0h
	db	00h, 00h, 00h, 00h, 0C7h, 45h, 0D4h, 00h, 00h, 00h, 00h, 0C7h, 45h, 0D8h, 00h, 00h
	db	00h, 00h, 0C7h, 45h, 0DCh, 00h, 00h, 00h, 00h, 8Dh, 4Dh, 0E0h, 0E8h, 0BFh, 0EDh, 0FFh
	db	0FFh, 0A1h, 38h, 12h, 94h, 00h, 89h, 45h, 80h, 0E8h, 62h, 39h, 0F0h, 0FFh, 8Dh, 45h
	db	88h, 50h, 8Dh, 45h, 0DCh, 50h, 0E8h, 15h, 0Eh, 00h, 00h, 59h, 59h, 3Ch, 00h, 75h
	db	09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 8Bh, 45h, 88h, 50h, 0E8h, 6Dh
	db	13h, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch, 71h, 00h, 8Bh, 45h, 0DCh, 50h, 0E8h, 6Dh
	db	0Eh, 00h, 00h, 83h, 0C4h, 0Ch, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh, 28h, 5Ch, 71h, 00h
	db	83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 30h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 10h, 8Bh, 0B5h
	db	78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 84h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh
	db	0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 14h, 15h, 94h, 00h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh
	db	0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 2Ch, 0ADh, 6Fh, 00h, 0A5h, 83h, 85h
	db	78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 30h, 0ADh, 6Fh, 00h
	db	0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 34h
	db	0ADh, 6Fh, 00h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh
	db	0FFh, 0BFh, 64h, 2Ch, 8Fh, 00h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h
	db	78h, 0FFh, 0FFh, 0FFh, 0BFh, 0E4h, 30h, 94h, 00h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 0A6h, 0CDh, 95h, 00h, 0A4h, 83h, 85h, 78h
	db	0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 0C8h, 0CDh, 95h, 00h, 0A4h
	db	83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 6Ah, 00h, 0E8h
	db	6Ch, 23h, 0F0h, 0FFh, 59h, 05h, 0D4h, 00h, 00h, 00h, 89h, 0C7h, 66h, 0A5h, 83h, 85h
	db	78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 48h, 5Bh, 88h, 00h
	db	0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 20h
	db	2Ch, 8Fh, 00h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh
	db	0FFh, 0BFh, 0B4h, 2Ch, 8Eh, 00h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h
	db	78h, 0FFh, 0FFh, 0FFh, 0BFh, 4Ch, 2Ch, 8Eh, 00h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 0ECh, 12h, 94h, 00h, 0A5h, 83h, 85h, 78h
	db	0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 0C8h, 76h, 5Fh, 00h, 0A5h
	db	83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 0CCh, 76h
	db	5Fh, 00h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh
	db	0BFh, 0D0h, 76h, 5Fh, 00h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h
	db	0FFh, 0FFh, 0FFh, 0BFh, 0ECh, 0CCh, 95h, 00h, 66h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 70h, 0CCh, 95h, 00h, 66h, 0A5h, 83h, 85h
	db	78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 80h, 0CCh, 95h, 00h
	db	66h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh
	db	20h, 25h, 8Fh, 00h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh
	db	0FFh, 0FFh, 8Dh, 7Dh, 0E0h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h
	db	0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0E0h, 83h, 0C7h, 04h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0E0h, 83h, 0C7h, 08h, 0A5h, 83h, 85h
	db	78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0E0h, 83h, 0C7h
	db	0Ch, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh
	db	7Dh, 0E0h, 83h, 0C7h, 10h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h
	db	0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0E0h, 83h, 0C7h, 14h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 6Ch, 62h, 8Fh, 00h, 0A5h, 83h, 85h, 78h
	db	0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 0D0h, 0ADh, 6Fh, 00h, 0A5h
	db	83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0BFh, 58h, 0AEh
	db	6Fh, 00h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 68h, 7Ch, 16h, 61h, 00h, 0E8h
	db	0Ch, 50h, 0E7h, 0FFh, 59h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 8Ch, 0A5h, 83h
	db	85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 45h, 8Ch, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh
	db	0E8h, 6Bh, 2Dh, 0ECh, 0FFh, 59h, 59h, 8Bh, 45h, 8Ch, 50h, 0E8h, 0B0h, 10h, 00h, 00h
	db	59h, 01h, 85h, 78h, 0FFh, 0FFh, 0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh
	db	50h, 0E8h, 0AAh, 0Bh, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh
	db	65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 8Bh, 45h, 88h, 50h, 0E8h, 81h, 10h, 00h, 00h, 59h
	db	'Ph(\q'
	db	00h, 8Bh, 45h, 0DCh, 50h, 0E8h, 81h, 0Bh, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h
	db	09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	28h, 5Ch, 71h, 00h, 68h, 90h, 16h, 61h, 00h, 0E8h, 7Dh, 4Fh, 0E7h, 0FFh, 59h, 8Bh
	db	0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 90h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h
	db	8Bh, 45h, 90h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 0FCh, 1Ch, 0F1h, 0FFh, 59h
	db	59h, 8Bh, 45h, 90h, 50h, 0E8h, 21h, 10h, 00h, 00h, 59h, 01h, 85h, 78h, 0FFh, 0FFh
	db	0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 1Bh, 0Bh, 00h, 00h
	db	83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h
	db	8Bh, 45h, 88h, 50h, 0E8h, 0F2h, 0Fh, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch, 71h, 00h
	db	8Bh, 45h, 0DCh, 50h, 0E8h, 0F2h, 0Ah, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h
	db	0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh, 28h
	db	5Ch, 71h, 00h, 68h, 0A4h, 16h, 61h, 00h, 0E8h, 0EEh, 4Eh, 0E7h, 0FFh, 59h, 8Bh, 0B5h
	db	78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0A4h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh
	db	45h, 0A4h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 5Dh, 7Ah, 0E9h, 0FFh, 59h, 59h
	db	8Bh, 45h, 0A4h, 50h, 0E8h, 92h, 0Fh, 00h, 00h, 59h, 01h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 8Ch, 0Ah, 00h, 00h, 83h
	db	0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 8Bh
	db	45h, 88h, 50h, 0E8h, 63h, 0Fh, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch, 71h, 00h, 8Bh
	db	45h, 0DCh, 50h, 0E8h, 63h, 0Ah, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h
	db	00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh, 28h, 5Ch
	db	71h, 00h, 68h, 0B8h, 16h, 61h, 00h, 0E8h, 5Fh, 4Eh, 0E7h, 0FFh, 59h, 8Bh, 0B5h, 78h
	db	0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 94h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 45h
	db	94h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 0CEh, 0Bh, 0F1h, 0FFh, 59h, 59h, 8Bh
	db	45h, 94h, 50h, 0E8h, 03h, 0Fh, 00h, 00h, 59h, 01h, 85h, 78h, 0FFh, 0FFh, 0FFh, 6Ah
	db	04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 0FDh, 09h, 00h, 00h, 83h, 0C4h
	db	0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 8Bh, 45h
	db	88h, 50h, 0E8h, 0D4h, 0Eh, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch, 71h, 00h, 8Bh, 45h
	db	0DCh, 50h, 0E8h, 0D4h, 09h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h
	db	8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh, 28h, 5Ch, 71h
	db	00h, 0E8h, 0A5h, 0ABh, 0FCh, 0FFh, 0E8h, 10h, 0AEh, 0F2h, 0FFh, 68h, 0CCh, 16h, 61h, 00h
	db	0E8h, 0C6h, 4Dh, 0E7h, 0FFh, 59h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 98h, 0A5h
	db	83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 45h, 98h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh
	db	0FFh, 0E8h, 45h, 15h, 0F1h, 0FFh, 59h, 59h, 8Bh, 45h, 98h, 50h, 0E8h, 6Ah, 0Eh, 00h
	db	00h, 59h, 01h, 85h, 78h, 0FFh, 0FFh, 0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h
	db	0DCh, 50h, 0E8h, 64h, 09h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h
	db	8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 8Bh, 45h, 88h, 50h, 0E8h, 3Bh, 0Eh, 00h, 00h
	db	'YPh(\q'
	db	00h, 8Bh, 45h, 0DCh, 50h, 0E8h, 3Bh, 09h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h
	db	09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	28h, 5Ch, 71h, 00h, 68h, 0E0h, 16h, 61h, 00h, 0E8h, 37h, 4Dh, 0E7h, 0FFh, 59h, 8Bh
	db	0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 9Ch, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h
	db	8Bh, 45h, 9Ch, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0B9h, 54h, 67h, 8Fh, 00h, 0E8h
	db	0B1h, 0D4h, 0E9h, 0FFh, 8Bh, 45h, 9Ch, 50h, 0E8h, 0D8h, 0Dh, 00h, 00h, 59h, 01h, 85h
	db	78h, 0FFh, 0FFh, 0FFh, 68h, 0F0h, 16h, 61h, 00h, 0E8h, 0F7h, 4Ch, 0E7h, 0FFh, 59h, 6Ah
	db	04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 0C7h, 08h, 00h, 00h, 83h, 0C4h
	db	0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 8Bh, 45h
	db	88h, 50h, 0E8h, 9Eh, 0Dh, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch, 71h, 00h, 8Bh, 45h
	db	0DCh, 50h, 0E8h, 9Eh, 08h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h
	db	8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh, 28h, 5Ch, 71h
	db	00h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0A0h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh
	db	0FFh, 04h, 8Bh, 45h, 0A0h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 0A4h, 43h, 0FBh
	db	0FFh, 59h, 59h, 8Bh, 45h, 0A0h, 50h, 0E8h, 49h, 0Dh, 00h, 00h, 59h, 01h, 85h, 78h
	db	0FFh, 0FFh, 0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 43h, 08h
	db	00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh
	db	5Dh, 0C3h, 8Bh, 45h, 88h, 50h, 0E8h, 1Ah, 0Dh, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch
	db	71h, 00h, 8Bh, 45h, 0DCh, 50h, 0E8h, 1Ah, 08h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h
	db	75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh
	db	0FFh, 28h, 5Ch, 71h, 00h, 68h, 04h, 17h, 61h, 00h, 0E8h, 16h, 4Ch, 0E7h, 0FFh, 59h
	db	8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0A8h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	04h, 8Bh, 45h, 0A8h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 0A5h, 2Dh, 0EAh, 0FFh
	db	59h, 59h, 8Bh, 45h, 0A8h, 50h, 0E8h, 0BAh, 0Ch, 00h, 00h, 59h, 01h, 85h, 78h, 0FFh
	db	0FFh, 0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 0B4h, 07h, 00h
	db	00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh
	db	0C3h, 8Bh, 45h, 88h, 50h, 0E8h, 8Bh, 0Ch, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch, 71h
	db	00h, 8Bh, 45h, 0DCh, 50h, 0E8h, 8Bh, 07h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h
	db	09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	28h, 5Ch, 71h, 00h, 68h, 18h, 17h, 61h, 00h, 0E8h, 87h, 4Bh, 0E7h, 0FFh, 59h, 8Bh
	db	0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0ACh, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h
	db	8Bh, 45h, 0ACh, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0B9h, 20h, 2Ah, 73h, 00h, 0E8h
	db	0D1h, 0EEh, 0E9h, 0FFh, 8Bh, 45h, 0ACh, 50h, 0E8h, 28h, 0Ch, 00h, 00h, 59h, 01h, 85h
	db	78h, 0FFh, 0FFh, 0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 22h
	db	07h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh
	db	5Eh, 5Dh, 0C3h, 8Bh, 45h, 88h, 50h, 0E8h, 0F9h, 0Bh, 00h, 00h, 59h, 50h, 68h, 28h
	db	5Ch, 71h, 00h, 8Bh, 45h, 0DCh, 50h, 0E8h, 0F9h, 06h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch
	db	00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh
	db	0FFh, 0FFh, 28h, 5Ch, 71h, 00h, 68h, 2Ch, 17h, 61h, 00h, 0E8h, 0F5h, 4Ah, 0E7h, 0FFh
	db	59h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0B0h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh
	db	0FFh, 04h, 8Bh, 45h, 0B0h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 44h, 58h, 0EAh
	db	0FFh, 59h, 59h, 8Bh, 45h, 0B0h, 50h, 0E8h, 99h, 0Bh, 00h, 00h, 59h, 01h, 85h, 78h
	db	0FFh, 0FFh, 0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 93h, 06h
	db	00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh
	db	5Dh, 0C3h, 8Bh, 45h, 88h, 50h, 0E8h, 6Ah, 0Bh, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch
	db	71h, 00h, 8Bh, 45h, 0DCh, 50h, 0E8h, 6Ah, 06h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h
	db	75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh
	db	0FFh, 28h, 5Ch, 71h, 00h, 68h, 40h, 17h, 61h, 00h, 0E8h, 66h, 4Ah, 0E7h, 0FFh, 59h
	db	8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0B4h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	04h, 8Bh, 45h, 0B4h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 0C5h, 5Bh, 0F1h, 0FFh
	db	59h, 59h, 8Bh, 45h, 0B4h, 50h, 0E8h, 0Ah, 0Bh, 00h, 00h, 59h, 01h, 85h, 78h, 0FFh
	db	0FFh, 0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 04h, 06h, 00h
	db	00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh
	db	0C3h, 8Bh, 45h, 88h, 50h, 0E8h, 0DBh, 0Ah, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch, 71h
	db	00h, 8Bh, 45h, 0DCh, 50h, 0E8h, 0DBh, 05h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h
	db	09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	28h, 5Ch, 71h, 00h, 68h, 58h, 17h, 61h, 00h, 0E8h, 0D7h, 49h, 0E7h, 0FFh, 59h, 8Bh
	db	0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0B8h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h
	db	8Bh, 45h, 0B8h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 56h, 75h, 0F2h, 0FFh, 59h
	db	59h, 8Bh, 45h, 0B8h, 50h, 0E8h, 7Bh, 0Ah, 00h, 00h, 59h, 01h, 85h, 78h, 0FFh, 0FFh
	db	0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 75h, 05h, 00h, 00h
	db	83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h
	db	8Bh, 45h, 88h, 50h, 0E8h, 4Ch, 0Ah, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch, 71h, 00h
	db	8Bh, 45h, 0DCh, 50h, 0E8h, 4Ch, 05h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h
	db	0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh, 28h
	db	5Ch, 71h, 00h, 68h, 68h, 17h, 61h, 00h, 0E8h, 48h, 49h, 0E7h, 0FFh, 59h, 8Bh, 0B5h
	db	78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0BCh, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh
	db	45h, 0BCh, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 77h, 2Ch, 0F3h, 0FFh, 59h, 59h
	db	8Bh, 45h, 0BCh, 50h, 0E8h, 0ECh, 09h, 00h, 00h, 59h, 01h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 0E6h, 04h, 00h, 00h, 83h
	db	0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 8Bh
	db	45h, 88h, 50h, 0E8h, 0BDh, 09h, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch, 71h, 00h, 8Bh
	db	45h, 0DCh, 50h, 0E8h, 0BDh, 04h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h
	db	00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh, 28h, 5Ch
	db	71h, 00h, 68h, 7Ch, 17h, 61h, 00h, 0E8h, 0B9h, 48h, 0E7h, 0FFh, 59h, 8Bh, 0B5h, 78h
	db	0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0C0h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 45h
	db	0C0h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 0C8h, 1Ch, 0FBh, 0FFh, 59h, 59h, 8Bh
	db	45h, 0C0h, 50h, 0E8h, 5Dh, 09h, 00h, 00h, 59h, 01h, 85h, 78h, 0FFh, 0FFh, 0FFh, 0E8h
	db	01h, 0AFh, 0F7h, 0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 52h
	db	04h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh
	db	5Eh, 5Dh, 0C3h, 8Bh, 45h, 88h, 50h, 0E8h, 29h, 09h, 00h, 00h, 59h, 50h, 68h, 28h
	db	5Ch, 71h, 00h, 8Bh, 45h, 0DCh, 50h, 0E8h, 29h, 04h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch
	db	00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh
	db	0FFh, 0FFh, 28h, 5Ch, 71h, 00h, 68h, 98h, 17h, 61h, 00h, 0E8h, 25h, 48h, 0E7h, 0FFh
	db	59h, 8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0C4h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh
	db	0FFh, 04h, 8Bh, 45h, 0C4h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 84h, 0E5h, 0F2h
	db	0FFh, 59h, 59h, 8Bh, 45h, 0C4h, 50h, 0E8h, 0C9h, 08h, 00h, 00h, 59h, 01h, 85h, 78h
	db	0FFh, 0FFh, 0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 0C3h, 03h
	db	00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh
	db	5Dh, 0C3h, 8Bh, 45h, 88h, 50h, 0E8h, 9Ah, 08h, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch
	db	71h, 00h, 8Bh, 45h, 0DCh, 50h, 0E8h, 9Ah, 03h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h
	db	75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh
	db	0FFh, 28h, 5Ch, 71h, 00h, 68h, 0ACh, 17h, 61h, 00h, 0E8h, 96h, 47h, 0E7h, 0FFh, 59h
	db	8Bh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0C8h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	04h, 8Bh, 45h, 0C8h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 25h, 0AFh, 0FEh, 0FFh
	db	59h, 59h, 8Bh, 45h, 0C8h, 50h, 0E8h, 3Ah, 08h, 00h, 00h, 59h, 01h, 85h, 78h, 0FFh
	db	0FFh, 0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 34h, 03h, 00h
	db	00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh
	db	0C3h, 8Bh, 45h, 88h, 50h, 0E8h, 0Bh, 08h, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch, 71h
	db	00h, 8Bh, 45h, 0DCh, 50h, 0E8h, 0Bh, 03h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h
	db	09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	28h, 5Ch, 71h, 00h, 68h, 0CCh, 17h, 61h, 00h, 0E8h, 07h, 47h, 0E7h, 0FFh, 59h, 8Bh
	db	0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0CCh, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h
	db	8Bh, 45h, 0CCh, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0Fh, 0B6h, 0Dh, 61h, 0CDh, 95h
	db	00h, 69h, 0C9h, 3Ch, 01h, 00h, 00h, 81h, 0C1h, 0F0h, 12h, 94h, 00h, 0E8h, 43h, 0F4h
	db	0F0h, 0FFh, 8Bh, 45h, 0CCh, 50h, 0E8h, 9Ah, 07h, 00h, 00h, 59h, 01h, 85h, 78h, 0FFh
	db	0FFh, 0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 94h, 02h, 00h
	db	00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh
	db	0C3h, 8Bh, 45h, 88h, 50h, 0E8h, 6Bh, 07h, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch, 71h
	db	00h, 8Bh, 45h, 0DCh, 50h, 0E8h, 6Bh, 02h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h
	db	09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	28h, 5Ch, 71h, 00h, 68h, 0E4h, 17h, 61h, 00h, 0E8h, 67h, 46h, 0E7h, 0FFh, 59h, 8Bh
	db	0B5h, 78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0D0h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h
	db	8Bh, 45h, 0D0h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 06h, 9Fh, 0F1h, 0FFh, 59h
	db	59h, 8Bh, 45h, 0D0h, 50h, 0E8h, 0Bh, 07h, 00h, 00h, 59h, 01h, 85h, 78h, 0FFh, 0FFh
	db	0FFh, 6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 05h, 02h, 00h, 00h
	db	83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h
	db	8Bh, 45h, 88h, 50h, 0E8h, 0DCh, 06h, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch, 71h, 00h
	db	8Bh, 45h, 0DCh, 50h, 0E8h, 0DCh, 01h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h
	db	0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh, 28h
	db	5Ch, 71h, 00h, 68h, 0F4h, 17h, 61h, 00h, 0E8h, 0D8h, 45h, 0E7h, 0FFh, 59h, 8Bh, 0B5h
	db	78h, 0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0D4h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh
	db	45h, 0D4h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 57h, 9Ah, 0E7h, 0FFh, 59h, 59h
	db	8Bh, 45h, 0D4h, 50h, 0E8h, 7Ch, 06h, 00h, 00h, 59h, 01h, 85h, 78h, 0FFh, 0FFh, 0FFh
	db	6Ah, 04h, 8Dh, 45h, 88h, 50h, 8Bh, 45h, 0DCh, 50h, 0E8h, 76h, 01h, 00h, 00h, 83h
	db	0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 8Bh
	db	45h, 88h, 50h, 0E8h, 4Dh, 06h, 00h, 00h, 59h, 50h, 68h, 28h, 5Ch, 71h, 00h, 8Bh
	db	45h, 0DCh, 50h, 0E8h, 4Dh, 01h, 00h, 00h, 83h, 0C4h, 0Ch, 3Ch, 00h, 75h, 09h, 0B0h
	db	00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h, 0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh, 28h, 5Ch
	db	71h, 00h, 68h, 10h, 18h, 61h, 00h, 0E8h, 49h, 45h, 0E7h, 0FFh, 59h, 8Bh, 0B5h, 78h
	db	0FFh, 0FFh, 0FFh, 8Dh, 7Dh, 0D8h, 0A5h, 83h, 85h, 78h, 0FFh, 0FFh, 0FFh, 04h, 8Bh, 45h
	db	0D8h, 50h, 0FFh, 0B5h, 78h, 0FFh, 0FFh, 0FFh, 0E8h, 48h, 0DBh, 0F5h, 0FFh, 59h, 59h, 8Bh
	db	45h, 0D8h, 50h, 0E8h, 0EDh, 05h, 00h, 00h, 59h, 01h, 85h, 78h, 0FFh, 0FFh, 0FFh, 0A0h
	db	4Ch, 2Eh, 5Fh, 00h, 50h, 0B9h, 0BEh, 0CDh, 95h, 00h, 0E8h, 16h, 0B0h, 0FEh, 0FFh, 0A0h
	db	48h, 2Eh, 5Fh, 00h, 50h, 0B9h, 0BEh, 0CDh, 95h, 00h, 0E8h, 0D6h, 0AFh, 0FEh, 0FFh, 8Bh
	db	45h, 0DCh, 50h, 0E8h, 3Dh, 01h, 00h, 00h, 59h, 3Ch, 00h, 75h, 13h, 0C7h, 05h, 60h
	db	2Ch, 8Eh, 00h, 06h, 00h, 00h, 00h, 0B0h, 00h, 8Dh, 65h, 0F8h, 5Fh, 5Eh, 5Dh, 0C3h
	db	0C7h, 85h, 78h, 0FFh, 0FFh, 0FFh, 00h, 00h, 00h, 00h, 0E8h, 36h, 01h, 00h, 00h, 68h
	db	28h, 18h, 61h, 00h, 0E8h, 0BCh, 44h, 0E7h, 0FFh, 59h, 83h, 3Dh, 78h, 15h, 61h, 00h
	db	00h, 75h, 06h, 0FFh, 15h, 80h, 15h, 61h, 00h, 0B0h, 01h, 8Dh, 65h, 0F8h, 5Fh, 5Eh
	db	5Dh, 0C3h, 00h, 00h, 00h
L_0040C1A0 LABEL DWORD
	db	4Dh, 5Ah, 50h, 00h, 02h, 00h, 00h, 00h, 04h, 00h, 0Fh, 00h, 0FFh, 0FFh, 00h, 00h
	db	0B8h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 40h, 00h, 1Ah, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 01h, 00h, 00h
	db	0BAh, 10h, 00h, 0Eh, 1Fh, 0B4h, 09h, 0CDh, 21h, 0B8h, 01h, 4Ch, 0CDh, 21h, 90h, 90h
	db	'This program must be run under Win32'
	db	0Dh, 0Ah, 24h, 37h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 50h, 45h, 00h, 00h
	db	4Ch, 01h, 04h, 00h, 65h, 59h, 65h, 73h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	0E0h, 00h, 8Eh, 81h, 0Bh, 01h, 02h, 19h, 00h, 0Ah, 00h, 00h, 00h, 10h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 10h, 00h, 00h, 00h, 10h, 00h, 00h, 00h, 20h, 00h, 00h
	db	00h, 00h, 40h, 00h, 00h, 10h, 00h, 00h, 00h, 02h, 00h, 00h, 01h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 03h, 00h, 0Ah, 00h, 00h, 00h, 00h, 00h, 00h, 90h, 00h, 00h
	db	00h, 04h, 00h, 00h, 00h, 00h, 00h, 00h, 02h, 00h, 00h, 00h, 00h, 00h, 10h, 00h
	db	00h, 20h, 00h, 00h, 00h, 00h, 10h, 00h, 00h, 10h, 00h, 00h, 00h, 00h, 00h, 00h
	db	10h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 70h, 00h, 00h
	db	0CAh, 01h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 80h, 00h, 00h
	db	94h, 01h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 2Eh, 74h, 65h, 78h, 74h, 00h, 00h, 00h, 00h, 10h, 00h, 00h
	db	00h, 10h, 00h, 00h, 00h, 0Ah, 00h, 00h, 00h, 04h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 20h, 00h, 00h, 60h, 2Eh, 64h, 61h, 74h
	db	61h, 00h, 00h, 00h, 00h, 50h, 00h, 00h, 00h, 20h, 00h, 00h, 00h, 0Ch, 00h, 00h
	db	00h, 0Eh, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	40h, 00h, 00h, 0C0h, 2Eh, 72h, 64h, 61h, 74h, 61h, 00h, 00h, 00h, 10h, 00h, 00h
	db	00h, 70h, 00h, 00h, 00h, 02h, 00h, 00h, 00h, 1Ah, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 40h, 00h, 00h, 0C0h, 2Eh, 72h, 65h, 6Ch
	db	6Fh, 63h, 00h, 00h, 00h, 10h, 00h, 00h, 00h, 80h, 00h, 00h, 00h, 02h, 00h, 00h
	db	00h, 1Ch, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	40h, 00h, 00h, 50h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
L_0040C450 LABEL DWORD
	db	'Safedisc2Cleaner (c) bOOls eYe, waste_me & r!sc boolseye.cjb.net'
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	33h, 0EDh, 81h, 0F5h, 25h, 0A4h, 21h, 21h, 0C7h, 05h, 48h, 2Eh, 40h, 00h, 1Fh, 00h
	db	01h, 00h, 33h, 0C0h, 0A3h, 44h, 65h, 40h, 00h, 81h, 0C5h, 26h, 0A4h, 21h, 21h, 0BFh
	db	88h, 22h, 40h, 00h, 32h, 0C0h, 38h, 47h, 0FFh, 75h, 03h, 4Fh, 0EBh, 0F8h, 81h, 0EFh
	db	88h, 21h, 40h, 00h, 89h, 3Dh, 8Ch, 65h, 40h, 00h, 68h, 80h, 00h, 00h, 00h, 68h
	db	88h, 21h, 40h, 00h, 0E8h, 0B8h, 08h, 00h, 00h, 6Ah, 00h, 68h, 80h, 00h, 00h, 00h
	db	6Ah, 03h, 6Ah, 00h, 6Ah, 00h, 68h, 00h, 00h, 00h, 80h, 68h, 88h, 21h, 40h, 00h
	db	0E8h, 6Ch, 08h, 00h, 00h, 83h, 0F8h, 0FFh, 0Fh, 84h, 0FDh, 06h, 00h, 00h, 0A3h, 78h
	db	65h, 40h, 00h, 6Ah, 00h, 50h, 0E8h, 68h, 08h, 00h, 00h, 0A3h, 70h, 65h, 40h, 00h
	db	05h, 00h, 00h, 01h, 00h, 25h, 00h, 00h, 0FFh, 3Fh, 0A3h, 5Ch, 65h, 40h, 00h, 6Ah
	db	04h, 68h, 00h, 10h, 00h, 00h, 50h, 6Ah, 00h, 0E8h, 6Fh, 08h, 00h, 00h, 0A3h, 58h
	db	65h, 40h, 00h, 85h, 0C0h, 0Fh, 84h, 0Ah, 07h, 00h, 00h, 6Ah, 00h, 68h, 7Ch, 65h
	db	40h, 00h, 0FFh, 35h, 70h, 65h, 40h, 00h, 50h, 0FFh, 35h, 78h, 65h, 40h, 00h, 0E8h
	db	5Bh, 08h, 00h, 00h, 0FFh, 35h, 78h, 65h, 40h, 00h, 0E8h, 08h, 08h, 00h, 00h, 0A1h
	db	70h, 65h, 40h, 00h, 39h, 05h, 7Ch, 65h, 40h, 00h, 0Fh, 85h, 0DCh, 06h, 00h, 00h
	db	8Bh, 35h, 58h, 65h, 40h, 00h, 8Bh, 0DEh, 03h, 1Dh, 70h, 65h, 40h, 00h, 83h, 0EBh
	db	04h, 66h, 81h, 3Eh, 4Dh, 5Ah, 0Fh, 85h, 94h, 06h, 00h, 00h, 03h, 76h, 3Ch, 3Bh
	db	0F3h, 0Fh, 87h, 89h, 06h, 00h, 00h, 81h, 3Eh, 50h, 45h, 00h, 00h, 0Fh, 85h, 7Dh
	db	06h, 00h, 00h, 89h, 35h, 74h, 65h, 40h, 00h, 8Bh, 7Eh, 54h, 03h, 3Dh, 58h, 65h
	db	40h, 00h, 0Fh, 0B7h, 4Eh, 06h, 89h, 0Dh, 60h, 65h, 40h, 00h, 8Bh, 46h, 34h, 0A3h
	db	68h, 65h, 40h, 00h, 03h, 46h, 28h, 0A3h, 6Ch, 65h, 40h, 00h, 3Ch, 56h, 0Fh, 85h
	db	0A0h, 06h, 00h, 00h, 81h, 0C6h, 0F8h, 00h, 00h, 00h, 89h, 35h, 64h, 65h, 40h, 00h
	db	'h8,@'
	db	00h, 68h, 0F0h, 2Bh, 40h, 00h, 6Ah, 00h, 6Ah, 00h, 6Ah, 04h, 6Ah, 00h, 6Ah, 00h
	db	6Ah, 00h
L_0040C706 LABEL DWORD
	db	6Ah, 00h, 68h, 88h
L_0040C70A LABEL DWORD
	db	21h, 40h, 00h, 0E8h, 7Dh, 07h, 00h, 00h, 0A1h, 6Ch, 65h, 40h, 00h, 05h, 5Ah, 0Fh
	db	00h, 00h, 0A3h, 40h, 65h, 40h, 00h, 6Ah, 00h, 6Ah, 02h, 68h, 00h, 20h, 40h, 00h
	db	50h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 83h, 07h, 00h, 00h, 0FFh, 35h, 3Ch, 2Ch
	db	40h, 00h, 0E8h, 5Ah, 07h, 00h, 00h, 68h, 48h, 2Eh, 40h, 00h, 0FFh, 35h, 3Ch, 2Ch
	db	40h, 00h, 0E8h, 38h, 07h, 00h, 00h, 85h, 0C0h, 0Fh, 84h, 53h, 06h, 00h, 00h, 0A1h
	db	00h, 2Fh, 40h, 00h, 3Bh, 05h, 40h, 65h, 40h, 00h, 74h, 0Ch, 68h, 00h, 01h, 00h
	db	00h, 0E8h, 37h, 07h, 00h, 00h, 0EBh, 0CFh, 8Bh, 1Dh, 0F8h, 2Eh, 40h, 00h, 89h, 1Dh
	db	80h, 65h, 40h, 00h, 81h, 0C3h, 0C5h, 5Fh, 00h, 00h, 6Ah, 00h, 6Ah, 02h, 68h, 00h
	db	20h, 40h, 00h, 53h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 20h, 07h, 00h, 00h, 6Ah
	db	00h, 6Ah, 02h, 68h, 03h, 20h, 40h, 00h, 0FFh, 35h, 40h, 65h, 40h, 00h, 0FFh, 35h
	db	38h, 2Ch, 40h, 00h, 0E8h, 06h, 07h, 00h, 00h, 89h, 1Dh, 40h, 65h, 40h, 00h, 68h
	db	48h, 2Eh, 40h, 00h, 0FFh, 35h, 3Ch, 2Ch, 40h, 00h, 0E8h, 0C0h, 06h, 00h, 00h, 85h
	db	0C0h, 0Fh, 84h, 0E5h, 05h, 00h, 00h, 0A1h, 00h, 2Fh, 40h, 00h, 3Bh, 05h, 40h, 65h
	db	40h, 00h, 74h, 0Ch, 68h, 00h, 01h, 00h, 00h, 0E8h, 0BFh, 06h, 00h, 00h, 0EBh, 0CFh
	db	8Bh, 1Dh, 80h, 65h, 40h, 00h, 81h, 0C3h, 04h, 38h, 0Ch, 00h, 6Ah, 00h, 6Ah, 04h
	db	68h, 84h, 65h, 40h, 00h, 53h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 8Ah, 06h, 00h
	db	00h, 0A1h, 80h, 65h, 40h, 00h, 8Bh, 1Dh, 84h, 65h, 40h, 00h, 01h, 05h, 0Bh, 20h
	db	40h, 00h, 81h, 0C3h, 05h, 38h, 01h, 00h, 6Ah, 00h, 6Ah, 52h, 68h, 09h, 20h, 40h
	db	00h, 53h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 82h, 06h, 00h, 00h, 6Ah, 00h, 6Ah
	db	02h, 68h, 07h, 20h, 40h, 00h, 0FFh, 35h, 40h, 65h, 40h, 00h, 0FFh, 35h, 38h, 2Ch
	db	40h, 00h, 0E8h, 68h, 06h, 00h, 00h, 83h, 0C3h, 4Bh, 89h, 1Dh, 40h, 65h, 40h, 00h
	db	'hH.@'
	db	00h, 0FFh, 35h, 3Ch, 2Ch, 40h, 00h, 0E8h, 1Fh, 06h, 00h, 00h, 85h, 0C0h, 0Fh, 84h
	db	4Eh, 05h, 00h, 00h, 0A1h, 00h, 2Fh, 40h, 00h, 3Bh, 05h, 40h, 65h, 40h, 00h, 74h
	db	0Ch, 68h, 00h, 01h, 00h, 00h, 0E8h, 1Eh, 06h, 00h, 00h, 0EBh, 0CFh, 6Ah, 00h, 68h
	db	80h, 00h, 00h, 00h, 68h, 48h, 42h, 40h, 00h, 0FFh, 35h, 0Bh, 20h, 40h, 00h, 0FFh
	db	'58,@'
	db	00h, 0E8h, 0EDh, 05h, 00h, 00h, 6Ah, 00h, 6Ah, 30h, 68h, 0C8h, 42h, 40h, 00h, 0FFh
	db	35h, 0A8h, 42h, 40h, 00h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 0D3h, 05h, 00h, 00h
	db	0A1h, 48h, 42h, 40h, 00h, 85h, 0C0h, 0Fh, 84h, 42h, 02h, 00h, 00h, 8Bh, 1Dh, 84h
	db	65h, 40h, 00h, 81h, 0C3h, 19h, 0BEh, 02h, 00h, 6Ah, 00h, 6Ah, 04h, 68h, 0F8h, 4Eh
	db	40h, 00h, 53h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 0A5h, 05h, 00h, 00h, 8Bh, 1Dh
	db	0F8h, 4Eh, 40h, 00h, 6Ah, 00h, 68h, 00h, 04h, 00h, 00h, 68h, 0F8h, 42h, 40h, 00h
	db	53h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 87h, 05h, 00h, 00h, 81h, 0C3h, 55h, 05h
	db	00h, 00h, 6Ah, 00h, 68h, 00h, 04h, 00h, 00h, 68h, 0F8h, 46h, 40h, 00h, 53h, 0FFh
	db	'58,@'
	db	00h, 0E8h, 69h, 05h, 00h, 00h, 81h, 0C3h, 55h, 05h, 00h, 00h, 6Ah, 00h, 68h, 00h
	db	04h, 00h, 00h, 68h, 0F8h, 4Ah, 40h, 00h, 53h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h
	db	4Bh, 05h, 00h, 00h, 0BFh, 0F8h, 42h, 40h, 00h, 0B8h, 0E0h, 94h, 0FEh, 9Ch, 35h, 0E9h
	db	3Fh, 8Ah, 0D7h, 35h, 2Eh, 0D5h, 67h, 0A1h, 35h, 0FCh, 1Bh, 3Eh, 0ABh, 35h, 36h, 0A2h
	db	42h, 3Dh, 0B9h, 0FFh, 01h, 00h, 00h, 31h, 04h, 8Fh, 49h, 79h, 0FAh, 0A1h, 0ACh, 42h
	db	40h, 00h, 33h, 05h, 0B0h, 42h, 40h, 00h, 33h, 05h, 0B4h, 42h, 40h, 00h, 33h, 05h
	db	0B8h, 42h, 40h, 00h, 0B9h, 0FFh, 01h, 00h, 00h, 31h, 04h, 8Fh, 49h, 79h, 0FAh, 0BFh
	db	0F8h, 46h, 40h, 00h, 0BEh, 48h, 42h, 40h, 00h, 0B9h, 0F8h, 03h, 00h, 00h, 0ADh, 93h
	db	0ADh, 31h, 1Ch, 39h, 31h, 44h, 39h, 04h, 83h, 0E9h, 08h, 79h, 0F4h, 0B9h, 0F8h, 03h
	db	00h, 00h, 0ADh, 93h, 0ADh, 31h, 1Ch, 39h, 31h, 44h, 39h, 04h, 83h, 0E9h, 08h, 79h
	db	0F4h, 0BFh, 0F8h, 42h, 40h, 00h, 0B9h, 0F0h, 07h, 00h, 00h, 8Bh, 06h, 31h, 04h, 39h
	db	8Bh, 46h, 04h, 31h, 44h, 39h, 04h, 8Bh, 46h, 08h, 31h, 44h, 39h, 08h, 8Bh, 46h
	db	0Ch, 31h, 44h, 39h, 0Ch, 83h, 0E9h, 10h, 79h, 0E1h, 83h, 0C6h, 10h, 0B9h, 0F0h, 07h
	db	00h, 00h, 8Bh, 06h, 31h, 04h, 39h, 8Bh, 46h, 04h, 31h, 44h, 39h, 04h, 8Bh, 46h
	db	08h, 31h, 44h, 39h, 08h, 8Bh, 46h, 0Ch, 31h, 44h, 39h, 0Ch, 83h, 0E9h, 10h, 79h
	db	0E1h, 83h, 0C6h, 10h, 0BFh, 0F8h, 46h, 40h, 00h, 0B9h, 0F8h, 03h, 00h, 00h, 0ADh, 93h
	db	0ADh, 31h, 1Ch, 39h, 31h, 44h, 39h, 04h, 83h, 0E9h, 08h, 79h, 0F4h, 0B9h, 0F8h, 03h
	db	00h, 00h, 0ADh, 93h, 0ADh, 31h, 1Ch, 0Fh, 31h, 44h, 0Fh, 04h, 83h, 0E9h, 08h, 79h
	db	0F4h, 0BFh, 0F8h, 42h, 40h, 00h, 0B9h, 0F0h, 07h, 00h, 00h, 8Bh, 06h, 31h, 04h, 0Fh
	db	8Bh, 46h, 04h, 31h, 44h, 0Fh, 04h, 8Bh, 46h, 08h, 31h, 44h, 0Fh, 08h, 8Bh, 46h
	db	0Ch, 31h, 44h, 0Fh, 0Ch, 83h, 0E9h, 10h, 79h, 0E1h, 83h, 0C6h, 10h, 0B9h, 0F0h, 07h
	db	00h, 00h, 8Bh, 06h, 31h, 04h, 0Fh, 8Bh, 46h, 04h, 31h, 44h, 0Fh, 04h, 8Bh, 46h
	db	08h, 31h, 44h, 0Fh, 08h, 8Bh, 46h, 0Ch, 31h, 44h, 0Fh, 0Ch, 83h, 0E9h, 10h, 79h
	db	0E1h, 0BEh, 0C8h, 42h, 40h, 00h, 0B9h, 0F8h, 07h, 00h, 00h, 0ADh, 93h, 0ADh, 31h, 1Ch
	db	0Fh, 31h, 44h, 0Fh, 04h, 83h, 0E9h, 08h, 79h, 0F4h, 0B9h, 0F8h, 07h, 00h, 00h, 0ADh
	db	93h, 0ADh, 31h, 1Ch, 0Fh, 31h, 44h, 0Fh, 04h, 83h, 0E9h, 08h, 79h, 0F4h, 0B9h, 0F0h
	db	07h, 00h, 00h, 8Bh, 06h, 31h, 04h, 0Fh, 8Bh, 46h, 04h, 31h, 44h, 0Fh, 04h, 8Bh
	db	46h, 08h, 31h, 44h, 0Fh, 08h, 8Bh, 46h, 0Ch, 31h, 44h, 0Fh, 0Ch, 83h, 0E9h, 10h
	db	79h, 0E1h, 83h, 0C6h, 10h, 0B9h, 0F0h, 07h, 00h, 00h, 8Bh, 06h, 31h, 04h, 0Fh, 8Bh
	db	46h, 04h, 31h, 44h, 0Fh, 04h, 8Bh, 46h, 08h, 31h, 44h, 0Fh, 08h, 8Bh, 46h, 0Ch
	db	31h, 44h, 0Fh, 0Ch, 83h, 0E9h, 10h, 79h, 0E1h, 0EBh, 33h, 0BEh, 0F0h, 23h, 40h, 00h
	db	0BFh, 0F8h, 42h, 40h, 00h, 0B9h, 00h, 04h, 00h, 00h, 0F3h, 0A4h, 0BEh, 0F0h, 27h, 40h
	db	00h, 0BFh, 0F8h, 46h, 40h, 00h, 0B9h, 00h, 04h, 00h, 00h, 0F3h, 0A4h, 0BEh, 0F0h, 23h
	db	40h, 00h, 0BFh, 0F8h, 4Ah, 40h, 00h, 0B9h, 00h, 04h, 00h, 00h, 0F3h, 0A4h, 0BFh, 0FCh
	db	4Eh, 40h, 00h, 0B9h, 80h, 00h, 00h, 00h, 0B8h, 0A5h, 0A5h, 0A5h, 0A5h, 0F3h, 0ABh, 0B8h
	db	0F8h, 03h, 03h, 00h, 03h, 05h, 84h, 65h, 40h, 00h, 0A3h, 44h, 65h, 40h, 00h, 8Bh
	db	1Dh, 84h, 65h, 40h, 00h, 0E8h, 5Ah, 02h, 00h, 00h, 6Ah, 00h, 6Ah, 50h, 68h, 48h
	db	32h, 40h, 00h, 50h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 10h, 03h, 00h, 00h, 0A1h
	db	68h, 32h, 40h, 00h, 0C1h, 0E0h, 02h, 6Ah, 00h, 50h, 68h, 0FCh, 4Eh, 40h, 00h, 0FFh
	db	35h, 8Ch, 32h, 40h, 00h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 13h, 03h, 00h, 00h
	db	0BFh, 0FCh, 4Eh, 40h, 00h, 0B9h, 80h, 00h, 00h, 00h, 0B8h, 0A5h, 0A5h, 0A5h, 0A5h, 0F3h
	db	0ABh, 0B8h, 88h, 97h, 0Bh, 00h, 03h, 05h, 80h, 65h, 40h, 00h, 0A3h, 44h, 65h, 40h
	db	00h, 8Bh, 1Dh, 80h, 65h, 40h, 00h, 0E8h, 0F8h, 01h, 00h, 00h, 6Ah, 00h, 6Ah, 50h
	db	'hH2@'
	db	00h, 50h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 0AEh, 02h, 00h, 00h, 0A1h, 68h, 32h
	db	40h, 00h, 0C1h, 0E0h, 02h, 6Ah, 00h, 50h, 68h, 0FCh, 4Eh, 40h, 00h, 0FFh, 35h, 8Ch
	db	32h, 40h, 00h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 0B1h, 02h, 00h, 00h, 8Bh, 1Dh
	db	80h, 65h, 40h, 00h, 81h, 0C3h, 0B0h, 47h, 0Ch, 00h, 6Ah, 00h, 6Ah, 04h, 68h, 0FCh
	db	60h, 40h, 00h, 53h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 6Ch, 02h, 00h, 00h, 6Ah
	db	00h, 6Ah, 10h, 68h, 0FCh, 60h, 40h, 00h, 0FFh, 35h, 0FCh, 60h, 40h, 00h, 0FFh, 35h
	db	38h, 2Ch, 40h, 00h, 0E8h, 52h, 02h, 00h, 00h, 8Bh, 1Dh, 08h, 61h, 40h, 00h, 83h
	db	0C3h, 20h, 6Ah, 00h, 6Ah, 30h, 68h, 0FCh, 60h, 40h, 00h, 53h, 0FFh, 35h, 38h, 2Ch
	db	40h, 00h, 0E8h, 34h, 02h, 00h, 00h, 6Ah, 00h, 68h, 00h, 04h, 00h, 00h, 68h, 0F8h
	db	42h, 40h, 00h, 0FFh, 35h, 00h, 61h, 40h, 00h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h
	db	3Bh, 02h, 00h, 00h, 6Ah, 00h, 68h, 00h, 04h, 00h, 00h, 68h, 0F8h, 46h, 40h, 00h
	db	0FFh, 35h, 10h, 61h, 40h, 00h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 1Eh, 02h, 00h
	db	00h, 6Ah, 00h, 68h, 00h, 04h, 00h, 00h, 68h, 0F8h, 4Ah, 40h, 00h, 0FFh, 35h, 20h
	db	61h, 40h, 00h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 01h, 02h, 00h, 00h, 6Ah, 00h
	db	6Ah, 02h, 68h, 05h, 20h, 40h, 00h, 0FFh, 35h, 40h, 65h, 40h, 00h, 0FFh, 35h, 38h
	db	2Ch, 40h, 00h, 0E8h, 0E7h, 01h, 00h, 00h, 68h, 00h, 80h, 00h, 00h, 0FFh, 35h, 5Ch
	db	65h, 40h, 00h, 0FFh, 35h, 58h, 65h, 40h, 00h, 0E8h, 0CBh, 01h, 00h, 00h, 0FFh, 35h
	db	78h, 65h, 40h, 00h, 0E8h, 84h, 01h, 00h, 00h, 6Ah, 00h, 0E8h, 83h, 01h, 00h, 00h
	db	6Ah, 00h, 68h, 5Bh, 20h, 40h, 00h, 50h, 6Ah, 00h, 0E8h, 0BCh, 01h, 00h, 00h, 0EBh
	db	0C7h, 0BEh, 78h, 20h, 40h, 00h, 0BFh, 48h, 2Ch, 40h, 00h, 0B9h, 0Ch, 00h, 00h, 00h
	db	0F3h, 0A4h, 0BEh, 88h, 21h, 40h, 00h, 8Bh, 0Dh, 8Ch, 65h, 40h, 00h, 0F3h, 0A4h, 0B8h
	db	48h, 2Ch, 40h, 00h, 0EBh, 0CAh, 0BEh, 88h, 21h, 40h, 00h, 0BFh, 48h, 2Ch, 40h, 00h
	db	8Bh, 0Dh, 8Ch, 65h, 40h, 00h, 0F3h, 0A4h, 0BEh, 85h, 20h, 40h, 00h, 0B9h, 19h, 00h
	db	00h, 00h, 0F3h, 0A4h, 0B8h, 48h, 2Ch, 40h, 00h, 0EBh, 0A5h, 0B8h, 9Eh, 20h, 40h, 00h
	db	0EBh, 9Eh, 0BEh, 0B6h, 20h, 40h, 00h, 0BFh, 48h, 2Ch, 40h, 00h, 0B9h, 11h, 00h, 00h
	db	00h, 0F3h, 0A4h, 0BEh, 88h, 21h, 40h, 00h, 8Bh, 0Dh, 8Ch, 65h, 40h, 00h, 0F3h, 0A4h
	db	0B8h, 48h, 2Ch, 40h, 00h, 0E9h, 76h, 0FFh, 0FFh, 0FFh, 0BEh, 88h, 21h, 40h, 00h, 0BFh
	db	48h, 2Ch, 40h, 00h, 8Bh, 0Dh, 8Ch, 65h, 40h, 00h, 0F3h, 0A4h, 0BEh, 0C8h, 20h, 40h
	db	00h, 0B9h, 2Ah, 00h, 00h, 00h, 0F3h, 0A4h, 0B8h, 48h, 2Ch, 40h, 00h, 0E9h, 4Eh, 0FFh
	db	0FFh, 0FFh, 0B8h, 0F2h, 20h, 40h, 00h, 0E9h, 44h, 0FFh, 0FFh, 0FFh, 0B8h, 43h, 21h, 40h
	db	00h, 0E9h, 3Ah, 0FFh, 0FFh, 0FFh, 0B8h, 69h, 21h, 40h, 00h, 0E9h, 30h, 0FFh, 0FFh, 0FFh
	db	0A1h, 44h, 65h, 40h, 00h, 6Ah, 00h, 68h, 80h, 00h, 00h, 00h, 68h, 48h, 32h, 40h
	db	00h, 50h, 0FFh, 35h, 38h, 2Ch, 40h, 00h, 0E8h, 0AEh, 00h, 00h, 00h, 8Bh, 15h, 0C0h
	db	32h, 40h, 00h, 8Bh, 35h, 7Ch, 32h, 40h, 00h, 81h, 0F6h, 03h, 00h, 15h, 0FFh, 52h
	db	8Bh, 15h, 50h, 32h, 40h, 00h, 6Bh, 0D2h, 0Ah, 33h, 0D6h, 8Bh, 0F2h, 5Ah, 60h, 0BEh
	db	48h, 32h, 40h, 00h, 8Bh, 7Eh, 08h, 0BBh, 03h, 00h, 15h, 0FFh, 31h, 5Eh, 14h, 8Bh
	db	0CFh, 0C1h, 0E1h, 02h, 31h, 4Eh, 14h, 31h, 5Eh, 44h, 8Bh, 0CFh, 6Bh, 0C9h, 0Dh, 31h
	db	'ND1^p'
	db	8Bh, 0CFh, 6Bh, 0C9h, 16h, 31h, 4Eh, 70h, 61h, 0A1h, 8Ch, 32h, 40h, 00h, 0A3h, 50h
	db	65h, 40h, 00h, 0A1h, 5Ch, 32h, 40h, 00h, 25h, 00h, 00h, 00h, 40h, 85h, 0C0h, 74h
	db	0Ch, 0A1h, 0B8h, 32h, 40h, 00h, 89h, 14h, 85h, 0FCh, 4Eh, 40h, 00h, 0A1h, 50h, 65h
	db	40h, 00h, 0A3h, 44h, 65h, 40h, 00h, 85h, 0C0h, 0Fh, 85h, 5Ch, 0FFh, 0FFh, 0FFh, 8Bh
	db	0C6h, 0C3h, 0FFh, 25h, 80h, 70h, 40h, 00h, 0FFh, 25h, 84h, 70h, 40h, 00h, 0FFh, 25h
	db	88h, 70h, 40h, 00h, 0FFh, 25h, 8Ch, 70h, 40h, 00h, 0FFh, 25h, 90h, 70h, 40h, 00h
	db	0FFh, 25h, 94h, 70h, 40h, 00h, 0FFh, 25h, 98h, 70h, 40h, 00h, 0FFh, 25h, 9Ch, 70h
	db	40h, 00h, 0FFh, 25h, 0A0h, 70h, 40h, 00h, 0FFh, 25h, 0A4h, 70h, 40h, 00h, 0FFh, 25h
	db	0A8h, 70h, 40h, 00h, 0FFh, 25h, 0ACh, 70h, 40h, 00h, 0FFh, 25h, 0B0h, 70h, 40h, 00h
	db	0FFh, 25h, 0B4h, 70h, 40h, 00h, 0FFh, 25h, 0BCh, 70h, 40h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 0EBh, 0FEh, 00h, 89h, 45h, 90h, 90h, 83h, 0C4h, 60h, 0BFh, 80h, 68h, 0Ch, 00h
	db	57h, 0E8h, 8Fh, 58h, 0FFh, 0FFh, 83h, 0C4h, 04h, 83h, 0C7h, 60h, 0E8h, 74h, 0AFh, 0FFh
	db	0FFh, 83h, 0C0h, 04h, 0ABh, 0E8h, 0Bh, 1Dh, 0FFh, 0FFh, 8Bh, 0D8h, 53h, 0E8h, 0D3h, 0E7h
	db	0FFh, 0FFh, 83h, 0C4h, 04h, 0ABh, 53h, 0E8h, 0D9h, 0E8h, 0FFh, 0FFh, 83h, 0C4h, 04h, 0ABh
	db	53h, 0E8h, 0FFh, 0EBh, 0FFh, 0FFh, 83h, 0C4h, 04h, 0ABh, 53h, 0E8h, 0D5h, 0E9h, 0FFh, 0FFh
	db	83h, 0C4h, 04h, 0ABh, 61h, 0EBh, 0FEh, 0E9h, 77h, 00h, 00h, 00h, 53h, 44h, 20h, 32h
	db	'.60.52 No-CD Loader v1.1'
	db	00h, 43h, 61h, 6Eh, 6Eh, 6Fh, 74h, 20h, 6Fh, 70h, 65h, 6Eh, 20h, 00h, 20h, 69h
	db	's not a valid PE file.'
	db	00h, 43h, 61h, 6Eh, 6Eh, 6Fh, 74h, 20h, 61h, 6Ch, 6Ch, 6Fh, 63h, 61h, 74h, 65h
	db	' memory!'
	db	00h, 43h, 61h, 6Eh, 6Eh, 6Fh, 74h, 20h, 72h, 65h, 61h, 64h, 20h, 66h, 72h, 6Fh
	db	6Dh, 20h, 00h, 20h, 69h, 73h, 20h, 6Eh, 6Fh, 74h, 20h, 70h, 72h, 6Fh, 74h, 65h
	db	'cted with SafeDisc 2.60.52 .'
	db	00h, 55h, 6Eh, 61h, 62h, 6Ch, 65h, 20h, 74h, 6Fh, 20h, 67h, 65h, 74h, 20h, 6Dh
	db	'ain DLLs image base.'
	db	0Ah, 50h, 6Ch, 65h, 61h, 73h, 65h, 20h, 67h, 65h, 74h, 20h, 61h, 6Ch, 6Ch, 20h
	db	'required DLL''s and try again.'
	db	00h, 55h, 6Eh, 61h, 62h, 6Ch, 65h, 20h, 74h, 6Fh, 20h, 67h, 65h, 74h, 20h, 73h
	db	'econd DLLs image base.'
	db	00h, 55h, 6Eh, 61h, 62h, 6Ch, 65h, 20h, 74h, 6Fh, 20h, 67h, 65h, 74h, 20h, 69h
	db	'nitial keys!'
	db	00h, 87h, 0DBh, 90h
L_0040D128 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
L_0040D228 LABEL DWORD
	db	00h
L_0040D229 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h
L_0040D390 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
L_0040D790 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	44h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	3Ch, 70h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 0C4h, 70h, 00h, 00h
	db	80h, 70h, 00h, 00h, 78h, 70h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	0D1h, 70h, 00h, 00h, 0BCh, 70h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 0DCh, 70h, 00h, 00h
	db	0EAh, 70h, 00h, 00h, 0F8h, 70h, 00h, 00h, 06h, 71h, 00h, 00h, 14h, 71h, 00h, 00h
	db	28h, 71h, 00h, 00h, 3Ah, 71h, 00h, 00h, 4Eh, 71h, 00h, 00h, 5Eh, 71h, 00h, 00h
	db	74h, 71h, 00h, 00h, 7Ch, 71h, 00h, 00h, 8Ch, 71h, 00h, 00h, 9Ah, 71h, 00h, 00h
	db	0B0h, 71h, 00h, 00h, 00h, 00h, 00h, 00h, 0BCh, 71h, 00h, 00h, 00h, 00h, 00h, 00h
	db	0DCh, 70h, 00h, 00h, 0EAh, 70h, 00h, 00h, 0F8h, 70h, 00h, 00h, 06h, 71h, 00h, 00h
	db	14h, 71h, 00h, 00h, 28h, 71h, 00h, 00h, 3Ah, 71h, 00h, 00h, 4Eh, 71h, 00h, 00h
	db	5Eh, 71h, 00h, 00h, 74h, 71h, 00h, 00h, 7Ch, 71h, 00h, 00h, 8Ch, 71h, 00h, 00h
	db	9Ah, 71h, 00h, 00h, 0B0h, 71h, 00h, 00h, 00h, 00h, 00h, 00h, 0BCh, 71h, 00h, 00h
	db	00h, 00h, 00h, 00h, 4Bh, 45h, 52h, 4Eh, 45h, 4Ch, 33h, 32h, 2Eh, 64h, 6Ch, 6Ch
	db	00h, 55h, 53h, 45h, 52h, 33h, 32h, 2Eh, 64h, 6Ch, 6Ch, 00h, 00h, 00h, 43h, 72h
	db	'eateFileA'
	db	00h, 00h, 00h, 43h, 6Ch, 6Fh, 73h, 65h, 48h, 61h, 6Eh, 64h, 6Ch, 65h, 00h, 00h
	db	00h, 45h, 78h, 69h, 74h, 50h, 72h, 6Fh, 63h, 65h, 73h, 73h, 00h, 00h, 00h, 47h
	db	'etFileSize'
	db	00h, 00h, 00h, 47h, 65h, 74h, 54h, 68h, 72h, 65h, 61h, 64h, 43h, 6Fh, 6Eh, 74h
	db	65h, 78h, 74h, 00h, 00h, 00h, 00h, 43h, 72h, 65h, 61h, 74h, 65h, 50h, 72h, 6Fh
	db	'cessA'
	db	00h, 00h, 00h, 00h, 52h, 65h, 61h, 64h, 50h, 72h, 6Fh, 63h, 65h, 73h, 73h, 4Dh
	db	'emory'
	db	00h, 00h, 00h, 52h, 65h, 73h, 75h, 6Dh, 65h, 54h, 68h, 72h, 65h, 61h, 64h, 00h
	db	00h, 00h, 00h, 53h, 65h, 74h, 46h, 69h, 6Ch, 65h, 41h, 74h, 74h, 72h, 69h, 62h
	db	'utesA'
	db	00h, 00h, 00h, 00h, 53h, 6Ch, 65h, 65h, 70h, 00h, 00h, 00h, 56h, 69h, 72h, 74h
	db	'ualAlloc'
	db	00h, 00h, 00h, 00h, 56h, 69h, 72h, 74h, 75h, 61h, 6Ch, 46h, 72h, 65h, 65h, 00h
	db	00h, 00h, 57h, 72h, 69h, 74h, 65h, 50h, 72h, 6Fh, 63h, 65h, 73h, 73h, 4Dh, 65h
	db	'mory'
	db	00h, 00h, 00h, 00h, 52h, 65h, 61h, 64h, 46h, 69h, 6Ch, 65h, 00h, 00h, 00h, 00h
	db	'MessageBoxA'
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 10h, 00h, 00h, 94h, 01h, 00h, 00h, 0Ah
	db	30h, 15h, 30h, 20h, 30h, 30h, 30h, 36h, 30h, 40h, 30h, 5Ch, 30h, 6Fh, 30h, 7Ch
	db	30h, 8Bh, 30h, 9Fh, 30h, 0AEh, 30h, 0B4h, 30h, 0BBh, 30h, 0C6h, 30h, 0D0h, 30h, 0D6h
	db	30h, 0E2h, 30h, 0EAh, 30h, 15h, 31h, 1Eh, 31h, 28h, 31h, 30h, 31h, 38h, 31h, 4Ch
	db	'1Q1V1'
L_0040DDDE LABEL DWORD
	db	'i1s1}1'
	db	86h, 31h, 8Dh, 31h, 98h, 31h, 0A2h, 31h, 0A8h, 31h, 0BAh, 31h, 0C0h, 31h, 0D4h, 31h
	db	0DAh, 31h, 0E9h, 31h, 0F0h, 31h, 0FEh, 31h, 04h, 32h, 0Ah, 32h, 15h, 32h, 1Ah, 32h
	db	' 22282L2[2b2l2r2x2'
	db	87h, 32h, 8Eh, 32h, 9Ch, 32h, 0A2h, 32h, 0A8h, 32h, 0B6h, 32h, 0BBh, 32h, 0C1h, 32h
	db	0D3h, 32h, 0D9h, 32h, 0F3h, 32h, 0F9h, 32h, 0FFh, 32h, 0Dh, 33h, 13h, 33h, 19h, 33h
	db	'#313@3G3R3^3e3|3'
	db	83h, 33h, 9Ah, 33h, 0A1h, 33h, 0ABh, 33h, 0D4h, 33h, 0DAh, 33h, 0E0h, 33h, 0E6h, 33h
	db	0F6h, 33h, 0FBh, 33h, 28h, 34h, 7Bh, 34h, 0A8h, 34h, 0F8h, 34h, 72h, 35h, 77h, 35h
	db	83h, 35h, 88h, 35h, 94h, 35h, 99h, 35h, 0A5h, 35h, 0BCh, 35h, 0C1h, 35h, 0C7h, 35h
	db	0D5h, 35h, 0DCh, 35h, 0E6h, 35h, 0F1h, 35h, 0F7h, 35h, 0FDh, 35h, 07h, 36h, 1Eh, 36h
	db	'#6)676>6H6S6Y6_6j6y6'
	db	80h, 36h, 8Eh, 36h, 94h, 36h, 9Ah, 36h, 0A5h, 36h, 0B1h, 36h, 0B8h, 36h, 0C9h, 36h
	db	0CFh, 36h, 0D5h, 36h, 0E6h, 36h, 0ECh, 36h, 0F2h, 36h, 03h, 37h, 09h, 37h, 0Fh, 37h
	db	1Dh, 37h, 23h, 37h, 29h, 37h, 39h, 37h, 3Fh, 37h, 4Ah, 37h, 5Dh, 37h, 6Ch, 37h
	db	'q7}7'
	db	83h, 37h, 8Ah, 37h, 91h, 37h, 96h, 37h, 9Ch, 37h, 0A3h, 37h, 0AFh, 37h, 0B6h, 37h
	db	0BDh, 37h, 0C2h, 37h, 0CEh, 37h, 0D4h, 37h, 0DBh, 37h, 0E5h, 37h, 0EAh, 37h, 0F0h, 37h
	db	0F7h, 37h, 03h, 38h, 0Dh, 38h, 17h, 38h, 21h, 38h, 2Bh, 38h, 37h, 38h, 3Eh, 38h
	db	'I8O8\8j8'
	db	99h, 38h, 9Eh, 38h, 0A3h, 38h, 0B1h, 38h, 0B8h, 38h, 0BDh, 38h, 0C2h, 38h, 0D3h, 38h
	db	0D9h, 38h, 0DFh, 38h, 0E5h, 38h, 0EBh, 38h, 0F1h, 38h, 0F7h, 38h, 0FDh, 38h, 03h, 39h
	db	09h, 39h, 0Fh, 39h, 15h, 39h, 1Bh, 39h, 21h, 39h, 27h, 39h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
L_0040DFA0 LABEL DWORD
	db	0ABh, 4Ah, 21h, 00h, 0DBh, 0Bh, 5Ch, 91h, 06h, 60h, 0B8h, 0Eh, 8Dh, 0F1h, 0C3h, 10h
	db	0DEh, 0F9h, 18h, 3Fh, 61h, 0Ah, 73h, 48h, 0D2h, 0F3h, 0B5h, 0B7h, 29h, 05h, 1Eh, 0ACh
	db	0DEh, 9Ch, 0F2h, 0FCh, 0F0h, 2Dh, 09h, 0A4h, 84h, 50h, 0EFh, 0D0h, 87h, 0BCh, 0EEh, 0B4h
	db	0ECh, 56h, 0E6h, 0E2h, 02h, 0AFh, 12h, 0E5h, 7Eh, 0Ah, 0C8h, 8Dh, 55h, 7Ch, 84h, 02h
	db	0EAh, 0CCh, 0CBh, 30h, 1Ah, 0FBh, 0C7h, 59h, 0A3h, 60h, 1Fh, 50h, 16h, 0D1h, 3Eh, 1Eh
	db	0B2h, 0BCh, 0E8h, 0F5h, 10h, 31h, 0A0h, 08h, 0C4h, 0FAh, 0BAh, 63h, 20h, 0CDh, 0BAh, 95h
	db	73h, 0BFh, 0FAh, 0E9h, 06h, 49h, 63h, 62h, 0Fh, 0DAh, 0BFh, 73h, 0C7h, 0B7h, 46h, 0BCh
	db	10h, 29h, 0FBh, 0Dh, 0F8h, 2Eh, 72h, 3Eh, 0F2h, 54h, 50h, 0CCh, 9Dh, 6Fh, 0F4h, 27h
	db	5Fh, 12h, 0DCh, 6Dh, 84h, 5Ah, 3Ch, 55h, 8Ah, 0A3h, 38h, 3Dh, 1Eh, 57h, 6Ah, 0E5h
	db	0EAh, 0A9h, 0E7h, 09h, 0CBh, 0F3h, 99h, 5Bh, 0F8h, 3Fh, 0E7h, 0B6h, 3Ch, 0C2h, 0CDh, 95h
	db	1Fh, 0F2h, 43h, 93h, 1Bh, 0F7h, 0Bh, 6Eh, 6Ch, 34h, 5Bh, 7Ah, 44h, 0A5h, 3Eh, 0D9h
	db	0FDh, 0BFh, 05h, 0BBh, 0C9h, 25h, 77h, 23h, 67h, 0A8h, 0EDh, 2Dh, 9Ah, 0Ah, 0A2h, 1Bh
	db	0D9h, 0AAh, 15h, 0F9h, 33h, 0B2h, 1Eh, 25h, 7Bh, 0B7h, 9Ch, 77h, 8Eh, 4Bh, 61h, 09h
	db	0A6h, 0E6h, 0B1h, 60h, 5Ch, 47h, 32h, 0B2h, 8Bh, 0FFh, 0C2h, 0DAh, 62h, 0D6h, 59h, 0C0h
	db	76h, 0C4h, 9Eh, 90h, 01h, 1Dh, 54h, 0D2h, 0C8h, 00h, 0D7h, 14h, 57h, 0AFh, 4Fh, 42h
	db	2Dh, 0BFh, 6Ch, 0BFh, 06h, 66h, 72h, 70h, 42h, 07h, 0FDh, 0C3h, 0F9h, 8Dh, 71h, 60h
	db	0C9h, 6Fh, 0D4h, 2Ch, 0B8h, 49h, 0BBh, 0F1h, 4Ah, 23h, 69h, 0DEh, 0A8h, 19h, 0C1h, 83h
	db	0F4h, 9Ah, 0F2h, 31h, 3Fh, 0F3h, 8Eh, 3Fh, 0D3h, 0BBh, 11h, 7Ah, 0E2h, 99h, 4Dh, 84h
	db	3Dh, 6Ah, 0A3h, 0B0h, 22h, 3Dh, 70h, 0E4h, 0D3h, 9Eh, 01h, 0B1h, 6Bh, 9Eh, 0E4h, 0AEh
	db	3Ah, 3Bh, 13h, 71h, 58h, 0D5h, 48h, 14h, 09h, 99h, 0Ah, 6Eh, 32h, 45h, 0Ch, 73h
	db	66h, 0CCh, 48h, 41h, 88h, 0CDh, 0E8h, 0ABh, 0EBh, 0B5h, 0A9h, 8Fh, 42h, 06h, 0F5h, 0EBh
	db	0AFh, 0FFh, 0E7h, 0E4h, 5Dh, 0B6h, 0FEh, 28h, 0DBh, 89h, 81h, 0C4h, 97h, 0B2h, 90h, 03h
	db	0E7h, 0Bh, 2Eh, 29h, 01h, 0A4h, 0C8h, 49h, 3Fh, 0D3h, 0ACh, 0EBh, 21h, 0D9h, 0B1h, 8Eh
	db	18h, 6Bh, 96h, 2Ch, 0A4h, 26h, 0EDh, 0C5h, 0B8h, 0FEh, 0D2h, 01h, 35h, 0CFh, 0BDh, 0F2h
	db	88h, 0ECh, 78h, 16h, 62h, 0C6h, 15h, 03h, 33h, 0CDh, 0B0h, 0F7h, 02h, 0BDh, 9Ch, 63h
	db	51h, 6Bh, 0DCh, 0A6h, 40h, 1Ch, 08h, 0FBh, 0B9h, 0B3h, 86h, 0E9h, 3Bh, 6Fh, 0D5h, 44h
	db	0B6h, 0FBh, 51h, 0D4h, 64h, 3Dh, 0A6h, 0A5h, 41h, 0DCh, 77h, 3Ch, 0B9h, 6Fh, 0A4h, 0B9h
	db	0Bh, 2Ch, 0EBh, 0C7h, 87h, 21h, 0E2h, 0E4h, 0E6h, 8Bh, 08h, 0B7h, 0D0h, 0FDh, 0F1h, 8Eh
	db	2Bh, 2Fh, 7Eh, 0B8h, 0A0h, 0ABh, 0EAh, 41h, 71h, 0BBh, 0E5h, 23h, 0F9h, 0A3h, 11h, 9Ch
	db	0F6h, 01h, 97h, 22h, 0E3h, 08h, 4Ch, 37h, 0A2h, 62h, 19h, 26h, 0C7h, 82h, 0Ah, 6Ah
	db	3Ah, 9Fh, 0CBh, 75h, 2Bh, 07h, 0F1h, 2Ch, 88h, 0FFh, 21h, 0A6h, 92h, 4Eh, 70h, 53h
	db	13h, 0C4h, 4Fh, 3Bh, 20h, 11h, 4Fh, 0E5h, 97h, 07h, 0B9h, 01h, 12h, 06h, 32h, 0C0h
	db	18h, 8Fh, 02h, 0ECh, 65h, 33h, 0CBh, 1Fh, 4Bh, 0B6h, 0Eh, 5Fh, 0E4h, 0B8h, 32h, 60h
	db	21h, 11h, 28h, 0A2h, 7Ch, 09h, 0DBh, 8Eh, 0Fh, 0D3h, 0C8h, 06h, 00h, 0C2h, 89h, 0C7h
	db	0EDh, 03h, 05h, 90h, 01h, 92h, 0B1h, 0B6h, 92h, 1Eh, 0F8h, 96h, 0A6h, 0E3h, 0AAh, 0E4h
	db	1Dh, 65h, 02h, 0A1h, 56h, 08h, 0A4h, 0F5h, 4Eh, 0CAh, 68h, 5Ch, 75h, 98h, 5Ah, 27h
	db	94h, 08h, 0EFh, 78h, 67h, 7Bh, 80h, 0AFh, 74h, 0CCh, 94h, 70h, 1Eh, 0C7h, 38h, 93h
	db	0C7h, 26h, 0C2h, 9Dh, 31h, 0FBh, 2Dh, 4Eh, 04h, 0ECh, 6Dh, 0FCh, 0C8h, 0F6h, 11h, 9Dh
	db	3Eh, 6Dh, 0E6h, 0Ch, 56h, 56h, 3Ch, 7Fh, 0F3h, 0E8h, 12h, 60h, 0C1h, 30h, 3Ah, 97h
	db	0FCh, 2Fh, 0F9h, 3Ah, 10h, 56h, 0ADh, 76h, 0A7h, 7Ch, 05h, 79h, 0AEh, 39h, 79h, 0DAh
	db	0E3h, 22h, 84h, 0F3h, 3Ah, 04h, 0D4h, 78h, 0ECh, 45h, 50h, 4Bh, 5Eh, 53h, 40h, 14h
	db	0F7h, 6Eh, 0A6h, 0E1h, 67h, 7Bh, 04h, 22h, 24h, 6Ah, 42h, 62h, 43h, 0E5h, 35h, 0F4h
	db	0F1h, 33h, 0E1h, 65h, 4Ah, 3Eh, 0CAh, 96h, 0Ch, 01h, 0C8h, 0C1h, 93h, 0DCh, 0BAh, 0D1h
	db	0B7h, 0F1h, 89h, 78h, 58h, 77h, 23h, 93h, 0BAh, 0E3h, 0B1h, 8Fh, 0DCh, 97h, 90h, 00h
	db	7Eh, 98h, 78h, 25h, 0FEh, 0BDh, 45h, 46h, 0AAh, 65h, 59h, 0B7h, 10h, 79h, 31h, 0CCh
	db	03h, 0E5h, 14h, 0DFh, 6Eh, 74h, 93h, 33h, 50h, 8Eh, 9Ah, 0B3h, 0C5h, 0CCh, 38h, 5Dh
	db	92h, 0F3h, 65h, 0E3h, 0A6h, 0A2h, 43h, 1Fh, 53h, 0A4h, 0DEh, 0F6h, 83h, 36h, 0E4h, 14h
	db	6Fh, 0C5h, 0F5h, 7Ah, 0DCh, 54h, 0B1h, 9Bh, 5Eh, 96h, 22h, 0C3h, 89h, 37h, 9Fh, 15h
	db	2Eh, 44h, 10h, 72h, 0A6h, 0F9h, 2Eh, 11h, 73h, 76h, 39h, 13h, 2Dh, 37h, 0C9h, 0C3h
	db	17h, 60h, 0C2h, 04h, 01h, 75h, 45h, 0C5h, 48h, 0ADh, 5Bh, 19h, 4Ah, 0F2h, 0BBh, 5Ch
	db	4Bh, 3Dh, 1Fh, 0EFh, 0D3h, 22h, 0D2h, 4Eh, 5Ah, 01h, 7Dh, 69h, 38h, 0CCh, 31h, 0C8h
	db	0Ch, 5Bh, 4Dh, 07h, 05h, 96h, 8Eh, 0E8h, 0E4h, 6Eh, 13h, 5Dh, 03h, 94h, 0B0h, 98h
	db	3Bh, 0E3h, 0Ah, 0D5h, 57h, 24h, 0A3h, 91h, 0D7h, 43h, 4Fh, 0FCh, 65h, 7Dh, 15h, 0DCh
	db	0FBh, 63h, 15h, 0BAh, 0F6h, 0A0h, 79h, 8Fh, 8Bh, 15h, 99h, 0B6h, 0F3h, 0A3h, 0C2h, 23h
	db	26h, 0B8h, 78h, 0CDh, 64h, 23h, 82h, 5Eh, 0EBh, 0B1h, 0Dh, 0DEh, 2Ah, 35h, 13h, 1Ah
	db	0E4h, 20h, 0FEh, 44h, 83h, 5Fh, 46h, 1Bh, 0B2h, 0E4h, 51h, 21h, 7Fh, 0A0h, 93h, 05h
	db	0B7h, 0BEh, 71h, 71h, 0B4h, 5Ah, 0E7h, 51h, 93h, 68h, 21h, 4Bh, 05h, 0C7h, 0A0h, 03h
	db	55h, 21h, 0DFh, 0C0h, 7Dh, 0F7h, 0E8h, 0Ah, 0CAh, 98h, 85h, 71h, 0E6h, 38h, 7Ch, 23h
	db	0CAh, 87h, 0CAh, 09h, 0AEh, 0F8h, 18h, 6Ah, 9Bh, 0D0h, 1Dh, 5Eh, 0B9h, 47h, 94h, 88h
	db	5Ch, 4Bh, 0B5h, 33h, 0C4h, 62h, 0C5h, 0F1h, 25h, 0Dh, 00h, 0A6h, 74h, 0F9h, 16h, 86h
	db	0A3h, 0F9h, 0AAh, 0F9h, 0C6h, 5Bh, 0F2h, 0Ch, 0ACh, 0E5h, 0C4h, 39h, 0FEh, 66h, 89h, 0C6h
	db	0E7h, 90h, 47h, 0B8h, 2Dh, 0F4h, 0DAh, 0B7h, 32h, 08h, 6Dh, 1Fh, 24h, 7Dh, 1Ch, 12h
	db	2Bh, 0B8h, 0B5h, 46h, 26h, 2Fh, 14h, 0E6h, 0BDh, 0DDh, 65h, 36h, 18h, 0BAh, 09h, 23h
	db	54h, 19h, 0C2h, 0E7h, 0Bh, 56h, 0F4h, 2Dh, 0E0h, 0C7h, 08h, 8Ch, 56h, 3Bh, 0ABh, 0BAh
	db	0FBh, 0F5h, 20h, 70h, 92h, 55h, 70h, 0E7h, 0EBh, 9Bh, 68h, 00h, 3Ah, 0D3h, 68h, 46h
	db	0D7h, 24h, 04h, 9Dh, 85h, 0B8h, 4Ch, 2Bh, 42h, 0ECh, 46h, 08h, 5Ch, 2Dh, 63h, 0A6h
	db	0CFh, 61h, 0D8h, 90h, 9Ah, 10h, 21h, 05h, 0Fh, 51h, 0E2h, 8Ah, 79h, 0A7h, 65h, 0FBh
	db	3Ch, 0CFh, 17h, 9Bh, 00h, 66h, 0DAh, 9Ch, 02h, 41h, 43h, 0Fh, 9Eh, 71h, 09h, 7Dh
	db	0DEh, 0FCh, 28h, 78h, 24h, 18h, 86h, 41h, 56h, 8Fh, 7Eh, 0A9h, 0BFh, 37h, 0ACh, 41h
	db	37h, 0Ch, 98h, 1Eh, 92h, 0A7h, 0E0h, 0F0h, 74h, 6Ah, 9Dh, 0F2h, 66h, 9Bh, 99h, 16h
	db	31h, 0FCh, 0DAh, 0E0h, 1Ch, 0B1h, 0A6h, 0A8h, 80h, 9Ah, 0Ah, 7Bh, 67h, 30h, 0D1h, 63h
	db	1Fh, 1Ah, 0FBh, 6Dh, 4Eh, 16h, 2Ah, 0C7h, 0F2h, 0C1h, 0D8h, 5Eh, 29h, 73h, 27h, 2Ch
	db	2Eh, 0F5h, 0B7h, 0B8h, 0EAh, 0F4h, 56h, 0EFh, 0A9h, 0CDh, 0D6h, 21h, 0A3h, 44h, 0E7h, 82h
	db	0A0h, 0B7h, 7Fh, 0CFh, 0C0h, 0D2h, 0CFh, 5Fh, 22h, 38h, 4Dh, 92h, 08h, 0EBh, 63h, 7Ch
	db	0C3h, 70h, 12h, 14h, 26h, 0DCh, 0CBh, 0DEh, 0DAh, 7Ah, 0D9h, 40h, 8Fh, 70h, 0C0h, 1Eh
	db	48h, 25h, 08h, 09h, 0D8h, 14h, 6Eh, 05h, 0B1h, 90h, 0FBh, 0C7h, 93h, 0D3h, 2Eh, 96h
	db	71h, 0D3h, 82h, 0EEh, 31h, 5Dh, 66h, 24h, 0B2h, 0B6h, 0F0h, 50h, 19h, 0E3h, 0A9h, 5Fh
	db	0FFh, 76h, 0F2h, 0CAh, 16h, 09h, 0E3h, 0E6h, 84h, 84h, 6Ch, 0D6h, 5Bh, 0D0h, 53h, 05h
	db	90h, 0F6h, 0E8h, 9Eh, 0DEh, 9Fh, 0B0h, 3Ch, 0B2h, 18h, 14h, 96h, 0CBh, 20h, 89h, 06h
	db	01h, 18h, 11h, 0FFh, 8Eh, 0B7h, 0B8h, 23h, 08h, 0EDh, 0CCh, 75h, 00h, 30h, 4Dh, 40h
	db	0D7h, 75h, 0CDh, 33h, 00h, 7Bh, 0B1h, 48h, 92h, 0F0h, 0EDh, 19h, 0Fh, 7Ch, 0CBh, 4Fh
	db	32h, 7Ch, 0F8h, 0B0h, 0C0h, 0C5h, 76h, 15h, 0Eh, 0A1h, 0B7h, 12h, 0C4h, 30h, 0F6h, 0AFh
	db	0C3h, 27h, 0E6h, 74h, 0DCh, 1Ah, 8Ah, 0C4h, 11h, 5Fh, 7Dh, 43h, 06h, 54h, 59h, 0C3h
	db	0DAh, 0E2h, 70h, 0C6h, 0BBh, 5Ah, 21h, 0D4h, 52h, 9Eh, 8Ah, 0EEh, 1Ah, 0D7h, 15h, 37h
	db	25h, 0E2h, 0CFh, 5Ch, 74h, 48h, 57h, 75h, 72h, 49h, 50h, 85h, 6Eh, 0Eh, 0C7h, 9Ch
	db	00h, 0Bh, 0D2h, 6Bh, 91h, 0AAh, 63h, 0CDh, 86h, 74h, 49h, 4Fh, 0DDh, 8Dh, 78h, 52h
	db	0BAh, 0Ah, 8Ch, 0A8h, 71h, 83h, 17h, 0ABh, 6Dh, 2Ch, 30h, 40h, 0ACh, 8Dh, 0FDh, 0C6h
	db	97h, 0FBh, 55h, 04h, 0F8h, 0AEh, 67h, 1Ch, 32h, 0F0h, 0F3h, 3Ah, 0E8h, 30h, 74h, 12h
	db	24h, 6Dh, 39h, 0D5h, 05h, 6Ch, 70h, 72h, 0FCh, 0B5h, 0F0h, 1Bh, 0A5h, 20h, 0ADh, 0D0h
	db	15h, 21h, 8Eh, 05h, 71h, 0F1h, 3Eh, 0F3h, 2Bh, 8Fh, 8Ah, 0A8h, 0A5h, 27h, 8Ch, 31h
	db	0FEh, 0C4h, 6Bh, 0BCh, 4Ch, 0Dh, 79h, 65h, 0F8h, 0C0h, 45h, 0CDh, 95h, 49h, 1Ch, 62h
	db	0DBh, 09h, 30h, 0CFh, 0D4h, 0E9h, 2Dh, 0E8h, 0C1h, 0BAh, 00h, 40h, 59h, 63h, 0BFh, 2Ah
	db	0D3h, 0AAh, 0C6h, 0E8h, 0C7h, 08h, 0AAh, 44h, 52h, 10h, 0C1h, 0EFh, 39h, 80h, 0A6h, 39h
	db	13h, 6Fh, 0C7h, 02h, 3Bh, 0E8h, 05h, 0Ch, 9Ah, 37h, 52h, 84h, 60h, 0B9h, 5Bh, 0D3h
	db	73h, 57h, 57h, 0F7h, 83h, 0EEh, 0A0h, 15h, 5Eh, 6Eh, 90h, 71h, 0DDh, 29h, 6Ch, 75h
	db	0E0h, 86h, 0EFh, 5Ah, 90h, 0DAh, 0DEh, 66h, 0Eh, 02h, 5Bh, 6Eh, 0E9h, 0CCh, 8Ah, 0Ch
	db	0D8h, 6Ch, 85h, 0C0h, 0C6h, 0C0h, 63h, 79h, 46h, 24h, 59h, 0CDh, 3Fh, 0CEh, 22h, 0D4h
	db	0F7h, 37h, 9Ch, 72h, 91h, 39h, 2Eh, 39h, 16h, 71h, 0C0h, 1Fh, 94h, 2Ah, 0D6h, 3Eh
	db	85h, 0C3h, 05h, 0D3h, 19h, 4Ch, 0EAh, 95h, 0DFh, 56h, 0B3h, 20h, 0DAh, 18h, 6Ch, 20h
	db	5Ch, 0AAh, 0FCh, 43h, 29h, 0CBh, 0F9h, 60h, 77h, 3Ah, 0B9h, 21h, 9Ch, 43h, 36h, 0D3h
	db	98h, 7Bh, 61h, 53h, 9Ch, 0F6h, 02h, 0C6h, 17h, 4Dh, 90h, 0F5h, 0EDh, 0E5h, 05h, 57h
	db	0EEh, 0D5h, 85h, 65h, 73h, 90h, 71h, 0A7h, 4Bh, 0Eh, 0CAh, 59h, 79h, 08h, 64h, 01h
	db	9Eh, 61h, 0E6h, 0E6h, 47h, 56h, 14h, 0B6h, 2Ch, 82h, 5Fh, 0E3h, 9Eh, 4Eh, 2Ah, 53h
	db	0FDh, 8Eh, 0C1h, 3Eh, 1Ah, 0C0h, 21h, 0BEh, 00h, 0A2h, 48h, 08h, 63h, 1Fh, 0CFh, 80h
	db	51h, 41h, 0BFh, 7Eh, 0DDh, 0D0h, 0F7h, 60h, 03h, 0EBh, 0ACh, 0AFh, 46h, 1Bh, 92h, 0D3h
	db	85h, 4Fh, 0CDh, 1Fh, 0B4h, 98h, 0A9h, 1Bh, 8Ah, 0E0h, 9Bh, 0D2h, 0C9h, 17h, 0C2h, 0E0h
	db	5Bh, 8Eh, 0E6h, 0AAh, 81h, 0B7h, 7Eh, 0EAh, 24h, 97h, 0E6h, 69h, 9Fh, 0E3h, 0E0h, 36h
	db	81h, 72h, 33h, 2Ch, 0E0h, 0E5h, 9Bh, 0F7h, 0E1h, 9Bh, 30h, 0CDh, 0FBh, 22h, 28h, 0A1h
	db	74h, 70h, 0C0h, 1Eh, 97h, 0C7h, 0E3h, 2Bh, 0D4h, 0DEh, 52h, 0B2h, 46h, 0F0h, 21h, 0F4h
	db	98h, 77h, 0B6h, 0A7h, 62h, 24h, 82h, 0F0h, 76h, 64h, 2Dh, 0F4h, 0E7h, 1Dh, 7Dh, 28h
	db	4Dh, 1Fh, 97h, 60h, 7Dh, 2Bh, 0E2h, 0FCh, 82h, 9Fh, 0E4h, 0BAh, 0A8h, 04h, 39h, 0B0h
	db	0C3h, 0F7h, 92h, 0D3h, 0C3h, 0CBh, 46h, 22h, 0E8h, 82h, 0E8h, 0C4h, 0A8h, 7Ch, 0CCh, 0Bh
	db	5Bh, 2Eh, 8Ah, 24h, 7Eh, 9Bh, 4Dh, 0Dh, 8Bh, 17h, 55h, 78h, 1Dh, 4Ch, 1Ch, 0B2h
	db	0E8h, 35h, 73h, 55h, 83h, 0Dh, 7Bh, 0B9h, 0Eh, 9Ah, 60h, 08h, 0Eh, 0B1h, 84h, 9Ch
	db	0BDh, 6Fh, 36h, 86h, 7Eh, 55h, 2Fh, 4Bh, 1Fh, 5Dh, 83h, 40h, 04h, 0BCh, 49h, 86h
	db	1Dh, 93h, 44h, 0EDh, 82h, 1Fh, 41h, 90h, 8Dh, 0BFh, 1Bh, 0CAh, 4Eh, 0F7h, 45h, 0B9h
	db	0C7h, 16h, 0D5h, 0CCh, 8Eh, 45h, 74h, 49h, 94h, 0CCh, 0FFh, 38h, 0CFh, 1Dh, 19h, 9Dh
	db	0BFh, 0D0h, 0F2h, 12h, 41h, 0E6h, 5Bh, 75h, 0D2h, 0BFh, 56h, 3Eh, 1Ch, 2Eh, 96h, 92h
	db	0F9h, 81h, 08h, 96h, 9Fh, 4Bh, 4Fh, 0D1h, 7Ah, 0F5h, 60h, 0D4h, 8Eh, 0C4h, 97h, 9Fh
	db	74h, 03h, 0DFh, 0D6h, 0FCh, 0C1h, 9Ch, 09h, 0Ch, 0E8h, 0D2h, 0F6h, 91h, 24h, 42h, 92h
	db	0ADh, 0A2h, 01h, 4Eh, 0E4h, 9Bh, 35h, 0A6h, 14h, 21h, 4Ch, 0B2h, 0A5h, 99h, 86h, 0C7h
	db	0DDh, 14h, 0FBh, 0Dh, 21h, 73h, 0AEh, 0F1h, 84h, 39h, 2Fh, 0D3h, 2Ch, 0FCh, 6Ch, 28h
	db	0E9h, 0CFh, 0A8h, 3Fh, 22h, 0A3h, 38h, 0FCh, 2Bh, 45h, 02h, 0C6h, 78h, 56h, 29h, 2Bh
	db	0D5h, 0C1h, 0BEh, 37h, 53h, 7Bh, 0BAh, 1Bh, 2Fh, 7Ch, 0F3h, 0A7h, 0CCh, 9Ch, 04h, 26h
	db	0B1h, 1Ah, 1Eh, 0C7h, 0FCh, 0E5h, 0Dh, 0F1h, 0C8h, 66h, 0A7h, 37h, 17h, 77h, 78h, 2Bh
	db	77h, 9Eh, 11h, 91h, 0BAh, 0BFh, 11h, 0DFh, 0F0h, 60h, 0Dh, 12h, 17h, 4Fh, 91h, 0FEh
	db	0F8h, 0F8h, 36h, 0E3h, 0Ch, 0DBh, 0DEh, 0E9h, 0E0h, 0F3h, 0A8h, 80h, 0Ch, 82h, 83h, 0FDh
	db	0F1h, 0Ch, 0A6h, 34h, 0E9h, 0D4h, 07h, 0D1h, 32h, 0EBh, 49h, 0B2h, 4Ch, 41h, 0E1h, 2Fh
	db	0A5h, 04h, 7Bh, 0CDh, 6Ch, 2Bh, 0E5h, 79h, 20h, 0B4h, 0A5h, 15h, 18h, 0C7h, 0D2h, 4Bh
	db	8Eh, 0ABh, 68h, 00h, 3Ah, 0D3h, 68h, 46h, 77h, 94h, 0FBh, 29h, 25h, 08h, 0B3h, 9Fh
	db	0E2h, 5Ch, 0B9h, 0BCh, 0FCh, 9Dh, 9Ch, 12h, 6Fh, 0D1h, 27h, 24h, 3Ah, 0A0h, 0DEh, 0B1h
	db	0AFh, 0E1h, 1Dh, 3Eh, 0D9h, 17h, 9Ah, 4Fh, 9Ch, 7Fh, 0E8h, 2Fh, 0A0h, 0D6h, 25h, 28h
	db	0A2h, 0F1h, 0BCh, 0BBh, 3Eh, 0C1h, 0F6h, 0C9h, 7Eh, 4Ch, 0D7h, 0CCh, 84h, 0A8h, 79h, 0F5h
	db	0F6h, 3Fh, 81h, 1Dh, 1Fh, 87h, 53h, 0F5h, 97h, 0BCh, 67h, 0AAh, 32h, 17h, 1Fh, 44h
	db	0D4h, 0DAh, 62h, 46h, 0C6h, 2Bh, 66h, 0A2h, 91h, 4Ch, 25h, 54h, 0BCh, 01h, 59h, 1Ch
	db	20h, 2Ah, 0F5h, 0CFh, 0C7h, 80h, 2Eh, 0D7h, 0BFh, 0AAh, 04h, 0D9h, 0EEh, 0A6h, 0D5h, 73h
	db	52h, 71h, 27h, 0EAh, 89h, 0C3h, 0D8h, 98h, 8Eh, 45h, 48h, 0Ch, 4Ah, 44h, 0A9h, 5Bh
	db	09h, 7Dh, 29h, 95h, 03h, 0F4h, 18h, 36h, 00h, 07h, 80h, 7Bh, 60h, 62h, 30h, 0EBh
	db	82h, 88h, 0B2h, 26h, 0A8h, 5Bh, 9Ch, 0C8h, 63h, 0C0h, 0EDh, 0A0h, 86h, 6Ch, 34h, 6Ah
	db	7Ah, 0CAh, 26h, 0F4h, 2Fh, 0C0h, 3Fh, 0AAh, 0E8h, 95h, 0F7h, 0BDh, 78h, 0A4h, 91h, 0B1h
	db	11h, 20h, 04h, 73h, 33h, 63h, 0D1h, 22h, 0D1h, 63h, 7Dh, 5Ah, 91h, 0EDh, 99h, 90h
	db	12h, 06h, 0Fh, 0E4h, 0B9h, 53h, 56h, 0EBh, 5Fh, 0C6h, 0Dh, 7Eh, 0B6h, 0B9h, 1Ch, 52h
	db	24h, 34h, 93h, 62h, 0FBh, 60h, 0ACh, 0B1h, 30h, 46h, 17h, 2Ah, 7Eh, 2Fh, 4Fh, 88h
	db	12h, 0A8h, 0EBh, 22h, 6Bh, 90h, 76h, 0B2h, 0A1h, 0A8h, 0EEh, 4Bh, 2Eh, 07h, 47h, 97h
	db	0A8h, 5Dh, 33h, 0C1h, 0A0h, 80h, 0B2h, 0F4h, 77h, 0C5h, 32h, 87h, 0A0h, 0CBh, 4Eh, 0FCh
	db	32h, 40h, 12h, 0ADh, 0AFh, 0CCh, 34h, 0FBh, 92h, 0CCh, 07h, 04h, 60h, 75h, 89h, 0A1h
	db	0AEh, 11h, 48h, 0A6h, 64h, 80h, 09h, 1Bh, 63h, 97h, 19h, 0C0h, 7Ch, 0AAh, 75h, 70h
	db	0B1h, 0EFh, 82h, 0F7h, 0A6h, 0E4h, 0A6h, 77h, 7Ah, 52h, 8Fh, 72h, 1Bh, 0EAh, 0DEh, 60h
	db	0F2h, 2Eh, 75h, 5Ah, 0BAh, 67h, 0EAh, 83h, 85h, 52h, 30h, 0E8h, 0D4h, 0F8h, 0A8h, 0C1h
	db	0D2h, 0F9h, 0AFh, 31h, 0CEh, 0BEh, 38h, 28h, 0A0h, 0BBh, 2Dh, 0DFh, 31h, 1Ah, 9Ch, 79h
	db	26h, 0C4h, 0B6h, 0FBh, 7Dh, 3Dh, 87h, 0E6h, 1Ah, 0BAh, 73h, 1Ch, 0D1h, 33h, 0E8h, 1Fh
	db	0CDh, 9Ch, 0CFh, 0F4h, 0Ch, 3Dh, 02h, 72h, 37h, 4Bh, 0AAh, 0B0h, 58h, 1Eh, 98h, 0A8h
	db	92h, 40h, 0Ch, 8Eh, 48h, 80h, 8Bh, 0A6h, 84h, 0DDh, 0C6h, 61h, 0A5h, 0DCh, 8Fh, 0C6h
	db	5Ch, 05h, 0Fh, 0AFh, 05h, 90h, 52h, 64h, 0B5h, 91h, 71h, 0B1h, 0D1h, 41h, 0C1h, 47h
	db	8Bh, 3Fh, 75h, 1Ch, 05h, 97h, 73h, 85h, 5Eh, 74h, 94h, 08h, 0ECh, 0BDh, 86h, 0D1h
	db	58h, 70h, 0BAh, 79h, 35h, 0F9h, 0E3h, 0D6h, 7Bh, 0B9h, 0CFh, 7Bh, 74h, 59h, 0D2h, 5Ch
	db	61h, 0Ah, 0FFh, 0F4h, 0F9h, 0D3h, 40h, 9Eh, 73h, 1Ah, 39h, 5Ch, 67h, 0B8h, 55h, 0F0h
	db	0F2h, 0A0h, 3Eh, 5Bh, 99h, 30h, 59h, 8Dh, 0B3h, 0DFh, 38h, 0B6h, 9Bh, 58h, 0FAh, 0B8h
	db	3Ah, 87h, 0ADh, 30h, 0C0h, 09h, 0A4h, 67h, 0D3h, 0E7h, 0A8h, 43h, 23h, 5Eh, 5Fh, 0A1h
	db	0FEh, 0DEh, 6Fh, 0C5h, 7Dh, 99h, 93h, 0C1h, 40h, 36h, 10h, 0EEh, 30h, 6Ah, 21h, 0D2h
	db	0AEh, 0B2h, 0A4h, 0DAh, 49h, 7Ch, 75h, 0B8h, 78h, 0DCh, 7Ah, 74h, 66h, 70h, 9Ch, 0CDh
	db	0E6h, 94h, 0A6h, 79h, 9Fh, 7Eh, 0DDh, 60h, 57h, 87h, 63h, 0C6h, 31h, 89h, 0D1h, 8Dh
	db	0B6h, 0C1h, 3Fh, 0ABh, 34h, 9Ah, 29h, 8Ah, 25h, 73h, 0FAh, 67h, 0B9h, 0FCh, 15h, 21h
	db	7Fh, 0E6h, 4Ch, 94h, 7Ah, 0A8h, 93h, 94h, 0FCh, 1Ah, 03h, 0F7h, 89h, 7Bh, 06h, 0D4h
	db	0D7h, 8Ah, 46h, 95h, 3Ch, 0F3h, 0C9h, 67h, 38h, 0CBh, 9Eh, 0E7h, 3Ch, 46h, 0FDh, 72h
	db	0B7h, 0FDh, 6Fh, 41h, 4Dh, 55h, 0FAh, 0E3h, 4Eh, 65h, 7Ah, 0D1h, 0D3h, 20h, 8Eh, 13h
	db	0EBh, 0BEh, 35h, 0EDh, 0D9h, 0B8h, 9Bh, 0B5h, 3Eh, 0D1h, 19h, 52h, 0E7h, 0E6h, 0EBh, 02h
	db	8Ch, 32h, 0A0h, 57h, 3Eh, 0FEh, 0D5h, 0E7h, 5Dh, 3Eh, 3Eh, 8Ah, 0BAh, 70h, 0DEh, 0Ah
	db	0A0h, 12h, 0B7h, 0BCh, 0C3h, 0AFh, 30h, 34h, 0F1h, 0F1h, 40h, 0CAh, 7Dh, 60h, 08h, 0D4h
	db	0A3h, 5Bh, 53h, 1Bh, 0E6h, 0ABh, 6Dh, 67h, 25h, 0FFh, 32h, 0ABh, 14h, 28h, 56h, 0AFh
	db	'*Pdfi'
	db	0A7h, 3Dh, 54h, 0FBh, 3Eh, 19h, 1Eh, 21h, 07h, 81h, 5Eh, 84h, 27h, 19h, 0DDh, 3Fh
	db	53h, 1Fh, 82h, 21h, 0C2h, 0CCh, 98h, 40h, 55h, 64h, 43h, 41h, 2Bh, 0CFh, 79h, 5Bh
	db	92h, 0D7h, 15h, 0D4h, 0C0h, 3Fh, 0AAh, 37h, 77h, 1Ch, 9Fh, 74h, 6Eh, 0ADh, 06h, 0E6h
	db	40h, 0DEh, 40h, 38h, 0C7h, 49h, 13h, 0C2h, 94h, 7Dh, 44h, 0D6h, 0D4h, 0D2h, 40h, 47h
	db	0ADh, 82h, 9Ch, 0EDh, 0AFh, 68h, 0D4h, 0DDh, 9Bh, 1Dh, 48h, 22h, 2Fh, 1Bh, 0Eh, 08h
	db	0B4h, 0C6h, 04h, 63h, 47h, 6Dh, 67h, 63h, 7Bh, 0B9h, 96h, 48h, 32h, 17h, 70h, 08h
	db	0CCh, 33h, 0BFh, 0FBh, 9Eh, 75h, 90h, 0DEh, 2Bh, 0B2h, 0B9h, 2Bh, 0A7h, 0AAh, 0CCh, 0BDh
	db	0FCh, 0E3h, 06h, 48h, 85h, 8Ch, 0E1h, 23h, 0BDh, 84h, 0Dh, 0AEh, 2Ah, 9Fh, 0BCh, 0AEh
	db	01h, 7Bh, 28h, 1Dh, 0DFh, 0C9h, 32h, 0DEh, 0E5h, 0D0h, 0FFh, 0BFh, 0EDh, 7Ch, 0F4h, 0A4h
	db	0Ch, 0B6h, 32h, 0BDh, 23h, 0BBh, 59h, 22h, 0AFh, 0BEh, 24h, 2Dh, 0Fh, 0E4h, 7Eh, 0EEh
	db	47h, 0BAh, 0Dh, 67h, 0A6h, 2Ah, 78h, 2Eh, 0F5h, 8Bh, 0FDh, 34h, 7Ch, 00h, 8Ch, 6Fh
	db	0ADh, 0E6h, 29h, 1Fh, 60h, 0Dh, 0A6h, 0E1h, 56h, 0A4h, 0C1h, 72h, 0Fh, 0A9h, 8Ah, 0BCh
	db	9Eh, 69h, 26h, 59h, 31h, 0F7h, 22h, 3Fh, 0FBh, 0B0h, 65h, 0DAh, 45h, 9Fh, 60h, 2Eh
	db	74h, 68h, 2Bh, 0D4h, 0B3h, 20h, 62h, 5Ch, 71h, 63h, 0BDh, 0ACh, 58h, 2Dh, 42h, 31h
	db	94h, 0BDh, 26h, 0Dh, 12h, 0FEh, 0FAh, 44h, 2Bh, 0CAh, 12h, 0B4h, 91h, 0B3h, 06h, 05h
	db	')ys}'
	db	0A4h, 04h, 0B9h, 81h, 0C3h, 51h, 45h, 24h, 89h, 0D0h, 67h, 8Ch, 4Ch, 93h, 9Ch, 49h
	db	7Fh, 57h, 8Bh, 82h, 13h, 0C7h, 48h, 8Bh, 0F5h, 0FDh, 72h, 0D8h, 0E6h, 0D6h, 9Fh, 75h
	db	71h, 41h, 83h, 0F3h, 0CBh, 45h, 0AFh, 8Fh, 0CCh, 0Ch, 13h, 6Ch, 2Ch, 0FBh, 92h, 11h
	db	0AAh, 0E1h, 73h, 5Ch, 55h, 0F2h, 45h, 68h, 0D6h, 58h, 83h, 0B7h, 0C7h, 87h, 9Fh, 0D7h
	db	2Eh, 0EEh, 25h, 1Ah, 0Fh, 0EEh, 6Bh, 50h, 0D0h, 0F2h, 0A6h, 0B7h, 0FFh, 6Eh, 4Ah, 58h
	db	48h, 0C9h, 57h, 0ACh, 6Bh, 21h, 5Dh, 40h, 43h, 57h, 34h, 0ACh, 32h, 7Ch, 49h, 51h
	db	0BCh, 59h, 80h, 49h, 64h, 0F8h, 65h, 92h, 5Bh, 0B6h, 06h, 0ECh, 0F1h, 1Eh, 9Bh, 05h
	db	0B4h, 84h, 79h, 0CCh, 9Bh, 1Ah, 0CDh, 80h, 04h, 5Ah, 0A1h, 0B8h, 77h, 2Dh, 0FFh, 1Dh
	db	5Bh, 26h, 00h, 0F4h, 0Bh, 6Dh, 0C4h, 52h, 0D6h, 64h, 44h, 87h, 0A2h, 2Dh, 0F3h, 63h
	db	0C1h, 80h, 0ACh, 0A5h, 53h, 10h, 6Ah, 0F8h, 6Bh, 51h, 65h, 3Bh, 0A5h, 0E3h, 4Fh, 0Ch
	db	0A7h, 23h, 3Bh, 0E3h, 7Ah, 0ADh, 47h, 0F7h, 0A1h, 12h, 2Ch, 4Ch, 6Eh, 57h, 0EEh, 0DAh
	db	84h, 0FBh, 1Eh, 0C6h, 66h, 1Fh, 78h, 9Ah, 45h, 0F8h, 09h, 3Bh, 3Ah, 0A4h, 0Ch, 0D2h
	db	0DFh, 0F7h, 0A0h, 89h, 0A8h, 23h, 0DFh, 02h, 52h, 0C5h, 4Bh, 3Ch, 79h, 0D5h, 53h, 0B5h
	db	0CAh, 0C9h, 76h, 9Fh, 2Bh, 61h, 0F6h, 74h, 30h, 0E8h, 84h, 74h, 9Dh, 67h, 82h, 0BDh
	db	71h, 9Bh, 0E3h, 0F9h, 0A2h, 9Fh, 41h, 02h, 0B4h, 0F3h, 42h, 78h, 8Ah, 0C4h, 50h, 0F2h
	db	99h, 91h, 0ABh, 70h, 51h, 0FAh, 37h, 9Ah, 32h, 95h, 28h, 7Dh, 99h, 75h, 32h, 6Dh
	db	0A1h, 78h, 0E1h, 0C0h, 2Eh, 0C0h, 0AAh, 42h, 3Eh, 0BAh, 37h, 70h, 0F6h, 42h, 0C7h, 54h
	db	0BCh, 0EDh, 16h, 0FEh, 12h, 98h, 5Ah, 47h, 5Ch, 0F2h, 06h, 0A7h, 13h, 0C5h, 58h, 86h
	db	10h, 3Bh, 91h, 6Eh, 1Dh, 0ADh, 0CFh, 74h, 53h, 95h, 0CEh, 54h, 0D9h, 8Dh, 0DBh, 77h
	db	58h, 0ACh, 34h, 54h, 88h, 0A7h, 74h, 39h, 0A7h, 0EFh, 0E4h, 0C4h, 89h, 0ACh, 6Ch, 55h
	db	14h, 65h, 0BEh, 0Bh, 14h, 0F1h, 0C3h, 43h, 58h, 37h, 63h, 0CFh, 0DEh, 0B1h, 0C9h, 0C9h
	db	0A0h, 63h, 84h, 0D8h, 0EAh, 32h, 0BAh, 15h, 0A2h, 0DAh, 81h, 0A7h, 18h, 74h, 8Ch, 79h
	db	4Ch, 38h, 24h, 0B1h, 42h, 8Bh, 0ADh, 00h, 15h, 0F4h, 7Ah, 0Dh, 0E2h, 99h, 18h, 4Eh
	db	0A9h, 3Ah, 69h, 19h, 2Bh, 92h, 57h, 53h, 0AFh, 09h, 0F0h, 0EBh, 48h, 12h, 01h, 0D4h
	db	66h, 92h, 0C7h, 47h, 38h, 1Fh, 0Bh, 46h, 91h, 9Bh, 03h, 0ADh, 2Dh, 0D9h, 0DDh, 98h
	db	0D9h, 4Ah, 0ACh, 85h, 5Fh, 0EEh, 72h, 6Eh, 0Eh, 2Dh, 92h, 87h, 0B3h, 37h, 65h, 0ECh
	db	98h, 3Dh, 2Fh, 4Fh, 0F1h, 0B9h, 00h, 0FBh, 47h, 32h, 99h, 2Dh, 00h, 85h, 0ADh, 63h
	db	11h, 0D1h, 5Ah, 90h, 88h, 0FBh, 9Dh, 45h, 1Bh, 73h, 0AFh, 0C5h, 7Fh, 0Eh, 19h, 0A3h
	db	0F9h, 06h, 81h, 57h, 92h, 36h, 56h, 4Dh, 0C0h, 0F3h, 8Ah, 94h, 72h, 53h, 0C9h, 0D8h
	db	37h, 0C7h, 0D9h, 82h, 0FBh, 68h, 0Bh, 0A5h, 0B5h, 31h, 21h, 6Ch, 00h, 94h, 63h, 76h
	db	0Ah, 9Fh, 99h, 0E3h, 37h, 0E4h, 63h, 0F8h, 97h, 0DBh, 0BBh, 6Eh, 0C9h, 22h, 7Ch, 9Fh
	db	15h, 0EFh, 6Fh, 0D1h, 54h, 7Ah, 51h, 0F5h, 66h, 54h, 0B7h, 0B9h, 0CEh, 66h, 29h, 0A8h
	db	12h, 30h, 07h, 0E8h, 0A3h, 55h, 0A0h, 58h, 0ABh, 0Fh, 0C6h, 0BAh, 0C6h, 8Dh, 0AEh, 0FFh
	db	0A6h, 4Eh, 40h, 65h, 0D3h, 75h, 18h, 86h, 16h, 7Bh, 34h, 3Bh, 2Eh, 4Ch, 64h, 7Bh
	db	36h, 64h, 8Ch, 90h, 0F4h, 48h, 2Dh, 0F2h, 9Ch, 12h, 83h, 88h, 0BCh, 56h, 28h, 61h
	db	93h, 75h, 26h, 54h, 0ADh, 48h, 0EAh, 60h, 17h, 0FAh, 33h, 62h, 2Eh, 0A1h, 0CCh, 20h
	db	0C2h, 28h, 03h, 0B2h, 0BDh, 74h, 78h, 52h, 8Bh, 0CFh, 9Ch, 4Bh, 53h, 7Bh, 61h, 0F2h
	db	12h, 77h, 0BDh, 0C0h, 0F6h, 48h, 0DCh, 0D0h, 52h, 0EFh, 61h, 0A4h, 9Eh, 48h, 07h, 0F3h
	db	48h, 42h, 8Bh, 0A6h, 8Ch, 0ECh, 36h, 31h, 51h, 88h, 83h, 97h, 79h, 0C3h, 96h, 0C0h
	db	38h, 58h, 95h, 0DFh, 91h, 35h, 0Ch, 23h, 0C8h, 0EEh, 0D8h, 0D7h, 7Eh, 86h, 77h, 29h
	db	6Eh, 79h, 0C1h, 3Eh, 0A3h, 8Fh, 19h, 1Ah, 0E6h, 0DFh, 81h, 05h, 0D1h, 83h, 0C4h, 3Ch
	db	48h, 54h, 9Eh, 0CBh, 82h, 3Eh, 8Eh, 0BFh, 0C6h, 17h, 0D5h, 0ADh, 7Eh, 85h, 0B7h, 79h
	db	'6dE!'
	db	0C2h, 0FFh, 30h, 33h, 67h, 6Bh, 45h, 0CAh, 0E5h, 4Fh, 98h, 69h, 4Dh, 58h, 0Dh, 9Eh
	db	11h, 0C8h, 0C5h, 0B8h, 34h, 58h, 93h, 43h, 98h, 0C5h, 0BFh, 1Eh, 0D5h, 3Dh, 0B4h, 0CFh
	db	0AFh, 0E9h, 3Bh, 0F0h, 90h, 0CAh, 0EEh, 03h, 0DCh, 88h, 6Eh, 58h, 27h, 0E4h, 0E1h, 0FDh
	db	09h, 0DAh, 0B8h, 0D4h, 66h, 9Ch, 0Fh, 0C2h, 7Dh, 04h, 0B9h, 0A7h, 41h, 05h, 0D5h, 16h
	db	50h, 0BCh, 74h, 18h, 2Dh, 33h, 0B7h, 0D3h, 0C0h, 0E8h, 0C2h, 0CBh, 70h, 84h, 0FAh, 0C8h
	db	0EDh, 0EAh, 0EFh, 3Ch, 0C6h, 0AAh, 36h, 6Dh, 9Bh, 0E3h, 11h, 0C7h, 0F5h, 64h, 17h, 1Fh
	db	0DEh, 36h, 0B9h, 40h, 1Ch, 90h, 0Fh, 0A6h, 8Ch, 6Dh, 22h, 0ACh, 39h, 0E5h, 6Dh, 82h
	db	0CDh, 9Fh, 0CFh, 3Ah, 6Fh, 1Ah, 11h, 25h, 0AFh, 80h, 65h, 70h, 0D0h, 0BAh, 0DAh, 0D4h
	db	42h, 93h, 0EAh, 68h, 8Bh, 0CBh, 0FDh, 8Fh, 0B0h, 0B6h, 0C4h, 0B6h, 0E8h, 54h, 0C2h, 0CDh
	db	0A7h, 0D4h, 0B0h, 4Ah, 71h, 7Eh, 0E5h, 08h, 05h, 0Dh, 0A4h, 79h, 0AAh, 0A5h, 93h, 0DDh
	db	4Dh, 0B2h, 1Ch, 0ADh, 84h, 0Ah, 0EDh, 05h, 27h, 0A0h, 5Bh, 57h, 68h, 14h, 0CFh, 54h
	db	31h, 0AAh, 0D0h, 9Ch, 32h, 0DAh, 5Dh, 87h, 0F1h, 44h, 7Ah, 9Bh, 0A1h, 0FCh, 07h, 0C7h
	db	0C2h, 42h, 36h, 8Ah, 3Ah, 0EBh, 87h, 62h, 67h, 7Ah, 0D0h, 59h, 0A6h, 0EFh, 65h, 2Eh
	db	0E0h, 53h, 3Dh, 21h, 56h, 57h, 68h, 49h, 0A7h, 11h, 0D1h, 0CDh, 67h, 0C3h, 04h, 57h
	db	0E0h, 08h, 87h, 0EFh, 74h, 0E2h, 11h, 0B5h, 1Ch, 10h, 0C2h, 41h, 5Fh, 0C5h, 0DAh, 5Eh
	db	0C1h, 0DFh, 23h, 06h, 0EDh, 38h, 53h, 97h, 1Eh, 98h, 0F1h, 0F7h, 32h, 49h, 36h, 1Ah
	db	48h, 97h, 9Dh, 43h, 3Ah, 8Fh, 0BBh, 0AFh, 59h, 25h, 0C5h, 0F0h, 0Fh, 92h, 08h, 77h
	db	2Bh, 0BFh, 36h, 0FFh, 6Fh, 96h, 36h, 6Bh, 0C7h, 0C6h, 03h, 7Dh, 0E3h, 5Ah, 8Ch, 71h
	db	27h, 81h, 0ACh, 26h, 03h, 09h, 1Ch, 35h, 40h, 0D0h, 90h, 12h, 92h, 8Fh, 18h, 98h
	db	4Fh, 0DBh, 77h, 41h, 51h, 0EAh, 0F5h, 0BCh, 90h, 3Bh, 64h, 0FAh, 7Bh, 24h, 68h, 0Ch
	db	05h, 0E1h, 96h, 7Ah, 43h, 0FBh, 5Dh, 92h, 03h, 0DAh, 26h, 0ACh, 3Eh, 6Fh, 6Fh, 9Bh
	db	29h, 34h, 4Bh, 81h, 6Dh, 92h, 2Dh, 0B0h, 0AEh, 79h, 0B1h, 93h, 0D7h, 06h, 56h, 58h
	db	0BFh, 96h, 3Bh, 85h, 0B9h, 0D2h, 89h, 0EEh, 83h, 34h, 24h, 0F3h, 72h, 19h, 4Ah, 0E8h
	db	0F4h, 82h, 0AAh, 16h, 0AAh, 66h, 93h, 0C6h, 0E1h, 0D9h, 0B4h, 05h, 87h, 5Bh, 3Dh, 73h
	db	92h, 0D1h, 0E2h, 42h, 31h, 89h, 64h, 6Bh, 79h, 38h, 0E0h, 2Ch, 2Bh, 46h, 42h, 03h
	db	0F2h, 94h, 0D7h, 0F1h, 46h, 0FDh, 0CEh, 11h, 02h, 0ABh, 2Fh, 58h, 0B3h, 59h, 0EBh, 4Eh
	db	43h, 6Dh, 0CDh, 81h, 0B0h, 2Bh, 55h, 0Fh, 0Ah, 8Ch, 2Bh, 0C2h, 21h, 0CAh, 0B8h, 0E2h
	db	10h, 0E6h, 3Dh, 0F1h, 0BEh, 0F3h, 71h, 20h, 11h, 0D1h, 72h, 26h, 0D7h, 0D3h, 24h, 76h
	db	0B5h, 3Ch, 60h, 80h, 68h, 71h, 0C1h, 0D5h, 98h, 40h, 9Fh, 27h, 19h, 6Fh, 0D5h, 0E0h
	db	0BBh, 8Eh, 0CCh, 0C1h, 8Ah, 0DDh, 69h, 8Dh, 00h, 9Dh, 93h, 09h, 68h, 22h, 66h, 75h
	db	17h, 0CFh, 36h, 3Ah, 2Bh, 15h, 00h, 0ECh, 0AFh, 14h, 38h, 0EEh, 8Ah, 0B0h, 17h, 4Dh
	db	80h, 3Ch, 0D2h, 10h, 41h, 5Dh, 17h, 3Dh, 0E3h, 0E2h, 09h, 04h, 0C0h, 5Eh, 07h, 4Bh
	db	9Eh, 0D0h, 0D0h, 88h, 1Ah, 0DEh, 18h, 38h, 74h, 20h, 1Bh, 0Eh, 51h, 0DCh, 0B8h, 2Ch
	db	3Eh, 49h, 0AFh, 0D8h, 03h, 27h, 2Fh, 0B6h, 18h, 0Ch, 18h, 0F0h, 6Eh, 24h, 0CAh, 0A9h
	db	0EAh, 76h, 64h, 1Eh, 9Dh, 0BEh, 0F3h, 0C4h, 35h, 0F9h, 88h, 0EEh, 0DEh, 0F0h, 0EFh, 0CCh
	db	61h, 46h, 97h, 17h, 0ADh, 01h, 0E0h, 01h, 8Eh, 0CFh, 0CAh, 08h, 36h, 08h, 9Dh, 0BFh
	db	0E5h, 2Eh, 59h, 6Ch, 7Fh, 41h, 73h, 7Ch, 3Fh, 64h, 94h, 0A7h, 51h, 0BFh, 5Bh, 46h
	db	0F9h, 53h, 0DEh, 0AFh, 0ADh, 9Ch, 13h, 46h, 32h, 0A7h, 26h, 47h, 0C7h, 0F6h, 65h, 0BBh
	db	0FEh, 10h, 34h, 0DBh, 0F8h, 59h, 78h, 73h, 0E9h, 0C8h, 0A4h, 0BFh, 7Bh, 0CBh, 54h, 1Ah
	db	6Dh, 14h, 0CDh, 0B9h, 4Dh, 69h, 6Ah, 99h, 0AAh, 54h, 8Eh, 65h, 4Eh, 0B7h, 0C0h, 3Eh
	db	16h, 21h, 3Dh, 0BBh, 5Ch, 0CAh, 0F6h, 1Dh, 0AEh, 9Ah, 80h, 37h, 0Dh, 59h, 5Ah, 7Ch
	db	0CEh, 0ABh, 3Dh, 21h, 46h, 45h, 8Fh, 9Bh, 02h, 0B1h, 0C9h, 0CFh, 0B2h, 0ACh, 3Dh, 36h
	db	0C7h, 0BBh, 77h, 0EEh, 5Fh, 0DBh, 40h, 0D5h, 45h, 0Eh, 41h, 0F3h, 25h, 9Ah, 31h, 7Ah
	db	0CAh, 0E5h, 19h, 0D0h, 0D4h, 62h, 0DDh, 30h, 7Ah, 7Fh, 0F6h, 40h, 0A0h, 50h, 0DDh, 2Fh
	db	66h, 27h, 0A3h, 3Ch, 97h, 76h, 94h, 0Fh, 22h, 0BEh, 67h, 0C5h, 4Eh, 47h, 0B6h, 0DDh
	db	0D8h, 3Dh, 07h, 5Eh, 4Fh, 0ACh, 47h, 0FEh, 7Dh, 16h, 5Ch, 54h, 76h, 3Fh, 4Ah, 8Eh
	db	4Fh, 75h, 0E6h, 7Eh, 1Eh, 02h, 3Ch, 0CDh, 50h, 3Ch, 2Eh, 07h, 0F9h, 62h, 92h, 0FCh
	db	0AAh, 27h, 0CAh, 0Bh, 18h, 6Dh, 26h, 59h, 2Bh, 38h, 56h, 32h, 21h, 0B7h, 05h, 0D9h
	db	0DCh, 7Bh, 0B8h, 0AEh, 31h, 42h, 0F4h, 1Fh, 7Dh, 17h, 72h, 33h, 78h, 12h, 3Ch, 0AEh
	db	1Bh, 0DAh, 62h, 5Ah, 68h, 0D1h, 06h, 40h, 31h, 24h, 0F4h, 02h, 0BBh, 72h, 0E1h, 44h
	db	0B6h, 0D5h, 6Bh, 0ABh, 82h, 6Ah, 0D6h, 56h, 0BFh, 50h, 86h, 0C4h, 0F7h, 0FEh, 0BDh, 88h
	db	0ECh, 6Dh, 79h, 0C8h, 0CEh, 0B4h, 75h, 0BEh, 76h, 0E2h, 0FBh, 45h, 0B6h, 0AFh, 0CEh, 0D8h
	db	49h, 0C9h, 0FCh, 2Eh, 19h, 0B6h, 24h, 15h, 7Ah, 1Eh, 3Eh, 2Eh, 0C8h, 8Dh, 06h, 77h
	db	13h, 81h, 14h, 0CCh, 3Eh, 4Eh, 0D6h, 1Eh, 0DCh, 0FFh, 75h, 90h, 53h, 36h, 03h, 0C0h
	db	',v_]'
	db	0D4h, 25h, 8Dh, 0FDh, 4Dh, 6Bh, 7Ch, 0D1h, 61h, 5Bh, 82h, 02h, 11h, 9Bh, 95h, 7Eh
	db	'w`YZ'
	db	0D7h, 0D8h, 0D8h, 5Eh, 31h, 7Ah, 26h, 0D1h, 97h, 8Bh, 0B7h, 65h, 0A1h, 00h, 9Bh, 0B3h
	db	0EAh, 6Dh, 0A9h, 0A8h, 0Eh, 24h, 0E3h, 0F6h, 3Bh, 0EEh, 0E4h, 4Fh, 23h, 1Ch, 71h, 0B1h
	db	34h, 6Ch, 87h, 0BBh, 63h, 53h, 0A0h, 0ECh, 0Eh, 0C1h, 1Eh, 2Eh, 0ACh, 0CCh, 24h, 53h
	db	0EFh, 0FBh, 0FEh, 60h, 5Bh, 22h, 0CFh, 0D1h, 34h, 79h, 17h, 0B6h, 0CBh, 84h, 19h, 0E2h
	db	96h, 7Ch, 2Ah, 0E1h, 0CCh, 0Ch, 2Ch, 78h, 77h, 33h, 0F2h, 8Bh, 3Fh, 0C7h, 0A7h, 0Ah
	db	0BCh, 0C5h, 9Bh, 3Eh, 6Fh, 0FDh, 35h, 7Fh, 0A4h, 0FDh, 85h, 18h, 80h, 8Eh, 9Dh, 2Ah
	db	0C5h, 9Bh, 6Ah, 61h, 0F4h, 4Bh, 89h, 4Fh, 0D8h, 5Eh, 3Dh, 06h, 0C2h, 51h, 25h, 2Eh
	db	0A0h, 6Ah, 5Bh, 6Ch, 0FBh, 0A8h, 08h, 0E5h, 2Ch, 01h, 0Eh, 0D6h, 0CCh, 58h, 0D3h, 0FEh
	db	3Bh, 0A1h, 0B5h, 8Ah, 0EAh, 37h, 0E4h, 01h, 71h, 13h, 54h, 93h, 77h, 7Fh, 0F4h, 4Dh
	db	21h, 8Ch, 82h, 0AFh, 0D5h, 84h, 0EEh, 0DBh, 54h, 0C7h, 0A0h, 0E2h, 0D9h, 21h, 0ADh, 0E3h
	db	77h, 27h, 8Dh, 36h, 4Ah, 0Eh, 0EDh, 80h, 3Eh, 0E9h, 07h, 32h, 36h, 64h, 7Ah, 1Bh
	db	33h, 7Fh, 35h, 0E9h, 0EAh, 80h, 08h, 06h, 0C6h, 52h, 0CCh, 6Bh, 0EFh, 39h, 99h, 0A2h
	db	0D4h, 5Fh, 0D4h, 0B8h, 4Dh, 0AAh, 0BEh, 3Ch, 0E8h, 84h, 0C7h, 20h, 31h, 7Fh, 0D9h, 0Eh
	db	01h, 65h, 0A2h, 4Dh, 0E6h, 0D1h, 0A2h, 6Ah, 0BBh, 03h, 0CCh, 02h, 21h, 0Bh, 0D1h, 09h
	db	87h, 0B8h, 42h, 59h, 0FCh, 70h, 4Ch, 0ADh, 0FEh, 1Ah, 55h, 0C8h, 3Bh, 2Eh, 6Ah, 0Eh
	db	0FBh, 0D2h, 1Ah, 0A8h, 0BAh, 0E5h, 3Ch, 0BEh, 42h, 0A6h, 5Bh, 93h, 21h, 99h, 94h, 4Fh
	db	45h, 0C3h, 36h, 0FDh, 8Ah, 0B9h, 0EBh, 3Ch, 0A5h, 80h, 8Ch, 3Eh, 0ADh, 0D0h, 7Ah, 5Ch
	db	'-5o/Nl'
	db	1Ah, 0F1h, 86h, 5Eh, 79h, 19h, 0DCh, 0A8h, 16h, 93h, 0FEh, 92h, 0Eh, 0CAh, 0A7h, 17h
	db	0BFh, 30h, 0A3h, 0E4h, 7Fh, 1Eh, 3Dh, 94h, 0C1h, 0FCh, 0CFh, 0A9h, 0BDh, 0F2h, 24h, 23h
	db	82h, 0D6h, 13h, 22h, 49h, 56h, 0E7h, 0AAh, 0ACh, 0A1h, 97h, 11h, 65h, 6Dh, 53h, 37h
	db	0C7h, 7Fh, 51h, 0B8h, 7Ch, 37h, 0AFh, 59h, 0E0h, 21h, 0ABh, 24h, 0D2h, 8Ah, 44h, 7Dh
	db	56h, 0CDh, 23h, 15h, 82h, 0B4h, 0E3h, 1Bh, 0F5h, 20h, 7Dh, 0EEh, 1Fh, 0C2h, 0FFh, 6Bh
	db	0CCh, 8Eh, 0ACh, 89h, 81h, 8Ch, 0E9h, 49h, 6Dh, 0ABh, 0F5h, 52h, 0Ch, 9Ch, 0BDh, 53h
	db	2Bh, 0A7h, 5Dh, 5Ah, 0A2h, 5Bh, 4Fh, 0E4h, 28h, 1Eh, 94h, 1Fh, 0DFh, 0A3h, 0A1h, 3Dh
	db	0AAh, 6Bh, 0DEh, 55h, 0DAh, 0E0h, 0A5h, 0F2h, 79h, 0F0h, 0C5h, 84h, 31h, 43h, 27h, 80h
	db	0BEh, 0C8h, 39h, 31h, 0D4h, 7Ch, 8Fh, 3Bh, 0B6h, 1Eh, 75h, 0F3h, 73h, 2Eh, 3Ah, 0D8h
	db	0E2h, 91h, 26h, 0AEh, 0AFh, 16h, 61h, 2Dh, 0B5h, 04h, 0B1h, 5Eh, 48h, 0A7h, 0AAh, 54h
	db	8Eh, 52h, 0CEh, 0F1h, 0DCh, 0DDh, 0A3h, 1Fh, 76h, 10h, 0F1h, 10h, 0BDh, 0EFh, 97h, 79h
	db	27h, 0Fh, 0C6h, 0EDh, 0C4h, 48h, 79h, 0BFh, 0E6h, 80h, 0ECh, 33h, 0DAh, 0D0h, 65h, 84h
	db	57h, 0F4h, 13h, 94h, 0FDh, 0AAh, 2Bh, 0FCh, 0B5h, 72h, 47h, 53h, 43h, 0C6h, 6Ah, 87h
	db	'!FkZ&'
	db	80h, 3Fh, 0BAh, 52h, 0B0h, 0CAh, 97h, 13h, 0B7h, 5Ah, 40h, 2Ah, 46h, 49h, 55h, 0CCh
	db	95h, 01h, 0D2h, 0B1h, 2Dh, 0FFh, 0DDh, 40h, 09h, 96h, 83h, 3Ah, 58h, 0E6h, 74h, 17h
	db	22h, 1Ch, 0FBh, 14h, 29h, 0Bh, 0D6h, 5Dh, 67h, 62h, 90h, 04h, 53h, 79h, 67h, 83h
	db	37h, 97h, 6Dh, 89h, 0CEh, 9Bh, 16h, 7Ch, 0ABh, 10h, 0F0h, 17h, 1Fh, 0B5h, 14h, 75h
	db	79h, 6Dh, 31h, 0C4h, 99h, 7Ch, 0BAh, 0E1h, 0BDh, 0CEh, 48h, 0C1h, 32h, 10h, 0B9h, 4Bh
	db	0F9h, 26h, 3Ch, 3Ch, 3Fh, 0B2h, 0A6h, 5Fh, 27h, 46h, 0C2h, 89h, 8Eh, 0D3h, 37h, 6Dh
	db	'FP.1'
	db	14h, 99h, 73h, 3Dh, 36h, 24h, 00h, 56h, 2Fh, 0DCh, 0F2h, 0Ch, 8Bh, 58h, 0F0h, 3Ah
	db	0F6h, 47h, 0FAh, 7Ch, 7Bh, 61h, 0B4h, 0A7h, 0D6h, 6Bh, 7Fh, 0D6h, 9Bh, 80h, 57h, 5Ah
	db	85h, 79h, 2Dh, 0DCh, 00h, 00h, 00h, 00h
L_0040F3CC LABEL DWORD
	db	0EBh, 0FEh, 00h
L_0040F3CF LABEL DWORD
	db	9Dh, 0C3h
L_0040F3D1 LABEL DWORD
	db	68h
L_0040F3D2 LABEL DWORD
	db	00h, 00h, 00h, 00h, 0C3h
L_0040F3D7 LABEL DWORD
	db	68h
L_0040F3D8 LABEL DWORD
	db	00h, 00h, 00h, 00h, 68h
L_0040F3DD LABEL DWORD
	db	00h, 00h, 00h, 00h, 0C3h
L_0040F3E2 LABEL DWORD
	db	68h
L_0040F3E3 LABEL DWORD
	db	00h, 00h, 00h, 00h, 68h
L_0040F3E8 LABEL DWORD
	db	00h, 00h, 00h, 00h, 90h, 0C3h
L_0040F3EE LABEL DWORD
	db	89h, 45h
L_0040F3F0 LABEL DWORD
	db	90h, 90h, 0CCh, 0FEh
L_0040F3F4 LABEL DWORD
	db	33h, 0C0h, 40h, 0C3h, 0E8h, 7Dh, 78h, 78h
L_0040F3FC LABEL DWORD
	db	03h, 50h
L_0040F3FE LABEL DWORD
	db	89h, 85h
L_0040F400 LABEL DWORD
	db	83h, 0C4h
L_0040F402 LABEL DWORD
	db	83h, 0C4h
L_0040F404 LABEL DWORD
	db	0EBh, 08h
L_0040F406 LABEL DWORD
	db	0EBh, 11h
L_0040F408 LABEL DWORD
	db	90h, 90h
L_0040F40A LABEL DWORD
	db	33h, 0C0h, 40h, 0C2h
L_0040F40E LABEL DWORD
	db	0Ch, 00h
L_0040F410 LABEL DWORD
	db	68h
L_0040F411 LABEL DWORD
	db	00h, 00h, 00h, 00h, 0E8h, 29h, 95h, 0FFh, 0FFh, 0EBh, 0FEh
L_0040F41C LABEL DWORD
	db	68h
L_0040F41D LABEL DWORD
	db	00h, 00h, 00h, 00h, 0E8h, 29h, 95h, 0FFh, 0FFh, 68h, 53h, 32h, 40h, 00h, 0C3h
L_0040F42C LABEL DWORD
	db	0FFh, 35h
L_0040F42E LABEL DWORD
	db	0F8h, 44h, 03h, 00h, 68h, 00h, 10h, 00h, 00h, 68h
L_0040F438 LABEL DWORD
	db	68h, 0F7h, 02h, 00h, 0E8h
L_0040F43D LABEL DWORD
	db	00h, 00h, 00h, 00h, 83h, 0C4h, 0Ch, 68h
L_0040F445 LABEL DWORD
	db	20h, 45h, 03h, 00h, 0E8h, 60h, 90h, 0FFh, 0FFh, 83h, 0C4h, 04h, 0EBh, 0FEh
L_0040F453 LABEL DWORD
	db	60h, 68h
L_0040F455 LABEL DWORD
	db	0F0h, 4Fh, 06h, 00h, 6Ah, 02h, 0E8h, 1Dh, 03h, 00h, 00h, 83h, 0C4h, 08h, 61h, 0EBh
	db	3Ah
L_0040F466 LABEL DWORD
	db	68h
L_0040F467 LABEL DWORD
	db	00h, 50h, 03h, 00h, 0E8h, 96h, 9Ch, 0FFh, 0FFh, 83h, 0C4h, 04h, 0EBh, 0FEh
L_0040F475 LABEL DWORD
	db	60h, 0BFh
L_0040F477 LABEL DWORD
	db	00h, 60h, 06h, 00h, 57h, 0E8h, 6Bh, 62h, 0FFh, 0FFh, 83h, 0C4h, 04h, 83h, 0C7h, 30h
	db	0E8h, 0C0h, 0B9h, 0FFh, 0FFh, 83h, 0C0h, 04h, 0ABh, 0E8h, 07h, 2Bh, 0FFh, 0FFh, 8Bh, 0D8h
	db	53h, 0E8h, 7Fh, 0E7h, 0FFh, 0FFh, 83h, 0C4h, 04h, 0ABh, 53h, 0E8h, 85h, 0E8h, 0FFh, 0FFh
	db	83h, 0C4h, 04h, 0ABh, 53h, 0E8h, 0ABh, 0EBh, 0FFh, 0FFh, 83h, 0C4h, 04h, 0ABh, 53h, 0E8h
	db	81h, 0E9h, 0FFh, 0FFh, 83h, 0C4h, 04h, 0ABh, 61h, 0EBh, 0FEh, 0E9h, 13h, 00h, 00h, 00h
L_0040F4C7 LABEL DWORD
	db	60h, 0BFh
L_0040F4C9 LABEL DWORD
	db	00h, 0F0h, 07h, 00h, 57h, 0E8h, 0DBh, 64h, 0FFh, 0FFh, 83h, 0C4h, 04h, 83h, 0C7h, 60h
	db	0E8h, 30h, 0BCh, 0FFh, 0FFh, 83h, 0C0h, 04h, 0ABh, 0E8h, 07h, 2Bh, 0FFh, 0FFh, 8Bh, 0D8h
	db	53h, 0E8h, 7Fh, 0E7h, 0FFh, 0FFh, 83h, 0C4h, 04h, 0ABh, 53h, 0E8h, 85h, 0E8h, 0FFh, 0FFh
	db	83h, 0C4h, 04h, 0ABh, 53h, 0E8h, 0ABh, 0EBh, 0FFh, 0FFh, 83h, 0C4h, 04h, 0ABh, 53h, 0E8h
	db	81h, 0E9h, 0FFh, 0FFh, 83h, 0C4h, 04h, 0ABh, 61h, 0EBh, 0FEh, 0E9h, 13h, 00h, 00h, 00h
L_0040F519 LABEL DWORD
	db	60h, 0BFh
L_0040F51B LABEL DWORD
	db	80h, 68h, 0Ch, 00h, 57h, 0E8h, 8Fh, 58h, 0FFh, 0FFh, 83h, 0C4h, 04h, 83h, 0C7h, 60h
	db	0E8h, 74h, 0AFh, 0FFh, 0FFh, 83h, 0C0h, 04h, 0ABh, 0E8h, 0Bh, 1Dh, 0FFh, 0FFh, 8Bh, 0D8h
	db	53h, 0E8h, 0D3h, 0E7h, 0FFh, 0FFh, 83h, 0C4h, 04h, 0ABh, 53h, 0E8h, 0D9h, 0E8h, 0FFh, 0FFh
	db	83h, 0C4h, 04h, 0ABh, 53h, 0E8h, 0FFh, 0EBh, 0FFh, 0FFh, 83h, 0C4h, 04h, 0ABh, 53h, 0E8h
	db	0D5h, 0E9h, 0FFh, 0FFh, 83h, 0C4h, 04h, 0ABh, 61h, 0EBh, 0FEh, 0E9h, 77h, 00h, 00h, 00h
L_0040F56B LABEL DWORD
	db	0B9h, 79h, 37h, 9Eh
L_0040F56F LABEL DWORD
	db	20h, 00h, 00h, 00h
L_0040F573 LABEL DWORD
	db	'v%.1u.%.2u.%.3u'
	db	00h
L_0040F583 LABEL DWORD
	db	' - %.2u of %.2u'
	db	00h
L_0040F593 LABEL DWORD
	db	'MainDlg'
	db	00h
L_0040F59B LABEL DWORD
	db	'ParamDlg'
	db	00h, 0D6h, 0F9h, 40h, 00h
L_0040F5A8 LABEL DWORD
	db	03h, 00h, 00h, 00h
L_0040F5AC LABEL DWORD
	db	01h, 23h, 45h, 67h, 89h, 0ABh, 0CDh, 0EFh, 0FEh, 0DCh, 0BAh, 98h, 76h, 54h, 32h, 10h
	db	00h, 02h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 80h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	20h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
L_0040F60C LABEL DWORD
	db	01h, 23h, 45h, 67h, 89h, 0ABh, 0CDh, 0EFh, 0FEh, 0DCh, 0BAh, 98h, 76h, 54h, 32h, 10h
	db	00h, 02h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 80h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	60h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
L_0040F66C LABEL DWORD
	db	'Woohoo'
	db	00h
L_0040F673 LABEL DWORD
	db	'SD2Cleaned.exe created. Please test it !'
	db	00h
L_0040F69C LABEL DWORD
	db	'SD2Cleaned.dll created. Please rename it & test it !'
	db	0Ah, 0Ah, 49h, 66h, 20h, 79h, 6Fh, 75h, 20h, 77h, 61h, 6Eh, 74h, 20h, 74h, 6Fh
	db	' unwrap another file, please restart the program.'
	db	00h
L_0040F712 LABEL DWORD
	db	'*_NoCD_Loader.exe created. Please test it!'
	db	00h
L_0040F73D LABEL DWORD
	db	'kernel32.dll'
	db	00h
L_0040F74A LABEL DWORD
	db	'ExitProcess'
	db	00h
L_0040F756 LABEL DWORD
	db	'            '
L_0040F762 LABEL DWORD
	db	'_NoCD_Loader.exe'
	db	00h
L_0040F773 LABEL DWORD
	db	'SD2cleaned.exe'
	db	00h
L_0040F782 LABEL DWORD
	db	'SD2cleaned.dll'
	db	00h
L_0040F791 LABEL DWORD
	db	'About'
	db	00h
L_0040F797 LABEL DWORD
	db	'Safedisc 2 Cleaner (c) r!sc, waste_me & bOOls eYe, 9 feb - 16 oct 2002'
	db	0Ah, 0Ah, 4Dh, 6Fh, 73h, 74h, 20h, 63h, 6Fh, 64h, 65h, 20h, 62h, 79h, 20h, 72h
	db	'!sc, SD v2.51.2x key stuff by waste_me & CirKutz'
	db	0Ah, 48h, 61h, 73h, 20h, 61h, 6Ch, 73h, 6Fh, 20h, 73h, 6Fh, 6Dh, 65h, 20h, 63h
	db	'ode by dec0de12 (from his Safedisc Analyser)'
	db	0Ah, 53h, 6Fh, 20h, 42h, 49h, 47h, 20h, 74h, 68h, 61h, 6Eh, 6Bh, 73h, 20h, 74h
	db	'o these guys !'
	db	0Ah, 0Ah, 47h, 55h, 49h, 2Ch, 20h, 73h, 75h, 70h, 70h, 6Fh, 72h, 74h, 20h, 66h
	db	'or some versions, additional code & improvements by bOOls eYe'
	db	0Ah, 0Ah, 50h, 6Ch, 65h, 61h, 73h, 65h, 20h, 6Eh, 6Fh, 74h, 65h, 3Ah, 0Ah, 54h
	db	'his tool is intented to make PERSONAL BACKUPS ONLY !'
	db	0Ah, 52h, 65h, 61h, 64h, 20h, 74h, 68h, 65h, 20h, 4Ch, 65h, 67h, 61h, 6Ch, 20h
	db	'Notice in the readme file before using this program.'
	db	0Ah, 49h, 20h, 61h, 6Dh, 20h, 4Eh, 4Fh, 54h, 20h, 72h, 65h, 73h, 70h, 6Fh, 6Eh
	db	'sible for any damage this tool may cause.'
	db	0Ah, 55h, 73h, 65h, 20h, 69h, 74h, 20h, 61h, 74h, 20h, 79h, 6Fh, 75h, 72h, 20h
	db	'own risk.'
	db	0Ah, 0Ah, 52h, 65h, 61h, 64h, 20h, 53h, 61h, 66h, 65h, 64h, 69h, 73h, 63h, 32h
	db	'Cleaner.html for use & troubleshooting.'
	db	00h
L_0040F9D6 LABEL DWORD
	db	'Press Unwrap to open protected file.'
	db	00h
L_0040F9FB LABEL DWORD
	db	'Reading file...'
	db	00h
L_0040FA0B LABEL DWORD
	db	'Scanning for version...'
	db	00h
L_0040FA23 LABEL DWORD
	db	'Creating process...'
	db	00h
L_0040FA37 LABEL DWORD
	db	'Gathering information...'
	db	00h
L_0040FA50 LABEL DWORD
	db	'Creating keys...'
	db	00h
L_0040FA61 LABEL DWORD
	db	'Decrypting code & data...'
	db	00h
L_0040FA7B LABEL DWORD
	db	'Reading sections (Your system may freeze for a while)'
	db	00h
L_0040FAB1 LABEL DWORD
	db	'Gathering information to rebuild...'
	db	00h
L_0040FAD5 LABEL DWORD
	db	'Decrypting API stuff'
L_0040FAE9 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
L_0040FAF9 LABEL DWORD
	db	'Preparing to rebuild...'
	db	00h
L_0040FB11 LABEL DWORD
	db	'Decrypting imports...'
	db	00h
L_0040FB27 LABEL DWORD
	db	'Demangling API...'
	db	00h
L_0040FB39 LABEL DWORD
	db	'Fixing calls & opcodes...'
	db	00h
L_0040FB53 LABEL DWORD
	db	'Fixing calls...'
	db	00h
L_0040FB63 LABEL DWORD
	db	'Fixing references to stxt774 jump table...'
	db	00h
L_0040FB8E LABEL DWORD
	db	'Removing obsolete data...'
	db	00h, 57h, 72h, 69h, 74h, 69h, 6Eh, 67h, 20h, 66h, 69h, 6Ch, 65h, 2Eh, 2Eh, 2Eh
	db	00h
L_0040FBB8 LABEL DWORD
	db	'Done!'
	db	00h
L_0040FBBE LABEL DWORD
	db	'Loading & decrypting...'
	db	00h
L_0040FBD6 LABEL DWORD
	db	'Waiting for user intervention to finish...'
	db	00h
L_0040FC01 LABEL DWORD
	db	'Creating Loader...'
	db	00h
L_0040FC14 LABEL DWORD
	db	'Safedisc 2 Cleaner'
	db	00h
L_0040FC27 LABEL DWORD
	db	'This file is infected with Safe'
L_0040FC46 LABEL DWORD
	db	'disc '
L_0040FC4B LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 0Ah, 0Ah, 50h, 72h
	db	'ess OK to clean the file :-)'
	db	00h
L_0040FC78 LABEL DWORD
	db	'Safedisc '
L_0040FC81 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 20h, 64h, 65h, 74h
	db	'ected.'
	db	0Ah, 0Ah, 50h, 6Ch, 65h, 61h, 73h, 65h, 20h, 75h, 73h, 65h, 20h, 75h, 6Eh, 53h
	db	'afedisc by r!sc'
	db	0Ah, 6Fh, 72h, 20h, 53h, 61h, 66h, 65h, 64h, 69h, 73h, 63h, 20h, 41h, 6Eh, 6Eh
	db	'ihilator by ArthaXerXes'
	db	0Ah, 74h, 6Fh, 20h, 72h, 65h, 6Dh, 6Fh, 76h, 65h, 20h, 74h, 68h, 65h, 20h, 70h
	db	'rotection.'
	db	00h
L_0040FCF8 LABEL DWORD
	db	'Although the Safedisc tag has been found,'
	db	0Ah, 74h, 68h, 65h, 20h, 65h, 6Eh, 74h, 72h, 79h, 20h, 70h, 6Fh, 69h, 6Eh, 74h
	db	' doesn''t refer to Safedisc code.'
	db	0Ah, 50h, 72h, 6Fh, 62h, 61h, 62h, 6Ch, 79h, 20h, 74h, 68h, 69h, 73h, 20h, 66h
	db	'ile has already been cleaned.'
	db	00h
L_0040FD7F LABEL DWORD
	db	'This file is not protected with Safedisc 2.'
	db	00h
L_0040FDAB LABEL DWORD
	db	'DLL files protected with Safedisc '
L_0040FDCD LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 20h, 61h, 72h, 65h
	db	' not supported yet.'
	db	0Ah, 50h, 6Ch, 65h, 61h, 73h, 65h, 20h, 72h, 65h, 70h, 6Fh, 72h, 74h, 20h, 74h
	db	'his.'
	db	00h
L_0040FE05 LABEL DWORD
	db	'Safecast '
L_0040FE0E LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 20h, 44h, 4Ch, 4Ch
	db	'''s are not supported yet!'
	db	00h
L_0040FE38 LABEL DWORD
	db	'Safe'
L_0040FE3C LABEL DWORD
	db	'disc '
L_0040FE41 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 20h, 64h, 65h, 74h
	db	'ected.'
	db	0Ah, 54h, 68h, 69h, 73h, 20h, 69h, 73h, 20h, 61h, 6Eh, 20h, 75h, 6Eh, 6Bh, 6Eh
	db	'own revision number.'
	db	0Ah, 50h, 6Ch, 65h, 61h, 73h, 65h, 20h, 72h, 65h, 70h, 6Fh, 72h, 74h, 20h, 74h
	db	'his.'
	db	0Ah, 0Ah, 49h, 20h, 77h, 69h, 6Ch, 6Ch, 20h, 74h, 72h, 79h, 20h, 74h, 6Fh, 20h
	db	'clean this file,'
	db	0Ah, 62h, 75h, 74h, 20h, 69h, 74h, 20h, 6Dh, 61h, 79h, 20h, 65h, 6Eh, 64h, 20h
	db	'in unpredictable results...'
	db	00h
L_0040FEDB LABEL DWORD
	db	'Safedisc '
L_0040FEE4 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 20h, 64h, 65h, 74h
	db	'ected.'
	db	0Ah, 54h, 68h, 69h, 73h, 20h, 76h, 65h, 72h, 73h, 69h, 6Fh, 6Eh, 20h, 69h, 73h
	db	' not supported yet!'
	db	0Ah, 50h, 6Ch, 65h, 61h, 73h, 65h, 20h, 72h, 65h, 70h, 6Fh, 72h, 74h, 20h, 74h
	db	'his.'
	db	00h
L_0040FF32 LABEL DWORD
	db	'Safedisc '
L_0040FF3B LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 20h, 70h, 72h, 6Fh
	db	'tected files are not supported yet!'
	db	00h
L_0040FF6F LABEL DWORD
	db	'Filename doesn''t end with EXE or DLL.'
	db	0Ah, 50h, 6Ch, 65h, 61h, 73h, 65h, 20h, 72h, 65h, 6Eh, 61h, 6Dh, 65h, 20h, 74h
	db	'he file and try again.'
	db	00h
L_0040FFBB LABEL DWORD
	db	'This file is infected with Safedisc '
L_0040FFDF LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 0Ah, 0Ah, 50h, 6Ch
	db	'ease remove/unmount any CD-ROM from your drives.'
	db	0Ah, 54h, 68h, 65h, 6Eh, 20h, 70h, 72h, 65h, 73h, 73h, 20h, 4Fh, 4Bh, 20h, 74h
	db	'o attempt to create a No-CD Loader.'
	db	00h
L_00410053 LABEL DWORD
	db	'This file is infected with Safedisc '
L_00410077 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 0Ah, 0Ah, 50h, 6Ch
	db	'ease remove/unmount any CD-ROM from your drives.'
	db	0Ah, 54h, 68h, 65h, 6Eh, 20h, 70h, 72h, 65h, 73h, 73h, 20h, 4Fh, 4Bh, 20h, 74h
	db	'o try to unwrap the file.'
	db	00h
L_004100E1 LABEL DWORD
	db	'Can''t open file!'
	db	00h
L_004100F2 LABEL DWORD
	db	'This is not a valid PE file.'
	db	00h
L_0041010F LABEL DWORD
	db	'Cannot allocate memory!'
	db	00h
L_00410127 LABEL DWORD
	db	'Cannot read from encrypted file.'
	db	00h
L_00410148 LABEL DWORD
	db	'Problem finding original entrypoint.'
	db	00h
L_0041016D LABEL DWORD
	db	'Error locating missing API pointers.'
	db	00h
L_00410192 LABEL DWORD
	db	'LoadLibrary failed!'
	db	00h
L_004101A6 LABEL DWORD
	db	'Unable to decrypt API stuff!'
	db	00h
L_004101C3 LABEL DWORD
	db	'stxt774 jump table error.'
	db	0Ah, 50h, 6Ch, 65h, 61h, 73h, 65h, 20h, 72h, 65h, 70h, 6Fh, 72h, 74h, 20h, 74h
	db	'his.'
	db	00h
L_004101F1 LABEL DWORD
	db	'Warning: error in stxt774 jump table.'
	db	00h
L_00410217 LABEL DWORD
	db	'Unable to get main DLL''s image base.'
L_0041023B LABEL DWORD
	db	00h, 50h, 6Ch, 65h, 61h, 73h, 65h, 20h, 67h, 65h, 74h, 20h, 61h, 6Ch, 6Ch, 20h
	db	'required DLL''s and try again.'
	db	00h
L_00410269 LABEL DWORD
	db	'Unable to get 2nd DLL''s image base.'
	db	00h
L_0041028D LABEL DWORD
	db	'Main Context Loop error.'
L_004102A5 LABEL DWORD
	db	00h, 50h, 6Ch, 65h, 61h, 73h, 65h, 20h, 67h, 65h, 74h, 20h, 61h, 6Ch, 6Ch, 20h
	db	'required DLL''s and try again.'
	db	00h
L_004102D3 LABEL DWORD
	db	'Unable to get TEA key.'
	db	00h
L_004102EA LABEL DWORD
	db	'Unable to get initial keys!'
	db	00h
L_00410306 LABEL DWORD
	db	'Cannot create heap!'
	db	00h
L_0041031A LABEL DWORD
	db	'Cannot allocate heap!'
	db	00h
L_00410330 LABEL DWORD
	db	'Unable to decrypt this piece of API stuff.'
	db	0Ah, 0Ah, 44h, 65h, 63h, 72h, 79h, 70h, 74h, 69h, 6Eh, 67h, 20h, 26h, 20h, 72h
	db	'ebuilding will continue,'
	db	0Ah, 62h, 75h, 74h, 20h, 74h, 68h, 65h, 72h, 65h, 20h, 6Dh, 69h, 67h, 68h, 74h
	db	' be some malfunctions in the unwrapped file.'
	db	00h
L_004103BF LABEL DWORD
	db	'Process not finished successfully.'
	db	0Ah, 0Ah, 4Ch, 69h, 63h, 65h, 6Eh, 73h, 65h, 20h, 6Dh, 75h, 73h, 74h, 20h, 62h
	db	'e still valid'
	db	0Ah, 6Fh, 72h, 20h, 79h, 6Fh, 75h, 20h, 6Dh, 75h, 73h, 74h, 20h, 68h, 61h, 76h
	db	'e a valid response code'
	db	0Ah, 69h, 6Eh, 20h, 6Fh, 72h, 64h, 65h, 72h, 20h, 74h, 6Fh, 20h, 63h, 72h, 65h
	db	'ate a cleaned file.'
	db	00h
L_00410449 LABEL DWORD
	db	'Unable to create a Loader for this file!'
	db	00h, 53h, 61h, 66h, 65h, 64h, 69h, 73h, 63h, 20h, 32h, 20h, 70h, 72h, 6Fh, 74h
	db	'ected exe/dll'
	db	00h, 2Ah, 2Eh, 65h, 78h, 65h, 3Bh, 2Ah, 2Eh, 64h, 6Ch, 6Ch, 00h, 45h, 58h, 45h
	db	' files (*.exe)'
	db	00h, 2Ah, 2Eh, 65h, 78h, 65h, 00h, 44h, 4Ch, 4Ch, 20h, 66h, 69h, 6Ch, 65h, 73h
	db	' (*.dll)'
	db	00h, 2Ah, 2Eh, 64h, 6Ch, 6Ch, 00h, 00h, 53h, 61h, 66h, 65h, 64h, 69h, 73h, 63h
	db	' 2 Cleaner (c) r!sc, waste_me & bOOls eYe'
	db	00h
L_004104FE LABEL DWORD
	db	4Ch, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 72h, 04h, 41h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 40h, 99h, 41h, 00h
	db	00h, 01h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	0CCh, 04h, 41h, 00h, 00h, 10h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
L_0041054A LABEL DWORD
	db	00h, 00h, 00h, 00h
L_0041054E LABEL DWORD
	db	00h, 00h, 00h, 00h
L_00410552 LABEL DWORD
	db	01h, 00h, 00h, 00h
L_00410556 LABEL DWORD
	db	00h, 00h, 00h, 00h
L_0041055A LABEL DWORD
	db	14h, 9Eh, 41h, 00h
L_0041055E LABEL DWORD
	db	14h, 9Ch, 41h, 00h
L_00410562 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h
L_00410567 LABEL DWORD
	db	00h
L_00410568 LABEL DWORD
	db	44h, 00h, 00h, 00h
L_0041056C LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h
L_004105B0 LABEL DWORD
	db	00h, 00h, 00h, 00h
L_004105B4 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
L_004105C0 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
L_004105E0 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	960 dup(?)
L_004109C0 LABEL DWORD
	db	1040 dup(?)
L_00410DD0 LABEL DWORD
	db	576 dup(?)
L_00411010 LABEL DWORD
	db	64 dup(?)
L_00411050 LABEL DWORD
	db	1024 dup(?)
L_00411450 LABEL DWORD
	db	1024 dup(?)
L_00411850 LABEL DWORD
	db	4 dup(?)
L_00411854 LABEL DWORD
	db	12 dup(?)
L_00411860 LABEL DWORD
	db	16384 dup(?)
L_00415860 LABEL DWORD
	db	16384 dup(?)
L_00419860 LABEL DWORD
	db	24 dup(?)
L_00419878 LABEL DWORD
	db	4 dup(?)
L_0041987C LABEL DWORD
	db	4 dup(?)
L_00419880 LABEL DWORD
	db	104 dup(?)
L_004198E8 LABEL DWORD
	db	4 dup(?)
L_004198EC LABEL DWORD
	db	4 dup(?)
L_004198F0 LABEL DWORD
	db	4 dup(?)
L_004198F4 LABEL DWORD
	db	4 dup(?)
L_004198F8 LABEL DWORD
	db	4 dup(?)
L_004198FC LABEL DWORD
	db	4 dup(?)
L_00419900 LABEL DWORD
	db	4 dup(?)
L_00419904 LABEL DWORD
	db	4 dup(?)
L_00419908 LABEL DWORD
	db	4 dup(?)
L_0041990C LABEL DWORD
	db	4 dup(?)
L_00419910 LABEL DWORD
	db	4 dup(?)
L_00419914 LABEL DWORD
	db	4 dup(?)
L_00419918 LABEL DWORD
	db	4 dup(?)
L_0041991C LABEL DWORD
	db	4 dup(?)
L_00419920 LABEL DWORD
	db	4 dup(?)
L_00419924 LABEL DWORD
	db	4 dup(?)
L_00419928 LABEL DWORD
	db	4 dup(?)
L_0041992C LABEL DWORD
	db	4 dup(?)
L_00419930 LABEL DWORD
	db	4 dup(?)
L_00419934 LABEL DWORD
	db	4 dup(?)
L_00419938 LABEL DWORD
	db	4 dup(?)
L_0041993C LABEL DWORD
	db	4 dup(?)
L_00419940 LABEL DWORD
	db	256 dup(?)
L_00419A40 LABEL DWORD
	db	256 dup(?)
L_00419B40 LABEL DWORD
	db	100 dup(?)
L_00419BA4 LABEL DWORD
	db	4 dup(?)
L_00419BA8 LABEL DWORD
	db	4 dup(?)
L_00419BAC LABEL DWORD
	db	4 dup(?)
L_00419BB0 LABEL DWORD
	db	4 dup(?)
L_00419BB4 LABEL DWORD
	db	4 dup(?)
L_00419BB8 LABEL DWORD
	db	4 dup(?)
L_00419BBC LABEL DWORD
	db	4 dup(?)
L_00419BC0 LABEL DWORD
	db	4 dup(?)
L_00419BC4 LABEL DWORD
	db	4 dup(?)
L_00419BC8 LABEL DWORD
	db	4 dup(?)
L_00419BCC LABEL DWORD
	db	4 dup(?)
L_00419BD0 LABEL DWORD
	db	4 dup(?)
L_00419BD4 LABEL DWORD
	db	4 dup(?)
L_00419BD8 LABEL DWORD
	db	4 dup(?)
L_00419BDC LABEL DWORD
	db	4 dup(?)
L_00419BE0 LABEL DWORD
	db	4 dup(?)
L_00419BE4 LABEL DWORD
	db	4 dup(?)
L_00419BE8 LABEL DWORD
	db	4 dup(?)
L_00419BEC LABEL DWORD
	db	4 dup(?)
L_00419BF0 LABEL DWORD
	db	4 dup(?)
L_00419BF4 LABEL DWORD
	db	4 dup(?)
L_00419BF8 LABEL DWORD
	db	4 dup(?)
L_00419BFC LABEL DWORD
	db	16 dup(?)
L_00419C0C LABEL DWORD
	db	4 dup(?)
L_00419C10 LABEL DWORD
	db	4 dup(?)
L_00419C14 LABEL DWORD
	db	512 dup(?)
L_00419E14 LABEL DWORD
	db	8 dup(?)
L_00419E1C LABEL DWORD
	db	44 dup(?)
L_00419E48 LABEL DWORD
	db	36 dup(?)
L_00419E6C LABEL DWORD
	db	168 dup(?)
L_00419F14 LABEL DWORD
	db	4 dup(?)
L_00419F18 LABEL DWORD
	db	4 dup(?)
L_00419F1C LABEL DWORD
	db	176 dup(?)
L_00419FCC LABEL DWORD
	db	8 dup(?)
L_00419FD4 LABEL DWORD
	db	12 dup(?)
L_00419FE0 LABEL DWORD
	db	828 dup(?)
L_0041A31C LABEL DWORD
	db	4 dup(?)
L_0041A320 LABEL DWORD
	db	4 dup(?)
L_0041A324 LABEL DWORD
	db	6 dup(?)
L_0041A32A LABEL DWORD
	db	6 dup(?)
L_0041A330 LABEL DWORD
	db	12 dup(?)
L_0041A33C LABEL DWORD
	db	12 dup(?)
L_0041A348 LABEL DWORD
	db	4 dup(?)
L_0041A34C LABEL DWORD
	db	4 dup(?)
L_0041A350 LABEL DWORD
	db	4 dup(?)
L_0041A354 LABEL DWORD
	db	4 dup(?)
L_0041A358 LABEL DWORD
	db	4 dup(?)
L_0041A35C LABEL DWORD
	db	4 dup(?)
L_0041A360 LABEL DWORD
	db	12 dup(?)
L_0041A36C LABEL DWORD
	db	4 dup(?)
L_0041A370 LABEL DWORD
	db	4 dup(?)
L_0041A374 LABEL DWORD
	db	16 dup(?)
L_0041A384 LABEL DWORD
	db	8 dup(?)
L_0041A38C LABEL DWORD
	db	8 dup(?)
L_0041A394 LABEL DWORD
	db	392 dup(?)
L_0041A51C LABEL DWORD
	db	5 dup(?)
L_0041A521 LABEL DWORD
	db	3 dup(?)
L_0041A524 LABEL DWORD
	db	3576 dup(?)
L_0041B31C LABEL DWORD
	db	48 dup(?)
L_0041B34C LABEL DWORD
	db	48 dup(?)
L_0041B37C LABEL DWORD
	db	4 dup(?)
L_0041B380 LABEL DWORD
	db	4 dup(?)
L_0041B384 LABEL DWORD
	db	4 dup(?)
L_0041B388 LABEL DWORD
	db	4 dup(?)
L_0041B38C LABEL DWORD
	db	16 dup(?)
L_0041B39C LABEL DWORD
	db	48 dup(?)
L_0041B3CC LABEL DWORD
	db	1024 dup(?)
L_0041B7CC LABEL DWORD
	db	1024 dup(?)
L_0041BBCC LABEL DWORD
	db	1024 dup(?)
L_0041BFCC LABEL DWORD
	db	1024 dup(?)
L_0041C3CC LABEL DWORD
	db	4 dup(?)
L_0041C3D0 LABEL DWORD
	db	4608 dup(?)
L_0041D5D0 LABEL DWORD
	db	4 dup(?)
L_0041D5D4 LABEL DWORD
	db	8 dup(?)
L_0041D5DC LABEL DWORD
	db	8 dup(?)
L_0041D5E4 LABEL DWORD
	db	8 dup(?)
L_0041D5EC LABEL DWORD
	db	8 dup(?)
L_0041D5F4 LABEL DWORD
	db	8 dup(?)
L_0041D5FC LABEL DWORD
	db	20 dup(?)
L_0041D610 LABEL DWORD
	db	4 dup(?)
L_0041D614 LABEL DWORD
	db	4 dup(?)
L_0041D618 LABEL DWORD
	db	4 dup(?)
L_0041D61C LABEL DWORD
	db	16384 dup(?)
L_0042161C LABEL DWORD
	db	16384 dup(?)
L_0042561C LABEL DWORD
	db	64 dup(?)
L_0042565C LABEL DWORD
	db	64 dup(?)
L_0042569C LABEL DWORD
	db	28 dup(?)
L_004256B8 LABEL DWORD
	db	28 dup(?)
L_004256D4 LABEL DWORD
	db	28 dup(?)
L_004256F0 LABEL DWORD
	db	28 dup(?)
L_0042570C LABEL DWORD
	db	64 dup(?)
L_0042574C LABEL DWORD
	db	4 dup(?)
L_00425750 LABEL DWORD
	db	4 dup(?)
L_00425754 LABEL DWORD
	db	256 dup(?)
L_00425854 LABEL DWORD
	db	4 dup(?)
L_00425858 LABEL DWORD
	db	4 dup(?)
L_0042585C LABEL DWORD
	db	4 dup(?)
L_00425860 LABEL DWORD
	db	4 dup(?)
L_00425864 LABEL DWORD
	db	4 dup(?)
L_00425868 LABEL DWORD
	db	4 dup(?)
L_0042586C LABEL DWORD
	db	128 dup(?)
L_004258EC LABEL DWORD
	db	4 dup(?)
L_004258F0 LABEL DWORD
	db	8 dup(?)
L_004258F8 LABEL DWORD
	db	8 dup(?)
L_00425900 LABEL DWORD
	db	8 dup(?)
L_00425908 LABEL DWORD
	db	4 dup(?)
L_0042590C LABEL DWORD
	db	4 dup(?)
L_00425910 LABEL DWORD
	db	4 dup(?)
L_00425914 LABEL DWORD
	db	4 dup(?)
L_00425918 LABEL DWORD
	db	8 dup(?)
L_00425920 LABEL DWORD
	db	4 dup(?)
L_00425924 LABEL DWORD
	db	4 dup(?)
L_00425928 LABEL DWORD
	db	4 dup(?)
L_0042592C LABEL DWORD
	db	8 dup(?)
L_00425934 LABEL DWORD
	db	4 dup(?)
L_00425938 LABEL DWORD
	db	4 dup(?)
L_0042593C LABEL DWORD
	db	4 dup(?)
L_00425940 LABEL DWORD
	db	4 dup(?)
L_00425944 LABEL DWORD
	db	4 dup(?)
L_00425948 LABEL DWORD
	db	4 dup(?)
L_0042594C LABEL DWORD
	db	4 dup(?)
L_00425950 LABEL DWORD
	db	4 dup(?)
L_00425954 LABEL DWORD
	db	4 dup(?)
L_00425958 LABEL DWORD
	db	4 dup(?)
L_0042595C LABEL DWORD
	db	4 dup(?)
L_00425960 LABEL DWORD
	db	4 dup(?)
L_00425964 LABEL DWORD
	db	4 dup(?)
L_00425968 LABEL DWORD
	db	8 dup(?)
L_00425970 LABEL DWORD
	db	4 dup(?)
L_00425974 LABEL DWORD
	db	4 dup(?)
L_00425978 LABEL DWORD
	db	4 dup(?)
L_0042597C LABEL DWORD
	db	4 dup(?)
L_00425980 LABEL DWORD
	db	4 dup(?)
L_00425984 LABEL DWORD
	db	4 dup(?)
L_00425988 LABEL DWORD
	db	4 dup(?)
L_0042598C LABEL DWORD
	db	4 dup(?)
L_00425990 LABEL DWORD
	db	8 dup(?)
L_00425998 LABEL DWORD
	db	4 dup(?)
L_0042599C LABEL DWORD
	db	1636 dup(?)

DATA ENDS

END WinMain