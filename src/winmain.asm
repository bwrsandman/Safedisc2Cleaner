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

; L_00409116
INCLUDE patches.asm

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

INCLUDE data\shellcode.asm
INCLUDE data\big_table.asm
INCLUDE data\patches_data.asm
INCLUDE data\strings.asm
INCLUDE data\openfilename_data.asm
INCLUDE data\variables.asm

DATA ENDS

END WinMain
