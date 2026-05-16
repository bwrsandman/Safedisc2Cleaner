; SafeDisc2Cleaner v1.2.0 -- TASM 5.0 reassembly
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
EXTRN GetLastError:PROC
EXTRN TerminateProcess:PROC

; Windows message constants
WM_CLOSE            EQU 10h
WM_SETICON          EQU 80h
WM_SETTEXT          EQU 0Ch
WM_INITDIALOG       EQU 110h
WM_COMMAND          EQU 111h

; Dialog control IDs
IDC_STATUS          EQU 3F2h
IDC_BTN_UNWRAP      EQU 3E9h
IDC_BTN_ABOUT       EQU 3EAh
IDC_BTN_CLOSE       EQU 3EBh
IDC_RADIO_VER_A     EQU 401h
IDC_RADIO_VER_B     EQU 402h
IDC_RADIO_OPT_A     EQU 3FCh
IDC_RADIO_OPT_B     EQU 3FDh
IDC_CHK_OPT         EQU 406h

; Icon resource ID (matches LoadIconA call and WM_SETICON)
IDI_APP             EQU 80h

; MessageBox flags
MB_ICONINFORMATION  EQU 40h

CODE SEGMENT USE32 PARA PUBLIC USE32 "CODE"
ASSUME CS:CODE, DS:DATA, ES:DATA, SS:DATA, FS:NOTHING

; Diagnostic logger (writes safedisc2cleaner.log)
INCLUDE log.asm

; UnwrapThreadProc
INCLUDE patches.asm

WinMain:
	call	log_open
	; junk: ebp XOR/add produces a value never used -- original packer anti-disassembly
	xor	ebp, ebp
	xor	ebp, 2121A425h
	; resolve ExitProcess address so it can be patched into the target process later
	push	offset sz_kernel32
	call	LoadLibraryA
	push	offset sz_ExitProcess
	push	eax
	call	GetProcAddress
	mov	[patch_exitproc_addr], eax
	xor	eax, eax
	add	ebp, 2121A426h
	; write timing-derived byte: (GetTickCount % n_tick_divisor) + 0x82 -> patches key decryption byte
	call	GetTickCount
	xor	edx, edx
	idiv	dword ptr [n_tick_divisor]
	add	edx, 82h
	mov	byte ptr [ds:439AF0h], dl
	push	dword ptr 0h
	call	GetModuleHandleA
	mov	[hInstance], eax
	; blocks until dialog closes; returns exit code in eax
	push	dword ptr 0h
	push	offset MainDlgProc
	push	dword ptr 0h
	push	offset sz_MainDlg
	push	dword ptr [hInstance]
	call	DialogBoxParamA
do_exit:
	push	eax
	call	ExitProcess

; stdcall: hWnd=[ebp+8], uMsg=[ebp+0Ch], wParam=[ebp+10h], lParam=[ebp+14h]
MainDlgProc:
	enter	word ptr 0h, byte ptr 0h
	cmp	dword ptr [ebp+0Ch], WM_INITDIALOG
	jz	on_wm_initdialog
	cmp	dword ptr [ebp+0Ch], WM_CLOSE
	jz	on_close
	cmp	dword ptr [ebp+0Ch], WM_COMMAND
	jz	on_wm_command
dlg_return_false:
	xor	eax, eax
	leave
	ret	word ptr 10h
on_wm_command:
	cmp	dword ptr [ebp+10h], IDC_BTN_UNWRAP
	jz	on_unwrap_btn
	cmp	dword ptr [ebp+10h], IDC_BTN_ABOUT
	jz	on_about_btn
	cmp	dword ptr [ebp+10h], IDC_BTN_CLOSE
	jz	on_close
	jmp	dlg_return_false
on_unwrap_btn:
	cmp	dword ptr [bThreadRunning], 1h	; ignore if unwrap already in progress
	jz	dlg_return_false
	push	offset dwThreadId
	push	dword ptr 0h
	push	dword ptr 0h
	push	offset UnwrapThreadProc
	push	dword ptr 0h
	push	dword ptr 0h
	call	CreateThread
	mov	dword ptr [bThreadRunning], 1h
	jmp	dlg_return_false
on_wm_initdialog:
	pusha
	mov	eax, [ebp+8h]
	mov	[hWndMain], eax
	push	offset sz_status_idle
	push	dword ptr 0h
	push	WM_SETTEXT
	push	IDC_STATUS
	push	dword ptr [hWndMain]
	call	SendDlgItemMessageA
	push	IDI_APP
	push	dword ptr [hInstance]
	call	LoadIconA
	push	eax
	push	IDI_APP
	push	WM_SETICON
	push	dword ptr [ebp+8h]
	call	SendMessageA
	; center dialog on desktop
	push	offset rc_dlg
	push	dword ptr [ebp+8h]
	call	GetWindowRect
	call	GetDesktopWindow
	push	offset rc_desk
	push	eax
	call	GetWindowRect
	push	dword ptr 0h
	mov	eax, [rc_dlg_bottom]
	sub	eax, [rc_dlg_top]
	mov	[dlg_h], eax
	push	eax
	mov	eax, [rc_dlg_right]
	sub	eax, [rc_dlg]
	mov	[dlg_w], eax
	push	eax
	mov	eax, [rc_desk_bottom]
	sub	eax, [dlg_h]
	shr	eax, 1
	push	eax
	mov	eax, [rc_desk_right]
	sub	eax, [dlg_w]
	shr	eax, 1
	push	eax
	push	dword ptr [ebp+8h]
	call	MoveWindow
	push	IDC_RADIO_VER_A		; nIDCheckButton (default)
	push	IDC_RADIO_VER_B		; nIDLastButton
	push	IDC_RADIO_VER_A		; nIDFirstButton
	push	dword ptr [ebp+8h]
	call	CheckRadioButton
	push	IDC_RADIO_OPT_B
	push	IDC_RADIO_OPT_B		; default
	push	IDC_RADIO_OPT_A
	push	dword ptr [ebp+8h]
	call	CheckRadioButton
	push	dword ptr 0h
	push	IDC_CHK_OPT
	push	dword ptr [ebp+8h]
	call	CheckDlgButton
	popa
	mov	eax, 1h
	leave
	ret	word ptr 10h
on_about_btn:
	cmp	dword ptr [bAboutOpen], 1h	; prevent stacking multiple about boxes
	jz	dlg_return_false
	pusha
	mov	dword ptr [bAboutOpen], 1h
	push	MB_ICONINFORMATION
	push	offset sz_About
	push	offset sz_about_text
	push	dword ptr 0h
	call	MessageBoxA
	popa
	mov	dword ptr [bAboutOpen], 0h
	jmp	dlg_return_false
on_close:
	cmp	dword ptr [bClosing], 1h	; prevent re-entrant close
	jz	dlg_return_false
	pusha
	mov	dword ptr [bClosing], 1h
	popa
	jmp	do_exit

; set_status_text(eax) -- WM_SETTEXT to IDC_STATUS in main dialog
set_status_text:
	push	eax
	push	dword ptr 0h
	push	WM_SETTEXT
	push	IDC_STATUS
	push	dword ptr [hWndMain]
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
INCLUDE data\log_data.asm

DATA ENDS

END WinMain
