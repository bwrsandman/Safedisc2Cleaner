; Heavy-function test runner -- uses INCLUDE of src/*.asm to avoid copy-paste
; of orchestration functions. Provides stubs for Win32 + status calls + error
; handlers so the includes assemble cleanly.
;
; Covers: decrypt_imports_v1..v4, demangle_api, demangle_imports, fix_opcodes,
;         fix_calls_v1..v5, walk_api_chain_v1/v2/v3.
;
; NOT covered (Win32/process-injection heavy): inject_*, rebuild_*, UnwrapThreadProc,
; spawn_target, write_load_library, and the like -- those need real PE fixtures.

.386
MODEL FLAT

; --- Win32 imports (real) ----------------------------------------------------
EXTRN ExitProcess:PROC
EXTRN WriteFile:PROC
EXTRN GetStdHandle:PROC

; --- Stubbed Win32 imports (declared but never reached in tests) -------------
; Provide as PROCs returning immediately so includes that reference them link.
; If a test execution path actually CALLs one, the stub fires + exits 99.
EXTRN MessageBoxA:PROC
EXTRN LoadLibraryA:PROC
EXTRN GetFileSize:PROC
EXTRN ResumeThread:PROC
EXTRN GetFileTime:PROC
EXTRN FreeLibrary:PROC
EXTRN CloseHandle:PROC
EXTRN SetThreadContext:PROC
EXTRN GetProcAddress:PROC
; ReadProcessMemory NOT EXTRN -- we provide a local stub below that does
; in-process memcpy. Allows walk_api_chain_v* and similar to be exercised
; against local fixture buffers.
EXTRN ReadFile:PROC
EXTRN GetTickCount:PROC
EXTRN HeapAlloc:PROC
EXTRN HeapCreate:PROC
EXTRN CreateProcessA:PROC
EXTRN CreateThread:PROC
EXTRN GetThreadContext:PROC
EXTRN SetFileTime:PROC
EXTRN SetFileAttributesA:PROC
EXTRN GetModuleHandleA:PROC
EXTRN CreateFileA:PROC
EXTRN Sleep:PROC
EXTRN SuspendThread:PROC
EXTRN VirtualAlloc:PROC
EXTRN VirtualFree:PROC
EXTRN VirtualProtect:PROC
EXTRN WriteProcessMemory:PROC
EXTRN HeapDestroy:PROC
EXTRN CharLowerA:PROC
EXTRN _wsprintfA:PROC
EXTRN SendMessageA:PROC
EXTRN MoveWindow:PROC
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

STD_OUTPUT_HANDLE EQU -11

CODE SEGMENT USE32 PARA PUBLIC USE32 "CODE"
ASSUME CS:CODE, DS:DATA, ES:DATA, SS:DATA, FS:NOTHING

; ---- in-code stubs ----------------------------------------------------------
; winmain.asm provides set_status_text + dlg_return_false + WinMain + dialog
; constants; we don't INCLUDE winmain.asm because it owns the entry point.
; Provide stubs for the few symbols patches.asm references.
set_status_text:
	ret

dlg_return_false:
	ret

; ReadProcessMemory stub: in-process memcpy.
; stdcall BOOL ReadProcessMemory(hProcess, lpBaseAddr, lpBuffer, nSize, lpBytesRead)
;   args at [esp+4..esp+20] after ret push
ReadProcessMemory:
	push	ebp
	mov	ebp, esp
	push	esi
	push	edi
	push	ecx
	mov	esi, [ebp+0Ch]		; lpBaseAddress (treated as in-process pointer)
	mov	edi, [ebp+10h]		; lpBuffer
	mov	ecx, [ebp+14h]		; nSize
	rep	movsb
	mov	eax, [ebp+18h]		; lpBytesRead (optional)
	test	eax, eax
	jz	rpm_done
	mov	ecx, [ebp+14h]
	mov	[eax], ecx
rpm_done:
	pop	ecx
	pop	edi
	pop	esi
	mov	eax, 1			; BOOL TRUE
	leave
	ret	14h			; stdcall: 5 args x 4 = 20 bytes

; Dialog control IDs referenced by patches.asm (originally EQU'd in winmain.asm)
IDC_STATUS	EQU 3F2h
IDC_BTN_UNWRAP	EQU 3E9h
IDC_BTN_ABOUT	EQU 3EAh
IDC_BTN_CLOSE	EQU 3EBh
IDC_RADIO_VER_A	EQU 401h
IDC_RADIO_VER_B	EQU 402h
IDC_RADIO_OPT_A	EQU 3FCh
IDC_RADIO_OPT_B	EQU 3FDh
IDC_CHK_OPT	EQU 406h
IDI_APP		EQU 80h
MB_ICONINFORMATION EQU 40h
WM_CLOSE	EQU 10h
WM_SETICON	EQU 80h
WM_SETTEXT	EQU 0Ch
WM_INITDIALOG	EQU 110h
WM_COMMAND	EQU 111h

; ---- INCLUDE the source tree -----------------------------------------------
; patches.asm includes big_decrypt.asm (which includes entry/pe_scan/inject_phase1/file_write)
; and pe_loader.asm (which includes import_parse -> import_resolve -> relocations).
; So this single INCLUDE pulls in every src/*.asm. Anything that calls Win32 at
; runtime is fine -- our tests never invoke those code paths; they just assemble.
INCLUDE patches.asm

; ---- test harness ----------------------------------------------------------

; print_str: edi=null-terminated string, write to stdout
print_str:
	push	edi
	push	dword ptr 0h
	push	offset bytes_written
	xor	ecx, ecx
ps_strlen:
	cmp	byte ptr [edi+ecx], 0h
	jz	ps_have_len
	inc	ecx
	jmp	ps_strlen
ps_have_len:
	push	ecx
	push	edi
	push	dword ptr [hStdout]
	call	WriteFile
	pop	edi
	ret

hex_nibble:
	cmp	al, 0Ah
	jc	hn_digit
	add	al, 'a' - 0Ah
	ret
hn_digit:
	add	al, '0'
	ret

; hex_dump: edi=src bytes, ecx=count, esi=dst buf -> "AA BB CC ...\n\0"
hex_dump:
	pusha
	mov	ebx, esi
hd_loop:
	test	ecx, ecx
	jz	hd_done
	xor	eax, eax
	mov	al, byte ptr [edi]
	mov	edx, eax
	shr	eax, 4
	call	hex_nibble
	mov	[ebx], al
	inc	ebx
	mov	eax, edx
	and	eax, 0Fh
	call	hex_nibble
	mov	[ebx], al
	inc	ebx
	mov	byte ptr [ebx], 20h
	inc	ebx
	inc	edi
	dec	ecx
	jmp	hd_loop
hd_done:
	mov	byte ptr [ebx-1], 0Ah
	mov	byte ptr [ebx], 0h
	popa
	ret

; dump_label_and_bytes: ebx=label asciiz, edi=bytes, ecx=count
dump_label_and_bytes:
	pusha
	mov	edi, ebx
	call	print_str
	popa
	pusha
	mov	esi, offset hex_buf
	call	hex_dump
	mov	edi, offset hex_buf
	call	print_str
	popa
	ret

; reset_fixture: zero heavy_fixture, install section table at +0, reset globals
reset_fixture:
	pusha
	mov	edi, offset heavy_fixture
	mov	ecx, 400h
	xor	eax, eax
	rep	stosd
	mov	dword ptr [heavy_fixture+0Ch], 1000h
	mov	dword ptr [heavy_fixture+10h], 1000h
	mov	dword ptr [heavy_fixture+14h], 400h
	mov	dword ptr [lpFileData], offset heavy_fixture
	mov	dword ptr [pSectionHdrs], offset heavy_fixture
	mov	dword ptr [pe_dir_size], 1500h
	mov	dword ptr [buf_proc_mem], 12345678h
	mov	dword ptr [import_base_adj], 0
	mov	dword ptr [import_sec_off], 0
	mov	dword ptr [import_sec_size], 0
	mov	dword ptr [import_sec_va], 0
	mov	byte ptr [L_00410567], 0
	mov	dword ptr [cur_import_ptr], 0
	mov	dword ptr [image_base], 0
	mov	dword ptr [pPEHdr], offset heavy_fixture
	; fix_calls_v2/v3/v4/v5 do `call edx` into buf_key_data + offsets.
	; Plant 0xC3 (ret) at the call targets so the calls return immediately.
	mov	byte ptr [buf_key_data], 0C3h
	mov	byte ptr [buf_key_data+115h], 0C3h
	; zero import_dll_ptrs (64 bytes)
	mov	edi, offset import_dll_ptrs
	mov	ecx, 16
	xor	eax, eax
	rep	stosd
	popa
	ret

; dump_di_state: print all output globals for decrypt_imports
dump_di_state:
	pusha
	mov	ebx, offset s_lbl_di1_ba
	mov	edi, offset import_base_adj
	mov	ecx, 4
	call	dump_label_and_bytes
	mov	ebx, offset s_lbl_di1_pd
	mov	edi, offset pe_dir_size
	mov	ecx, 4
	call	dump_label_and_bytes
	mov	ebx, offset s_lbl_di1_so
	mov	edi, offset import_sec_off
	mov	ecx, 4
	call	dump_label_and_bytes
	mov	ebx, offset s_lbl_di1_ss
	mov	edi, offset import_sec_size
	mov	ecx, 4
	call	dump_label_and_bytes
	mov	ebx, offset s_lbl_di1_sv
	mov	edi, offset import_sec_va
	mov	ecx, 4
	call	dump_label_and_bytes
	mov	ebx, offset s_lbl_di1_lk
	mov	edi, offset L_00410567
	mov	ecx, 1
	call	dump_label_and_bytes
	popa
	ret

; ---- test_decrypt_imports_v1..v4 -------------------------------------------
test_decrypt_imports_v1:
	call	reset_fixture
	call	decrypt_imports_v1
	mov	edi, offset s_t1_di1
	call	print_str
	call	dump_di_state
	ret

test_decrypt_imports_v2:
	call	reset_fixture
	call	decrypt_imports_v2
	mov	edi, offset s_t1_di2
	call	print_str
	call	dump_di_state
	ret

test_decrypt_imports_v3:
	call	reset_fixture
	call	decrypt_imports_v3
	mov	edi, offset s_t1_di3
	call	print_str
	call	dump_di_state
	ret

test_decrypt_imports_v4:
	call	reset_fixture
	call	decrypt_imports_v4
	mov	edi, offset s_t1_di4
	call	print_str
	call	dump_di_state
	ret

; ---- test_demangle_api ------------------------------------------------------
test_demangle_api:
	call	reset_fixture
	; pe_dir_size = RVA -> demangle_api uses it as file ofs into lpFileData
	; for terminator descriptor at lpFileData+pe_dir_size we need to make sure
	; the dword at that offset is 0. With reset_fixture lpFileData=heavy_fixture
	; and pe_dir_size=0x1500 (>4KB), out of fixture bounds. Set pe_dir_size
	; to 0x800 (inside heavy_fixture, zeros).
	mov	dword ptr [pe_dir_size], 800h
	call	demangle_api
	mov	edi, offset s_t1_dma
	call	print_str
	; dump globals it may have written
	mov	ebx, offset s_lbl_sib
	mov	edi, offset sort_iat_base
	mov	ecx, 4
	call	dump_label_and_bytes
	mov	ebx, offset s_lbl_sic
	mov	edi, offset sort_iat_count
	mov	ecx, 4
	call	dump_label_and_bytes
	ret

; ---- test_demangle_imports --------------------------------------------------
test_demangle_imports:
	call	reset_fixture
	mov	dword ptr [pe_dir_size], 800h
	call	demangle_imports
	mov	edi, offset s_t1_dmi
	call	print_str
	mov	ebx, offset s_lbl_sib
	mov	edi, offset sort_iat_base
	mov	ecx, 4
	call	dump_label_and_bytes
	mov	ebx, offset s_lbl_sic
	mov	edi, offset sort_iat_count
	mov	ecx, 4
	call	dump_label_and_bytes
	ret

; ---- test_fix_opcodes -------------------------------------------------------
; fix_opcodes reads pPEHdr+0x104/+0x108/+0x10C for {start_va, loop_count, scan_offset}.
; Stub pPEHdr to point inside heavy_fixture with loop_count=1, scan_offset=0x200
; (lpFileData+0x200 = heavy_fixture+0x200 which is zeros -> no E8/CC/CD/0F matches).
test_fix_opcodes:
	call	reset_fixture
	mov	dword ptr [pPEHdr], offset heavy_fixture
	mov	dword ptr [heavy_fixture+104h], 0	; ebx start
	mov	dword ptr [heavy_fixture+108h], 1	; loop count
	mov	dword ptr [heavy_fixture+10Ch], 200h	; scan offset
	call	fix_opcodes
	mov	edi, offset s_t1_fo
	call	print_str
	; dump first 0x40 bytes of heavy_fixture to see modifications
	mov	ebx, offset s_lbl_buf
	mov	edi, offset heavy_fixture
	mov	ecx, 40h
	call	dump_label_and_bytes
	ret

; ---- test_fix_calls_v1..v5 --------------------------------------------------
test_fix_calls_v1:
	call	reset_fixture
	mov	dword ptr [num_sections], 3
	mov	dword ptr [heavy_fixture+28h+0Ch], 2000h
	mov	dword ptr [heavy_fixture+28h+10h], 100h
	mov	dword ptr [heavy_fixture+28h+14h], 500h
	mov	dword ptr [heavy_fixture+50h+0Ch], 3000h
	mov	dword ptr [heavy_fixture+50h+10h], 100h
	mov	dword ptr [heavy_fixture+50h+14h], 600h
	call	fix_calls_v1
	mov	edi, offset s_t1_fc1
	call	print_str
	mov	ebx, offset s_lbl_buf
	mov	edi, offset heavy_fixture
	mov	ecx, 40h
	call	dump_label_and_bytes
	ret

test_fix_calls_v2:
	call	reset_fixture
	mov	dword ptr [num_sections], 3
	mov	dword ptr [heavy_fixture+28h+0Ch], 2000h
	mov	dword ptr [heavy_fixture+28h+10h], 100h
	mov	dword ptr [heavy_fixture+28h+14h], 500h
	mov	dword ptr [heavy_fixture+50h+0Ch], 3000h
	mov	dword ptr [heavy_fixture+50h+10h], 100h
	mov	dword ptr [heavy_fixture+50h+14h], 600h
	call	fix_calls_v2
	mov	edi, offset s_t1_fc2
	call	print_str
	mov	ebx, offset s_lbl_buf
	mov	edi, offset heavy_fixture
	mov	ecx, 40h
	call	dump_label_and_bytes
	ret

test_fix_calls_v3:
	call	reset_fixture
	mov	dword ptr [num_sections], 3
	mov	dword ptr [heavy_fixture+28h+0Ch], 2000h
	mov	dword ptr [heavy_fixture+28h+10h], 100h
	mov	dword ptr [heavy_fixture+28h+14h], 500h
	mov	dword ptr [heavy_fixture+50h+0Ch], 3000h
	mov	dword ptr [heavy_fixture+50h+10h], 100h
	mov	dword ptr [heavy_fixture+50h+14h], 600h
	call	fix_calls_v3
	mov	edi, offset s_t1_fc3
	call	print_str
	mov	ebx, offset s_lbl_buf
	mov	edi, offset heavy_fixture
	mov	ecx, 40h
	call	dump_label_and_bytes
	ret

test_fix_calls_v4:
	call	reset_fixture
	mov	dword ptr [num_sections], 3
	mov	dword ptr [heavy_fixture+28h+0Ch], 2000h
	mov	dword ptr [heavy_fixture+28h+10h], 100h
	mov	dword ptr [heavy_fixture+28h+14h], 500h
	mov	dword ptr [heavy_fixture+50h+0Ch], 3000h
	mov	dword ptr [heavy_fixture+50h+10h], 100h
	mov	dword ptr [heavy_fixture+50h+14h], 600h
	call	fix_calls_v4
	mov	edi, offset s_t1_fc4
	call	print_str
	mov	ebx, offset s_lbl_buf
	mov	edi, offset heavy_fixture
	mov	ecx, 40h
	call	dump_label_and_bytes
	ret

; ---- test_walk_api_chain_v1/v2/v3 ------------------------------------------
; Each function reads 0x190 bytes from [api_node_va+ebx] via RPM, decrypts,
; loops on api_s_next != 0. With zero input, decrypted struct is all zero so
; api_s_next = 0 -> single iteration then return.
test_walk_api_chain_v1:
	call	reset_fixture
	; zero api_struct (180h dwords) + heavy_fixture
	mov	edi, offset api_struct
	mov	ecx, 100h
	xor	eax, eax
	rep	stosd
	mov	dword ptr [api_node_va], 0
	mov	dword ptr [api_lib_key], 0
	mov	dword ptr [process_info], 1	; non-null
	mov	ebx, offset heavy_fixture	; "remote" base
	call	walk_api_chain_v1
	mov	edi, offset s_t1_wac1
	call	print_str
	mov	ebx, offset s_lbl_apis
	mov	edi, offset api_struct
	mov	ecx, 40h
	call	dump_label_and_bytes
	ret

test_walk_api_chain_v2:
	call	reset_fixture
	mov	edi, offset api_struct
	mov	ecx, 100h
	xor	eax, eax
	rep	stosd
	mov	dword ptr [api_node_va], 0
	mov	dword ptr [api_struct_data], 0
	mov	dword ptr [process_info], 1
	mov	ebx, offset heavy_fixture
	call	walk_api_chain_v2
	mov	edi, offset s_t1_wac2
	call	print_str
	mov	ebx, offset s_lbl_apis
	mov	edi, offset api_struct
	mov	ecx, 40h
	call	dump_label_and_bytes
	ret

test_walk_api_chain_v3:
	call	reset_fixture
	mov	edi, offset api_struct
	mov	ecx, 100h
	xor	eax, eax
	rep	stosd
	; v3 reads directly from [api_node_va] (no ebx-relative). Craft buffer so the
	; post-decrypt xor block leaves api_s_flags bit 30 = 0 and api_chain_ptr = 0.
	; Block: [+0x14] = old ^ 0xFF150003 ^ (edi<<2). edi = buf[+8] = 0.
	; To clear bit 30 of result, old must have bit 30 = 1: set 0x40000000.
	; Block: [+0x44] = old ^ 0xFF150003 ^ (edi*0xD) = old ^ 0xFF150003 (edi=0).
	; To get 0 result, old must = 0xFF150003.
	mov	dword ptr [heavy_fixture+14h], 40000000h
	mov	dword ptr [heavy_fixture+44h], 0FF150003h
	mov	dword ptr [api_node_va], offset heavy_fixture
	mov	dword ptr [api_struct_data], 0
	mov	dword ptr [process_info], 1
	mov	dword ptr [api_chain_ptr], 0
	call	walk_api_chain_v3
	mov	edi, offset s_t1_wac3
	call	print_str
	mov	ebx, offset s_lbl_apis
	mov	edi, offset api_struct
	mov	ecx, 40h
	call	dump_label_and_bytes
	ret

test_fix_calls_v5:
	call	reset_fixture
	mov	dword ptr [num_sections], 3
	mov	dword ptr [heavy_fixture+28h+0Ch], 2000h
	mov	dword ptr [heavy_fixture+28h+10h], 100h
	mov	dword ptr [heavy_fixture+28h+14h], 500h
	mov	dword ptr [heavy_fixture+50h+0Ch], 3000h
	mov	dword ptr [heavy_fixture+50h+10h], 100h
	mov	dword ptr [heavy_fixture+50h+14h], 600h
	call	fix_calls_v5
	mov	edi, offset s_t1_fc5
	call	print_str
	mov	ebx, offset s_lbl_buf
	mov	edi, offset heavy_fixture
	mov	ecx, 40h
	call	dump_label_and_bytes
	ret

; ---- test_main -------------------------------------------------------------
test_main:
	push	dword ptr STD_OUTPUT_HANDLE
	call	GetStdHandle
	mov	[hStdout], eax

	call	test_decrypt_imports_v1
	call	test_decrypt_imports_v2
	call	test_decrypt_imports_v3
	call	test_decrypt_imports_v4
	call	test_demangle_api
	call	test_demangle_imports
	call	test_fix_opcodes
	call	test_fix_calls_v1
	call	test_fix_calls_v2
	call	test_fix_calls_v3
	call	test_fix_calls_v4
	call	test_fix_calls_v5
	call	test_walk_api_chain_v1
	call	test_walk_api_chain_v2
	call	test_walk_api_chain_v3

	push	dword ptr 0h
	call	ExitProcess

CODE ENDS

DATA SEGMENT PARA PUBLIC USE32 "DATA"

hStdout		dd 0
bytes_written	dd 0
hex_buf		db 1024 dup(0)


s_t1_di1	db 'decrypt_imports_v1_t1 1-sec pe_dir_size=0x1500 buf_proc_mem[0]=0x12345678 terminator descriptor', 0Ah, 0
s_t1_di2	db 'decrypt_imports_v2_t1 same fixture as v1', 0Ah, 0
s_t1_di3	db 'decrypt_imports_v3_t1 same fixture as v1', 0Ah, 0
s_t1_di4	db 'decrypt_imports_v4_t1 same fixture as v1', 0Ah, 0
s_t1_dma	db 'demangle_api_t1 terminator descriptor', 0Ah, 0
s_t1_dmi	db 'demangle_imports_t1 empty import_dll_ptrs + terminator descriptor', 0Ah, 0
s_t1_fo		db 'fix_opcodes_t1 3 sections empty content', 0Ah, 0
s_t1_fc1	db 'fix_calls_v1_t1 3 sections empty content', 0Ah, 0
s_t1_fc2	db 'fix_calls_v2_t1 3 sections empty content', 0Ah, 0
s_t1_fc3	db 'fix_calls_v3_t1 3 sections empty content', 0Ah, 0
s_t1_fc4	db 'fix_calls_v4_t1 3 sections empty content', 0Ah, 0
s_t1_fc5	db 'fix_calls_v5_t1 3 sections empty content', 0Ah, 0
s_t1_wac1	db 'walk_api_chain_v1_t1 zero buffer (single iter)', 0Ah, 0
s_t1_wac2	db 'walk_api_chain_v2_t1 zero buffer (single iter)', 0Ah, 0
s_t1_wac3	db 'walk_api_chain_v3_t1 zero buffer (single iter)', 0Ah, 0
s_lbl_apis	db '  api_struct[0..0x40]: ', 0
s_lbl_sib	db '  sort_iat_base: ', 0
s_lbl_sic	db '  sort_iat_count: ', 0
s_lbl_buf	db '  heavy_fixture[0..0x40]: ', 0
s_lbl_di1_ba	db '  import_base_adj: ', 0
s_lbl_di1_pd	db '  pe_dir_size (now fileofs): ', 0
s_lbl_di1_so	db '  import_sec_off: ', 0
s_lbl_di1_ss	db '  import_sec_size: ', 0
s_lbl_di1_sv	db '  import_sec_va: ', 0
s_lbl_di1_lk	db '  L_00410567: ', 0

; fixture for heavy tests
heavy_fixture	db 1000h dup(0)

; ---- INCLUDE data segments --------------------------------------------------
; These define all the globals the included code segments reference.
INCLUDE ..\src\data\shellcode.asm
INCLUDE ..\src\data\big_table.asm
INCLUDE ..\src\data\patches_data.asm
INCLUDE ..\src\data\strings.asm
INCLUDE ..\src\data\openfilename_data.asm
INCLUDE ..\src\data\variables.asm

DATA ENDS

END test_main
