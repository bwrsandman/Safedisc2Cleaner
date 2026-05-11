; OPENFILENAME structure (0x4C = 76 bytes) for GetOpenFileNameA
; offsets: +0=lStructSize, +4=hwndOwner, +8=hInstance, +0Ch=lpstrFilter,
; +1Ch=lpstrFile (sz_target_path), +20=nMaxFile (4096), +34=Flags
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
; STARTUPINFO for CreateProcessA (cb = 0x44, rest zero-init)
startup_info LABEL DWORD
	db	44h, 00h, 00h, 00h
L_0041056C LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h
; PROCESS_INFORMATION (hProcess, hThread, dwProcessId, dwThreadId)
process_info LABEL DWORD
	db	00h, 00h, 00h, 00h
L_004105B4 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
L_004105C0 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
L_004105E0 LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
