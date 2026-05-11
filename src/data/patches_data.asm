; Patch templates written into target process at breakpoint sites.
; Many sites are self-modifying: imm32 operands are patched in at runtime.

; EB FE = jmp $-2 (infinite loop trap, anti-disassembly + BP trigger)
L_0040F3CC LABEL DWORD
	db	0EBh, 0FEh, 00h
; 9D C3 = popf; ret
L_0040F3CF LABEL DWORD
	db	9Dh, 0C3h
; push imm32 ; ret (jumps to ExitProcess; imm32 patched at runtime)
L_0040F3D1 LABEL DWORD
	db	68h
patch_exitproc_addr LABEL DWORD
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
