; SafeDisc 2 compiled PE-loader shellcode (extracted from target at VA 0x40B000)
; Annotated: each db line shows decoded mnemonic as comment.
; build.rs parses db lines to produce shellcode.bin.


; --- L_0040B000: copy FPU/GP state struct to SafeDisc globals ---
L_0040B000 LABEL DWORD
	db	08Bh, 054h, 024h, 004h	; mov edx, dword [esp + 4]
	db	053h	; push ebx
	db	08Bh, 002h	; mov eax, dword [edx]
	db	056h	; push esi
	db	0A3h, 0ACh, 028h, 08Eh, 000h	; mov dword [0x8e28ac], eax
	db	08Dh, 05Ah, 004h	; lea ebx, [edx + 4]
	db	08Bh, 003h	; mov eax, dword [ebx]
	db	055h	; push ebp
	db	083h, 0C2h, 008h	; add edx, 8
	db	0A3h, 048h, 062h, 08Fh, 000h	; mov dword [0x8f6248], eax
	db	031h, 0C0h	; xor eax, eax
	db	031h, 0C9h	; xor ecx, ecx
	db	090h	; nop
	db	08Bh, 01Ah	; mov ebx, dword [edx]
	db	040h	; inc eax
	db	089h, 099h, 0E0h, 0A4h, 06Fh, 000h	; mov dword [ecx + 0x6fa4e0], ebx
	db	08Bh, 05Ah, 004h	; mov ebx, dword [edx + 4]
	db	089h, 099h, 0E4h, 0A4h, 06Fh, 000h	; mov dword [ecx + 0x6fa4e4], ebx
	db	08Bh, 05Ah, 008h	; mov ebx, dword [edx + 8]
	db	089h, 099h, 0E8h, 0A4h, 06Fh, 000h	; mov dword [ecx + 0x6fa4e8], ebx
	db	0D9h, 042h, 00Ch	; fld dword [edx + 0xc]
	db	0D9h, 099h, 0ECh, 0A4h, 06Fh, 000h	; fstp dword [ecx + 0x6fa4ec]
	db	0D9h, 042h, 010h	; fld dword [edx + 0x10]
	db	0D9h, 099h, 0F0h, 0A4h, 06Fh, 000h	; fstp dword [ecx + 0x6fa4f0]
	db	0D9h, 042h, 014h	; fld dword [edx + 0x14]
	db	0D9h, 099h, 0F4h, 0A4h, 06Fh, 000h	; fstp dword [ecx + 0x6fa4f4]
	db	0D9h, 042h, 018h	; fld dword [edx + 0x18]
	db	0D9h, 099h, 0F8h, 0A4h, 06Fh, 000h	; fstp dword [ecx + 0x6fa4f8]
	db	0D9h, 042h, 01Ch	; fld dword [edx + 0x1c]
	db	0D9h, 099h, 0FCh, 0A4h, 06Fh, 000h	; fstp dword [ecx + 0x6fa4fc]
	db	0D9h, 042h, 020h	; fld dword [edx + 0x20]
	db	0D9h, 099h, 000h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa500]
	db	0D9h, 042h, 024h	; fld dword [edx + 0x24]
	db	0D9h, 099h, 004h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa504]
	db	0D9h, 042h, 028h	; fld dword [edx + 0x28]
	db	0D9h, 099h, 008h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa508]
	db	0D9h, 042h, 02Ch	; fld dword [edx + 0x2c]
	db	0D9h, 099h, 00Ch, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa50c]
	db	0D9h, 042h, 030h	; fld dword [edx + 0x30]
	db	0D9h, 099h, 010h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa510]
	db	0D9h, 042h, 034h	; fld dword [edx + 0x34]
	db	0D9h, 099h, 014h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa514]
	db	0D9h, 042h, 038h	; fld dword [edx + 0x38]
	db	0D9h, 099h, 018h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa518]
	db	0D9h, 042h, 03Ch	; fld dword [edx + 0x3c]
	db	0D9h, 099h, 01Ch, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa51c]
	db	0D9h, 042h, 040h	; fld dword [edx + 0x40]
	db	0D9h, 099h, 020h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa520]
	db	0D9h, 042h, 044h	; fld dword [edx + 0x44]
	db	0D9h, 099h, 024h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa524]
	db	0D9h, 042h, 048h	; fld dword [edx + 0x48]
	db	0D9h, 099h, 028h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa528]
	db	0D9h, 042h, 04Ch	; fld dword [edx + 0x4c]
	db	0D9h, 099h, 02Ch, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa52c]
	db	0D9h, 042h, 050h	; fld dword [edx + 0x50]
	db	0D9h, 099h, 030h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa530]
	db	0D9h, 042h, 054h	; fld dword [edx + 0x54]
	db	0D9h, 099h, 034h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa534]
	db	0D9h, 042h, 058h	; fld dword [edx + 0x58]
	db	0D9h, 099h, 038h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa538]
	db	0D9h, 042h, 05Ch	; fld dword [edx + 0x5c]
	db	0D9h, 099h, 03Ch, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa53c]
	db	0D9h, 042h, 060h	; fld dword [edx + 0x60]
	db	0D9h, 099h, 040h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa540]
	db	0D9h, 042h, 064h	; fld dword [edx + 0x64]
	db	0D9h, 099h, 044h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa544]
	db	0D9h, 042h, 068h	; fld dword [edx + 0x68]
	db	0D9h, 099h, 048h, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa548]
	db	0D9h, 042h, 06Ch	; fld dword [edx + 0x6c]
	db	0D9h, 099h, 04Ch, 0A5h, 06Fh, 000h	; fstp dword [ecx + 0x6fa54c]
	db	08Bh, 05Ah, 070h	; mov ebx, dword [edx + 0x70]
	db	089h, 099h, 050h, 0A5h, 06Fh, 000h	; mov dword [ecx + 0x6fa550], ebx
	db	08Bh, 05Ah, 074h	; mov ebx, dword [edx + 0x74]
	db	089h, 099h, 054h, 0A5h, 06Fh, 000h	; mov dword [ecx + 0x6fa554], ebx
	db	08Ah, 05Ah, 078h	; mov bl, byte [edx + 0x78]
	db	088h, 099h, 058h, 0A5h, 06Fh, 000h	; mov byte [ecx + 0x6fa558], bl
	db	08Ah, 05Ah, 079h	; mov bl, byte [edx + 0x79]
	db	088h, 099h, 059h, 0A5h, 06Fh, 000h	; mov byte [ecx + 0x6fa559], bl
	db	08Ah, 05Ah, 07Ah	; mov bl, byte [edx + 0x7a]
	db	088h, 099h, 05Ah, 0A5h, 06Fh, 000h	; mov byte [ecx + 0x6fa55a], bl
	db	08Ah, 05Ah, 07Bh	; mov bl, byte [edx + 0x7b]
	db	088h, 099h, 05Bh, 0A5h, 06Fh, 000h	; mov byte [ecx + 0x6fa55b], bl
	db	08Ah, 05Ah, 07Ch	; mov bl, byte [edx + 0x7c]
	db	088h, 099h, 05Ch, 0A5h, 06Fh, 000h	; mov byte [ecx + 0x6fa55c], bl
	db	08Ah, 05Ah, 07Dh	; mov bl, byte [edx + 0x7d]
	db	088h, 099h, 05Dh, 0A5h, 06Fh, 000h	; mov byte [ecx + 0x6fa55d], bl
	db	08Ah, 05Ah, 07Eh	; mov bl, byte [edx + 0x7e]
	db	083h, 0EAh, 080h	; sub edx, 0xffffff80
	db	088h, 099h, 05Eh, 0A5h, 06Fh, 000h	; mov byte [ecx + 0x6fa55e], bl
	db	083h, 0E9h, 080h	; sub ecx, 0xffffff80
	db	083h, 0F8h, 008h	; cmp eax, 8
	db	00Fh, 08Ch, 0A4h, 0FEh, 0FFh, 0FFh	; jl 0x40b020
	db	031h, 0D2h	; xor edx, edx
	db	031h, 0C0h	; xor eax, eax
	db	08Bh, 088h, 0E0h, 0A4h, 06Fh, 000h	; mov ecx, dword [eax + 0x6fa4e0]
	db	085h, 0C9h	; test ecx, ecx
	db	074h, 02Dh	; je 0x40b1b7
	db	08Bh, 035h, 004h, 02Ch, 08Fh, 000h	; mov esi, dword [0x8f2c04]
	db	049h	; dec ecx
	db	089h, 0F3h	; mov ebx, esi
	db	08Bh, 05Bh, 004h	; mov ebx, dword [ebx + 4]
	db	00Fh, 0B6h, 01Ch, 00Bh	; movzx ebx, byte [ebx + ecx]
	db	081h, 0E3h, 080h, 000h, 000h, 000h	; and ebx, 0x80
	db	074h, 004h	; je 0x40b1a6
	db	031h, 0DBh	; xor ebx, ebx
	db	0EBh, 00Bh	; jmp 0x40b1b1
	db	08Dh, 01Ch, 049h	; lea ebx, [ecx + ecx*2]
	db	0C1h, 0E3h, 005h	; shl ebx, 5
	db	08Dh, 01Ch, 08Bh	; lea ebx, [ebx + ecx*4]
	db	003h, 01Eh	; add ebx, dword [esi]
	db	089h, 098h, 0E0h, 0A4h, 06Fh, 000h	; mov dword [eax + 0x6fa4e0], ebx
	db	08Bh, 098h, 0E4h, 0A4h, 06Fh, 000h	; mov ebx, dword [eax + 0x6fa4e4]
	db	085h, 0DBh	; test ebx, ebx
	db	074h, 02Dh	; je 0x40b1ee
	db	08Bh, 035h, 028h, 00Eh, 088h, 000h	; mov esi, dword [0x880e28]
	db	04Bh	; dec ebx
	db	089h, 0F1h	; mov ecx, esi
	db	08Bh, 049h, 004h	; mov ecx, dword [ecx + 4]
	db	00Fh, 0B6h, 00Ch, 019h	; movzx ecx, byte [ecx + ebx]
	db	081h, 0E1h, 080h, 000h, 000h, 000h	; and ecx, 0x80
	db	074h, 007h	; je 0x40b1e0
	db	031h, 0DBh	; xor ebx, ebx
	db	0EBh, 00Bh	; jmp 0x40b1e8
	db	08Dh, 040h, 000h	; lea eax, [eax]
	db	069h, 0DBh, 09Ch, 001h, 000h, 000h	; imul ebx, ebx, 0x19c
	db	003h, 01Eh	; add ebx, dword [esi]
	db	089h, 098h, 0E4h, 0A4h, 06Fh, 000h	; mov dword [eax + 0x6fa4e4], ebx
	db	08Bh, 098h, 050h, 0A5h, 06Fh, 000h	; mov ebx, dword [eax + 0x6fa550]
	db	085h, 0DBh	; test ebx, ebx
	db	074h, 02Ah	; je 0x40b222
	db	08Bh, 035h, 0DCh, 030h, 094h, 000h	; mov esi, dword [0x9430dc]
	db	04Bh	; dec ebx
	db	089h, 0F1h	; mov ecx, esi
	db	08Bh, 049h, 004h	; mov ecx, dword [ecx + 4]
	db	00Fh, 0B6h, 00Ch, 019h	; movzx ecx, byte [ecx + ebx]
	db	081h, 0E1h, 080h, 000h, 000h, 000h	; and ecx, 0x80
	db	074h, 004h	; je 0x40b214
	db	031h, 0DBh	; xor ebx, ebx
	db	0EBh, 008h	; jmp 0x40b21c
	db	069h, 0DBh, 0A8h, 005h, 000h, 000h	; imul ebx, ebx, 0x5a8
	db	003h, 01Eh	; add ebx, dword [esi]
	db	089h, 098h, 050h, 0A5h, 06Fh, 000h	; mov dword [eax + 0x6fa550], ebx
	db	042h	; inc edx
	db	083h, 0E8h, 080h	; sub eax, 0xffffff80
	db	083h, 0FAh, 008h	; cmp edx, 8
	db	00Fh, 08Ch, 051h, 0FFh, 0FFh, 0FFh	; jl 0x40b180
	db	031h, 0DBh	; xor ebx, ebx
	db	083h, 03Dh, 0ACh, 028h, 08Eh, 000h, 000h	; cmp dword [0x8e28ac], 0
	db	07Eh, 040h	; jle 0x40b27a
	db	031h, 0EDh	; xor ebp, ebp
	db	0BEh, 0E0h, 0A4h, 06Fh, 000h	; mov esi, 0x6fa4e0
	db	0B9h, 0BEh, 0CDh, 095h, 000h	; mov ecx, 0x95cdbe
	db	056h	; push esi
	db	06Ah, 004h	; push 4
	db	0E8h, 0A2h, 070h, 003h, 000h	; call 0x4422f0
	db	089h, 085h, 0E8h, 0A4h, 06Fh, 000h	; mov dword [ebp + 0x6fa4e8], eax
	db	08Bh, 085h, 0E8h, 0A4h, 06Fh, 000h	; mov eax, dword [ebp + 0x6fa4e8]
	db	085h, 0C0h	; test eax, eax
	db	07Ch, 00Dh	; jl 0x40b26b
	db	0B9h, 0BEh, 0CDh, 095h, 000h	; mov ecx, 0x95cdbe
	db	06Ah, 001h	; push 1
	db	050h	; push eax
	db	0E8h, 0D5h, 070h, 003h, 000h	; call 0x442340
	db	043h	; inc ebx
	db	083h, 0EEh, 080h	; sub esi, 0xffffff80
	db	083h, 0EDh, 080h	; sub ebp, 0xffffff80
	db	03Bh, 01Dh, 0ACh, 028h, 08Eh, 000h	; cmp ebx, dword [0x8e28ac]
	db	07Ch, 0C7h	; jl 0x40b241
	db	083h, 03Dh, 0A0h, 010h, 060h, 000h, 000h	; cmp dword [0x6010a0], 0
	db	075h, 006h	; jne 0x40b289
	db	0FFh, 015h, 0A8h, 010h, 060h, 000h	; call dword [0x6010a8]
	db	05Dh	; pop ebp
	db	05Eh	; pop esi
	db	05Bh	; pop ebx
	db	0C3h	; ret
	db	000h, 000h	; add byte [eax], al
	db	000h	; add byte [ebp - 0x77], dl

; --- L_0040B290: PE loader / SafeDisc main decryption stub ---
L_0040B290 LABEL DWORD
	db	055h
	db	089h
	db	0E5h, 056h	; in eax, 0x56
	db	057h	; push edi
	db	081h, 0ECh, 080h, 000h, 000h, 000h	; sub esp, 0x80
	db	0B8h, 0CCh, 0CCh, 0CCh, 0CCh	; mov eax, 0xcccccccc
	db	08Dh, 03Ch, 024h	; lea edi, [esp]
	db	0B9h, 020h, 000h, 000h, 000h	; mov ecx, 0x20
	db	0F3h, 0ABh	; rep stosd dword es:[edi], eax
	db	0C7h, 005h, 0E0h, 02Bh, 08Eh, 000h, 000h, 000h	; mov dword [0x8e2be0], 0
	db	000h, 000h
	db	0C7h, 045h, 084h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x7c], 0
	db	0C7h, 045h, 088h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x78], 0
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 000h, 000h	; mov dword [ebp - 0x88], 0
	db	000h, 000h
	db	0C7h, 045h, 08Ch, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x74], 0
	db	0C7h, 045h, 090h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x70], 0
	db	0C7h, 045h, 094h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x6c], 0
	db	0C7h, 045h, 098h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x68], 0
	db	0C7h, 045h, 09Ch, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x64], 0
	db	0C7h, 045h, 0A0h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x60], 0
	db	0C7h, 045h, 0A4h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x5c], 0
	db	0C7h, 045h, 0A8h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x58], 0
	db	0C7h, 085h, 07Ch, 0FFh, 0FFh, 0FFh, 000h, 000h	; mov dword [ebp - 0x84], 0
	db	000h, 000h
	db	0C7h, 045h, 0ACh, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x54], 0
	db	0C7h, 045h, 0B0h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x50], 0
	db	0C7h, 045h, 0B4h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x4c], 0
	db	0C7h, 045h, 0B8h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x48], 0
	db	0C7h, 045h, 0BCh, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x44], 0
	db	0C7h, 045h, 0C0h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x40], 0
	db	0C7h, 045h, 0C4h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x3c], 0
	db	0C7h, 045h, 0C8h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x38], 0
	db	0C7h, 045h, 0CCh, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x34], 0
	db	0C7h, 045h, 0D0h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x30], 0
	db	0C7h, 045h, 0D4h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x2c], 0
	db	0C7h, 045h, 0D8h, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x28], 0
	db	0C7h, 045h, 0DCh, 000h, 000h, 000h, 000h	; mov dword [ebp - 0x24], 0
	db	08Dh, 04Dh, 0E0h	; lea ecx, [ebp - 0x20]
	db	0E8h, 0BFh, 0EDh, 0FFh, 0FFh	; call 0x40a130
	db	0A1h, 038h, 012h, 094h, 000h	; mov eax, dword [0x941238]
	db	089h, 045h, 080h	; mov dword [ebp - 0x80], eax
	db	0E8h, 062h, 039h, 0F0h, 0FFh	; call 0x30ece0
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Dh, 045h, 0DCh	; lea eax, [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 015h, 00Eh, 000h, 000h	; call 0x40c1a0
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b39a
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 06Dh, 013h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 06Dh, 00Eh, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 030h	; add dword [ebp - 0x88], 0x30
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 010h	; add dword [ebp - 0x88], 0x10
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 084h	; lea edi, [ebp - 0x7c]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 014h, 015h, 094h, 000h	; mov edi, 0x941514
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 02Ch, 0ADh, 06Fh, 000h	; mov edi, 0x6fad2c
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 030h, 0ADh, 06Fh, 000h	; mov edi, 0x6fad30
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 034h, 0ADh, 06Fh, 000h	; mov edi, 0x6fad34
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 064h, 02Ch, 08Fh, 000h	; mov edi, 0x8f2c64
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 0E4h, 030h, 094h, 000h	; mov edi, 0x9430e4
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 0A6h, 0CDh, 095h, 000h	; mov edi, 0x95cda6
	db	0A4h	; movsb byte es:[edi], byte [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 0C8h, 0CDh, 095h, 000h	; mov edi, 0x95cdc8
	db	0A4h	; movsb byte es:[edi], byte [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	06Ah, 000h	; push 0
	db	0E8h, 06Ch, 023h, 0F0h, 0FFh	; call 0x30d7f0
	db	059h	; pop ecx
	db	005h, 0D4h, 000h, 000h, 000h	; add eax, 0xd4
	db	089h, 0C7h	; mov edi, eax
	db	066h, 0A5h	; movsw word es:[edi], word [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 048h, 05Bh, 088h, 000h	; mov edi, 0x885b48
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 020h, 02Ch, 08Fh, 000h	; mov edi, 0x8f2c20
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 0B4h, 02Ch, 08Eh, 000h	; mov edi, 0x8e2cb4
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 04Ch, 02Ch, 08Eh, 000h	; mov edi, 0x8e2c4c
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 0ECh, 012h, 094h, 000h	; mov edi, 0x9412ec
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 0C8h, 076h, 05Fh, 000h	; mov edi, 0x5f76c8
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 0CCh, 076h, 05Fh, 000h	; mov edi, 0x5f76cc
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 0D0h, 076h, 05Fh, 000h	; mov edi, 0x5f76d0
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 0ECh, 0CCh, 095h, 000h	; mov edi, 0x95ccec
	db	066h, 0A5h	; movsw word es:[edi], word [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 070h, 0CCh, 095h, 000h	; mov edi, 0x95cc70
	db	066h, 0A5h	; movsw word es:[edi], word [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 080h, 0CCh, 095h, 000h	; mov edi, 0x95cc80
	db	066h, 0A5h	; movsw word es:[edi], word [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 020h, 025h, 08Fh, 000h	; mov edi, 0x8f2520
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0E0h	; lea edi, [ebp - 0x20]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0E0h	; lea edi, [ebp - 0x20]
	db	083h, 0C7h, 004h	; add edi, 4
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0E0h	; lea edi, [ebp - 0x20]
	db	083h, 0C7h, 008h	; add edi, 8
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0E0h	; lea edi, [ebp - 0x20]
	db	083h, 0C7h, 00Ch	; add edi, 0xc
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0E0h	; lea edi, [ebp - 0x20]
	db	083h, 0C7h, 010h	; add edi, 0x10
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0E0h	; lea edi, [ebp - 0x20]
	db	083h, 0C7h, 014h	; add edi, 0x14
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 06Ch, 062h, 08Fh, 000h	; mov edi, 0x8f626c
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 0D0h, 0ADh, 06Fh, 000h	; mov edi, 0x6fadd0
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	0BFh, 058h, 0AEh, 06Fh, 000h	; mov edi, 0x6fae58
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	068h, 07Ch, 016h, 061h, 000h	; push 0x61167c
	db	0E8h, 00Ch, 050h, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 08Ch	; lea edi, [ebp - 0x74]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 08Ch	; mov eax, dword [ebp - 0x74]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 06Bh, 02Dh, 0ECh, 0FFh	; call 0x2ce3c0
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 08Ch	; mov eax, dword [ebp - 0x74]
	db	050h	; push eax
	db	0E8h, 0B0h, 010h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 0AAh, 00Bh, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b686
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 081h, 010h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 081h, 00Bh, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b6af
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 090h, 016h, 061h, 000h	; push 0x611690
	db	0E8h, 07Dh, 04Fh, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 090h	; lea edi, [ebp - 0x70]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 090h	; mov eax, dword [ebp - 0x70]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 0FCh, 01Ch, 0F1h, 0FFh	; call 0x31d3e0
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 090h	; mov eax, dword [ebp - 0x70]
	db	050h	; push eax
	db	0E8h, 021h, 010h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 01Bh, 00Bh, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b715
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 0F2h, 00Fh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 0F2h, 00Ah, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b73e
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 0A4h, 016h, 061h, 000h	; push 0x6116a4
	db	0E8h, 0EEh, 04Eh, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0A4h	; lea edi, [ebp - 0x5c]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0A4h	; mov eax, dword [ebp - 0x5c]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 05Dh, 07Ah, 0E9h, 0FFh	; call 0x2a31d0
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 0A4h	; mov eax, dword [ebp - 0x5c]
	db	050h	; push eax
	db	0E8h, 092h, 00Fh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 08Ch, 00Ah, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b7a4
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 063h, 00Fh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 063h, 00Ah, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b7cd
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 0B8h, 016h, 061h, 000h	; push 0x6116b8
	db	0E8h, 05Fh, 04Eh, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 094h	; lea edi, [ebp - 0x6c]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 094h	; mov eax, dword [ebp - 0x6c]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 0CEh, 00Bh, 0F1h, 0FFh	; call 0x31c3d0
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 094h	; mov eax, dword [ebp - 0x6c]
	db	050h	; push eax
	db	0E8h, 003h, 00Fh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 0FDh, 009h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b833
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 0D4h, 00Eh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 0D4h, 009h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b85c
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	0E8h, 0A5h, 0ABh, 0FCh, 0FFh	; call 0x3d6410
	db	0E8h, 010h, 0AEh, 0F2h, 0FFh	; call 0x336680
	db	068h, 0CCh, 016h, 061h, 000h	; push 0x6116cc
	db	0E8h, 0C6h, 04Dh, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 098h	; lea edi, [ebp - 0x68]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 098h	; mov eax, dword [ebp - 0x68]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 045h, 015h, 0F1h, 0FFh	; call 0x31cde0
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 098h	; mov eax, dword [ebp - 0x68]
	db	050h	; push eax
	db	0E8h, 06Ah, 00Eh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 064h, 009h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b8cc
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 03Bh, 00Eh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 03Bh, 009h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b8f5
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 0E0h, 016h, 061h, 000h	; push 0x6116e0
	db	0E8h, 037h, 04Dh, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 09Ch	; lea edi, [ebp - 0x64]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 09Ch	; mov eax, dword [ebp - 0x64]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0B9h, 054h, 067h, 08Fh, 000h	; mov ecx, 0x8f6754
	db	0E8h, 0B1h, 0D4h, 0E9h, 0FFh	; call 0x2a8de0
	db	08Bh, 045h, 09Ch	; mov eax, dword [ebp - 0x64]
	db	050h	; push eax
	db	0E8h, 0D8h, 00Dh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	068h, 0F0h, 016h, 061h, 000h	; push 0x6116f0
	db	0E8h, 0F7h, 04Ch, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 0C7h, 008h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b969
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 09Eh, 00Dh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 09Eh, 008h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b992
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0A0h	; lea edi, [ebp - 0x60]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0A0h	; mov eax, dword [ebp - 0x60]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 0A4h, 043h, 0FBh, 0FFh	; call 0x3bfd60
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 0A0h	; mov eax, dword [ebp - 0x60]
	db	050h	; push eax
	db	0E8h, 049h, 00Dh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 043h, 008h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40b9ed
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 01Ah, 00Dh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 01Ah, 008h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40ba16
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 004h, 017h, 061h, 000h	; push 0x611704
	db	0E8h, 016h, 04Ch, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0A8h	; lea edi, [ebp - 0x58]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0A8h	; mov eax, dword [ebp - 0x58]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 0A5h, 02Dh, 0EAh, 0FFh	; call 0x2ae7f0
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 0A8h	; mov eax, dword [ebp - 0x58]
	db	050h	; push eax
	db	0E8h, 0BAh, 00Ch, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 0B4h, 007h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40ba7c
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 08Bh, 00Ch, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 08Bh, 007h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40baa5
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 018h, 017h, 061h, 000h	; push 0x611718
	db	0E8h, 087h, 04Bh, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0ACh	; lea edi, [ebp - 0x54]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0ACh	; mov eax, dword [ebp - 0x54]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0B9h, 020h, 02Ah, 073h, 000h	; mov ecx, 0x732a20
	db	0E8h, 0D1h, 0EEh, 0E9h, 0FFh	; call 0x2aa9b0
	db	08Bh, 045h, 0ACh	; mov eax, dword [ebp - 0x54]
	db	050h	; push eax
	db	0E8h, 028h, 00Ch, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 022h, 007h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bb0e
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 0F9h, 00Bh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 0F9h, 006h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bb37
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 02Ch, 017h, 061h, 000h	; push 0x61172c
	db	0E8h, 0F5h, 04Ah, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0B0h	; lea edi, [ebp - 0x50]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0B0h	; mov eax, dword [ebp - 0x50]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 044h, 058h, 0EAh, 0FFh	; call 0x2b13b0
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 0B0h	; mov eax, dword [ebp - 0x50]
	db	050h	; push eax
	db	0E8h, 099h, 00Bh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 093h, 006h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bb9d
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 06Ah, 00Bh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 06Ah, 006h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bbc6
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 040h, 017h, 061h, 000h	; push 0x611740
	db	0E8h, 066h, 04Ah, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0B4h	; lea edi, [ebp - 0x4c]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0B4h	; mov eax, dword [ebp - 0x4c]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 0C5h, 05Bh, 0F1h, 0FFh	; call 0x3217c0
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 0B4h	; mov eax, dword [ebp - 0x4c]
	db	050h	; push eax
	db	0E8h, 00Ah, 00Bh, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 004h, 006h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bc2c
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 0DBh, 00Ah, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 0DBh, 005h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bc55
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 058h, 017h, 061h, 000h	; push 0x611758
	db	0E8h, 0D7h, 049h, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0B8h	; lea edi, [ebp - 0x48]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0B8h	; mov eax, dword [ebp - 0x48]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 056h, 075h, 0F2h, 0FFh	; call 0x3331e0
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 0B8h	; mov eax, dword [ebp - 0x48]
	db	050h	; push eax
	db	0E8h, 07Bh, 00Ah, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 075h, 005h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bcbb
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 04Ch, 00Ah, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 04Ch, 005h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bce4
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 068h, 017h, 061h, 000h	; push 0x611768
	db	0E8h, 048h, 049h, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0BCh	; lea edi, [ebp - 0x44]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0BCh	; mov eax, dword [ebp - 0x44]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 077h, 02Ch, 0F3h, 0FFh	; call 0x33e990
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 0BCh	; mov eax, dword [ebp - 0x44]
	db	050h	; push eax
	db	0E8h, 0ECh, 009h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 0E6h, 004h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bd4a
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 0BDh, 009h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 0BDh, 004h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bd73
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 07Ch, 017h, 061h, 000h	; push 0x61177c
	db	0E8h, 0B9h, 048h, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0C0h	; lea edi, [ebp - 0x40]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0C0h	; mov eax, dword [ebp - 0x40]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 0C8h, 01Ch, 0FBh, 0FFh	; call 0x3bda70
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 0C0h	; mov eax, dword [ebp - 0x40]
	db	050h	; push eax
	db	0E8h, 05Dh, 009h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	0E8h, 001h, 0AFh, 0F7h, 0FFh	; call 0x386cc0
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 052h, 004h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bdde
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 029h, 009h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 029h, 004h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40be07
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 098h, 017h, 061h, 000h	; push 0x611798
	db	0E8h, 025h, 048h, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0C4h	; lea edi, [ebp - 0x3c]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0C4h	; mov eax, dword [ebp - 0x3c]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 084h, 0E5h, 0F2h, 0FFh	; call 0x33a3c0
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 0C4h	; mov eax, dword [ebp - 0x3c]
	db	050h	; push eax
	db	0E8h, 0C9h, 008h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 0C3h, 003h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40be6d
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 09Ah, 008h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 09Ah, 003h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40be96
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 0ACh, 017h, 061h, 000h	; push 0x6117ac
	db	0E8h, 096h, 047h, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0C8h	; lea edi, [ebp - 0x38]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0C8h	; mov eax, dword [ebp - 0x38]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 025h, 0AFh, 0FEh, 0FFh	; call 0x3f6df0
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 0C8h	; mov eax, dword [ebp - 0x38]
	db	050h	; push eax
	db	0E8h, 03Ah, 008h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 034h, 003h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40befc
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 00Bh, 008h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 00Bh, 003h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bf25
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 0CCh, 017h, 061h, 000h	; push 0x6117cc
	db	0E8h, 007h, 047h, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0CCh	; lea edi, [ebp - 0x34]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0CCh	; mov eax, dword [ebp - 0x34]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	00Fh, 0B6h, 00Dh, 061h, 0CDh, 095h, 000h	; movzx ecx, byte [0x95cd61]
	db	069h, 0C9h, 03Ch, 001h, 000h, 000h	; imul ecx, ecx, 0x13c
	db	081h, 0C1h, 0F0h, 012h, 094h, 000h	; add ecx, 0x9412f0
	db	0E8h, 043h, 0F4h, 0F0h, 0FFh	; call 0x31b3b0
	db	08Bh, 045h, 0CCh	; mov eax, dword [ebp - 0x34]
	db	050h	; push eax
	db	0E8h, 09Ah, 007h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 094h, 002h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bf9c
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 06Bh, 007h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 06Bh, 002h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40bfc5
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 0E4h, 017h, 061h, 000h	; push 0x6117e4
	db	0E8h, 067h, 046h, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0D0h	; lea edi, [ebp - 0x30]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0D0h	; mov eax, dword [ebp - 0x30]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 006h, 09Fh, 0F1h, 0FFh	; call 0x325f00
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 0D0h	; mov eax, dword [ebp - 0x30]
	db	050h	; push eax
	db	0E8h, 00Bh, 007h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 005h, 002h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40c02b
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 0DCh, 006h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 0DCh, 001h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40c054
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 0F4h, 017h, 061h, 000h	; push 0x6117f4
	db	0E8h, 0D8h, 045h, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0D4h	; lea edi, [ebp - 0x2c]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0D4h	; mov eax, dword [ebp - 0x2c]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 057h, 09Ah, 0E7h, 0FFh	; call 0x285ae0
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 0D4h	; mov eax, dword [ebp - 0x2c]
	db	050h	; push eax
	db	0E8h, 07Ch, 006h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	06Ah, 004h	; push 4
	db	08Dh, 045h, 088h	; lea eax, [ebp - 0x78]
	db	050h	; push eax
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 076h, 001h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40c0ba
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	08Bh, 045h, 088h	; mov eax, dword [ebp - 0x78]
	db	050h	; push eax
	db	0E8h, 04Dh, 006h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	050h	; push eax
	db	068h, 028h, 05Ch, 071h, 000h	; push 0x715c28
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 04Dh, 001h, 000h, 000h	; call 0x40c220
	db	083h, 0C4h, 00Ch	; add esp, 0xc
	db	03Ch, 000h	; cmp al, 0
	db	075h, 009h	; jne 0x40c0e3
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 028h, 05Ch	; mov dword [ebp - 0x88], 0x715c28
	db	071h, 000h
	db	068h, 010h, 018h, 061h, 000h	; push 0x611810
	db	0E8h, 049h, 045h, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	08Bh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; mov esi, dword [ebp - 0x88]
	db	08Dh, 07Dh, 0D8h	; lea edi, [ebp - 0x28]
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	083h, 085h, 078h, 0FFh, 0FFh, 0FFh, 004h	; add dword [ebp - 0x88], 4
	db	08Bh, 045h, 0D8h	; mov eax, dword [ebp - 0x28]
	db	050h	; push eax
	db	0FFh, 0B5h, 078h, 0FFh, 0FFh, 0FFh	; push dword [ebp - 0x88]
	db	0E8h, 048h, 0DBh, 0F5h, 0FFh	; call 0x369c60
	db	059h	; pop ecx
	db	059h	; pop ecx
	db	08Bh, 045h, 0D8h	; mov eax, dword [ebp - 0x28]
	db	050h	; push eax
	db	0E8h, 0EDh, 005h, 000h, 000h	; call 0x40c710
	db	059h	; pop ecx
	db	001h, 085h, 078h, 0FFh, 0FFh, 0FFh	; add dword [ebp - 0x88], eax
	db	0A0h, 04Ch, 02Eh, 05Fh, 000h	; mov al, byte [0x5f2e4c]
	db	050h	; push eax
	db	0B9h, 0BEh, 0CDh, 095h, 000h	; mov ecx, 0x95cdbe
	db	0E8h, 016h, 0B0h, 0FEh, 0FFh	; call 0x3f7150
	db	0A0h, 048h, 02Eh, 05Fh, 000h	; mov al, byte [0x5f2e48]
	db	050h	; push eax
	db	0B9h, 0BEh, 0CDh, 095h, 000h	; mov ecx, 0x95cdbe
	db	0E8h, 0D6h, 0AFh, 0FEh, 0FFh	; call 0x3f7120
	db	08Bh, 045h, 0DCh	; mov eax, dword [ebp - 0x24]
	db	050h	; push eax
	db	0E8h, 03Dh, 001h, 000h, 000h	; call 0x40c290
	db	059h	; pop ecx
	db	03Ch, 000h	; cmp al, 0
	db	075h, 013h	; jne 0x40c16b
	db	0C7h, 005h, 060h, 02Ch, 08Eh, 000h, 006h, 000h	; mov dword [0x8e2c60], 6
	db	000h, 000h
	db	0B0h, 000h	; mov al, 0
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	0C7h, 085h, 078h, 0FFh, 0FFh, 0FFh, 000h, 000h	; mov dword [ebp - 0x88], 0
	db	000h, 000h
	db	0E8h, 036h, 001h, 000h, 000h	; call 0x40c2b0
	db	068h, 028h, 018h, 061h, 000h	; push 0x611828
	db	0E8h, 0BCh, 044h, 0E7h, 0FFh	; call 0x280640
	db	059h	; pop ecx
	db	083h, 03Dh, 078h, 015h, 061h, 000h, 000h	; cmp dword [0x611578], 0
	db	075h, 006h	; jne 0x40c194
	db	0FFh, 015h, 080h, 015h, 061h, 000h	; call dword [0x611580]
	db	0B0h, 001h	; mov al, 1
	db	08Dh, 065h, 0F8h	; lea esp, [ebp - 8]
	db	05Fh	; pop edi
	db	05Eh	; pop esi
	db	05Dh	; pop ebp
	db	0C3h	; ret
	db	000h, 000h	; add byte [eax], al
	db	000h	; add byte [ebp + 0x5a], cl

; --- L_0040C1A0: stub PE (MZ/PE header template written into target) ---
L_0040C1A0 LABEL DWORD
	db	04Dh
	db	05Ah
	db	050h	; push eax
	db	000h, 002h	; add byte [edx], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 004h, 000h	; add byte [eax + eax], al
	db	00Fh	; invalid
	db	000h, 0FFh	; add bh, bh
	db	0FFh, 000h	; inc dword [eax]
	db	000h, 0B8h, 000h, 000h, 000h, 000h	; add byte [eax], bh
	db	000h, 000h	; add byte [eax], al
	db	000h, 040h, 000h	; add byte [eax], al
	db	01Ah, 000h	; sbb al, byte [eax]
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 001h	; add byte [ecx], al
	db	000h, 000h	; add byte [eax], al
	db	0BAh, 010h, 000h, 00Eh, 01Fh	; mov edx, 0x1f0e0010
	db	0B4h, 009h	; mov ah, 9
	db	0CDh, 021h	; int 0x21
	db	0B8h, 001h, 04Ch, 0CDh, 021h	; mov eax, 0x21cd4c01
	db	090h	; nop
	db	090h	; nop
	db	054h	; push esp
	db	068h, 069h, 073h, 020h, 070h	; push 0x70207369
	db	072h, 06Fh	; jb 0x40c267
	db	067h, 072h, 061h	; jb 0x40c25c
	db	06Dh	; insd dword es:[edi], dx
	db	020h, 06Dh, 075h	; and byte [ebp + 0x75], ch
	db	073h, 074h	; jae 0x40c275
	db	020h, 062h, 065h	; and byte [edx + 0x65], ah
	db	020h, 072h, 075h	; and byte [edx + 0x75], dh
	db	06Eh	; outsb dx, byte [esi]
	db	020h, 075h, 06Eh	; and byte [ebp + 0x6e], dh
	db	064h, 065h, 072h, 020h	; jb 0x40c22f
	db	057h	; push edi
	db	069h, 06Eh, 033h, 032h, 00Dh, 00Ah, 024h	; imul ebp, dword [esi + 0x33], 0x240a0d32
	db	037h	; aaa
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	050h	; push eax
	db	045h	; inc ebp
	db	000h, 000h	; add byte [eax], al
	db	04Ch	; dec esp
	db	001h, 004h, 000h	; add dword [eax + eax], eax
	db	065h, 059h	; pop ecx
	db	065h, 073h, 000h	; jae 0x40c2ad
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 0E0h	; add al, ah
	db	000h, 08Eh, 081h, 00Bh, 001h, 002h	; add byte [esi + 0x2010b81], cl
	db	019h, 000h	; sbb dword [eax], eax
	db	00Ah, 000h	; or al, byte [eax]
	db	000h, 000h	; add byte [eax], al
	db	010h, 000h	; adc byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	010h, 000h	; adc byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	010h, 000h	; adc byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	020h, 000h	; and byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 040h, 000h	; add byte [eax], al
	db	000h, 010h	; add byte [eax], dl
	db	000h, 000h	; add byte [eax], al
	db	000h, 002h	; add byte [edx], al
	db	000h, 000h	; add byte [eax], al
	db	001h, 000h	; add dword [eax], eax
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	003h, 000h	; add eax, dword [eax]
	db	00Ah, 000h	; or al, byte [eax]
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 090h, 000h, 000h, 000h, 004h	; add byte [eax + 0x4000000], dl
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	002h, 000h	; add al, byte [eax]
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	010h, 000h	; adc byte [eax], al
	db	000h, 020h	; add byte [eax], ah
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	010h, 000h	; adc byte [eax], al
	db	000h, 010h	; add byte [eax], dl
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	010h, 000h	; adc byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 070h, 000h	; add byte [eax], dh
	db	000h, 0CAh	; add dl, cl
	db	001h, 000h	; add dword [eax], eax
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	080h, 000h, 000h	; add byte [eax], 0
	db	094h	; xchg esp, eax
	db	001h, 000h	; add dword [eax], eax
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 02Eh	; add byte [esi], ch
	db	074h, 065h	; je 0x40c400
	db	078h, 074h	; js 0x40c411
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	010h, 000h	; adc byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	010h, 000h	; adc byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	00Ah, 000h	; or al, byte [eax]
	db	000h, 000h	; add byte [eax], al
	db	004h, 000h	; add al, 0
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 020h	; add byte [eax], ah
	db	000h, 000h	; add byte [eax], al
	db	060h	; pushal
	db	02Eh, 064h, 061h	; popal
	db	074h, 061h	; je 0x40c426
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	050h	; push eax
	db	000h, 000h	; add byte [eax], al
	db	000h, 020h	; add byte [eax], ah
	db	000h, 000h	; add byte [eax], al
	db	000h, 00Ch, 000h	; add byte [eax + eax], cl
	db	000h, 000h	; add byte [eax], al
	db	00Eh	; push cs
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	040h	; inc eax
	db	000h, 000h	; add byte [eax], al
	db	0C0h, 02Eh, 072h	; shr byte [esi], 0x72
	db	064h, 061h	; popal
	db	074h, 061h	; je 0x40c44f
	db	000h, 000h	; add byte [eax], al
	db	000h, 010h	; add byte [eax], dl
	db	000h, 000h	; add byte [eax], al
	db	000h, 070h, 000h	; add byte [eax], dh
	db	000h, 000h	; add byte [eax], al
	db	002h, 000h	; add al, byte [eax]
	db	000h, 000h	; add byte [eax], al
	db	01Ah, 000h	; sbb al, byte [eax]
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 040h, 000h	; add byte [eax], al
	db	000h, 0C0h	; add al, al
	db	02Eh, 072h, 065h	; jb 0x40c478
	db	06Ch	; insb byte es:[edi], dx
	db	06Fh	; outsd dx, dword [esi]
	db	063h, 000h	; arpl word [eax], ax
	db	000h, 000h	; add byte [eax], al
	db	010h, 000h	; adc byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	080h, 000h, 000h	; add byte [eax], 0
	db	000h, 002h	; add byte [edx], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 01Ch, 000h	; add byte [eax + eax], bl
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 040h, 000h	; add byte [eax], al
	db	000h, 050h, 000h	; add byte [eax], dl
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h	; add byte [ebx + 0x61], dl

; --- L_0040C450: Safedisc2Cleaner signature + padding ---
L_0040C450 LABEL DWORD
	db	053h
	db	061h
	db	066h, 065h, 064h, 069h, 073h, 063h, 032h, 043h	; imul si, word fs:[ebx + 0x63], 0x4332
	db	06Ch	; insb byte es:[edi], dx
	db	065h, 061h	; popal
	db	06Eh	; outsb dx, byte [esi]
	db	065h, 072h, 020h	; jb 0x40c481
	db	028h, 063h, 029h	; sub byte [ebx + 0x29], ah
	db	020h, 062h, 04Fh	; and byte [edx + 0x4f], ah
	db	04Fh	; dec edi
	db	06Ch	; insb byte es:[edi], dx
	db	073h, 020h	; jae 0x40c48b
	db	065h, 059h	; pop ecx
	db	065h, 02Ch, 020h	; sub al, 0x20
	db	077h, 061h	; ja 0x40c4d3
	db	073h, 074h	; jae 0x40c4e8
	db	065h, 05Fh	; pop edi
	db	06Dh	; insd dword es:[edi], dx
	db	065h, 020h, 026h	; and byte gs:[esi], ah
	db	020h, 072h, 021h	; and byte [edx + 0x21], dh
	db	073h, 063h	; jae 0x40c4e2
	db	020h, 062h, 06Fh	; and byte [edx + 0x6f], ah
	db	06Fh	; outsd dx, dword [esi]
	db	06Ch	; insb byte es:[edi], dx
	db	073h, 065h	; jae 0x40c4eb
	db	079h, 065h	; jns 0x40c4ed
	db	02Eh, 063h, 06Ah, 062h	; arpl word cs:[edx + 0x62], bp
	db	02Eh, 06Eh	; outsb dx, byte cs:[esi]
	db	065h, 074h, 000h	; je 0x40c491
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 033h	; add byte [ebx], dh
	db	0EDh	; in eax, dx
	db	081h, 0F5h, 025h, 0A4h, 021h, 021h	; xor ebp, 0x2121a425
	db	0C7h, 005h, 048h, 02Eh, 040h, 000h, 01Fh, 000h	; mov dword [0x402e48], 0x1001f
	db	001h, 000h
	db	033h, 0C0h	; xor eax, eax
	db	0A3h, 044h, 065h, 040h, 000h	; mov dword [0x406544], eax
	db	081h, 0C5h, 026h, 0A4h, 021h, 021h	; add ebp, 0x2121a426
	db	0BFh, 088h, 022h, 040h, 000h	; mov edi, 0x402288
	db	032h, 0C0h	; xor al, al
	db	038h, 047h, 0FFh	; cmp byte [edi - 1], al
	db	075h, 003h	; jne 0x40c5ce
	db	04Fh	; dec edi
	db	0EBh, 0F8h	; jmp 0x40c5c6
	db	081h, 0EFh, 088h, 021h, 040h, 000h	; sub edi, 0x402188
	db	089h, 03Dh, 08Ch, 065h, 040h, 000h	; mov dword [0x40658c], edi
	db	068h, 080h, 000h, 000h, 000h	; push 0x80
	db	068h, 088h, 021h, 040h, 000h	; push 0x402188
	db	0E8h, 0B8h, 008h, 000h, 000h	; call 0x40cea1
	db	06Ah, 000h	; push 0
	db	068h, 080h, 000h, 000h, 000h	; push 0x80
	db	06Ah, 003h	; push 3
	db	06Ah, 000h	; push 0
	db	06Ah, 000h	; push 0
	db	068h, 000h, 000h, 000h, 080h	; push 0x80000000
	db	068h, 088h, 021h, 040h, 000h	; push 0x402188
	db	0E8h, 06Ch, 008h, 000h, 000h	; call 0x40ce71
	db	083h, 0F8h, 0FFh	; cmp eax, 0xffffffff
	db	00Fh, 084h, 0FDh, 006h, 000h, 000h	; je 0x40cd0b
	db	0A3h, 078h, 065h, 040h, 000h	; mov dword [0x406578], eax
	db	06Ah, 000h	; push 0
	db	050h	; push eax
	db	0E8h, 068h, 008h, 000h, 000h	; call 0x40ce83
	db	0A3h, 070h, 065h, 040h, 000h	; mov dword [0x406570], eax
	db	005h, 000h, 000h, 001h, 000h	; add eax, 0x10000
	db	025h, 000h, 000h, 0FFh, 03Fh	; and eax, 0x3fff0000
	db	0A3h, 05Ch, 065h, 040h, 000h	; mov dword [0x40655c], eax
	db	06Ah, 004h	; push 4
	db	068h, 000h, 010h, 000h, 000h	; push 0x1000
	db	050h	; push eax
	db	06Ah, 000h	; push 0
	db	0E8h, 06Fh, 008h, 000h, 000h	; call 0x40cead
	db	0A3h, 058h, 065h, 040h, 000h	; mov dword [0x406558], eax
	db	085h, 0C0h	; test eax, eax
	db	00Fh, 084h, 00Ah, 007h, 000h, 000h	; je 0x40cd55
	db	06Ah, 000h	; push 0
	db	068h, 07Ch, 065h, 040h, 000h	; push 0x40657c
	db	0FFh, 035h, 070h, 065h, 040h, 000h	; push dword [0x406570]
	db	050h	; push eax
	db	0FFh, 035h, 078h, 065h, 040h, 000h	; push dword [0x406578]
	db	0E8h, 05Bh, 008h, 000h, 000h	; call 0x40cebf
	db	0FFh, 035h, 078h, 065h, 040h, 000h	; push dword [0x406578]
	db	0E8h, 008h, 008h, 000h, 000h	; call 0x40ce77
	db	0A1h, 070h, 065h, 040h, 000h	; mov eax, dword [0x406570]
	db	039h, 005h, 07Ch, 065h, 040h, 000h	; cmp dword [0x40657c], eax
	db	00Fh, 085h, 0DCh, 006h, 000h, 000h	; jne 0x40cd5c
	db	08Bh, 035h, 058h, 065h, 040h, 000h	; mov esi, dword [0x406558]
	db	08Bh, 0DEh	; mov ebx, esi
	db	003h, 01Dh, 070h, 065h, 040h, 000h	; add ebx, dword [0x406570]
	db	083h, 0EBh, 004h	; sub ebx, 4
	db	066h, 081h, 03Eh, 04Dh, 05Ah	; cmp word [esi], 0x5a4d
	db	00Fh, 085h, 094h, 006h, 000h, 000h	; jne 0x40cd30
	db	003h, 076h, 03Ch	; add esi, dword [esi + 0x3c]
	db	03Bh, 0F3h	; cmp esi, ebx
	db	00Fh, 087h, 089h, 006h, 000h, 000h	; ja 0x40cd30
	db	081h, 03Eh, 050h, 045h, 000h, 000h	; cmp dword [esi], 0x4550
	db	00Fh, 085h, 07Dh, 006h, 000h, 000h	; jne 0x40cd30
	db	089h, 035h, 074h, 065h, 040h, 000h	; mov dword [0x406574], esi
	db	08Bh, 07Eh, 054h	; mov edi, dword [esi + 0x54]
	db	003h, 03Dh, 058h, 065h, 040h, 000h	; add edi, dword [0x406558]
	db	00Fh, 0B7h, 04Eh, 006h	; movzx ecx, word [esi + 6]
	db	089h, 00Dh, 060h, 065h, 040h, 000h	; mov dword [0x406560], ecx
	db	08Bh, 046h, 034h	; mov eax, dword [esi + 0x34]
	db	0A3h, 068h, 065h, 040h, 000h	; mov dword [0x406568], eax
	db	003h, 046h, 028h	; add eax, dword [esi + 0x28]
	db	0A3h, 06Ch, 065h, 040h, 000h	; mov dword [0x40656c], eax
	db	03Ch, 056h	; cmp al, 0x56
	db	00Fh, 085h, 0A0h, 006h, 000h, 000h	; jne 0x40cd84
	db	081h, 0C6h, 0F8h, 000h, 000h, 000h	; add esi, 0xf8
	db	089h, 035h, 064h, 065h, 040h, 000h	; mov dword [0x406564], esi
	db	068h, 038h, 02Ch, 040h, 000h	; push 0x402c38
	db	068h, 0F0h, 02Bh, 040h, 000h	; push 0x402bf0
	db	06Ah, 000h	; push 0
	db	06Ah, 000h	; push 0
	db	06Ah, 004h	; push 4
	db	06Ah, 000h	; push 0
	db	06Ah, 000h	; push 0
	db	06Ah, 000h	; push 0

; --- L_0040C706: call stubs into PE loader ---
L_0040C706 LABEL DWORD
	db	06Ah, 000h	; push 0
	db	068h	; push 0x402188
	db	088h

; --- L_0040C70A: secondary call stub entry ---
L_0040C70A LABEL DWORD
	db	021h
	db	040h
	db	000h
	db	0E8h, 07Dh, 007h, 000h, 000h	; call 0x40ce8f
	db	0A1h, 06Ch, 065h, 040h, 000h	; mov eax, dword [0x40656c]
	db	005h, 05Ah, 00Fh, 000h, 000h	; add eax, 0xf5a
	db	0A3h, 040h, 065h, 040h, 000h	; mov dword [0x406540], eax
	db	06Ah, 000h	; push 0
	db	06Ah, 002h	; push 2
	db	068h, 000h, 020h, 040h, 000h	; push 0x402000
	db	050h	; push eax
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 083h, 007h, 000h, 000h	; call 0x40ceb9
	db	0FFh, 035h, 03Ch, 02Ch, 040h, 000h	; push dword [0x402c3c]
	db	0E8h, 05Ah, 007h, 000h, 000h	; call 0x40ce9b
	db	068h, 048h, 02Eh, 040h, 000h	; push 0x402e48
	db	0FFh, 035h, 03Ch, 02Ch, 040h, 000h	; push dword [0x402c3c]
	db	0E8h, 038h, 007h, 000h, 000h	; call 0x40ce89
	db	085h, 0C0h	; test eax, eax
	db	00Fh, 084h, 053h, 006h, 000h, 000h	; je 0x40cdac
	db	0A1h, 000h, 02Fh, 040h, 000h	; mov eax, dword [0x402f00]
	db	03Bh, 005h, 040h, 065h, 040h, 000h	; cmp eax, dword [0x406540]
	db	074h, 00Ch	; je 0x40c772
	db	068h, 000h, 001h, 000h, 000h	; push 0x100
	db	0E8h, 037h, 007h, 000h, 000h	; call 0x40cea7
	db	0EBh, 0CFh	; jmp 0x40c741
	db	08Bh, 01Dh, 0F8h, 02Eh, 040h, 000h	; mov ebx, dword [0x402ef8]
	db	089h, 01Dh, 080h, 065h, 040h, 000h	; mov dword [0x406580], ebx
	db	081h, 0C3h, 0C5h, 05Fh, 000h, 000h	; add ebx, 0x5fc5
	db	06Ah, 000h	; push 0
	db	06Ah, 002h	; push 2
	db	068h, 000h, 020h, 040h, 000h	; push 0x402000
	db	053h	; push ebx
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 020h, 007h, 000h, 000h	; call 0x40ceb9
	db	06Ah, 000h	; push 0
	db	06Ah, 002h	; push 2
	db	068h, 003h, 020h, 040h, 000h	; push 0x402003
	db	0FFh, 035h, 040h, 065h, 040h, 000h	; push dword [0x406540]
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 006h, 007h, 000h, 000h	; call 0x40ceb9
	db	089h, 01Dh, 040h, 065h, 040h, 000h	; mov dword [0x406540], ebx
	db	068h, 048h, 02Eh, 040h, 000h	; push 0x402e48
	db	0FFh, 035h, 03Ch, 02Ch, 040h, 000h	; push dword [0x402c3c]
	db	0E8h, 0C0h, 006h, 000h, 000h	; call 0x40ce89
	db	085h, 0C0h	; test eax, eax
	db	00Fh, 084h, 0E5h, 005h, 000h, 000h	; je 0x40cdb6
	db	0A1h, 000h, 02Fh, 040h, 000h	; mov eax, dword [0x402f00]
	db	03Bh, 005h, 040h, 065h, 040h, 000h	; cmp eax, dword [0x406540]
	db	074h, 00Ch	; je 0x40c7ea
	db	068h, 000h, 001h, 000h, 000h	; push 0x100
	db	0E8h, 0BFh, 006h, 000h, 000h	; call 0x40cea7
	db	0EBh, 0CFh	; jmp 0x40c7b9
	db	08Bh, 01Dh, 080h, 065h, 040h, 000h	; mov ebx, dword [0x406580]
	db	081h, 0C3h, 004h, 038h, 00Ch, 000h	; add ebx, 0xc3804
	db	06Ah, 000h	; push 0
	db	06Ah, 004h	; push 4
	db	068h, 084h, 065h, 040h, 000h	; push 0x406584
	db	053h	; push ebx
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 08Ah, 006h, 000h, 000h	; call 0x40ce95
	db	0A1h, 080h, 065h, 040h, 000h	; mov eax, dword [0x406580]
	db	08Bh, 01Dh, 084h, 065h, 040h, 000h	; mov ebx, dword [0x406584]
	db	001h, 005h, 00Bh, 020h, 040h, 000h	; add dword [0x40200b], eax
	db	081h, 0C3h, 005h, 038h, 001h, 000h	; add ebx, 0x13805
	db	06Ah, 000h	; push 0
	db	06Ah, 052h	; push 0x52
	db	068h, 009h, 020h, 040h, 000h	; push 0x402009
	db	053h	; push ebx
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 082h, 006h, 000h, 000h	; call 0x40ceb9
	db	06Ah, 000h	; push 0
	db	06Ah, 002h	; push 2
	db	068h, 007h, 020h, 040h, 000h	; push 0x402007
	db	0FFh, 035h, 040h, 065h, 040h, 000h	; push dword [0x406540]
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 068h, 006h, 000h, 000h	; call 0x40ceb9
	db	083h, 0C3h, 04Bh	; add ebx, 0x4b
	db	089h, 01Dh, 040h, 065h, 040h, 000h	; mov dword [0x406540], ebx
	db	068h, 048h, 02Eh, 040h, 000h	; push 0x402e48
	db	0FFh, 035h, 03Ch, 02Ch, 040h, 000h	; push dword [0x402c3c]
	db	0E8h, 01Fh, 006h, 000h, 000h	; call 0x40ce89
	db	085h, 0C0h	; test eax, eax
	db	00Fh, 084h, 04Eh, 005h, 000h, 000h	; je 0x40cdc0
	db	0A1h, 000h, 02Fh, 040h, 000h	; mov eax, dword [0x402f00]
	db	03Bh, 005h, 040h, 065h, 040h, 000h	; cmp eax, dword [0x406540]
	db	074h, 00Ch	; je 0x40c88b
	db	068h, 000h, 001h, 000h, 000h	; push 0x100
	db	0E8h, 01Eh, 006h, 000h, 000h	; call 0x40cea7
	db	0EBh, 0CFh	; jmp 0x40c85a
	db	06Ah, 000h	; push 0
	db	068h, 080h, 000h, 000h, 000h	; push 0x80
	db	068h, 048h, 042h, 040h, 000h	; push 0x404248
	db	0FFh, 035h, 00Bh, 020h, 040h, 000h	; push dword [0x40200b]
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 0EDh, 005h, 000h, 000h	; call 0x40ce95
	db	06Ah, 000h	; push 0
	db	06Ah, 030h	; push 0x30
	db	068h, 0C8h, 042h, 040h, 000h	; push 0x4042c8
	db	0FFh, 035h, 0A8h, 042h, 040h, 000h	; push dword [0x4042a8]
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 0D3h, 005h, 000h, 000h	; call 0x40ce95
	db	0A1h, 048h, 042h, 040h, 000h	; mov eax, dword [0x404248]
	db	085h, 0C0h	; test eax, eax
	db	00Fh, 084h, 042h, 002h, 000h, 000h	; je 0x40cb11
	db	08Bh, 01Dh, 084h, 065h, 040h, 000h	; mov ebx, dword [0x406584]
	db	081h, 0C3h, 019h, 0BEh, 002h, 000h	; add ebx, 0x2be19
	db	06Ah, 000h	; push 0
	db	06Ah, 004h	; push 4
	db	068h, 0F8h, 04Eh, 040h, 000h	; push 0x404ef8
	db	053h	; push ebx
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 0A5h, 005h, 000h, 000h	; call 0x40ce95
	db	08Bh, 01Dh, 0F8h, 04Eh, 040h, 000h	; mov ebx, dword [0x404ef8]
	db	06Ah, 000h	; push 0
	db	068h, 000h, 004h, 000h, 000h	; push 0x400
	db	068h, 0F8h, 042h, 040h, 000h	; push 0x4042f8
	db	053h	; push ebx
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 087h, 005h, 000h, 000h	; call 0x40ce95
	db	081h, 0C3h, 055h, 005h, 000h, 000h	; add ebx, 0x555
	db	06Ah, 000h	; push 0
	db	068h, 000h, 004h, 000h, 000h	; push 0x400
	db	068h, 0F8h, 046h, 040h, 000h	; push 0x4046f8
	db	053h	; push ebx
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 069h, 005h, 000h, 000h	; call 0x40ce95
	db	081h, 0C3h, 055h, 005h, 000h, 000h	; add ebx, 0x555
	db	06Ah, 000h	; push 0
	db	068h, 000h, 004h, 000h, 000h	; push 0x400
	db	068h, 0F8h, 04Ah, 040h, 000h	; push 0x404af8
	db	053h	; push ebx
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 04Bh, 005h, 000h, 000h	; call 0x40ce95
	db	0BFh, 0F8h, 042h, 040h, 000h	; mov edi, 0x4042f8
	db	0B8h, 0E0h, 094h, 0FEh, 09Ch	; mov eax, 0x9cfe94e0
	db	035h, 0E9h, 03Fh, 08Ah, 0D7h	; xor eax, 0xd78a3fe9
	db	035h, 02Eh, 0D5h, 067h, 0A1h	; xor eax, 0xa167d52e
	db	035h, 0FCh, 01Bh, 03Eh, 0ABh	; xor eax, 0xab3e1bfc
	db	035h, 036h, 0A2h, 042h, 03Dh	; xor eax, 0x3d42a236
	db	0B9h, 0FFh, 001h, 000h, 000h	; mov ecx, 0x1ff
	db	031h, 004h, 08Fh	; xor dword [edi + ecx*4], eax
	db	049h	; dec ecx
	db	079h, 0FAh	; jns 0x40c96d
	db	0A1h, 0ACh, 042h, 040h, 000h	; mov eax, dword [0x4042ac]
	db	033h, 005h, 0B0h, 042h, 040h, 000h	; xor eax, dword [0x4042b0]
	db	033h, 005h, 0B4h, 042h, 040h, 000h	; xor eax, dword [0x4042b4]
	db	033h, 005h, 0B8h, 042h, 040h, 000h	; xor eax, dword [0x4042b8]
	db	0B9h, 0FFh, 001h, 000h, 000h	; mov ecx, 0x1ff
	db	031h, 004h, 08Fh	; xor dword [edi + ecx*4], eax
	db	049h	; dec ecx
	db	079h, 0FAh	; jns 0x40c98f
	db	0BFh, 0F8h, 046h, 040h, 000h	; mov edi, 0x4046f8
	db	0BEh, 048h, 042h, 040h, 000h	; mov esi, 0x404248
	db	0B9h, 0F8h, 003h, 000h, 000h	; mov ecx, 0x3f8
	db	0ADh	; lodsd eax, dword [esi]
	db	093h	; xchg ebx, eax
	db	0ADh	; lodsd eax, dword [esi]
	db	031h, 01Ch, 039h	; xor dword [ecx + edi], ebx
	db	031h, 044h, 039h, 004h	; xor dword [ecx + edi + 4], eax
	db	083h, 0E9h, 008h	; sub ecx, 8
	db	079h, 0F4h	; jns 0x40c9a7
	db	0B9h, 0F8h, 003h, 000h, 000h	; mov ecx, 0x3f8
	db	0ADh	; lodsd eax, dword [esi]
	db	093h	; xchg ebx, eax
	db	0ADh	; lodsd eax, dword [esi]
	db	031h, 01Ch, 039h	; xor dword [ecx + edi], ebx
	db	031h, 044h, 039h, 004h	; xor dword [ecx + edi + 4], eax
	db	083h, 0E9h, 008h	; sub ecx, 8
	db	079h, 0F4h	; jns 0x40c9bb
	db	0BFh, 0F8h, 042h, 040h, 000h	; mov edi, 0x4042f8
	db	0B9h, 0F0h, 007h, 000h, 000h	; mov ecx, 0x7f0
	db	08Bh, 006h	; mov eax, dword [esi]
	db	031h, 004h, 039h	; xor dword [ecx + edi], eax
	db	08Bh, 046h, 004h	; mov eax, dword [esi + 4]
	db	031h, 044h, 039h, 004h	; xor dword [ecx + edi + 4], eax
	db	08Bh, 046h, 008h	; mov eax, dword [esi + 8]
	db	031h, 044h, 039h, 008h	; xor dword [ecx + edi + 8], eax
	db	08Bh, 046h, 00Ch	; mov eax, dword [esi + 0xc]
	db	031h, 044h, 039h, 00Ch	; xor dword [ecx + edi + 0xc], eax
	db	083h, 0E9h, 010h	; sub ecx, 0x10
	db	079h, 0E1h	; jns 0x40c9d1
	db	083h, 0C6h, 010h	; add esi, 0x10
	db	0B9h, 0F0h, 007h, 000h, 000h	; mov ecx, 0x7f0
	db	08Bh, 006h	; mov eax, dword [esi]
	db	031h, 004h, 039h	; xor dword [ecx + edi], eax
	db	08Bh, 046h, 004h	; mov eax, dword [esi + 4]
	db	031h, 044h, 039h, 004h	; xor dword [ecx + edi + 4], eax
	db	08Bh, 046h, 008h	; mov eax, dword [esi + 8]
	db	031h, 044h, 039h, 008h	; xor dword [ecx + edi + 8], eax
	db	08Bh, 046h, 00Ch	; mov eax, dword [esi + 0xc]
	db	031h, 044h, 039h, 00Ch	; xor dword [ecx + edi + 0xc], eax
	db	083h, 0E9h, 010h	; sub ecx, 0x10
	db	079h, 0E1h	; jns 0x40c9f8
	db	083h, 0C6h, 010h	; add esi, 0x10
	db	0BFh, 0F8h, 046h, 040h, 000h	; mov edi, 0x4046f8
	db	0B9h, 0F8h, 003h, 000h, 000h	; mov ecx, 0x3f8
	db	0ADh	; lodsd eax, dword [esi]
	db	093h	; xchg ebx, eax
	db	0ADh	; lodsd eax, dword [esi]
	db	031h, 01Ch, 039h	; xor dword [ecx + edi], ebx
	db	031h, 044h, 039h, 004h	; xor dword [ecx + edi + 4], eax
	db	083h, 0E9h, 008h	; sub ecx, 8
	db	079h, 0F4h	; jns 0x40ca27
	db	0B9h, 0F8h, 003h, 000h, 000h	; mov ecx, 0x3f8
	db	0ADh	; lodsd eax, dword [esi]
	db	093h	; xchg ebx, eax
	db	0ADh	; lodsd eax, dword [esi]
	db	031h, 01Ch, 00Fh	; xor dword [edi + ecx], ebx
	db	031h, 044h, 00Fh, 004h	; xor dword [edi + ecx + 4], eax
	db	083h, 0E9h, 008h	; sub ecx, 8
	db	079h, 0F4h	; jns 0x40ca3b
	db	0BFh, 0F8h, 042h, 040h, 000h	; mov edi, 0x4042f8
	db	0B9h, 0F0h, 007h, 000h, 000h	; mov ecx, 0x7f0
	db	08Bh, 006h	; mov eax, dword [esi]
	db	031h, 004h, 00Fh	; xor dword [edi + ecx], eax
	db	08Bh, 046h, 004h	; mov eax, dword [esi + 4]
	db	031h, 044h, 00Fh, 004h	; xor dword [edi + ecx + 4], eax
	db	08Bh, 046h, 008h	; mov eax, dword [esi + 8]
	db	031h, 044h, 00Fh, 008h	; xor dword [edi + ecx + 8], eax
	db	08Bh, 046h, 00Ch	; mov eax, dword [esi + 0xc]
	db	031h, 044h, 00Fh, 00Ch	; xor dword [edi + ecx + 0xc], eax
	db	083h, 0E9h, 010h	; sub ecx, 0x10
	db	079h, 0E1h	; jns 0x40ca51
	db	083h, 0C6h, 010h	; add esi, 0x10
	db	0B9h, 0F0h, 007h, 000h, 000h	; mov ecx, 0x7f0
	db	08Bh, 006h	; mov eax, dword [esi]
	db	031h, 004h, 00Fh	; xor dword [edi + ecx], eax
	db	08Bh, 046h, 004h	; mov eax, dword [esi + 4]
	db	031h, 044h, 00Fh, 004h	; xor dword [edi + ecx + 4], eax
	db	08Bh, 046h, 008h	; mov eax, dword [esi + 8]
	db	031h, 044h, 00Fh, 008h	; xor dword [edi + ecx + 8], eax
	db	08Bh, 046h, 00Ch	; mov eax, dword [esi + 0xc]
	db	031h, 044h, 00Fh, 00Ch	; xor dword [edi + ecx + 0xc], eax
	db	083h, 0E9h, 010h	; sub ecx, 0x10
	db	079h, 0E1h	; jns 0x40ca78
	db	0BEh, 0C8h, 042h, 040h, 000h	; mov esi, 0x4042c8
	db	0B9h, 0F8h, 007h, 000h, 000h	; mov ecx, 0x7f8
	db	0ADh	; lodsd eax, dword [esi]
	db	093h	; xchg ebx, eax
	db	0ADh	; lodsd eax, dword [esi]
	db	031h, 01Ch, 00Fh	; xor dword [edi + ecx], ebx
	db	031h, 044h, 00Fh, 004h	; xor dword [edi + ecx + 4], eax
	db	083h, 0E9h, 008h	; sub ecx, 8
	db	079h, 0F4h	; jns 0x40caa4
	db	0B9h, 0F8h, 007h, 000h, 000h	; mov ecx, 0x7f8
	db	0ADh	; lodsd eax, dword [esi]
	db	093h	; xchg ebx, eax
	db	0ADh	; lodsd eax, dword [esi]
	db	031h, 01Ch, 00Fh	; xor dword [edi + ecx], ebx
	db	031h, 044h, 00Fh, 004h	; xor dword [edi + ecx + 4], eax
	db	083h, 0E9h, 008h	; sub ecx, 8
	db	079h, 0F4h	; jns 0x40cab8
	db	0B9h, 0F0h, 007h, 000h, 000h	; mov ecx, 0x7f0
	db	08Bh, 006h	; mov eax, dword [esi]
	db	031h, 004h, 00Fh	; xor dword [edi + ecx], eax
	db	08Bh, 046h, 004h	; mov eax, dword [esi + 4]
	db	031h, 044h, 00Fh, 004h	; xor dword [edi + ecx + 4], eax
	db	08Bh, 046h, 008h	; mov eax, dword [esi + 8]
	db	031h, 044h, 00Fh, 008h	; xor dword [edi + ecx + 8], eax
	db	08Bh, 046h, 00Ch	; mov eax, dword [esi + 0xc]
	db	031h, 044h, 00Fh, 00Ch	; xor dword [edi + ecx + 0xc], eax
	db	083h, 0E9h, 010h	; sub ecx, 0x10
	db	079h, 0E1h	; jns 0x40cac9
	db	083h, 0C6h, 010h	; add esi, 0x10
	db	0B9h, 0F0h, 007h, 000h, 000h	; mov ecx, 0x7f0
	db	08Bh, 006h	; mov eax, dword [esi]
	db	031h, 004h, 00Fh	; xor dword [edi + ecx], eax
	db	08Bh, 046h, 004h	; mov eax, dword [esi + 4]
	db	031h, 044h, 00Fh, 004h	; xor dword [edi + ecx + 4], eax
	db	08Bh, 046h, 008h	; mov eax, dword [esi + 8]
	db	031h, 044h, 00Fh, 008h	; xor dword [edi + ecx + 8], eax
	db	08Bh, 046h, 00Ch	; mov eax, dword [esi + 0xc]
	db	031h, 044h, 00Fh, 00Ch	; xor dword [edi + ecx + 0xc], eax
	db	083h, 0E9h, 010h	; sub ecx, 0x10
	db	079h, 0E1h	; jns 0x40caf0
	db	0EBh, 033h	; jmp 0x40cb44
	db	0BEh, 0F0h, 023h, 040h, 000h	; mov esi, 0x4023f0
	db	0BFh, 0F8h, 042h, 040h, 000h	; mov edi, 0x4042f8
	db	0B9h, 000h, 004h, 000h, 000h	; mov ecx, 0x400
	db	0F3h, 0A4h	; rep movsb byte es:[edi], byte [esi]
	db	0BEh, 0F0h, 027h, 040h, 000h	; mov esi, 0x4027f0
	db	0BFh, 0F8h, 046h, 040h, 000h	; mov edi, 0x4046f8
	db	0B9h, 000h, 004h, 000h, 000h	; mov ecx, 0x400
	db	0F3h, 0A4h	; rep movsb byte es:[edi], byte [esi]
	db	0BEh, 0F0h, 023h, 040h, 000h	; mov esi, 0x4023f0
	db	0BFh, 0F8h, 04Ah, 040h, 000h	; mov edi, 0x404af8
	db	0B9h, 000h, 004h, 000h, 000h	; mov ecx, 0x400
	db	0F3h, 0A4h	; rep movsb byte es:[edi], byte [esi]
	db	0BFh, 0FCh, 04Eh, 040h, 000h	; mov edi, 0x404efc
	db	0B9h, 080h, 000h, 000h, 000h	; mov ecx, 0x80
	db	0B8h, 0A5h, 0A5h, 0A5h, 0A5h	; mov eax, 0xa5a5a5a5
	db	0F3h, 0ABh	; rep stosd dword es:[edi], eax
	db	0B8h, 0F8h, 003h, 003h, 000h	; mov eax, 0x303f8
	db	003h, 005h, 084h, 065h, 040h, 000h	; add eax, dword [0x406584]
	db	0A3h, 044h, 065h, 040h, 000h	; mov dword [0x406544], eax
	db	08Bh, 01Dh, 084h, 065h, 040h, 000h	; mov ebx, dword [0x406584]
	db	0E8h, 05Ah, 002h, 000h, 000h	; call 0x40cdca
	db	06Ah, 000h	; push 0
	db	06Ah, 050h	; push 0x50
	db	068h, 048h, 032h, 040h, 000h	; push 0x403248
	db	050h	; push eax
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 010h, 003h, 000h, 000h	; call 0x40ce95
	db	0A1h, 068h, 032h, 040h, 000h	; mov eax, dword [0x403268]
	db	0C1h, 0E0h, 002h	; shl eax, 2
	db	06Ah, 000h	; push 0
	db	050h	; push eax
	db	068h, 0FCh, 04Eh, 040h, 000h	; push 0x404efc
	db	0FFh, 035h, 08Ch, 032h, 040h, 000h	; push dword [0x40328c]
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 013h, 003h, 000h, 000h	; call 0x40ceb9
	db	0BFh, 0FCh, 04Eh, 040h, 000h	; mov edi, 0x404efc
	db	0B9h, 080h, 000h, 000h, 000h	; mov ecx, 0x80
	db	0B8h, 0A5h, 0A5h, 0A5h, 0A5h	; mov eax, 0xa5a5a5a5
	db	0F3h, 0ABh	; rep stosd dword es:[edi], eax
	db	0B8h, 088h, 097h, 00Bh, 000h	; mov eax, 0xb9788
	db	003h, 005h, 080h, 065h, 040h, 000h	; add eax, dword [0x406580]
	db	0A3h, 044h, 065h, 040h, 000h	; mov dword [0x406544], eax
	db	08Bh, 01Dh, 080h, 065h, 040h, 000h	; mov ebx, dword [0x406580]
	db	0E8h, 0F8h, 001h, 000h, 000h	; call 0x40cdca
	db	06Ah, 000h	; push 0
	db	06Ah, 050h	; push 0x50
	db	068h, 048h, 032h, 040h, 000h	; push 0x403248
	db	050h	; push eax
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 0AEh, 002h, 000h, 000h	; call 0x40ce95
	db	0A1h, 068h, 032h, 040h, 000h	; mov eax, dword [0x403268]
	db	0C1h, 0E0h, 002h	; shl eax, 2
	db	06Ah, 000h	; push 0
	db	050h	; push eax
	db	068h, 0FCh, 04Eh, 040h, 000h	; push 0x404efc
	db	0FFh, 035h, 08Ch, 032h, 040h, 000h	; push dword [0x40328c]
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 0B1h, 002h, 000h, 000h	; call 0x40ceb9
	db	08Bh, 01Dh, 080h, 065h, 040h, 000h	; mov ebx, dword [0x406580]
	db	081h, 0C3h, 0B0h, 047h, 00Ch, 000h	; add ebx, 0xc47b0
	db	06Ah, 000h	; push 0
	db	06Ah, 004h	; push 4
	db	068h, 0FCh, 060h, 040h, 000h	; push 0x4060fc
	db	053h	; push ebx
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 06Ch, 002h, 000h, 000h	; call 0x40ce95
	db	06Ah, 000h	; push 0
	db	06Ah, 010h	; push 0x10
	db	068h, 0FCh, 060h, 040h, 000h	; push 0x4060fc
	db	0FFh, 035h, 0FCh, 060h, 040h, 000h	; push dword [0x4060fc]
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 052h, 002h, 000h, 000h	; call 0x40ce95
	db	08Bh, 01Dh, 008h, 061h, 040h, 000h	; mov ebx, dword [0x406108]
	db	083h, 0C3h, 020h	; add ebx, 0x20
	db	06Ah, 000h	; push 0
	db	06Ah, 030h	; push 0x30
	db	068h, 0FCh, 060h, 040h, 000h	; push 0x4060fc
	db	053h	; push ebx
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 034h, 002h, 000h, 000h	; call 0x40ce95
	db	06Ah, 000h	; push 0
	db	068h, 000h, 004h, 000h, 000h	; push 0x400
	db	068h, 0F8h, 042h, 040h, 000h	; push 0x4042f8
	db	0FFh, 035h, 000h, 061h, 040h, 000h	; push dword [0x406100]
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 03Bh, 002h, 000h, 000h	; call 0x40ceb9
	db	06Ah, 000h	; push 0
	db	068h, 000h, 004h, 000h, 000h	; push 0x400
	db	068h, 0F8h, 046h, 040h, 000h	; push 0x4046f8
	db	0FFh, 035h, 010h, 061h, 040h, 000h	; push dword [0x406110]
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 01Eh, 002h, 000h, 000h	; call 0x40ceb9
	db	06Ah, 000h	; push 0
	db	068h, 000h, 004h, 000h, 000h	; push 0x400
	db	068h, 0F8h, 04Ah, 040h, 000h	; push 0x404af8
	db	0FFh, 035h, 020h, 061h, 040h, 000h	; push dword [0x406120]
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 001h, 002h, 000h, 000h	; call 0x40ceb9
	db	06Ah, 000h	; push 0
	db	06Ah, 002h	; push 2
	db	068h, 005h, 020h, 040h, 000h	; push 0x402005
	db	0FFh, 035h, 040h, 065h, 040h, 000h	; push dword [0x406540]
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 0E7h, 001h, 000h, 000h	; call 0x40ceb9
	db	068h, 000h, 080h, 000h, 000h	; push 0x8000
	db	0FFh, 035h, 05Ch, 065h, 040h, 000h	; push dword [0x40655c]
	db	0FFh, 035h, 058h, 065h, 040h, 000h	; push dword [0x406558]
	db	0E8h, 0CBh, 001h, 000h, 000h	; call 0x40ceb3
	db	0FFh, 035h, 078h, 065h, 040h, 000h	; push dword [0x406578]
	db	0E8h, 084h, 001h, 000h, 000h	; call 0x40ce77
	db	06Ah, 000h	; push 0
	db	0E8h, 083h, 001h, 000h, 000h	; call 0x40ce7d
	db	06Ah, 000h	; push 0
	db	068h, 05Bh, 020h, 040h, 000h	; push 0x40205b
	db	050h	; push eax
	db	06Ah, 000h	; push 0
	db	0E8h, 0BCh, 001h, 000h, 000h	; call 0x40cec5
	db	0EBh, 0C7h	; jmp 0x40ccd2
	db	0BEh, 078h, 020h, 040h, 000h	; mov esi, 0x402078
	db	0BFh, 048h, 02Ch, 040h, 000h	; mov edi, 0x402c48
	db	0B9h, 00Ch, 000h, 000h, 000h	; mov ecx, 0xc
	db	0F3h, 0A4h	; rep movsb byte es:[edi], byte [esi]
	db	0BEh, 088h, 021h, 040h, 000h	; mov esi, 0x402188
	db	08Bh, 00Dh, 08Ch, 065h, 040h, 000h	; mov ecx, dword [0x40658c]
	db	0F3h, 0A4h	; rep movsb byte es:[edi], byte [esi]
	db	0B8h, 048h, 02Ch, 040h, 000h	; mov eax, 0x402c48
	db	0EBh, 0CAh	; jmp 0x40ccfa
	db	0BEh, 088h, 021h, 040h, 000h	; mov esi, 0x402188
	db	0BFh, 048h, 02Ch, 040h, 000h	; mov edi, 0x402c48
	db	08Bh, 00Dh, 08Ch, 065h, 040h, 000h	; mov ecx, dword [0x40658c]
	db	0F3h, 0A4h	; rep movsb byte es:[edi], byte [esi]
	db	0BEh, 085h, 020h, 040h, 000h	; mov esi, 0x402085
	db	0B9h, 019h, 000h, 000h, 000h	; mov ecx, 0x19
	db	0F3h, 0A4h	; rep movsb byte es:[edi], byte [esi]
	db	0B8h, 048h, 02Ch, 040h, 000h	; mov eax, 0x402c48
	db	0EBh, 0A5h	; jmp 0x40ccfa
	db	0B8h, 09Eh, 020h, 040h, 000h	; mov eax, 0x40209e
	db	0EBh, 09Eh	; jmp 0x40ccfa
	db	0BEh, 0B6h, 020h, 040h, 000h	; mov esi, 0x4020b6
	db	0BFh, 048h, 02Ch, 040h, 000h	; mov edi, 0x402c48
	db	0B9h, 011h, 000h, 000h, 000h	; mov ecx, 0x11
	db	0F3h, 0A4h	; rep movsb byte es:[edi], byte [esi]
	db	0BEh, 088h, 021h, 040h, 000h	; mov esi, 0x402188
	db	08Bh, 00Dh, 08Ch, 065h, 040h, 000h	; mov ecx, dword [0x40658c]
	db	0F3h, 0A4h	; rep movsb byte es:[edi], byte [esi]
	db	0B8h, 048h, 02Ch, 040h, 000h	; mov eax, 0x402c48
	db	0E9h, 076h, 0FFh, 0FFh, 0FFh	; jmp 0x40ccfa
	db	0BEh, 088h, 021h, 040h, 000h	; mov esi, 0x402188
	db	0BFh, 048h, 02Ch, 040h, 000h	; mov edi, 0x402c48
	db	08Bh, 00Dh, 08Ch, 065h, 040h, 000h	; mov ecx, dword [0x40658c]
	db	0F3h, 0A4h	; rep movsb byte es:[edi], byte [esi]
	db	0BEh, 0C8h, 020h, 040h, 000h	; mov esi, 0x4020c8
	db	0B9h, 02Ah, 000h, 000h, 000h	; mov ecx, 0x2a
	db	0F3h, 0A4h	; rep movsb byte es:[edi], byte [esi]
	db	0B8h, 048h, 02Ch, 040h, 000h	; mov eax, 0x402c48
	db	0E9h, 04Eh, 0FFh, 0FFh, 0FFh	; jmp 0x40ccfa
	db	0B8h, 0F2h, 020h, 040h, 000h	; mov eax, 0x4020f2
	db	0E9h, 044h, 0FFh, 0FFh, 0FFh	; jmp 0x40ccfa
	db	0B8h, 043h, 021h, 040h, 000h	; mov eax, 0x402143
	db	0E9h, 03Ah, 0FFh, 0FFh, 0FFh	; jmp 0x40ccfa
	db	0B8h, 069h, 021h, 040h, 000h	; mov eax, 0x402169
	db	0E9h, 030h, 0FFh, 0FFh, 0FFh	; jmp 0x40ccfa
	db	0A1h, 044h, 065h, 040h, 000h	; mov eax, dword [0x406544]
	db	06Ah, 000h	; push 0
	db	068h, 080h, 000h, 000h, 000h	; push 0x80
	db	068h, 048h, 032h, 040h, 000h	; push 0x403248
	db	050h	; push eax
	db	0FFh, 035h, 038h, 02Ch, 040h, 000h	; push dword [0x402c38]
	db	0E8h, 0AEh, 000h, 000h, 000h	; call 0x40ce95
	db	08Bh, 015h, 0C0h, 032h, 040h, 000h	; mov edx, dword [0x4032c0]
	db	08Bh, 035h, 07Ch, 032h, 040h, 000h	; mov esi, dword [0x40327c]
	db	081h, 0F6h, 003h, 000h, 015h, 0FFh	; xor esi, 0xff150003
	db	052h	; push edx
	db	08Bh, 015h, 050h, 032h, 040h, 000h	; mov edx, dword [0x403250]
	db	06Bh, 0D2h, 00Ah	; imul edx, edx, 0xa
	db	033h, 0D6h	; xor edx, esi
	db	08Bh, 0F2h	; mov esi, edx
	db	05Ah	; pop edx
	db	060h	; pushal
	db	0BEh, 048h, 032h, 040h, 000h	; mov esi, 0x403248
	db	08Bh, 07Eh, 008h	; mov edi, dword [esi + 8]
	db	0BBh, 003h, 000h, 015h, 0FFh	; mov ebx, 0xff150003
	db	031h, 05Eh, 014h	; xor dword [esi + 0x14], ebx
	db	08Bh, 0CFh	; mov ecx, edi
	db	0C1h, 0E1h, 002h	; shl ecx, 2
	db	031h, 04Eh, 014h	; xor dword [esi + 0x14], ecx
	db	031h, 05Eh, 044h	; xor dword [esi + 0x44], ebx
	db	08Bh, 0CFh	; mov ecx, edi
	db	06Bh, 0C9h, 00Dh	; imul ecx, ecx, 0xd
	db	031h, 04Eh, 044h	; xor dword [esi + 0x44], ecx
	db	031h, 05Eh, 070h	; xor dword [esi + 0x70], ebx
	db	08Bh, 0CFh	; mov ecx, edi
	db	06Bh, 0C9h, 016h	; imul ecx, ecx, 0x16
	db	031h, 04Eh, 070h	; xor dword [esi + 0x70], ecx
	db	061h	; popal
	db	0A1h, 08Ch, 032h, 040h, 000h	; mov eax, dword [0x40328c]
	db	0A3h, 050h, 065h, 040h, 000h	; mov dword [0x406550], eax
	db	0A1h, 05Ch, 032h, 040h, 000h	; mov eax, dword [0x40325c]
	db	025h, 000h, 000h, 000h, 040h	; and eax, 0x40000000
	db	085h, 0C0h	; test eax, eax
	db	074h, 00Ch	; je 0x40ce5c
	db	0A1h, 0B8h, 032h, 040h, 000h	; mov eax, dword [0x4032b8]
	db	089h, 014h, 085h, 0FCh, 04Eh, 040h, 000h	; mov dword [eax*4 + 0x404efc], edx
	db	0A1h, 050h, 065h, 040h, 000h	; mov eax, dword [0x406550]
	db	0A3h, 044h, 065h, 040h, 000h	; mov dword [0x406544], eax
	db	085h, 0C0h	; test eax, eax
	db	00Fh, 085h, 05Ch, 0FFh, 0FFh, 0FFh	; jne 0x40cdca
	db	08Bh, 0C6h	; mov eax, esi
	db	0C3h	; ret
	db	0FFh, 025h, 080h, 070h, 040h, 000h	; jmp dword [0x407080]
	db	0FFh, 025h, 084h, 070h, 040h, 000h	; jmp dword [0x407084]
	db	0FFh, 025h, 088h, 070h, 040h, 000h	; jmp dword [0x407088]
	db	0FFh, 025h, 08Ch, 070h, 040h, 000h	; jmp dword [0x40708c]
	db	0FFh, 025h, 090h, 070h, 040h, 000h	; jmp dword [0x407090]
	db	0FFh, 025h, 094h, 070h, 040h, 000h	; jmp dword [0x407094]
	db	0FFh, 025h, 098h, 070h, 040h, 000h	; jmp dword [0x407098]
	db	0FFh, 025h, 09Ch, 070h, 040h, 000h	; jmp dword [0x40709c]
	db	0FFh, 025h, 0A0h, 070h, 040h, 000h	; jmp dword [0x4070a0]
	db	0FFh, 025h, 0A4h, 070h, 040h, 000h	; jmp dword [0x4070a4]
	db	0FFh, 025h, 0A8h, 070h, 040h, 000h	; jmp dword [0x4070a8]
	db	0FFh, 025h, 0ACh, 070h, 040h, 000h	; jmp dword [0x4070ac]
	db	0FFh, 025h, 0B0h, 070h, 040h, 000h	; jmp dword [0x4070b0]
	db	0FFh, 025h, 0B4h, 070h, 040h, 000h	; jmp dword [0x4070b4]
	db	0FFh, 025h, 0BCh, 070h, 040h, 000h	; jmp dword [0x4070bc]
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 0EBh	; add bl, ch
	db	0FEh, 000h	; inc byte [eax]
	db	089h, 045h, 090h	; mov dword [ebp - 0x70], eax
	db	090h	; nop
	db	083h, 0C4h, 060h	; add esp, 0x60
	db	0BFh, 080h, 068h, 00Ch, 000h	; mov edi, 0xc6880
	db	057h	; push edi
	db	0E8h, 08Fh, 058h, 0FFh, 0FFh	; call 0x402844
	db	083h, 0C4h, 004h	; add esp, 4
	db	083h, 0C7h, 060h	; add edi, 0x60
	db	0E8h, 074h, 0AFh, 0FFh, 0FFh	; call 0x407f34
	db	083h, 0C0h, 004h	; add eax, 4
	db	0ABh	; stosd dword es:[edi], eax
	db	0E8h, 00Bh, 01Dh, 0FFh, 0FFh	; call 0x3fecd4
	db	08Bh, 0D8h	; mov ebx, eax
	db	053h	; push ebx
	db	0E8h, 0D3h, 0E7h, 0FFh, 0FFh	; call 0x40b7a4
	db	083h, 0C4h, 004h	; add esp, 4
	db	0ABh	; stosd dword es:[edi], eax
	db	053h	; push ebx
	db	0E8h, 0D9h, 0E8h, 0FFh, 0FFh	; call 0x40b8b4
	db	083h, 0C4h, 004h	; add esp, 4
	db	0ABh	; stosd dword es:[edi], eax
	db	053h	; push ebx
	db	0E8h, 0FFh, 0EBh, 0FFh, 0FFh	; call 0x40bbe4
	db	083h, 0C4h, 004h	; add esp, 4
	db	0ABh	; stosd dword es:[edi], eax
	db	053h	; push ebx
	db	0E8h, 0D5h, 0E9h, 0FFh, 0FFh	; call 0x40b9c4
	db	083h, 0C4h, 004h	; add esp, 4
	db	0ABh	; stosd dword es:[edi], eax
	db	061h	; popal
	db	0EBh, 0FEh	; jmp 0x40cff4
	db	0E9h, 077h, 000h, 000h, 000h	; jmp 0x40d072
	db	053h	; push ebx
	db	044h	; inc esp
	db	020h, 032h	; and byte [edx], dh
	db	02Eh, 036h, 030h, 02Eh	; xor byte ss:[esi], ch
	db	035h, 032h, 020h, 04Eh, 06Fh	; xor eax, 0x6f4e2032
	db	02Dh, 043h, 044h, 020h, 04Ch	; sub eax, 0x4c204443
	db	06Fh	; outsd dx, dword [esi]
	db	061h	; popal
	db	064h, 065h, 072h, 020h	; jb 0x40d033
	db	076h, 031h	; jbe 0x40d046
	db	02Eh, 031h, 000h	; xor dword cs:[eax], eax
	db	043h	; inc ebx
	db	061h	; popal
	db	06Eh	; outsb dx, byte [esi]
	db	06Eh	; outsb dx, byte [esi]
	db	06Fh	; outsd dx, dword [esi]
	db	074h, 020h	; je 0x40d03f
	db	06Fh	; outsd dx, dword [esi]
	db	070h, 065h	; jo 0x40d087
	db	06Eh	; outsb dx, byte [esi]
	db	020h, 000h	; and byte [eax], al
	db	020h, 069h, 073h	; and byte [ecx + 0x73], ch
	db	020h, 06Eh, 06Fh	; and byte [esi + 0x6f], ch
	db	074h, 020h	; je 0x40d04d
	db	061h	; popal
	db	020h, 076h, 061h	; and byte [esi + 0x61], dh
	db	06Ch	; insb byte es:[edi], dx
	db	069h, 064h, 020h, 050h, 045h, 020h, 066h, 069h	; imul esp, dword [eax + 0x50], 0x69662045
	db	06Ch	; insb byte es:[edi], dx
	db	065h, 02Eh, 000h, 043h, 061h	; add byte cs:[ebx + 0x61], al
	db	06Eh	; outsb dx, byte [esi]
	db	06Eh	; outsb dx, byte [esi]
	db	06Fh	; outsd dx, dword [esi]
	db	074h, 020h	; je 0x40d065
	db	061h	; popal
	db	06Ch	; insb byte es:[edi], dx
	db	06Ch	; insb byte es:[edi], dx
	db	06Fh	; outsd dx, dword [esi]
	db	063h, 061h, 074h	; arpl word [ecx + 0x74], sp
	db	065h, 020h, 06Dh, 065h	; and byte gs:[ebp + 0x65], ch
	db	06Dh	; insd dword es:[edi], dx
	db	06Fh	; outsd dx, dword [esi]
	db	072h, 079h	; jb 0x40d0cd
	db	021h, 000h	; and dword [eax], eax
	db	043h	; inc ebx
	db	061h	; popal
	db	06Eh	; outsb dx, byte [esi]
	db	06Eh	; outsb dx, byte [esi]
	db	06Fh	; outsd dx, dword [esi]
	db	074h, 020h	; je 0x40d07d
	db	072h, 065h	; jb 0x40d0c4
	db	061h	; popal
	db	064h, 020h, 066h, 072h	; and byte fs:[esi + 0x72], ah
	db	06Fh	; outsd dx, dword [esi]
	db	06Dh	; insd dword es:[edi], dx
	db	020h, 000h	; and byte [eax], al
	db	020h, 069h, 073h	; and byte [ecx + 0x73], ch
	db	020h, 06Eh, 06Fh	; and byte [esi + 0x6f], ch
	db	074h, 020h	; je 0x40d090
	db	070h, 072h	; jo 0x40d0e4
	db	06Fh	; outsd dx, dword [esi]
	db	074h, 065h	; je 0x40d0da
	db	063h, 074h, 065h, 064h	; arpl word [ebp + 0x64], si
	db	020h, 077h, 069h	; and byte [edi + 0x69], dh
	db	074h, 068h	; je 0x40d0e6
	db	020h, 053h, 061h	; and byte [ebx + 0x61], dl
	db	066h, 065h, 044h	; inc sp
	db	069h, 073h, 063h, 020h, 032h, 02Eh, 036h	; imul esi, dword [ebx + 0x63], 0x362e3220
	db	030h, 02Eh	; xor byte [esi], ch
	db	035h, 032h, 020h, 02Eh, 000h	; xor eax, 0x2e2032
	db	055h	; push ebp
	db	06Eh	; outsb dx, byte [esi]
	db	061h	; popal
	db	062h, 06Ch, 065h, 020h	; bound ebp, qword [ebp + 0x20]
	db	074h, 06Fh	; je 0x40d10a
	db	020h, 067h, 065h	; and byte [edi + 0x65], ah
	db	074h, 020h	; je 0x40d0c0
	db	06Dh	; insd dword es:[edi], dx
	db	061h	; popal
	db	069h, 06Eh, 020h, 044h, 04Ch, 04Ch, 073h	; imul ebp, dword [esi + 0x20], 0x734c4c44
	db	020h, 069h, 06Dh	; and byte [ecx + 0x6d], ch
	db	061h	; popal
	db	067h, 065h, 020h, 062h, 061h	; and byte gs:[bp + si + 0x61], ah
	db	073h, 065h	; jae 0x40d119
	db	02Eh, 00Ah, 050h, 06Ch	; or dl, byte cs:[eax + 0x6c]
	db	065h, 061h	; popal
	db	073h, 065h	; jae 0x40d121
	db	020h, 067h, 065h	; and byte [edi + 0x65], ah
	db	074h, 020h	; je 0x40d0e1
	db	061h	; popal
	db	06Ch	; insb byte es:[edi], dx
	db	06Ch	; insb byte es:[edi], dx
	db	020h, 072h, 065h	; and byte [edx + 0x65], dh
	db	071h, 075h	; jno 0x40d13e
	db	069h, 072h, 065h, 064h, 020h, 044h, 04Ch	; imul esi, dword [edx + 0x65], 0x4c442064
	db	04Ch	; dec esp
	db	073h, 020h	; jae 0x40d0f3
	db	061h	; popal
	db	06Eh	; outsb dx, byte [esi]
	db	064h, 020h, 074h, 072h, 079h	; and byte fs:[edx + esi*2 + 0x79], dh
	db	020h, 061h, 067h	; and byte [ecx + 0x67], ah
	db	061h	; popal
	db	069h, 06Eh, 02Eh, 000h, 055h, 06Eh, 061h	; imul ebp, dword [esi + 0x2e], 0x616e5500
	db	062h, 06Ch, 065h, 020h	; bound ebp, qword [ebp + 0x20]
	db	074h, 06Fh	; je 0x40d15a
	db	020h, 067h, 065h	; and byte [edi + 0x65], ah
	db	074h, 020h	; je 0x40d110
	db	073h, 065h	; jae 0x40d157
	db	063h, 06Fh, 06Eh	; arpl word [edi + 0x6e], bp
	db	064h, 020h, 044h, 04Ch, 04Ch	; and byte fs:[esp + ecx*2 + 0x4c], al
	db	073h, 020h	; jae 0x40d11c
	db	069h, 06Dh, 061h, 067h, 065h, 020h, 062h	; imul ebp, dword [ebp + 0x61], 0x62206567
	db	061h	; popal
	db	073h, 065h	; jae 0x40d16b
	db	02Eh, 000h, 055h, 06Eh	; add byte cs:[ebp + 0x6e], dl
	db	061h	; popal
	db	062h, 06Ch, 065h, 020h	; bound ebp, qword [ebp + 0x20]
	db	074h, 06Fh	; je 0x40d180
	db	020h, 067h, 065h	; and byte [edi + 0x65], ah
	db	074h, 020h	; je 0x40d136
	db	069h, 06Eh, 069h, 074h, 069h, 061h, 06Ch	; imul ebp, dword [esi + 0x69], 0x6c616974
	db	020h, 06Bh, 065h	; and byte [ebx + 0x65], ch
	db	079h, 073h	; jns 0x40d195
	db	021h, 000h	; and dword [eax], eax
	db	087h, 0DBh	; xchg ebx, ebx
	db	090h	; nop
	db	000h	; add byte [eax], al

; --- L_0040D128: decrypt key schedule helper ---
L_0040D128 LABEL DWORD
	db	000h
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h	; add byte [eax], al

; --- L_0040D228: single-byte alignment ---
L_0040D228 LABEL DWORD
	db	000h

; --- L_0040D229: TEA decrypt core ---
L_0040D229 LABEL DWORD
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h	; add byte [eax], al

; --- L_0040D390: import table fix-up loop ---
L_0040D390 LABEL DWORD
	db	000h
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h	; add byte [eax], al

; --- L_0040D790: section walk / reloc helper ---
L_0040D790 LABEL DWORD
	db	000h
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	044h	; inc esp
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 03Ch, 070h	; add byte [eax + esi*2], bh
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	0C4h, 070h, 000h	; les esi, [eax]
	db	000h, 080h, 070h, 000h, 000h, 078h	; add byte [eax + 0x78000070], al
	db	070h, 000h	; jo 0x40dbb6
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 0D1h	; add cl, dl
	db	070h, 000h	; jo 0x40dbc2
	db	000h, 0BCh, 070h, 000h, 000h, 000h, 000h	; add byte [eax + esi*2], bh
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	0DCh, 070h, 000h	; fdiv qword [eax]
	db	000h, 0EAh	; add dl, ch
	db	070h, 000h	; jo 0x40dbe2
	db	000h, 0F8h	; add al, bh
	db	070h, 000h	; jo 0x40dbe6
	db	000h, 006h	; add byte [esi], al
	db	071h, 000h	; jno 0x40dbea
	db	000h, 014h, 071h	; add byte [ecx + esi*2], dl
	db	000h, 000h	; add byte [eax], al
	db	028h, 071h, 000h	; sub byte [ecx], dh
	db	000h, 03Ah	; add byte [edx], bh
	db	071h, 000h	; jno 0x40dbf6
	db	000h, 04Eh, 071h	; add byte [esi + 0x71], cl
	db	000h, 000h	; add byte [eax], al
	db	05Eh	; pop esi
	db	071h, 000h	; jno 0x40dbfe
	db	000h, 074h, 071h, 000h	; add byte [ecx + esi*2], dh
	db	000h, 07Ch, 071h, 000h	; add byte [ecx + esi*2], bh
	db	000h, 08Ch, 071h, 000h, 000h, 09Ah, 071h	; add byte [ecx + esi*2 + 0x719a0000], cl
	db	000h, 000h	; add byte [eax], al
	db	0B0h, 071h	; mov al, 0x71
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	0BCh, 071h, 000h, 000h, 000h	; mov esp, 0x71
	db	000h, 000h	; add byte [eax], al
	db	000h, 0DCh	; add ah, bl
	db	070h, 000h	; jo 0x40dc22
	db	000h, 0EAh	; add dl, ch
	db	070h, 000h	; jo 0x40dc26
	db	000h, 0F8h	; add al, bh
	db	070h, 000h	; jo 0x40dc2a
	db	000h, 006h	; add byte [esi], al
	db	071h, 000h	; jno 0x40dc2e
	db	000h, 014h, 071h	; add byte [ecx + esi*2], dl
	db	000h, 000h	; add byte [eax], al
	db	028h, 071h, 000h	; sub byte [ecx], dh
	db	000h, 03Ah	; add byte [edx], bh
	db	071h, 000h	; jno 0x40dc3a
	db	000h, 04Eh, 071h	; add byte [esi + 0x71], cl
	db	000h, 000h	; add byte [eax], al
	db	05Eh	; pop esi
	db	071h, 000h	; jno 0x40dc42
	db	000h, 074h, 071h, 000h	; add byte [ecx + esi*2], dh
	db	000h, 07Ch, 071h, 000h	; add byte [ecx + esi*2], bh
	db	000h, 08Ch, 071h, 000h, 000h, 09Ah, 071h	; add byte [ecx + esi*2 + 0x719a0000], cl
	db	000h, 000h	; add byte [eax], al
	db	0B0h, 071h	; mov al, 0x71
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	0BCh, 071h, 000h, 000h, 000h	; mov esp, 0x71
	db	000h, 000h	; add byte [eax], al
	db	000h, 04Bh, 045h	; add byte [ebx + 0x45], cl
	db	052h	; push edx
	db	04Eh	; dec esi
	db	045h	; inc ebp
	db	04Ch	; dec esp
	db	033h, 032h	; xor esi, dword [edx]
	db	02Eh, 064h, 06Ch	; insb byte es:[edi], dx
	db	06Ch	; insb byte es:[edi], dx
	db	000h, 055h, 053h	; add byte [ebp + 0x53], dl
	db	045h	; inc ebp
	db	052h	; push edx
	db	033h, 032h	; xor esi, dword [edx]
	db	02Eh, 064h, 06Ch	; insb byte es:[edi], dx
	db	06Ch	; insb byte es:[edi], dx
	db	000h, 000h	; add byte [eax], al
	db	000h, 043h, 072h	; add byte [ebx + 0x72], al
	db	065h, 061h	; popal
	db	074h, 065h	; je 0x40dce8
	db	046h	; inc esi
	db	069h, 06Ch, 065h, 041h, 000h, 000h, 000h, 043h	; imul ebp, dword [ebp + 0x41], 0x43000000
	db	06Ch	; insb byte es:[edi], dx
	db	06Fh	; outsd dx, dword [esi]
	db	073h, 065h	; jae 0x40dcf5
	db	048h	; dec eax
	db	061h	; popal
	db	06Eh	; outsb dx, byte [esi]
	db	064h, 06Ch	; insb byte es:[edi], dx
	db	065h, 000h, 000h	; add byte gs:[eax], al
	db	000h, 045h, 078h	; add byte [ebp + 0x78], al
	db	069h, 074h, 050h, 072h, 06Fh, 063h, 065h, 073h	; imul esi, dword [eax + edx*2 + 0x72], 0x7365636f
	db	073h, 000h	; jae 0x40dca5
	db	000h, 000h	; add byte [eax], al
	db	047h	; inc edi
	db	065h, 074h, 046h	; je 0x40dcf1
	db	069h, 06Ch, 065h, 053h, 069h, 07Ah, 065h, 000h	; imul ebp, dword [ebp + 0x53], 0x657a69
	db	000h, 000h	; add byte [eax], al
	db	047h	; inc edi
	db	065h, 074h, 054h	; je 0x40dd0d
	db	068h, 072h, 065h, 061h, 064h	; push 0x64616572
	db	043h	; inc ebx
	db	06Fh	; outsd dx, dword [esi]
	db	06Eh	; outsb dx, byte [esi]
	db	074h, 065h	; je 0x40dd28
	db	078h, 074h	; js 0x40dd39
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	043h	; inc ebx
	db	072h, 065h	; jb 0x40dd31
	db	061h	; popal
	db	074h, 065h	; je 0x40dd34
	db	050h	; push eax
	db	072h, 06Fh	; jb 0x40dd41
	db	063h, 065h, 073h	; arpl word [ebp + 0x73], sp
	db	073h, 041h	; jae 0x40dd18
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	052h	; push edx
	db	065h, 061h	; popal
	db	064h, 050h	; push eax
	db	072h, 06Fh	; jb 0x40dd51
	db	063h, 065h, 073h	; arpl word [ebp + 0x73], sp
	db	073h, 04Dh	; jae 0x40dd34
	db	065h, 06Dh	; insd dword es:[edi], dx
	db	06Fh	; outsd dx, dword [esi]
	db	072h, 079h	; jb 0x40dd65
	db	000h, 000h	; add byte [eax], al
	db	000h, 052h, 065h	; add byte [edx + 0x65], dl
	db	073h, 075h	; jae 0x40dd68
	db	06Dh	; insd dword es:[edi], dx
	db	065h, 054h	; push esp
	db	068h, 072h, 065h, 061h, 064h	; push 0x64616572
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	053h	; push ebx
	db	065h, 074h, 046h	; je 0x40dd49
	db	069h, 06Ch, 065h, 041h, 074h, 074h, 072h, 069h	; imul ebp, dword [ebp + 0x41], 0x69727474
	db	062h, 075h, 074h	; bound esi, qword [ebp + 0x74]
	db	065h, 073h, 041h	; jae 0x40dd52
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	053h	; push ebx
	db	06Ch	; insb byte es:[edi], dx
	db	065h, 065h, 070h, 000h	; jo 0x40dd1b
	db	000h, 000h	; add byte [eax], al
	db	056h	; push esi
	db	069h, 072h, 074h, 075h, 061h, 06Ch, 041h	; imul esi, dword [edx + 0x74], 0x416c6175
	db	06Ch	; insb byte es:[edi], dx
	db	06Ch	; insb byte es:[edi], dx
	db	06Fh	; outsd dx, dword [esi]
	db	063h, 000h	; arpl word [eax], ax
	db	000h, 000h	; add byte [eax], al
	db	000h, 056h, 069h	; add byte [esi + 0x69], dl
	db	072h, 074h	; jb 0x40dda5
	db	075h, 061h	; jne 0x40dd94
	db	06Ch	; insb byte es:[edi], dx
	db	046h	; inc esi
	db	072h, 065h	; jb 0x40dd9c
	db	065h, 000h, 000h	; add byte gs:[eax], al
	db	000h, 057h, 072h	; add byte [edi + 0x72], dl
	db	069h, 074h, 065h, 050h, 072h, 06Fh, 063h, 065h	; imul esi, dword [ebp + 0x50], 0x65636f72
	db	073h, 073h	; jae 0x40ddba
	db	04Dh	; dec ebp
	db	065h, 06Dh	; insd dword es:[edi], dx
	db	06Fh	; outsd dx, dword [esi]
	db	072h, 079h	; jb 0x40ddc6
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	052h	; push edx
	db	065h, 061h	; popal
	db	064h, 046h	; inc esi
	db	069h, 06Ch, 065h, 000h, 000h, 000h, 000h, 04Dh	; imul ebp, dword [ebp], 0x4d000000
	db	065h, 073h, 073h	; jae 0x40ddd4
	db	061h	; popal
	db	067h, 065h, 042h	; inc edx
	db	06Fh	; outsd dx, dword [esi]
	db	078h, 041h	; js 0x40dda9
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	010h, 000h	; adc byte [eax], al
	db	000h, 094h, 001h, 000h, 000h, 00Ah, 030h	; add byte [ecx + eax + 0x300a0000], dl
	db	015h, 030h, 020h, 030h, 030h	; adc eax, 0x30302030
	db	030h, 036h	; xor byte [esi], dh
	db	030h, 040h, 030h	; xor byte [eax + 0x30], al
	db	05Ch	; pop esp
	db	030h, 06Fh, 030h	; xor byte [edi + 0x30], ch
	db	07Ch, 030h	; jl 0x40dde9
	db	08Bh, 030h	; mov esi, dword [eax]
	db	09Fh	; lahf
	db	030h, 0AEh, 030h, 0B4h, 030h, 0BBh	; xor byte [esi - 0x44cf4bd0], ch
	db	030h, 0C6h	; xor dh, al
	db	030h, 0D0h	; xor al, dl
	db	030h, 0D6h	; xor dh, dl
	db	030h, 0E2h	; xor dl, ah
	db	030h, 0EAh	; xor dl, ch
	db	030h, 015h, 031h, 01Eh, 031h, 028h	; xor byte [0x28311e31], dl
	db	031h, 030h	; xor dword [eax], esi
	db	031h, 038h	; xor dword [eax], edi
	db	031h, 04Ch, 031h, 051h	; xor dword [ecx + esi + 0x51], ecx
	db	031h, 056h, 031h	; xor dword [esi + 0x31], edx
	db	069h	; imul esi, dword [ecx], 0x317d3173

; --- L_0040DDDE: exit / cleanup stubs ---
L_0040DDDE LABEL DWORD
	db	031h
	db	073h
	db	031h
	db	07Dh
	db	031h
	db	086h, 031h	; xchg byte [ecx], dh
	db	08Dh, 031h	; lea esi, [ecx]
	db	098h	; cwde
	db	031h, 0A2h, 031h, 0A8h, 031h, 0BAh	; xor dword [edx - 0x45ce57cf], esp
	db	031h, 0C0h	; xor eax, eax
	db	031h, 0D4h	; xor esp, edx
	db	031h, 0DAh	; xor edx, ebx
	db	031h, 0E9h	; xor ecx, ebp
	db	031h, 0F0h	; xor eax, esi
	db	031h, 0FEh	; xor esi, edi
	db	031h, 004h, 032h	; xor dword [edx + esi], eax
	db	00Ah, 032h	; or dh, byte [edx]
	db	015h, 032h, 01Ah, 032h, 020h	; adc eax, 0x20321a32
	db	032h, 032h	; xor dh, byte [edx]
	db	032h, 038h	; xor bh, byte [eax]
	db	032h, 04Ch, 032h, 05Bh	; xor cl, byte [edx + esi + 0x5b]
	db	032h, 062h, 032h	; xor ah, byte [edx + 0x32]
	db	06Ch	; insb byte es:[edi], dx
	db	032h, 072h, 032h	; xor dh, byte [edx + 0x32]
	db	078h, 032h	; js 0x40de47
	db	087h, 032h	; xchg dword [edx], esi
	db	08Eh	; invalid
	db	032h, 09Ch, 032h, 0A2h, 032h, 0A8h, 032h	; xor bl, byte [edx + esi + 0x32a832a2]
	db	0B6h, 032h	; mov dh, 0x32
	db	0BBh, 032h, 0C1h, 032h, 0D3h	; mov ebx, 0xd332c132
	db	032h, 0D9h	; xor bl, cl
	db	032h, 0F3h	; xor dh, bl
	db	032h, 0F9h	; xor bh, cl
	db	032h, 0FFh	; xor bh, bh
	db	032h, 00Dh, 033h, 013h, 033h, 019h	; xor cl, byte [0x19331333]
	db	033h, 023h	; xor esp, dword [ebx]
	db	033h, 031h	; xor esi, dword [ecx]
	db	033h, 040h, 033h	; xor eax, dword [eax + 0x33]
	db	047h	; inc edi
	db	033h, 052h, 033h	; xor edx, dword [edx + 0x33]
	db	05Eh	; pop esi
	db	033h, 065h, 033h	; xor esp, dword [ebp + 0x33]
	db	07Ch, 033h	; jl 0x40de78
	db	083h, 033h, 09Ah	; xor dword [ebx], 0xffffff9a
	db	033h, 0A1h, 033h, 0ABh, 033h, 0D4h	; xor esp, dword [ecx - 0x2bcc54cd]
	db	033h, 0DAh	; xor ebx, edx
	db	033h, 0E0h	; xor esp, eax
	db	033h, 0E6h	; xor esp, esi
	db	033h, 0F6h	; xor esi, esi
	db	033h, 0FBh	; xor edi, ebx
	db	033h, 028h	; xor ebp, dword [eax]
	db	034h, 07Bh	; xor al, 0x7b
	db	034h, 0A8h	; xor al, 0xa8
	db	034h, 0F8h	; xor al, 0xf8
	db	034h, 072h	; xor al, 0x72
	db	035h, 077h, 035h, 083h, 035h	; xor eax, 0x35833577
	db	088h, 035h, 094h, 035h, 099h, 035h	; mov byte [0x35993594], dh
	db	0A5h	; movsd dword es:[edi], dword [esi]
	db	035h, 0BCh, 035h, 0C1h, 035h	; xor eax, 0x35c135bc
	db	0C7h	; invalid
	db	035h, 0D5h, 035h, 0DCh, 035h	; xor eax, 0x35dc35d5
	db	0E6h, 035h	; out 0x35, al
	db	0F1h	; int1
	db	035h, 0F7h, 035h, 0FDh, 035h	; xor eax, 0x35fd35f7
	db	007h	; pop es
	db	036h, 01Eh	; push ds
	db	036h, 023h, 036h	; and esi, dword ss:[esi]
	db	029h, 036h	; sub dword [esi], esi
	db	037h	; aaa
	db	036h, 03Eh, 036h, 048h	; dec eax
	db	036h, 053h	; push ebx
	db	036h, 059h	; pop ecx
	db	036h, 05Fh	; pop edi
	db	036h, 06Ah, 036h	; push 0x36
	db	079h, 036h	; jns 0x40decf
	db	080h, 036h, 08Eh	; xor byte [esi], 0x8e
	db	036h, 094h	; xchg esp, eax
	db	036h, 09Ah, 036h, 0A5h, 036h, 0B1h, 036h, 0B8h	; lcall 0xb836, 0xb136a536
	db	036h, 0C9h	; leave
	db	036h, 0CFh	; iretd
	db	036h, 0D5h, 036h	; aad 0x36
	db	0E6h, 036h	; out 0x36, al
	db	0ECh	; in al, dx
	db	036h, 0F2h, 036h, 003h, 037h	; add esi, dword ss:[edi]
	db	009h, 037h	; or dword [edi], esi
	db	00Fh, 037h	; getsec
	db	01Dh, 037h, 023h, 037h, 029h	; sbb eax, 0x29372337
	db	037h	; aaa
	db	039h, 037h	; cmp dword [edi], esi
	db	03Fh	; aas
	db	037h	; aaa
	db	04Ah	; dec edx
	db	037h	; aaa
	db	05Dh	; pop ebp
	db	037h	; aaa
	db	06Ch	; insb byte es:[edi], dx
	db	037h	; aaa
	db	071h, 037h	; jno 0x40df02
	db	07Dh, 037h	; jge 0x40df04
	db	083h, 037h, 08Ah	; xor dword [edi], 0xffffff8a
	db	037h	; aaa
	db	091h	; xchg ecx, eax
	db	037h	; aaa
	db	096h	; xchg esi, eax
	db	037h	; aaa
	db	09Ch	; pushfd
	db	037h	; aaa
	db	0A3h, 037h, 0AFh, 037h, 0B6h	; mov dword [0xb637af37], eax
	db	037h	; aaa
	db	0BDh, 037h, 0C2h, 037h, 0CEh	; mov ebp, 0xce37c237
	db	037h	; aaa
	db	0D4h, 037h	; aam 0x37
	db	0DBh	; invalid
	db	037h	; aaa
	db	0E5h, 037h	; in eax, 0x37
	db	0EAh, 037h, 0F0h, 037h, 0F7h, 037h, 003h	; ljmp 0x337:0xf737f037
	db	038h, 00Dh, 038h, 017h, 038h, 021h	; cmp byte [0x21381738], cl
	db	038h, 02Bh	; cmp byte [ebx], ch
	db	038h, 037h	; cmp byte [edi], dh
	db	038h, 03Eh	; cmp byte [esi], bh
	db	038h, 049h, 038h	; cmp byte [ecx + 0x38], cl
	db	04Fh	; dec edi
	db	038h, 05Ch, 038h, 06Ah	; cmp byte [eax + edi + 0x6a], bl
	db	038h, 099h, 038h, 09Eh, 038h, 0A3h	; cmp byte [ecx - 0x5cc761c8], bl
	db	038h, 0B1h, 038h, 0B8h, 038h, 0BDh	; cmp byte [ecx - 0x42c747c8], dh
	db	038h, 0C2h	; cmp dl, al
	db	038h, 0D3h	; cmp bl, dl
	db	038h, 0D9h	; cmp cl, bl
	db	038h, 0DFh	; cmp bh, bl
	db	038h, 0E5h	; cmp ch, ah
	db	038h, 0EBh	; cmp bl, ch
	db	038h, 0F1h	; cmp cl, dh
	db	038h, 0F7h	; cmp bh, dh
	db	038h, 0FDh	; cmp ch, bh
	db	038h, 003h	; cmp byte [ebx], al
	db	039h, 009h	; cmp dword [ecx], ecx
	db	039h, 00Fh	; cmp dword [edi], ecx
	db	039h, 015h, 039h, 01Bh, 039h, 021h	; cmp dword [0x21391b39], edx
	db	039h, 027h	; cmp dword [edi], esp
	db	039h, 000h	; cmp dword [eax], eax
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h, 000h	; add byte [eax], al
	db	000h	; invalid
