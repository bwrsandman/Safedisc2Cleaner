; L_004040A4 L_00404236 L_00404A4E L_00405232 L_004058CB (big_decrypt)
; L_004027BA L_0040290B L_00403006 (inject_phase1)
; L_0040358B L_00403BE5 L_00403DBD (file_write)
INCLUDE big_decrypt.asm
; L_004063B1 (pe_loader)
; L_0040793A L_00407A3D L_00407B5F L_00407C67 L_00407D95 (import_resolve)
; L_00407F77 L_004080CE L_00408233 L_004083AC L_00408537 L_004086ED L_004088A8 L_00408922 (relocations)
INCLUDE pe_loader.asm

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
