; SafeDisc2Cleaner test runner -- exercises pure assembly routines with
; known inputs, dumps results to stdout as text. Captured output = oracle
; for Rust port unit tests.
;
; Strategy: copy pure PROCs from src/*.asm (no globals, no Win32 deps) so
; this exe can be built independently without pulling in the whole project.
; If a copied routine drifts from src, tests will catch it on rebuild.

.386
MODEL FLAT

EXTRN ExitProcess:PROC
EXTRN WriteFile:PROC
EXTRN GetStdHandle:PROC
EXTRN _wsprintfA:PROC

STD_OUTPUT_HANDLE EQU -11

CODE SEGMENT USE32 PARA PUBLIC USE32 "CODE"
ASSUME CS:CODE, DS:DATA, ES:DATA, SS:DATA, FS:NOTHING

; =============================================================================
; Pure routines under test (copied verbatim from src/)
; =============================================================================

; ---- memset_fill -------------------------------------------------------------
; copied from src/import_parse.asm
; args (cdecl): dst, byte_value, length
memset_fill:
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

; ---- xor_crypt_str_v2 --------------------------------------------------------
; copied from src/import_parse.asm
; args (cdecl): str_ptr, length (< 8)
; key0 = 0x34; key = (key * 0x56 + 0x32) & 0xFF
xor_crypt_str_v2:
	push	ebp
	mov	ebp, esp
	sub	esp, 8h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	xcs2_invalid
	cmp	dword ptr [ebp+0Ch], 8h
	jc	xcs2_init
xcs2_invalid:
	xor	ax, ax
	jmp	xcs2_ret
xcs2_init:
	mov	byte ptr [ebp-8h], 34h
	mov	dword ptr [ebp-4h], 0h
	jmp	xcs2_loop
xcs2_next:
	mov	eax, [ebp-4h]
	add	eax, 1h
	mov	[ebp-4h], eax
xcs2_loop:
	mov	ecx, [ebp-4h]
	cmp	ecx, [ebp+0Ch]
	jnc	xcs2_done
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
	jmp	xcs2_next
xcs2_done:
	mov	ax, 1h
xcs2_ret:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret

; ---- xor_decrypt_str ---------------------------------------------------------
; copied from src/import_resolve.asm
; args (cdecl): str_ptr, length (< 8)
; key0 = 0x56; key = (key * 0x32 + 0x34) & 0xFF
xor_decrypt_str:
	push	ebp
	mov	ebp, esp
	sub	esp, 8h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	xds_invalid
	cmp	dword ptr [ebp+0Ch], 8h
	jc	xds_init
xds_invalid:
	xor	ax, ax
	jmp	xds_ret
xds_init:
	mov	byte ptr [ebp-8h], 56h
	mov	dword ptr [ebp-4h], 0h
	jmp	xdstr_loop
xds_next:
	mov	eax, [ebp-4h]
	add	eax, 1h
	mov	[ebp-4h], eax
xdstr_loop:
	mov	ecx, [ebp-4h]
	cmp	ecx, [ebp+0Ch]
	jnc	xds_done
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
	jmp	xds_next
xds_done:
	mov	ax, 1h
xds_ret:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret

; ---- tea_decrypt -------------------------------------------------------------
; copied from src/pe_loader.asm
; args (cdecl): block_ptr (2 dwords {v0,v1}), key_ptr (4-dword round key table)
; constants: delta = tea_delta (0x9E3779B9), rounds = tea_rounds (32)
tea_decrypt:
	push	ebp
	mov	ebp, esp
	sub	esp, 10h
	mov	eax, [ebp+8h]
	mov	ecx, [eax]
	mov	[ebp-8h], ecx
	mov	edx, [ebp+8h]
	mov	eax, [edx+4h]
	mov	[ebp-0Ch], eax
	mov	ecx, [tea_rounds]
	mov	[ebp-10h], ecx
	mov	edx, [tea_delta]
	shl	edx, byte ptr 5h
	mov	[ebp-4h], edx
tea_loop:
	mov	eax, [ebp-10h]
	mov	ecx, [ebp-10h]
	sub	ecx, 1h
	mov	[ebp-10h], ecx
	test	eax, eax
	jna	tea_done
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
	sub	eax, [tea_delta]
	mov	[ebp-4h], eax
	jmp	tea_loop
tea_done:
	mov	ecx, [ebp+8h]
	mov	edx, [ebp-8h]
	mov	[ecx], edx
	mov	eax, [ebp+8h]
	mov	ecx, [ebp-0Ch]
	mov	[eax+4h], ecx
	mov	esp, ebp
	pop	ebp
	ret

; ---- xor_crypt_v1 ------------------------------------------------------------
; copied from src/import_parse.asm
; args (cdecl): buf, size_bytes, tea_key_ptr
xor_crypt_v1:
	push	ebp
	mov	ebp, esp
	sub	esp, 10h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	xc1_invalid
	cmp	dword ptr [ebp+0Ch], 0h
	jz	xc1_invalid
	cmp	dword ptr [ebp+10h], 0h
	jnz	xc1_init
xc1_invalid:
	xor	ax, ax
	jmp	xc1_ret
xc1_init:
	mov	eax, [ebp+0Ch]
	shr	eax, 1
	mov	[ebp-8h], eax
	mov	ecx, [ebp+8h]
	mov	[ebp-10h], ecx
	mov	dword ptr [ebp-4h], 7A0D9153h
	mov	dword ptr [ebp-0Ch], 0h
	jmp	xc1_loop
xc1_next:
	mov	edx, [ebp-0Ch]
	add	edx, 1h
	mov	[ebp-0Ch], edx
xc1_loop:
	mov	eax, [ebp-0Ch]
	cmp	eax, [ebp-8h]
	jnc	xc1_done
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
	call	tea_decrypt
	add	esp, 8h
	mov	edx, [ebp-10h]
	add	edx, 8h
	mov	[ebp-10h], edx
	jmp	xc1_next
xc1_done:
	mov	ax, 1h
xc1_ret:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret

; ---- xor_crypt_v2 ------------------------------------------------------------
; copied from src/import_parse.asm
xor_crypt_v2:
	push	ebp
	mov	ebp, esp
	sub	esp, 10h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	xc2_invalid
	cmp	dword ptr [ebp+0Ch], 0h
	jz	xc2_invalid
	cmp	dword ptr [ebp+10h], 0h
	jnz	xc2_init
xc2_invalid:
	xor	ax, ax
	jmp	xc2_ret
xc2_init:
	mov	eax, [ebp+0Ch]
	shr	eax, 1
	mov	[ebp-8h], eax
	mov	ecx, [ebp+8h]
	mov	[ebp-10h], ecx
	mov	dword ptr [ebp-4h], 0A0D91537h
	mov	dword ptr [ebp-0Ch], 0h
	jmp	xc2_loop
xc2_next:
	mov	edx, [ebp-0Ch]
	add	edx, 1h
	mov	[ebp-0Ch], edx
xc2_loop:
	mov	eax, [ebp-0Ch]
	cmp	eax, [ebp-8h]
	jnc	xc2_done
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
	call	tea_decrypt
	add	esp, 8h
	mov	edx, [ebp-10h]
	add	edx, 8h
	mov	[ebp-10h], edx
	jmp	xc2_next
xc2_done:
	mov	ax, 1h
xc2_ret:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret

; ---- xor_crypt_v3 -----------------------------------------------------------
; copied from src/import_parse.asm
; args (cdecl): buf, size_bytes, tea_key_ptr
; if size < 8 -> falls back to xor_crypt_str_v2
xor_crypt_v3:
	push	ebp
	mov	ebp, esp
	sub	esp, 14h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	xc3_invalid
	cmp	dword ptr [ebp+10h], 0h
	jnz	xc3_init
xc3_invalid:
	xor	ax, ax
	jmp	xc3_ret
xc3_init:
	mov	eax, [ebp+0Ch]
	shr	eax, byte ptr 3h
	mov	[ebp-10h], eax
	cmp	dword ptr [ebp-10h], 0h
	jnz	xc3_main
	mov	ecx, [ebp+0Ch]
	push	ecx
	mov	edx, [ebp+8h]
	push	edx
	call	xor_crypt_str_v2
	add	esp, 8h
	and	eax, 0FFFFh
	test	eax, eax
	jnz	xc3_trivial
	xor	ax, ax
	jmp	xc3_ret
xc3_trivial:
	mov	ax, 1h
	jmp	xc3_ret
xc3_main:
	mov	eax, [ebp+0Ch]
	xor	edx, edx
	mov	ecx, 8h
	div	ecx
	mov	[ebp-0Ch], edx
	cmp	dword ptr [ebp-0Ch], 0h
	jz	xc3_loop_init
	mov	edx, [ebp+0Ch]
	mov	eax, [ebp+8h]
	lea	ecx, [eax+edx-8h]
	mov	[ebp-14h], ecx
	mov	edx, [ebp+10h]
	push	edx
	mov	eax, [ebp-14h]
	push	eax
	call	tea_decrypt
	add	esp, 8h
xc3_loop_init:
	mov	ecx, [ebp+8h]
	mov	[ebp-14h], ecx
	mov	dword ptr [ebp-4h], 7A1E9143h
	mov	dword ptr [ebp-8h], 0h
	jmp	xc3_loop
xc3_next:
	mov	edx, [ebp-8h]
	add	edx, 1h
	mov	[ebp-8h], edx
xc3_loop:
	mov	eax, [ebp-8h]
	cmp	eax, [ebp-10h]
	jnc	xc3_done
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
	call	tea_decrypt
	add	esp, 8h
	mov	edx, [ebp-14h]
	add	edx, 8h
	mov	[ebp-14h], edx
	jmp	xc3_next
xc3_done:
	mov	ax, 1h
xc3_ret:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret

; ---- xor_crypt_v4 -----------------------------------------------------------
; copied from src/import_parse.asm
; args (cdecl): buf, size_bytes, tea_key_ptr
; if size < 8 -> falls back to xor_decrypt_str
xor_crypt_v4:
	push	ebp
	mov	ebp, esp
	sub	esp, 14h
	push	ebx
	push	esi
	push	edi
	cmp	dword ptr [ebp+8h], 0h
	jz	xc4_invalid
	cmp	dword ptr [ebp+10h], 0h
	jnz	xc4_init
xc4_invalid:
	xor	ax, ax
	jmp	xc4_ret
xc4_init:
	mov	eax, [ebp+0Ch]
	shr	eax, byte ptr 3h
	mov	[ebp-10h], eax
	cmp	dword ptr [ebp-10h], 0h
	jnz	xc4_main
	mov	ecx, [ebp+0Ch]
	push	ecx
	mov	edx, [ebp+8h]
	push	edx
	call	xor_decrypt_str
	add	esp, 8h
	and	eax, 0FFFFh
	test	eax, eax
	jnz	xc4_trivial
	xor	ax, ax
	jmp	xc4_ret
xc4_trivial:
	mov	ax, 1h
	jmp	xc4_ret
xc4_main:
	mov	eax, [ebp+0Ch]
	xor	edx, edx
	mov	ecx, 8h
	div	ecx
	mov	[ebp-0Ch], edx
	cmp	dword ptr [ebp-0Ch], 0h
	jz	xc4_loop_init
	mov	edx, [ebp+0Ch]
	mov	eax, [ebp+8h]
	lea	ecx, [eax+edx-8h]
	mov	[ebp-14h], ecx
	mov	edx, [ebp+10h]
	push	edx
	mov	eax, [ebp-14h]
	push	eax
	call	tea_decrypt
	add	esp, 8h
xc4_loop_init:
	mov	ecx, [ebp+8h]
	mov	[ebp-14h], ecx
	mov	dword ptr [ebp-4h], 1437A1E9h
	mov	dword ptr [ebp-8h], 0h
	jmp	xc4_loop
xc4_next:
	mov	edx, [ebp-8h]
	add	edx, 1h
	mov	[ebp-8h], edx
xc4_loop:
	mov	eax, [ebp-8h]
	cmp	eax, [ebp-10h]
	jnc	xc4_done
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
	call	tea_decrypt
	add	esp, 8h
	mov	edx, [ebp-14h]
	add	edx, 8h
	mov	[ebp-14h], edx
	jmp	xc4_next
xc4_done:
	mov	ax, 1h
xc4_ret:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret

; ---- read_be_dwords ---------------------------------------------------------
; copied from src/pe_loader.asm (misnamed; actually LE byte->dword reads)
; args (cdecl): dst dword array, src byte buf, byte count
read_be_dwords:
	push	ebp
	mov	ebp, esp
	sub	esp, 8h
	mov	dword ptr [ebp-4h], 0h
	mov	dword ptr [ebp-8h], 0h
	jmp	rbd_loop
rbd_next:
	mov	eax, [ebp-4h]
	add	eax, 1h
	mov	[ebp-4h], eax
	mov	ecx, [ebp-8h]
	add	ecx, 4h
	mov	[ebp-8h], ecx
rbd_loop:
	mov	edx, [ebp-8h]
	cmp	edx, [ebp+10h]
	jnc	rbd_done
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
	jmp	rbd_next
rbd_done:
	mov	esp, ebp
	pop	ebp
	ret

; ---- xor_decrypt_struct -----------------------------------------------------
; copied from src/pe_scan.asm
; no cdecl args; operates on global `api_struct` (provide local in DATA segment)
; for i = 0x1A..1: api_struct[i] ^= api_struct[0] * i
xor_decrypt_struct:
	pusha
	mov	edi, offset api_struct
	mov	ecx, 1Ah
xdstruct_loop:
	mov	eax, [edi]
	imul	eax, ecx
	xor	[edi+ecx*4], eax
	dec	ecx
	jnz	xdstruct_loop
	popa
	ret

; ---- rva_to_fileofs ---------------------------------------------------------
; copied from src/pe_scan.asm
; inputs (globals): api_entry_va, image_base, pSectionHdrs, lpFileData
; output: edx = file offset
rva_to_fileofs:
	mov	edx, [api_entry_va]
	sub	edx, [image_base]
	mov	eax, [pSectionHdrs]
r2f_loop:
	mov	ebx, [eax+0Ch]
	mov	ecx, [eax+10h]
	add	ecx, ebx
	cmp	edx, ecx
	jna	r2f_check_end
	add	eax, 28h
	jmp	r2f_loop
r2f_check_end:
	cmp	edx, ebx
	jnc	r2f_check_start
	add	eax, 28h
	jmp	r2f_loop
r2f_check_start:
	cmp	[eax+34h], edx
	jnz	r2f_found
	add	eax, 28h
	jmp	r2f_loop
r2f_found:
	sub	edx, [eax+0Ch]
	add	edx, [eax+14h]
	add	edx, [lpFileData]
	ret

; ---- decrypt_key_block ------------------------------------------------------
; copied from src/pe_scan.asm
; operates on globals L_004105C0 (target 16 bytes) and L_004105E0 (8 source dwords)
; XOR target dwords with constant 0x56AC42FE then chain-XOR with values lodsd'd from L_004105E0
decrypt_key_block:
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

; ---- sort_by_rol ------------------------------------------------------------
; copied from src/relocations.asm
; Lehmer RNG (imul 0x35E85A6D, add 0x361962E9) shuffle of sort_index_tbl
; inputs (globals): sort_iat_count, buf_proc_mem (RNG seed)
; outputs (globals): sort_index_tbl, sort_shift_bits
sort_by_rol:
	pusha
	xor	ebp, ebp
	xor	edx, edx
	mov	esi, [sort_iat_count]
	mov	eax, esi
sbr_log2:
	inc	edx
	shr	eax, 1
	jnz	sbr_log2
	mov	[sort_shift_bits], edx
	mov	edi, [buf_proc_mem]
	mov	ebx, offset sort_index_tbl
	xor	eax, eax
sbr_init:
	mov	[ebx+eax*4], eax
	inc	eax
	cmp	eax, esi
	jc	sbr_init
sbr_loop:
	imul	edi, edi, 35E85A6Dh
	add	edi, 361962E9h
	mov	edx, [sort_shift_bits]
	mov	ecx, edx
	mov	eax, edi
	shr	eax, cl
	mov	ecx, 20h
	sub	ecx, edx
	imul	eax, esi
	shr	eax, cl
	cmp	eax, ebp
	jz	sbr_done
	push	dword ptr [ebx+ebp*4]
	mov	edx, [ebx+eax*4]
	mov	[ebx+ebp*4], edx
	pop	dword ptr [ebx+eax*4]
sbr_done:
	inc	ebp
	cmp	ebp, esi
	jc	sbr_loop
	popa
	ret

; ---- load_and_decrypt ------------------------------------------------------
; copied from src/pe_loader.asm -- MD5 compression function over 64-byte block
; args (cdecl): state_ptr (4 dwords A,B,C,D), message_ptr (64 bytes)
; reads message as 16 LE dwords into stack scratch, runs full MD5 round, writes back state
load_and_decrypt:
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
	call	read_be_dwords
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
	call	memset_fill
	add	esp, 0Ch
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret	word ptr 8h

; ---- err_api_ptrs stub -------------------------------------------------------
; Real implementation in patches.asm reports + exits. For tests, we don't expect
; to hit this -- if we do, abort the test runner with code 99 so build_tests.py
; reports failure.
err_api_ptrs:
	push	dword ptr 99
	call	ExitProcess

; ---- find_api_table_v1 ------------------------------------------------------
; copied from src/pe_scan.asm
; inputs (registers): esi = scan_start - 1, edx = scan_end, ebx = output buf
; scans forward for ".bss" signature, then back-scans 256 bytes for a record
; {count(1..6), {field0, field1=field1_mirror, field0_mirror=field1}, ...}
; copies field1 of each entry into ebx[i*4], null-terminated.
find_api_table_v1:
	inc	esi
	cmp	esi, edx
	jz	err_api_ptrs
	cmp	dword ptr [esi], 'ssb.'		; '.bss' in memory
	jnz	find_api_table_v1
	sub	esi, 100h
	push	ebx
fat1_scan:
	inc	esi
	cmp	edx, esi
	jz	err_api_ptrs
	cmp	dword ptr [esi], 6h
	ja	fat1_scan
	cmp	dword ptr [esi], 1h
	jc	fat1_scan
	cmp	dword ptr [esi-4h], 0h
	jnz	fat1_scan
	xor	ecx, ecx
fat1_validate:
	cmp	ecx, [esi]
	jnc	fat1_extract
	mov	eax, [esi+ecx*8+4h]
	mov	ebx, [esi+ecx*8+8h]
	cmp	eax, ebx
	jnz	fat1_scan
	test	eax, eax
	jz	fat1_scan
	mov	ebx, [esi+ecx*8]
	cmp	eax, ebx
	jz	fat1_scan
	inc	ecx
	jmp	fat1_validate
fat1_extract:
	pop	ebx
	xor	ecx, ecx
fat1_copy:
	cmp	ecx, [esi]
	jnc	fat1_done
	mov	eax, [esi+ecx*8+4h]
	mov	[ebx+ecx*4], eax
	inc	ecx
	jmp	fat1_copy
fat1_done:
	xor	eax, eax
	mov	[ebx+ecx*4], eax
	ret

; ---- find_api_table_v2 ------------------------------------------------------
; copied from src/pe_scan.asm
; same as v1 but allows count up to 0x10 (16 entries) and zeros output buffer
; (first 0x20 dwords) before scanning.
find_api_table_v2:
	pusha
	mov	edi, ebx
	xor	eax, eax
	mov	ecx, 20h
	rep	stosd
	popa
	inc	esi
	cmp	esi, edx
	jz	err_api_ptrs
	cmp	dword ptr [esi], 'ssb.'		; '.bss' in memory
	jnz	find_api_table_v2
	sub	esi, 100h
	push	ebx
fat2_scan:
	inc	esi
	cmp	edx, esi
	jz	err_api_ptrs
	cmp	dword ptr [esi], 10h
	ja	fat2_scan
	cmp	dword ptr [esi], 1h
	jc	fat2_scan
	cmp	dword ptr [esi-4h], 0h
	jnz	fat2_scan
	xor	ecx, ecx
fat2_validate:
	cmp	ecx, [esi]
	jnc	fat2_extract
	mov	eax, [esi+ecx*8+4h]
	mov	ebx, [esi+ecx*8+8h]
	cmp	eax, ebx
	jnz	fat2_scan
	test	eax, eax
	jz	fat2_scan
	mov	ebx, [esi+ecx*8]
	cmp	eax, ebx
	jz	fat2_scan
	inc	ecx
	jmp	fat2_validate
fat2_extract:
	pop	ebx
	xor	ecx, ecx
fat2_copy:
	cmp	ecx, [esi]
	jnc	fat2_done
	mov	eax, [esi+ecx*8+4h]
	mov	[ebx+ecx*4], eax
	inc	ecx
	jmp	fat2_copy
fat2_done:
	xor	eax, eax
	mov	[ebx+ecx*4], eax
	ret

; ---- decrypt_key_table ------------------------------------------------------
; copied from src/pe_scan.asm
; no args; operates on globals buf_xor_key2 (0x800B), buf_xor_key3 (0x800B),
; buf_key_table (input src for lodsd), buf_b39c (more input), dw_b380..b38c (4 dwords)
; 14 sequential XOR passes mix keys + tables into buf_xor_key2 / buf_xor_key3
decrypt_key_table:
	mov	edi, offset buf_xor_key2
	mov	eax, 9CFE94E0h
	xor	eax, 0D78A3FE9h
	xor	eax, 0A167D52Eh
	xor	eax, 0AB3E1BFCh
	xor	eax, 3D42A236h
	mov	ecx, 1FFh
dkt_xor1:
	xor	[edi+ecx*4], eax
	dec	ecx
	jns	dkt_xor1
	mov	eax, [dw_b380]
	xor	eax, [dw_b384]
	xor	eax, [dw_b388]
	xor	eax, [dw_b38c]
	mov	ecx, 1FFh
dkt_xor2:
	xor	[edi+ecx*4], eax
	dec	ecx
	jns	dkt_xor2
	mov	edi, offset buf_xor_key3
	mov	esi, offset buf_key_table
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
dkt_xor3:
	xor	[ecx+edi], ebx
	xor	[ecx+edi+4h], eax
	sub	ecx, 8h
	jns	dkt_xor3
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
dkt_xor4:
	xor	[ecx+edi], ebx
	xor	[ecx+edi+4h], eax
	sub	ecx, 8h
	jns	dkt_xor4
	mov	edi, offset buf_xor_key2
	mov	ecx, 7F0h
dkt_xor5:
	mov	eax, [esi]
	xor	[ecx+edi], eax
	mov	eax, [esi+4h]
	xor	[ecx+edi+4h], eax
	mov	eax, [esi+8h]
	xor	[ecx+edi+8h], eax
	mov	eax, [esi+0Ch]
	xor	[ecx+edi+0Ch], eax
	sub	ecx, 10h
	jns	dkt_xor5
	add	esi, 10h
	mov	ecx, 7F0h
dkt_xor6:
	mov	eax, [esi]
	xor	[ecx+edi], eax
	mov	eax, [esi+4h]
	xor	[ecx+edi+4h], eax
	mov	eax, [esi+8h]
	xor	[ecx+edi+8h], eax
	mov	eax, [esi+0Ch]
	xor	[ecx+edi+0Ch], eax
	sub	ecx, 10h
	jns	dkt_xor6
	add	esi, 10h
	mov	edi, offset buf_xor_key3
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
dkt_xor7:
	xor	[ecx+edi], ebx
	xor	[ecx+edi+4h], eax
	sub	ecx, 8h
	jns	dkt_xor7
	mov	ecx, 3F8h
	lodsd
	xchg	eax, ebx
	lodsd
dkt_xor8:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	dkt_xor8
	mov	edi, offset buf_xor_key2
	mov	ecx, 7F0h
dkt_xor9:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	dkt_xor9
	add	esi, 10h
	mov	ecx, 7F0h
dkt_xor10:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	dkt_xor10
	mov	esi, offset buf_b39c
	mov	ecx, 7F8h
	lodsd
	xchg	eax, ebx
	lodsd
dkt_xor11:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	dkt_xor11
	mov	ecx, 7F8h
	lodsd
	xchg	eax, ebx
	lodsd
dkt_xor12:
	xor	[edi+ecx], ebx
	xor	[edi+ecx+4h], eax
	sub	ecx, 8h
	jns	dkt_xor12
	mov	ecx, 7F0h
dkt_xor13:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	dkt_xor13
	add	esi, 10h
	mov	ecx, 7F0h
dkt_xor14:
	mov	eax, [esi]
	xor	[edi+ecx], eax
	mov	eax, [esi+4h]
	xor	[edi+ecx+4h], eax
	mov	eax, [esi+8h]
	xor	[edi+ecx+8h], eax
	mov	eax, [esi+0Ch]
	xor	[edi+ecx+0Ch], eax
	sub	ecx, 10h
	jns	dkt_xor14
	ret

; ---- copy_key_data ----------------------------------------------------------
; copied from src/pe_scan.asm
; input: ebx = destination
; reads count from buf_xor_key1[0], copies that many dwords from buf_xor_key1+8
; with stride 8 (4 copied + 4 skipped), then zeros next 16 dwords
copy_key_data:
	pusha
	mov	esi, offset buf_xor_key1
	mov	ecx, [esi]
	add	esi, 8h
	mov	edi, ebx
ckd_loop:
	movsd
	add	esi, 4h
	dec	ecx
	jnz	ckd_loop
	mov	ecx, 10h
	xor	eax, eax
	rep	stosd
	popa
	ret

; ---- check_bit_table -------------------------------------------------------
; copied from src/pe_loader.asm
; input: eax = bit_idx
; globals: section_map, buf_import_rvas, sd_data_rva, lpFileData, section_idx
; output: ZF=1 if bit clear, ZF=0 if bit set
check_bit_table:
	pusha
	push	eax
	mov	ecx, eax
	shr	ecx, byte ptr 3h
	mov	edi, offset section_map
	mov	edx, [section_idx]
	mov	edx, [edi+edx*4]
	mov	eax, offset buf_import_rvas
	mov	edx, [eax+edx*4]
	add	edx, [sd_data_rva]
	add	edx, [lpFileData]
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

; ---- xor_decrypt_chain -------------------------------------------------------
; copied from src/pe_scan.asm
; arg (cdecl): struct_ptr (0x21 dwords; key starts at struct[0])
; struct[i] ^= (struct[0] - 0x2C9AD659 * i) for i in 1..0x20
xor_decrypt_chain:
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
	jmp	xdc_loop
xdc_next:
	mov	edx, [ebp-4h]
	add	edx, 1h
	mov	[ebp-4h], edx
xdc_loop:
	mov	eax, [ebp-4h]
	cmp	eax, [ebp-0Ch]
	jnc	xdc_done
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
	jmp	xdc_next
xdc_done:
	pop	edi
	pop	esi
	pop	ebx
	mov	esp, ebp
	pop	ebp
	ret

; =============================================================================
; Test harness
; =============================================================================

; print_str: write null-terminated string at edi to stdout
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

; hex_dump: format edi bytes (ecx count) into buf as "AA BB CC ..." \n\0
;   edi=src, ecx=count, esi=dst buf
hex_dump:
	pusha
	mov	ebx, esi			; dst cursor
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
	mov	byte ptr [ebx], 20h	; ' '
	inc	ebx
	inc	edi
	dec	ecx
	jmp	hd_loop
hd_done:
	mov	byte ptr [ebx-1], 0Ah	; replace last ' ' with '\n'
	mov	byte ptr [ebx], 0h	; null term
	popa
	ret

hex_nibble:
	cmp	al, 0Ah
	jc	hn_digit
	add	al, 'a' - 0Ah
	ret
hn_digit:
	add	al, '0'
	ret

; dump_label_and_bytes: print "LABEL: AA BB CC ...\n"
;   ebx=label (asciiz), edi=bytes, ecx=count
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

; ---- test_memset_fill --------------------------------------------------------
test_memset_fill:
	; test 1: dst=8 bytes, val=0xAB, len=8
	mov	edi, offset tbuf
	mov	ecx, 16
	xor	eax, eax
	rep	stosb
	push	dword ptr 8
	push	dword ptr 0ABh
	push	offset tbuf
	call	memset_fill
	add	esp, 12

	mov	edi, offset s_t1_memset
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tbuf
	mov	ecx, 8
	call	dump_label_and_bytes

	; test 2: len=13, val=0x55
	mov	edi, offset tbuf
	mov	ecx, 16
	xor	eax, eax
	rep	stosb
	push	dword ptr 13
	push	dword ptr 55h
	push	offset tbuf
	call	memset_fill
	add	esp, 12

	mov	edi, offset s_t2_memset
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tbuf
	mov	ecx, 13
	call	dump_label_and_bytes
	ret

; ---- test_xor_crypt_str_v2 ---------------------------------------------------
test_xor_crypt_str_v2:
	; input: 7 zero bytes -> expect deterministic keystream
	mov	edi, offset tbuf
	mov	ecx, 8
	xor	eax, eax
	rep	stosb
	push	dword ptr 7
	push	offset tbuf
	call	xor_crypt_str_v2
	add	esp, 8

	mov	edi, offset s_t1_xcsv2
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tbuf
	mov	ecx, 7
	call	dump_label_and_bytes
	ret

; ---- test_xor_decrypt_str ----------------------------------------------------
test_xor_decrypt_str:
	mov	edi, offset tbuf
	mov	ecx, 8
	xor	eax, eax
	rep	stosb
	push	dword ptr 7
	push	offset tbuf
	call	xor_decrypt_str
	add	esp, 8

	mov	edi, offset s_t1_xds
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tbuf
	mov	ecx, 7
	call	dump_label_and_bytes
	ret

; ---- test_tea_decrypt -------------------------------------------------------
test_tea_decrypt:
	; block = {0x12345678, 0x9ABCDEF0}, key = {0,0,0,0}
	mov	dword ptr [tea_block], 12345678h
	mov	dword ptr [tea_block+4], 9ABCDEF0h
	mov	edi, offset tea_key
	mov	ecx, 4
	xor	eax, eax
	rep	stosd

	push	offset tea_key
	push	offset tea_block
	call	tea_decrypt
	add	esp, 8

	mov	edi, offset s_t1_tea
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tea_block
	mov	ecx, 8
	call	dump_label_and_bytes

	; block = {0xAAAAAAAA, 0x55555555}, key = {1,2,3,4}
	mov	dword ptr [tea_block], 0AAAAAAAAh
	mov	dword ptr [tea_block+4], 55555555h
	mov	dword ptr [tea_key], 1
	mov	dword ptr [tea_key+4], 2
	mov	dword ptr [tea_key+8], 3
	mov	dword ptr [tea_key+12], 4

	push	offset tea_key
	push	offset tea_block
	call	tea_decrypt
	add	esp, 8

	mov	edi, offset s_t2_tea
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tea_block
	mov	ecx, 8
	call	dump_label_and_bytes
	ret

; ---- test_xor_crypt_v1 -------------------------------------------------------
test_xor_crypt_v1:
	; buf = 16 zero bytes, tea_key = {0,0,0,0}
	mov	edi, offset tbuf
	mov	ecx, 16
	xor	eax, eax
	rep	stosb
	mov	edi, offset tea_key
	mov	ecx, 4
	rep	stosd

	push	offset tea_key
	push	dword ptr 16
	push	offset tbuf
	call	xor_crypt_v1
	add	esp, 12

	mov	edi, offset s_t1_xcv1
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tbuf
	mov	ecx, 16
	call	dump_label_and_bytes
	ret

; ---- test_xor_crypt_v2 -------------------------------------------------------
test_xor_crypt_v2:
	mov	edi, offset tbuf
	mov	ecx, 16
	xor	eax, eax
	rep	stosb
	mov	edi, offset tea_key
	mov	ecx, 4
	rep	stosd

	push	offset tea_key
	push	dword ptr 16
	push	offset tbuf
	call	xor_crypt_v2
	add	esp, 12

	mov	edi, offset s_t1_xcv2
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tbuf
	mov	ecx, 16
	call	dump_label_and_bytes
	ret

; ---- test_xor_crypt_v3 -------------------------------------------------------
test_xor_crypt_v3:
	; buf = 16 zero bytes, tea_key = {0,0,0,0}
	mov	edi, offset tbuf
	mov	ecx, 16
	xor	eax, eax
	rep	stosb
	mov	edi, offset tea_key
	mov	ecx, 4
	rep	stosd

	push	offset tea_key
	push	dword ptr 16
	push	offset tbuf
	call	xor_crypt_v3
	add	esp, 12

	mov	edi, offset s_t1_xcv3
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tbuf
	mov	ecx, 16
	call	dump_label_and_bytes

	; partial-string fallback: len=5
	mov	edi, offset tbuf
	mov	ecx, 16
	xor	eax, eax
	rep	stosb
	push	offset tea_key
	push	dword ptr 5
	push	offset tbuf
	call	xor_crypt_v3
	add	esp, 12

	mov	edi, offset s_t2_xcv3
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tbuf
	mov	ecx, 5
	call	dump_label_and_bytes
	ret

; ---- test_xor_crypt_v4 -------------------------------------------------------
test_xor_crypt_v4:
	mov	edi, offset tbuf
	mov	ecx, 16
	xor	eax, eax
	rep	stosb
	mov	edi, offset tea_key
	mov	ecx, 4
	rep	stosd

	push	offset tea_key
	push	dword ptr 16
	push	offset tbuf
	call	xor_crypt_v4
	add	esp, 12

	mov	edi, offset s_t1_xcv4
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tbuf
	mov	ecx, 16
	call	dump_label_and_bytes

	mov	edi, offset tbuf
	mov	ecx, 16
	xor	eax, eax
	rep	stosb
	push	offset tea_key
	push	dword ptr 5
	push	offset tbuf
	call	xor_crypt_v4
	add	esp, 12

	mov	edi, offset s_t2_xcv4
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tbuf
	mov	ecx, 5
	call	dump_label_and_bytes
	ret

; ---- test_read_be_dwords -----------------------------------------------------
test_read_be_dwords:
	; src = "deadbeefcafebabe..." 16 bytes
	mov	byte ptr [tbuf+0], 0DEh
	mov	byte ptr [tbuf+1], 0ADh
	mov	byte ptr [tbuf+2], 0BEh
	mov	byte ptr [tbuf+3], 0EFh
	mov	byte ptr [tbuf+4], 0CAh
	mov	byte ptr [tbuf+5], 0FEh
	mov	byte ptr [tbuf+6], 0BAh
	mov	byte ptr [tbuf+7], 0BEh
	mov	byte ptr [tbuf+8], 11h
	mov	byte ptr [tbuf+9], 22h
	mov	byte ptr [tbuf+10], 33h
	mov	byte ptr [tbuf+11], 44h
	mov	byte ptr [tbuf+12], 55h
	mov	byte ptr [tbuf+13], 66h
	mov	byte ptr [tbuf+14], 77h
	mov	byte ptr [tbuf+15], 88h

	mov	edi, offset tbuf2
	mov	ecx, 16
	xor	eax, eax
	rep	stosb

	push	dword ptr 16
	push	offset tbuf
	push	offset tbuf2
	call	read_be_dwords
	add	esp, 12

	mov	edi, offset s_t1_rbd
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tbuf2
	mov	ecx, 16
	call	dump_label_and_bytes
	ret

; ---- test_xor_decrypt_struct -------------------------------------------------
test_xor_decrypt_struct:
	; api_struct: dword 0xCAFEBABE, then 0x1B-2 dwords with values 1..0x1B
	mov	edi, offset api_struct
	mov	ecx, 28
	xor	eax, eax
	rep	stosd
	mov	dword ptr [api_struct], 0CAFEBABEh
	mov	ecx, 1
	mov	edi, offset api_struct
	add	edi, 4
xds_setup:
	mov	[edi], ecx
	add	edi, 4
	inc	ecx
	cmp	ecx, 1Bh
	jnz	xds_setup

	call	xor_decrypt_struct

	mov	edi, offset s_t1_xds_struct
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset api_struct
	mov	ecx, 1Bh * 4
	call	dump_label_and_bytes
	ret

; ---- test_rva_to_fileofs -----------------------------------------------------
test_rva_to_fileofs:
	; Section table: 2 sections (40 bytes each)
	; Section[0]: VA=0x1000, VSize=0x2000, RawSize=0x1800, PtrToRaw=0x400, +0x34=0x1500 (custom)
	; Section[1]: VA=0x3000, VSize=0x1000, RawSize=0x1000, PtrToRaw=0x2000, +0x34=0x3000
	mov	edi, offset section_tbl
	mov	ecx, 80
	xor	eax, eax
	rep	stosb
	; Section 0 at offset +0x0
	mov	dword ptr [section_tbl+0Ch], 1000h	; VirtualAddress
	mov	dword ptr [section_tbl+10h], 1800h	; SizeOfRawData
	mov	dword ptr [section_tbl+14h], 400h	; PointerToRawData
	mov	dword ptr [section_tbl+34h], 1500h	; custom bound field
	; Section 1 at offset +0x28
	mov	dword ptr [section_tbl+28h+0Ch], 3000h
	mov	dword ptr [section_tbl+28h+10h], 1000h
	mov	dword ptr [section_tbl+28h+14h], 2000h
	mov	dword ptr [section_tbl+28h+34h], 3000h

	mov	dword ptr [pSectionHdrs], offset section_tbl
	mov	dword ptr [lpFileData], 100000h
	mov	dword ptr [image_base], 400000h

	; Test 1: api_entry_va = 0x401234 (RVA 0x1234 in section 0)
	mov	dword ptr [api_entry_va], 401234h
	call	rva_to_fileofs
	mov	[r2f_result], edx

	mov	edi, offset s_t1_r2f
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset r2f_result
	mov	ecx, 4
	call	dump_label_and_bytes

	; Test 2: api_entry_va = 0x403500 (RVA 0x3500 in section 1)
	mov	dword ptr [api_entry_va], 403500h
	call	rva_to_fileofs
	mov	[r2f_result], edx

	mov	edi, offset s_t2_r2f
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset r2f_result
	mov	ecx, 4
	call	dump_label_and_bytes
	ret

; ---- test_decrypt_key_block --------------------------------------------------
test_decrypt_key_block:
	; L_004105C0 = 16 bytes initial pattern AA BB CC DD EE ...
	mov	dword ptr [L_004105C0], 0DDCCBBAAh
	mov	dword ptr [L_004105C0+4], 11FFEEh
	mov	dword ptr [L_004105C0+8], 55443322h
	mov	dword ptr [L_004105C0+12], 99887766h
	; L_004105E0 = 8 dwords 1..8
	mov	dword ptr [L_004105E0], 1
	mov	dword ptr [L_004105E0+4], 2
	mov	dword ptr [L_004105E0+8], 3
	mov	dword ptr [L_004105E0+12], 4
	mov	dword ptr [L_004105E0+16], 5
	mov	dword ptr [L_004105E0+20], 6
	mov	dword ptr [L_004105E0+24], 7
	mov	dword ptr [L_004105E0+28], 8

	call	decrypt_key_block

	mov	edi, offset s_t1_dkb
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset L_004105C0
	mov	ecx, 16
	call	dump_label_and_bytes
	ret

; ---- test_sort_by_rol --------------------------------------------------------
test_sort_by_rol:
	; sort_iat_count = 8, buf_proc_mem = 0x12345678 (RNG seed)
	mov	dword ptr [sort_iat_count], 8
	mov	dword ptr [buf_proc_mem], 12345678h

	call	sort_by_rol

	mov	edi, offset s_t1_sbr
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset sort_index_tbl
	mov	ecx, 8 * 4
	call	dump_label_and_bytes
	ret

; ---- test_find_api_table_v1 -------------------------------------------------
test_find_api_table_v1:
	; build fixture in fixture_buf:
	;   [0x000..0x10B] = zero
	;   [0x10C..0x10F] = 0 (required: [esi-4]==0 when esi=0x110)
	;   [0x110]        = 2 (count)
	;   [0x114]        = 0x12345678 (entry 0 field +4)
	;   [0x118]        = 0x12345678 (entry 0 field +8 == +4)
	;   [0x11C]        = 0xDEADBEEF (entry 1 field +4)
	;   [0x120]        = 0xDEADBEEF (entry 1 field +8)
	;   [0x200..0x203] = '.bss' marker
	;   [0x204..0x3FF] = zero
	; output_buf zeroed
	; esi = fixture_buf - 1 (because inc esi happens first)
	; edx = fixture_buf + 0x400
	; ebx = output_buf
	mov	edi, offset fixture_buf
	mov	ecx, 100h			; 1024 bytes / 4 = 256 dwords
	xor	eax, eax
	rep	stosd
	mov	dword ptr [fixture_buf+110h], 2
	mov	dword ptr [fixture_buf+114h], 12345678h
	mov	dword ptr [fixture_buf+118h], 12345678h
	mov	dword ptr [fixture_buf+11Ch], 0DEADBEEFh
	mov	dword ptr [fixture_buf+120h], 0DEADBEEFh
	mov	dword ptr [fixture_buf+200h], 'ssb.'

	mov	edi, offset output_buf
	mov	ecx, 20h
	xor	eax, eax
	rep	stosd

	mov	esi, offset fixture_buf
	dec	esi
	mov	edx, offset fixture_buf
	add	edx, 400h
	mov	ebx, offset output_buf
	call	find_api_table_v1

	mov	edi, offset s_t1_fat1
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset output_buf
	mov	ecx, 12
	call	dump_label_and_bytes
	ret

; ---- test_find_api_table_v2 -------------------------------------------------
test_find_api_table_v2:
	; same as v1 but count = 4 (within v2's 0x10 limit but > v1's 6 limit)
	mov	edi, offset fixture_buf
	mov	ecx, 100h
	xor	eax, eax
	rep	stosd
	mov	dword ptr [fixture_buf+110h], 4
	mov	dword ptr [fixture_buf+114h], 0AAAAAAA1h
	mov	dword ptr [fixture_buf+118h], 0AAAAAAA1h
	mov	dword ptr [fixture_buf+11Ch], 0BBBBBBB2h
	mov	dword ptr [fixture_buf+120h], 0BBBBBBB2h
	mov	dword ptr [fixture_buf+124h], 0CCCCCCC3h
	mov	dword ptr [fixture_buf+128h], 0CCCCCCC3h
	mov	dword ptr [fixture_buf+12Ch], 0DDDDDDD4h
	mov	dword ptr [fixture_buf+130h], 0DDDDDDD4h
	mov	dword ptr [fixture_buf+200h], 'ssb.'

	mov	edi, offset output_buf
	mov	ecx, 20h
	xor	eax, eax
	rep	stosd

	mov	esi, offset fixture_buf
	dec	esi
	mov	edx, offset fixture_buf
	add	edx, 400h
	mov	ebx, offset output_buf
	call	find_api_table_v2

	mov	edi, offset s_t1_fat2
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset output_buf
	mov	ecx, 20
	call	dump_label_and_bytes
	ret

; ---- test_load_and_decrypt --------------------------------------------------
test_load_and_decrypt:
	; MD5 initial state (A=0x67452301, B=0xEFCDAB89, C=0x98BADCFE, D=0x10325476)
	mov	dword ptr [md5_state], 67452301h
	mov	dword ptr [md5_state+4], 0EFCDAB89h
	mov	dword ptr [md5_state+8], 98BADCFEh
	mov	dword ptr [md5_state+12], 10325476h

	; 64-byte message: all zeros
	mov	edi, offset md5_msg
	mov	ecx, 16
	xor	eax, eax
	rep	stosd

	push	offset md5_msg
	push	offset md5_state
	call	load_and_decrypt

	mov	edi, offset s_t1_lad
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset md5_state
	mov	ecx, 16
	call	dump_label_and_bytes

	; Second test: nonzero message bytes (1..64)
	mov	dword ptr [md5_state], 67452301h
	mov	dword ptr [md5_state+4], 0EFCDAB89h
	mov	dword ptr [md5_state+8], 98BADCFEh
	mov	dword ptr [md5_state+12], 10325476h
	mov	edi, offset md5_msg
	mov	ecx, 1
md5_seed:
	mov	[edi], cl
	inc	edi
	inc	ecx
	cmp	ecx, 41h
	jc	md5_seed

	push	offset md5_msg
	push	offset md5_state
	call	load_and_decrypt

	mov	edi, offset s_t2_lad
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset md5_state
	mov	ecx, 16
	call	dump_label_and_bytes
	ret

; ---- test_decrypt_key_table -------------------------------------------------
test_decrypt_key_table:
	; zero all key buffers
	mov	edi, offset buf_xor_key2
	mov	ecx, 800h
	xor	eax, eax
	rep	stosd
	mov	edi, offset buf_xor_key3
	mov	ecx, 800h
	rep	stosd
	mov	edi, offset buf_key_table
	mov	ecx, 200h
	rep	stosd
	mov	edi, offset buf_b39c
	mov	ecx, 200h
	rep	stosd

	; seed buf_key_table with i+1 dwords
	mov	edi, offset buf_key_table
	mov	ecx, 1
dkt_seed1:
	mov	[edi], ecx
	add	edi, 4
	inc	ecx
	cmp	ecx, 80h
	jc	dkt_seed1

	; seed buf_b39c with i*7+1 dwords
	mov	edi, offset buf_b39c
	mov	ecx, 1
dkt_seed2:
	mov	[edi], ecx
	add	edi, 4
	add	ecx, 7
	cmp	ecx, 400h
	jc	dkt_seed2

	; dw_b380..b38c
	mov	dword ptr [dw_b380], 0AAAA1111h
	mov	dword ptr [dw_b384], 0BBBB2222h
	mov	dword ptr [dw_b388], 0CCCC3333h
	mov	dword ptr [dw_b38c], 0DDDD4444h

	call	decrypt_key_table

	; dump first 32 bytes of buf_xor_key2 and buf_xor_key3
	mov	edi, offset s_t1_dkt
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset buf_xor_key2
	mov	ecx, 20h
	call	dump_label_and_bytes

	mov	edi, offset s_t1_dkt_b
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset buf_xor_key3
	mov	ecx, 20h
	call	dump_label_and_bytes
	ret

; ---- test_copy_key_data -----------------------------------------------------
test_copy_key_data:
	; buf_xor_key1 layout: [0]=count(3), [4..7]=skip, then stride-8 pairs:
	;   [8..0Bh]=x0(copied), [0Ch..0Fh]=skip
	;   [10h..13h]=x1(copied), [14h..17h]=skip
	;   [18h..1Bh]=x2(copied), [1Ch..1Fh]=skip
	mov	edi, offset buf_xor_key1
	mov	ecx, 100h
	xor	eax, eax
	rep	stosb
	mov	dword ptr [buf_xor_key1], 3		; count
	mov	dword ptr [buf_xor_key1+8h], 0AAAAAAAAh
	mov	dword ptr [buf_xor_key1+10h], 0BBBBBBBBh
	mov	dword ptr [buf_xor_key1+18h], 0CCCCCCCCh

	mov	edi, offset tbuf
	mov	ecx, 80h
	xor	eax, eax
	rep	stosb
	; fill dest with 0xFF to verify zeroing
	mov	edi, offset tbuf
	mov	ecx, 80h
	mov	al, 0FFh
	rep	stosb

	mov	ebx, offset tbuf
	call	copy_key_data

	mov	edi, offset s_t1_ckd
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tbuf
	mov	ecx, (3 + 10h) * 4
	call	dump_label_and_bytes
	ret

; ---- test_check_bit_table ---------------------------------------------------
test_check_bit_table:
	; setup: section_map[0]=0, buf_import_rvas[0]=0x10, sd_data_rva=0x20,
	;        lpFileData = &cbt_image_base. Effective bitmap at offset 0x30.
	; Place bitmap bytes at cbt_image_base+0x30: byte 0 = 0b10100101 = 0xA5
	;                                            byte 1 = 0xFF
	mov	dword ptr [section_map], 0
	mov	dword ptr [buf_import_rvas], 10h
	mov	dword ptr [sd_data_rva], 20h
	mov	dword ptr [lpFileData], offset cbt_image_base
	mov	dword ptr [section_idx], 0

	mov	edi, offset cbt_image_base
	mov	ecx, 80h
	xor	eax, eax
	rep	stosb
	mov	byte ptr [cbt_image_base+30h], 0A5h	; bits 0,2,5,7 set
	mov	byte ptr [cbt_image_base+31h], 0FFh	; all bits set

	; Test bits 0..15 -> each result = 0 (clear) or 1 (set)
	xor	ebx, ebx			; result counter
	xor	ecx, ecx			; bit index
cbt_loop:
	mov	eax, ecx
	pusha
	mov	eax, ecx
	call	check_bit_table
	jz	cbt_clear
	mov	byte ptr [cbt_results+ecx], 1
	jmp	cbt_step
cbt_clear:
	mov	byte ptr [cbt_results+ecx], 0
cbt_step:
	popa
	inc	ecx
	cmp	ecx, 10h
	jc	cbt_loop

	mov	edi, offset s_t1_cbt
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset cbt_results
	mov	ecx, 10h
	call	dump_label_and_bytes
	ret

; ---- test_xor_decrypt_chain --------------------------------------------------
test_xor_decrypt_chain:
	; struct: 0x21 dwords. struct[0] = key, rest = ciphertext.
	; Set up: key = 0xDEADBEEF, ciphertext[i] = i (i = 1..0x20)
	mov	edi, offset tbuf
	mov	dword ptr [edi], 0DEADBEEFh
	mov	ecx, 1
	mov	edx, 4
xdc_setup:
	mov	[edi+edx], ecx
	add	edx, 4
	inc	ecx
	cmp	ecx, 21h
	jnz	xdc_setup

	push	offset tbuf
	call	xor_decrypt_chain
	add	esp, 4

	mov	edi, offset s_t1_xdc
	call	print_str
	mov	ebx, offset s_lbl_out
	mov	edi, offset tbuf
	mov	ecx, 21h * 4
	call	dump_label_and_bytes
	ret

; =============================================================================
; main
; =============================================================================
test_main:
	push	dword ptr STD_OUTPUT_HANDLE
	call	GetStdHandle
	mov	[hStdout], eax

	call	test_memset_fill
	call	test_xor_crypt_str_v2
	call	test_xor_decrypt_str
	call	test_tea_decrypt
	call	test_xor_crypt_v1
	call	test_xor_crypt_v2
	call	test_xor_crypt_v3
	call	test_xor_crypt_v4
	call	test_read_be_dwords
	call	test_xor_decrypt_struct
	call	test_rva_to_fileofs
	call	test_decrypt_key_block
	call	test_sort_by_rol
	call	test_decrypt_key_table
	call	test_copy_key_data
	call	test_find_api_table_v1
	call	test_find_api_table_v2
	call	test_load_and_decrypt
	call	test_check_bit_table
	call	test_xor_decrypt_chain

	push	dword ptr 0h
	call	ExitProcess

CODE ENDS

DATA SEGMENT PARA PUBLIC USE32 "DATA"

hStdout		dd 0
bytes_written	dd 0

tbuf		db 256 dup(0)
tbuf2		db 256 dup(0)
hex_buf		db 1024 dup(0)
tea_block	db 8 dup(0)
tea_key		db 16 dup(0)

; Globals referenced by copied routines (xor_decrypt_struct, rva_to_fileofs,
; decrypt_key_block, sort_by_rol). Names match src/data/variables.asm + openfilename_data.asm.
api_struct	db 200h dup(0)
section_tbl	db 80h dup(0)
pSectionHdrs	dd 0
lpFileData	dd 0
image_base	dd 0
api_entry_va	dd 0
r2f_result	dd 0
L_004105C0	db 20h dup(0)
L_004105E0	db 20h dup(0)
sort_iat_count	dd 0
sort_shift_bits	dd 0
buf_proc_mem	dd 0
sort_index_tbl	db 100h dup(0)

; check_bit_table globals
section_map	dd 0
buf_import_rvas	dd 0
sd_data_rva	dd 0
section_idx	dd 0
cbt_image_base	db 80h dup(0)
cbt_results	db 10h dup(0)

; copy_key_data global
buf_xor_key1	db 100h dup(0)

; decrypt_key_table globals
buf_xor_key2	db 2000h dup(0)		; 8 KB
buf_xor_key3	db 2000h dup(0)		; 8 KB
buf_key_table	db 800h dup(0)		; 2 KB lodsd source
buf_b39c	db 800h dup(0)		; 2 KB second lodsd source
dw_b380		dd 0
dw_b384		dd 0
dw_b388		dd 0
dw_b38c		dd 0

; find_api_table fixture buffers
fixture_buf	db 400h dup(0)
output_buf	db 80h dup(0)

; load_and_decrypt fixtures
md5_state	db 10h dup(0)
md5_msg		db 40h dup(0)

; TEA constants (mirror src/data/patches_data.asm L_0040F56B + L_0040F56F)
tea_delta	dd 9E3779B9h
tea_rounds	dd 20h

s_t1_memset	db 'memset_fill_t1 dst=zeros len=8 val=0xAB', 0Ah, 0
s_t2_memset	db 'memset_fill_t2 dst=zeros len=13 val=0x55', 0Ah, 0
s_t1_xcsv2	db 'xor_crypt_str_v2_t1 in=zeros len=7', 0Ah, 0
s_t1_xds	db 'xor_decrypt_str_t1 in=zeros len=7', 0Ah, 0
s_t1_tea	db 'tea_decrypt_t1 block=12345678_9ABCDEF0 key=zeros', 0Ah, 0
s_t2_tea	db 'tea_decrypt_t2 block=AAAAAAAA_55555555 key={1,2,3,4}', 0Ah, 0
s_t1_xcv1	db 'xor_crypt_v1_t1 buf=zeros[16] tea_key=zeros', 0Ah, 0
s_t1_xcv2	db 'xor_crypt_v2_t1 buf=zeros[16] tea_key=zeros', 0Ah, 0
s_t1_xcv3	db 'xor_crypt_v3_t1 buf=zeros[16] tea_key=zeros', 0Ah, 0
s_t2_xcv3	db 'xor_crypt_v3_t2 buf=zeros[5] (str fallback)', 0Ah, 0
s_t1_xcv4	db 'xor_crypt_v4_t1 buf=zeros[16] tea_key=zeros', 0Ah, 0
s_t2_xcv4	db 'xor_crypt_v4_t2 buf=zeros[5] (str fallback)', 0Ah, 0
s_t1_rbd	db 'read_be_dwords_t1 src=DEADBEEF_CAFEBABE_11223344_55667788 len=16', 0Ah, 0
s_t1_xds_struct	db 'xor_decrypt_struct_t1 [0]=CAFEBABE [1..]=1..0x1A', 0Ah, 0
s_t1_r2f	db 'rva_to_fileofs_t1 va=0x401234 (sec0 RVA 0x1234)', 0Ah, 0
s_t2_r2f	db 'rva_to_fileofs_t2 va=0x403500 (sec1 RVA 0x3500)', 0Ah, 0
s_t1_dkb	db 'decrypt_key_block_t1 tgt=AABBCCDD... src=1..8', 0Ah, 0
s_t1_sbr	db 'sort_by_rol_t1 count=8 seed=0x12345678', 0Ah, 0
s_t1_cbt	db 'check_bit_table_t1 bitmap[0]=0xA5 bitmap[1]=0xFF bits=0..15', 0Ah, 0
s_t1_ckd	db 'copy_key_data_t1 count=3 src=AAAA_BBBB_CCCC stride=8', 0Ah, 0
s_t1_dkt	db 'decrypt_key_table_t1 buf_xor_key2[0..0x1F]', 0Ah, 0
s_t1_dkt_b	db 'decrypt_key_table_t1 buf_xor_key3[0..0x1F]', 0Ah, 0
s_t1_fat1	db 'find_api_table_v1_t1 count=2 entries={0x12345678, 0xDEADBEEF}', 0Ah, 0
s_t1_fat2	db 'find_api_table_v2_t1 count=4 entries={A1...D4 repeating}', 0Ah, 0
s_t1_lad	db 'load_and_decrypt_t1 state=MD5_IV msg=zeros[64]', 0Ah, 0
s_t2_lad	db 'load_and_decrypt_t2 state=MD5_IV msg=1..64', 0Ah, 0
s_t1_xdc	db 'xor_decrypt_chain_t1 key=DEADBEEF ct=1..0x20', 0Ah, 0
s_lbl_out	db 'out: ', 0

DATA ENDS

END test_main
