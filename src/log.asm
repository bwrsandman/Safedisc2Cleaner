; ---- log.asm ---------------------------------------------------------------
; File logger for debugging.  Writes to safedisc2cleaner.log via WriteFile.
; Matches checkpoints emitted by the Rust port's `log` module so output can be
; diffed directly between the two implementations.
;
; Usage:
;   pusha
;   mov   eax, offset sz_some_message
;   call  log_msg
;   popa
;
;   pusha
;   mov   eax, offset sz_some_name
;   mov   ebx, [some_value]
;   call  log_hex
;   popa
;
;   pusha
;   mov   eax, offset sz_some_name
;   mov   ebx, offset buf_addr
;   mov   ecx, len
;   call  log_bytes
;   popa
;
; Call log_open once at process start (from WinMain).

; ---- log_open --------------------------------------------------------------
log_open:
	pusha
	push	dword ptr 0h			; hTemplateFile
	push	dword ptr 80000080h		; FILE_ATTRIBUTE_NORMAL | FILE_FLAG_WRITE_THROUGH
	push	dword ptr 2h			; CREATE_ALWAYS
	push	dword ptr 0h			; lpSecurityAttributes
	push	dword ptr 1h			; FILE_SHARE_READ
	push	dword ptr 40000000h		; GENERIC_WRITE
	push	offset sz_log_filename
	call	CreateFileA
	mov	[hLogFile], eax
	popa
	ret

; ---- log_msg(eax = ptr) ----------------------------------------------------
log_msg:
	cmp	dword ptr [hLogFile], 0h
	jz	log_msg_skip
	push	eax				; %s
	call	GetTickCount
	push	eax				; %u
	push	offset fmt_log_msg
	push	offset log_buf
	call	_wsprintfA
	add	esp, 4*4
	push	dword ptr 0h
	push	offset log_bytes_written
	push	eax
	push	offset log_buf
	push	dword ptr [hLogFile]
	call	WriteFile
log_msg_skip:
	ret

; ---- log_hex(eax = name_ptr, ebx = value) ----------------------------------
log_hex:
	cmp	dword ptr [hLogFile], 0h
	jz	log_hex_skip
	push	ebx				; %08X
	push	eax				; %s
	push	offset fmt_log_hex
	push	offset log_buf
	call	_wsprintfA
	add	esp, 4*4
	push	dword ptr 0h
	push	offset log_bytes_written
	push	eax
	push	offset log_buf
	push	dword ptr [hLogFile]
	call	WriteFile
log_hex_skip:
	ret

; ---- log_str(eax = fmt_ptr_with_%s, ebx = string_arg_ptr) ------------------
; Two-stage format: first apply user fmt with %s into log_buf2, then wrap with
; timestamp prefix into log_buf and WriteFile.
log_str:
	cmp	dword ptr [hLogFile], 0h
	jz	log_str_skip
	push	ebx
	push	eax
	push	offset log_buf2
	call	_wsprintfA
	add	esp, 3*4
	push	offset log_buf2
	call	GetTickCount
	push	eax
	push	offset fmt_log_msg
	push	offset log_buf
	call	_wsprintfA
	add	esp, 4*4
	push	dword ptr 0h
	push	offset log_bytes_written
	push	eax
	push	offset log_buf
	push	dword ptr [hLogFile]
	call	WriteFile
log_str_skip:
	ret

; ---- log_bytes(eax = name_ptr, ebx = buf_ptr, ecx = len) -------------------
log_bytes:
	cmp	dword ptr [hLogFile], 0h
	jz	log_bytes_skip
	push	ecx				; save len
	push	ebx				; save buf
	push	eax				; %s
	push	offset fmt_log_bytes_hdr
	push	offset log_buf
	call	_wsprintfA
	add	esp, 3*4
	mov	edi, offset log_buf
	add	edi, eax			; tail pointer
	pop	ebx				; restore buf
	pop	ecx				; restore len
log_bytes_lp:
	test	ecx, ecx
	jz	log_bytes_done
	xor	eax, eax
	mov	al, byte ptr [ebx]
	push	ecx
	push	ebx
	push	edi
	push	eax
	push	offset fmt_log_bytes_one
	push	edi
	call	_wsprintfA
	add	esp, 3*4
	pop	edi
	pop	ebx
	pop	ecx
	add	edi, 3				; ' XX' = 3 chars
	inc	ebx
	dec	ecx
	jmp	log_bytes_lp
log_bytes_done:
	mov	byte ptr [edi], 0Dh
	mov	byte ptr [edi+1h], 0Ah
	add	edi, 2h
	mov	eax, edi
	sub	eax, offset log_buf
	push	dword ptr 0h
	push	offset log_bytes_written
	push	eax
	push	offset log_buf
	push	dword ptr [hLogFile]
	call	WriteFile
log_bytes_skip:
	ret
