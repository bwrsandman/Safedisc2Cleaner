; Launch target exe suspended so injector can patch it before it runs.
spawn_target:
	pusha
	mov	eax, offset sz_status_creating_process
	call	set_status_text
	popa
	push	offset process_info	; lpProcessInformation
	push	offset startup_info	; lpStartupInfo
	push	dword ptr 0h		; lpCurrentDirectory
	push	dword ptr 0h		; lpEnvironment
	push	dword ptr 4h		; dwCreationFlags -- CREATE_SUSPENDED
	push	dword ptr 0h		; bInheritHandles
	push	dword ptr 0h		; lpThreadAttributes
	push	dword ptr 0h		; lpProcessAttributes
	push	dword ptr 0h		; lpCommandLine
	push	offset sz_target_path	; lpApplicationName
	call	CreateProcessA
	test	eax, eax
	jnz	spawn_target_ok
	pusha
	mov	eax, offset sz_log_spawn_fail
	call	log_msg
	call	GetLastError
	mov	ebx, eax
	mov	eax, offset sz_log_get_last_error
	call	log_hex
	popa
	jmp	spawn_target_done
spawn_target_ok:
	pusha
	mov	eax, offset sz_log_process_info
	mov	ebx, [process_info]
	call	log_hex
	mov	eax, offset sz_log_h_thread
	mov	ebx, [L_004105B4]
	call	log_hex
	mov	eax, offset sz_log_dw_process_id
	mov	ebx, dword ptr [process_info+8h]
	call	log_hex
	popa
spawn_target_done:
	pusha
	mov	eax, offset sz_status_gathering_info
	call	set_status_text
	popa
	ret
