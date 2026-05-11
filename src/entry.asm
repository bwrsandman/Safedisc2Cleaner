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
	pusha
	mov	eax, offset sz_status_gathering_info
	call	set_status_text
	popa
	ret
