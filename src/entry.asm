L_start:
	pusha
	mov	eax, offset L_0040FA23
	call	L_0040A108
	popa
	push	offset L_004105B0
	push	offset L_00410568
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 4h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 0h
	push	dword ptr 0h
	push	offset L_00419940
	call	CreateProcessA
	pusha
	mov	eax, offset L_0040FA37
	call	L_0040A108
	popa
	ret
