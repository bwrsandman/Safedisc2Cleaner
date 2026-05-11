fmt_version LABEL DWORD
	db	'v%.1u.%.2u.%.3u', 00h
fmt_progress LABEL DWORD
	db	' - %.2u of %.2u', 00h
sz_MainDlg LABEL DWORD
	db	'MainDlg', 00h
sz_ParamDlg LABEL DWORD
	db	'ParamDlg', 00h, 0D6h, 0F9h, 40h, 00h
n_tick_divisor LABEL DWORD
	db	03h, 00h, 00h, 00h
; MD5 initial state (A=0x67452301, B=0xEFCDAB89, C=0x98BADCFE, D=0x10325476)
; followed by padded message block for fix_opcodes call hash matching
md5_init_state1 LABEL DWORD
	db	01h, 23h, 45h, 67h, 89h, 0ABh, 0CDh, 0EFh, 0FEh, 0DCh, 0BAh, 98h, 76h, 54h, 32h, 10h
	db	00h, 02h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 80h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	20h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
md5_init_state2 LABEL DWORD
	db	01h, 23h, 45h, 67h, 89h, 0ABh, 0CDh, 0EFh, 0FEh, 0DCh, 0BAh, 98h, 76h, 54h, 32h, 10h
	db	00h, 02h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 80h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	60h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
sz_Woohoo LABEL DWORD
	db	'Woohoo', 00h
sz_done_exe LABEL DWORD
	db	'SD2Cleaned.exe created. Please test it !', 00h
sz_done_dll LABEL DWORD
	db	'SD2Cleaned.dll created. Please rename it & test it !', 0Ah, 0Ah
	db	'If you want to unwrap another file, please restart the program.', 00h
sz_done_nocd LABEL DWORD
	db	'*_NoCD_Loader.exe created. Please test it!', 00h
sz_kernel32 LABEL DWORD
	db	'kernel32.dll', 00h
sz_ExitProcess LABEL DWORD
	db	'ExitProcess', 00h
sz_spaces LABEL DWORD
	db	'            '
sz_nocd_suffix LABEL DWORD
	db	'_NoCD_Loader.exe', 00h
sz_out_exe LABEL DWORD
	db	'SD2cleaned.exe', 00h
sz_out_dll LABEL DWORD
	db	'SD2cleaned.dll', 00h
sz_About LABEL DWORD
	db	'About', 00h
sz_about_text LABEL DWORD
	db	'Safedisc 2 Cleaner (c) r!sc, waste_me & bOOls eYe, 9 feb - 16 oct 2002', 0Ah, 0Ah
	db	'Most code by r!sc, SD v2.51.2x key stuff by waste_me & CirKutz', 0Ah
	db	'Has also some code by dec0de12 (from his Safedisc Analyser)', 0Ah
	db	'So BIG thanks to these guys !', 0Ah, 0Ah
	db	'GUI, support for some versions, additional code & improvements by bOOls eYe', 0Ah, 0Ah
	db	'Please note:', 0Ah
	db	'This tool is intented to make PERSONAL BACKUPS ONLY !', 0Ah
	db	'Read the Legal Notice in the readme file before using this program.', 0Ah
	db	'I am NOT responsible for any damage this tool may cause.', 0Ah
	db	'Use it at your own risk.', 0Ah, 0Ah
	db	'Read Safedisc2Cleaner.html for use & troubleshooting.', 00h
sz_status_idle LABEL DWORD
	db	'Press Unwrap to open protected file.', 00h
sz_reading_file LABEL DWORD
	db	'Reading file...', 00h
sz_scanning_ver LABEL DWORD
	db	'Scanning for version...', 00h
sz_status_creating_process LABEL DWORD
	db	'Creating process...', 00h
sz_status_gathering_info LABEL DWORD
	db	'Gathering information...', 00h
sz_creating_keys LABEL DWORD
	db	'Creating keys...', 00h
sz_decrypting LABEL DWORD
	db	'Decrypting code & data...', 00h
sz_reading_sections LABEL DWORD
	db	'Reading sections (Your system may freeze for a while)', 00h
sz_gather_rebuild LABEL DWORD
	db	'Gathering information to rebuild...', 00h
sz_decrypting_api LABEL DWORD
	db	'Decrypting API stuff'
buf_api_status LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
sz_preparing LABEL DWORD
	db	'Preparing to rebuild...', 00h
sz_dec_imports LABEL DWORD
	db	'Decrypting imports...', 00h
sz_demangling LABEL DWORD
	db	'Demangling API...', 00h
sz_fixing_opcodes LABEL DWORD
	db	'Fixing calls & opcodes...', 00h
sz_fixing_calls LABEL DWORD
	db	'Fixing calls...', 00h
sz_fixing_jumptbl LABEL DWORD
	db	'Fixing references to stxt774 jump table...', 00h
sz_removing_data LABEL DWORD
	db	'Removing obsolete data...', 00h
	db	'Writing file...', 00h
sz_done LABEL DWORD
	db	'Done!', 00h
sz_loading LABEL DWORD
	db	'Loading & decrypting...', 00h
sz_waiting LABEL DWORD
	db	'Waiting for user intervention to finish...', 00h
sz_creating_loader LABEL DWORD
	db	'Creating Loader...', 00h
sz_app_title LABEL DWORD
	db	'Safedisc 2 Cleaner', 00h
sz_infected_with LABEL DWORD
	db	'This file is infected with Safe'
buf_disc_cast LABEL DWORD
	db	'disc '
msg_clean_prompt LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 0Ah, 0Ah
	db	'Press OK to clean the file :-)', 00h
sz_safedisc_prefix LABEL DWORD
	db	'Safedisc '
msg_detected LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, ' detected.', 0Ah, 0Ah
	db	'Please use unSafedisc by r!sc', 0Ah
	db	'or Safedisc Annihilator by ArthaXerXes', 0Ah
	db	'to remove the protection.', 00h
sz_already_cleaned LABEL DWORD
	db	'Although the Safedisc tag has been found,', 0Ah
	db	'the entry point doesn''t refer to Safedisc code.', 0Ah
	db	'Probably this file has already been cleaned.', 00h
sz_not_sd2 LABEL DWORD
	db	'This file is not protected with Safedisc 2.', 00h
sz_dll_protected LABEL DWORD
	db	'DLL files protected with Safedisc '
msg_dll_unsupported LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, ' are not supported yet.', 0Ah
	db	'Please report this.', 00h
sz_safecast_prefix LABEL DWORD
	db	'Safecast '
msg_safecast_unsupported LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	' DLL''s are not supported yet!', 00h
sz_safe_prefix LABEL DWORD
	db	'Safe'
buf_disc_cast2 LABEL DWORD
	db	'disc '
msg_unknown_rev LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, ' detected.', 0Ah
	db	'This is an unknown revision number.', 0Ah
	db	'Please report this.', 0Ah, 0Ah
	db	'I will try to clean this file,', 0Ah
	db	'but it may end in unpredictable results...', 00h
sz_safedisc_prefix2 LABEL DWORD
	db	'Safedisc '
msg_ver_unsupported LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, ' detected.', 0Ah
	db	'This version is not supported yet!', 0Ah
	db	'Please report this.', 00h
sz_safedisc_prefix3 LABEL DWORD
	db	'Safedisc '
msg_files_unsupported LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h
	db	' protected files are not supported yet!', 00h
sz_bad_extension LABEL DWORD
	db	'Filename doesn''t end with EXE or DLL.', 0Ah
	db	'Please rename the file and try again.', 00h
sz_infected_nocd LABEL DWORD
	db	'This file is infected with Safedisc '
msg_nocd_prompt LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 0Ah, 0Ah
	db	'Please remove/unmount any CD-ROM from your drives.', 0Ah
	db	'Then press OK to attempt to create a No-CD Loader.', 00h
sz_infected_unwrap LABEL DWORD
	db	'This file is infected with Safedisc '
msg_unwrap_prompt LABEL DWORD
	db	00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 00h, 0Ah, 0Ah
	db	'Please remove/unmount any CD-ROM from your drives.', 0Ah
	db	'Then press OK to try to unwrap the file.', 00h
sz_err_open LABEL DWORD
	db	'Can''t open file!', 00h
sz_err_not_pe LABEL DWORD
	db	'This is not a valid PE file.', 00h
sz_err_no_mem LABEL DWORD
	db	'Cannot allocate memory!', 00h
sz_err_read LABEL DWORD
	db	'Cannot read from encrypted file.', 00h
sz_err_no_ep LABEL DWORD
	db	'Problem finding original entrypoint.', 00h
sz_err_no_api LABEL DWORD
	db	'Error locating missing API pointers.', 00h
sz_err_loadlib LABEL DWORD
	db	'LoadLibrary failed!', 00h
sz_err_dec_api LABEL DWORD
	db	'Unable to decrypt API stuff!', 00h
sz_err_jumptbl LABEL DWORD
	db	'stxt774 jump table error.', 0Ah
	db	'Please report this.', 00h
sz_warn_jumptbl LABEL DWORD
	db	'Warning: error in stxt774 jump table.', 00h
sz_err_main_dll LABEL DWORD
	db	'Unable to get main DLL''s image base.'
buf_main_dll_nl LABEL DWORD
	db	00h, 'Please get all required DLL''s and try again.', 00h
sz_err_2nd_dll LABEL DWORD
	db	'Unable to get 2nd DLL''s image base.', 00h
sz_err_ctx_loop LABEL DWORD
	db	'Main Context Loop error.'
buf_ctx_loop_nl LABEL DWORD
	db	00h, 'Please get all required DLL''s and try again.', 00h
sz_err_tea_key LABEL DWORD
	db	'Unable to get TEA key.', 00h
sz_err_init_keys LABEL DWORD
	db	'Unable to get initial keys!', 00h
sz_err_heap_create LABEL DWORD
	db	'Cannot create heap!', 00h
sz_err_heap_alloc LABEL DWORD
	db	'Cannot allocate heap!', 00h
sz_err_dec_piece LABEL DWORD
	db	'Unable to decrypt this piece of API stuff.', 0Ah, 0Ah
	db	'Decrypting & rebuilding will continue,', 0Ah
	db	'but there might be some malfunctions in the unwrapped file.', 00h
sz_err_not_done LABEL DWORD
	db	'Process not finished successfully.', 0Ah, 0Ah
	db	'License must be still valid', 0Ah
	db	'or you must have a valid response code', 0Ah
	db	'in order to create a cleaned file.', 00h
sz_dialog_strings LABEL DWORD
	db	'Unable to create a Loader for this file!', 00h
	db	'Safedisc 2 protected exe/dll', 00h
	db	'*.exe;*.dll', 00h
	db	'EXE files (*.exe)', 00h
	db	'*.exe', 00h
	db	'DLL files (*.dll)', 00h
	db	'*.dll', 00h, 00h
	db	'Safedisc 2 Cleaner (c) r!sc, waste_me & bOOls eYe', 00h
