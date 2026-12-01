; ==========================================================================
;  shellcode_marker.asm - position-independent x64 marker shellcode.
;
;  Writes C:\Users\Public\polyengine_sc.txt with "POLYENGINE_SC_OK\r\n" and
;  returns to the caller. No imports, no CRT, no absolute addresses.
;
;  The payload is extracted as the raw .text section (dumpbin /rawdata:1),
;  so every byte it may touch - path, API names, content - must live in
;  .text and be addressed RIP-relative. Nothing in .rdata/.data survives
;  the extraction, which is also why the API names are looked up by hash
;  instead of through an import table.
; ==========================================================================

        .code

        PUBLIC sc_entry
        ; Second entry symbol at the same offset so the object also links as a
        ; plain EXE (link.exe resolves mainCRTStartup by name); the extraction
        ; only cares about .text offset 0, not about which name is used.
        PUBLIC mainCRTStartup
mainCRTStartup LABEL PROC

sc_entry PROC
        ; Save the nonvolatile registers this payload uses. The loader calls
        ; us as a plain void(void) function, so all of them must be restored.
        push    rbx
        push    rbp
        push    rsi
        push    rdi
        push    r12
        push    r13
        push    r14
        push    r15
        sub     rsp, 88h            ; shadow space + 5th/6th/7th arg slots + locals

        ; --- kernel32.dll via PEB->Ldr->InMemoryOrderModuleList -------------
        ; Walking the module list instead of trusting a fixed index keeps
        ; this working in any host process regardless of load order.
        mov     rax, gs:[60h]       ; TEB->ProcessEnvironmentBlock
        mov     rax, [rax+18h]      ; PEB->Ldr (PEB_LDR_DATA*)
        mov     rsi, [rax+20h]      ; InMemoryOrderModuleList.Flink
        mov     rbp, rsi            ; list head == loop terminator

module_loop:
        ; Flink points at LDR_DATA_TABLE_ENTRY+10h (InMemoryOrderLinks), so
        ; every field below is the documented offset minus 10h.
        mov     rbx, [rsi+20h]      ; LDR_DATA_TABLE_ENTRY.DllBase      (entry+30h)
        test    rbx, rbx
        jz      module_next
        movzx   ecx, word ptr [rsi+48h]     ; BaseDllName.Length in bytes (entry+58h)
        shr     ecx, 1                      ; -> characters
        mov     rdx, [rsi+50h]              ; BaseDllName.Buffer  (entry+60h)

        ; djb2 over the UTF-16 base name, ASCII folded to lowercase because
        ; BaseDllName casing is whatever the loader felt like ("KERNEL32.DLL").
        mov     edi, 5381
hash_mod:
        test    ecx, ecx
        jz      hash_mod_done
        movzx   eax, word ptr [rdx]
        cmp     eax, 'A'
        jb      @F
        cmp     eax, 'Z'
        ja      @F
        add     eax, 20h
@@:
        imul    edi, edi, 33
        add     edi, eax
        add     rdx, 2
        dec     ecx
        jmp     hash_mod
hash_mod_done:
        cmp     edi, 07040EE75h     ; djb2("kernel32.dll")
        je      have_kernel32
module_next:
        mov     rsi, [rsi]          ; next LIST_ENTRY (InMemoryOrderLinks.Flink)
        cmp     rsi, rbp
        jne     module_loop
        jmp     sc_done             ; kernel32 somehow absent - bail out quietly

        ; --- IMAGE_EXPORT_DIRECTORY of kernel32 -----------------------------
have_kernel32:
        mov     r12, rbx
        mov     eax, [r12+3Ch]              ; e_lfanew
        mov     eax, [r12+rax+88h]          ; DataDirectory[EXPORT].VirtualAddress
                                            ; = e_lfanew+18h (OptionalHeader) + 70h
        test    eax, eax
        jz      sc_done
        lea     rdi, [r12+rax]              ; IMAGE_EXPORT_DIRECTORY

        mov     ecx, [rdi+18h]              ; NumberOfNames
        test    ecx, ecx
        jz      sc_done
        mov     eax, [rdi+20h]              ; AddressOfNames: DWORD array of name RVAs
        lea     rbx, [r12+rax]
        mov     eax, [rdi+24h]              ; AddressOfNameOrdinals: WORD array, parallel to names
        lea     r13, [r12+rax]
        mov     eax, [rdi+1Ch]              ; AddressOfFunctions: DWORD array of RVA, indexed by ordinal
        lea     r14, [r12+rax]

gpa_loop:
        mov     edx, [rbx]                  ; RVA of the Nth exported name
        add     rdx, r12
        mov     edi, 5381
hash_api:
        movzx   eax, byte ptr [rdx]
        test    eax, eax
        jz      hash_api_done
        cmp     eax, 'A'
        jb      @F
        cmp     eax, 'Z'
        ja      @F
        add     eax, 20h
@@:
        imul    edi, edi, 33
        add     edi, eax
        inc     rdx
        jmp     hash_api
hash_api_done:
        cmp     edi, 082172F7Fh             ; djb2("GetProcAddress")
        je      found_gpa
        add     rbx, 4                      ; AddressOfNames is a DWORD (RVA) array
        add     r13, 2                      ; AddressOfNameOrdinals is a WORD array
        dec     ecx
        jnz     gpa_loop
        jmp     sc_done

found_gpa:
        movzx   eax, word ptr [r13]         ; ordinal for this name
        mov     eax, [r14+rax*4]            ; AddressOfFunctions[ordinal] = RVA
        lea     r15, [r12+rax]              ; GetProcAddress

        ; --- resolve the three APIs used below ------------------------------
        mov     rcx, r12
        lea     rdx, str_createfile
        call    r15
        test    rax, rax
        jz      sc_done
        mov     rsi, rax                    ; CreateFileA

        mov     rcx, r12
        lea     rdx, str_writefile
        call    r15
        test    rax, rax
        jz      sc_done
        mov     rdi, rax                    ; WriteFile

        mov     rcx, r12
        lea     rdx, str_closehandle
        call    r15
        test    rax, rax
        jz      sc_done
        mov     rbx, rax                    ; CloseHandle

        ; --- CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, ...) --
        lea     rcx, str_path
        mov     edx, 40000000h              ; GENERIC_WRITE
        xor     r8d, r8d                    ; no sharing
        xor     r9d, r9d                    ; default security
        mov     qword ptr [rsp+20h], 2      ; CREATE_ALWAYS (truncate or create)
        mov     qword ptr [rsp+28h], 80h    ; FILE_ATTRIBUTE_NORMAL
        mov     qword ptr [rsp+30h], 0      ; no template file
        call    rsi

        cmp     rax, -1                     ; INVALID_HANDLE_VALUE
        je      sc_done
        test    rax, rax                    ; defensive: never deref a null handle
        jz      sc_done
        mov     r14, rax                    ; hFile

        ; --- WriteFile(hFile, "POLYENGINE_SC_OK\r\n", 18, &written, NULL) ---
        mov     rcx, r14
        lea     rdx, str_content
        mov     r8d, sc_content_len
        lea     r9, [rsp+38h]               ; &bytesWritten
        xor     eax, eax
        mov     [rsp+20h], rax              ; lpOverlapped = NULL
        call    rdi

        ; --- CloseHandle(hFile) ---------------------------------------------
        mov     rcx, r14
        call    rbx

sc_done:
        add     rsp, 88h
        pop     r15
        pop     r14
        pop     r13
        pop     r12
        pop     rdi
        pop     rsi
        pop     rbp
        pop     rbx
        ret
sc_entry ENDP

; --------------------------------------------------------------------------
;  Data block. Kept inside .text on purpose: the extractor copies section 1
;  (.text) byte for byte, so anything placed in .rdata/.data would be lost.
;  MASM x64 spells RIP-relative as plain `lea reg, symbol` (the RIP token
;  itself is not accepted), which is what every reference below compiles to.
; --------------------------------------------------------------------------
        ALIGN 8
str_path        db 'C:\Users\Public\polyengine_sc.txt', 0
str_createfile  db 'CreateFileA', 0
str_writefile   db 'WriteFile', 0
str_closehandle db 'CloseHandle', 0
str_content     db 'POLYENGINE_SC_OK', 0Dh, 0Ah
sc_content_len  equ $ - str_content

        END
