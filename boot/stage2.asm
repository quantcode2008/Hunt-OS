; Hunt OS - Stage 2 Bootloader & ELF64 Loader (Commit 4 & 5)
; Loaded by Stage 1 at 0x0000:0x7E00 in Real Mode (16-bit)
;
; References:
;   - ACPI Specification §15: INT 15h AX=E820h Memory Map
;   - Tool Interface Standard (TIS) Executable and Linking Format (ELF) Specification 1.2
;   - System V Application Binary Interface AMD64 Architecture Processor Supplement
;   - Intel SDM Vol 3A §4.5: 4-Level Paging
;   - Intel SDM Vol 3A §9.8.5: Initializing IA-32e Mode
;   - QEMU isa-debug-exit device (I/O port 0xF4)

bits 16
org 0x7E00

stage2_entry:
    cmp ax, 0x4855              ; 'HU' magic from Stage 1
    jne .invalid_magic

    mov [boot_drive], dl

    mov si, msg_s2_entry
    call print_serial

    ; 1. Load Kernel ELF from Disk into RAM at 0x10000 (phys 64KB)
    call load_kernel_from_disk
    jc .kernel_load_error

    mov si, msg_kernel_loaded
    call print_serial

    ; 2. Query E820 Memory Map (ACPI Spec §15)
    call detect_memory_e820
    jc .e820_error

    mov si, msg_e820_ok
    call print_serial
    mov al, [e820_count]
    call print_hex_byte
    mov si, msg_newline
    call print_serial

    ; 3. Load GDT (Audit H4: explicit align 4 before gdt_ptr)
    lgdt [gdt64_ptr]
    mov si, msg_gdt_ok
    call print_serial

    ; 4. Transition to 32-bit Protected Mode
    mov si, msg_pmode_enter
    call print_serial

    cli
    mov eax, cr0
    or eax, 1                   ; CR0.PE = 1 (Protected Mode Enable)
    mov cr0, eax

    ; Far jump to 32-bit code segment (0x18)
    jmp 0x18:protected_mode_entry

.invalid_magic:
    mov si, err_s2_magic
    call print_serial
.hang:
    cli
    hlt
    jmp .hang

.kernel_load_error:
    mov si, err_kernel_load
    call print_serial
    jmp .hang

.e820_error:
    mov si, err_e820
    call print_serial
    jmp .hang

; ----------------------------------------------------------------------------
; Enable Unreal Mode (4 GB flat DS/ES limits in 16-bit Real Mode)
; ----------------------------------------------------------------------------
enable_unreal_mode:
    cli
    push ds
    push es
    lgdt [gdt64_ptr]
    mov eax, cr0
    or eax, 1
    mov cr0, eax
    jmp $+2
    mov bx, 0x20                ; 4 GB flat 32-bit data descriptor
    mov ds, bx
    mov es, bx
    and al, 0xFE                ; CR0.PE = 0
    mov cr0, eax
    pop es                      ; Restore ES=0 while retaining 4 GB hidden limit
    pop ds                      ; Restore DS=0 while retaining 4 GB hidden limit
    sti
    ret

; ----------------------------------------------------------------------------
; Load Kernel ELF (1920 sectors = 960 KB) from disk starting at LBA 33
; Supports INT 13h Extensions (AH=42h) and falls back cleanly to CHS (AH=08h/02h)
; for El Torito Hard Disk Emulation ISOs and legacy BIOS/CSM hardware.
; ----------------------------------------------------------------------------
copy_chunk_unreal:
    push bp
    mov bp, sp
    call enable_unreal_mode
    movzx ecx, word [bp + 4]    ; sector count argument
    shl ecx, 7                  ; * 128 dwords (= * 512 bytes)
    push esi
    push edi
    xor ax, ax
    mov ds, ax
    mov es, ax
    mov esi, 0x10000
    mov edi, [kernel_dest_phys]
    cld
    a32 rep movsd
    mov [kernel_dest_phys], edi
    pop edi
    pop esi
    pop bp
    ret

load_kernel_from_disk:
    mov dword [kernel_dest_phys], 0x400000 ; Destination above 1 MB (phys 4 MB)

    ; Probe INT 13h Extensions (AH=41h)
    mov ah, 0x41
    mov bx, 0x55AA
    mov dl, [boot_drive]
    int 0x13
    jc .chs_init
    cmp bx, 0xAA55
    jne .chs_init

    ; Fast LBA path: 64 chunks * 32 sectors = 2048 sectors (1 MiB)
    mov word [chunk_counter], 64
    mov word [dap_kernel.segment], 0x1000
    mov dword [dap_kernel.lba], 33
    mov dword [dap_kernel.lba + 4], 0

.lba_loop:
    mov ah, 0x42
    mov dl, [boot_drive]
    mov si, dap_kernel
    int 0x13
    jc .error

    push word 32
    call copy_chunk_unreal
    add sp, 2

    add dword [dap_kernel.lba], 32
    dec word [chunk_counter]
    jnz .lba_loop
    clc
    ret

.chs_init:
    xor ax, ax
    mov es, ax
    xor di, di
    mov ah, 0x08
    mov dl, [boot_drive]
    int 0x13
    jc .chs_default

    and cl, 0x3F
    movzx ax, cl
    test ax, ax
    jnz .spt_ok
.chs_default:
    mov word [chs_spt], 63
    mov word [chs_heads], 16
    jmp .chs_start
.spt_ok:
    mov [chs_spt], ax
    movzx ax, dh
    inc ax
    mov [chs_heads], ax

.chs_start:
    mov word [chs_lba], 33
    mov word [chs_rem], 1920

.chs_loop:
    mov ax, [chs_lba]
    xor dx, dx
    div word [chs_spt]          ; AX = track index, DX = 0-based sector in track
    mov bx, [chs_spt]
    sub bx, dx                  ; BX = sectors remaining in track
    cmp bx, [chs_rem]
    jbe .cnt_ok1
    mov bx, [chs_rem]
.cnt_ok1:
    cmp bx, 30
    jbe .cnt_ok2
    mov bx, 30
.cnt_ok2:
    push bx                     ; Keep transfer sector count
    inc dl                      ; 1-based sector in CL[5:0]
    mov cl, dl
    xor dx, dx
    div word [chs_heads]        ; AX = cylinder, DL = head
    mov ch, al                  ; Cylinder [7:0]
    shl ah, 6
    or cl, ah                   ; Cylinder [9:8] -> CL[7:6]
    mov dh, dl                  ; Head
    mov dl, [boot_drive]

    mov ax, 0x1000
    mov es, ax
    xor bx, bx
    pop ax                      ; AL = sector count
    push ax                     ; Keep count on stack for copy_chunk_unreal
    mov ah, 0x02
    int 0x13
    jc .chs_err_pop

    call copy_chunk_unreal
    pop ax
    add [chs_lba], ax
    sub [chs_rem], ax
    jnz .chs_loop

    xor ax, ax
    mov es, ax
    clc
    ret

.chs_err_pop:
    pop ax
.error:
    push ax
    mov si, err_disk_code
    call print_serial
    pop ax
    mov al, ah
    call print_hex_byte
    mov al, ' '
    call print_char
    mov al, [boot_drive]
    call print_hex_byte
    mov si, msg_newline
    call print_serial
    stc
    ret

chunk_counter:    dw 0
chs_spt:          dw 63
chs_heads:        dw 16
chs_lba:          dw 33
chs_rem:          dw 2048
kernel_dest_phys: dd 0x400000

align 4
dap_kernel:
    db 0x10                     ; Packet size (16 bytes)
    db 0                        ; Reserved
    dw 32                       ; 32 sectors per call (16 KB, safe for El Torito & all BIOSes)
    dw 0x0000                   ; Target offset
.segment:
    dw 0x1000                   ; Target segment
.lba:
    dq 33                       ; Target 64-bit LBA

; ----------------------------------------------------------------------------
; E820 Memory Detection (16-bit)
; ----------------------------------------------------------------------------
detect_memory_e820:
    push es
    xor ax, ax
    mov es, ax
    mov di, 0x0600              ; Destination buffer at 0x0000:0x0600
    xor ebx, ebx
    xor bp, bp

.loop:
    mov eax, 0xE820
    mov edx, 0x534D4150         ; 'SMAP'
    mov ecx, 24
    mov dword [es:di + 20], 1
    int 0x15
    jc .done
    cmp eax, 0x534D4150
    jne .error

    jcxz .skip_entry
    inc bp
    add di, 24

.skip_entry:
    test ebx, ebx
    jz .done
    cmp bp, 100
    jae .done
    jmp .loop

.done:
    mov [e820_count], bp
    test bp, bp
    jz .error
    clc
    pop es
    ret

.error:
    stc
    pop es
    ret

; 16-bit Serial Routines
print_char:
    push cx
    push dx
    push ax
    mov ah, al
    mov cx, 0xFFFF
.wait:
    mov dx, 0x3FD
    in al, dx
    test al, 0x20
    jnz .tx
    dec cx
    jnz .wait
    jmp .done_tx                ; Bounded UART timeout for serial-less laptops
.tx:
    mov dx, 0x3F8
    mov al, ah
    out dx, al
.done_tx:
    pop ax
    pop dx
    pop cx
    ret

print_hex_byte:
    push ax
    push cx
    mov cl, al
    shr al, 4
    call .nibble
    mov al, cl
    and al, 0x0F
    call .nibble
    pop cx
    pop ax
    ret
.nibble:
    add al, '0'
    cmp al, '9'
    jbe .out
    add al, 'A' - '0' - 10
.out:
    call print_char
    ret

print_serial:
    push ax
    push si
.loop:
    lodsb
    test al, al
    jz .done
    call print_char
    jmp .loop
.done:
    pop si
    pop ax
    ret

; ============================================================================
; 32-bit Protected Mode
; ============================================================================
bits 32
protected_mode_entry:
    mov ax, 0x20
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov esp, 0x7C00

    ; ------------------------------------------------------------------------
    ; Audit C2 Fix: Explicit zeroing of page tables (0x2000..0x6FFF = 20 KB)
    ; Covers PML4 (0x2000), PDPT (0x3000), PD1 (0x4000), BootInfo (0x5000), PD2 (0x6000)
    ; ------------------------------------------------------------------------
    mov edi, 0x2000
    mov ecx, 5120               ; 5120 * 4 bytes = 20 KB
    xor eax, eax
    cld
    rep stosd

    ; Setup 4-Level Paging (Intel SDM Vol 3A §4.5)
    mov dword [0x2000], 0x3003  ; PML4[0] -> PDPT
    mov dword [0x2004], 0
    mov dword [0x3000], 0x4003  ; PDPT[0] -> PD1 (0..1GB)
    mov dword [0x3004], 0
    mov dword [0x3018], 0x6003  ; PDPT[3] -> PD2 (3..4GB: APIC/IOAPIC MMIO)
    mov dword [0x301C], 0

    ; Audit C1 Fix: Add-accumulator loop (no MUL ECX)
    ; Identity map 1st GB: 512 * 2MB = 1GB physical memory (0x0..0x3FFFFFFF)
    mov edi, 0x4000
    mov eax, 0x83               ; Phys 0x0 | Present | Writable | Huge
    mov ecx, 512

.map_pd_loop:
    mov [edi], eax
    mov dword [edi + 4], 0
    add eax, 0x200000
    add edi, 8
    dec ecx
    jnz .map_pd_loop

    ; Identity map 4th GB: 512 * 2MB = 1GB physical memory (0xC0000000..0xFFFFFFFF)
    ; Contains Local APIC (0xFEE00000) and IOAPIC (0xFEC00000) MMIO registers
    mov edi, 0x6000
    mov eax, 0xC0000083         ; Phys 0xC0000000 | Present | Writable | Huge
    mov ecx, 512

.map_pd2_loop:
    mov [edi], eax
    mov dword [edi + 4], 0
    add eax, 0x200000
    add edi, 8
    dec ecx
    jnz .map_pd2_loop

    ; Enable Long Mode (Intel SDM Vol 3A §9.8.5)
    mov eax, 0x2000
    mov cr3, eax

    mov eax, cr4
    or eax, (1 << 5) | (1 << 9) | (1 << 10) ; CR4.PAE = 1, OSFXSR = 1, OSXMMEXCPT = 1
    mov cr4, eax

    mov ecx, 0xC0000080         ; IA32_EFER
    rdmsr
    or eax, 1 << 8              ; LME = 1
    wrmsr

    mov eax, cr0
    and eax, ~(1 << 2)          ; CR0.EM = 0 (enable SSE/FPU hardware)
    or eax, (1 << 31) | (1 << 1) | 1 ; CR0.PG = 1, CR0.MP = 1, CR0.PE = 1
    mov cr0, eax

    ; Far jump to 64-bit code segment (0x08)
    jmp 0x08:long_mode_entry

; ============================================================================
; 64-bit Long Mode: ELF64 Parser & Kernel Execution
; ============================================================================
bits 64
default abs
long_mode_entry:
    mov ax, 0x10
    mov ds, ax
    mov es, ax
    mov fs, ax
    mov gs, ax
    mov ss, ax
    mov rsp, 0x90000            ; 64 KB stack headroom above 0x80000 (below 0x9FC00 EBDA)

    mov rsi, msg_long_mode
    call print_serial_64

    ; ------------------------------------------------------------------------
    ; Populate BootInfo structure at physical 0x5000
    ; ------------------------------------------------------------------------
    mov dword [0x5000], 0x48554E54      ; magic = 'HUNT'
    mov dword [0x5004], 1               ; version = 1
    movzx eax, word [e820_count]
    mov dword [0x5008], eax             ; e820_count
    mov dword [0x500C], 0               ; _pad
    mov qword [0x5010], 0x0600          ; e820_ptr -> 0x0600
    mov qword [0x5018], 0               ; framebuffer
    mov qword [0x5020], 0               ; acpi_rsdp
    mov qword [0x5028], 0x100000        ; kernel_phys
    mov qword [0x5030], 1048576         ; Default max kernel_size before dynamic PT_LOAD scan

    ; ------------------------------------------------------------------------
    ; Parse ELF64 Binary loaded at physical 0x400000
    ; ------------------------------------------------------------------------
    ; Verify ELF Magic: 0x7F, 'E', 'L', 'F'
    cmp dword [0x400000], 0x464C457F
    jne .elf_error

    ; Verify 64-bit ELF (EI_CLASS == 2)
    cmp byte [0x400004], 2
    jne .elf_error

    ; R8 = e_entry (offset 0x18, 8 bytes)
    mov r8, [0x400018]

    ; RBX = pointer to program headers = 0x400000 + e_phoff (offset 0x20)
    mov rbx, [0x400020]
    add rbx, 0x400000

    ; RCX = e_phnum (offset 0x38, 2 bytes)
    movzx rcx, word [0x400038]

    ; RDX = e_phentsize (offset 0x36, 2 bytes)
    movzx rdx, word [0x400036]

    xor r11, r11                ; Track highest (p_paddr + p_filesz - 0x100000)

.ph_loop:
    test rcx, rcx
    jz .ph_done

    ; Check p_type == 1 (PT_LOAD)
    cmp dword [rbx], 1
    jne .next_ph

    ; RSI = source = 0x400000 + p_offset (offset 0x08)
    mov rsi, [rbx + 0x08]
    add rsi, 0x400000

    ; RDI = destination physical address = p_paddr (offset 0x18)
    mov rdi, [rbx + 0x18]

    ; R9 = p_filesz (offset 0x20)
    mov r9, [rbx + 0x20]

    ; R10 = p_memsz (offset 0x28)
    mov r10, [rbx + 0x28]

    ; Update exact loaded file end relative to 0x100000
    mov rax, rdi
    add rax, r9
    sub rax, 0x100000
    cmp rax, r11
    jbe .len_ok
    mov r11, rax
.len_ok:

    ; Copy p_filesz bytes from RSI to RDI
    push rcx
    mov rcx, r9
    cld
    rep movsb

    ; Zero out (p_memsz - p_filesz) bytes for BSS
    mov rcx, r10
    sub rcx, r9
    jbe .no_bss
    xor al, al
    rep stosb
.no_bss:
    pop rcx

.next_ph:
    add rbx, rdx                ; Next program header
    dec rcx
    jmp .ph_loop

.ph_done:
    test r11, r11
    jz .keep_ksize
    mov [0x5030], r11
.keep_ksize:
    mov rsi, msg_elf_ok
    call print_serial_64

    ; ------------------------------------------------------------------------
    ; Invoke Rust kmain(&BootInfo) in 64-bit Long Mode
    ; System V AMD64 ABI: 1st argument in RDI = 0x5000 (&BootInfo)
    ; ------------------------------------------------------------------------
    mov rdi, 0x5000
    call r8                     ; Call kernel entry point!

    ; Check return status in EAX (0 = success, non-zero = failure)
    test eax, eax
    jnz .kernel_failure

    ; Success: Trigger QEMU isa-debug-exit device on port 0xF4 with 0x10 (exit code 33)
    mov dx, 0xF4
    mov al, 0x10
    out dx, al

.hang64:
    cli
    hlt
    jmp .hang64

.kernel_failure:
    mov dx, 0xF4
    mov al, 0x11                ; Error exit code 35
    out dx, al
    jmp .hang64

.elf_error:
    mov rsi, err_elf_bad
    call print_serial_64
    mov dx, 0xF4
    mov al, 0x11
    out dx, al
    jmp .hang64

print_serial_64:
    push rbx
.loop64:
    lodsb
    test al, al
    jz .done64
    mov bl, al
    mov ecx, 0xFFFF
.wait64:
    mov dx, 0x3FD
    in al, dx
    test al, 0x20
    jnz .tx64
    dec ecx
    jnz .wait64
    jmp .loop64
.tx64:
    mov dx, 0x3F8
    mov al, bl
    out dx, al
    jmp .loop64
.done64:
    pop rbx
    ret

; ============================================================================
; Data Section & Global Descriptor Table
; ============================================================================
boot_drive: db 0
e820_count: dw 0

align 8
gdt64:
    dq 0                        ; 0x00: Null descriptor
.code64: equ $ - gdt64
    ; 0x08: 64-bit Code (Base=0, Limit=0, Access=0x9A, Flags=0x20)
    dq 0x00209A0000000000
.data64: equ $ - gdt64
    ; 0x10: 64-bit Data (Base=0, Limit=0, Access=0x92, Flags=0x00)
    dq 0x0000920000000000
.code32: equ $ - gdt64
    ; 0x18: 32-bit Protected Mode Code (Base=0, Limit=4GB, Access=0x9A, Flags=0xCF)
    dq 0x00CF9A000000FFFF
.data32: equ $ - gdt64
    ; 0x20: 32-bit Protected Mode Data (Base=0, Limit=4GB, Access=0x92, Flags=0xCF)
    dq 0x00CF92000000FFFF

align 4                         ; Audit H4 fix: Explicit alignment for 10-byte GDTR
gdt64_ptr:
    dw $ - gdt64 - 1
    dd gdt64

msg_s2_entry:      db "[S2] Entered Stage 2 successfully", 0x0A, 0
msg_kernel_loaded: db "[S2] Kernel ELF loaded from disk into RAM", 0x0A, 0
msg_e820_ok:       db "[S2] E820 entries detected: 0x", 0
msg_gdt_ok:        db "[S2] GDT loaded successfully", 0x0A, 0
msg_pmode_enter:   db "[S2] Switching to 32-bit Protected Mode", 0x0A, 0
msg_long_mode:     db "[S2] Entered 64-bit Long Mode successfully", 0x0A, 0
msg_elf_ok:        db "[S2] Kernel ELF64 parsed & loaded to 0x100000", 0x0A, 0
msg_newline:       db 0x0A, 0
err_s2_magic:      db "[S2] ERR: Bad magic", 0x0A, 0
err_kernel_load:   db "[S2] ERR: Failed to read kernel from disk", 0x0A, 0
err_disk_code:     db "[S2] INT13 AH/DL=", 0
err_e820:          db "[S2] ERR: E820 failed", 0x0A, 0
err_elf_bad:       db "[S2] ERR: Invalid ELF64 image", 0x0A, 0

; Pad Stage 2 to 32 sectors (16 KB)
times 16384-($-$$) db 0
