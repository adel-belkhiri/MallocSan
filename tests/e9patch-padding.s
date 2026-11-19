.text
.globl padded_store
.type padded_store, @function
padded_store:
    .ifdef LONG_INSN
    .byte 0x40, 0x40
    .endif
    mov %rsi, (%rdi)
    .ifdef ADD_NOPS
    .rept 16
    nop
    .endr
    .endif
    ret
.size padded_store, .-padded_store

.section .note.GNU-stack,"",@progbits
