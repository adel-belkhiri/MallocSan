.text
.globl prepared_add, prepared_add_site
.type prepared_add,@function
prepared_add:
    mov %rdx,%r8
    mov %rsi,%rcx
prepared_add_site:
    add (%rdi),%rcx
    pushfq
    pop %rdx
    mov %rdx,(%r8)
    mov %rcx,%rax
    ret
.size prepared_add,.-prepared_add

.globl prepared_store
.type prepared_store,@function
prepared_store:
    mov %rsi,(%rdi)
    ret
.size prepared_store,.-prepared_store
.section .note.GNU-stack,"",@progbits
