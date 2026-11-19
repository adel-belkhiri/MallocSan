.text
.globl prepared_sse, prepared_sse_site
.type prepared_sse,@function
prepared_sse:
    pcmpeqd %xmm0,%xmm0
prepared_sse_site:
    movsd (%rdi),%xmm0
    movdqu %xmm0,(%rsi)
    ret
.size prepared_sse,.-prepared_sse
.section .note.GNU-stack,"",@progbits

.text
.globl prepared_sse_store, prepared_sse_store_site
.type prepared_sse_store,@function
prepared_sse_store:
    movdqu (%rsi),%xmm0
prepared_sse_store_site:
    movsd %xmm0,(%rdi)
    movdqu %xmm0,(%rdx)
    ret
.size prepared_sse_store,.-prepared_sse_store
