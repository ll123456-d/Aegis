void refine_asm_ops(void)
{
    __asm__("nop");
    __asm__("int3");
    __asm__("movq %rax, %rbx");
    __asm__("movl %eax, %ecx");
    __asm__("movb %al, (%rdi)");
    __asm__("addl $1, %eax");
    __asm__("subq $8, %rsp");
    __asm__("xorl %ecx, %ecx");
    __asm__("testq %rdi, %rdi");
    __asm__("cmpq $0, %rsi");
    __asm__("imulq %rcx, %rdx");
    __asm__("movzbl (%rdi), %eax");
    __asm__("movsbl (%rsi), %ecx");
    __asm__("pushq %rbp");
    __asm__("popq %rbp");
    __asm__("cmovne %rax, %rbx");
    __asm__("movaps %xmm0, %xmm1");
    __asm__("addsd %xmm1, %xmm0");
    __asm__("mulss %xmm2, %xmm3");
    __asm__("pxor %xmm0, %xmm0");
    __asm__("ret");
}
