// SPDX-License-Identifier: GPL-2.0-only
/* Test software-emulated RISC-V H-mode transitions and HENVCFG isolation. */
#include <errno.h>

#include "kvm_util.h"
#include "processor.h"
#include "test_util.h"
#include "ucall_common.h"

#define CSR_VSSTATUS	0x200
#define CSR_HSTATUS	0x600
#define CSR_HEDELEG	0x602
#define CSR_HGATP	0x680
#define CSR_VSATP	0x280
static unsigned long l2_marker;
static unsigned long hs_scause;
static unsigned long hs_htval;
static char guest_stack[4 * 4096] __aligned(4096);

extern void hs_trap_vector(void);
extern void l2_entry(void);

static void __attribute__((used, __noinline__)) hs_trap_done(void)
{
	GUEST_DONE();
}

asm(
".pushsection .text\n"
".balign 4\n"
".global hs_trap_vector\n"
"hs_trap_vector:\n"
"  csrr t0, scause\n"
"  la t1, hs_scause\n"
"  sd t0, 0(t1)\n"
"  csrr t0, 0x643\n"
"  la t1, hs_htval\n"
"  sd t0, 0(t1)\n"
"  call hs_trap_done\n"
"1: wfi\n"
"  j 1b\n"
"\n"
".balign 4\n"
".global l2_entry\n"
"l2_entry:\n"
"  li t0, 0x4e535456\n"
"  la t1, l2_marker\n"
"  sd t0, 0(t1)\n"
"  ebreak\n"
"2: wfi\n"
"  j 2b\n"
".popsection\n"
);

static void guest_code(void)
{
	unsigned long hstatus;

	csr_write(CSR_STVEC, (unsigned long)hs_trap_vector);
	csr_write(CSR_HEDELEG, 0);
	csr_write(CSR_HGATP, 0);
	csr_write(CSR_VSSTATUS, SR_SPP | SR_SPIE);
	csr_write(CSR_VSATP, csr_read(CSR_SATP));
	csr_write(CSR_SEPC, (unsigned long)l2_entry);
	csr_set(CSR_SSTATUS, SR_SPP);
	hstatus = csr_read(CSR_HSTATUS);
	hstatus |= HSTATUS_SPV | HSTATUS_SPVP;
	csr_write(CSR_HSTATUS, hstatus);
	asm volatile("sret" ::: "memory");
	__builtin_unreachable();
}

/* L1 must retain its PBMT mappings while changing L2's HENVCFG. */
#define TEST_PTE_PBMT_NC (1ULL << 61)
#define TEST_DATA 0x12345678UL

static unsigned long *pbmt_page;
static unsigned long expected_cause;
static unsigned long nested_traps;

extern void henvcfg_enter_l2(unsigned long *page);
extern char henvcfg_return[];

asm(
".pushsection .text\n"
".balign 4\n"
".global henvcfg_enter_l2\n"
"henvcfg_enter_l2:\n"
"  la t0, 1f\n"
"  csrw sepc, t0\n"
"  li t0, 0x180\n" /* HSTATUS.SPV | SPVP */
"  csrs 0x600, t0\n"
"  li t0, 0x100\n" /* SSTATUS.SPP */
"  csrs sstatus, t0\n"
"  sret\n"
"1: ld t0, 0(a0)\n"
"  ebreak\n"
"2: j 2b\n"
".global henvcfg_return\n"
"henvcfg_return:\n"
"  ret\n"
".popsection\n"
);

static void henvcfg_trap(struct pt_regs *regs)
{
	GUEST_ASSERT(csr_read(CSR_HSTATUS) & HSTATUS_SPV);
	GUEST_ASSERT_EQ(regs->cause, expected_cause);
	if (expected_cause == EXC_LOAD_PAGE_FAULT)
		GUEST_ASSERT_EQ(regs->badaddr, (unsigned long)pbmt_page);
	/* This is an L1 access, even when L2's PBMTE was clear. */
	asm volatile("sfence.vma" ::: "memory");
	GUEST_ASSERT_EQ(READ_ONCE(*pbmt_page), TEST_DATA);
	nested_traps++;
	csr_clear(CSR_HSTATUS, HSTATUS_SPV);
	regs->status |= SR_SPP;
	regs->epc = (unsigned long)henvcfg_return;
}

static void guest_henvcfg(void)
{
	unsigned long envcfg;
	int i;

	csr_write(CSR_HEDELEG, 0);
	csr_write(CSR_HGATP, 0);
	csr_write(CSR_VSATP, csr_read(CSR_SATP));
	csr_write(CSR_VSSTATUS, SR_SPP | SR_SPIE);
	GUEST_ASSERT_EQ(READ_ONCE(*pbmt_page), TEST_DATA);

	for (i = 0; i < 4; i++) {
		envcfg = (i & 1) ? ENVCFG_PBMTE : 0;
		csr_write(CSR_HENVCFG, envcfg);
		GUEST_ASSERT_EQ(csr_read(CSR_HENVCFG), envcfg);
		/* Force vcpu_put/load, where the original overwrite took effect. */
		GUEST_SYNC(i);
		asm volatile("sfence.vma" ::: "memory");
		GUEST_ASSERT_EQ(READ_ONCE(*pbmt_page), TEST_DATA);
		expected_cause = (i & 1) ? EXC_BREAKPOINT : EXC_LOAD_PAGE_FAULT;
		henvcfg_enter_l2(pbmt_page);
		GUEST_ASSERT_EQ(nested_traps, i + 1);
		GUEST_ASSERT_EQ(READ_ONCE(*pbmt_page), TEST_DATA);
	}
	GUEST_DONE();
}

static void set_pbmt_pte(struct kvm_vm *vm, vm_vaddr_t gva)
{
	uint64_t *table = addr_gpa2hva(vm, vm->pgd);
	uint64_t *pte;
	int level;

	for (level = vm->pgtable_levels - 1; level >= 0; level--) {
		pte = &table[(gva >> (12 + 9 * level)) & 0x1ff];
		TEST_ASSERT(*pte & PGTBL_PTE_VALID_MASK, "missing PTE");
		if (!level) {
			*pte |= TEST_PTE_PBMT_NC;
			return;
		}
		table = addr_gpa2hva(vm,
			(*pte & PGTBL_PTE_ADDR_MASK) << 2);
	}
}

static void test_henvcfg(void)
{
	struct kvm_vm *vm = vm_create(1);
	struct kvm_vcpu *vcpu;
	struct ucall uc;
	vm_vaddr_t page;
	int stage = 0;

	vm_enable_cap(vm, KVM_CAP_RISCV_NESTED, 0);
	vcpu = vm_vcpu_add(vm, 0, guest_henvcfg);
	if (!__vcpu_has_isa_ext(vcpu, KVM_RISCV_ISA_EXT_SVPBMT)) {
		print_skip("nested HENVCFG PBMT test needs Svpbmt");
		kvm_vm_free(vm);
		return;
	}
	page = vm_vaddr_alloc_page(vm);
	*(unsigned long *)addr_gva2hva(vm, page) = TEST_DATA;
	pbmt_page = (unsigned long *)page;
	sync_global_to_guest(vm, pbmt_page);
	set_pbmt_pte(vm, page);
	vm_init_vector_tables(vm);
	vcpu_init_vector_tables(vcpu);
	vm_install_exception_handler(vm, EXC_LOAD_PAGE_FAULT, henvcfg_trap);
	vm_install_exception_handler(vm, EXC_BREAKPOINT, henvcfg_trap);

	for (;;) {
		vcpu_run(vcpu);
		TEST_ASSERT_KVM_EXIT_REASON(vcpu, UCALL_EXIT_REASON);
		switch (get_ucall(vcpu, &uc)) {
		case UCALL_SYNC:
			TEST_ASSERT_EQ(uc.args[1], stage++);
			break;
		case UCALL_DONE:
			TEST_ASSERT_EQ(stage, 4);
			kvm_vm_free(vm);
			return;
		case UCALL_ABORT:
			REPORT_GUEST_ASSERT(uc);
			break;
		default:
			TEST_FAIL("unexpected ucall %lu", uc.cmd);
		}
	}
}

#define TEST_TIMEDELTA (1UL << 60)
#define TEST_ROOT_COMPARE (~0UL - 0x100000)

static unsigned long nested_time __used;
static unsigned long root_time_before;
static unsigned long timer_traps;
extern void timer_enter_l2(void);
extern char timer_return[];

asm(
".pushsection .text\n"
".balign 4\n"
".global timer_enter_l2\n"
"timer_enter_l2:\n"
"  la t0, 1f\n"
"  csrw sepc, t0\n"
"  li t0, 0x180\n"
"  csrs 0x600, t0\n"
"  li t0, 0x100\n"
"  csrs sstatus, t0\n"
"  sret\n"
"1: csrr t0, time\n"
"  la t1, nested_time\n"
"  sd t0, 0(t1)\n"
"  li t0, -1\n"
"  csrw 0x14d, t0\n"
"  ebreak\n"
"2: j 2b\n"
".global timer_return\n"
"timer_return:\n"
"  ret\n"
".popsection\n"
);

static void timer_trap(struct pt_regs *regs)
{
	GUEST_ASSERT(csr_read(CSR_HSTATUS) & HSTATUS_SPV);
	GUEST_ASSERT_EQ(regs->cause, EXC_BREAKPOINT);
	GUEST_ASSERT_EQ(csr_read(CSR_STIMECMP), TEST_ROOT_COMPARE);
	GUEST_ASSERT_EQ(csr_read(CSR_VSTIMECMP), ~0UL);
	GUEST_ASSERT(READ_ONCE(nested_time) >= root_time_before + TEST_TIMEDELTA);
	GUEST_ASSERT(READ_ONCE(nested_time) <= csr_read(CSR_TIME) + TEST_TIMEDELTA);
	timer_traps++;
	csr_clear(CSR_HSTATUS, HSTATUS_SPV);
	regs->status |= SR_SPP;
	regs->epc = (unsigned long)timer_return;
}

static void guest_timer_banks(void)
{
	int i;

	csr_write(CSR_HEDELEG, 0);
	csr_write(CSR_HGATP, 0);
	csr_write(CSR_VSATP, csr_read(CSR_SATP));
	csr_write(CSR_VSSTATUS, SR_SPP | SR_SPIE);
	csr_write(CSR_HENVCFG, ENVCFG_STCE);
	csr_write(CSR_HCOUNTEREN, 2);
	csr_write(CSR_HTIMEDELTA, TEST_TIMEDELTA);
	csr_write(CSR_STIMECMP, TEST_ROOT_COMPARE);
	for (i = 0; i < 4; i++) {
		csr_write(CSR_VSTIMECMP, ~0UL - 1);
		root_time_before = csr_read(CSR_TIME);
		timer_enter_l2();
		GUEST_ASSERT_EQ(timer_traps, i + 1);
		GUEST_SYNC(i);
		GUEST_ASSERT_EQ(csr_read(CSR_STIMECMP), TEST_ROOT_COMPARE);
		GUEST_ASSERT_EQ(csr_read(CSR_VSTIMECMP), ~0UL);
	}
	GUEST_DONE();
}

static void test_timer_banks(void)
{
	struct kvm_vm *vm = vm_create(1);
	struct kvm_vcpu *vcpu;
	struct ucall uc;
	int stage = 0;

	vm_enable_cap(vm, KVM_CAP_RISCV_NESTED, 0);
	vcpu = vm_vcpu_add(vm, 0, guest_timer_banks);
	if (!__vcpu_has_isa_ext(vcpu, KVM_RISCV_ISA_EXT_SSTC)) {
		print_skip("nested timer bank test needs Sstc");
		kvm_vm_free(vm);
		return;
	}
	vm_init_vector_tables(vm);
	vcpu_init_vector_tables(vcpu);
	vm_install_exception_handler(vm, EXC_BREAKPOINT, timer_trap);
	for (;;) {
		vcpu_run(vcpu);
		TEST_ASSERT_KVM_EXIT_REASON(vcpu, UCALL_EXIT_REASON);
		switch (get_ucall(vcpu, &uc)) {
		case UCALL_SYNC:
			TEST_ASSERT_EQ(uc.args[1], stage++);
			break;
		case UCALL_DONE:
			TEST_ASSERT_EQ(stage, 4);
			kvm_vm_free(vm);
			return;
		case UCALL_ABORT:
			REPORT_GUEST_ASSERT(uc);
			break;
		default:
			TEST_FAIL("unexpected ucall %lu", uc.cmd);
		}
	}
}

static unsigned long timer_frequency;
static unsigned long root_deadline;
static unsigned long wakeup_traps;
extern void timer_wait_l2(unsigned long deadline, unsigned long use_wfi);
extern char timer_wait_return[];

asm(
".pushsection .text\n"
".balign 4\n"
".global timer_wait_l2\n"
"timer_wait_l2:\n"
"  la t0, 1f\n"
"  csrw sepc, t0\n"
"  li t0, 0x180\n"
"  csrs 0x600, t0\n"
"  li t0, 0x100\n"
"  csrs sstatus, t0\n"
"  sret\n"
"1: beqz a1, 2f\n"
"  wfi\n"
"2: csrr t0, time\n"
"  bltu t0, a0, 1b\n"
"  ebreak\n"
"3: j 3b\n"
".global timer_wait_return\n"
"timer_wait_return:\n"
"  ret\n"
".popsection\n"
);

static void root_timer_trap(struct pt_regs *regs)
{
	GUEST_ASSERT(csr_read(CSR_HSTATUS) & HSTATUS_SPV);
	GUEST_ASSERT_EQ(regs->cause, CAUSE_IRQ_FLAG | IRQ_S_TIMER);
	GUEST_ASSERT(csr_read(CSR_TIME) >= root_deadline);
	csr_write(CSR_STIMECMP, ~0UL);
	wakeup_traps++;
	csr_clear(CSR_HSTATUS, HSTATUS_SPV);
	regs->status |= SR_SPP;
	regs->epc = (unsigned long)timer_wait_return;
}

static void guest_timer_wakeup(void)
{
	int i;

	csr_write(CSR_HEDELEG, 0);
	csr_write(CSR_HGATP, 0);
	csr_write(CSR_VSATP, csr_read(CSR_SATP));
	csr_write(CSR_VSSTATUS, SR_SPP | SR_SPIE);
	csr_write(CSR_HENVCFG, ENVCFG_STCE);
	csr_write(CSR_HCOUNTEREN, 2);
	csr_write(CSR_VSTIMECMP, ~0UL);
	csr_set(CSR_SIE, 1UL << IRQ_S_TIMER);
	for (i = 0; i < 4; i++) {
		root_deadline = csr_read(CSR_TIME) + timer_frequency / 20;
		csr_write(CSR_STIMECMP, root_deadline);
		timer_wait_l2(root_deadline + timer_frequency * 2, i & 1);
		GUEST_ASSERT_EQ(wakeup_traps, i + 1);
		GUEST_SYNC(i);
		GUEST_ASSERT_EQ(csr_read(CSR_STIMECMP), ~0UL);
	}
	GUEST_DONE();
}

static void test_timer_wakeup(void)
{
	struct kvm_vm *vm = vm_create(1);
	struct kvm_vcpu *vcpu;
	struct ucall uc;
	int stage = 0;

	vm_enable_cap(vm, KVM_CAP_RISCV_NESTED, 0);
	vcpu = vm_vcpu_add(vm, 0, guest_timer_wakeup);
	if (!__vcpu_has_isa_ext(vcpu, KVM_RISCV_ISA_EXT_SSTC)) {
		print_skip("nested timer wakeup test needs Sstc");
		kvm_vm_free(vm);
		return;
	}
	timer_frequency = vcpu_get_reg(vcpu, RISCV_TIMER_REG(frequency));
	sync_global_to_guest(vm, timer_frequency);
	vm_init_vector_tables(vm);
	vcpu_init_vector_tables(vcpu);
	vm_install_interrupt_handler(vm, root_timer_trap);
	vm_install_exception_handler(vm, EXC_BREAKPOINT, root_timer_trap);
	for (;;) {
		vcpu_run(vcpu);
		TEST_ASSERT_KVM_EXIT_REASON(vcpu, UCALL_EXIT_REASON);
		switch (get_ucall(vcpu, &uc)) {
		case UCALL_SYNC:
			TEST_ASSERT_EQ(uc.args[1], stage++);
			break;
		case UCALL_DONE:
			TEST_ASSERT_EQ(stage, 4);
			kvm_vm_free(vm);
			return;
		case UCALL_ABORT:
			REPORT_GUEST_ASSERT(uc);
			break;
		default:
			TEST_FAIL("unexpected ucall %lu", uc.cmd);
		}
	}
}

int main(void)
{
	struct kvm_vcpu *vcpu;
	struct kvm_vm *vm;
	int ret;

	TEST_REQUIRE(kvm_has_cap(KVM_CAP_RISCV_NESTED));
	vm = vm_create(1);
	ret = __vm_enable_cap(vm, KVM_CAP_RISCV_NESTED, 1);
	TEST_ASSERT(ret == -1 && errno == EINVAL,
		    "nonzero nested capability argument was not rejected");
	vm_enable_cap(vm, KVM_CAP_RISCV_NESTED, 0);
	vcpu = vm_vcpu_add(vm, 0, guest_code);
	vcpu_set_reg(vcpu, RISCV_CORE_REG(regs.sp),
			     (unsigned long)guest_stack + sizeof(guest_stack));
	ret = __vm_enable_cap(vm, KVM_CAP_RISCV_NESTED, 0);
	TEST_ASSERT(ret == -1 && errno == EBUSY,
		    "nested capability enable after vCPU creation was not rejected");

	vcpu_run(vcpu);
	TEST_ASSERT_KVM_EXIT_REASON(vcpu, UCALL_EXIT_REASON);
	TEST_ASSERT_EQ(get_ucall(vcpu, NULL), UCALL_DONE);
	sync_global_from_guest(vm, l2_marker);
	sync_global_from_guest(vm, hs_scause);
	sync_global_from_guest(vm, hs_htval);
	TEST_ASSERT_EQ(l2_marker, 0x4e535456);
	TEST_ASSERT_EQ(hs_scause, EXC_BREAKPOINT);
	TEST_ASSERT_EQ(hs_htval, 0);

	kvm_vm_free(vm);
	test_henvcfg();
	test_timer_banks();
	test_timer_wakeup();
	return 0;
}
