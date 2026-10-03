// SPDX-License-Identifier: GPL-2.0-only
/* Test software-emulated RISC-V H-mode transitions and HENVCFG isolation. */
#include <errno.h>
#include <signal.h>
#include <sys/time.h>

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

/* L2 must trap instead of disabling or acknowledging L1's IMSIC file. */
#define TEST_IMSIC_ADDR		0x24000000ULL
#define TEST_EIDELIVERY		0x70
#define TEST_EIP0		0x80
#define TEST_EIE0		0xc0
#define TEST_IRQ_ID		2

static unsigned long aia_traps;
extern void aia_enter_l2(unsigned long topei);
extern char aia_return[];

asm(
".pushsection .text\n"
".balign 4\n"
".global aia_enter_l2\n"
"aia_enter_l2:\n"
"  la t0, 1f\n"
"  csrw sepc, t0\n"
"  li t0, 0x180\n"
"  csrs 0x600, t0\n"
"  li t0, 0x100\n"
"  csrs sstatus, t0\n"
"  sret\n"
"1: bnez a0, 2f\n"
"  li t0, 0x70\n"
"  csrw 0x150, t0\n"
"  csrw 0x151, zero\n"
"  j 3f\n"
"2: csrrw t0, 0x15c, zero\n"
"3: ebreak\n"
"4: j 4b\n"
".global aia_return\n"
"aia_return:\n"
"  ret\n"
".popsection\n"
);

static void aia_trap(struct pt_regs *regs)
{
	GUEST_ASSERT(csr_read(CSR_HSTATUS) & HSTATUS_SPV);
	GUEST_ASSERT_EQ(regs->cause, EXC_VIRTUAL_INST_FAULT);
	GUEST_ASSERT_EQ(csr_read(CSR_SISELECT), TEST_EIDELIVERY);
	GUEST_ASSERT_EQ(csr_read(CSR_SIREG), 1);
	GUEST_ASSERT_EQ(csr_read(CSR_STOPEI) >> 16, TEST_IRQ_ID);
	aia_traps++;
	csr_clear(CSR_HSTATUS, HSTATUS_SPV);
	regs->status |= SR_SPP;
	regs->epc = (unsigned long)aia_return;
}

static void guest_aia(void)
{
	int i;

	csr_write(CSR_HEDELEG, 0);
	csr_write(CSR_HGATP, 0);
	csr_write(CSR_VSATP, csr_read(CSR_SATP));
	csr_write(CSR_VSSTATUS, SR_SPP | SR_SPIE);
	csr_write(CSR_SIE, 0);
	csr_write(CSR_SISELECT, TEST_EIE0);
	csr_write(CSR_SIREG, 1UL << TEST_IRQ_ID);
	csr_write(CSR_SISELECT, TEST_EIP0);
	csr_write(CSR_SIREG, 1UL << TEST_IRQ_ID);
	csr_write(CSR_SISELECT, TEST_EIDELIVERY);
	csr_write(CSR_SIREG, 1);
	for (i = 0; i < 4; i++) {
		aia_enter_l2(i & 1);
		GUEST_ASSERT_EQ(aia_traps, i + 1);
		GUEST_SYNC(i);
		GUEST_ASSERT_EQ(csr_read(CSR_SISELECT), TEST_EIDELIVERY);
		GUEST_ASSERT_EQ(csr_read(CSR_SIREG), 1);
		GUEST_ASSERT_EQ(csr_read(CSR_STOPEI) >> 16, TEST_IRQ_ID);
	}
	GUEST_DONE();
}

static void test_aia(unsigned int mode)
{
	struct kvm_vm *vm = vm_create(1);
	struct kvm_vcpu *vcpu;
	struct ucall uc;
	uint64_t imsic_addr = TEST_IMSIC_ADDR;
	int stage = 0, fd;

	vm_enable_cap(vm, KVM_CAP_RISCV_NESTED, 0);
	vcpu = vm_vcpu_add(vm, 0, guest_aia);
	fd = __kvm_create_device(vm, KVM_DEV_TYPE_RISCV_AIA);
	if (fd < 0) {
		TEST_ASSERT(errno == ENODEV, "AIA creation failed: %d", errno);
		print_skip("nested IMSIC isolation test needs AIA");
		kvm_vm_free(vm);
		return;
	}
	if (__kvm_device_attr_set(fd, KVM_DEV_RISCV_AIA_GRP_CONFIG,
				 KVM_DEV_RISCV_AIA_CONFIG_MODE, &mode)) {
		TEST_ASSERT(mode == KVM_DEV_RISCV_AIA_MODE_HWACCEL &&
			    errno == EINVAL, "AIA mode failed: %d", errno);
		print_skip("nested IMSIC hardware test needs guest interrupt files");
		close(fd);
		kvm_vm_free(vm);
		return;
	}
	kvm_device_attr_set(fd, KVM_DEV_RISCV_AIA_GRP_ADDR,
			    KVM_DEV_RISCV_AIA_ADDR_IMSIC(0), &imsic_addr);
	kvm_device_attr_set(fd, KVM_DEV_RISCV_AIA_GRP_CTRL,
			    KVM_DEV_RISCV_AIA_CTRL_INIT, NULL);
	vm_init_vector_tables(vm);
	vcpu_init_vector_tables(vcpu);
	vm_install_exception_handler(vm, EXC_VIRTUAL_INST_FAULT, aia_trap);
	vm_install_exception_handler(vm, EXC_BREAKPOINT, aia_trap);
	for (;;) {
		vcpu_run(vcpu);
		TEST_ASSERT_KVM_EXIT_REASON(vcpu, UCALL_EXIT_REASON);
		switch (get_ucall(vcpu, &uc)) {
		case UCALL_SYNC:
			TEST_ASSERT_EQ(uc.args[1], stage++);
			break;
		case UCALL_DONE:
			TEST_ASSERT_EQ(stage, 4);
			close(fd);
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

/* Force a userspace exit while L2 owns the hardware VS CSR bank. */
/* The second byte controls SSIP; the first byte is read-only zero. */
#define TEST_ROOT_IPRIO		0x3200
#define TEST_NESTED_IPRIO		0x1200
#define TEST_AIA_IPRIO1_REG \
	(KVM_REG_RISCV | KVM_REG_SIZE_ULONG | KVM_REG_RISCV_CSR | \
	 KVM_REG_RISCV_CSR_AIA | KVM_REG_RISCV_CSR_AIA_REG(iprio1))

static unsigned long aia_context_stage;
static unsigned long aia_context_selector __used;
extern void aia_context_enter_l2(void);
extern char aia_context_return[];

asm(
".pushsection .text\n"
".balign 4\n"
".global aia_context_enter_l2\n"
"aia_context_enter_l2:\n"
"  la t0, 1f\n"
"  csrw sepc, t0\n"
"  li t0, 0x180\n"
"  csrs 0x600, t0\n"
"  li t0, 0x100\n"
"  csrs sstatus, t0\n"
"  sret\n"
"1: li t0, 0xc0\n"
"  csrw 0x150, t0\n"
"  la t1, aia_context_stage\n"
"  li t0, 1\n"
"  sd t0, 0(t1)\n"
"  fence rw, rw\n"
"2: ld t0, 0(t1)\n"
"  li t2, 2\n"
"  bne t0, t2, 2b\n"
"  csrr t0, 0x150\n"
"  la t1, aia_context_selector\n"
"  sd t0, 0(t1)\n"
"  ebreak\n"
"3: j 3b\n"
".global aia_context_return\n"
"aia_context_return:\n"
"  ret\n"
".popsection\n"
);

static void aia_context_trap(struct pt_regs *regs)
{
	GUEST_ASSERT(csr_read(CSR_HSTATUS) & HSTATUS_SPV);
	GUEST_ASSERT_EQ(regs->cause, EXC_BREAKPOINT);
	GUEST_ASSERT_EQ(READ_ONCE(aia_context_selector), TEST_EIE0);
	GUEST_ASSERT_EQ(csr_read(CSR_HVIPRIO1), TEST_NESTED_IPRIO);
	GUEST_ASSERT_EQ(csr_read(CSR_SISELECT), TEST_EIDELIVERY);
	csr_clear(CSR_HSTATUS, HSTATUS_SPV);
	regs->status |= SR_SPP;
	regs->epc = (unsigned long)aia_context_return;
}

static void guest_aia_context(void)
{
	csr_write(CSR_HEDELEG, 0);
	csr_write(CSR_HGATP, 0);
	csr_write(CSR_VSATP, csr_read(CSR_SATP));
	csr_write(CSR_VSSTATUS, SR_SPP | SR_SPIE);
	csr_write(CSR_SISELECT, TEST_EIDELIVERY);
	csr_write(CSR_HVIPRIO1, TEST_NESTED_IPRIO);
	aia_context_enter_l2();
	GUEST_DONE();
}

static void aia_context_alarm(int sig)
{
}

static void test_aia_context(void)
{
	struct kvm_vm *vm = vm_create(1);
	struct kvm_vcpu *vcpu;
	struct sigaction sa = { .sa_handler = aia_context_alarm }, old_sa;
	struct itimerval timer = { .it_interval.tv_usec = 50000,
				  .it_value.tv_usec = 50000 };
	struct itimerval stopped = {};
	unsigned long *stage;
	struct ucall uc;
	bool interrupted_l2 = false;
	int ret;

	vm_enable_cap(vm, KVM_CAP_RISCV_NESTED, 0);
	vcpu = vm_vcpu_add(vm, 0, guest_aia_context);
	if (!__vcpu_has_isa_ext(vcpu, KVM_RISCV_ISA_EXT_SSAIA)) {
		print_skip("nested AIA context test needs Ssaia");
		kvm_vm_free(vm);
		return;
	}
	vcpu_set_reg(vcpu, TEST_AIA_IPRIO1_REG, TEST_ROOT_IPRIO);
	vm_init_vector_tables(vm);
	vcpu_init_vector_tables(vcpu);
	vm_install_exception_handler(vm, EXC_BREAKPOINT, aia_context_trap);
	stage = addr_gva2hva(vm, (vm_vaddr_t)&aia_context_stage);
	TEST_ASSERT(!sigaction(SIGALRM, &sa, &old_sa), "sigaction failed");
	TEST_ASSERT(!setitimer(ITIMER_REAL, &timer, NULL), "setitimer failed");
	for (;;) {
		ret = __vcpu_run(vcpu);
		if (ret == -1 && errno == EINTR) {
			if (READ_ONCE(*stage) == 1) {
				interrupted_l2 = true;
				WRITE_ONCE(*stage, 2);
			}
			continue;
		}
		TEST_ASSERT_EQ(ret, 0);
		TEST_ASSERT_KVM_EXIT_REASON(vcpu, UCALL_EXIT_REASON);
		if (get_ucall(vcpu, &uc) == UCALL_ABORT)
			REPORT_GUEST_ASSERT(uc);
		TEST_ASSERT_EQ(uc.cmd, UCALL_DONE);
		break;
	}
	TEST_ASSERT(!setitimer(ITIMER_REAL, &stopped, NULL), "stop timer failed");
	TEST_ASSERT(!sigaction(SIGALRM, &old_sa, NULL), "restore sigaction failed");
	TEST_ASSERT(interrupted_l2, "L2 never exited for a signal");
	TEST_ASSERT_EQ(vcpu_get_reg(vcpu, TEST_AIA_IPRIO1_REG), TEST_ROOT_IPRIO);
	kvm_vm_free(vm);
}

/* HS/VS share registers; L2 writes must dirty the software HS status bank. */
static unsigned long fp_vector_stage;
static volatile unsigned long fp_vector_seen[2] __attribute__((used));
extern void fp_vector_enter_l2(void);
extern char fp_vector_return[];

asm(
".pushsection .text\n"
".option push\n"
".option arch, +v\n"
".balign 4\n"
".global fp_vector_enter_l2\n"
"fp_vector_enter_l2:\n"
"  la t0, 1f\n"
"  csrw sepc, t0\n"
"  li t0, 0x180\n"
"  csrs 0x600, t0\n"
"  li t0, 0x100\n"
"  csrs sstatus, t0\n"
"  sret\n"
"1: la t1, fp_vector_seen\n"
"  fmv.x.d t0, f0\n"
"  sd t0, 0(t1)\n"
"  vmv.x.s t0, v0\n"
"  sd t0, 8(t1)\n"
"  li t0, 0x5678\n"
"  fmv.d.x f0, t0\n"
"  vmv.v.x v0, t0\n"
"  li t0, 5\n"
"  csrw vcsr, t0\n"
/* Disabling VS/FS must not hide the dirty shared state from L1. */
"  li t0, 0x6600\n"
"  csrc sstatus, t0\n"
"  la t1, fp_vector_stage\n"
"  li t0, 1\n"
"  sd t0, 0(t1)\n"
"  fence rw, rw\n"
"2: ld t0, 0(t1)\n"
"  li t2, 2\n"
"  bne t0, t2, 2b\n"
"  ebreak\n"
"3: j 3b\n"
".global fp_vector_return\n"
"fp_vector_return:\n"
"  ret\n"
".option pop\n"
".popsection\n"
);

static void fp_vector_trap(struct pt_regs *regs)
{
	GUEST_ASSERT_EQ(regs->cause, EXC_BREAKPOINT);
	GUEST_ASSERT_EQ(regs->status & SR_FS, SR_FS_DIRTY);
	GUEST_ASSERT_EQ(regs->status & SR_VS, SR_VS_DIRTY);
	GUEST_ASSERT_EQ(csr_read(CSR_VSSTATUS) & (SR_FS | SR_VS), 0);
	csr_clear(CSR_HSTATUS, HSTATUS_SPV);
	regs->status |= SR_SPP;
	regs->epc = (unsigned long)fp_vector_return;
}

static void guest_fp_vector(void)
{
	unsigned long fp, vector;
	int i;

	csr_write(CSR_HEDELEG, 0);
	csr_write(CSR_HGATP, 0);
	csr_write(CSR_VSATP, csr_read(CSR_SATP));
	csr_write(CSR_VSSTATUS, SR_SPP | SR_SPIE | SR_FS_CLEAN | SR_VS_CLEAN);
	csr_set(CSR_SSTATUS, SR_FS | SR_VS);
	asm volatile(".option push\n.option arch, +v\n"
		     "fmv.d.x f0, %0\n"
		     "vsetivli zero, 1, e64, m1, tu, mu\n"
		     "vmv.v.x v0, %0\n.option pop"
		     : : "r" (0x1234UL) : "f0", "memory");
	csr_clear(CSR_SSTATUS, SR_FS | SR_VS);
	csr_set(CSR_SSTATUS, SR_FS_CLEAN | SR_VS_CLEAN);
	fp_vector_enter_l2();
	GUEST_ASSERT_EQ(fp_vector_seen[0], 0x1234);
	GUEST_ASSERT_EQ(fp_vector_seen[1], 0x1234);
	for (i = 0; i < 2; i++) {
		asm volatile(".option push\n.option arch, +v\n"
			     "fmv.x.d %0, f0\nvmv.x.s %1, v0\n.option pop"
			     : "=r" (fp), "=r" (vector));
		GUEST_ASSERT_EQ(fp, 0x5678);
		GUEST_ASSERT_EQ(vector, 0x5678);
		GUEST_ASSERT_EQ(csr_read(CSR_VL), 1);
		GUEST_ASSERT_EQ(csr_read(CSR_VTYPE), 24);
		GUEST_ASSERT_EQ(csr_read(CSR_VCSR), 5);
		GUEST_SYNC(i);
	}
	GUEST_DONE();
}

static void test_fp_vector(void)
{
	struct kvm_vm *vm = vm_create(1);
	struct kvm_vcpu *vcpu;
	struct sigaction sa = { .sa_handler = aia_context_alarm }, old_sa;
	struct itimerval timer = { .it_interval.tv_usec = 50000,
				  .it_value.tv_usec = 50000 };
	struct itimerval stopped = {};
	unsigned long *stage;
	struct ucall uc;
	bool interrupted_l2 = false;
	int ret, syncs = 0;

	vm_enable_cap(vm, KVM_CAP_RISCV_NESTED, 0);
	vcpu = vm_vcpu_add(vm, 0, guest_fp_vector);
	if (!__vcpu_has_isa_ext(vcpu, KVM_RISCV_ISA_EXT_V) ||
	    !__vcpu_has_isa_ext(vcpu, KVM_RISCV_ISA_EXT_D)) {
		print_skip("nested FP/vector context test needs D and V");
		kvm_vm_free(vm);
		return;
	}
	vm_init_vector_tables(vm);
	vcpu_init_vector_tables(vcpu);
	vm_install_exception_handler(vm, EXC_BREAKPOINT, fp_vector_trap);
	stage = addr_gva2hva(vm, (vm_vaddr_t)&fp_vector_stage);
	TEST_ASSERT(!sigaction(SIGALRM, &sa, &old_sa), "sigaction failed");
	TEST_ASSERT(!setitimer(ITIMER_REAL, &timer, NULL), "setitimer failed");
	for (;;) {
		ret = __vcpu_run(vcpu);
		if (ret == -1 && errno == EINTR) {
			if (READ_ONCE(*stage) == 1) {
				interrupted_l2 = true;
				WRITE_ONCE(*stage, 2);
			}
			continue;
		}
		TEST_ASSERT_EQ(ret, 0);
		TEST_ASSERT_KVM_EXIT_REASON(vcpu, UCALL_EXIT_REASON);
		if (get_ucall(vcpu, &uc) == UCALL_ABORT)
			REPORT_GUEST_ASSERT(uc);
		if (uc.cmd == UCALL_SYNC) {
			TEST_ASSERT_EQ(uc.args[1], syncs++);
			continue;
		}
		TEST_ASSERT_EQ(uc.cmd, UCALL_DONE);
		break;
	}
	TEST_ASSERT(!setitimer(ITIMER_REAL, &stopped, NULL), "stop timer failed");
	TEST_ASSERT(!sigaction(SIGALRM, &old_sa, NULL), "restore sigaction failed");
	TEST_ASSERT(interrupted_l2, "L2 never exited for a signal");
	TEST_ASSERT_EQ(syncs, 2);
	puts("nested shared FP/vector state and dirty tracking: PASS");
	kvm_vm_free(vm);
}

/* Exercise preemption while L2's pending state is switched back to L1. */
#define IRQ_BANK_ROUNDS 4096
#define TEST_ROOT_SIP_REG \
	(KVM_REG_RISCV | KVM_REG_SIZE_ULONG | KVM_REG_RISCV_CSR | \
	 KVM_REG_RISCV_CSR_GENERAL | KVM_REG_RISCV_CSR_REG(sip))

extern void irq_bank_enter_l2(void);
extern char irq_bank_return[];

asm(
".pushsection .text\n"
".balign 4\n"
".global irq_bank_enter_l2\n"
"irq_bank_enter_l2:\n"
"  la t0, 1f\n"
"  csrw sepc, t0\n"
"  li t0, 0x180\n"
"  csrs 0x600, t0\n"
"  li t0, 0x100\n"
"  csrs sstatus, t0\n"
"  sret\n"
"1: ebreak\n"
"2: j 2b\n"
".global irq_bank_return\n"
"irq_bank_return:\n"
"  ret\n"
".popsection\n"
);

static void irq_bank_trap(struct pt_regs *regs)
{
	GUEST_ASSERT(csr_read(CSR_HSTATUS) & HSTATUS_SPV);
	GUEST_ASSERT_EQ(regs->cause, EXC_BREAKPOINT);
	GUEST_ASSERT_EQ(csr_read(CSR_HVIP) &
			(BIT(IRQ_VS_SOFT) | BIT(IRQ_VS_TIMER) | BIT(IRQ_VS_EXT)),
			BIT(IRQ_VS_EXT));
	GUEST_ASSERT_EQ(csr_read(CSR_HVIPRIO1), TEST_NESTED_IPRIO);
	GUEST_ASSERT_EQ(csr_read(CSR_SIP) & BIT(IRQ_S_EXT), 0);
	csr_clear(CSR_HSTATUS, HSTATUS_SPV);
	regs->status |= SR_SPP;
	regs->epc = (unsigned long)irq_bank_return;
}

static void guest_irq_bank(void)
{
	csr_write(CSR_HEDELEG, 0);
	csr_write(CSR_HGATP, 0);
	csr_write(CSR_VSATP, csr_read(CSR_SATP));
	csr_write(CSR_VSSTATUS, SR_SPP | SR_SPIE);
	csr_write(CSR_VSIE, 0);
	csr_write(CSR_SIE, 0);
	csr_write(CSR_HVIP, BIT(IRQ_VS_EXT));
	csr_write(CSR_HVIPRIO1, TEST_NESTED_IPRIO);
	for (unsigned long i = 0; i < IRQ_BANK_ROUNDS; i++) {
		irq_bank_enter_l2();
		GUEST_SYNC(i);
	}
	GUEST_DONE();
}

static void test_irq_bank(void)
{
	struct kvm_vm *vm = vm_create(1);
	struct kvm_vcpu *vcpu;
	struct sigaction sa = { .sa_handler = aia_context_alarm }, old_sa;
	struct itimerval timer = { .it_interval.tv_usec = 100,
				  .it_value.tv_usec = 100 };
	struct itimerval stopped = {};
	struct ucall uc;
	unsigned long syncs = 0, signals = 0;
	int ret;

	vm_enable_cap(vm, KVM_CAP_RISCV_NESTED, 0);
	vcpu = vm_vcpu_add(vm, 0, guest_irq_bank);
	if (!__vcpu_has_isa_ext(vcpu, KVM_RISCV_ISA_EXT_SSAIA)) {
		print_skip("nested interrupt bank test needs Ssaia");
		kvm_vm_free(vm);
		return;
	}
	vcpu_set_reg(vcpu, TEST_AIA_IPRIO1_REG, TEST_ROOT_IPRIO);
	vm_init_vector_tables(vm);
	vcpu_init_vector_tables(vcpu);
	vm_install_exception_handler(vm, EXC_BREAKPOINT, irq_bank_trap);
	TEST_ASSERT(!sigaction(SIGALRM, &sa, &old_sa), "sigaction failed");
	TEST_ASSERT(!setitimer(ITIMER_REAL, &timer, NULL), "setitimer failed");
	for (;;) {
		ret = __vcpu_run(vcpu);
		if (ret == -1 && errno == EINTR) {
			signals++;
			continue;
		}
		TEST_ASSERT_EQ(ret, 0);
		TEST_ASSERT_KVM_EXIT_REASON(vcpu, UCALL_EXIT_REASON);
		if (get_ucall(vcpu, &uc) == UCALL_ABORT)
			REPORT_GUEST_ASSERT(uc);
		TEST_ASSERT_EQ(vcpu_get_reg(vcpu, TEST_ROOT_SIP_REG) & BIT(IRQ_S_EXT), 0);
		TEST_ASSERT_EQ(vcpu_get_reg(vcpu, TEST_AIA_IPRIO1_REG), TEST_ROOT_IPRIO);
		if (uc.cmd == UCALL_SYNC) {
			TEST_ASSERT_EQ(uc.args[1], syncs++);
			continue;
		}
		TEST_ASSERT_EQ(uc.cmd, UCALL_DONE);
		break;
	}
	TEST_ASSERT(!setitimer(ITIMER_REAL, &stopped, NULL), "stop timer failed");
	TEST_ASSERT(!sigaction(SIGALRM, &old_sa, NULL), "restore sigaction failed");
	TEST_ASSERT(signals, "no signal interrupted the bank-switch workload");
	TEST_ASSERT_EQ(syncs, IRQ_BANK_ROUNDS);
	puts("nested interrupt bank switching under preemption: PASS");
	kvm_vm_free(vm);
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
	test_aia(KVM_DEV_RISCV_AIA_MODE_EMUL);
	test_aia(KVM_DEV_RISCV_AIA_MODE_HWACCEL);
	test_aia_context();
	test_fp_vector();
	test_irq_bank();
	return 0;
}
