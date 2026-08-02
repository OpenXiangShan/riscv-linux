// SPDX-License-Identifier: GPL-2.0
#include <linux/kvm_host.h>

#include <asm/csr.h>
#include <asm/kvm_mmu.h>
#include <asm/kvm_nacl.h>
#include <asm/kvm_tlb.h>
#include <asm/timex.h>

#define KVM_RISCV_MSTATUS_MPP_SHIFT	11
#define KVM_RISCV_MSTATUS_MPRV		BIT(17)
#define KVM_RISCV_MSTATUS_GVA		BIT(38)
#define KVM_RISCV_MSTATUS_MPV		BIT(39)
#define KVM_RISCV_CSR_MTINST		0x34a
#define KVM_RISCV_CSR_MTVAL2		0x34b
#define KVM_RISCV_CSR_PMPCFG2		0x3a2
#define KVM_RISCV_CSR_MHPMCOUNTER3	0xb03
#define KVM_RISCV_CSR_MHPMEVENT3	0x323
#define KVM_RISCV_CSR_MHPMEVENT31	0x33f
#define KVM_RISCV_CSR_MSTATEEN1		0x30d
#define KVM_RISCV_CSR_MSTATEEN2		0x30e
#define KVM_RISCV_CSR_MSTATEEN3		0x30f
#define KVM_RISCV_CSR_HSTATEEN1		0x60d
#define KVM_RISCV_CSR_HSTATEEN2		0x60e
#define KVM_RISCV_CSR_HSTATEEN3		0x60f
#define KVM_RISCV_CSR_SSTATEEN1		0x10d
#define KVM_RISCV_CSR_SSTATEEN2		0x10e
#define KVM_RISCV_CSR_SSTATEEN3		0x10f
#define KVM_RISCV_MISA_B		BIT('b' - 'a')
#define KVM_RISCV_MISA_G		BIT('g' - 'a')
#define KVM_RISCV_MISA_S		BIT('s' - 'a')
#define KVM_RISCV_MISA_U		BIT('u' - 'a')
#ifdef CONFIG_64BIT
#define KVM_RISCV_MSTATUS_XLEN		(BIT(33) | BIT(35))
#define KVM_RISCV_MISA_MXL		(2UL << 62)
#else
#define KVM_RISCV_MSTATUS_XLEN		0UL
#define KVM_RISCV_MISA_MXL		(1UL << 30)
#endif

#define KVM_RISCV_MIP_S_MASK		(BIT(IRQ_S_SOFT) | \
					 BIT(IRQ_S_TIMER) | BIT(IRQ_S_EXT))
#define KVM_RISCV_MIDELEG_MASK		0x3666UL
#define KVM_RISCV_MCOUNTINHIBIT_MASK	~BIT(1)
#define KVM_RISCV_COUNTEREN_MASK	GENMASK(31, 0)
#define KVM_RISCV_MMODE_PMP_GRANULARITY	4096UL
#define KVM_RISCV_MMODE_PMP_TOR_MASK \
	((KVM_RISCV_MMODE_PMP_GRANULARITY >> 2) - 1)
#define KVM_RISCV_MMODE_PMP_NAPOT_MASK \
	((KVM_RISCV_MMODE_PMP_GRANULARITY >> 3) - 1)
/* Match the architectural/QEMU delegable exception set. */
#define KVM_RISCV_MEDELEG_MASK		(BIT(EXC_INST_MISALIGNED) | \
					 BIT(EXC_INST_ACCESS) | \
					 BIT(EXC_INST_ILLEGAL) | \
					 BIT(EXC_BREAKPOINT) | \
					 BIT(EXC_LOAD_MISALIGNED) | \
					 BIT(EXC_LOAD_ACCESS) | \
					 BIT(EXC_STORE_MISALIGNED) | \
					 BIT(EXC_STORE_ACCESS) | \
					 BIT(EXC_SYSCALL) | BIT(EXC_HYPERVISOR_SYSCALL) | \
					 BIT(EXC_SUPERVISOR_SYSCALL) | BIT(19) | \
					 BIT(EXC_INST_PAGE_FAULT) | \
					 BIT(EXC_LOAD_PAGE_FAULT) | \
					 BIT(EXC_STORE_PAGE_FAULT) | BIT(18) | \
					 BIT(EXC_INST_GUEST_PAGE_FAULT) | \
					 BIT(EXC_LOAD_GUEST_PAGE_FAULT) | \
					 BIT(EXC_VIRTUAL_INST_FAULT) | \
					 BIT(EXC_STORE_GUEST_PAGE_FAULT))

static unsigned long mmode_rmw(unsigned long old, unsigned long new_val,
			       unsigned long wr_mask)
{
	return (old & ~wr_mask) | (new_val & wr_mask);
}

static u8 mmode_pmpcfg_entry(struct kvm_vcpu_mmode *m, unsigned int index)
{
	unsigned long cfg = index < 8 ? m->pmpcfg0 : m->pmpcfg2;

	return cfg >> ((index & 7) * 8);
}

static unsigned long mmode_pmpcfg_rmw(unsigned long old,
				      unsigned long new_val,
				      unsigned long wr_mask)
{
	unsigned long value = mmode_rmw(old, new_val, wr_mask);
	unsigned int i;

	for (i = 0; i < 8; i++) {
		unsigned int shift = i * 8;
		unsigned long byte_mask = 0xffUL << shift;

		if (old & (0x80UL << shift))
			value = (value & ~byte_mask) | (old & byte_mask);
	}

	return value;
}

static bool mmode_pmpaddr_locked(struct kvm_vcpu_mmode *m,
				 unsigned int index)
{
	u8 cfg = mmode_pmpcfg_entry(m, index);

	if (cfg & PMP_L)
		return true;
	if (index + 1 < ARRAY_SIZE(m->pmpaddr)) {
		cfg = mmode_pmpcfg_entry(m, index + 1);
		if ((cfg & (PMP_L | PMP_A)) == (PMP_L | PMP_A_TOR))
			return true;
	}

	return false;
}

static unsigned long mmode_pmpaddr_readback(struct kvm_vcpu_mmode *m,
					    unsigned int index)
{
	unsigned long addr = m->pmpaddr[index];
	u8 cfg = mmode_pmpcfg_entry(m, index);

	switch (cfg & PMP_A) {
	case PMP_A_NA4:
		return addr;
	case PMP_A_NAPOT:
		return addr | KVM_RISCV_MMODE_PMP_NAPOT_MASK;
	case PMP_A_TOR:
	case 0:
	default:
		return addr & ~KVM_RISCV_MMODE_PMP_TOR_MASK;
	}
}

static unsigned long mmode_merge_live_fs_vs(unsigned long old,
					    unsigned long live)
{
	return max(old & SR_FS, live & SR_FS) |
	       max(old & SR_VS, live & SR_VS);
}

static void mmode_install_fs_vs(struct kvm_vcpu *vcpu, unsigned long fs_vs)
{
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;
	unsigned long vsstatus;

	fs_vs &= SR_FS_VS;
	m->mstatus = (m->mstatus & ~SR_FS_VS) | fs_vs;

	vsstatus = ncsr_read(CSR_VSSTATUS) & ~SR_FS_VS;
	ncsr_write(CSR_VSSTATUS, vsstatus | fs_vs);
}

static void mmode_snapshot_fs_vs(struct kvm_vcpu *vcpu)
{
	struct kvm_cpu_context *cntx = &vcpu->arch.guest_context;
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;
	unsigned long fs_vs;

	fs_vs = m->mstatus;
	if (!m->active)
		fs_vs = mmode_merge_live_fs_vs(fs_vs, cntx->sstatus);
	fs_vs = mmode_merge_live_fs_vs(fs_vs, ncsr_read(CSR_VSSTATUS));
	mmode_install_fs_vs(vcpu, fs_vs);
}

static bool __kvm_riscv_vcpu_mmode_pmp_check(struct kvm_vcpu *vcpu,
					     unsigned long addr,
					     unsigned long size, u8 access,
					     unsigned long mode)
{
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;
	unsigned long last, start, end, previous = 0;
	unsigned int i;

	if (!size)
		return false;
	last = addr + size - 1;
	if (last < addr)
		return false;

	for (i = 0; i < ARRAY_SIZE(m->pmpaddr); i++) {
		u8 cfg = mmode_pmpcfg_entry(m, i);
		unsigned long pmpaddr = mmode_pmpaddr_readback(m, i);
		bool first_match, last_match;

		switch (cfg & PMP_A) {
		case 0:
			previous = pmpaddr;
			continue;
		case PMP_A_TOR:
			if (previous >= pmpaddr) {
				previous = pmpaddr;
				continue;
			}
			start = previous << 2;
			end = (pmpaddr << 2) - 1;
			break;
		case PMP_A_NA4:
			start = pmpaddr << 2;
			end = start + 3;
			break;
		case PMP_A_NAPOT:
			pmpaddr = (pmpaddr << 2) | 0x3;
			start = pmpaddr & (pmpaddr + 1);
			end = pmpaddr | (pmpaddr + 1);
			break;
		default:
			return false;
		}
		previous = pmpaddr;
		first_match = addr >= start && addr <= end;
		last_match = last >= start && last <= end;
		if (first_match != last_match)
			return false;
		if (!first_match)
			continue;
		if (mode == KVM_RISCV_MODE_M && !(cfg & PMP_L))
			return true;
		return (cfg & access) == access;
	}

	return mode == KVM_RISCV_MODE_M;
}

bool kvm_riscv_vcpu_mmode_pmp_check_mode(struct kvm_vcpu *vcpu,
					 unsigned long addr,
					 unsigned long size, u8 access,
					 unsigned long mode)
{
	return __kvm_riscv_vcpu_mmode_pmp_check(vcpu, addr, size, access,
						mode);
}

bool kvm_riscv_vcpu_mmode_pmp_check(struct kvm_vcpu *vcpu,
				    unsigned long addr,
				    unsigned long size, u8 access)
{
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;
	unsigned long mpp = (m->mstatus & SR_MPP) >>
			    KVM_RISCV_MSTATUS_MPP_SHIFT;

	return __kvm_riscv_vcpu_mmode_pmp_check(vcpu, addr, size, access,
						mpp);
}

static unsigned long mmode_misa(struct kvm_vcpu *vcpu)
{
	const unsigned long *isa = vcpu->arch.isa;
	unsigned long misa = vcpu->arch.isa[0] & GENMASK(25, 0);

	if (riscv_isa_extension_available(isa, ZBA) &&
	    riscv_isa_extension_available(isa, ZBB) &&
	    riscv_isa_extension_available(isa, ZBS))
		misa |= KVM_RISCV_MISA_B;
	if ((misa & (BIT('i' - 'a') | BIT('m' - 'a') |
		     BIT('a' - 'a') | BIT('f' - 'a') |
		     BIT('d' - 'a'))) ==
	    (BIT('i' - 'a') | BIT('m' - 'a') | BIT('a' - 'a') |
	     BIT('f' - 'a') | BIT('d' - 'a')) &&
	    riscv_isa_extension_available(isa, ZICSR) &&
	    riscv_isa_extension_available(isa, ZIFENCEI))
		misa |= KVM_RISCV_MISA_G;

	/* S/U are implicit KVM modes and are not tracked in the ISA bitmap. */
	misa |= KVM_RISCV_MISA_S | KVM_RISCV_MISA_U;
	if (!vcpu->kvm->arch.nested)
		misa &= ~BIT(RISCV_ISA_EXT_h);
	return misa | KVM_RISCV_MISA_MXL;
}

static unsigned long mmode_supported_envcfg(struct kvm_vcpu *vcpu)
{
	const unsigned long *isa = vcpu->arch.isa;
	unsigned long supported = 0;

	if (riscv_isa_extension_available(isa, SVPBMT))
		supported |= ENVCFG_PBMTE;
	if (riscv_isa_extension_available(isa, SSTC))
		supported |= ENVCFG_STCE;
	if (riscv_isa_extension_available(isa, ZICBOM))
		supported |= ENVCFG_CBIE | ENVCFG_CBCFE;
	if (riscv_isa_extension_available(isa, ZICBOZ))
		supported |= ENVCFG_CBZE;
	if (riscv_isa_extension_available(isa, SVADU) &&
	    !riscv_isa_extension_available(isa, SVADE))
		supported |= ENVCFG_ADUE;

	return supported;
}

unsigned long kvm_riscv_vcpu_mmode_hedeleg(struct kvm_vcpu *vcpu)
{
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;
	unsigned long hedeleg;

	if (!vcpu->kvm->arch.m_mode || m->active)
		return 0;

	hedeleg = m->medeleg & KVM_RISCV_MEDELEG_MASK;
	/* Physical VS is the virtual M-mode guest's S-mode outside L2. */
	if (!kvm_riscv_vcpu_hmode_active(vcpu))
		hedeleg &= ~BIT(EXC_SUPERVISOR_SYSCALL);
	return hedeleg;
}

unsigned long kvm_riscv_vcpu_mmode_hideleg(struct kvm_vcpu *vcpu)
{
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;
	unsigned long hideleg = 0;

	if (!vcpu->kvm->arch.m_mode || m->active)
		return 0;
	if (m->mideleg & BIT(IRQ_S_SOFT))
		hideleg |= BIT(IRQ_VS_SOFT);
	if (m->mideleg & BIT(IRQ_S_TIMER))
		hideleg |= BIT(IRQ_VS_TIMER);
	if (m->mideleg & BIT(IRQ_S_EXT))
		hideleg |= BIT(IRQ_VS_EXT);
	return hideleg;
}

unsigned long kvm_riscv_vcpu_mmode_hcounteren(struct kvm_vcpu *vcpu)
{
	if (!vcpu->kvm->arch.m_mode || vcpu->arch.mmode.active)
		return 0;

	return vcpu->arch.mmode.mcounteren & KVM_RISCV_COUNTEREN_MASK;
}

static void mmode_sync_delegation(struct kvm_vcpu *vcpu)
{
	struct kvm_vcpu_config *cfg = &vcpu->arch.cfg;

	cfg->hedeleg = kvm_riscv_vcpu_mmode_hedeleg(vcpu);
	cfg->hideleg = kvm_riscv_vcpu_mmode_hideleg(vcpu);

	ncsr_write(CSR_HEDELEG, cfg->hedeleg);
	ncsr_write(CSR_HIDELEG, cfg->hideleg);
}

static void mmode_sync_counteren(struct kvm_vcpu *vcpu)
{
	vcpu->arch.cfg.hcounteren =
		kvm_riscv_vcpu_mmode_hcounteren(vcpu);
	ncsr_write(CSR_HCOUNTEREN, vcpu->arch.cfg.hcounteren);
}

static void mmode_sync_scounteren(struct kvm_vcpu *vcpu)
{
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;

	vcpu->arch.guest_csr.scounteren = m->scounteren;
	ncsr_write(CSR_SCOUNTEREN, m->scounteren);
}

static void mmode_set_vsatp(struct kvm_vcpu *vcpu, unsigned long vsatp)
{
	unsigned long old_hw_vsatp = ncsr_read(CSR_VSATP);

	if (vcpu->arch.guest_csr.vsatp == vsatp &&
	    old_hw_vsatp == vsatp)
		return;

	ncsr_write(CSR_VSATP, vsatp);
	vcpu->arch.guest_csr.vsatp = vsatp;
	kvm_riscv_hfence_vvma_all_process(vcpu);
}

static void mmode_sync_mprv(struct kvm_vcpu *vcpu)
{
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;

	if (!m->active)
		return;

	/*
	 * Hardware VSATP translates both instruction and data accesses, while
	 * architectural MPRV affects data accesses only.  Keep instruction
	 * fetches Bare and emulate faulting MPRV loads/stores with HLV/HSV.  Drop
	 * existing G-stage mappings when the effective privilege changes so a
	 * previously mapped bare GPA cannot bypass the software PMP check.
	 */
	mmode_set_vsatp(vcpu, 0);
	kvm_riscv_mmu_flush(vcpu);
}

static void mmode_sync_s_interrupt(struct kvm_vcpu *vcpu)
{
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;
	bool deliver;

	deliver = !m->active && (m->mideleg & BIT(IRQ_S_SOFT)) &&
		  (m->mip & BIT(IRQ_S_SOFT));
	if (deliver)
		kvm_riscv_vcpu_set_interrupt(vcpu, IRQ_VS_SOFT);
	else
		kvm_riscv_vcpu_unset_interrupt(vcpu, IRQ_VS_SOFT);

	deliver = !m->active && (m->mideleg & BIT(IRQ_S_TIMER)) &&
		  (m->mip & BIT(IRQ_S_TIMER));
	if (deliver)
		kvm_riscv_vcpu_set_interrupt(vcpu, IRQ_VS_TIMER);
	else
		kvm_riscv_vcpu_unset_interrupt(vcpu, IRQ_VS_TIMER);

	/* HIDELEG can change before the next KVM_RUN iteration. */
	kvm_riscv_vcpu_flush_interrupts(vcpu);
	ncsr_write(CSR_HVIP, vcpu->arch.guest_csr.hvip);
}

static unsigned long mmode_vs_csr_read(unsigned int csr_num)
{
	switch (csr_num) {
	case CSR_VSSTATUS:
		return ncsr_read(CSR_VSSTATUS);
	case CSR_VSIE:
		return ncsr_read(CSR_VSIE);
	case CSR_VSTVEC:
		return ncsr_read(CSR_VSTVEC);
	case CSR_VSSCRATCH:
		return ncsr_read(CSR_VSSCRATCH);
	case CSR_VSEPC:
		return ncsr_read(CSR_VSEPC);
	case CSR_VSCAUSE:
		return ncsr_read(CSR_VSCAUSE);
	case CSR_VSTVAL:
		return ncsr_read(CSR_VSTVAL);
	case CSR_VSIP:
		return ncsr_read(CSR_VSIP);
	default:
		return 0;
	}
}

static void mmode_vs_csr_write(unsigned int csr_num, unsigned long val)
{
	switch (csr_num) {
	case CSR_VSSTATUS:
		ncsr_write(CSR_VSSTATUS, val);
		break;
	case CSR_VSIE:
		ncsr_write(CSR_VSIE, val);
		break;
	case CSR_VSTVEC:
		ncsr_write(CSR_VSTVEC, val);
		break;
	case CSR_VSSCRATCH:
		ncsr_write(CSR_VSSCRATCH, val);
		break;
	case CSR_VSEPC:
		ncsr_write(CSR_VSEPC, val);
		break;
	case CSR_VSCAUSE:
		ncsr_write(CSR_VSCAUSE, val);
		break;
	case CSR_VSTVAL:
		ncsr_write(CSR_VSTVAL, val);
		break;
	case CSR_VSIP:
		ncsr_write(CSR_VSIP, val & VSIP_VALID_MASK);
		break;
	}
}

void kvm_riscv_vcpu_mmode_set_active(struct kvm_vcpu *vcpu, bool active)
{
	vcpu->arch.mmode.active = active;
	if (active)
		vcpu->arch.guest_context.hstatus |= HSTATUS_VTVM;
	else
		vcpu->arch.guest_context.hstatus &= ~HSTATUS_VTVM;
}

bool kvm_riscv_vcpu_mmode_mprv_active(struct kvm_vcpu *vcpu)
{
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;
	unsigned long mpp;

	if (!vcpu->kvm->arch.m_mode || !m->active ||
	    !(m->mstatus & KVM_RISCV_MSTATUS_MPRV))
		return false;

	mpp = (m->mstatus & SR_MPP) >> KVM_RISCV_MSTATUS_MPP_SHIFT;
	return mpp != KVM_RISCV_MODE_M;
}

bool kvm_riscv_vcpu_mmode_mprv_virtual(struct kvm_vcpu *vcpu)
{
	return vcpu->kvm->arch.nested &&
		kvm_riscv_vcpu_mmode_mprv_active(vcpu) &&
		(vcpu->arch.mmode.mstatus & KVM_RISCV_MSTATUS_MPV);
}

bool kvm_riscv_vcpu_mmode_exception_delegated(struct kvm_vcpu *vcpu,
						       unsigned long cause)
{
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;

	if (!vcpu->kvm->arch.m_mode || m->active ||
	    (cause & CAUSE_IRQ_FLAG) || cause >= BITS_PER_LONG)
		return false;

	return m->medeleg & BIT(cause);
}

void kvm_riscv_vcpu_mmode_reset(struct kvm_vcpu *vcpu)
{
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;

	memset(m, 0, sizeof(*m));
	if (!vcpu->kvm->arch.m_mode)
		return;

	kvm_riscv_vcpu_mmode_set_active(vcpu, true);
	m->mstatus = (KVM_RISCV_MODE_M << KVM_RISCV_MSTATUS_MPP_SHIFT) |
		     KVM_RISCV_MSTATUS_XLEN;
	vcpu->arch.cfg.hcounteren = 0;
	vcpu->arch.cfg.hedeleg = 0;
	vcpu->arch.cfg.hideleg = 0;
}

int kvm_riscv_vcpu_mmode_csr_rmw(struct kvm_vcpu *vcpu,
					 unsigned int csr_num,
					 unsigned long *val,
					 unsigned long new_val,
					 unsigned long wr_mask)
{
	struct kvm_vcpu_config *cfg = &vcpu->arch.cfg;
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;
	unsigned long old, supported, *reg = NULL;
	unsigned int pmp_index;

	if (!m->active)
		return KVM_INSN_ILLEGAL_TRAP;

	/*
	 * M-mode accesses H and VS CSRs directly.  Keep those CSRs in the
	 * software nested-H banks so that entering L2 does not overwrite them
	 * with the L1 HS bank currently installed in hardware VS CSRs.
	 */
	if (vcpu->kvm->arch.nested &&
	    ((csr_num & 0xf00) == 0x200 ||
	     (csr_num & 0xf00) == 0x600 || csr_num == CSR_HGEIP)) {
		return kvm_riscv_vcpu_hmode_csr_rmw(vcpu, csr_num, val,
						      new_val, wr_mask);
	}

	switch (csr_num) {
	case CSR_MSTATUS:
		mmode_snapshot_fs_vs(vcpu);
		old = m->mstatus;
		*val = old;
		m->mstatus = mmode_rmw(old, new_val, wr_mask);
		m->mstatus &= ~KVM_RISCV_MSTATUS_XLEN;
		m->mstatus |= KVM_RISCV_MSTATUS_XLEN;
		if (((old ^ m->mstatus) &
		     (KVM_RISCV_MSTATUS_MPRV | SR_MPP)) &&
		    ((old | m->mstatus) & KVM_RISCV_MSTATUS_MPRV))
			mmode_sync_mprv(vcpu);
		mmode_install_fs_vs(vcpu, m->mstatus);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_MISA:
		*val = mmode_misa(vcpu);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_MVENDORID:
		*val = vcpu->arch.mvendorid;
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_MARCHID:
		*val = vcpu->arch.marchid;
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_MIMPID:
		*val = vcpu->arch.mimpid;
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_MHARTID:
		*val = vcpu->vcpu_id;
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_MCONFIGPTR:
	case CSR_MSECCFG:
		*val = 0;
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_MENVCFG:
		supported = mmode_supported_envcfg(vcpu);
		*val = m->menvcfg;
		m->menvcfg = mmode_rmw(m->menvcfg, new_val, wr_mask) & supported;
		cfg->henvcfg = m->menvcfg;
		ncsr_write(CSR_HENVCFG, cfg->henvcfg);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_MCOUNTEREN:
		*val = m->mcounteren;
		m->mcounteren = mmode_rmw(m->mcounteren, new_val, wr_mask) &
				 KVM_RISCV_COUNTEREN_MASK;
		mmode_sync_counteren(vcpu);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_MSTATEEN0:
		*val = m->mstateen0;
		m->mstateen0 = mmode_rmw(m->mstateen0, new_val, wr_mask) |
				   cfg->hstateen0;
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case KVM_RISCV_CSR_MSTATEEN1:
		reg = &m->mstateen1;
		break;
	case KVM_RISCV_CSR_MSTATEEN2:
		reg = &m->mstateen2;
		break;
	case KVM_RISCV_CSR_MSTATEEN3:
		reg = &m->mstateen3;
		break;
	case KVM_RISCV_CSR_MHPMCOUNTER3 ... 0xb1f:
		reg = &m->mhpmcounter[csr_num - KVM_RISCV_CSR_MHPMCOUNTER3];
		break;
	case KVM_RISCV_CSR_MHPMEVENT3 ... KVM_RISCV_CSR_MHPMEVENT31:
		reg = &m->mhpmevent[csr_num - KVM_RISCV_CSR_MHPMEVENT3];
		break;
	case CSR_MCOUNTINHIBIT:
		reg = &m->mcountinhibit;
		break;
	case KVM_RISCV_CSR_MTINST:
		reg = &m->mtinst;
		break;
	case KVM_RISCV_CSR_MTVAL2:
		reg = &m->mtval2;
		break;
	case CSR_HSTATUS:
		reg = &m->hstatus;
		break;
	case CSR_HCOUNTEREN:
		/*
		 * HCOUNTEREN is the HS-level counter-enable state that gates
		 * VS/VU counter CSR access.  Software M-mode executes with the
		 * nested HS bank inactive, so keep M-mode HCOUNTEREN accesses in
		 * hmode.hcounteren where hmode_sync_controls() will pick them up
		 * before entering a virtualized S/U context.
		 */
		*val = vcpu->arch.hmode.hcounteren;
		vcpu->arch.hmode.hcounteren =
			mmode_rmw(vcpu->arch.hmode.hcounteren, new_val,
				  wr_mask) & KVM_RISCV_COUNTEREN_MASK;
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_HEDELEG:
		reg = &m->hedeleg;
		break;
	case CSR_HIDELEG:
		reg = &m->hideleg;
		break;
	case CSR_HIE:
		reg = &m->hie;
		break;
	case CSR_HGATP:
		reg = &m->hgatp;
		break;
	case CSR_HTVAL:
		reg = &m->htval;
		break;
	case CSR_HTINST:
		reg = &m->htinst;
		break;
	case CSR_HTIMEDELTA:
		reg = &m->htimedelta;
		break;
	case CSR_HENVCFG:
		old = vcpu->arch.hmode.henvcfg;
		*val = old;
		wr_mask &= vcpu->arch.mmode.menvcfg;
		vcpu->arch.hmode.henvcfg = mmode_rmw(old, new_val, wr_mask);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_HSTATEEN0:
		old = vcpu->arch.hmode.hstateen0;
		*val = old;
		vcpu->arch.hmode.hstateen0 = mmode_rmw(old, new_val, wr_mask);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case KVM_RISCV_CSR_HSTATEEN1:
		old = vcpu->arch.hmode.hstateen1;
		*val = old;
		vcpu->arch.hmode.hstateen1 = mmode_rmw(old, new_val, wr_mask);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case KVM_RISCV_CSR_HSTATEEN2:
		old = vcpu->arch.hmode.hstateen2;
		*val = old;
		vcpu->arch.hmode.hstateen2 = mmode_rmw(old, new_val, wr_mask);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case KVM_RISCV_CSR_HSTATEEN3:
		old = vcpu->arch.hmode.hstateen3;
		*val = old;
		vcpu->arch.hmode.hstateen3 = mmode_rmw(old, new_val, wr_mask);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_HVIP:
		reg = &m->hvip;
		break;
	case CSR_STIMECMP:
		reg = &m->stimecmp;
		break;
	case CSR_VSTIMECMP:
		reg = &m->vstimecmp;
		break;
	case CSR_SATP:
		/*
		 * HSTATUS.VTVM traps the virtual M-mode payload's SATP access.
		 * Keep the requested value in the software M-mode context while
		 * hardware VSATP remains Bare for M-mode instruction fetches.  The
		 * shadow is installed only by mret to S/U (or temporarily by MPRV).
		 */
		old = m->vsatp;
		*val = old;
		if (wr_mask) {
			m->vsatp = mmode_rmw(old, new_val, wr_mask);
			m->vsatp_valid = true;
			mmode_sync_mprv(vcpu);
		}
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_SSTATUS:
	case CSR_SIE:
	case CSR_STVEC:
	case CSR_SSCRATCH:
	case CSR_SEPC:
	case CSR_SCAUSE:
	case CSR_STVAL:
	case CSR_SIP:
		csr_num += 0x100;
		old = mmode_vs_csr_read(csr_num);
		*val = old;
		supported = mmode_rmw(old, new_val, wr_mask);
		if (csr_num == CSR_VSEPC)
			supported &= ~1UL;
		if (csr_num == CSR_VSTVEC && (supported & 0x3) > 1)
			supported &= ~0x3UL;
		mmode_vs_csr_write(csr_num, supported);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_SCOUNTEREN:
		*val = m->scounteren;
		m->scounteren = mmode_rmw(m->scounteren, new_val, wr_mask) &
				 KVM_RISCV_COUNTEREN_MASK;
		mmode_sync_scounteren(vcpu);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_SENVCFG:
		reg = &m->senvcfg;
		break;
	case CSR_SSTATEEN0:
		reg = &m->sstateen0;
		break;
	case KVM_RISCV_CSR_SSTATEEN1:
		reg = &m->sstateen1;
		break;
	case KVM_RISCV_CSR_SSTATEEN2:
		reg = &m->sstateen2;
		break;
	case KVM_RISCV_CSR_SSTATEEN3:
		reg = &m->sstateen3;
		break;
	case CSR_VSATP:
		reg = &m->vsatp;
		m->vsatp_valid = true;
		break;
	case CSR_MCYCLE:
	case CSR_CYCLE:
	case CSR_TIME:
		*val = get_cycles();
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_MINSTRET:
	case CSR_INSTRET:
		*val = get_cycles();
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_MEPC:
		reg = &m->mepc;
		break;
	case CSR_MTVEC:
		reg = &m->mtvec;
		break;
	case CSR_MSCRATCH:
		reg = &m->mscratch;
		break;
	case CSR_MCAUSE:
		reg = &m->mcause;
		break;
	case CSR_MTVAL:
		reg = &m->mtval;
		break;
	case CSR_MEDELEG:
		*val = m->medeleg;
		m->medeleg = mmode_rmw(m->medeleg, new_val, wr_mask) &
			     KVM_RISCV_MEDELEG_MASK;
		mmode_sync_delegation(vcpu);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_MIDELEG:
		*val = m->mideleg;
		m->mideleg = mmode_rmw(m->mideleg, new_val, wr_mask) &
			     KVM_RISCV_MIDELEG_MASK;
		mmode_sync_delegation(vcpu);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_MIE:
		reg = &m->mie;
		break;
	case CSR_MIP:
		old = m->mip;
		*val = old;
		m->mip = mmode_rmw(old, new_val, wr_mask & KVM_RISCV_MIP_S_MASK);
		mmode_sync_s_interrupt(vcpu);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_VSSTATUS:
	case CSR_VSIE:
	case CSR_VSTVEC:
	case CSR_VSSCRATCH:
	case CSR_VSEPC:
	case CSR_VSCAUSE:
	case CSR_VSTVAL:
		old = mmode_vs_csr_read(csr_num);
		*val = old;
		supported = mmode_rmw(old, new_val, wr_mask);
		if (csr_num == CSR_VSEPC)
			supported &= ~1UL;
		if (csr_num == CSR_VSTVEC && (supported & 0x3) > 1)
			supported &= ~0x3UL;
		mmode_vs_csr_write(csr_num, supported);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_PMPCFG0:
		old = m->pmpcfg0;
		*val = old;
		m->pmpcfg0 = mmode_pmpcfg_rmw(old, new_val, wr_mask);
		if (old != m->pmpcfg0 && m->active)
			kvm_riscv_mmu_flush(vcpu);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case KVM_RISCV_CSR_PMPCFG2:
		old = m->pmpcfg2;
		*val = old;
		m->pmpcfg2 = mmode_pmpcfg_rmw(old, new_val, wr_mask);
		if (old != m->pmpcfg2 && m->active)
			kvm_riscv_mmu_flush(vcpu);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	case CSR_PMPADDR0 ... CSR_PMPADDR0 + 15:
		pmp_index = csr_num - CSR_PMPADDR0;
		old = m->pmpaddr[pmp_index];
		*val = mmode_pmpaddr_readback(m, pmp_index);
		if (!mmode_pmpaddr_locked(m, pmp_index))
			m->pmpaddr[pmp_index] =
				mmode_rmw(old, new_val, wr_mask);
		if (old != m->pmpaddr[pmp_index] && m->active)
			kvm_riscv_mmu_flush(vcpu);
		return KVM_INSN_CONTINUE_NEXT_SEPC;
	default:
		return KVM_INSN_ILLEGAL_TRAP;
	}

	*val = *reg;
	*reg = mmode_rmw(*reg, new_val, wr_mask);
	if (csr_num == CSR_MCOUNTINHIBIT)
		*reg &= KVM_RISCV_MCOUNTINHIBIT_MASK;
	if (csr_num == CSR_MEPC)
		m->mepc &= ~1UL;
	if (csr_num == CSR_MTVEC && (m->mtvec & 0x3) > 1)
		m->mtvec &= ~0x3UL;
	return KVM_INSN_CONTINUE_NEXT_SEPC;
}

int kvm_riscv_vcpu_mmode_mret(struct kvm_vcpu *vcpu)
{
	struct kvm_cpu_context *cntx = &vcpu->arch.guest_context;
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;
	unsigned long next_mode;
	bool next_virtual;

	if (!vcpu->kvm->arch.m_mode || !m->active)
		return KVM_INSN_ILLEGAL_TRAP;

	next_mode = (m->mstatus & SR_MPP) >> KVM_RISCV_MSTATUS_MPP_SHIFT;
	next_virtual = m->mstatus & KVM_RISCV_MSTATUS_MPV;
	if (next_mode != KVM_RISCV_MODE_M &&
	    next_mode != KVM_RISCV_MODE_S &&
	    next_mode != KVM_RISCV_MODE_U)
		return KVM_INSN_ILLEGAL_TRAP;

	mmode_snapshot_fs_vs(vcpu);
	if (m->mstatus & SR_MPIE)
		m->mstatus |= SR_MIE;
	else
		m->mstatus &= ~SR_MIE;
	m->mstatus |= SR_MPIE;
	m->mstatus &= ~SR_MPP;
	m->mstatus &= ~KVM_RISCV_MSTATUS_MPV;
	if (next_mode != KVM_RISCV_MODE_M)
		m->mstatus &= ~KVM_RISCV_MSTATUS_MPRV;

	kvm_riscv_vcpu_mmode_set_active(vcpu,
					next_mode == KVM_RISCV_MODE_M);
	if (!m->active) {
		mmode_set_vsatp(vcpu, m->vsatp_valid ? m->vsatp : 0);
	} else {
		mmode_sync_mprv(vcpu);
	}
	if (next_mode == KVM_RISCV_MODE_U)
		cntx->sstatus &= ~SR_SPP;
	else
		cntx->sstatus |= SR_SPP;
	cntx->sepc = m->mepc;
	mmode_sync_delegation(vcpu);
	mmode_sync_counteren(vcpu);
	mmode_sync_scounteren(vcpu);
	mmode_sync_s_interrupt(vcpu);
	if (!m->active && vcpu->kvm->arch.nested)
		kvm_riscv_vcpu_hmode_set_active(vcpu, next_virtual);

	return KVM_INSN_CONTINUE_SAME_SEPC;
}

static int kvm_riscv_vcpu_mmode_trap_raw(struct kvm_vcpu *vcpu,
					 unsigned long cause,
					 unsigned long tval,
					 unsigned long tinst,
					 unsigned long tval2,
					 bool tval_is_gva)
{
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;
	unsigned long previous_mode, trap_pc, vector = 0;
	bool previous_mprv_virtual, previous_virtual;

	if (!vcpu->kvm->arch.m_mode)
		return -EOPNOTSUPP;

	previous_mprv_virtual = kvm_riscv_vcpu_mmode_mprv_virtual(vcpu);
	previous_virtual = kvm_riscv_vcpu_hmode_active(vcpu);
	previous_mode = m->active ? KVM_RISCV_MODE_M :
		 ((vcpu->arch.guest_context.sstatus & SR_SPP) ?
		 KVM_RISCV_MODE_S : KVM_RISCV_MODE_U);
	trap_pc = vcpu->arch.guest_context.sepc;
	if (!m->active)
		mmode_snapshot_fs_vs(vcpu);
	if (previous_virtual)
		kvm_riscv_vcpu_hmode_set_active(vcpu, false);
	if (!m->active) {
		m->vsatp = ncsr_read(CSR_VSATP);
		m->vsatp_valid = true;
		mmode_set_vsatp(vcpu, 0);
	}
	m->mepc = trap_pc;
	m->mcause = cause;
	m->mtval = tval;
	m->mtinst = tinst;
	m->mtval2 = tval2;
	if (m->mstatus & SR_MIE)
		m->mstatus |= SR_MPIE;
	else
		m->mstatus &= ~SR_MPIE;
	m->mstatus &= ~(SR_MPP | SR_MIE | KVM_RISCV_MSTATUS_GVA |
			KVM_RISCV_MSTATUS_MPV);
	m->mstatus |= previous_mode << KVM_RISCV_MSTATUS_MPP_SHIFT;
	if (tval_is_gva && (previous_virtual || previous_mprv_virtual))
		m->mstatus |= KVM_RISCV_MSTATUS_GVA;
	if (previous_virtual)
		m->mstatus |= KVM_RISCV_MSTATUS_MPV;
	kvm_riscv_vcpu_mmode_set_active(vcpu, true);
	vcpu->arch.guest_context.sstatus |= SR_SPP;
	if ((cause & CAUSE_IRQ_FLAG) && (m->mtvec & 0x3) == 1)
		vector = 4 * (cause & ~CAUSE_IRQ_FLAG);
	vcpu->arch.guest_context.sepc = (m->mtvec & ~0x3UL) + vector;
	mmode_sync_s_interrupt(vcpu);
	mmode_sync_delegation(vcpu);
	mmode_sync_counteren(vcpu);
	return 1;
}

int kvm_riscv_vcpu_mmode_trap_info(struct kvm_vcpu *vcpu,
				   struct kvm_cpu_trap *trap)
{
	unsigned long tinst = 0, tval2 = 0;
	bool tval_is_gva = trap->gva;

	if (trap->scause == EXC_INST_GUEST_PAGE_FAULT ||
	    trap->scause == EXC_LOAD_GUEST_PAGE_FAULT ||
	    trap->scause == EXC_STORE_GUEST_PAGE_FAULT) {
		tinst = trap->htinst;
		tval2 = trap->htval;
		tval_is_gva = true;
	}

	return kvm_riscv_vcpu_mmode_trap_raw(vcpu, trap->scause, trap->stval,
					     tinst, tval2, tval_is_gva);
}

int kvm_riscv_vcpu_mmode_trap(struct kvm_vcpu *vcpu,
				      unsigned long cause,
				      unsigned long tval)
{
	return kvm_riscv_vcpu_mmode_trap_raw(vcpu, cause, tval, 0, 0, false);
}

int kvm_riscv_vcpu_mmode_check_interrupt(struct kvm_vcpu *vcpu)
{
	struct kvm_vcpu_mmode *m = &vcpu->arch.mmode;
	unsigned long pending;
	unsigned int irq;

	if (!vcpu->kvm->arch.m_mode)
		return 0;

	pending = m->mip & m->mie & KVM_RISCV_MMODE_IRQ_MASK;
	if (!pending || (m->active && !(m->mstatus & SR_MIE)))
		return 0;

	if (pending & BIT(IRQ_M_EXT))
		irq = IRQ_M_EXT;
	else if (pending & BIT(IRQ_M_SOFT))
		irq = IRQ_M_SOFT;
	else
		irq = IRQ_M_TIMER;
	return kvm_riscv_vcpu_mmode_trap(vcpu, CAUSE_IRQ_FLAG | irq, 0);
}
