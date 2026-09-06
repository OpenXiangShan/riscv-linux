/* SPDX-License-Identifier: GPL-2.0 */
#ifndef _LINUX_KVM_RISCV_AIA_DMA_H
#define _LINUX_KVM_RISCV_AIA_DMA_H

struct kvm;
struct device;

int kvm_riscv_aia_dma_attach(struct kvm *kvm, struct device *dev);
void kvm_riscv_aia_dma_detach(struct kvm *kvm, struct device *dev);

#endif
