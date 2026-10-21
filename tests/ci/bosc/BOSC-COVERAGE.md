# Recent KMH BOSC coverage audit

This inventory describes the Linux CI under `tests/ci/bosc`. QEMU-owned
qtests and fixed-kernel model tests are separate evidence. A registered case,
a local PASS, and a successful GitLab pipeline are different claims.

## Registered runtime coverage

| Scenario | Cases | Required evidence |
| --- | --- | --- |
| True single-die UMA, 1/16 CPUs | `bosc-boot-1`, `bosc-boot-16` | Exact CPU online set, PMEM root/workload, no NUMA property or distance map in the booted DT |
| True single-die 16-core autotest board | `bosc-autotest-16` | Five-stage handoff, trigger executes the nonce-bound CI suite, UMA; this case does not execute litmus |
| True single-die p0 without IOMMU | `bosc-pcie-1-imsic`, `bosc-pcie-1-imsi-rx` | Exact BDF/RC, matching DT and MSI irqchip, 1 MiB direct write/read SHA256 equality and queue IRQ growth |
| Multi-die SoC with only die0 enabled | `bosc-pcie-die1-imsic` | Encoded hardware die-ID 1, one NUMA node, 64 physical hart slots, NVMe through local outbound iATU addresses |
| Two dies, one hart and p0 per die | `bosc-pcie-2die-2` | Hart0/16 become Linux CPU0/1, NUMA nodes 0/1, PCI domains 0/3, independent NVMe I/O and iMSI-RX routes |
| Two dies, 32 CPUs | `bosc-boot-2die32` | Node CPU lists 0-15 and 16-31, nonempty node memory, local/remote distances 10/20 |
| Native IOMMU plus iMSI-RX | `bosc-nvme-1`, `bosc-nvme-3` | Bypass disabled before probe, per-root DMA domains, inbound iATU, DMA readback and IRQ growth, no IOMMU fault or NVMe timeout |
| Native IOMMU, IMSIC and VFIO S2 | `bosc-vfio-nvme-s2` | Guest nonidentity DMA, IMSIC VS-file routing/migration, teardown and host domain/MSI restoration |

The non-IOMMU cases keep DID mapper configuration disabled. Their coverage
does not establish the translated multi-die IOMMU MSI path.

Direct endpoint IMSIC MSI is excluded from positive multi-die bypass
coverage. The 44-bit AXI path loses the target die encoded in bits [46:44],
so an MSI may arrive at the requester's IMSIC with an EIID allocated to a
different CPU. Use iMSI-RX in this topology. A local QEMU exception preserving
IMSIC die bits does not establish hardware support. The runner rejects this
unsupported case; multi-mode with only die0 selected retains its local IMSIC
comparison. CPU-to-RC outbound iATU die-ID fixup is a separate direction.

## Static and protocol checks

The check job compiles all available BOSC DTS profiles, following include
dependencies instead of inferring SoC shape from filenames. The staged
checkout must pass without untracked local test DTS files.

Checks cover:

- `singledie.dtsi` users have no NUMA properties; `multidie.dtsi` users retain
  NUMA, including profiles enabling just one die.
- All 12 multi-die and three single-die PCIe templates use the BOSC
  compatible, EP inputs 76/82/88 and SII inputs 75/81/87. Each INTx mapping
  selects its RC's EP, not the next port's hardware signal.
- UART0 input32, DMAC input40, and IOMMU summary input70.
- PLDM profiles advertise 100 MHz timebase and the enabled UART uses
  200 MHz, 12.5 Mbaud and reg-shift2. Static DT checks do not validate timing.
- EINJ `[0x87000000,0x87003000)`, ERST and error-log no-map reservations,
  including the entire status clear through `0x870021ff`.
- Both base DTSIs leave the two PMEM devices, their no-map reservations and
  the trigger reservation disabled; the autotest board enables them.
- Unique suite nonce, ordered test completion, exact topology evidence and
  per-controller DMA/MSI evidence. Empty guest scripts, duplicate endpoints,
  wrong buses/routes/digests and non-growing queue IRQ counts fail.

The 100 MHz profiles are intentionally not run against QEMU's 13 MHz timer
with a passing timing claim. A model timebase control and matching acceptance
test are prerequisites for adding that runtime gate.

## Remaining gaps

| Priority | Scenario | Current boundary and next useful test |
| --- | --- | --- |
| High | Real litmus 16/32-core execution | JF workload/triggers are locked, but no Linux CI case consumes them. Add bounded task-runner execution with executable identity and case-result evidence; boot-only autotest is insufficient. |
| High | 100 MHz PLDM runtime | Three PLDM DTS profiles have static checks only. Add a matching QEMU timer configuration or run on PLDM with measured timer behavior. |
| High | Single-core IOMMU/DID mapper variant | `kmh-bosc-soc-iommu-1die1c.dts` compiles but has no dedicated Linux runtime case; mapper enable/override/invalidation is not exercised by native NVMe cases. QEMU mapper tests are a separate suite. |
| Medium | Module loading and r8169 variants | CI uses built-in NVMe; it does not reproduce the NVMe/r8169 KO first-load scripts, r8169-only, firmware/no-firmware, or ifconfig-to-ip variants. QEMU lacks an r8169 endpoint for real link/traffic verification. |
| Medium | Three-stage ext4 boot | The 64 MiB rootfs profile is a local untracked DTS, outside this commit and the five-stage harness. Add a dedicated boot contract without workload/trigger if this delivery mode becomes supported CI input. |
| Medium | Isolation and single-die comparison | No `isolcpus=16-31` affinity/litmus case or runtime for the local multi-addressed `1die16c-litmus` profile. Isolation is not equivalent to disabling die1 memory/DMA. |
| Medium | Four-die and sparse-die Linux | Linux CI covers consecutive dies 0/1, not 4die/64core or sparse die masks. QEMU qtests do not replace current-kernel runtime coverage. |
| Medium | DMA/HMB/CMA failure diagnosis | QEMU NVMe does not advertise the real drive's HMB requirements. No gate reproduces PLDM CMA exhaustion, DMA address logging or CQE error correlation. |
| Separate owner | QEMU-generated DT, ACPI and interrupt wires | Linux outer cases use repository DTBs. QEMU-owned checks must cover generated DT/ACPI parity, EP/INTx OR behavior and IOMMU summary70 state. |
| Separate owner | Checkpoints, MCU and FPGA/PLDM | These workflows require their platform suites and hardware evidence; the Linux profile job makes no checkpoint/MCU/physical-hardware claim. |

Prioritize litmus task execution and a matching PLDM timebase before adding
more filename-only variants. Hardware memory corruption, real NVMe failures
and r8169 firmware/link behavior require physical-platform validation.
