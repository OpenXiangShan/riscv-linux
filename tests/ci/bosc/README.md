# BOSC RISC-V Linux CI

This pipeline tests the checked-out Linux source, configuration fragments and
board device trees. It builds Image, modules, DTBs and the selected kselftests,
then freshly clones the devel branches of QEMU and OpenSBI. Their resolved
revisions are frozen for that build. QEMU itself has a separate CI with fixed
Linux inputs; this pipeline intentionally reverses that ownership.

Every outer test uses generated-dtb=off and a fresh per-DTB fw_jump.bin:

| Input | Load address |
| --- | --- |
| OpenSBI fw_jump.bin with exact Linux DTB bytes | BIOS / 0x80000000 |
| Linux Image | 0x80400000 |
| Locked v0.9.99 openEuler rootfs | 0x3c0000000 |
| Newly packaged workload | 0x3e0000000 |
| trigger.info | 0x90000000 |

FW_JUMP_FDT_OFFSET=0x200000 and FW_JUMP_OFFSET=0x400000 match the OpenSBI
build recipe. The firmware builder verifies the embedded DTB byte-for-byte.
The trigger supplies only the task address; it does not override hardware
properties or board bootargs. Original KMH 1/16-core and BOSC 1/16-core board
DTBs are mandatory baselines. KMH uses 1 MHz; BOSC uses 13 MHz. Single-die
BOSC cases normally use -m16G; bosc-autotest-16 uses -m32G to back its full
32-GiB single-die DDR window. Its DT has two ordinary RAM ranges around the
reserved PMEM aperture, and boot checks both ranges. Multi-die DDR cases use
soc-mode=multi with die/core masks and -m64G; the ordinary die0 RAM range
remains 13 GiB, with separate PMEM reservations.

The BOSC profile matrix also covers the true single-die 16-core autotest DTB,
single-RC IMSIC and iMSI-RX profiles, the two-die 32-core NUMA profile, and the
two-die/two-RC iMSI-RX profile. A separate one-die case retains
multi-die addressing and NUMA. PCIe cases attach one NVMe device per selected
root without native IOMMU and set iommu-sys=off,iommu-bypass=on. They verify
the exact endpoint BDF/root placement, live NVMe state, MSI route and IRQ
growth, and 1 MiB direct write/read data equality. Multi-die cases verify NUMA node CPU lists and
the 64-hart, 64-GiB QEMU shape.

Repository DTs based on `kmh-bosc-soc-singledie.dtsi` describe UMA: CPUs,
memory and peripherals have no `numa-node-id`, and there is no distance map.
The `single-die-topology` check verifies this in the booted DT. A kernel built
with `CONFIG_NUMA=y` can still expose a fallback node0 for UMA, so that sysfs
node alone does not establish a NUMA DT. Profiles based on
`kmh-bosc-soc-multidie.dtsi` retain NUMA, even with only one die enabled.
Their PCI roots must report the expected die's NUMA node; UMA roots may report
node0 or NUMA_NO_NODE (-1), without a DT NUMA property.

完整测试清单、逐项 PASS/SKIP 条件、2026-10-03 收敛后的全量结果和实际 QEMU 命令，
见 [TEST-MATRIX.md](TEST-MATRIX.md)。
Recent BOSC coverage and remaining gaps are tracked in
[BOSC-COVERAGE.md](BOSC-COVERAGE.md), with static checks, runtime cases and
hardware-only claims distinguished explicitly.

The `autotest` group includes the BOSC 16-core boot profile and KMH workload
tests. `kmh-autotest-host` runs the
locked `trigger.info.linux_spec2006_gcc_expr` host workload and
`kmh-autotest-guest` runs the matching `trigger.info.linux_guest_spec2006_gcc_expr`
inner-KVM workload. Both use the repository `kmh-v2-2core.dts` with
`generated-dtb=off,autotest-dtb=off`; no `kmh-bosc-soc` machine is used. The
guest trigger is copied unchanged from the locked release asset, including its
`-smp "$(nproc)"` and `-c m8` settings. The job passes only when boot,
task-runner completion, SPEC2006 `gcc_expr` completion markers, and the guest
inner-QEMU command evidence are present.

## Local use

Requires a Linux x86-64 build host, Python 3.10+, a RISC-V GNU Linux cross
compiler, make/ninja, C/C++ build tools, flex/bison, OpenSSL/glib/pixman/zlib
headers, dtc/fdtget, rsync, cpio, and e2fsprogs. SSH must be able to read the
QEMU and OpenSBI remotes. No privileged mounts are needed on the build host.
Build concurrency defaults to 8; outer VMs run serially.
The host configuration command is make ARCH=riscv defconfig xiangshan.config;
ordinary inner guests use defconfig guest.config. Nested L1 uses the host
Image. No CI configuration fragment or scripts/config override is applied.
Both profiles build Image modules dtbs, and their generated .config files are
retained as bundle/host/config and bundle/guest/config.
Full coverage also requires riscv64-linux-gnu-gcc/readelf and an explicit
LINUX_CI_RISCV_SYSROOT containing target glib, pixman, zlib and their pkg-config
metadata. The inner QEMU is built from the same frozen checkout as the native
binary. Its recursive runtime library closure and sysroot hashes are recorded.

~~~sh
export CROSS_COMPILE=/path/to/riscv64-linux-gnu-
export LINUX_CI_JF_BASE_URL=https://your-artifactory/artifactory
# Supply LINUX_CI_JF_TOKEN in the environment when authentication is required.
python3 -m unittest discover -s tests/ci/bosc -p test_ci.py -v
python3 tests/ci/bosc/lint_ci.py
export LINUX_CI_RISCV_SYSROOT=/path/to/riscv64-sysroot
python3 tests/ci/bosc/ci.py all --work-dir /absolute/new/linux-ci-run
~~~

Use a work directory outside the source tree. --assets-dir accepts a directory
matching paths in images.lock.json; --dependencies-dir accepts paths from
dependencies.lock.json. Every supplied/cache/downloaded file is checked by
size and SHA256. LINUX_CI_CACHE_DIR selects a shared content-addressed cache.
An explicitly configured private HTTP origin requires
LINUX_CI_ALLOW_HTTP_ORIGIN=http://address:port; HTTPS is preferred. The harness
never reads personal JFrog credentials, uploads artifacts, or tracks latest.

Local all without --base selects full coverage. --base REV uses the complete
merge-base-to-HEAD diff plus local changes; --case ID can explicitly select
one or more cases. Cases are defined in cases.json. Existing results are never
overwritten: create a new run directory for another execution.

Commands are doctor, select, kernel, build, run, report and all. kernel performs
only the Linux stage; build reuses it only when recorded inputs and output
hashes still match. A failed incomplete build needs a new work directory.
Cross-job transfer uses bundle/, not the absolute-path-sensitive build trees.
The bundle contains source provenance, config, release, DTBs, firmware, QEMU,
test binaries and hashes. run verifies those inputs again.
Current host/guest modules are stripped, packaged, indexed with depmod and
bound at /lib/modules before testing. The release rootfs module directory is
not used as the kernel's runtime module set.
run --bundle-dir /absolute/bundle --work-dir /absolute/new/run supports a
fresh selection/run against a verified earlier build. It never updates the
earlier build manifest, kernel source identity or helper hashes.

## GitLab

The root .gitlab-ci.yml includes .gitlab-ci.d/bosc.yml. YAML manages scheduling
and artifacts; the same Python entrypoint implements local and CI behavior.
No GitLab project settings, Runner registrations or secrets are deployed by
adding these files. Configure a trusted x86-64 Shell Runner with tags x86_64,
tcg and bosc-ci and provision CROSS_COMPILE and the read-only download/SSH
credentials through the execution environment.

One build job supplies the verified bundle to thirteen functional test jobs:
boot, mm, binder, dmabuf, video, crypto, riscv, kvm, genirq, virtio-iommu, native-iommu,
autotest and pcie. Each job
runs only selected cases in its group, writes its own JUnit report and fails
when one of those cases fails. A group with no selected cases reports
NOT_SELECTED without starting QEMU. The final report job collects every group
result and fails if any selected result is missing or failed. Cases within a
group run serially; the Runner's concurrency controls cross-group parallelism.

MR pipelines always run the original four boots for code changes and add
short affected functional groups. Unknown/common/config/CI changes select all
MR groups. Renames include both paths. Only recognized documentation-only
changes omit runtime work. Default branch, schedule, tag or LINUX_CI_FULL=1
includes full cases. Manual web pipelines on other branches default to MR
coverage. NOT_SELECTED is separate from PASS.

For a one-off pipeline, set LINUX_CI_ONLY in GitLab Run pipeline to a group
name (for example boot, which runs four MR or eight full boot cases) or an
exact case ID (for example kmh-boot-1). A group ignores MR impact but keeps
the pipeline's MR/full tier; an exact case can also target a full-tier case.
An unknown value fails the check job. Other test jobs still report
NOT_SELECTED without starting QEMU; check, build and
report still run. Leave the variable empty for normal coverage. Retrying one
existing test job instead reuses that pipeline's build artifact.

Build logs and the relocatable bundle are retained for 14 days; test artifacts
contain complete raw UART/QEMU logs, commands, input hashes, JSON/Markdown and
JUnit. Workload/rootfs disk images are not sent to GitLab as artifacts. Set
LINUX_CI_LIVE_LOG_KIB (0..2048, default 1024) to cap the live job trace; the raw
artifact logs remain complete.

## DMA-BUF coverage

The `dmabuf` group runs `kmh-dmabuf-4` with the repository four-core Kunminghu
DTB and explicit `tcg,thread=multi`. Host xiangshan.config enables system/CMA
heaps and udmabuf; current vgem and dmabuf_selftests modules are packaged with
the matching host release. The CMA pool is 128 MiB so the original 32-buffer
zeroing test retains its 1-MiB allocation size.

The case checks boot/THP, 11 tests per available heap (including vgem import),
all seven udmabuf tests, all five kernel dma-fence/reservation selftest groups,
and 25 CPU sharing tests across system/CMA/udmabuf. udmabuf's hugepage tests
reserve 1024 2-MiB hugepages temporarily and restore the original pool on exit.
The CPU test uses CPUs 0..3, 1024 rounds and seed 7, with exact worker evidence.
Child suites have 600-second limits and the full case has an 1800-second limit.

Both serial output and logs extracted from synced PMEM must satisfy strict
plans, identities, counts, no-skips and completion markers. Kernel module
initialization/unload and all 53 internal subtest invocations must complete.
CPU tests exercise normal RAM mappings and synchronization; QEMU acceptance
does not establish hardware cache coherence or microarchitecture timing.

Use `LINUX_CI_ONLY=dmabuf`, or select `--case kmh-dmabuf-4` with the standard
`ci.py all` entrypoint. Driver, UAPI and the two selftest-directory changes
select the MR case automatically. Reusable misc packaging is separate under
`workload-builder/packages/dmabuf-selftests`, with `trigger.info.linux_dmabuf`.

## Binder coverage

The `binder` group runs `kmh-binder-2` on the repository `kmh-v2-2core` DTB.
It builds `binderfs_test` and `binder_ipc_test` statically from the checked-out
Linux source and its exported UAPI headers, and packages them under
`bundle/tests/binder`. It does not use RPM selftests or a prebuilt misc image.
The host Image uses the Binder and binderfs options in `xiangshan.config`.

The case runs boot/THP checks, all three upstream binderfs tests, and all eight
IPC tests. IPC coverage includes protocol errors, context-manager isolation,
synchronous payload boundaries, ordered one-way messages, memfd transfer,
object handles/death notifications, rejected transactions followed by healthy
calls, and four independent clients. Each binary has a 300-second child limit;
the case has a 900-second deadline. The guest raises the FD limit to 4096.

Both the guest and host require complete TAP plans without skips. Host checks
also require the exact named tests, sequential TAP numbering, zero-failure
summaries and one completion marker per binary. The synced PMEM workload is
saved before QEMU exits, and both TAP logs are extracted into the case's
`evidence/` directory and validated again. Ordinary serial nonce, handoff,
shell challenge, fatal-log and QEMU-exit checks remain required.

MR changes under `drivers/android/`, `include/uapi/linux/android/` or
`tools/testing/selftests/filesystems/binderfs/` select Binder plus baseline
boots. Full pipelines include it as well. Set `LINUX_CI_ONLY=binder`, or run:

~~~sh
python3 tests/ci/bosc/ci.py all --case kmh-binder-2 --work-dir /absolute/new/binder-ci
~~~

## Current convergence policy

The M-mode selftest configures PMP before entering S-mode. The RISC-V
register-list selftest checks optional CBO/FWFT registers against exposed
features, retaining missing-register assertions when a feature exists.
Unavailable register/ISA coverage remains visible as PASS_WITH_SKIPS.

The outer-TCG timer run uses arch_timer -e 10000: a 10 ms delivery margin
in addition to the 10 ms period. Four vCPUs, five iterations and 2 ms
migration remain enabled. The upstream selftest default is unchanged.
This is functional emulation coverage, not a 100 us hardware latency test.

Inner M-mode Linux first runs mmode_test --probe-imsic on a real KVM VM.
Only an illegal-instruction trap on MISELECT/MIREG gives a nonce-bound
capability SKIP; all other probe errors, timeouts and firmware traps fail.
The probe log is retained in /evidence. When the probe succeeds, the full
OpenSBI/Linux boot runs automatically. A skipped boot has no inner QEMU
launch command and does not claim Linux/THP/shutdown coverage.

The locked pcrypt_aead01 executable hardcodes sha256-generic, whereas this
kernel registers sha256-lib. Packaging retains pcrypt_aead01.original and
creates an equal-size derived executable by replacing only that unique
NUL-terminated algorithm string. Both hashes and the exact adaptation are
recorded in the LTP provenance. Unexpected binary content fails packaging;
the RPM itself is unchanged. All original test assertions still execute,
and missing pcrypt support remains a failure rather than a blanket SKIP.

## Failure contract

The trigger task must actually execute and emit the current nonce, the exact
ordered test set and each child's exit status. A separate interactive shell
challenge is split in the input so terminal echo cannot satisfy it. Kernel
release, online CPUs, DT timebase/memory, PMEM overlay and OpenSBI handoff are
checked. Missing/duplicate/stale results, nonzero child exits, TAP failures,
timeouts, panics/Oops/WARNs, I/O errors and abnormal QEMU exits fail the job.
A top-level kselftest skip is not silently promoted to PASS. The explicitly
listed M-mode IMSIC capability skip requires rc=4 and one exact nonce, test
ID and reason marker; it is reported as SKIP, never PASS.
Two exact unsupported LTP algorithms (removed SALSA20 and VMAC) are allowed
SKIP with matched TCONF reasons and a successful LTP summary. Other nonzero
exits fail. Internal TAP/LTP/UFFD skips are visible as PASS_WITH_SKIPS, including
counts/reasons; this status does not claim complete subtest coverage.

Boot deadline is 600s, short suite 900s and full suite 3600s. Child commands have
independent limits. Cancellation/timeout kills only the process group created
by the harness. Inputs and result run IDs prevent accepting old runs.
Nested and two-VM cases have 7200s deadlines. Raw guest trace files and inner
commands/logs are saved in workload /evidence, extracted after normal QEMU
shutdown and included in GitLab artifacts. Outer raw UART remains complete.

## Inner Linux coverage

Existing CI inner machines use generated-dtb=on. The KMH autotest exception
uses the trigger's existing `virt` command and does not add generated/autotest
DT options. Direct S-mode boots the current
guest.config Image; M-mode boots a newly built OpenSBI fw_jump that consumes
the QEMU-generated DTB passed in a1, with the Image at 0x80400000. Nested L1 boots the host Image
with H explicitly enabled and launches an L2 guest Image. The VM checks current
kernel release, one online hart, overlay root, PCI block root and host0
virtio-fs. Each VM gets a private copy of the locked rootfs.
Inner task mode and nonce travel in -append, so these VMs do not need a
static trigger reservation. Their booted DTB and command line are retained
in evidence. Unaligned-access speed probes are bypassed for inner boot
acceptance; the outer RISC-V selftests retain their own coverage.
L1 uses KVM AIA hwaccel. L2 explicitly uses KVM AIA emul, since software H-mode
does not expose physical IMSIC VS files to L1. Unexpected AIA mode fallback is
a failure; KVM acceleration remains mandatory at both levels.
The generated M-mode firmware uses the generic OpenSBI FDT drivers and
consumes QEMU's generated M/S interrupt topology. FW_JUMP_FDT_OFFSET is unset
so fw_jump preserves a1; FW_PAYLOAD and the Xiangshan board override are
disabled for this inner firmware. The board override assumes a fixed DTB
address, and the unused payload otherwise derives an invalid FDT offset.
It does not embed a Linux repository DTB. Outer board firmware still embeds
the selected outer DTB. M-mode boot is gated by the runtime IMSIC CSR probe described above;
generated DT alone does not provide the missing CSR emulation.

The six former kmh-v2-guest*.dts files and their build targets are removed.
Four added outer DTS variants remain because they describe the devices being
tested in the outer Linux instance:

| Outer DTS | Tests requiring it |
| --- | --- |
| kmh-v2-4core-genirq | Host/guest genirq and two-VM deferred notification |
| kmh-v2-4core-pcie-iommu | KMH NVMe on one/two PCIe roots through native IOMMU |
| kmh-bosc-soc-1die16c-pcie-iommu | BOSC NVMe on one/three PCIe roots through independent native IOMMUs, with forwarded iMSI-RX |
| kmh-bosc-soc-1die16c-pcie-iommu-imsic | BOSC VFIO NVMe S2 and IMSIC VS-file migration |
| kmh-v2-1core-genirq-iommu | Assigned genirq with IMSIC DMA MAP/UNMAP |

BOSC native NVMe cases (`bosc-nvme-1`, `bosc-nvme-3`) and
`bosc-vfio-nvme-s2` use `iommu-sys=on,iommu-bypass=off`. The wrapper's
bit0 resets to 1 in QEMU, so bypass must be cleared before the built-in
NVMe driver first probes; a workload script runs too late. The machine
option sets each wrapper's reset value to 0, while its MMIO bit0 remains
writable at runtime. These cases leave the DID mapper disabled and use the
original PCI requester ID. KMH and virtio-iommu cases do not use this option.

The non-IOMMU BOSC PCIe cases (`bosc-pcie-1-imsic`,
`bosc-pcie-1-imsi-rx`, `bosc-pcie-die1-imsic`, and `bosc-pcie-2die-2`)
deliberately use the bypass
path. They validate both endpoint MSI choices and the multi-RC bus topology
without claiming IOMMU translation or DID-mapper coverage.

Direct endpoint IMSIC MSI is not a supported multi-die bypass case. Its
target die is encoded in bits [46:44], which the RC's 44-bit AXI DMA path
strips. The local-address write can therefore reach the requester's IMSIC
instead of the CPU selected by Linux. Multi-die bypass cases must select
iMSI-RX. Selecting only die0 in the multi-die model remains a valid local
IMSIC comparison. Do not infer hardware support from a QEMU-only exception
that retains encoded IMSIC addresses.

The fixed five-stage litmus inputs are immutable JF assets:
`hejian-workspace/guoyaxing/linux-ci/bosc/five-stage/20261021/` contains
`testdata-misc.ext4`, `trigger.info.linux_litmus_16core`, and
`trigger.info.linux_litmus_32core`. Their locked size and SHA256 prevent a
stale or differently named object from being substituted. The ordinary CI
profile cases build a private workload and trigger so nonce-bound assertions
remain deterministic; the locked litmus images are retained for reproducing
the hardware/autotest scenario without depending on a mutable `latest` path.

At the 2026-10-21 validation, OpenSBI/QEMU/Linux/Image/module/fw_jump builds
from the harness succeeded with QEMU `devel=e53ae7f5d29f`. That QEMU revision
stopped producing guest console output after mounting `pmem0` and `pmem1`.
The same generated Image, DTB, workload, trigger, and firmware passed all seven
profile cases with the current local QEMU containing the later kmh-bosc-soc
machine and IRQ fixes. The QEMU `devel` branch must include those fixes before
the GitLab pipeline can report PASS for these cases; the Linux CI changes do
not substitute a local QEMU binary automatically.

Each BOSC RC maps RID directly to its own IOMMU at 0x4f80200000 + port*0x10000.
Native NVMe cases set `snps,imsi-rx-forward`, so the DWC MSI allocator maps the
landing page through the endpoint DMA domain. The kernel and current modules
are built together with `CONFIG_IRQ_MSI_IOMMU=y`. The VFIO S2 case uses the
IMSIC DTS instead: VS-file migration needs the IMSIC/IOMMU-IR IRQ hierarchy,
which the integrated DWC receiver does not provide. Native cases fail on any
IOMMU fault or NVMe timeout even if data I/O and IRQ monitoring complete.

Genirq runs range/same/random on both host and guest. The deferred test starts
two single-vCPU VMs with delay_ms=100, gets real vCPU TIDs from QMP and pins both
to CPU0. Required printk/sched tracepoints must show deferred notification,
the competing vCPU scheduled before submission, at least 90ms elapsed, and a
matching successful relay response. Missing tracepoints/evidence fail.

VFIO block S2 and S1+S2 tests require platform assignment, data readback and IRQ
growth, QEMU exit zero and outer virtio-mmio driver restoration. Assigned
genirq additionally requires IMSIC GPA 0x3b000000 mapped to a physical VS
interrupt-file page, successful interrupts and the matching teardown UNMAP.

## Coverage origin

| Area | Linux commits motivating coverage | Assertions |
| --- | --- | --- |
| PMEM, trigger, RAM, SMP | 77a167fb01f4,6936c8d7c5e1,074d3913ac8a,95e9bef67600,b4b511e7ca8f | Original DT boots, PMEM root/workload, task execution, CPU count |
| THP | 03f150c0abaa | Default never, explicit huge-page allocation and data check |
| MM/crypto | f04cf572f2d7 | Current MM selftests, UFFD, zram, AF_ALG known answers |
| KVM M/H/MMU | 07aee9d3ef90,b404afcabe00,ae1bc994df90,dba0521725cb,3520522921ab | Current mmode/hmode/reg-list/timer/memslot selftests |
| Genirq | 6cea5fc34351,e5e2666812b0,4e1b6a171de9 | Host/guest range/same/random, four MSI targets, two-VM deferred scheduling |
| Virtio IOMMU/VFIO/AIA | 39940952afb9,908c03dee03a,db44fd68dbc3,de10df0ba53d,034a6450327b,65ac239393d0 | S1/S2/S1+S2 filesystem I/O, nonidentity translation, VFIO restore, IMSIC DMA lifecycle |
| Native IOMMU/PCIe | db0aeb2837ca,53b3fbfba0c4 | NVMe DMA-domain assignment, per-root controllers, direct readback, MSI IRQ growth |
| RISC-V ISA | 75c976e08fe8 | hwprobe/CBO/zicbop, vector state, sigreturn, address-space tests |

Functional PCIe/IOMMU DTS variants describe enabled devices and root mappings;
they do not replace the original board-DTB baselines. PMU mappings from
0134ee92ebca/659fc9f80407 cannot establish hardware event accuracy or performance
under TCG. ACPI/UEFI, MCU, four-die Linux, RTL, FPGA and performance validation
are outside this Linux five-stage runtime contract.

The BOSC PCIe/IOMMU variant keeps an explicit zero-offset dma-ranges window
at 0x80000000..0xffffffff on all three RCs. The IOMMU is downstream of the
RC: this window describes RC inbound forwarding, not the final physical
memory aperture. Both BOSC NVMe cases check the booted property and read back
the enabled DWC inbound window's BASE/LIMIT/TARGET before testing DMA and IRQs.
QEMU devel 398a9133533d replaces the generic DWC inbound DMA address space
with its board/system-IOMMU path. Register readback proves Linux configured
the window; these Linux tests cannot prove that this QEMU revision enforces
the inbound window on transactions. That model limitation must not be
interpreted as permission to remove the hardware window from the DTS.

## Baseline failures found during implementation

The first local runs at Linux 39940952afb9, QEMU 398a9133533d and OpenSBI
74dc817880fd exposed the following historical failures. These are retained as
diagnostic context, without XFAIL rules; the current results are recorded in
[TEST-MATRIX.md](TEST-MATRIX.md).

- mmode_test observes three exceptions where its assertion expects two.
- get-reg-list expects zicbop_block_size unconditionally and FWFT misaligned
  delegation state on this host. The original DT lacks riscv,cbop-block-size;
  this test records the mismatch rather than changing the tested board DT.
- The locked pcrypt_aead01 binary requests
  pcrypt(authenc(hmac(sha256-generic),cbc(aes-generic))). This kernel registers
  sha256-lib instead of sha256-generic. The LTP test returns TCONF/32 and fails
  the selected suite. Installing current modules did not resolve that mismatch.
- The former M-mode CPU option host,sstc=off was rejected by KVM. Inner
  machines now use host without that unsupported override. With generated DT
  and generic OpenSBI, M-mode fails at CSR 0x350 (miselect) during IMSIC init.
  A separate diagnostic with the IMSIC driver disabled reached Linux but
  encountered repeated HS virtual-timer interrupts. That diagnostic used the
  previous kernel bundle and is not acceptance of the current source.
  Neither disabling the driver nor restoring static guest DTS is a fix.
- khugepaged's collapse_max_ptes_swap case passed in one full run and failed
  its exact swapped-page-count check in another. Both outcomes are retained;
  the harness does not retry or waive this failure.
- The earlier static-DT nested run reached the first L2 DWC PCIe root and
  stalled. With generated DT at both levels, L1 reaches userspace and starts
  L2 with explicit AIA emulation, then its UART becomes silent. A QMP memory
  dump of L1's printk buffer confirms recursive mem32_serial_in page faults
  and Kernel stack overflow. The run was stopped after collecting this
  evidence; it is a failed, operator-terminated run, not a measured timeout.

The earlier generated-DT regression rebuilt both Linux profiles, freshly
cloned and built the above QEMU/OpenSBI revisions, and executed all eight
affected cases:
direct Linux, genirq, deferred two-VM, VFIO S2, VFIO S1+S2 and VFIO genirq/AIA
passed. M-mode and nested failed as described above. Passing runs retain seven
booted generated DTBs (including both deferred VMs), launch commands and
functional evidence. No failure is waived and no TCG fallback is accepted.

The 2026-10-03 full regression at Linux e02896909466 includes four KVM fixes
for HENVCFG, timer, AIA and shared FP/vector dirty-state handling. The nested
Linux case now passes, including L2 THP data verification and normal L1/L2
shutdown; hmode_test also passes. See [TEST-MATRIX.md](TEST-MATRIX.md) for the
current convergence results and explicit coverage skips.

The subsequent convergence run uses PMP initialization, capability-aware
register expectations and a documented TCG timer margin. A runtime M-mode
IMSIC CSR probe gates the unsupported Linux boot. The pcrypt test executes
with the tracked SHA256 driver-name adaptation. Original failed reports
remain intact; TEST-MATRIX.md records the new run separately.

That full run exposed an additional nested interrupt-bank race before L2 THP.
HVIP/AIA state is now restored inside the protected L1/L2 bank switch, before
a vCPU put can save it into the wrong bank. A new hmode selftest checks 4096
transitions under periodic signals, including independent pending bits and
priorities; it reproduced the defect on the old kernel. The follow-up full
regression and its evidence are recorded separately in TEST-MATRIX.md.

These observations are baseline evidence, not permanent expectations. Consult
the results for the current run; no historical failure is automatically waived.

## Native PCIe NVMe assignment

The catalog also includes `kmh-vfio-nvme-s2` and `bosc-vfio-nvme-s2` (full tier).
They validate native RISC-V IOMMU S2 DMA and MSI page-table remapping with
vfio-pci, vCPU migration and driver restoration. See [VFIO-NVME-S2.md](VFIO-NVME-S2.md)
for assertions, commands and run evidence. The earlier 28-case full regression
in TEST-MATRIX.md predates these two additions.

Before assignment and after release, the host must use S1 with G-stage Bare
and MSIPTP Off, as required by the IOMMU specification. Both KMH and BOSC VFIO
host MSI delivery is checked through S1 IMSIC page-table mappings, ordinary
DMA-write trace and IRQ growth. Flat MSI page-table entries and remap
trace are required during guest S2 assignment, not during host operation.

## Virtio-video v10

The `video` group runs `kmh-video-abc-2` in MR and full pipelines. It builds
four static programs from the current `tools/testing/selftests/media_tests`
sources: image and metadata negative tests, the v10 encoder smoke test, and
the three-process ABC Binder loopback. `xiangshan.config` enables the v10
encoder and BOSC source/TX/capture driver with V4L2 and VB2 DMA-SG support.

The case and the five-input ABC package share `kmh-v2-2core-video-abc.dtb`,
with two CPUs and 16 GiB QEMU RAM. This DT describes 13 GiB of ordinary RAM,
512 MiB rootfs PMEM and 2 GiB workload PMEM, with the four endpoint roles
and UART route used by ABC acceptance. The PMEM windows accommodate the
locked openEuler rootfs and current kernel modules. The fresh QEMU devel
build must support `bosc-video-loopback` and the video machine
properties; missing support fails the selected case rather than skipping it.
No fixed prebuilt Linux Image or video workload replaces current sources.

~~~sh
python3 tests/ci/bosc/ci.py all --case kmh-video-abc-2 --work-dir /absolute/new/video-ci
# GitLab Run pipeline: LINUX_CI_ONLY=video
~~~

The image and metadata tests must emit their complete negative-test markers.
The encoder smoke must encode 64 frames at each of 320x240 and 640x480,
including A return before B is queued. The ABC test must validate 320 actual
RX frames in five ordered scenarios: VP8 at both sizes, YUYV at both sizes,
and 64 VP8 frames after fault recovery. Require per-plane PSNR >=35 dB,
exact YUYV data, both Binder FD hops, three independent rotating buffer pools,
early A return, and all eleven cleanup/backpressure results. Empty, partial,
duplicate, failed or socket-only output cannot establish PASS.

Each program has a 300-second child timeout; the case timeout is 900 seconds.
UART results are checked on the host. Synced guest logs are saved from PMEM,
extracted to `results/kmh-video-abc-2/evidence/video-*.log`, checked again,
and summarized in `video-check.json`. The normal nonce, boot handoff,
shell challenge, kernel-fatal and QEMU exit checks also apply. JUnit and the
final report include the selected video case and fail for missing results.

Media driver/core, video UAPI, media selftest and video DT changes select
this group plus baseline boots. Unknown/config/CI changes conservatively
select every MR group. This Linux-owned case performs one 320-frame ABC
run; it does not claim QEMU-owned two-boot 640-frame acceptance, host QMP
pause/system reset, socket fixtures, PPM or free-running source drop tests.
