# 原生 RISC-V IOMMU 的 PCIe NVMe S2 CI

新增两个 full-tier 用例：`kmh-vfio-nvme-s2`（4 核）和
`bosc-vfio-nvme-s2`（16 核）。复用 `kmh-v2-4core-pcie-iommu.dts` 和
`kmh-bosc-soc-1die16c-pcie-iommu-imsic.dts`，保留 BOSC `dma-ranges`。
外层 TCG 使用仓库 DTB 和 OpenSBI fw_jump 的五段式启动；内层使用当前
guest.config 内核、KVM AIA hwaccel、generated-dtb=on，以及 vfio-pci。
本测试与 my-virtio 的 vfio-platform / virtio-iommu S2 测试独立。

当前 `bosc-vfio-nvme-s2` 的外层 QEMU 参数包含
`iommu-sys=on,iommu-bypass=off`，保证内建 NVMe 首次 probe 及后续 VFIO S2
请求经过 IOMMU。Mapper 保持关闭，使用原 RID。下文历史启动命令及来源
记录保持原样；用实现 wrapper bypass 的新 QEMU 重放 BOSC 命令时需补上
`iommu-bypass=off`。KMH 用例不使用这个 BOSC 参数。

## 当前 MSI 路由（2026-10-15）

BOSC VFIO case 的三个 RC 分别连接本 RC 的 IOMMU，RID 不加 segment
偏移；PCIe 的 `msi-parent` 指向 IMSIC，未设置 `snps,imsi-rx-forward`。
宿主恢复后的 S-file S1 页表和真实 MSI 写在 KMH、BOSC 上都必须验证。

普通 BOSC NVMe case 继续使用 `kmh-bosc-soc-1die16c-pcie-iommu.dts`
的 iMSI-RX forwarding 路由，验证落地页通过 endpoint MSI domain 建映射。
该 DWC IRQ hierarchy 没有 VFIO VS-file remapping 能力，不能用
`allow_unsafe_interrupts=1` 代替迁移验收。下方历史 DWC receiver 结果
保留原样，不代表当前路由。

## 测试流程及 PASS 条件

1. 宿主 `native-nvme` 检查 root-0 NVMe（serial `LINUXCI0`，BDF
   `0000:01:00.0`）、原生 IOMMU 和 DMA domain；1 MiB direct I/O 校验 SHA256，
   MSI-X 队列 IRQ 增长。BOSC 另检查 DT dma-ranges 和 inbound iATU。
2. 只允许 CI NVMe 和它的 RC 在同一 IOMMU group。绑定 `vfio-pci` 前检查宿主
   DC 有效、S1 开启、G-stage 为 Bare、MSIPTP.MODE 为 Off；PPN 可以非零。
   KMH、BOSC 均遍历 S1 页表验证在线 CPU 的 IMSIC S-file 恒等映射，
   然后绑定 `vfio-pci`。
   `allow_unsafe_interrupts` 必须为 N。设备的原生 IOMMU DID 为 0x100。
3. 内层 QEMU 启动时暂停，由 QMP 取得唯一 vCPU TID，先绑定宿主 CPU0。
   guest NVMe 对独立偏移 4 MiB 做 1 MiB direct write/read，验证 SHA256 和 IRQ。
   保留并锁住 I/O buffer，通过 guest pagemap 记录实际 DMA 页。
4. 宿主只读 /dev/mem，遍历 DDTP/DDT，记录有效 DC：FSC=bare、IOHGATP
   mode=Sv39x4/Sv48x4/Sv57x4、GSCID 非零；遍历 S2 PTE，验证上述 256 页的
   GPA→HPA 非恒等映射。读取 flat MSI 表，验证 guest IMSIC 0x3b000000
   映射到 CPU0 的 VS-file，不能映射到 S-file。
5. 将同一 vCPU TID 绑定 CPU1，guest 在 6 MiB 偏移重新执行 I/O；再次验证
   DC/S2/MSI 表，要求 S2 domain 不变、MSI 目标变为 CPU1 的 VS-file。
   此处覆盖物理 vCPU 迁移，不声称覆盖多 guest vCPU 间的 IRQ affinity 切换。
6. guest 正常 poweroff，内层唯一 INNER_RESULT=0、QEMU exit=0。
   读取释放后的 DC，要求不再挂载 S2；恢复宿主 nvme 驱动后，用 direct I/O
   校验两份 guest 数据，并在 8 MiB 偏移重新写读，要求 IRQ 增长。
   DC 恢复 S1 DMA domain、G-stage Bare、MSIPTP.MODE Off；两种机器均
   再次遍历 S1 页表验证宿主 S-file 映射。
7. 外层 QEMU 的原始 `riscv_iommu_dma/msi/flt/cmd` trace 必须证明实际读写
   DMA 与采样 S2 PTE 一致、MSI 先后到达两个 VS-files；两种机器均要求
   最后一次 guest VS-file MSI 之后出现经普通 S1 DMA 翻译写到宿主 S-file 的
   trace，并验证恢复后的 DC、direct I/O 和 IRQ 增长。整个运行不能出现
   IOMMU fault。缺项一律 FAIL，不进入 SKIP 白名单。

规范要求 `IOHGATP.MODE=Bare` 时 `MSIPTP.MODE=Off`，否则该 DC 属于保留配置，
参考模型报告 DDT entry misconfigured（259）。因此宿主阶段不要求 MSI 页表项
非空，也不要求专用 `riscv_iommu_msi` trace；这些条件只用于本用例的 guest S2
阶段。旧版验收中要求宿主 MSI 表恢复有效表项的条件已修正。下文的旧回归数据
保持原样，不表示已经用修正后的检查器或 QEMU 重新验证。

## 运行及证据

使用正常 CI 入口；Linux 先构建，然后从 remote 新取 QEMU/OpenSBI devel：

```sh
export LINUX_CI_RISCV_SYSROOT=/path/to/riscv/sysroot
python3 tests/ci/bosc/ci.py all --work-dir /tmp/linux-ci-vfio-nvme-new \
  --case kmh-vfio-nvme-s2 --case bosc-vfio-nvme-s2 \
  --cross-compile riscv64-unknown-linux-gnu- --jobs 16
```

内层关键参数为：

```sh
/opt/inner/qemu \
  -M xiangshan-kunminghu,generated-dtb=on,dw-pcie=on,memory-backend=mem \
  -accel kvm,riscv-aia=hwaccel -cpu host -smp 1 -m 2G -bios none \
  -kernel /opt/guest/Image \
  -object memory-backend-memfd,id=mem,size=2G,share=on \
  -device x3130-upstream,id=nvme-switch,bus=dw-pcie,addr=0 \
  -device xio3130-downstream,id=nvme-port,bus=nvme-switch,chassis=1,slot=1,addr=0 \
  -device xio3130-downstream,id=fs-port,bus=nvme-switch,chassis=2,slot=2,addr=1 \
  -device vfio-pci,host=0000:01:00.0,bus=nvme-port,addr=0
```

完整可复现外层命令在每个 result 的 `run.sh`，实际 argv 在 `process.json`；
内层完整命令在 `evidence/inner-vfio-nvme-s2-<nonce>/command.sh`，包括独立
rootfs、virtiofs、QMP 和内核参数。`evidence/vfio-nvme-<nonce>/lifecycle.json`
保存页表、迁移、数据摘要和驱动恢复结果；`iommu.log` 是未过滤的原始设备 trace，
`native-iommu-check.json` 是宿主独立复核结果。

该用例不验证真实 FPGA PCIe 链路、MSI data 的隔离、多 RC 同时直通、跨 die
迁移或非法 DMA 注入。QEMU DWC 的 inbound 窗口建模限制与 native-nvme 相同。
既有 28 用例的全量结果仍保留在 TEST-MATRIX.md；本次新增后清单共 30 个用例。

## 本次实跑

诊断运行发现并修复 `riscv_iommu_ir_msiptp_update()` 的逐设备 DC 更新遗漏。
该函数原先按 IOMMU 实例跳过相邻 bond，导致同组 RC 和 NVMe 只有 RC 的 DC
更新了 guest MSI mask/pattern。BOSC 上 RC pattern=0x3b000，NVMe 仍为
0x1d000；guest MSI 0x3b000000 因而进入普通 S2 翻译，触发 Fault 23 并造成
NVMe 命令超时。修复为对每个 bond 更新设备 DC；全局 IOTLB 命令的去重不变。
KMH 与内层 IMSIC 基址相同，旧代码可能仍完成 I/O；BOSC 的不同基址可揭示此错误。


正式回归目录：`/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003`。
运行 ID：`c8cdbb8f9e004c7d8d06d20a6cbfd78c`。
两次正式运行的最终有效结果：**10 个用例 PASS**，共 32 个子测试全部 PASS。
新增 2 个用例来自上述 acceptance 运行（2 PASS，0 FAIL，0 SKIP）；
另 8 个相关用例来自 `/tmp/linux-ci-vfio-nvme-s2-final-20261003`，使用相同的修复后 bundle。
该相关回归的运行 ID 为 `1b66e8ad239f446e82a2a77d36d84d62`。
该前次运行保留 BOSC 恢复断言失败记录，未将其覆盖或改写为 PASS。
这是新增及相关路径的回归；既有 28 项全量回归见 TEST-MATRIX.md。
已复核 bundle 中 375 个文件、guest evidence 校验和及每个 QEMU 的正常清理结果。
34 项框架自测、CI contract lint、git diff --check 均通过；IOMMU 修复的
checkpatch 检查为 0 errors、0 warnings。

| 用例 | 结果 | 耗时（秒） |
| --- | --- | ---: |
| `kmh-nvme-1` | PASS | 9.78 |
| `kmh-nvme-2` | PASS | 10.76 |
| `bosc-nvme-1` | PASS | 14.19 |
| `bosc-nvme-3` | PASS | 16.82 |
| `kmh-kvm-linux-direct` | PASS | 30.3 |
| `kmh-vfio-blk-s2` | PASS | 106.38 |
| `kmh-vfio-blk-s1s2` | PASS | 79.31 |
| `kmh-vfio-genirq-aia-dma` | PASS | 60.97 |
| `kmh-vfio-nvme-s2` | PASS | 263.62 |
| `bosc-vfio-nvme-s2` | PASS | 127.91 |

| 输入 | 版本/校验值 |
| --- | --- |
| Linux HEAD | `8e54fd07bb6698ed5388d1229668fa683d5c1591` + 本地修改 |
| Linux tracked diff SHA256 | `a8d33e534ad0709bfd09ededf51ade39f1a423dde7bf6ce76d4e38f75ea62d78` |
| Host Image SHA256 | `3913909a1a41eb53acf998b6fdef846a4cda4e659c0fb3fbc0a6541fffcd47f2` |
| Guest Image SHA256 | `637a2543c803a318c545f0a242fdd4893b200b1e418148dfc0ac430afa214eeb` |
| QEMU devel | `398a9133533dc5412a06f1a570737a653bfdb184` |
| OpenSBI devel | `74dc817880fd722d5376250ddbbd4cd2d442aae4` |
| 运行时 harness SHA256 | `62d1afadaaa839fc3510ee3521e8d9c986bc652eb9ac3aebc152ce7bae7323cd` |

此结果说明在回归结束后补入，因此当前 Markdown 对应的 harness hash 会变化；
未改写 selection、bundle provenance、UART 或旧结果。运行时源码快照保存在
`source-evidence/harness/` 和 `source-evidence/linux-local.patch`。

### kmh-vfio-nvme-s2

IOHGATP=`0xa00010000010464c`（Sv57x4），GSCID=1；
MSI 由 `0x3b001000` 迁移到 `0x3b009000`，
采集 598 次 MSI 翻译，IOMMU fault=0。
两阶段各 256 个 DMA 缓冲区页均匹配实际 RO/WR trace 和 S2 PTE。

| 阶段 | IRQ 前→后 | direct I/O SHA256 |
| --- | --- | --- |
| CPU0 | 1 → 5 | `2f041b21d713ab4da80ebde8271b70569af020ae620445dd8aa1354287cb419c` |
| CPU1 | 5 → 9 | `d22a0d23f4e8025a900498391b65307edcab0a0bfc9ff04d41cc3f042288c213` |
| 恢复宿主后 | 3 → 6 | `cb32547712595bc98b1de7961986d0b74e1b357cf7c6ec622297b27dc8a8fb3a` |

guest 正常 poweroff，QEMU exit=0；宿主 direct readback 与两份 guest 数据摘要一致，
恢复后 IOHGATP=0、S1 DMA domain 正常；KMH 恢复 S-file，BOSC 恢复 DWC receiver。

外层实际启动命令（每次重跑由 ci.py 创建新的 writable 镜像和 nonce）：

```sh
/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/bundle/qemu-system-riscv64 \
  -L /tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/bundle/share/qemu \
  -M xiangshan-kunminghu,generated-dtb=off,dw-pcie=on,iommu-sys=on \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios /tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/bundle/firmware/kmh-v2-4core-pcie-iommu/fw_jump.bin \
  -trace events=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/results/kmh-vfio-nvme-s2/iommu-events,file=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/results/kmh-vfio-nvme-s2/iommu.log \
  -device loader,file=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/bundle/host/Image,addr=0x80400000 \
  -device loader,file=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000 \
  -device loader,file=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/results/kmh-vfio-nvme-s2/workload.ext4,addr=0x3e0000000 \
  -device loader,file=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/results/kmh-vfio-nvme-s2/trigger.info,addr=0x90000000 \
  -drive file=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/results/kmh-vfio-nvme-s2/nvme0.raw,if=none,id=nvme0,format=raw,cache=none \
  -device nvme,drive=nvme0,bus=dw-pcie,addr=0,serial=LINUXCI0 \
  -display none \
  -monitor none \
  -serial stdio
```

内层实际启动命令：

```sh
/opt/inner/qemu \
  -M xiangshan-kunminghu,generated-dtb=on,dw-pcie=on,memory-backend=mem \
  -accel kvm,riscv-aia=hwaccel \
  -cpu host \
  -smp 1 \
  -m 2G \
  -display none \
  -monitor none \
  -serial stdio \
  -no-reboot \
  -object memory-backend-memfd,id=mem,size=2G,share=on \
  -kernel /opt/guest/Image \
  -append 'earlycon console=ttyS0,115200 root=/dev/vda ci_inner_mode=vfio-nvme-s2 ci_inner_nonce=74df9edc9f4b4f7da7618bb4a2c3194f loglevel=7 unaligned_scalar_speed=slow unaligned_vector_speed=slow' \
  -bios none \
  -device x3130-upstream,id=nvme-switch,bus=dw-pcie,addr=0 \
  -device xio3130-downstream,id=nvme-port,bus=nvme-switch,chassis=1,slot=1,addr=0 \
  -device xio3130-downstream,id=fs-port,bus=nvme-switch,chassis=2,slot=2,addr=1 \
  -device vfio-pci,host=0000:01:00.0,bus=nvme-port,addr=0 \
  -S \
  -qmp unix:/mnt/linux-ci-vfio-27gu1nwp/qmp,server=on,wait=off \
  -chardev socket,id=charfs,path=/mnt/linux-ci-inner.zJl4x6/fs.sock \
  -device vhost-user-fs-pci,chardev=charfs,tag=host0,bus=fs-port,addr=0 \
  -drive file=/mnt/linux-ci-inner.zJl4x6/root.ext4,format=raw,readonly=on,if=none,id=root \
  -device virtio-blk-pci,drive=root,bus=dw-pcie1
```

### bosc-vfio-nvme-s2

IOHGATP=`0xa000100000101858`（Sv57x4），GSCID=1；
MSI 由 `0x1d001000` 迁移到 `0x1d009000`，
采集 28 次 MSI 翻译，IOMMU fault=0。
两阶段各 256 个 DMA 缓冲区页均匹配实际 RO/WR trace 和 S2 PTE。
恢复后的 DWC MSI target 为 `0x82400000`，enable=`0xffffffff`、
mask=`0xfffc0000`，与直通前一致；NVMe 的宿主 MSI 表项恢复到该 receiver。

| 阶段 | IRQ 前→后 | direct I/O SHA256 |
| --- | --- | --- |
| CPU0 | 1 → 4 | `2c942d6df5ff0c04592d0cec925bc781e6d25e9b52c0dfb2ac792f39fd0b83b0` |
| CPU1 | 4 → 7 | `6a139de2ca598b25dfdc85fd80b1daf48d39522679da22cec34852df7cb048c4` |
| 恢复宿主后 | 3 → 6 | `8afb97e207f61116312ab1c42c7b27554fa18d350fb19c0941440478fbc23668` |

guest 正常 poweroff，QEMU exit=0；宿主 direct readback 与两份 guest 数据摘要一致，
恢复后 IOHGATP=0、S1 DMA domain 正常；KMH 恢复 S-file，BOSC 恢复 DWC receiver。

外层实际启动命令（每次重跑由 ci.py 创建新的 writable 镜像和 nonce）：

```sh
/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/bundle/qemu-system-riscv64 \
  -L /tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/bundle/share/qemu \
  -M kmh-bosc-soc,soc-mode=single,boot-source=ddr,core-mask=0xffff,generated-dtb=off,dw-pcie=on,iommu-sys=on \
  -accel tcg \
  -m 16G \
  -smp 16,maxcpus=17 \
  -no-reboot \
  -bios /tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/bundle/firmware/kmh-bosc-soc-1die16c-pcie-iommu/fw_jump.bin \
  -trace events=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/results/bosc-vfio-nvme-s2/iommu-events,file=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/results/bosc-vfio-nvme-s2/iommu.log \
  -device loader,file=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/bundle/host/Image,addr=0x80400000 \
  -device loader,file=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000 \
  -device loader,file=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/results/bosc-vfio-nvme-s2/workload.ext4,addr=0x3e0000000 \
  -device loader,file=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/results/bosc-vfio-nvme-s2/trigger.info,addr=0x90000000 \
  -drive file=/tmp/linux-ci-vfio-nvme-s2-acceptance-20261003/results/bosc-vfio-nvme-s2/nvme0.raw,if=none,id=nvme0,format=raw,cache=none \
  -device nvme,drive=nvme0,bus=pcie-d0-p0,addr=0,serial=LINUXCI0 \
  -display none \
  -monitor none \
  -serial stdio
```

内层实际启动命令：

```sh
/opt/inner/qemu \
  -M xiangshan-kunminghu,generated-dtb=on,dw-pcie=on,memory-backend=mem \
  -accel kvm,riscv-aia=hwaccel \
  -cpu host \
  -smp 1 \
  -m 2G \
  -display none \
  -monitor none \
  -serial stdio \
  -no-reboot \
  -object memory-backend-memfd,id=mem,size=2G,share=on \
  -kernel /opt/guest/Image \
  -append 'earlycon console=ttyS0,115200 root=/dev/vda ci_inner_mode=vfio-nvme-s2 ci_inner_nonce=7b05d4771f2241e29bec5b3eead5413f loglevel=7 unaligned_scalar_speed=slow unaligned_vector_speed=slow' \
  -bios none \
  -device x3130-upstream,id=nvme-switch,bus=dw-pcie,addr=0 \
  -device xio3130-downstream,id=nvme-port,bus=nvme-switch,chassis=1,slot=1,addr=0 \
  -device xio3130-downstream,id=fs-port,bus=nvme-switch,chassis=2,slot=2,addr=1 \
  -device vfio-pci,host=0000:01:00.0,bus=nvme-port,addr=0 \
  -S \
  -qmp unix:/mnt/linux-ci-vfio-8emaqop8/qmp,server=on,wait=off \
  -chardev socket,id=charfs,path=/mnt/linux-ci-inner.vdF2Cu/fs.sock \
  -device vhost-user-fs-pci,chardev=charfs,tag=host0,bus=fs-port,addr=0 \
  -drive file=/mnt/linux-ci-inner.vdF2Cu/root.ext4,format=raw,readonly=on,if=none,id=root \
  -device virtio-blk-pci,drive=root,bus=dw-pcie1
```

修复前复现：`/tmp/linux-ci-vfio-nvme-s2-diag-03/`（明确标记为 diagnostic overlay）。
BOSC Fault 23 原始上下文：`/tmp/linux-ci-vfio-nvme-s2-control-20261003/bosc-fault-dc.txt`。
修复前 NVMe DC mask=`0x30000007f`、pattern=`0x1d000`；RC 为 mask=`0x7`、pattern=`0x3b000`。
修复后两个新用例中 NVMe 的 DC 均为 guest mask=`0x7`、pattern=`0x3b000`。
