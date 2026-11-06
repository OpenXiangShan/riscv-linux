# BOSC Linux CI 全量测试目录与回归记录

当前清单已扩展为 **41 个 case、161 个计划子测试执行项**。
近期 BOSC 场景的静态检查、运行测试及剩余缺口见 [BOSC-COVERAGE.md](BOSC-COVERAGE.md)。
新增 `kmh-vfio-nvme-s2`、`bosc-vfio-nvme-s2` 的覆盖点、正式 PASS 结果、
原生 IOMMU MSI 更新修复及完整启动命令见 [VFIO-NVME-S2.md](VFIO-NVME-S2.md)。
新增两项及 8 个相关用例的最终结果均为 PASS，分别保留运行 ID。
本次执行了相关路径回归，尚未重新执行全部 30 个 case。

以下保留新增前完整 28 个 case 的回归记录（47 种子测试、107 个计划子测试执行项），
以及本轮实际启动参数和结果。测试点以 `guest/test.sh`、`guest/inner-test.sh`、
`checks.py`、各 selftest 及对应 helper 的实现为准。
**case 数不等于 selftest 内部断言数。**

## DMA-BUF

`kmh-dmabuf-4` uses four Kunminghu CPUs and explicit TCG multithreading. Six
planned checks are boot, THP default, DMA heaps, udmabuf, kernel synchronization
selftests and CPU sharing. Require 11 TAP passes per heap, 7 udmabuf passes,
5 kernel groups/53 subtest invocations and 25 CPU passes, with no skips.
Worker records must show the configured CPU/rounds for every scenario. Saved
PMEM logs are rechecked after QEMU exits. This is functional emulation coverage.

## Binder

| Case | 平台 | 计划检查 | PASS 条件 |
| --- | --- | --- | --- |
| `kmh-binder-2` | `xiangshan-kunminghu`，仓库 `kmh-v2-2core`，2 核 | `boot`、`thp-default`、`binderfs`、`binder-ipc` | 当前源码静态编译的两个程序分别产生 3/3 和 8/8 个指定 TAP PASS；无 SKIP、缺项、重复编号或失败；nonce、shell challenge、PMEM 证据和正常 QEMU 退出均通过。 |

`binder` 为 MR/full 共用分组。单个程序超时 300 秒，case 超时 900 秒。
TAP 日志保存在 `results/kmh-binder-2/evidence/{binderfs,binder-ipc}.tap`。
新增 IPC 覆盖接口错误、manager 隔离、同步数据边界、单向顺序、FD 双向传递、
对象与死亡通知、非法事务后的恢复，以及 4 个客户端各 64 次请求。
以下历史全量回归记录不包含本次新增 Binder case。

## Virtio-video v10

| Case | 平台 | 计划检查 | PASS 条件 |
| --- | --- | --- | --- |
| `kmh-video-abc-2` | `xiangshan-kunminghu`，仓库 `kmh-v2-2core-video-abc`，2 核 | `boot`、`thp-default`、`video-image`、`video-metadata`、`video-encoder`、`video-abc` | 当前源码构建的图像/元数据负例单测通过；两种尺寸各 64 帧编码 smoke；5 个有序 ABC 场景、320 条真实 RX 像素记录、逐平面 PSNR >=35、YUYV 精确校验、两段 Binder、A 提前归还、全部 11 项故障/背压结果通过；UART 与 PMEM 日志均经 host 复核。 |

`video` 为 MR/full 共用分组，并设独立 GitLab `test:video` job。
child 超时 300 秒，case 超时 900 秒。根文件系统沿用锁定的 openEuler，
Image、模块、DTB 和测试程序均来自本次 Linux 源码构建；QEMU/OpenSBI
沿用统一 CI 新鲜克隆 devel 的规则。QEMU 缺少视频后端时失败，不记 SKIP。
该 case 不替代 QEMU CI 的两次启动/640 帧、pause/reset 或 socket 故障验收。
以下历史全量记录不包含本次新增 case；新增入口不代表已取得全量运行 PASS。

## KMH 多段式 autotest

| Case | Trigger | Machine/DTB | PASS 条件 |
| --- | --- | --- | --- |
| `kmh-autotest-host` | `trigger.info.linux_spec2006_gcc_expr` | `xiangshan-kunminghu`、`kmh-v2-2core.dts`、`generated-dtb=off,autotest-dtb=off` | 启动和 THP 检查通过；release task runner 返回 0；每个 host CPU 实例都有 `gcc_expr` 起止及 SPEC2006 完成标记；无 fatal 或失败标记。 |
| `kmh-autotest-guest` | `trigger.info.linux_guest_spec2006_gcc_expr` | 同一外层 KMH DTB 和参数，trigger 启动 inner KVM guest | 外层检查通过；guest task runner 返回 0；inner guest 有 `gcc_expr` 起止及 SPEC2006 完成标记；记录当前 CI 构建的 inner QEMU 命令；无 fatal 或失败标记。 |

workload 使用 `images.lock.json` 中锁定的
`st-release-v0.9.99/testimages/testdata-spec2006-scalar.ext4`，两个 SPEC2006
trigger 也分别锁定了远端路径、大小和 SHA256。`gcc_expr` 在当前 outer
TCG/inner-KVM 环境的实测耗时约 3 分钟（host）和 6 分钟（guest），满足
十几分钟的单项 CI 预算。

## 构建和设备树契约

`cases.json` 的 `kmh` 对应 QEMU `xiangshan-kunminghu`，`bosc` 对应
`kmh-bosc-soc`。本轮为本地完整回归，使用与 GitLab 相同的 `ci.py` 入口。

- Host：当前 Linux 源码，`make ARCH=riscv defconfig xiangshan.config`；
  Guest：`make ARCH=riscv defconfig guest.config`；两者均构建 `Image modules dtbs`。
- KVM 为 Host 内建功能；运行时安装/绑定本轮对应 profile 的 modules，
  不使用发行 rootfs 中旧内核版本的模块。
- 先构建 Linux，再新 clone QEMU/OpenSBI 的 `devel`。解析出的 revision 在本轮冻结；
  x86 TCG QEMU 和 RISC-V KVM QEMU 来自同一 checkout。
- 所有外层 machine 使用 `generated-dtb=off`；每种外层 DTB 单独构建 OpenSBI
  `fw_jump.bin`，并逐字节确认其中包含本轮 Linux DTB。
- 所有内层 QEMU 使用 `generated-dtb=on`。M-mode 的 generic OpenSBI 接收 a1
  传入的 DTB，不嵌入静态 guest DTS；nested L1 用 Host Image，L2 用 Guest Image。
- Linux 包含四条已提交的 KVM nested 修复、三个已提交的 DTS 变更，
  以及本轮中断 bank 切换修复和 selftest 修正；
  QEMU/OpenSBI 的实际 remote revision 见本轮输入表。
- 外层五段式加载：OpenSBI BIOS `0x80000000`；Image `0x80400000`；
  rootfs `0x3c0000000`；workload `0x3e0000000`；trigger `0x90000000`。
  固件的 `FW_JUMP_FDT_OFFSET=0x200000`、`FW_JUMP_OFFSET=0x400000`。
- BOSC single 模式使用 `-smp 16,maxcpus=17 -m16G`，multi 模式使用
  `-smp 64,maxcpus=68 -m64G`；仓库 DTB 的普通 die0 RAM 仍为 13 GiB，
  另含 PMEM 保留区。表格的核数是预期 online CPU 数，具体参数以逐项命令为准。
  MCU/RTL/FPGA/ACPI 测试仍不在此 Linux CI 范围内。

`bosc-autotest-16` 在 `98aeef59df36` 扩展 DTS 后使用 single 模式
`-smp 16,maxcpus=17 -m32G`，不是 multi 模式的 `-m128G`。其 DDR 窗口为
`[0x80000000, 0x880000000)`；普通 RAM 为
`[0x80000000, 0x3c0000000)` 和 `[0x460000000, 0x880000000)`，避开 PMEM
保留区。启动测试通过 case 的 `memory_reg` 精确检查两段，其他 case 保留
原来的 13 GiB 单段断言。内核可见普通 RAM 合计 29.5 GiB，DDR 窗口为 32 GiB。

## 统一 PASS / FAIL 判定

1. 使用同一 run ID、源码指纹和哈希校验过的 bundle；缺少结果或陈旧结果不能通过。
   `CI_BEGIN`、`CI_END` 必须与当次 nonce/case 匹配且唯一；`CI_RESULT` 必须按清单
   顺序出现一次，数量和测试 ID 完全匹配。正常 case 结束必须 `CI_END ... 0`。
2. 外层 OpenSBI 必须交接到 `Next Address=0x80400000`、`Next Arg1=0x80200000`；
   日志确认从 pmem0 切换 overlay 根并把 pmem1 挂载至 `/opt`。
3. suite 结束后再向真实 shell 发一个拆分 nonce 挑战；串口输入回显不构成通过。
4. 子进程正常返回 0，且日志无非 SKIP 的 TAP `not ok`、LTP `TFAIL/TBROK/TWARN`。
   内核 panic/Oops/BUG/WARNING/lockup、I/O/ext4 错误、OpenSBI 初始化/trap 错误，
   非预期 QEMU 退出、超时、丢失证据均为 FAIL。
5. 实际启动的内层 Linux 共同条件：machine model 正确、当前 profile kernel release 正确、
   只有 CPU0 online、root 为 overlay、`host0 /opt virtiofs` 存在、`/dev/vda` 存在、
   初始 THP 为 never。保存启动后的 DTB、cmdline 和 launch command。
   guest 必须输出唯一 `INNER_RESULT <nonce> <mode> 0`，执行正常 `poweroff -f`，
   inner QEMU 返回 0；不接受 TCG 替代 KVM。
6. 涉及内层/virtio-IOMMU 的 case 从 QEMU PMEM 内存保存最终 workload，提取 `/evidence`；
   不能用未被 guest 写回的初始 workload 文件冒充测试证据。有独立块镜像的 case
   还要求关机后 `e2fsck -fn` 成功。
7. `PASS_WITH_SKIPS` 表示实际执行的检查通过，但内部 TAP/UFFD/LTP 有跳过；
   不等同于全部子场景覆盖。普通顶层 selftest skip 非零退出仍失败。只有 `inner-mmode` 可因实际
   MISELECT/MIREG 探测缺失返回 4，并提供唯一且完全匹配的 `CI_SKIP` 标记。
8. LTP 必须有 Summary，`failed=broken=warnings=0`；正常返回 0 还需 `passed>0`。
   `rc=32` 仅允许 `af_alg02` 的 salsa20 和 `af_alg04` 的指定 VMAC 算法缺失，
   TCONF 理由必须逐条匹配 `cases.json` 正则；仍记录 SKIP。
   pcrypt 使用经过记录的名称兼容副本继续执行完整测试，缺算法仍不能沿用此豁免。

Genirq 当前使用 **coverage** 模式：预期命中的目标实际计数至少为 1，未命中目标
计数为 0，并要求设备 last_ret=0、last_status=OK；允许 MSI 合并，因此这里不声称
strict 模式的逐次中断计数等于 repeat。
BOSC NVMe 对三个 RC 检查 `dma-ranges` 和 inbound iATU window0：
BASE=`0x80000000`、LIMIT=`0xffffffff`、TARGET=`0x80000000`、MEM/enable。
这证明 Linux 编程和属性传递；对采用板级 DMA 地址空间的 QEMU 版本，
不能仅据寄存器读回证明模型逐事务强制执行 inbound 窗口限制。

## 本轮收敛方式与覆盖边界

- Nested 在 L1/L2 bank 切换保护区内立即恢复 HVIP/HVICTL/HVIPRIO，避免下一次
  vCPU put 保存到错误的 bank；新增 4096 次切换及 100 us 周期信号的状态隔离 selftest。
- M-mode selftest 在 `mret` 进入 S-mode 前配置 PMP，保留原有异常次数断言。
- 寄存器列表按 ISA 寄存器可见性、FWFT 组的 GET_ONE_REG 支持判断必需项；
  已支持功能被漏报仍失败。Zicbop 缺少 DT block-size 的覆盖缺口仍会标记跳过。
- `kvm-timer` 仅在此 outer-TCG CI 使用 `-e 10000`，保持 4 vCPU / 5 轮 /
  10 ms 周期 / 2 ms 迁移。上游 selftest 默认容差仍为 100 us。
- M-mode Linux 先在实际 KVM VM 中探测 M-level IMSIC CSR。未实现时记录明确 SKIP，
  外层启动及 THP 默认值仍执行，证据保存在 `imsic-probe.log`；不启动会失败的内层
  QEMU。CSR 探测通过后会自动执行完整启动，任意其他失败仍阻塞。
- pcrypt 保留 `pcrypt_aead01.original`，构建同长度、ELF 偏移不变的兼容副本：仅将
  锁定测试内的唯一 `sha256-generic` 算法字符串替换为 `sha256-lib`。
  原始/派生 SHA256 和转换说明记录在 `bundle/tests/ltp/provenance.json`；
  未找到唯一预期字符串即构建失败。RPM 不变、断言不变，不将 pcrypt 标为 SKIP。

旧回归 `/tmp/linux-ci-full-e028969-20261003` 的 3 项 FAIL，以及
`/tmp/linux-ci-converged-full-20261003` 中新发现的 nested FAIL，均保留为历史记录。
本轮结果使用新目录和新构建，不通过重写旧结果消除失败。

## 超时与复现

case 总超时、子测试超时见下表。未单独配置的子测试：MR tier 为 240 秒，
full tier 为 900 秒；inner 的 3000/6600 秒见各行。普通失败不会中断后续 case，
fatal 会提前结束当前 case，此时其尚未执行的子测试不能计作 PASS。

以新的、尚不存在的目录进行复现，保留旧日志。完整构建和运行命令见本轮输入节。
单 case 可使用 `--case <ID>`。`--bundle-dir` 只适用于源码身份和 helper 哈希完全
匹配的 bundle，不应重写旧 provenance 来复用不匹配的制品。

每个 case 的 `results/<case>/run.sh` 是带 `-serial stdio` 的人工重放命令。
本轮真实进程 argv 保存于 `process.json`，使用独立 UART/QMP Unix socket；
文末逐项列出该 argv。测试临时 socket 路径会被清理，**不要直接执行原 argv
代替 harness**；重跑应使用 `ci.py` 重新生成 workload、磁盘和 socket。
内层命令必须在对应外层 guest 的 `/opt` 环境下执行，由 `inner-run.sh` 准备
私有 rootfs 和 virtiofsd。两个 deferred VM 带 `-S`，由 QMP 绑核后 `cont`。

## 本轮输入和结果

回归目录：`/tmp/linux-ci-converged-final-20261003`。run ID：`6894e649d05f48dab2be4778c4d32cba`。

结果：PASS=23, PASS_WITH_SKIPS=5；28/28 case 均有本轮结果。

| 输入 | 本轮值 |
| --- | --- |
| Linux | `8e54fd07bb6698ed5388d1229668fa683d5c1591` + 本轮未提交的 nested 中断切换及 KVM selftest 修正 |
| Linux tracked diff SHA256 | `dfe71466063d21d0fd4f46972a25d2f685b8d207a14c5667bbd2cf79fd8d78e7` |
| QEMU devel（native/inner） | `398a9133533dc5412a06f1a570737a653bfdb184` |
| OpenSBI devel | `74dc817880fd722d5376250ddbbd4cd2d442aae4` |
| Host release | `6.18.34-00117-g8e54fd07bb66-dirty` |
| Guest release | `6.18.34-00117-g8e54fd07bb66-dirty` |
| Host Image SHA256 | `b9439c9bcb3c747bc36d6fc19b03d208779cc551e54c4277d4f4b14aa0076247` |
| Guest Image SHA256 | `6db1f5aabf90d8e073692aef813a430514733f1cc85dec40ec535e0d058d4bdc` |
| 执行时 harness SHA256 | `832613001a3d51facfbbfdebaa1caf7b68ebf26e7e07cd8af2c420ac5c483d87` |

Rootfs/LTP RPM 来自锁定内容缓存并重新校验 size/SHA256，具体见 `asset-evidence/`；
构建工具、config、remote revision、sysroot/runtime 依赖和文件哈希保存在 `bundle/build.json`、
`bundle/inner/provenance.json` 及各构建日志中。新增本说明文档会改变 harness hash，
但不修改本轮已经完成的 selection/result/provenance。

从头复现的等价命令如下；须将 `--work-dir` 改为新的目录。本轮实际分阶段命令见后文记录。

```sh
cd /nfs/home/guoyaxing/my-workspace/riscv-linux-devel-clean
env LINUX_CI_RISCV_SYSROOT=/nfs/home/guoyaxing/my-workspace/H-sting/qemu/riscv64-sysroot/sysroot \
    LINUX_CI_LIVE_LOG_KIB=0 \
    python3 tests/ci/bosc/ci.py all --full --jobs 16 \
    --cross-compile /nfs/home/guoyaxing/gcc-ubuntu241108/bin/riscv64-unknown-linux-gnu- \
    --cache-dir /tmp/linux-ci-final-build-20261001/empty-cache \
    --work-dir /tmp/linux-ci-converged-final-20261003
```

框架 31 个单元测试及 lint 在回归前通过。下面只记录本轮结果，不拼接旧 run 的通过项。

前一构建在远端 clone 阶段被沙箱 SSH 配置权限检查阻止，尚未启动 case。
更新 selftest 的 VS 中断掩码断言后，本轮在新目录仅复用编译中间文件，重新执行
两种 profile 的 make 并生成 manifest；未复制旧 bundle 或旧 manifest。随后以
正常 `ci.py build`、`ci.py run --full` 完成构建与测试。实际命令、退出码见
`execution-status.json`；恢复脚本为 `/tmp/linux-ci-converged-irq-doc-20261003/final_run.py`。
前一轮的 nested FAIL 单独保留在收敛说明中。

计划子测试执行项为 107 个；最终 JSON 收录 107 个子结果。
28/28 表示每个外层 case 均得到本轮判定；能力不足的内层 Linux 启动明确记 SKIP。

本轮执行日期为 2026-10-03（Asia/Shanghai），本轮正式 run 阶段退出码为 0。

本轮 `kvm-hmode` 和 `kmh-kvm-linux-nested` 均通过。nested 的 L2 输出
`AnonHugePages=65536 kB data verified`，L1/L2 各输出成功的 `INNER_RESULT`，
并正常关机；同时通过新增中断切换 selftest，未再出现此前的递归页故障或残留 VSEIP 循环。

原始 JSON/Markdown/JUnit 报告在 `reports/`，每个 case 的 UART、进程命令、
cleanup 和功能证据在 `results/<case>/`；本轮执行脚本快照及 Linux selftest 变更在
`source-evidence/`。这些 `/tmp` 路径是本机运行产物，本文保存结果和命令，
长期保留原始日志时还需一并归档对应运行目录。

## 28 个 case 总表

所有 case 均首先执行 `boot`、`thp-default`，其余项目列在表中。

| Case | machine / 核数 | Linux DTB | 子测试（除公共两项） | tier / 总超时 / 子超时(s) | 结果 |
| --- | --- | --- | --- | --- | --- |
| [kmh-boot-1](#kmh-boot-1) | kmh / 1 | `kmh-v2-1core.dtb` | 仅公共两项 | mr / 600 / 240 | PASS |
| [kmh-boot-16](#kmh-boot-16) | kmh / 16 | `kmh-v2-16core.dtb` | 仅公共两项 | mr / 600 / 240 | PASS |
| [kmh-boot-2](#kmh-boot-2) | kmh / 2 | `kmh-v2-2core.dtb` | 仅公共两项 | full / 600 / 900 | PASS |
| [kmh-boot-4](#kmh-boot-4) | kmh / 4 | `kmh-v2-4core.dtb` | 仅公共两项 | full / 600 / 900 | PASS |
| [kmh-boot-8](#kmh-boot-8) | kmh / 8 | `kmh-v2-8core.dtb` | 仅公共两项 | full / 600 / 900 | PASS |
| [bosc-boot-1](#bosc-boot-1) | bosc / 1 | `kmh-bosc-soc-1die1c.dtb` | 仅公共两项 | mr / 600 / 240 | PASS |
| [bosc-boot-16](#bosc-boot-16) | bosc / 16 | `kmh-bosc-soc-1die16c.dtb` | 仅公共两项 | mr / 600 / 240 | PASS |
| `bosc-autotest-16` | bosc / 16 | `kmh-bosc-soc-1die16c-autotest.dtb` | `single-die-topology` | full / 900 / 240 | LOCAL PASS |
| `bosc-boot-2die32` | bosc / 32 | `kmh-bosc-soc-2die32c.dtb` | `numa-topology` | full / 900 / 240 | LOCAL PASS |
| `bosc-pcie-1-imsic` | bosc / 1 | `kmh-bosc-soc-1die1c-pcie.dtb` | `single-die-topology`, `pcie-nvme` | mr / 900 / 240 | LOCAL PASS |
| `bosc-pcie-1-imsi-rx` | bosc / 1 | `kmh-bosc-soc-1die1c-pcie-imsi-rx.dtb` | `single-die-topology`, `pcie-nvme` | mr / 900 / 240 | LOCAL PASS |
| `bosc-pcie-2die-2` | bosc / 2 | `kmh-bosc-soc-2die2c-pcie-die1-die2-imsi-rx.dtb` | `numa-topology`, `pcie-nvme` | mr / 1800 / 240 | LOCAL PASS |
| `bosc-pcie-die1-imsic` | bosc / 1 | `kmh-bosc-soc-1die1c-pcie-die1.dtb` | multi 模式单 die NUMA、iATU、`pcie-nvme` | full / 900 / 900 | 待本轮验证 |
| [kmh-mm-short](#kmh-mm-short) | kmh / 4 | `kmh-v2-4core.dtb` | `mm-map-fixed`, `mm-madv-populate`, `mm-mremap`, `mm-prctl-thp` | mr / 900 / 240 | PASS |
| [kmh-crypto](#kmh-crypto) | kmh / 4 | `kmh-v2-4core.dtb` | `crypto-afalg` | mr / 900 / 240 | PASS |
| [kmh-riscv](#kmh-riscv) | kmh / 4 | `kmh-v2-4core.dtb` | `riscv-hwprobe`, `riscv-cbo`, `riscv-which-cpus`, `riscv-zicbop` | mr / 900 / 240 | PASS |
| [kmh-kvm](#kmh-kvm) | kmh / 4 | `kmh-v2-4core.dtb` | `kvm-mmode`, `kvm-hmode`, `kvm-reg-list`, `kvm-timer`, `kvm-memslots` | mr / 900 / 240 | PASS_WITH_SKIPS |
| [kmh-genirq](#kmh-genirq) | kmh / 4 | `kmh-v2-4core-genirq.dtb` | `genirq-range`, `genirq-same`, `genirq-random` | mr / 900 / 240 | PASS |
| [kmh-virtio-iommu-s1](#kmh-virtio-iommu-s1) | kmh / 1 | `kmh-v2-1core-virtio-iommu.dtb` | `virtio-iommu-s1` | mr / 900 / 240 | PASS |
| [kmh-nvme-1](#kmh-nvme-1) | kmh / 4 | `kmh-v2-4core-pcie-iommu.dtb` | `native-nvme` | mr / 900 / 240 | PASS |
| [kmh-nvme-2](#kmh-nvme-2) | kmh / 4 | `kmh-v2-4core-pcie-iommu.dtb` | `native-nvme` | full / 3600 / 900 | PASS |
| [bosc-nvme-1](#bosc-nvme-1) | bosc / 16 | `kmh-bosc-soc-1die16c-pcie-iommu.dtb` | `native-nvme` | mr / 900 / 240 | PASS |
| [bosc-nvme-3](#bosc-nvme-3) | bosc / 16 | `kmh-bosc-soc-1die16c-pcie-iommu.dtb` | `native-nvme` | full / 3600 / 900 | PASS |
| [kmh-mm-full](#kmh-mm-full) | kmh / 4 | `kmh-v2-4core.dtb` | `mm-uffd`, `mm-khugepaged`, `mm-thp`, `mm-zram` | full / 3600 / 900 | PASS_WITH_SKIPS |
| [kmh-riscv-full](#kmh-riscv-full) | kmh / 4 | `kmh-v2-4core.dtb` | `riscv-vector`, `riscv-sigreturn`, `riscv-mmap` | full / 3600 / 900 | PASS_WITH_SKIPS |
| [kmh-ltp-crypto](#kmh-ltp-crypto) | kmh / 4 | `kmh-v2-4core.dtb` | `ltp-af_alg01`, `ltp-af_alg02`, `ltp-af_alg03`, `ltp-af_alg04`, `ltp-af_alg05`, `ltp-af_alg06`, `ltp-af_alg07`, `ltp-af_alg08`, `ltp-pcrypt_aead01`, `ltp-crypto_user01`, `ltp-crypto_user02` | full / 3600 / 900 | PASS_WITH_SKIPS |
| [kmh-kvm-linux-direct](#kmh-kvm-linux-direct) | kmh / 1 | `kmh-v2-1core.dtb` | `inner-direct` | full / 3600 / 3000 | PASS |
| [kmh-kvm-linux-mmode](#kmh-kvm-linux-mmode) | kmh / 1 | `kmh-v2-1core.dtb` | `inner-mmode` | full / 3600 / 3000 | PASS_WITH_SKIPS |
| [kmh-kvm-linux-nested](#kmh-kvm-linux-nested) | kmh / 1 | `kmh-v2-1core.dtb` | `inner-nested` | full / 7200 / 6600 | PASS |
| [kmh-kvm-genirq](#kmh-kvm-genirq) | kmh / 4 | `kmh-v2-4core-genirq.dtb` | `genirq-range`, `genirq-same`, `genirq-random`, `inner-genirq` | full / 3600 / 3000 | PASS |
| [kmh-kvm-genirq-deferred-2vm](#kmh-kvm-genirq-deferred-2vm) | kmh / 4 | `kmh-v2-4core-genirq.dtb` | `inner-deferred` | full / 7200 / 6600 | PASS |
| [kmh-vfio-blk-s2](#kmh-vfio-blk-s2) | kmh / 1 | `kmh-v2-1core-virtio-iommu.dtb` | `inner-vfio-s2` | full / 3600 / 3000 | PASS |
| [kmh-vfio-blk-s1s2](#kmh-vfio-blk-s1s2) | kmh / 1 | `kmh-v2-1core-virtio-iommu.dtb` | `inner-vfio-s1s2` | full / 3600 / 3000 | PASS |
| [kmh-vfio-genirq-aia-dma](#kmh-vfio-genirq-aia-dma) | kmh / 1 | `kmh-v2-1core-genirq-iommu.dtb` | `inner-vfio-genirq` | full / 3600 / 3000 | PASS |

## 47 种子测试：测试点与通过条件

BOSC 的 `bosc-nvme-1`、`bosc-nvme-3` 和 `bosc-vfio-nvme-s2` 当前额外使用
`iommu-bypass=off`，在内建 NVMe 首次 probe 前关闭各 wrapper 的 bit0。
Mapper 保持关闭，DID 使用原 PCI requester ID。下文记录的历史实际 argv
对应当时尚未建模 PCIe bypass 的 QEMU；用当前 QEMU 重放这些 BOSC IOMMU
命令时需补上 `iommu-bypass=off`。历史 PASS 不代表这次参数同步后已重跑。

各项同时受上面的统一判定约束。LTP 的功能名称描述锁定二进制的覆盖范围，
并非本次从 Linux 仓库编译的测试；kselftest 来自当前 Linux tree，CI helper 来自本目录。

| 子测试 ID | 测试点 | 通过条件 |
| --- | --- | --- |
| `boot` | 五段式启动、Linux 仓库 DTB、PMEM root/workload、SMP、时钟及内存布局 | 设备 /dev/pmem0 和 /dev/pmem1 存在；根为 overlay；/opt 为 pmem1 ext4；uname -r 等于新构建版本；online CPU 集合精确匹配 case；timebase 为 KMH 1 MHz 或 BOSC 13 MHz；memory@80000000/reg 按 case 的 memory_reg 精确匹配，默认起点 0x80000000、大小 0x340000000（13 GiB）；bosc-autotest-16 检查绕开 PMEM 的两段。另须满足统一 OpenSBI handoff 和交互 shell 校验。 |
| `thp-default` | 发行配置的 THP 默认策略 | /sys/kernel/mm/transparent_hugepage/enabled 包含 [never]。 |
| `mm-map-fixed` | MAP_FIXED_NOREPLACE 的地址冲突及映射语义 | map_fixed_noreplace 返回 0；不存在非 SKIP 的 TAP not ok。 |
| `mm-madv-populate` | MADV_POPULATE_READ/WRITE 预填充及错误路径 | madv_populate 返回 0；全部实际执行的 TAP 断言通过。 |
| `mm-mremap` | mremap 映射移动、扩展及数据保持 | mremap_test -t 16 返回 0；无失败 TAP。 |
| `mm-prctl-thp` | PR_SET_THP_DISABLE 等进程级 THP 控制 | prctl_thp_disable 返回 0；控制语义和页状态断言通过。 |
| `mm-uffd` | userfaultfd 单元测试，包括受支持的匿名/共享/hugetlb 内存场景 | 先预留 32 个 hugepage，uffd-unit-tests 返回 0；输出 skipped [reason:...] 会记录为 PASS_WITH_SKIPS；结束恢复 nr_hugepages。 |
| `mm-khugepaged` | khugepaged/显式 collapse，包括交换页参与的折叠条件 | 建立 64 MiB zram swap、设置 THP madvise，khugepaged 返回 0；任何折叠或 swapped-page-count 断言失败均 FAIL；结束恢复 THP never 并关闭/reset swap。 |
| `mm-thp` | 显式 THP 分配和内容正确性 | 设置 THP always，thp-check mmap/MADV_HUGEPAGE 64 MiB，逐字节写入并校验；smaps 汇总 AnonHugePages 至少 2048 KiB；返回 0，恢复 never。 |
| `mm-zram` | zram swap 与压缩块设备文件系统读写 | 64 MiB zram 能 swapon 并在 /proc/swaps 查到；swapoff 后建立/挂载 ext4，8 MiB 随机数据 sync 前后 SHA256 一致，正常卸载/reset。 |
| `crypto-afalg` | AF_ALG SHA256 与 AES-128-CBC 已知答案 | SHA256(abc) 等于标准 32 字节摘要；全零 AES-128 key/IV/明文首块密文等于 66e94bd4ef8a2c3b884cfa59ca342b2e；socket、bind、send/read 均成功。 |
| `riscv-hwprobe` | riscv_hwprobe 基础 key、未知 key 和参数校验 | hwprobe 返回 0；5 个 TAP 断言通过。 |
| `riscv-cbo` | CBO 扩展探测、block size、用户态指令允许/禁止及 cbo.zero 数据 | cbo 返回 0；按 hwprobe 能力验证 Zicbom/Zicboz 和 cbo.inval 特权约束；内部 SKIP 如实记录，不把 TCG 当缓存性能测量。 |
| `riscv-which-cpus` | hwprobe WHICH_CPUS 筛选语义 | which-cpus 返回 0；cpuset 参数、未知/重复 key、在线及 affinity CPU 集合等 7 个 TAP 断言通过。 |
| `riscv-zicbop` | prefetch.i/r/w 指令可执行性和数据正确性 | zicbop 返回 0，prefetch 后数组初始化/读写检查通过；不证明预取性能收益。 |
| `riscv-vector` | Vector 初始状态和 prctl 状态控制 | 依次运行 v_initval 与 vstate_prctl，均返回 0；无非 SKIP 的 TAP 失败。 |
| `riscv-sigreturn` | 信号返回的 RISC-V 寄存器上下文恢复 | sigreturn 返回 0；TAP 全部实际执行项通过，内部 skip 标为 PASS_WITH_SKIPS。 |
| `riscv-mmap` | 默认及 bottom-up 虚拟地址布局 | run_mmap.sh 运行 mmap_default，然后设置 unlimited stack 运行 mmap_bottomup，并恢复 stack 限制；脚本返回 0，日志无非 SKIP 的 TAP not ok。 |
| `kvm-mmode` | M-mode capability 生命周期、CSR/SATP、mret、异常及 M 级软/定时/外部中断 | mmode_test 返回 0；M→S 前配置 NAPOT RWX PMP 窗口；非法/晚启用 capability 参数拒绝、M/S trap cause、恰好 2 次预期同步异常和 3 次 M 级中断全部通过。不会将额外异常加入白名单。 |
| `kvm-hmode` | H-mode capability、HS→VS sret、HENVCFG/PBMT、timer、IMSIC/AIA、共享 FP/Vector | hmode_test 返回 0；L1/L2 HENVCFG 隔离，compare/HTIMEDELTA 隔离和 L1 timer 唤醒，emul/hwaccel IMSIC 隔离，signal 强制 exit/reentry 后 selector/priority 保持，以及 4K/no-THP 的 FS/VS Dirty、FP/Vector 数据和 vl/vtype/vcsr 校验通过。 另运行 4096 次 L1/L2 切换并用 100 us 周期信号打断；L2 VSEIP 保留、L1 SIP 不出现 VSEIP、两层独立优先级保持，必须观察到至少一次信号退出。 |
| `kvm-reg-list` | KVM_GET_REG_LIST 与各 ISA/SBI 配置的寄存器 UAPI | get-reg-list 返回 0；CBO block-size 仅在相应 ISA 寄存器存在时为必需项，FWFT 每组 enable/flags/value 通过 GET_ONE_REG 判断可用性；功能存在却 GET_REG_LIST 漏项仍 FAIL，不接受部分 FWFT 组缺失。平台不支持的寄存器/ISA 输出 SKIP，保留其他 get/set/reject 检查。 |
| `kvm-timer` | 多 vCPU 虚拟定时器 | arch_timer -e 10000 返回 0；4 vCPU、每个 5 轮、周期 10 ms、迁移间隔 2 ms，额外中断容差明确为 10000 us。计数严格等于 config_iter+1，cause 和 time&gt;=compare 断言保留。仅调整 outer-TCG CI 参数，上游默认 100 us 未改；不宣称验证 100 us 硬件时限。 |
| `kvm-memslots` | KVM memory slot 创建/删除/边界及合法性 | set_memory_region_test 返回 0；内存区域操作及最大 slot 等断言通过。 |
| `genirq-range` | 外层 genirq 连续目标 MSI 投递 | coverage 模式、targets=4、pattern=range、repeat=8、timeout-ms=5000；测试返回 0，期望 MSI 覆盖完成。 coverage 判定为预期命中目标 actual&gt;=1、未命中目标 actual=0，非 strict 逐次计数。 |
| `genirq-same` | 外层 genirq 重复同一目标 | targets=4、pattern=same、repeat=16、target=0，coverage 模式 5 秒设备超时；返回 0。 coverage 判定为预期命中目标 actual&gt;=1、未命中目标 actual=0，非 strict 逐次计数。 |
| `genirq-random` | 外层 genirq 固定种子的随机目标 | targets=4、pattern=random、repeat=64、seed=7，coverage 模式 5 秒设备超时；返回 0。 coverage 判定为预期命中目标 actual&gt;=1、未命中目标 actual=0，非 strict 逐次计数。 |
| `virtio-iommu-s1` | Virtio IOMMU 单阶段非恒等映射、块 I/O 与 MAP/UNMAP | virtio0 绑定 virtio_iommu，块端点有 DMA/DMA-FQ IOMMU group；1 MiB 随机数据 direct write/read 跨卸载重挂后 SHA256 一致；串口 trace 存在 IOVA != PA 的 MAP 和非零 UNMAP；外层块镜像 e2fsck -fn 成功。 |
| `native-nvme` | 原生 RISC-V IOMMU、DWC PCIe 单/多 RC、NVMe DMA/MSI | 控制器数量等于 nvme_roots；serial=LINUXCI&lt;i&gt;，BDF segment=i，state=live，driver=nvme；每端点连到预期 IOMMU，group 为 DMA/DMA-FQ，使用 MSI；1 MiB direct I/O SHA256 一致且队列 IRQ 增长。BOSC 还检查三个 RC 的 DT dma-ranges 和 inbound iATU。 |
| `pcie-nvme` | 非 IOMMU 的 BOSC DWC PCIe 与 NVMe | 控制器数量、serial、BDF/RC 与 `nvme_buses` 一一对应；state=live，driver=nvme；multidie root NUMA 归属正确，UMA root 允许 -1/0 且无 DT NUMA 属性；DT 与实际 MSI irqchip 匹配 IMSIC/iMSI-RX；1 MiB direct 读写摘要相同且非 admin IRQ 增长；拒绝 NVMe timeout/fault。 |
| `single-die-topology` | singledie DTSI 的 UMA 描述 | 实际启动 DT 不含任何 `numa-node-id` 或 distance-map，CPU online 精确匹配；即便 NUMA 内核回退到 node0，也不能将其当成 DT 声明的 NUMA。 |
| `numa-topology` | multidie DTSI 的 NUMA 拓扑 | 包括仅启用一个 die 的 multi 模式；node online 集合、每 node 非空 MemTotal 与预期 CPU list 完全匹配；双 die 不把 die1 RAM/CPU 压缩进 node0。 |
| `inner-direct` | 普通 KVM Linux 启动、PCI block/virtiofs、THP workload 与正常关机 | 满足内层公共检查；64 MiB THP workload 数据正确且 AnonHugePages &gt;= 2048 KiB；INNER_RESULT &lt;nonce&gt; direct 0 唯一，QEMU 退出码 0，poweroff -f 正常完成。 |
| `inner-mmode` | KVM 软件 M-mode 中运行新 OpenSBI fw_jump 并引导 Linux | 先在实际 KVM M-mode VM 运行 mmode_test --probe-imsic，探测 MISELECT/MIREG。仅恰好一次对应 CSR 的非法指令异常可返回 4，且 CI_SKIP 的 nonce、test ID、固定原因完全匹配才记 SKIP。探测成功则执行完整 OpenSBI/Linux/THP/关机检查；其他错误、超时、OpenSBI trap 均 FAIL。 |
| `inner-nested` | outer TCG → L1 KVM host Linux → L2 KVM guest Linux | L1 带 kvm-nested=on、AIA hwaccel、/dev/kvm 可用，L2 明确 AIA emul 且 accel=kvm；两层通过公共检查，L2 完成 THP 数据检查；两个 INNER_RESULT 分别为 &lt;nonce&gt;-l2 direct 0 与 &lt;nonce&gt; nested 0，两个 QEMU 均正常退出。 |
| `inner-genirq` | 内层 KVM genirq/MSI relay 与目标覆盖 | 内层公共检查成功；range/same/random 各 repeat=64、targets=4、seed=7、target=0、设备超时 30000 ms，coverage 全部返回 0；正常退出及唯一 INNER_RESULT genirq 0。 coverage 判定为预期命中目标 actual&gt;=1、未命中目标 actual=0，非 strict 逐次计数。 |
| `inner-deferred` | 两个 KVM VM 同核竞争下的 genirq 延迟提交 | QMP 查询两个不同 vCPU TID 并都绑 CPU0；两个 VM 的三种 genirq pattern 均通过；trace 至少证明一次 deferred delay_ms=100 → 竞争 vCPU 被调度 → 延迟 &gt;=90 ms 的 relay request → 相同 seq 且 status=0/ret=0 response；输出 TWO_VM_DEFERRED_SCHED_PASS。 |
| `inner-vfio-s2` | VFIO platform 直通块设备、S2 DMA、IRQ 与驱动恢复 | 内层 /dev/vdb 可挂载；1 MiB direct write/read 跨重挂 SHA256 一致且对应 IRQ 增长；INNER_RESULT vfio-s2 0、QEMU 退出 0；外层恢复 virtio-mmio driver 并通过 e2fsck。 |
| `inner-vfio-s1s2` | 内层 Virtio IOMMU S1 + 外层 S2 组合直通 | 满足 VFIO S2 的 I/O、IRQ、退出、driver restore 和 e2fsck 条件；内层存在 virtio_iommu 设备及 310a1000.virtio-vfio 的 IOMMU group。 |
| `inner-vfio-genirq` | VFIO genirq 直通与 IMSIC DMA 映射生命周期 | range、targets=4、repeat=64、coverage 返回 0；正常退出并恢复外层 driver；trace 中 guest IMSIC IOVA 0x3b000000 映射 4096 字节到合法物理 VS-file 页（0x3b000000..0x3b080000、槽偏移 0x1000..0x5000），随后匹配 UNMAP 4096，输出 AIA_DMA_LIFECYCLE_PASS。 coverage 判定为预期命中目标 actual&gt;=1、未命中目标 actual=0，非 strict 逐次计数。 |
| `ltp-af_alg01` | AF_ALG 嵌套 hmac 模板拒绝回归 | 锁定 RPM 中 af_alg01 满足 LTP 公共判定；内部不支持算法记为 PASS_WITH_SKIPS。 |
| `ltp-af_alg02` | AF_ALG salsa20 相关回归 | 满足 LTP 公共判定；仅确切 salsa20 不支持的 TCONF + rc=32 可为 SKIP。 |
| `ltp-af_alg03` | rfc7539 模板的错误 digest size 拒绝 | 满足 LTP 公共判定，拒绝错误模板参数。 |
| `ltp-af_alg04` | AF_ALG VMAC 模板相关回归 | 满足 LTP 公共判定；仅清单正则列出的 vmac/vmac64(aes/sm4/sm4-generic) 不支持 TCONF + rc=32 可为 SKIP。 |
| `ltp-af_alg05` | AF_ALG 无效 read 的 EINVAL 行为 | 满足 LTP 公共判定并得到预期 EINVAL。 |
| `ltp-af_alg06` | authenc 畸形 key 参数回归 | 返回预期 EINVAL，无内核崩溃，满足 LTP 公共判定。 |
| `ltp-af_alg07` | AF_ALG 回归测试（锁定 af_alg07 的错误路径断言） | 锁定测试二进制返回 0；本轮成功断言为 fchownat() 返回预期 ENOENT；LTP Summary 通过且无内核异常。 |
| `ltp-af_alg08` | AF_ALG 页缓存完整性 | 报告 Page cache was not corrupted，并满足 LTP 公共判定。 |
| `ltp-pcrypt_aead01` | pcrypt AEAD 的加密模板路径 | 运行锁定 LTP 的可追溯兼容副本，仅将唯一 NUL 结尾算法字符串中的 sha256-generic 改为 sha256-lib，保留原二进制和两者哈希。完整原始断言和 LTP Summary 必须通过，rc=0 且 passed&gt;0；算法依然缺失不豁免。 |
| `ltp-crypto_user01` | crypto_user 接口信息泄漏回归 | 无 information leak，满足 LTP 公共判定。 |
| `ltp-crypto_user02` | crypto_user larval 删除回归 | 锁定测试正常完成且无内核崩溃，满足 LTP 公共判定。 |

## 本轮收敛结果与跳过明细

### 原失败项的处理

| 原失败点 | 本轮处理 | 覆盖边界 |
| --- | --- | --- |
| `kvm-mmode` 的 3 次异常 | M→S 前配置 PMP NAPOT RWX 窗口 | 仍严格要求 2 次预期同步异常和 3 次中断；默认 selftest 不跳过。 |
| `kvm-reg-list` 缺少可选寄存器 | 依据 CBO ISA 寄存器和 FWFT 组的 GET_ONE_REG 支持检查 | 不支持的功能显式记录跳过；支持却漏报或 FWFT 部分组缺失仍失败。 |
| `kvm-timer` 100 us 时限 | 仅 outer-TCG CI 改用 `arch_timer -e 10000` | 4 vCPU、5 轮、10 ms 周期、2 ms 迁移保留；不证明 100 us 的硬件中断时限。 |
| M-mode Linux 的 CSR 0x350 trap | 在 KVM M-mode VM 中运行 `--probe-imsic`，仅识别到 MISELECT/MIREG 非法指令时允许 SKIP | 缺少 M-level IMSIC CSR 时没有内层 Linux/THP/关机覆盖；探测通过即自动运行完整启动。 |
| LTP `pcrypt_aead01` 的算法名不匹配 | 对锁定制品只替换唯一 NUL 结尾算法字符串的驱动名 | 完整原始 LTP 断言仍执行；保留原件与派生件哈希，不豁免算法缺失。 |
| 新完整回归的 nested L1 外部中断循环 | 在受保护的 bank 切换中立即安装 incoming HVIP/AIA 状态 | 旧内核上的新 selftest 先复现 pending 位串扰；新内核须通过该 selftest 及 L2 Linux/THP/关机检查，不豁免 nested。 |

此前 3 个 FAIL case 的原日志与报告仍保存在
`/tmp/linux-ci-full-e028969-20261003`。本节的跳过不将该历史运行改判为通过。

随后 `/tmp/linux-ci-converged-full-20261003` 完整回归为 22 PASS、5 PASS_WITH_SKIPS、1 FAIL。nested 在 L2 `/init` 阶段、THP workload 之前停滞；现场为 L1 HVIP.VSEIP=1、irqs_pending=0、HGEIP=0。采样后由操作员终止并由 harness 记录 FAIL，不是测量出的超时。该轮原始结果也保留，不纳入本轮 PASS 统计。

`hmode_switch()` 原先切换软件 active 标志和 VS CSR 后，要等下一轮 run-loop
才更新 HVIP/HVICTL/HVIPRIO；期间若发生 vCPU put/load，可能把 outgoing 值保存
进 incoming bank。本轮在受保护的切换区间立即调用原有中断状态恢复函数，
保证调度保存时软件身份和物理 CSR 属于同一层。

新增 hmode selftest 使用 4096 次 L1/L2 切换、100 us 周期信号和不同的优先级，
检查 L2 的 VSEIP 不丢失、L1 不出现残留 VSEIP、两层优先级保持。相同最终二进制
在旧内核上报 `0x0 != 0x400`，修复后通过；对照日志分别为
`/tmp/linux-ci-nested-irq-before2-20261003/uart.log` 和
`/tmp/linux-ci-nested-irq-after3-20261003/uart.log`。此测试仅断言三种 VS 中断位，
没有把该 QEMU 版本 HVIP 读回中混入的宿主 STIP 位纳入比较。

本轮正式 `kmh-kvm` 也通过该新增 selftest；`kmh-kvm-linux-nested` 用时
1259.89 秒，L2 完成 64 MiB THP 数据校验，L1/L2 均正常关机。这里记录一次完整
回归和定向对照的结果，不把它扩展为长期压力或硬件时序验证。

### 报告中的子结果与 SKIP

#### kmh-kvm — PASS_WITH_SKIPS

实际执行项通过，存在下列跳过。

- `kvm-reg-list`：PASS_WITH_SKIPS，rc=0。

<details>
<summary>80 条 SKIP 原文</summary>

```text
1..0 # SKIP - h not available, skipping tests
1..0 # SKIP - svadu not available, skipping tests
1..0 # SKIP - svvptc not available, skipping tests
1..0 # SKIP - zabha not available, skipping tests
1..0 # SKIP - zcf not available, skipping tests
1..0 # SKIP - zfbfmin not available, skipping tests
1..0 # SKIP - zicbop not available, skipping tests
1..0 # SKIP - zkr not available, skipping tests
1..0 # SKIP - ztso not available, skipping tests
1..0 # SKIP - zvbc not available, skipping tests
1..0 # SKIP - zvfbfmin not available, skipping tests
1..0 # SKIP - zvfbfwma not available, skipping tests
1..0 # SKIP - zvkg not available, skipping tests
1..0 # SKIP - zvkned not available, skipping tests
1..0 # SKIP - zvknha not available, skipping tests
1..0 # SKIP - zvknhb not available, skipping tests
1..0 # SKIP - zvksed not available, skipping tests
1..0 # SKIP - zvksh not available, skipping tests
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x803000000a010000 skipped [reason: host feature unavailable]
Register 0x803000000a010001 skipped [reason: host feature unavailable]
Register 0x803000000a010002 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
Register 0x8030000001000007 skipped [reason: host feature unavailable]
```

</details>

#### kmh-mm-full — PASS_WITH_SKIPS

实际执行项通过，存在下列跳过。

- `mm-uffd`：PASS_WITH_SKIPS，rc=0。

<details>
<summary>38 条 SKIP 原文</summary>

```text
Testing register-ioctls on anon... skipped [reason: feature missing]
Testing register-ioctls on shmem... skipped [reason: feature missing]
Testing register-ioctls on shmem-private... skipped [reason: feature missing]
Testing register-ioctls on hugetlb... skipped [reason: feature missing]
Testing register-ioctls on hugetlb-private... skipped [reason: feature missing]
Testing wp-fork on anon... skipped [reason: feature missing]
Testing wp-fork on shmem... skipped [reason: feature missing]
Testing wp-fork on shmem-private... skipped [reason: feature missing]
Testing wp-fork on hugetlb... skipped [reason: feature missing]
Testing wp-fork on hugetlb-private... skipped [reason: feature missing]
Testing wp-fork-with-event on anon... skipped [reason: feature missing]
Testing wp-fork-with-event on shmem... skipped [reason: feature missing]
Testing wp-fork-with-event on shmem-private... skipped [reason: feature missing]
Testing wp-fork-with-event on hugetlb... skipped [reason: feature missing]
Testing wp-fork-with-event on hugetlb-private... skipped [reason: feature missing]
Testing wp-fork-pin on anon... skipped [reason: feature missing]
Testing wp-fork-pin on shmem... skipped [reason: feature missing]
Testing wp-fork-pin on shmem-private... skipped [reason: feature missing]
Testing wp-fork-pin on hugetlb... skipped [reason: feature missing]
Testing wp-fork-pin on hugetlb-private... skipped [reason: feature missing]
Testing wp-fork-pin-with-event on anon... skipped [reason: feature missing]
Testing wp-fork-pin-with-event on shmem... skipped [reason: feature missing]
Testing wp-fork-pin-with-event on shmem-private... skipped [reason: feature missing]
Testing wp-fork-pin-with-event on hugetlb... skipped [reason: feature missing]
Testing wp-fork-pin-with-event on hugetlb-private... skipped [reason: feature missing]
Testing wp-unpopulated on anon... skipped [reason: feature missing]
Testing minor-wp on shmem... skipped [reason: feature missing]
Testing minor-wp on hugetlb... skipped [reason: feature missing]
Testing sigbus-wp on anon... skipped [reason: feature missing]
Testing sigbus-wp on shmem... skipped [reason: feature missing]
Testing sigbus-wp on shmem-private... skipped [reason: feature missing]
Testing sigbus-wp on hugetlb... skipped [reason: feature missing]
Testing sigbus-wp on hugetlb-private... skipped [reason: feature missing]
Testing events-wp on anon... skipped [reason: feature missing]
Testing events-wp on shmem... skipped [reason: feature missing]
Testing events-wp on shmem-private... skipped [reason: feature missing]
Testing events-wp on hugetlb... skipped [reason: feature missing]
Testing events-wp on hugetlb-private... skipped [reason: feature missing]
```

</details>

#### kmh-riscv-full — PASS_WITH_SKIPS

实际执行项通过，存在下列跳过。

- `riscv-vector`：PASS_WITH_SKIPS，rc=0。

<details>
<summary>2 条 SKIP 原文</summary>

```text
ok 1 global.get_control_no_v # SKIP Test expects vector to be not supported
ok 2 global.set_control_no_v # SKIP Test expects vector to be not supported
```

</details>

#### kmh-ltp-crypto — PASS_WITH_SKIPS

实际执行项通过，存在下列跳过。

- `ltp-af_alg01`：PASS_WITH_SKIPS，rc=0。kernel doesn't have hash algorithm 'md5-generic'; kernel doesn't have hash algorithm 'sha1-generic'; kernel doesn't have hash algorithm 'sha224-generic'; kernel doesn't have hash algorithm 'sha256-generic'
- `ltp-af_alg02`：SKIP，rc=32。kernel doesn't support skcipher algorithm 'salsa20'
- `ltp-af_alg04`：SKIP，rc=32。kernel doesn't have hash algorithm 'vmac64(aes)'; kernel doesn't have hash algorithm 'vmac(aes)'; kernel doesn't have hash algorithm 'vmac64(sm4)'; kernel doesn't have hash algorithm 'vmac(sm4)'; kernel doesn't have hash algorithm 'vmac64(sm4-generic)'; kernel doesn't have hash algorithm 'vmac(sm4-generic)'

#### kmh-kvm-linux-mmode — PASS_WITH_SKIPS

实际执行项通过，存在下列跳过。

- `inner-mmode`：SKIP，rc=4。M-mode IMSIC CSR emulation unavailable

## 各 case 的实际 QEMU 启动命令

以下外层命令来自本轮 `process.json`。`-serial chardev:uart`/`-qmp` 是 harness 的
真实采集通道；`run.sh` 提供可人工查看串口的等价五段式启动。路径中的 RUN 仅为
缩短展示，指向下列本轮目录。后续复现应生成新目录，不覆盖原结果。

```sh
RUN=/tmp/linux-ci-converged-final-20261003
```

### kmh-boot-1

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-boot-1/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-boot-1/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 1 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-1core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-boot-1/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-boot-1/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-jrc25z5d/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-jrc25z5d/qmp,server=on,wait=off
```

### kmh-boot-16

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-boot-16/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-boot-16/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 16 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-16core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-boot-16/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-boot-16/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-avscbn8j/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-avscbn8j/qmp,server=on,wait=off
```

### kmh-boot-2

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-boot-2/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-boot-2/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 2 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-2core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-boot-2/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-boot-2/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-227q90zl/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-227q90zl/qmp,server=on,wait=off
```

### kmh-boot-4

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-boot-4/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-boot-4/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-4core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-boot-4/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-boot-4/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-e26cu0ga/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-e26cu0ga/qmp,server=on,wait=off
```

### kmh-boot-8

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-boot-8/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-boot-8/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 8 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-8core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-boot-8/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-boot-8/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-onuun3fy/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-onuun3fy/qmp,server=on,wait=off
```

### bosc-boot-1

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/bosc-boot-1/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/bosc-boot-1/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M kmh-bosc-soc,soc-mode=single,boot-source=ddr,core-mask=0x1,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 16,maxcpus=17 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-bosc-soc-1die1c/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/bosc-boot-1/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/bosc-boot-1/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-sk1dixg7/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-sk1dixg7/qmp,server=on,wait=off
```

### bosc-boot-16

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/bosc-boot-16/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/bosc-boot-16/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M kmh-bosc-soc,soc-mode=single,boot-source=ddr,core-mask=0xffff,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 16,maxcpus=17 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-bosc-soc-1die16c/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/bosc-boot-16/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/bosc-boot-16/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-sxhfhfpm/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-sxhfhfpm/qmp,server=on,wait=off
```

### kmh-mm-short

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-mm-short/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-mm-short/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `mm-map-fixed` → `mm-madv-populate` → `mm-mremap` → `mm-prctl-thp`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-4core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-mm-short/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-mm-short/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-628yxc9n/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-628yxc9n/qmp,server=on,wait=off
```

### kmh-crypto

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-crypto/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-crypto/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `crypto-afalg`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-4core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-crypto/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-crypto/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-vgi92zgb/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-vgi92zgb/qmp,server=on,wait=off
```

### kmh-riscv

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-riscv/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-riscv/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `riscv-hwprobe` → `riscv-cbo` → `riscv-which-cpus` → `riscv-zicbop`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-4core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-riscv/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-riscv/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-gd7la2ca/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-gd7la2ca/qmp,server=on,wait=off
```

### kmh-kvm

结果：**PASS_WITH_SKIPS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-kvm/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-kvm/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `kvm-mmode` → `kvm-hmode` → `kvm-reg-list` → `kvm-timer` → `kvm-memslots`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-4core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-kvm/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-kvm/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-l6alimgj/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-l6alimgj/qmp,server=on,wait=off
```

### kmh-genirq

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-genirq/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-genirq/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `genirq-range` → `genirq-same` → `genirq-random`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off,my-virtio-devices=genirq,my-virtio-genirq=on \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-4core-genirq/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-genirq/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-genirq/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-8wxg23aj/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-8wxg23aj/qmp,server=on,wait=off
```

### kmh-virtio-iommu-s1

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-virtio-iommu-s1/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-virtio-iommu-s1/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `virtio-iommu-s1`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M "xiangshan-kunminghu,generated-dtb=off,my-virtio-devices=iommu,,blk,my-virtio-iommu=on,my-virtio-blk=on,my-virtio-iommu-mode=s1,my-virtio-iommu-devices=blk,my-virtio-blk-image=${RUN}/results/kmh-virtio-iommu-s1/blk.ext4" \
  -accel tcg \
  -m 16G \
  -smp 1 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-1core-virtio-iommu/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-virtio-iommu-s1/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-virtio-iommu-s1/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-pi1xde47/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-pi1xde47/qmp,server=on,wait=off
```

### kmh-nvme-1

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-nvme-1/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-nvme-1/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `native-nvme`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off,dw-pcie=on,iommu-sys=on \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-4core-pcie-iommu/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-nvme-1/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-nvme-1/trigger.info,addr=0x90000000" \
  -drive "file=${RUN}/results/kmh-nvme-1/nvme0.raw,if=none,id=nvme0,format=raw,cache=none" \
  -device nvme,drive=nvme0,bus=dw-pcie,addr=0,serial=LINUXCI0 \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-3as9p5nb/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-3as9p5nb/qmp,server=on,wait=off
```

### kmh-nvme-2

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-nvme-2/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-nvme-2/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `native-nvme`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off,dw-pcie=on,iommu-sys=on \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-4core-pcie-iommu/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-nvme-2/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-nvme-2/trigger.info,addr=0x90000000" \
  -drive "file=${RUN}/results/kmh-nvme-2/nvme0.raw,if=none,id=nvme0,format=raw,cache=none" \
  -device nvme,drive=nvme0,bus=dw-pcie,addr=0,serial=LINUXCI0 \
  -drive "file=${RUN}/results/kmh-nvme-2/nvme1.raw,if=none,id=nvme1,format=raw,cache=none" \
  -device nvme,drive=nvme1,bus=dw-pcie1,addr=0,serial=LINUXCI1 \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-898f_wpg/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-898f_wpg/qmp,server=on,wait=off
```

### bosc-nvme-1

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/bosc-nvme-1/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/bosc-nvme-1/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `native-nvme`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M kmh-bosc-soc,soc-mode=single,boot-source=ddr,core-mask=0xffff,generated-dtb=off,dw-pcie=on,iommu-sys=on \
  -accel tcg \
  -m 16G \
  -smp 16,maxcpus=17 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-bosc-soc-1die16c-pcie-iommu/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/bosc-nvme-1/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/bosc-nvme-1/trigger.info,addr=0x90000000" \
  -drive "file=${RUN}/results/bosc-nvme-1/nvme0.raw,if=none,id=nvme0,format=raw,cache=none" \
  -device nvme,drive=nvme0,bus=pcie-d0-p0,addr=0,serial=LINUXCI0 \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-wte64jfv/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-wte64jfv/qmp,server=on,wait=off
```

### bosc-nvme-3

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/bosc-nvme-3/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/bosc-nvme-3/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `native-nvme`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M kmh-bosc-soc,soc-mode=single,boot-source=ddr,core-mask=0xffff,generated-dtb=off,dw-pcie=on,iommu-sys=on \
  -accel tcg \
  -m 16G \
  -smp 16,maxcpus=17 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-bosc-soc-1die16c-pcie-iommu/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/bosc-nvme-3/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/bosc-nvme-3/trigger.info,addr=0x90000000" \
  -drive "file=${RUN}/results/bosc-nvme-3/nvme0.raw,if=none,id=nvme0,format=raw,cache=none" \
  -device nvme,drive=nvme0,bus=pcie-d0-p0,addr=0,serial=LINUXCI0 \
  -drive "file=${RUN}/results/bosc-nvme-3/nvme1.raw,if=none,id=nvme1,format=raw,cache=none" \
  -device nvme,drive=nvme1,bus=pcie-d0-p1,addr=0,serial=LINUXCI1 \
  -drive "file=${RUN}/results/bosc-nvme-3/nvme2.raw,if=none,id=nvme2,format=raw,cache=none" \
  -device nvme,drive=nvme2,bus=pcie-d0-p2,addr=0,serial=LINUXCI2 \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-7fr2owmd/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-7fr2owmd/qmp,server=on,wait=off
```

### kmh-mm-full

结果：**PASS_WITH_SKIPS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-mm-full/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-mm-full/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `mm-uffd` → `mm-khugepaged` → `mm-thp` → `mm-zram`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-4core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-mm-full/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-mm-full/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-m81boljd/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-m81boljd/qmp,server=on,wait=off
```

### kmh-riscv-full

结果：**PASS_WITH_SKIPS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-riscv-full/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-riscv-full/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `riscv-vector` → `riscv-sigreturn` → `riscv-mmap`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-4core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-riscv-full/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-riscv-full/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-8fy8__7g/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-8fy8__7g/qmp,server=on,wait=off
```

### kmh-ltp-crypto

结果：**PASS_WITH_SKIPS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-ltp-crypto/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-ltp-crypto/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `ltp-af_alg01` → `ltp-af_alg02` → `ltp-af_alg03` → `ltp-af_alg04` → `ltp-af_alg05` → `ltp-af_alg06` → `ltp-af_alg07` → `ltp-af_alg08` → `ltp-pcrypt_aead01` → `ltp-crypto_user01` → `ltp-crypto_user02`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-4core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-ltp-crypto/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-ltp-crypto/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-smlkz065/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-smlkz065/qmp,server=on,wait=off
```

### kmh-kvm-linux-direct

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-kvm-linux-direct/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-kvm-linux-direct/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `inner-direct`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 1 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-1core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-kvm-linux-direct/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-kvm-linux-direct/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-pnnvwjt9/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-pnnvwjt9/qmp,server=on,wait=off
```

内层实际命令，来源：`evidence/inner-direct-8a8a3b5dc6494b5f8efd6694ee5f5dda/command.sh`。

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
  -append 'earlycon console=ttyS0,115200 root=/dev/vda ci_inner_mode=direct ci_inner_nonce=8a8a3b5dc6494b5f8efd6694ee5f5dda loglevel=7 unaligned_scalar_speed=slow unaligned_vector_speed=slow' \
  -bios none \
  -chardev socket,id=charfs,path=/mnt/linux-ci-inner.6rX0r3/fs.sock \
  -device vhost-user-fs-pci,chardev=charfs,tag=host0,bus=dw-pcie \
  -drive file=/mnt/linux-ci-inner.6rX0r3/root.ext4,format=raw,readonly=on,if=none,id=root \
  -device virtio-blk-pci,drive=root,bus=dw-pcie1
```

内层前置条件及具体测试由 `guest/inner-run.sh`、`guest/inner-test.sh` 管理；
仅复制上述 QEMU 命令不会自动创建 virtiofsd、rootfs copy、QMP 握手和绑核。

### kmh-kvm-linux-mmode

结果：**PASS_WITH_SKIPS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-kvm-linux-mmode/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-kvm-linux-mmode/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `inner-mmode`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 1 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-1core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-kvm-linux-mmode/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-kvm-linux-mmode/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-ip3xqo3j/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-ip3xqo3j/qmp,server=on,wait=off
```

本 case 的内层 Linux 由 IMSIC CSR 能力探测明确跳过，没有启动内层 QEMU；探测命令为 `/opt/tests/kvm/riscv/mmode_test --probe-imsic`，原文保存在 `evidence/inner-mmode-<nonce>/imsic-probe.log`。

内层前置条件及具体测试由 `guest/inner-run.sh`、`guest/inner-test.sh` 管理；
仅复制上述 QEMU 命令不会自动创建 virtiofsd、rootfs copy、QMP 握手和绑核。

### kmh-kvm-linux-nested

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-kvm-linux-nested/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-kvm-linux-nested/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `inner-nested`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off \
  -accel tcg \
  -m 16G \
  -smp 1 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-1core/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-kvm-linux-nested/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-kvm-linux-nested/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-r7bjy5ei/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-r7bjy5ei/qmp,server=on,wait=off
```

L1 启动命令，来源：`evidence/inner-nested-e404009e73b143ce84bf54b9e81a89b7/command.sh`。

```sh
/opt/inner/qemu \
  -M xiangshan-kunminghu,generated-dtb=on,dw-pcie=on,memory-backend=mem,kvm-nested=on \
  -accel kvm,riscv-aia=hwaccel \
  -cpu host \
  -smp 1 \
  -m 6G \
  -display none \
  -monitor none \
  -serial stdio \
  -no-reboot \
  -object memory-backend-memfd,id=mem,size=6G,share=on \
  -kernel /opt/host/Image \
  -append 'earlycon console=ttyS0,115200 root=/dev/vda ci_inner_mode=nested ci_inner_nonce=e404009e73b143ce84bf54b9e81a89b7 loglevel=7 unaligned_scalar_speed=slow unaligned_vector_speed=slow' \
  -bios none \
  -chardev socket,id=charfs,path=/mnt/linux-ci-inner.Jo3vhi/fs.sock \
  -device vhost-user-fs-pci,chardev=charfs,tag=host0,bus=dw-pcie \
  -drive file=/mnt/linux-ci-inner.Jo3vhi/root.ext4,format=raw,readonly=on,if=none,id=root \
  -device virtio-blk-pci,drive=root,bus=dw-pcie1
```

L2 启动命令，来源：`evidence/inner-direct-e404009e73b143ce84bf54b9e81a89b7-l2/command.sh`。

```sh
/opt/inner/qemu \
  -M xiangshan-kunminghu,generated-dtb=on,dw-pcie=on,memory-backend=mem \
  -accel kvm,riscv-aia=emul \
  -cpu host \
  -smp 1 \
  -m 2G \
  -display none \
  -monitor none \
  -serial stdio \
  -no-reboot \
  -object memory-backend-memfd,id=mem,size=2G,share=on \
  -kernel /opt/guest/Image \
  -append 'earlycon console=ttyS0,115200 root=/dev/vda ci_inner_mode=direct ci_inner_nonce=e404009e73b143ce84bf54b9e81a89b7-l2 loglevel=7 unaligned_scalar_speed=slow unaligned_vector_speed=slow' \
  -bios none \
  -chardev socket,id=charfs,path=/mnt/linux-ci-inner.q8kcqD/fs.sock \
  -device vhost-user-fs-pci,chardev=charfs,tag=host0,bus=dw-pcie \
  -drive file=/mnt/linux-ci-inner.q8kcqD/root.ext4,format=raw,readonly=on,if=none,id=root \
  -device virtio-blk-pci,drive=root,bus=dw-pcie1
```

内层前置条件及具体测试由 `guest/inner-run.sh`、`guest/inner-test.sh` 管理；
仅复制上述 QEMU 命令不会自动创建 virtiofsd、rootfs copy、QMP 握手和绑核。

### kmh-kvm-genirq

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-kvm-genirq/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-kvm-genirq/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `genirq-range` → `genirq-same` → `genirq-random` → `inner-genirq`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off,my-virtio-devices=genirq,my-virtio-genirq=on \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-4core-genirq/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-kvm-genirq/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-kvm-genirq/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-mjvrwvtr/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-mjvrwvtr/qmp,server=on,wait=off
```

内层实际命令，来源：`evidence/inner-genirq-dd67fd2ea94d45e582b94e2e281c82d6/command.sh`。

```sh
/opt/inner/qemu \
  -M xiangshan-kunminghu,generated-dtb=on,dw-pcie=on,memory-backend=mem,my-virtio-genirq=on,my-virtio-devices=genirq \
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
  -append 'earlycon console=ttyS0,115200 root=/dev/vda ci_inner_mode=genirq ci_inner_nonce=dd67fd2ea94d45e582b94e2e281c82d6 loglevel=7 unaligned_scalar_speed=slow unaligned_vector_speed=slow' \
  -bios none \
  -chardev socket,id=charfs,path=/mnt/linux-ci-inner.XDlwqV/fs.sock \
  -device vhost-user-fs-pci,chardev=charfs,tag=host0,bus=dw-pcie \
  -drive file=/mnt/linux-ci-inner.XDlwqV/root.ext4,format=raw,readonly=on,if=none,id=root \
  -device virtio-blk-pci,drive=root,bus=dw-pcie1
```

内层前置条件及具体测试由 `guest/inner-run.sh`、`guest/inner-test.sh` 管理；
仅复制上述 QEMU 命令不会自动创建 virtiofsd、rootfs copy、QMP 握手和绑核。

### kmh-kvm-genirq-deferred-2vm

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-kvm-genirq-deferred-2vm/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-kvm-genirq-deferred-2vm/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `inner-deferred`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off,my-virtio-devices=genirq,my-virtio-genirq=on \
  -accel tcg \
  -m 16G \
  -smp 4 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-4core-genirq/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-kvm-genirq-deferred-2vm/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-kvm-genirq-deferred-2vm/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-mr_sr3u0/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-mr_sr3u0/qmp,server=on,wait=off
```

内层实际命令，来源：`evidence/inner-deferred-ca766046543f4c998940c215318d6715-vm0/command.sh`。

```sh
/opt/inner/qemu \
  -M xiangshan-kunminghu,generated-dtb=on,dw-pcie=on,memory-backend=mem,my-virtio-genirq=on,my-virtio-devices=genirq,my-virtio-genirq-relay-delay-ms=100 \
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
  -append 'earlycon console=ttyS0,115200 root=/dev/vda ci_inner_mode=deferred ci_inner_nonce=ca766046543f4c998940c215318d6715-vm0 loglevel=7 unaligned_scalar_speed=slow unaligned_vector_speed=slow' \
  -bios none \
  -S \
  -qmp unix:/mnt/linux-ci-2vm-uv70tjm2/vm0.qmp,server=on,wait=off \
  -chardev socket,id=charfs,path=/mnt/linux-ci-inner.xYpdXw/fs.sock \
  -device vhost-user-fs-pci,chardev=charfs,tag=host0,bus=dw-pcie \
  -drive file=/mnt/linux-ci-inner.xYpdXw/root.ext4,format=raw,readonly=on,if=none,id=root \
  -device virtio-blk-pci,drive=root,bus=dw-pcie1
```

内层实际命令，来源：`evidence/inner-deferred-ca766046543f4c998940c215318d6715-vm1/command.sh`。

```sh
/opt/inner/qemu \
  -M xiangshan-kunminghu,generated-dtb=on,dw-pcie=on,memory-backend=mem,my-virtio-genirq=on,my-virtio-devices=genirq,my-virtio-genirq-relay-delay-ms=100 \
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
  -append 'earlycon console=ttyS0,115200 root=/dev/vda ci_inner_mode=deferred ci_inner_nonce=ca766046543f4c998940c215318d6715-vm1 loglevel=7 unaligned_scalar_speed=slow unaligned_vector_speed=slow' \
  -bios none \
  -S \
  -qmp unix:/mnt/linux-ci-2vm-uv70tjm2/vm1.qmp,server=on,wait=off \
  -chardev socket,id=charfs,path=/mnt/linux-ci-inner.sAaOJx/fs.sock \
  -device vhost-user-fs-pci,chardev=charfs,tag=host0,bus=dw-pcie \
  -drive file=/mnt/linux-ci-inner.sAaOJx/root.ext4,format=raw,readonly=on,if=none,id=root \
  -device virtio-blk-pci,drive=root,bus=dw-pcie1
```

内层前置条件及具体测试由 `guest/inner-run.sh`、`guest/inner-test.sh` 管理；
仅复制上述 QEMU 命令不会自动创建 virtiofsd、rootfs copy、QMP 握手和绑核。

### kmh-vfio-blk-s2

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-vfio-blk-s2/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-vfio-blk-s2/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `inner-vfio-s2`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M "xiangshan-kunminghu,generated-dtb=off,my-virtio-devices=iommu,,blk,my-virtio-iommu=on,my-virtio-blk=on,my-virtio-iommu-mode=s2,my-virtio-iommu-devices=blk,my-virtio-blk-image=${RUN}/results/kmh-vfio-blk-s2/blk.ext4" \
  -accel tcg \
  -m 16G \
  -smp 1 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-1core-virtio-iommu/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-vfio-blk-s2/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-vfio-blk-s2/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-xu290gi8/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-xu290gi8/qmp,server=on,wait=off
```

内层实际命令，来源：`evidence/inner-vfio-s2-89f4c8ded1b94aebb6fb69b20598d924/command.sh`。

```sh
/opt/inner/qemu \
  -M xiangshan-kunminghu,generated-dtb=on,dw-pcie=on,memory-backend=mem,my-virtio-vfio-platform=on \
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
  -append 'earlycon console=ttyS0,115200 root=/dev/vda ci_inner_mode=vfio-s2 ci_inner_nonce=89f4c8ded1b94aebb6fb69b20598d924 loglevel=7 unaligned_scalar_speed=slow unaligned_vector_speed=slow' \
  -bios none \
  -device vfio-platform,host=310a1000.virtio1,x-no-mmap=on \
  -chardev socket,id=charfs,path=/mnt/linux-ci-inner.yAnEOu/fs.sock \
  -device vhost-user-fs-pci,chardev=charfs,tag=host0,bus=dw-pcie \
  -drive file=/mnt/linux-ci-inner.yAnEOu/root.ext4,format=raw,readonly=on,if=none,id=root \
  -device virtio-blk-pci,drive=root,bus=dw-pcie1
```

内层前置条件及具体测试由 `guest/inner-run.sh`、`guest/inner-test.sh` 管理；
仅复制上述 QEMU 命令不会自动创建 virtiofsd、rootfs copy、QMP 握手和绑核。

### kmh-vfio-blk-s1s2

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-vfio-blk-s1s2/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-vfio-blk-s1s2/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `inner-vfio-s1s2`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M "xiangshan-kunminghu,generated-dtb=off,my-virtio-devices=iommu,,blk,my-virtio-iommu=on,my-virtio-blk=on,my-virtio-iommu-mode=two-stage,my-virtio-iommu-devices=blk,my-virtio-blk-image=${RUN}/results/kmh-vfio-blk-s1s2/blk.ext4" \
  -accel tcg \
  -m 16G \
  -smp 1 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-1core-virtio-iommu/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-vfio-blk-s1s2/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-vfio-blk-s1s2/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-6l4ahs4j/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-6l4ahs4j/qmp,server=on,wait=off
```

内层实际命令，来源：`evidence/inner-vfio-s1s2-f8900674d2564fa68e542eebaaf8a72b/command.sh`。

```sh
/opt/inner/qemu \
  -M xiangshan-kunminghu,generated-dtb=on,dw-pcie=on,memory-backend=mem,my-virtio-vfio-platform=on,my-virtio-iommu=on,my-virtio-iommu-relay=on,my-virtio-devices=iommu \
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
  -append 'earlycon console=ttyS0,115200 root=/dev/vda ci_inner_mode=vfio-s1s2 ci_inner_nonce=f8900674d2564fa68e542eebaaf8a72b loglevel=7 unaligned_scalar_speed=slow unaligned_vector_speed=slow' \
  -bios none \
  -device vfio-platform,host=310a1000.virtio1,x-no-mmap=on \
  -chardev socket,id=charfs,path=/mnt/linux-ci-inner.BLPWpN/fs.sock \
  -device vhost-user-fs-pci,chardev=charfs,tag=host0,bus=dw-pcie \
  -drive file=/mnt/linux-ci-inner.BLPWpN/root.ext4,format=raw,readonly=on,if=none,id=root \
  -device virtio-blk-pci,drive=root,bus=dw-pcie1
```

内层前置条件及具体测试由 `guest/inner-run.sh`、`guest/inner-test.sh` 管理；
仅复制上述 QEMU 命令不会自动创建 virtiofsd、rootfs copy、QMP 握手和绑核。

### kmh-vfio-genirq-aia-dma

结果：**PASS**。完整 UART：`/tmp/linux-ci-converged-final-20261003/results/kmh-vfio-genirq-aia-dma/uart0.log`；判定：`/tmp/linux-ci-converged-final-20261003/results/kmh-vfio-genirq-aia-dma/result.json`。

计划子测试（提前失败时不保证全部完成）：`boot` → `thp-default` → `inner-vfio-genirq`。

外层实际 argv：

```sh
"${RUN}/bundle/qemu-system-riscv64" \
  -L "${RUN}/bundle/share/qemu" \
  -M xiangshan-kunminghu,generated-dtb=off,my-virtio-devices=iommu,,genirq,my-virtio-iommu=on,my-virtio-genirq=on,my-virtio-iommu-mode=s2,my-virtio-iommu-devices=genirq \
  -accel tcg \
  -m 16G \
  -smp 1 \
  -no-reboot \
  -bios "${RUN}/bundle/firmware/kmh-v2-1core-genirq-iommu/fw_jump.bin" \
  -device "loader,file=${RUN}/bundle/host/Image,addr=0x80400000" \
  -device "loader,file=${RUN}/assets/rootfs/openEuler-minimal-rootfs-24.03-SP3-RVA23.ext4,addr=0x3c0000000" \
  -device "loader,file=${RUN}/results/kmh-vfio-genirq-aia-dma/workload.ext4,addr=0x3e0000000" \
  -device "loader,file=${RUN}/results/kmh-vfio-genirq-aia-dma/trigger.info,addr=0x90000000" \
  -display none \
  -monitor none \
  -chardev socket,id=uart,path=/tmp/linux-ci-qemu-b5hgbv34/uart,server=on,wait=on \
  -serial chardev:uart \
  -qmp unix:/tmp/linux-ci-qemu-b5hgbv34/qmp,server=on,wait=off
```

内层实际命令，来源：`evidence/inner-vfio-genirq-c357be4f5b6a48419f7262b83548dc2f/command.sh`。

```sh
/opt/inner/qemu \
  -M xiangshan-kunminghu,generated-dtb=on,dw-pcie=on,memory-backend=mem,my-virtio-vfio-platform=on \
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
  -append 'earlycon console=ttyS0,115200 root=/dev/vda ci_inner_mode=vfio-genirq ci_inner_nonce=c357be4f5b6a48419f7262b83548dc2f loglevel=7 unaligned_scalar_speed=slow unaligned_vector_speed=slow' \
  -bios none \
  -device vfio-platform,host=310a1000.virtio1,x-no-mmap=on \
  -chardev socket,id=charfs,path=/mnt/linux-ci-inner.J0YQO6/fs.sock \
  -device vhost-user-fs-pci,chardev=charfs,tag=host0,bus=dw-pcie \
  -drive file=/mnt/linux-ci-inner.J0YQO6/root.ext4,format=raw,readonly=on,if=none,id=root \
  -device virtio-blk-pci,drive=root,bus=dw-pcie1
```

内层前置条件及具体测试由 `guest/inner-run.sh`、`guest/inner-test.sh` 管理；
仅复制上述 QEMU 命令不会自动创建 virtiofsd、rootfs copy、QMP 握手和绑核。
