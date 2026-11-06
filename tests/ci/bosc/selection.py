"""Whole-MR impact selection. SPDX-License-Identifier: GPL-2.0-or-later"""
import os
from common import catalog, git, config_hash, read_json, write_json
import uuid

GROUPS = {
    'mm/': {'mm'}, 'crypto/': {'crypto'},
    'drivers/dma-buf/': {'dmabuf'},
    'drivers/gpu/drm/vgem/': {'dmabuf'},
    'include/uapi/linux/dma-buf.h': {'dmabuf'},
    'include/uapi/linux/dma-heap.h': {'dmabuf'},
    'include/uapi/linux/udmabuf.h': {'dmabuf'},
    'include/linux/dma-buf.h': {'dmabuf'},
    'include/linux/dma-fence': {'dmabuf'},
    'include/linux/dma-resv.h': {'dmabuf'},
    'tools/testing/selftests/dmabuf-heaps/': {'dmabuf'},
    'tools/testing/selftests/drivers/dma-buf/': {'dmabuf'},
    'drivers/android/': {'binder'},
    'include/uapi/linux/android/': {'binder'},
    'tools/testing/selftests/filesystems/binderfs/': {'binder'},
    'drivers/media/': {'video'},
    'include/media/': {'video'},
    'include/uapi/linux/virtio_video.h': {'video'},
    'include/uapi/linux/videodev2.h': {'video'},
    'tools/testing/selftests/media_tests/': {'video'},
    'arch/riscv/boot/dts/bosc/kmh-v2-2core-video': {'video'},
    'arch/riscv/kvm/': {'kvm', 'genirq', 'virtio-iommu', 'native-iommu'},
    'drivers/virtio/virtio_genirq': {'genirq', 'virtio-iommu'},
    'drivers/virtio/virtio_iommu': {'virtio-iommu'},
    'drivers/iommu/': {'virtio-iommu', 'native-iommu'},
    'drivers/vfio/': {'virtio-iommu', 'native-iommu'},
    'drivers/pci/': {'pcie', 'native-iommu'},
    'drivers/nvme/': {'pcie', 'native-iommu'},
    'tools/testing/selftests/mm/': {'mm'},
    'tools/testing/selftests/kvm/': {'kvm'},
    'tools/testing/selftests/riscv/': {'riscv'},
    'tools/testing/selftests/virtio_genirq/': {'genirq'},
}


def changed_paths(base, head='HEAD'):
    merge_base = git('merge-base', base, head).decode().strip()
    # --name-only -z with --no-renames returns both sides of renames as D+A.
    names = git('diff', '--name-only', '--no-renames', '-z', merge_base, head).decode().split('\0')
    if not os.environ.get('CI'):
        names += git('diff', '--name-only', '-z', 'HEAD').decode().split('\0')
        names += git('ls-files', '--others', '--exclude-standard', '-z').decode().split('\0')
    return sorted(set(filter(None, names)))


def impact(paths):
    groups = {'boot'}
    code = False
    for path in paths:
        if (path.startswith('Documentation/') and path.endswith(('.rst', '.txt', '.svg', '.png'))) or path in ('README', 'COPYING', 'CREDITS'):
            continue
        code = True
        matching = [value for prefix, value in GROUPS.items() if path.startswith(prefix)]
        if not matching:
            return None  # Unknown/common/config/CI: all eligible cases.
        for value in matching:
            groups.update(value)
    return groups if code else set()


def select(work, base=None, full=False, requested=None):
    if (work / 'selection.json').exists():
        raise ValueError('selection already exists; use a new work directory')
    all_cases = catalog()
    only = os.environ.get('LINUX_CI_ONLY')
    only_group = None
    if only:
        if requested:
            raise ValueError('LINUX_CI_ONLY cannot be combined with --case')
        if only in {case['id'] for case in all_cases}:
            requested = [only]
            only_reason = 'case ' + only
        elif only in {case['group'] for case in all_cases}:
            only_group = only
            only_reason = 'group ' + only
        else:
            raise ValueError('unknown LINUX_CI_ONLY group or case ID: ' + only)
    source = os.environ.get('CI_PIPELINE_SOURCE', '')
    base = base or os.environ.get('CI_MERGE_REQUEST_DIFF_BASE_SHA')
    full = full or os.environ.get('LINUX_CI_FULL') == '1' or source == 'schedule' or bool(os.environ.get('CI_COMMIT_TAG'))
    full |= bool(os.environ.get('CI_DEFAULT_BRANCH')) and os.environ.get('CI_COMMIT_BRANCH') == os.environ.get('CI_DEFAULT_BRANCH')
    full |= not os.environ.get('CI') and not base
    paths = []
    groups = None
    reason = 'full' if full else 'all MR tests'
    if base and not only:
        try:
            paths = changed_paths(base, os.environ.get('CI_COMMIT_SHA', 'HEAD'))
            groups = impact(paths)
            reason = 'whole change range' if groups is not None else 'common/unknown changes'
        except Exception:
            reason = 'diff unavailable; conservative selection'
    if requested and set(requested) - {c['id'] for c in all_cases}:
        raise ValueError('unknown case ID')
    if only:
        reason = 'LINUX_CI_ONLY ' + only_reason
    selected = [c['id'] for c in all_cases if (c['id'] in requested if requested else
                (full or c['tier'] == 'mr') and (groups is None or c['group'] in groups)
                and (only_group is None or c['group'] == only_group))]
    data = {'run_id': uuid.uuid4().hex, 'harness_sha256': config_hash(), 'selected': selected,
            'reason': reason, 'paths': paths, 'full': full}
    write_json(work / 'selection.json', data)
    return data


def selected(work):
    data = read_json(work / 'selection.json')
    if data['harness_sha256'] != config_hash():
        raise ValueError('harness changed after selection; create a fresh selection/run directory')
    return [c for c in catalog() if c['id'] in data['selected']]
