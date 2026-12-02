# virtio-mem

Virtio-mem adds and removes guest RAM from a dedicated address window under
host control.

## Configuration

Configure each backing independently, then reference the dynamic allocation:

```bash
openvmm --kernel path/to/Image --initrd path/to/initrd \
  --memory-allocation id=boot,size=2G,shared=off \
  --memory-allocation id=hot,size=4G,kind=dynamic,thp=off \
  --virtio-mem allocation=hot,requested=512M
```

An allocation has a unique ID, size, guest `node` (default 0), and backing
options. Its `host_numa_node` controls host placement independently of the guest
node. Multiple boot allocations can share a guest node. Dynamic capacity is
not firmware-enumerated boot RAM; the device derives capacity from its referenced
allocation. Boot and dynamic backing policies are not inherited from each other.
With explicit allocations, `--numa` declares topology only, without size/backing
options. Do not mix explicit allocations with the `--memory` shorthand.

On a Linux host, configure ordinary boot RAM separately from the hotplug
window using the compatible shorthand:

```bash
openvmm --kernel path/to/Image --initrd path/to/initrd --memory 2G \
  --virtio-mem capacity=1G,requested=512M
```

`capacity` reserves guest address space, not populated host RAM. It must be a
nonzero multiple of 128 MiB. `requested` is the initial target amount of plugged
memory, defaults to zero, and must be a multiple of the 2 MiB device block size
within capacity. The guest driver chooses which blocks to plug.
This shorthand creates a shared dynamic allocation with THP enabled and OS-default
host placement, independently of boot RAM settings.

Use `shared=off` on an explicit dynamic allocation for private anonymous backing:

```text
--memory-allocation id=boot,size=2G
--memory-allocation id=hot,size=4G,kind=dynamic,shared=off
--virtio-mem allocation=hot,requested=512M
```

Private backing uses the existing single-VA-mapper restriction: it cannot be
copied into secondary or remote guest-memory mappers. Host NUMA placement and
optional THP remain allocation-local. Shared and private dynamic allocations
may coexist in the same VM on Linux.

The transport defaults to `bus=mmio`; `bus=pci` selects the existing conventional
PCI transport and requires a platform configured with that bus. PCIe port and
VPCI selection are not supported for this device.

The window is separate from firmware-enumerated boot RAM and is not a PCI BAR.
The full window remains available for the guest to select blocks from; lowering
the target does not shrink the usable address extent.

### Windows hosts

Windows supports private anonymous dynamic backing only. Use the explicit
`shared=off` allocation above; the `capacity=...` shorthand creates shared
backing and is not supported on Windows.

Each window uses one private VA reservation. PLUG commits only the requested
range before granting access; UNPLUG drains host accesses and decommits that
range without unmapping or splitting the reservation. Host NUMA preference
is applied at commitment. Replugged memory is zero-filled. Commit pressure
returns BUSY after cleanup, leaving the range unplugged.

Shared sections and explicit large-page dynamic backing are unsupported.
Windows dynamic windows use ordinary pageable anonymous memory. With `thp=on`
(the default), supported Windows hypervisor backends promote plugged 2 MiB
windows on first write using the soft-large-page path. Replug rearms promotion
for fresh commitment; unplugged ranges cannot trigger promotion. This is
best-effort and does not reserve explicit large pages. Boot RAM policies remain independent.
The single-mapper, isolation/VTL2 and external-sharing restrictions still apply.

### Linux hugetlb backing

For explicit hugetlb backing on Linux, use a shared dynamic allocation:

```text
--memory-allocation id=boot,size=2G
--memory-allocation id=hot,size=4G,kind=dynamic,hugepages=on,hugepage_size=2M
--virtio-mem allocation=hot,requested=512M
```

Provide a host hugepage pool of the selected size, on `host_numa_node` if
specified. Capacity does not reserve or allocate that whole pool: each accepted
PLUG allocates its exact range before granting access. Allocation pressure rolls
back any partial allocation and returns BUSY for retry; UNPLUG returns the pages
after draining host accesses. Boot hugetlb allocations still allocate eagerly.

The device block size is the larger of 2 MiB and the backing hugepage size.
Capacity must align to both 128 MiB and the device block size; initial and runtime
targets must align to the block size. For example, 1 GiB hugepages require 1 GiB
blocks, capacity alignment and target increments. The 128 MiB minimum window
alignment is not a host allocation batch. Hugetlb cannot use `shared=off`.

### Multiple windows and guest NUMA nodes

Repeat `--virtio-mem` to control distinct dynamic allocations independently:

```bash
openvmm --kernel path/to/Image --initrd path/to/initrd \
  --numa vps=[0-3] --numa vps=[] --processors 4 \
  --memory-allocation id=boot,size=2G,node=0 \
  --memory-allocation id=hot0,size=4G,node=0,kind=dynamic \
  --memory-allocation id=hot1,size=4G,node=1,kind=dynamic \
  --virtio-mem allocation=hot0,requested=512M \
  --virtio-mem allocation=hot1,requested=1G
```

Node 1 has neither boot RAM nor CPUs: its memory is supplied only through
virtio-mem. Each device has its own target, state, backing and runtime inspect
path. Several devices may belong to one guest node, but two devices cannot
control the same allocation. Unreferenced dynamic allocations are rejected.

Multi-node virtio-mem requires ACPI Linux direct boot or UEFI. The device
advertises `VIRTIO_MEM_F_ACPI_PXM`, with `node_id` set to the allocation's ACPI
proximity domain, not its host NUMA binding. SRAT describes every dynamic
window as enabled and hot-pluggable, including dynamic-only nodes; those
affinities do not expose the window as usable boot RAM. The guest OS may
number its NUMA nodes differently from ACPI proximity domains.

Single-node non-ACPI boot retains the no-proximity-feature behavior. Proximity
domains advertised by virtio-mem must fit its 16-bit `node_id` field.

## Runtime resizing

Use the existing host inspection interface to change the target. Find the
virtio-mem transport with `inspect -r` in the OpenVMM interactive console.
Relative to that transport node, update `device/worker/requested_size` with a
decimal byte count and read `device/memory/plugged_size` for the actual count:

```text
inspect <DEVICE_PATH>/device/worker/requested_size -u 1073741824
inspect <DEVICE_PATH>/device/memory/plugged_size
```

The target must remain block-aligned and within capacity. Invalid updates leave
the old target unchanged. Updates notify an initialized guest, including after
queue stop/resume; lowering the target does not forcibly unplug memory.
The plugged count comes from the memory owner, not a device-local bitmap or
host RSS measurement.

## Guest behavior and limits

Use a Linux guest with `CONFIG_VIRTIO_MEM` and memory-hotplug support. The device
requires negotiation of `VIRTIO_MEM_F_UNPLUGGED_INACCESSIBLE`: the guest must not
access unplugged blocks.

Target changes are cooperative. Linux must evacuate pages before unplugging
blocks and may not immediately reach a lower target. Host-side page locks cause
BUSY responses rather than discarding memory still used by I/O.

```admonish warning
The Linux prototype retains VA and partition mappings. Shared backing is reclaimed
by punching file holes; private anonymous backing uses `MADV_DONTNEED` on its
owning mapper. Accessing unplugged blocks can allocate host memory again;
hugetlb access can instead fail when no hugepage is available.
This is not a hard memory limit against a nonconforming guest.
```

Unplugged blocks cannot acquire new direct cached translations. Previously
admitted accesses finish before backing is reclaimed. Ordinary uncached access
may still succeed on Linux through the retained mapping.

Resetting or rebinding the virtio device preserves plugged memory and contents.
A full VM reset clears dynamic RAM after devices stop; ordinary boot RAM is
unaffected.

The prototype supports multiple independently controlled windows. On Linux, each dynamic
allocation supports ordinary shared or private anonymous RAM with optional THP,
or shared hugetlb backing, with independent host NUMA binding. Dynamic files and
prefetch remain unsupported. Boot allocations
have independent backing policies. Windows supports only private anonymous
dynamic allocations as described above. Isolation/VTL2, assigned
devices, external vhost-user memory sharing, save/restore, and servicing are not
supported. Persistent suspend is not advertised.
RPC clients use `VMConfig.memory_allocations` and repeated
`VMConfig.virtio_mem_devices` with the same references and restrictions. The
singular `VMConfig.virtio_mem` remains a compatible shorthand, but cannot be
combined with the repeated field.
The older `memory_config` and `numa_config.nodes[].memory` inputs remain
shorthands; mixing them with explicit allocations is rejected.
RPC `mmio_layout` supplies optional low/high gap sizes in bytes independently
of either memory form; it cannot be combined with nonzero legacy MMIO overrides.

## Integration testing

The packaged direct-boot test kernels enable memory hotplug/removal and
virtio-mem. Run the focused Linux guest scenarios with the normal artifacts:

```bash
cargo xflowey vmm-tests-run --filter "test(virtio_mem_)"
```

The private-backing scenario also covers ARM64 guests on Windows WHP:
use `--target windows-aarch64 --filter "test(virtio_mem_private)"` from WSL.
Custom kernel overrides must retain `CONFIG_MEMORY_HOTPLUG=y`,
`CONFIG_MEMORY_HOTREMOVE=y`, and `CONFIG_VIRTIO_MEM=y`.

The hugetlb variant also requires capability `virtio_mem_hugetlb` and at least
256 available 2 MiB hugepages on host node 0. Its 2 GiB window deliberately
exceeds that 512 MiB pool. Only advertise the capability after provisioning
an appropriate pool; the test does not change host pool settings.

For implementation interfaces, see
[`virtio_mem`](https://openvmm.dev/rustdoc/linux/virtio_mem/) and
[`RamControl`](https://openvmm.dev/rustdoc/linux/vmcore/ram_control/trait.RamControl.html).
