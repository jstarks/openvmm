// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Independent memory allocations and legacy configuration normalization.

use super::{MemoryConfig, NumaTopology, VirtioMemConfig};
use crate::worker::SharedMemoryFd;
use mesh::MeshPayload;
use std::collections::BTreeSet;

/// How an allocation is presented to the guest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, MeshPayload)]
pub enum MemoryAllocationKind {
    /// Firmware-enumerated RAM present at boot.
    Boot,
    /// A separately controlled, initially unplugged RAM window.
    Dynamic,
}

/// One independently backed allocation, possibly split into several GPA ranges.
#[derive(Debug, MeshPayload)]
pub struct MemoryAllocationConfig {
    pub id: String,
    pub vnode: u32,
    pub kind: MemoryAllocationKind,
    pub memory: MemoryConfig,
    /// Already opened file/section backing, independent of the legacy VM-wide
    /// restore handle. Dynamic file-backed reclaim is not yet supported.
    pub file: Option<SharedMemoryFd>,
}

impl MemoryAllocationConfig {
    /// Dynamic blocks must contain whole backing pages.
    pub fn dynamic_block_size(&self) -> u64 {
        let minimum = super::VIRTIO_MEM_BLOCK_SIZE;
        if self.memory.hugepages {
            self.memory.hugepage_size.unwrap_or(minimum).max(minimum)
        } else {
            minimum
        }
    }

    /// Normalizes legacy shorthands and validates references without allocating
    /// backing or assigning GPAs. Explicit and inline boot definitions conflict.
    pub fn normalize(
        allocations: &mut Vec<Self>,
        numa: &mut NumaTopology,
        virtio_mem: &mut [VirtioMemConfig],
    ) -> anyhow::Result<()> {
        anyhow::ensure!(!numa.nodes.is_empty(), "VM requires a guest NUMA node");
        let inline = numa.nodes.iter().any(|node| node.mem.is_some());
        anyhow::ensure!(
            allocations.is_empty() || !inline,
            "explicit memory allocations conflict with inline NUMA memory"
        );
        if allocations.is_empty() {
            for (vnode, node) in numa.nodes.iter_mut().enumerate() {
                if let Some(memory) = node.mem.take()
                    && memory.mem_size != 0
                {
                    allocations.push(Self {
                        id: format!("boot{vnode}"),
                        vnode: vnode as u32,
                        kind: MemoryAllocationKind::Boot,
                        memory,
                        file: None,
                    });
                }
            }
        }
        let mut referenced = BTreeSet::new();
        let device_count = virtio_mem.len();
        for (index, device) in virtio_mem.iter_mut().enumerate() {
            if let Some(id) = &device.allocation {
                let allocation = allocations
                    .iter()
                    .find(|allocation| &allocation.id == id)
                    .ok_or_else(|| anyhow::anyhow!("unknown virtio-mem allocation {id}"))?;
                anyhow::ensure!(
                    device.capacity == 0 || device.capacity == allocation.memory.mem_size,
                    "virtio-mem capacity conflicts with allocation {id}"
                );
                device.capacity = allocation.memory.mem_size;
            } else {
                let id = if device_count == 1 {
                    "virtio-mem".to_owned()
                } else {
                    format!("virtio-mem{index}")
                };
                anyhow::ensure!(
                    !allocations.iter().any(|allocation| allocation.id == id),
                    "legacy virtio-mem allocation ID conflicts with {id}"
                );
                allocations.push(Self {
                    id: id.clone(),
                    vnode: 0,
                    kind: MemoryAllocationKind::Dynamic,
                    memory: MemoryConfig {
                        mem_size: device.capacity,
                        prefetch_memory: false,
                        private_memory: false,
                        transparent_hugepages: true,
                        hugepages: false,
                        hugepage_size: None,
                        host_numa_node: None,
                    },
                    file: None,
                });
                device.allocation = Some(id);
            }
            anyhow::ensure!(
                referenced.insert(
                    device
                        .allocation
                        .as_ref()
                        .expect("resolved allocation")
                        .clone()
                ),
                "multiple virtio-mem devices reference the same allocation"
            );
            device.validate()?;
        }
        let mut ids = BTreeSet::new();
        let mut boot_size = 0u64;
        for allocation in allocations.iter() {
            anyhow::ensure!(
                !allocation.id.is_empty() && ids.insert(&allocation.id),
                "memory allocation IDs must be nonempty and unique: {}",
                allocation.id
            );
            anyhow::ensure!(
                (allocation.vnode as usize) < numa.nodes.len(),
                "allocation {} references unknown guest NUMA node {}",
                allocation.id,
                allocation.vnode
            );
            anyhow::ensure!(
                allocation.memory.mem_size != 0 && allocation.memory.mem_size.is_multiple_of(4096),
                "allocation {} size must be nonzero and page-aligned",
                allocation.id
            );
            anyhow::ensure!(
                allocation.memory.hugepage_size.is_none() || allocation.memory.hugepages,
                "allocation {}: hugepage_size requires hugepages",
                allocation.id
            );
            anyhow::ensure!(
                allocation
                    .memory
                    .hugepage_size
                    .is_none_or(|page| page.is_power_of_two() && page >= 4096),
                "allocation {} has an invalid hugepage size",
                allocation.id
            );
            anyhow::ensure!(
                !(allocation.memory.private_memory
                    && (allocation.file.is_some() || allocation.memory.hugepages))
                    && !(allocation.file.is_some() && allocation.memory.hugepages),
                "allocation {} has conflicting backing options",
                allocation.id
            );
            match allocation.kind {
                MemoryAllocationKind::Boot => {
                    boot_size = boot_size
                        .checked_add(allocation.memory.mem_size)
                        .ok_or_else(|| anyhow::anyhow!("total boot memory size overflow"))?;
                }
                MemoryAllocationKind::Dynamic => {
                    anyhow::ensure!(
                        referenced.contains(&allocation.id),
                        "dynamic allocation {} must be referenced by virtio-mem",
                        allocation.id
                    );
                }
            }
        }
        anyhow::ensure!(boot_size != 0, "VM requires boot memory");
        for device in virtio_mem {
            let allocation = allocations
                .iter()
                .find(|allocation| Some(&allocation.id) == device.allocation.as_ref())
                .expect("validated allocation reference");
            anyhow::ensure!(
                allocation.kind == MemoryAllocationKind::Dynamic,
                "virtio-mem requires a dynamic allocation"
            );
            let block = allocation.dynamic_block_size();
            anyhow::ensure!(
                block.is_power_of_two()
                    && device.capacity.is_multiple_of(block)
                    && device.requested_size.is_multiple_of(block),
                "virtio-mem allocation {} capacity and target must align to backing block size {block}",
                allocation.id
            );
        }
        Ok(())
    }

    /// Totals only boot allocations, not reserved dynamic capacity.
    pub fn boot_sizes(allocations: &[Self], num_nodes: usize) -> anyhow::Result<Vec<u64>> {
        let mut sizes = vec![0u64; num_nodes];
        for allocation in allocations
            .iter()
            .filter(|allocation| allocation.kind == MemoryAllocationKind::Boot)
        {
            let size = sizes
                .get_mut(allocation.vnode as usize)
                .ok_or_else(|| anyhow::anyhow!("unknown guest NUMA node"))?;
            *size = size
                .checked_add(allocation.memory.mem_size)
                .ok_or_else(|| anyhow::anyhow!("node memory size overflow"))?;
        }
        Ok(sizes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::{NumaNode, VirtioBus, VpAssignment};
    use test_with_tracing::test;

    fn memory(size: u64) -> MemoryConfig {
        MemoryConfig {
            mem_size: size,
            prefetch_memory: false,
            private_memory: false,
            transparent_hugepages: false,
            hugepages: false,
            hugepage_size: None,
            host_numa_node: None,
        }
    }

    fn topology() -> NumaTopology {
        NumaTopology {
            nodes: vec![NumaNode {
                mem: None,
                vps: VpAssignment::FromTopology,
            }],
            distances: vec![],
        }
    }

    fn allocation(id: &str, kind: MemoryAllocationKind) -> MemoryAllocationConfig {
        MemoryAllocationConfig {
            id: id.into(),
            vnode: 0,
            kind,
            memory: memory(128 << 20),
            file: None,
        }
    }

    #[test]
    fn independent_allocations_share_a_guest_node_not_backing_policy() {
        let mut numa = topology();
        let mut allocations = vec![
            allocation("boot", MemoryAllocationKind::Boot),
            allocation("hot", MemoryAllocationKind::Dynamic),
        ];
        allocations[0].memory.private_memory = true;
        allocations[0].memory.host_numa_node = Some(3);
        let mut device = vec![VirtioMemConfig {
            allocation: Some("hot".into()),
            capacity: 0,
            requested_size: 0,
            bus: VirtioBus::Mmio,
        }];
        MemoryAllocationConfig::normalize(&mut allocations, &mut numa, &mut device).unwrap();
        assert_eq!(device[0].capacity, 128 << 20);
        assert_eq!(
            MemoryAllocationConfig::boot_sizes(&allocations, 1).unwrap(),
            [128 << 20]
        );
        assert!(!allocations[1].memory.private_memory);
        assert_eq!(allocations[1].memory.host_numa_node, None);
        MemoryAllocationConfig::normalize(&mut allocations, &mut numa, &mut device).unwrap();
        assert_eq!(allocations.len(), 2);
    }

    #[test]
    fn devices_reference_distinct_dynamic_allocations_on_memory_only_nodes() {
        let mut numa = topology();
        numa.nodes.push(NumaNode {
            mem: None,
            vps: VpAssignment::Empty,
        });
        let mut allocations = vec![
            allocation("boot", MemoryAllocationKind::Boot),
            allocation("hot0", MemoryAllocationKind::Dynamic),
            allocation("hot1", MemoryAllocationKind::Dynamic),
        ];
        allocations[2].vnode = 1;
        let device = |id: &str| VirtioMemConfig {
            allocation: Some(id.into()),
            capacity: 0,
            requested_size: 0,
            bus: VirtioBus::Mmio,
        };
        let mut devices = vec![device("hot0"), device("hot1")];
        MemoryAllocationConfig::normalize(&mut allocations, &mut numa, &mut devices).unwrap();
        assert_eq!(
            MemoryAllocationConfig::boot_sizes(&allocations, 2).unwrap(),
            [128 << 20, 0]
        );
        let mut duplicates = vec![device("hot0"), device("hot0")];
        assert!(
            MemoryAllocationConfig::normalize(&mut allocations, &mut numa, &mut duplicates)
                .is_err()
        );
    }

    #[test]
    fn hugetlb_geometry_rejects_subpage_targets_before_backing_creation() {
        let mut numa = topology();
        let mut allocations = vec![
            allocation("boot", MemoryAllocationKind::Boot),
            allocation("huge", MemoryAllocationKind::Dynamic),
        ];
        allocations[1].memory.mem_size = 2 << 30;
        allocations[1].memory.hugepages = true;
        allocations[1].memory.hugepage_size = Some(1 << 30);
        let mut devices = vec![VirtioMemConfig {
            allocation: Some("huge".into()),
            capacity: 0,
            requested_size: 2 << 20,
            bus: VirtioBus::Mmio,
        }];
        assert!(
            MemoryAllocationConfig::normalize(&mut allocations, &mut numa, &mut devices).is_err()
        );
        devices[0].requested_size = 1 << 30;
        MemoryAllocationConfig::normalize(&mut allocations, &mut numa, &mut devices).unwrap();
        assert_eq!(allocations[1].dynamic_block_size(), 1 << 30);
        allocations[1].memory.mem_size = 128 << 20;
        devices[0].capacity = 0;
        devices[0].requested_size = 0;
        assert!(
            MemoryAllocationConfig::normalize(&mut allocations, &mut numa, &mut devices).is_err()
        );
    }

    #[test]
    fn legacy_memory_normalizes_once_without_inheriting_dynamic_policy() {
        let mut numa = topology();
        let mut boot = memory(256 << 20);
        boot.host_numa_node = Some(2);
        numa.nodes[0].mem = Some(boot);
        let mut allocations = vec![];
        let mut device = vec![VirtioMemConfig {
            allocation: None,
            capacity: 128 << 20,
            requested_size: 0,
            bus: VirtioBus::Mmio,
        }];
        MemoryAllocationConfig::normalize(&mut allocations, &mut numa, &mut device).unwrap();
        assert!(numa.nodes[0].mem.is_none());
        assert_eq!(allocations[0].memory.host_numa_node, Some(2));
        assert_eq!(allocations[1].memory.host_numa_node, None);
        MemoryAllocationConfig::normalize(&mut allocations, &mut numa, &mut device).unwrap();
        assert_eq!(allocations.len(), 2);
    }

    #[test]
    fn ambiguous_allocations_and_bad_references_are_rejected() {
        for case in 0..6 {
            let mut numa = topology();
            let mut allocations = vec![allocation("boot", MemoryAllocationKind::Boot)];
            let mut device = vec![];
            match case {
                0 => allocations.push(allocation("boot", MemoryAllocationKind::Boot)),
                1 => allocations[0].vnode = 1,
                2 => numa.nodes[0].mem = Some(memory(128 << 20)),
                3 => allocations.push(allocation("unused", MemoryAllocationKind::Dynamic)),
                4 | 5 => device.push(VirtioMemConfig {
                    allocation: Some(if case == 4 { "missing" } else { "boot" }.into()),
                    capacity: 0,
                    requested_size: 0,
                    bus: VirtioBus::Mmio,
                }),
                _ => unreachable!(),
            }
            assert!(
                MemoryAllocationConfig::normalize(&mut allocations, &mut numa, &mut device)
                    .is_err(),
                "case {case}"
            );
        }
    }
}
