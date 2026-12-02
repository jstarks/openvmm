// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Dynamic RAM state, long-lived page locks, and backing reclaim.

mod client;

use crate::mapping_manager::{Mappable, MappingManagerClient};
use client::RamRequest;
pub use client::{DynamicRamClient, DynamicRamResolver};
use futures::StreamExt;
use memory_range::MemoryRange;
use pal_async::task::Spawn;
use parking_lot::Mutex;
use std::sync::Arc;
use vmcore::ram_control::{RamError, RamState};

#[derive(Debug, Copy, Clone, PartialEq, Eq)]
enum BlockState {
    Unplugged,
    Plugged,
    Withdrawing,
}

struct Block {
    state: BlockState,
}

pub(crate) struct RegionState {
    range: MemoryRange,
    block_size: u64,
    blocks: Vec<Block>,
}

impl RegionState {
    pub(crate) fn new(range: MemoryRange, block_size: u64) -> anyhow::Result<Self> {
        anyhow::ensure!(
            block_size.is_power_of_two()
                && block_size >= sparse_mmap::SparseMapping::page_size() as u64
                && !range.is_empty()
                && range.start().is_multiple_of(block_size)
                && range.len().is_multiple_of(block_size),
            "invalid dynamic RAM geometry"
        );
        let count = usize::try_from(range.len() / block_size)?;
        let mut blocks = Vec::new();
        blocks.try_reserve_exact(count)?;
        blocks.extend((0..count).map(|_| Block {
            state: BlockState::Unplugged,
        }));
        Ok(Self {
            range,
            block_size,
            blocks,
        })
    }

    fn indices(&self, address: u64, len: u64) -> Result<std::ops::Range<usize>, RamError> {
        let offset = address
            .checked_sub(self.range.start())
            .ok_or(RamError::InvalidRange)?;
        if len == 0
            || !offset.is_multiple_of(self.block_size)
            || !len.is_multiple_of(self.block_size)
            || offset
                .checked_add(len)
                .is_none_or(|end| end > self.range.len())
        {
            return Err(RamError::InvalidRange);
        }
        Ok((offset / self.block_size) as usize..((offset + len) / self.block_size) as usize)
    }
}

type Regions = Arc<Mutex<Vec<RegionState>>>;

pub(crate) enum DynamicBacking {
    Shared(Mappable),
    Private {
        numa_node: Option<u32>,
    },
    Hugetlb {
        mappable: Mappable,
        numa_node: Option<u32>,
    },
}

impl DynamicBacking {
    async fn prepare(
        &self,
        range: MemoryRange,
        offset: u64,
        mappings: &MappingManagerClient,
    ) -> Result<(), RamError> {
        if let Self::Private { numa_node } = self {
            #[cfg(windows)]
            return mappings.commit_private_ram(range, *numa_node).await;
            #[cfg(not(windows))]
            let _ = (numa_node, mappings);
        }
        let len = range.len();
        let Self::Hugetlb {
            mappable,
            numa_node,
        } = self
        else {
            return Ok(());
        };
        #[cfg(target_os = "linux")]
        {
            let file = mappable.clone();
            let node = *numa_node;
            let allocated = blocking::unblock(move || {
                sparse_mmap::allocate_shared_memory_hugetlb_range(&file, offset, len, node)
            })
            .await;
            match allocated {
                Ok(()) => Ok(()),
                Err(sparse_mmap::HugepageAllocationError::Setup(error)) => Err(RamError::Failed(
                    format!("hugetlb allocation setup failed: {error}"),
                )),
                Err(sparse_mmap::HugepageAllocationError::Allocation(error)) => {
                    mappable.discard(offset, len).map_err(|cleanup| {
                        RamError::Failed(format!(
                            "hugetlb allocation failed: {error}; rollback failed: {cleanup}"
                        ))
                    })?;
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::OutOfMemory
                            | std::io::ErrorKind::StorageFull
                            | std::io::ErrorKind::Interrupted
                            | std::io::ErrorKind::WouldBlock
                    ) {
                        Err(RamError::Busy)
                    } else {
                        Err(RamError::Failed(format!(
                            "hugetlb allocation failed: {error}"
                        )))
                    }
                }
            }
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = (mappable, numa_node, offset, len);
            Err(RamError::Failed(
                "dynamic hugetlb backing requires Linux".into(),
            ))
        }
    }
}

/// Starts a serialized memory-control service.
pub(crate) fn start(
    spawn: &impl Spawn,
    regions: Regions,
    index: usize,
    backing: DynamicBacking,
    mappings: MappingManagerClient,
) -> DynamicRamClient {
    let (base, size, block_size) = {
        let regions = regions.lock();
        let region = &regions[index];
        (region.range.start(), region.range.len(), region.block_size)
    };
    let (send, mut recv) = mesh::mpsc_channel();
    spawn
        .spawn("dynamic_ram", async move {
            let mut actor = DynamicRam {
                regions,
                index,
                backing,
                mappings,
                failed: None,
            };
            while let Some(request) = recv.next().await {
                match request {
                    RamRequest::Inspect(deferred) => {
                        let locks = actor
                            .mappings
                            .ram_lock_count(MemoryRange::new(base..base + size))
                            .await;
                        deferred.respond(|response| {
                            let regions = actor.regions.lock();
                            let region = &regions[index];
                            response
                                .field("base", base)
                                .field("capacity", size)
                                .field("block_size", block_size)
                                .field("failed", &actor.failed);
                            match &locks {
                                Ok(count) => {
                                    response.field("page_locks", count);
                                }
                                Err(error) => {
                                    response.field("page_locks_error", error.to_string());
                                }
                            }
                            if actor.failed.is_none() {
                                response.field(
                                    "plugged_size",
                                    region
                                        .blocks
                                        .iter()
                                        .filter(|block| block.state == BlockState::Plugged)
                                        .count() as u64
                                        * block_size,
                                );
                            }
                        });
                    }
                    RamRequest::Plug(rpc) => {
                        rpc.handle(async |(address, len)| {
                            actor.change(address, len, Change::Plug).await
                        })
                        .await;
                    }
                    RamRequest::Unplug(rpc) => {
                        rpc.handle(async |(address, len)| {
                            actor.change(address, len, Change::Unplug).await
                        })
                        .await;
                    }
                    RamRequest::UnplugAll(rpc) => {
                        rpc.handle(async |()| actor.change(base, size, Change::UnplugAll).await)
                            .await;
                    }
                    RamRequest::State(rpc) => rpc.handle_sync(|(address, len)| {
                        actor.check_failed()?;
                        let regions = actor.regions.lock();
                        let region = &regions[index];
                        let indices = region.indices(address, len)?;
                        let plugged = region.blocks[indices.clone()]
                            .iter()
                            .filter(|block| block.state == BlockState::Plugged)
                            .count();
                        Ok(if plugged == 0 {
                            RamState::Unplugged
                        } else if plugged == indices.len() {
                            RamState::Plugged
                        } else {
                            RamState::Mixed
                        })
                    }),
                    RamRequest::PluggedSize(rpc) => rpc.handle_sync(|()| {
                        actor.check_failed()?;
                        let regions = actor.regions.lock();
                        let region = &regions[index];
                        Ok(region
                            .blocks
                            .iter()
                            .filter(|block| block.state == BlockState::Plugged)
                            .count() as u64
                            * block_size)
                    }),
                }
            }
        })
        .detach();
    DynamicRamClient::new(base, size, block_size, send)
}

enum Change {
    Plug,
    Unplug,
    UnplugAll,
}

struct DynamicRam {
    regions: Regions,
    index: usize,
    backing: DynamicBacking,
    mappings: MappingManagerClient,
    failed: Option<String>,
}

impl DynamicRam {
    fn check_failed(&self) -> Result<(), RamError> {
        match &self.failed {
            Some(error) => Err(RamError::Failed(error.clone())),
            None => Ok(()),
        }
    }

    async fn change(&mut self, address: u64, len: u64, change: Change) -> Result<(), RamError> {
        self.check_failed()?;
        let plug = matches!(change, Change::Plug);
        let (indices, offset, previous) = {
            let mut regions = self.regions.lock();
            let region = &mut regions[self.index];
            let indices = region.indices(address, len)?;
            let blocks = &mut region.blocks[indices.clone()];
            if blocks
                .iter()
                .any(|block| block.state == BlockState::Withdrawing)
            {
                return Err(RamError::Busy);
            }
            if !matches!(change, Change::UnplugAll)
                && blocks
                    .iter()
                    .any(|block| (block.state == BlockState::Plugged) == plug)
            {
                return Err(RamError::WrongState);
            }
            let previous: Vec<_> = blocks.iter().map(|block| block.state).collect();
            for block in blocks {
                block.state = BlockState::Withdrawing;
            }
            (indices, address - region.range.start(), previous)
        };
        let range = MemoryRange::new(address..address + len);
        let revoke = if plug {
            match self.backing.prepare(range, offset, &self.mappings).await {
                Ok(()) => self
                    .mappings
                    .set_cache_eligibility(range, true)
                    .await
                    .map_err(|error| RamError::Failed(error.to_string())),
                Err(error) => Err(error),
            }
        } else {
            self.mappings.revoke_dynamic_ram(range).await
        };
        if let Err(error) = revoke {
            if matches!(error, RamError::Busy) {
                let mut regions = self.regions.lock();
                for (block, state) in regions[self.index].blocks[indices].iter_mut().zip(previous) {
                    block.state = state;
                }
                return Err(error);
            }
            let error = error.to_string();
            self.failed = Some(error.clone());
            return Err(RamError::Failed(error));
        }
        if !plug {
            let discard = match &self.backing {
                DynamicBacking::Shared(mappable) | DynamicBacking::Hugetlb { mappable, .. } => {
                    mappable.discard(offset, len).map_err(anyhow::Error::from)
                }
                DynamicBacking::Private { .. } => self.mappings.discard_private_ram(range).await,
            };
            if let Err(error) = discard {
                let error = error.to_string();
                self.failed = Some(error.clone());
                return Err(RamError::Failed(error));
            }
        }
        let mut regions = self.regions.lock();
        for block in &mut regions[self.index].blocks[indices] {
            block.state = if plug {
                BlockState::Plugged
            } else {
                BlockState::Unplugged
            };
        }
        Ok(())
    }
}

pub(crate) fn regions(states: Vec<RegionState>) -> Regions {
    Arc::new(Mutex::new(states))
}

#[cfg(all(test, windows))]
// UNSAFETY: Querying native allocation state without accessing reserved pages.
#[expect(unsafe_code)]
mod windows_tests {
    use super::*;
    use crate::{GuestMemoryBuilder, GuestMemoryManager, RamBackingRequest};
    use futures::executor::block_on;
    use guestmem::cached::with_access;
    use guestmem::{AccessType, GuestMemory, GuestMemoryAccess};
    use std::sync::mpsc;
    use std::time::Duration;
    use vmcore::ram_control::RamControl;
    use windows_sys::Win32::System::Memory::{
        MEM_COMMIT, MEM_RESERVE, MEMORY_BASIC_INFORMATION, PAGE_READONLY, PAGE_READWRITE,
        VirtualQuery,
    };

    const BLOCK: u64 = 2 * 1024 * 1024;
    const BASE: u64 = BLOCK;

    async fn build(capacity: u64) -> (GuestMemoryManager, GuestMemory, DynamicRamClient) {
        let manager = GuestMemoryBuilder::new()
            .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..BASE)]))
            .add_backing(
                RamBackingRequest::dynamic(MemoryRange::new(BASE..BASE + capacity), BLOCK)
                    .private_memory(true)
                    .host_numa_node(Some(0))
                    .transparent_hugepages(true),
            )
            .build(BASE + capacity)
            .await
            .unwrap();
        let memory = manager.client().guest_memory().await.unwrap();
        let control = manager.dynamic_ram()[0].clone();
        (manager, memory, control)
    }

    fn query(manager: &GuestMemoryManager, address: u64) -> MEMORY_BASIC_INFORMATION {
        let pointer = manager
            .va_mapper
            .mapping()
            .unwrap()
            .as_ptr()
            .wrapping_add(address as usize);
        let mut info = MEMORY_BASIC_INFORMATION::default();
        assert_ne!(
            // SAFETY: VirtualQuery inspects the address without dereferencing it
            // and receives a valid output buffer of the supplied size.
            unsafe {
                VirtualQuery(
                    pointer.cast(),
                    &mut info,
                    size_of::<MEMORY_BASIC_INFORMATION>(),
                )
            },
            0
        );
        info
    }

    #[pal_async::async_test]
    async fn private_soft_large_pages_rearm_after_replug(_spawn: impl Spawn) {
        use virt::ResolveMemoryFault;
        let manager = GuestMemoryBuilder::new()
            .supports_memory_fault_resolution(true)
            .add_backing(
                RamBackingRequest::dynamic(MemoryRange::new(BASE..BASE + 3 * BLOCK), BLOCK)
                    .private_memory(true)
                    .transparent_hugepages(true),
            )
            .build(BASE + 3 * BLOCK)
            .await
            .unwrap();
        let memory = manager.client().guest_memory().await.unwrap();
        let control = &manager.dynamic_ram()[0];
        let fault = MemoryRange::new(BASE..BASE + 4096);
        assert!(manager.va_mapper.resolve(fault, true).is_err());
        assert!(memory.write_plain(BASE, &1u64).is_err());
        assert_eq!(query(&manager, BASE).State, MEM_RESERVE);
        control.plug(BASE, 2 * BLOCK).await.unwrap();
        assert_eq!(query(&manager, BASE).Protect, PAGE_READONLY);
        memory.write_plain(BASE, &123u64).unwrap();
        memory.write_plain(BASE + BLOCK, &456u64).unwrap();
        assert_eq!(query(&manager, BASE).Protect, PAGE_READWRITE);
        assert_eq!(query(&manager, BASE + 2 * BLOCK).State, MEM_RESERVE);
        control.unplug(BASE, BLOCK).await.unwrap();
        assert!(memory.write_plain(BASE, &789u64).is_err());
        assert!(manager.va_mapper.resolve(fault, true).is_err());
        assert_eq!(query(&manager, BASE).State, MEM_RESERVE);
        assert_eq!(memory.read_plain::<u64>(BASE + BLOCK).unwrap(), 456);
        control.plug(BASE, BLOCK).await.unwrap();
        assert_eq!(query(&manager, BASE).Protect, PAGE_READONLY);
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 0);
        assert_eq!(
            manager.va_mapper.resolve(fault, true).unwrap(),
            MemoryRange::new(BASE..BASE + BLOCK)
        );
        assert_eq!(query(&manager, BASE).Protect, PAGE_READWRITE);
        memory.write_plain(BASE, &789u64).unwrap();
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 789);
        assert_eq!(query(&manager, BASE + BLOCK).Protect, PAGE_READWRITE);
        manager.reset_dynamic_ram().await.unwrap();
        assert_eq!(query(&manager, BASE).State, MEM_RESERVE);
        control.plug(BASE, BLOCK).await.unwrap();
        memory.write_plain(BASE, &101u64).unwrap();
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 101);
    }

    #[pal_async::async_test]
    async fn private_capacity_commits_only_plugged_ranges(_spawn: impl Spawn) {
        let capacity = 8 << 30;
        let (manager, memory, control) = build(capacity).await;
        let initial = query(&manager, BASE);
        assert_eq!(initial.State, MEM_RESERVE);
        assert_eq!(initial.RegionSize as u64, capacity);
        assert!(memory.read_plain::<u64>(BASE).is_err());
        assert!(
            manager
                .mapping_manager
                .client()
                .new_uncached_eager_mapper()
                .await
                .is_err()
        );
        control.plug(BASE, 3 * BLOCK).await.unwrap();
        assert_eq!(query(&manager, BASE).State, MEM_COMMIT);
        memory.write_plain(BASE, &11u64).unwrap();
        memory.write_plain(BASE + BLOCK, &22u64).unwrap();
        memory.write_plain(BASE + 2 * BLOCK, &33u64).unwrap();
        let held = memory
            .lock_user_gpns(AccessType::Read, &[(BASE + BLOCK) / 4096])
            .unwrap();
        assert!(matches!(
            control.unplug(BASE + BLOCK, BLOCK).await,
            Err(RamError::Busy)
        ));
        assert_eq!(query(&manager, BASE + BLOCK).State, MEM_COMMIT);
        drop(held);
        control.unplug(BASE + BLOCK, BLOCK).await.unwrap();
        assert_eq!(query(&manager, BASE + BLOCK).State, MEM_RESERVE);
        assert_eq!(
            query(&manager, BASE + BLOCK).AllocationBase,
            initial.AllocationBase
        );
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 11);
        assert_eq!(memory.read_plain::<u64>(BASE + 2 * BLOCK).unwrap(), 33);
        assert!(memory.read_plain::<u64>(BASE + BLOCK).is_err());
        control.plug(BASE + BLOCK, BLOCK).await.unwrap();
        assert_eq!(memory.read_plain::<u64>(BASE + BLOCK).unwrap(), 0);
        manager.reset_dynamic_ram().await.unwrap();
        let reset = query(&manager, BASE);
        assert_eq!(reset.State, MEM_RESERVE);
        assert_eq!(reset.RegionSize as u64, capacity);
        assert_eq!(reset.AllocationBase, initial.AllocationBase);
        assert_eq!(control.plugged_size().await.unwrap(), 0);
        control.plug(BASE, BLOCK).await.unwrap();
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 0);
    }

    #[pal_async::async_test]
    async fn private_decommit_waits_for_cached_reader(_spawn: impl Spawn) {
        let (manager, memory, control) = build(3 * BLOCK).await;
        control.plug(BASE, BLOCK).await.unwrap();
        memory.write_plain(BASE, &123u64).unwrap();
        let mapper = manager.va_mapper.clone();
        let mut cache = memory.cache_range(BASE, 8);
        let (entered_send, entered_recv) = mpsc::channel();
        let (closed_send, closed_recv) = mpsc::channel();
        let (release_send, release_recv) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            with_access(|scope| {
                let access = cache.access(scope);
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
                entered_send.send(()).unwrap();
                let deadline = std::time::Instant::now() + Duration::from_secs(5);
                while mapper.refresh_cache(scope, BASE, 8).is_some() {
                    assert!(std::time::Instant::now() < deadline);
                    std::thread::yield_now();
                }
                closed_send.send(()).unwrap();
                release_recv.recv().unwrap();
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
            });
        });
        entered_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        let unplug = std::thread::spawn(move || block_on(control.unplug(BASE, BLOCK)));
        closed_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(query(&manager, BASE).State, MEM_COMMIT);
        release_send.send(()).unwrap();
        reader.join().unwrap();
        unplug.join().unwrap().unwrap();
        assert_eq!(query(&manager, BASE).State, MEM_RESERVE);
    }

    #[pal_async::async_test]
    async fn windows_rejects_shared_dynamic_backing(_spawn: impl Spawn) {
        for request in [
            RamBackingRequest::dynamic(MemoryRange::new(BASE..BASE + BLOCK), BLOCK),
            RamBackingRequest::dynamic(MemoryRange::new(BASE..BASE + BLOCK), BLOCK)
                .hugepages(Some(BLOCK)),
        ] {
            assert!(
                GuestMemoryBuilder::new()
                    .add_backing(request)
                    .build(BASE + BLOCK)
                    .await
                    .is_err()
            );
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;
    use crate::{GuestMemoryBuilder, GuestMemoryManager, RamBackingRequest};
    use futures::executor::block_on;
    use guestmem::cached::with_access;
    use guestmem::{AccessType, GuestMemory, GuestMemoryAccess};
    use std::{
        fs::File,
        os::unix::fs::{FileExt, MetadataExt},
    };
    use vmcore::ram_control::RamControl;

    const BLOCK: u64 = 2 * 1024 * 1024;
    const BASE: u64 = BLOCK;

    async fn build_hugetlb(
        base: u64,
        capacity: u64,
        page: u64,
        node: Option<u32>,
    ) -> (GuestMemoryManager, GuestMemory, DynamicRamClient, File) {
        let manager = GuestMemoryBuilder::new()
            .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..BLOCK)]))
            .add_backing(
                RamBackingRequest::dynamic(MemoryRange::new(base..base + capacity), page)
                    .hugepages(Some(page))
                    .host_numa_node(node),
            )
            .build(base + capacity)
            .await
            .unwrap();
        let memory = manager.client().guest_memory().await.unwrap();
        let control = manager.dynamic_ram()[0].clone();
        let file = File::from(std::os::fd::OwnedFd::from(
            manager.guest_ram[1].mappable.clone().unwrap(),
        ));
        (manager, memory, control, file)
    }

    #[pal_async::async_test]
    #[ignore = "requires an isolated 2 MiB hugepage pool smaller than 2 GiB"]
    async fn hugetlb_sparse_capacity_allocates_and_reclaims_only_plugged_ranges(
        _spawn: impl Spawn,
    ) {
        let (manager, memory, control, file) = build_hugetlb(BASE, 2 << 30, BLOCK, Some(0)).await;
        assert_eq!(file.metadata().unwrap().blocks(), 0);
        assert!(
            memory
                .lock_user_gpns(AccessType::Read, &[BASE / 4096])
                .is_err()
        );
        control.plug(BASE, 2 * BLOCK).await.unwrap();
        assert_eq!(file.metadata().unwrap().blocks() * 512, 2 * BLOCK);
        memory.write_plain(BASE, &11u64).unwrap();
        memory.write_plain(BASE + BLOCK, &22u64).unwrap();
        let mut cache = memory.cache_range(BASE, 8);
        with_access(|scope| assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 11));
        let held = memory
            .lock_user_gpns(AccessType::Read, &[BASE / 4096])
            .unwrap();
        assert!(matches!(
            control.unplug(BASE, BLOCK).await,
            Err(RamError::Busy)
        ));
        assert_eq!(file.metadata().unwrap().blocks() * 512, 2 * BLOCK);
        drop(held);
        control.unplug(BASE, BLOCK).await.unwrap();
        assert_eq!(file.metadata().unwrap().blocks() * 512, BLOCK);
        assert!(with_access(|scope| manager.va_mapper.refresh_cache(scope, BASE, 8)).is_none());
        assert_eq!(memory.read_plain::<u64>(BASE + BLOCK).unwrap(), 22);
        control.plug(BASE, BLOCK).await.unwrap();
        with_access(|scope| assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 0));
        manager.reset_dynamic_ram().await.unwrap();
        assert_eq!(file.metadata().unwrap().blocks(), 0);
        assert_eq!(control.plugged_size().await.unwrap(), 0);
    }

    #[pal_async::async_test]
    #[ignore = "requires an isolated 2 MiB pool smaller than 2 GiB and zero hugepage overcommit"]
    async fn hugetlb_failed_partial_allocation_rolls_back_before_admission(_spawn: impl Spawn) {
        let (manager, memory, control, file) = build_hugetlb(BASE, 2 << 30, BLOCK, None).await;
        assert_eq!(file.metadata().unwrap().blocks(), 0);
        assert!(matches!(
            control.plug(BASE, 2 << 30).await,
            Err(RamError::Busy)
        ));
        assert_eq!(file.metadata().unwrap().blocks(), 0);
        assert_eq!(
            control.state(BASE, 2 << 30).await.unwrap(),
            RamState::Unplugged
        );
        assert_eq!(control.plugged_size().await.unwrap(), 0);
        assert!(with_access(|scope| manager.va_mapper.refresh_cache(scope, BASE, 8)).is_none());
        assert!(
            memory
                .lock_user_gpns(AccessType::Read, &[BASE / 4096])
                .is_err()
        );
        control.plug(BASE, BLOCK).await.unwrap();
        memory.write_plain(BASE, &123u64).unwrap();
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 123);
        manager.reset_dynamic_ram().await.unwrap();
        assert_eq!(file.metadata().unwrap().blocks(), 0);
    }

    #[pal_async::async_test]
    #[ignore = "requires 1 GiB hugetlb support with an empty 1 GiB pool"]
    async fn hugetlb_gigabyte_window_starts_without_reserving_capacity(_spawn: impl Spawn) {
        let base = 1 << 30;
        let (manager, _memory, control, file) = build_hugetlb(base, 2 * base, base, None).await;
        assert_eq!(control.block_size(), base);
        assert_eq!(file.metadata().unwrap().blocks(), 0);
        let _secondary = manager
            .mapping_manager
            .client()
            .new_uncached_eager_mapper()
            .await
            .unwrap();
        assert!(matches!(
            control.plug(base, base).await,
            Err(RamError::Busy)
        ));
        assert_eq!(file.metadata().unwrap().blocks(), 0);
        assert_eq!(control.plugged_size().await.unwrap(), 0);
        manager.reset_dynamic_ram().await.unwrap();
    }

    async fn build() -> (GuestMemoryManager, GuestMemory, DynamicRamClient) {
        build_with_private(false).await
    }

    async fn build_with_private(
        private: bool,
    ) -> (GuestMemoryManager, GuestMemory, DynamicRamClient) {
        let manager = GuestMemoryBuilder::new()
            .add_backing(RamBackingRequest::new(vec![MemoryRange::new(0..BASE)]))
            .add_backing(
                RamBackingRequest::dynamic(MemoryRange::new(BASE..BASE + 3 * BLOCK), BLOCK)
                    .private_memory(private),
            )
            .build(BASE + 3 * BLOCK)
            .await
            .unwrap();
        let memory = manager.client().guest_memory().await.unwrap();
        let control = manager.dynamic_ram()[0].clone();
        (manager, memory, control)
    }

    fn resident_pages(manager: &GuestMemoryManager, range: MemoryRange) -> usize {
        let page_size = sparse_mmap::SparseMapping::page_size();
        let address =
            manager.va_mapper.mapping().unwrap().as_ptr() as usize + range.start() as usize;
        let mut entries = vec![0u8; range.len() as usize / page_size * 8];
        File::open("/proc/self/pagemap")
            .expect("opening pagemap for reclaim validation")
            .read_exact_at(&mut entries, (address / page_size) as u64 * 8)
            .expect("reading mapped-page residency");
        entries
            .chunks_exact(8)
            .filter(|entry| u64::from_ne_bytes((*entry).try_into().unwrap()) & (1 << 63) != 0)
            .count()
    }

    #[pal_async::async_test]
    async fn private_discard_reclaims_pages_and_preserves_neighbors(_spawn: impl Spawn) {
        let (manager, memory, control) = build_with_private(true).await;
        assert!(
            manager
                .mapping_manager
                .client()
                .new_uncached_eager_mapper()
                .await
                .is_err()
        );
        control.plug(BASE, 3 * BLOCK).await.unwrap();
        for (offset, value) in [(0, 11u8), (BLOCK, 22), (2 * BLOCK, 33)] {
            memory
                .fill_at(BASE + offset, value, BLOCK as usize)
                .unwrap();
        }
        let range = MemoryRange::new(BASE + BLOCK..BASE + 2 * BLOCK);
        assert!(resident_pages(&manager, range) > 0);
        let mut cache = memory.cache_range(range.start(), 8);
        with_access(|scope| {
            assert_eq!(
                cache.access(scope).read_plain::<u64>(0).unwrap(),
                u64::from_ne_bytes([22; 8])
            )
        });
        assert!(
            manager
                .mapping_manager
                .client()
                .discard_private_ram(range)
                .await
                .is_err()
        );
        control.unplug(range.start(), range.len()).await.unwrap();
        assert_eq!(resident_pages(&manager, range), 0);
        assert!(
            with_access(|scope| manager.va_mapper.refresh_cache(scope, range.start(), 8)).is_none()
        );
        assert_eq!(memory.read_plain::<u8>(BASE).unwrap(), 11);
        assert_eq!(memory.read_plain::<u8>(BASE + 2 * BLOCK).unwrap(), 33);
        with_access(|scope| assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 0));
        control.plug(range.start(), range.len()).await.unwrap();
        let mut contents = vec![1u8; BLOCK as usize];
        memory.read_at(range.start(), &mut contents).unwrap();
        assert!(contents.iter().all(|&value| value == 0));
        assert!(
            with_access(|scope| manager.va_mapper.refresh_cache(scope, range.start(), 8)).is_some()
        );
    }

    #[pal_async::async_test]
    async fn interior_discard_retains_mapping_and_invalidates_cache(_spawn: impl Spawn) {
        let (manager, memory, control) = build().await;
        assert!(
            memory
                .lock_user_gpns(AccessType::Read, &[BASE / 4096])
                .is_err()
        );
        control.plug(BASE, 3 * BLOCK).await.unwrap();
        for (offset, value) in [(0, 11u64), (BLOCK, 22), (2 * BLOCK, 33)] {
            memory.write_plain(BASE + offset, &value).unwrap();
        }
        let backing = manager.guest_ram[1].mappable.clone().unwrap();
        let file = File::from(std::os::fd::OwnedFd::from(backing));
        let before = file.metadata().unwrap().blocks();
        let mut cache = memory.cache_range(BASE + BLOCK, 8);
        with_access(|scope| assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 22));
        control.unplug(BASE + BLOCK, BLOCK).await.unwrap();
        assert!(file.metadata().unwrap().blocks() < before);
        assert_eq!(control.plugged_size().await.unwrap(), 2 * BLOCK);
        assert_eq!(
            control.state(BASE, 3 * BLOCK).await.unwrap(),
            RamState::Mixed
        );
        assert!(
            with_access(|scope| manager.va_mapper.refresh_cache(scope, BASE + BLOCK, 8)).is_none()
        );
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 11);
        assert_eq!(memory.read_plain::<u64>(BASE + 2 * BLOCK).unwrap(), 33);
        // Ordinary fallback still succeeds through the retained sparse mapping.
        with_access(|scope| assert_eq!(cache.access(scope).read_plain::<u64>(0).unwrap(), 0));
        control.plug(BASE + BLOCK, BLOCK).await.unwrap();
        assert!(
            with_access(|scope| manager.va_mapper.refresh_cache(scope, BASE + BLOCK, 8)).is_some()
        );
        with_access(|scope| {
            cache.access(scope).write_plain(0, &44u64).unwrap();
        });
        assert_eq!(memory.read_plain::<u64>(BASE + BLOCK).unwrap(), 44);
    }

    #[pal_async::async_test]
    async fn locks_block_discard_and_failed_mixed_lock_rolls_back(_spawn: impl Spawn) {
        for private in [false, true] {
            let (_manager, memory, control) = build_with_private(private).await;
            control.plug(BASE, BLOCK).await.unwrap();
            memory.write_plain(BASE, &123u64).unwrap();
            for kernel in [false, true] {
                let held: Box<dyn std::any::Any> = if kernel {
                    Box::new(
                        memory
                            .lock_kernel_gpns(AccessType::Write, &[0, BASE / 4096])
                            .unwrap(),
                    )
                } else {
                    Box::new(
                        memory
                            .lock_user_gpns(AccessType::Write, &[0, BASE / 4096])
                            .unwrap(),
                    )
                };
                assert!(matches!(
                    control.unplug(BASE, BLOCK).await,
                    Err(RamError::Busy)
                ));
                assert!(matches!(
                    control.plug(BASE, BLOCK).await,
                    Err(RamError::WrongState)
                ));
                assert!(matches!(control.unplug_all().await, Err(RamError::Busy)));
                assert_eq!(control.state(BASE, BLOCK).await.unwrap(), RamState::Plugged);
                assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 123);
                drop(held);
            }
            assert!(
                memory
                    .lock_kernel_gpns(AccessType::Read, &[BASE / 4096, (BASE + BLOCK) / 4096])
                    .is_err()
            );
            control.unplug(BASE, BLOCK).await.unwrap();
            assert!(
                memory
                    .lock_kernel_gpns(AccessType::Read, &[BASE / 4096])
                    .is_err()
            );
            control.plug(BASE, BLOCK).await.unwrap();
            assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 0);
        }
    }

    #[pal_async::async_test]
    async fn lock_range_registers_before_exposing_pointers(_spawn: impl Spawn) {
        struct Verify<'a>(&'a dyn RamControl);
        // UNSAFETY: the test collector never retains or exposes guest memory references.
        #[expect(unsafe_code)]
        // SAFETY: this test collector does not retain the supplied references.
        unsafe impl<'a> guestmem::LockedRange<'a> for Verify<'_> {
            fn push_sub_range(&mut self, _range: &'a [std::sync::atomic::AtomicU8]) {
                assert!(matches!(
                    block_on(self.0.unplug(BASE, BLOCK)),
                    Err(RamError::Busy)
                ));
            }
        }
        let (_manager, memory, control) = build().await;
        control.plug(BASE, BLOCK).await.unwrap();
        let gpns = [BASE / 4096];
        let range = guestmem_core::ranges::PagedRange::new(0, 8, &gpns).unwrap();
        let held = memory
            .lock_range(AccessType::Read, range, Verify(&control))
            .unwrap();
        drop(held);
        control.unplug(BASE, BLOCK).await.unwrap();
    }

    #[pal_async::async_test]
    async fn lock_and_unplug_admission_are_atomic(_spawn: impl Spawn) {
        use std::sync::{Barrier, mpsc};
        let (_manager, memory, control) = build().await;
        for _ in 0..16 {
            control.plug(BASE, BLOCK).await.unwrap();
            let barrier = Arc::new(Barrier::new(2));
            let reader_barrier = barrier.clone();
            let reader_memory = memory.clone();
            let (locked_send, locked_recv) = mpsc::channel();
            let (release_send, release_recv) = mpsc::channel();
            let reader = std::thread::spawn(move || {
                reader_barrier.wait();
                let held = reader_memory.lock_user_gpns(AccessType::Read, &[BASE / 4096]);
                locked_send.send(held.is_ok()).unwrap();
                release_recv.recv().unwrap();
                drop(held);
            });
            barrier.wait();
            let result = control.unplug(BASE, BLOCK).await;
            let locked = locked_recv.recv().unwrap();
            assert_eq!(matches!(result, Err(RamError::Busy)), locked);
            if !locked {
                result.unwrap();
            }
            release_send.send(()).unwrap();
            reader.join().unwrap();
            if locked {
                control.unplug(BASE, BLOCK).await.unwrap();
            }
        }
    }

    #[pal_async::async_test]
    async fn secondary_mapper_locks_abort_withdrawal_everywhere(_spawn: impl Spawn) {
        let (manager, memory, control) = build().await;
        let mapper = manager
            .mapping_manager
            .client()
            .new_uncached_eager_mapper()
            .await
            .unwrap();
        let other = GuestMemory::new("secondary-dynamic", mapper.clone());
        control.plug(BASE, BLOCK).await.unwrap();
        let held = other
            .lock_kernel_gpns(AccessType::Read, &[BASE / 4096])
            .unwrap();
        assert!(matches!(
            control.unplug(BASE, BLOCK).await,
            Err(RamError::Busy)
        ));
        let primary_lock = memory
            .lock_user_gpns(AccessType::Read, &[BASE / 4096])
            .unwrap();
        assert_eq!(
            manager
                .mapping_manager
                .client()
                .ram_lock_count(MemoryRange::new(BASE..BASE + BLOCK))
                .await
                .unwrap(),
            2
        );
        assert!(matches!(control.unplug_all().await, Err(RamError::Busy)));
        assert!(
            memory
                .lock_user_gpns(AccessType::Read, &[(BASE + BLOCK) / 4096])
                .is_err()
        );
        assert_eq!(control.plugged_size().await.unwrap(), BLOCK);
        drop(primary_lock);
        drop(held);
        control.unplug(BASE, BLOCK).await.unwrap();
        assert!(with_access(|scope| mapper.refresh_cache(scope, BASE, 8)).is_none());
        assert!(with_access(|scope| manager.va_mapper.refresh_cache(scope, BASE, 8)).is_none());
        assert!(
            other
                .lock_user_gpns(AccessType::Read, &[BASE / 4096])
                .is_err()
        );
        control.plug(BASE, BLOCK).await.unwrap();
        memory.write_plain(BASE, &99u64).unwrap();
        assert_eq!(other.read_plain::<u64>(BASE).unwrap(), 99);
    }

    #[pal_async::async_test]
    async fn late_mapper_replays_plugged_and_unplugged_lock_admission(_spawn: impl Spawn) {
        let (manager, _memory, control) = build().await;
        control.plug(BASE, BLOCK).await.unwrap();
        let mapper = manager
            .mapping_manager
            .client()
            .new_uncached_eager_mapper()
            .await
            .unwrap();
        let memory = GuestMemory::new("late-dynamic", mapper);
        let held = memory
            .lock_user_gpns(AccessType::Read, &[BASE / 4096])
            .unwrap();
        assert!(
            memory
                .lock_user_gpns(AccessType::Read, &[(BASE + BLOCK) / 4096])
                .is_err()
        );
        assert!(matches!(
            control.unplug(BASE, BLOCK).await,
            Err(RamError::Busy)
        ));
        drop(held);
        control.unplug(BASE, BLOCK).await.unwrap();
    }

    #[pal_async::async_test]
    async fn discard_waits_for_admitted_cached_reader(_spawn: impl Spawn) {
        for private in [false, true] {
            verify_discard_waits_for_reader(private).await;
        }
    }

    async fn verify_discard_waits_for_reader(private: bool) {
        use std::{
            sync::mpsc,
            time::{Duration, Instant},
        };
        let (manager, memory, control) = build_with_private(private).await;
        control.plug(BASE, BLOCK).await.unwrap();
        memory.write_plain(BASE, &123u64).unwrap();
        let range = MemoryRange::new(BASE..BASE + BLOCK);
        let before = resident_pages(&manager, range);
        assert!(before > 0);
        let mapper = manager.va_mapper.clone();
        let mut cache = memory.cache_range(BASE, 8);
        let (entered_send, entered_recv) = mpsc::channel();
        let (closed_send, closed_recv) = mpsc::channel();
        let (release_send, release_recv) = mpsc::channel();
        let reader = std::thread::spawn(move || {
            with_access(|scope| {
                let access = cache.access(scope);
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
                entered_send.send(()).unwrap();
                let deadline = Instant::now() + Duration::from_secs(5);
                while mapper.refresh_cache(scope, BASE, 8).is_some() {
                    assert!(Instant::now() < deadline);
                    std::thread::yield_now();
                }
                closed_send.send(()).unwrap();
                release_recv.recv().unwrap();
                assert_eq!(access.read_plain::<u64>(0).unwrap(), 123);
            });
        });
        entered_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        let unplug = std::thread::spawn(move || block_on(control.unplug(BASE, BLOCK)));
        closed_recv.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 123);
        release_send.send(()).unwrap();
        reader.join().unwrap();
        unplug.join().unwrap().unwrap();
        assert_eq!(resident_pages(&manager, range), 0);
        assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 0);
    }

    #[pal_async::async_test]
    async fn discard_failure_is_terminal_not_retryable_busy(_spawn: impl Spawn) {
        let (manager, _memory, _control) = build().await;
        let mut state = RegionState::new(MemoryRange::new(BASE..BASE + BLOCK), BLOCK).unwrap();
        state.blocks[0].state = BlockState::Plugged;
        let mut actor = DynamicRam {
            regions: regions(vec![state]),
            index: 0,
            backing: DynamicBacking::Shared(
                std::os::fd::OwnedFd::from(File::open("/dev/null").unwrap()).into(),
            ),
            mappings: manager.mapping_manager.client().clone(),
            failed: None,
        };
        assert!(matches!(
            actor.change(BASE, BLOCK, Change::Unplug).await,
            Err(RamError::Failed(_))
        ));
        assert!(matches!(
            actor.change(BASE, BLOCK, Change::Plug).await,
            Err(RamError::Failed(_))
        ));
    }

    #[pal_async::async_test]
    async fn memory_reset_preserves_boot_ram_and_refuses_live_dynamic_locks(_spawn: impl Spawn) {
        for private in [false, true] {
            let (manager, memory, control) = build_with_private(private).await;
            memory.write_plain(0, &11u64).unwrap();
            let _boot_lock = memory.lock_user_gpns(AccessType::Read, &[0]).unwrap();
            control.plug(BASE, BLOCK).await.unwrap();
            memory.write_plain(BASE, &22u64).unwrap();
            let dynamic_lock = memory
                .lock_user_gpns(AccessType::Read, &[BASE / 4096])
                .unwrap();
            assert!(matches!(
                manager.reset_dynamic_ram().await,
                Err(RamError::Busy)
            ));
            assert_eq!(control.plugged_size().await.unwrap(), BLOCK);
            assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 22);
            drop(dynamic_lock);
            manager.reset_dynamic_ram().await.unwrap();
            assert_eq!(control.plugged_size().await.unwrap(), 0);
            assert_eq!(memory.read_plain::<u64>(0).unwrap(), 11);
            assert!(with_access(|scope| manager.va_mapper.refresh_cache(scope, BASE, 8)).is_none());
            control.plug(BASE, BLOCK).await.unwrap();
            assert_eq!(memory.read_plain::<u64>(BASE).unwrap(), 0);
        }
    }

    #[pal_async::async_test]
    async fn rejects_invalid_transitions_and_geometry(_spawn: impl Spawn) {
        let (_manager, _memory, control) = build().await;
        for (address, len) in [
            (BASE, 0),
            (BASE + 1, BLOCK),
            (BASE, BLOCK + 1),
            (u64::MAX, BLOCK),
        ] {
            assert!(matches!(
                control.plug(address, len).await,
                Err(RamError::InvalidRange)
            ));
        }
        assert!(matches!(
            control.unplug(BASE, BLOCK).await,
            Err(RamError::WrongState)
        ));
        control.plug(BASE, BLOCK).await.unwrap();
        assert!(matches!(
            control.plug(BASE, BLOCK).await,
            Err(RamError::WrongState)
        ));
        control.unplug_all().await.unwrap();
        assert_eq!(control.plugged_size().await.unwrap(), 0);
        assert!(
            GuestMemoryBuilder::new()
                .add_backing(RamBackingRequest::dynamic(
                    MemoryRange::new(BASE..BASE + BLOCK),
                    3 * 4096
                ))
                .build(BASE + BLOCK)
                .await
                .is_err()
        );
    }
}
