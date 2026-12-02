// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Mapper-local page locks, coordinated with owner-driven RAM withdrawal.

use super::manager::CacheEligibility;
use guestmem::GuestMemoryBackingError;
use memory_range::MemoryRange;
use mesh::MeshPayload;
use parking_lot::Mutex;

#[derive(Debug, Copy, Clone, MeshPayload)]
pub(crate) struct RamLockRegion {
    pub range: MemoryRange,
    pub block_size: u64,
}

#[derive(Debug)]
struct Block {
    lockable: bool,
    withdrawing: bool,
    locks: u64,
}

#[derive(Debug)]
pub(crate) struct RamLocks {
    regions: Vec<RamLockRegion>,
    blocks: Mutex<Vec<Vec<Block>>>,
}

impl RamLocks {
    pub fn new(regions: Vec<RamLockRegion>) -> Self {
        let blocks = regions
            .iter()
            .map(|region| {
                (0..region.range.len() / region.block_size)
                    .map(|_| Block {
                        lockable: true,
                        withdrawing: false,
                        locks: 0,
                    })
                    .collect()
            })
            .collect();
        Self {
            regions,
            blocks: Mutex::new(blocks),
        }
    }

    fn index(&self, gpn: u64) -> Option<(usize, usize)> {
        let address = gpn.checked_mul(4096)?;
        self.regions.iter().enumerate().find_map(|(id, region)| {
            region.range.contains_addr(address).then(|| {
                (
                    id,
                    ((address - region.range.start()) / region.block_size) as usize,
                )
            })
        })
    }

    fn indices(&self, range: MemoryRange) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.regions
            .iter()
            .enumerate()
            .filter(move |(_, region)| region.range.overlaps(&range))
            .flat_map(move |(id, region)| {
                let start = (range.start().max(region.range.start()) - region.range.start())
                    / region.block_size;
                let end = (range.end().min(region.range.end()) - region.range.start())
                    .div_ceil(region.block_size);
                (start as usize..end as usize).map(move |block| (id, block))
            })
    }

    pub fn acquire(&self, gpns: &[u64]) -> Result<bool, GuestMemoryBackingError> {
        if !gpns.iter().any(|&gpn| self.index(gpn).is_some()) {
            return Ok(false);
        }
        let mut blocks = self.blocks.lock();
        for (i, &gpn) in gpns.iter().enumerate() {
            let Some((region, index)) = self.index(gpn) else {
                continue;
            };
            let block = &mut blocks[region][index];
            let count = block.locks.checked_add(1);
            if !block.lockable || block.withdrawing || count.is_none() {
                for &previous in &gpns[..i] {
                    if let Some((region, index)) = self.index(previous) {
                        blocks[region][index].locks -= 1;
                    }
                }
                return Err(GuestMemoryBackingError::other(
                    gpn * 4096,
                    std::io::Error::other("dynamic RAM block is not lockable"),
                ));
            }
            block.locks = count.unwrap();
        }
        Ok(true)
    }

    pub fn release(&self, gpns: &[u64]) {
        let mut blocks = self.blocks.lock();
        for &gpn in gpns {
            if let Some((region, index)) = self.index(gpn) {
                let block = &mut blocks[region][index];
                block.locks = block.locks.checked_sub(1).expect("balanced page unlock");
            }
        }
    }

    pub fn prepare_unplug(&self, range: MemoryRange) -> bool {
        let mut blocks = self.blocks.lock();
        if self
            .indices(range)
            .any(|(region, index)| blocks[region][index].locks != 0)
        {
            return false;
        }
        for (region, index) in self.indices(range) {
            blocks[region][index].withdrawing = true;
        }
        true
    }

    pub fn abort_unplug(&self, range: MemoryRange) {
        let mut blocks = self.blocks.lock();
        for (region, index) in self.indices(range) {
            blocks[region][index].withdrawing = false;
        }
    }

    pub fn update(&self, range: MemoryRange, eligibility: &CacheEligibility) {
        let mut blocks = self.blocks.lock();
        for (region, index) in self.indices(range) {
            let geometry = &self.regions[region];
            let address = geometry.range.start() + index as u64 * geometry.block_size;
            let block = &mut blocks[region][index];
            block.lockable = eligibility.permits(address, address + geometry.block_size);
            block.withdrawing = false;
        }
    }

    pub fn count(&self, range: MemoryRange) -> u64 {
        let blocks = self.blocks.lock();
        self.indices(range)
            .map(|(region, index)| blocks[region][index].locks)
            .sum()
    }

    pub fn can_discard(&self, range: MemoryRange) -> bool {
        if range.is_empty()
            || !self
                .regions
                .iter()
                .any(|region| region.range.contains(&range))
        {
            return false;
        }
        let blocks = self.blocks.lock();
        self.indices(range).all(|(region, index)| {
            let block = &blocks[region][index];
            !block.lockable && !block.withdrawing && block.locks == 0
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    const BLOCK: u64 = 2 * 1024 * 1024;

    fn locks() -> RamLocks {
        RamLocks::new(vec![RamLockRegion {
            range: MemoryRange::new(BLOCK..3 * BLOCK),
            block_size: BLOCK,
        }])
    }

    #[test]
    fn withdrawal_and_failed_acquisition_preserve_lock_counts() {
        let locks = locks();
        let range = MemoryRange::new(BLOCK..2 * BLOCK);
        let first = BLOCK / 4096;
        assert!(locks.acquire(&[first, first]).unwrap());
        assert!(!locks.prepare_unplug(range));
        assert_eq!(locks.count(range), 2);
        locks.release(&[first, first]);
        assert!(locks.prepare_unplug(range));
        assert!(locks.acquire(&[2 * first, first]).is_err());
        assert_eq!(locks.count(MemoryRange::new(BLOCK..3 * BLOCK)), 0);
        locks.abort_unplug(range);
        assert!(locks.acquire(&[first]).unwrap());
        locks.release(&[first]);
    }

    #[test]
    fn unplugged_blocks_stay_closed_after_aborting_withdrawal() {
        let locks = locks();
        let range = MemoryRange::new(BLOCK..2 * BLOCK);
        let mut eligibility = CacheEligibility::default();
        eligibility.set(range, false);
        locks.update(range, &eligibility);
        assert!(locks.prepare_unplug(range));
        locks.abort_unplug(range);
        assert!(locks.acquire(&[BLOCK / 4096]).is_err());
        eligibility.set(range, true);
        locks.update(range, &eligibility);
        assert!(locks.acquire(&[BLOCK / 4096]).unwrap());
        locks.release(&[BLOCK / 4096]);
    }

    #[test]
    fn static_ram_locking_does_not_take_dynamic_lock_mutex() {
        let locks = locks();
        let _held = locks.blocks.lock();
        assert!(!locks.acquire(&[0, 1, 2]).unwrap());
    }
}
