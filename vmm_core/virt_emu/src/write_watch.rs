// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! External write observations, not guest fetch authorization.
//!
//! Strudel's partition RAM stops every VP and publishes an observation before
//! reading code. External writers may proceed concurrently; completed writes
//! revoke the observation before returning, not an already-admitted entry.
//! Observations do not qualify guest execution permissions. A qualified fetch
//! may reuse a decoded receipt while its physical code observation is valid.

use guestmem::WriteObserver;
use guestmem::WriteRegistration;
use guestmem::WriteTracker;
use parking_lot::Mutex;
use smallvec::SmallVec;
use std::collections::BTreeMap;
use std::ops::Range;
use std::sync::Arc;
use std::sync::Weak;
use x86_system::memory::physical::CodeValidity;
use x86_system::memory::physical::PageWatch;
use x86_system::ram_ranges::ExternalWriters;

#[derive(Default)]
struct WatchIndex {
    /// Whole aligned pages, the common case for code preparation.
    pages: BTreeMap<u64, SmallVec<[Observation; 1]>>,
    ranges: Vec<(Range<u64>, Observation)>,
}

struct Observation {
    watch: Weak<PageWatch>,
    _registration: WriteRegistration,
}

impl Observation {
    fn is_valid(&self) -> bool {
        self.watch.upgrade().is_some_and(|watch| watch.is_valid())
    }
}

#[derive(Default)]
struct Watches(Mutex<WatchIndex>);

impl WriteObserver for Watches {
    fn notify_write(&self, range: Range<u64>) {
        if range.is_empty() {
            return;
        }
        let pages = range.start / 4096..=(range.end - 1) / 4096;
        let mut index = self.0.lock();
        index
            .pages
            .extract_if(pages, |_, watches| {
                for watch in watches.iter().filter_map(|entry| entry.watch.upgrade()) {
                    watch.revoke();
                }
                true
            })
            .for_each(drop);
        index.ranges.retain(|(watched, observation)| {
            let Some(watch) = observation.watch.upgrade() else {
                return false;
            };
            if watched.start < range.end && range.start < watched.end {
                watch.revoke();
            }
            watch.is_valid()
        });
    }
}

/// Partition-wide observation of writes by anything other than its VPs.
///
/// The tracker must cover every external writer and backing alias in the
/// supported configuration. Arbitrary backing pointers and guest fetch
/// authorization are outside this contract.
#[derive(Clone)]
pub(crate) struct WriteWatch {
    watches: Arc<Watches>,
    tracker: WriteTracker,
}

impl Default for WriteWatch {
    fn default() -> Self {
        let watches = Arc::new(Watches::default());
        Self {
            tracker: WriteTracker::new(watches.clone()),
            watches,
        }
    }
}

impl WriteWatch {
    /// The same tracker is installed in every supported device-memory view.
    pub(crate) fn tracker(&self) -> WriteTracker {
        self.tracker.clone()
    }
}

impl ExternalWriters for WriteWatch {
    fn watch(&self, range: Range<u64>) -> Arc<PageWatch> {
        self.tracker
            .register(range.clone(), |registration| {
                let watch = Arc::new(PageWatch::default());
                let observation = Observation {
                    watch: Arc::downgrade(&watch),
                    _registration: registration,
                };
                let mut index = self.watches.0.lock();
                if range.start.is_multiple_of(4096)
                    && range.end.checked_sub(range.start) == Some(4096)
                {
                    // The address identifies which watches to revoke, not the
                    // observation: an old token can outlive an unmap and remap.
                    let watches = index.pages.entry(range.start / 4096).or_default();
                    watches.retain(|observation| observation.is_valid());
                    watches.push(observation);
                } else {
                    index
                        .ranges
                        .retain(|(_, observation)| observation.is_valid());
                    index.ranges.push((range, observation));
                }
                watch
            })
            .expect("partition code watches use nonempty ranges in the tracker domain")
    }
}

/// Captured value and its write-validity token.
pub struct Watched<T> {
    value: T,
    watch: Arc<PageWatch>,
}

impl<T> Watched<T> {
    pub(crate) fn new(value: T, watch: Arc<PageWatch>) -> Self {
        Self { value, watch }
    }

    /// The original captured value, including after invalidation.
    pub fn value(&self) -> &T {
        &self.value
    }

    /// Whether participating writes have invalidated this observation.
    ///
    /// This does not authorize guest instruction execution. The observation
    /// assumes all external writers obey the observed backing configuration.
    pub fn is_valid(&self) -> bool {
        self.watch.is_valid()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapped_test_memory::MappedTestMemory;
    use crate::native_memory::PartitionMemory;
    use strudel::CodeToken;
    use test_with_tracing::test;
    use virt::PartitionMemoryMap;
    use x86_system::WordAccess;
    use x86_system::memory::physical::PhysicalRam;
    use x86_system::mmu::translate::Progress;
    use x86_system::mmu::translate::Request;
    use x86_system::mmu::translate::Translator;

    fn tracked(watches: &WriteWatch) -> PartitionMemory {
        PartitionMemory::with_write_watch(watches, vec![0..u64::MAX])
    }

    fn watch(watches: &WriteWatch, range: Range<u64>) -> Arc<PageWatch> {
        watches.watch(range)
    }

    #[test]
    fn borrowed_code_hits_never_clone_the_watch_arc() {
        let watches = WriteWatch::default();
        let mappings = tracked(&watches);
        let backing = sparse_mmap::SparseMapping::new(4096).unwrap();
        // SAFETY: this test unmaps before dropping the reserved backing.
        // UNSAFETY: installs the test-owned reservation for metadata-only queries.
        #[expect(unsafe_code)]
        unsafe { mappings.map_range(backing.as_ptr().cast(), 4096, 0, true, true) }.unwrap();
        {
            let access = mappings.access();
            assert!(access.ram().code_token(0, 1).is_none());
        }
        mappings.prepare_code_pages();
        {
            let access = mappings.access();
            let ram = access.ram();
            let first = ram.code_token(0, 1).unwrap();
            for _ in 0..64 {
                assert!(first.same_observation(ram.code_token(64, 15).unwrap()));
                assert_eq!(
                    watches.watches.0.lock().pages[&0][0].watch.strong_count(),
                    1
                );
            }
        }
        mappings.unmap_range(0, 4096).unwrap();
    }

    #[test]
    fn a_cross_page_write_revokes_only_overlapping_pages_and_ranges() {
        let watches = WriteWatch::default();
        let tokens = [0, 4096, 8192, 4096]
            .map(|page| CodeToken::from_page(watch(&watches, page..page + 4096)));
        assert!(!tokens[1].same_observation(&tokens[3]));
        let span = watch(&watches, 4095..4097);
        watches.tracker().notify_write(4095, 2).unwrap();
        assert_eq!(
            tokens.iter().map(CodeToken::is_valid).collect::<Vec<_>>(),
            [false, false, true, false]
        );
        assert!(!span.is_valid());
        assert!(watch(&watches, 4096..8192).is_valid());
    }

    #[test]
    fn observed_guest_memory_write_invalidates_a_native_page_identity() {
        let watches = WriteWatch::default();
        let mappings = Arc::new(tracked(&watches));
        let memory = MappedTestMemory::observed(mappings.clone(), &[0; 8192], watches.tracker());
        {
            let access = mappings.access();
            assert!(access.ram().code_token(0, 1).is_none());
        }
        mappings.prepare_code_pages();
        let token = {
            let access = mappings.access();
            access.ram().code_token(0, 1).unwrap().clone()
        };
        memory.write_at(4096, &[0x90]).unwrap();
        assert!(token.is_valid());
        memory.write_at(4095, &[0x90]).unwrap();
        assert!(!token.is_valid());
        let access = mappings.access();
        assert!(access.ram().code_token(0, 1).is_none());
    }

    #[test]
    fn an_existing_cached_device_view_invalidates_renewed_page_observations() {
        let watches = WriteWatch::default();
        let mappings = Arc::new(tracked(&watches));
        let memory = MappedTestMemory::observed(mappings, &[0; 8192], watches.tracker());
        let mut cached = memory.cache_range(0, 8192);
        let first = watch(&watches, 0..4096);
        let neighbor = watch(&watches, 4096..8192);
        guestmem::cached::with_access(|scope| {
            let access = cached.access(scope);
            access.write_plain(8, &42u64).unwrap();
            assert!(!first.is_valid());
            assert!(neighbor.is_valid());
        });
        let renewed = watch(&watches, 0..4096);
        guestmem::cached::with_access(|scope| {
            cached.access(scope).write_at(4095, &[3, 4]).unwrap();
            assert!(!renewed.is_valid());
            assert!(!neighbor.is_valid());
        });
        assert_eq!(memory.read_plain::<u64>(8).unwrap(), 42);
        assert_eq!(memory.read_plain::<[u8; 2]>(4095).unwrap(), [3, 4]);
    }

    #[test]
    fn reobservation_prunes_revoked_and_dropped_registrations_without_losing_interest() {
        let watches = WriteWatch::default();
        let revoked = watch(&watches, 0..4096);
        revoked.revoke();
        let dropped = watch(&watches, 0..4096);
        assert_eq!(watches.watches.0.lock().pages[&0].len(), 1);
        drop(dropped);
        let live = watch(&watches, 0..4096);
        assert_eq!(watches.watches.0.lock().pages[&0].len(), 1);
        watches.tracker().notify_write(8, 1).unwrap();
        assert!(!live.is_valid());
        assert!(!revoked.is_valid());
        assert!(watches.watches.0.lock().pages.is_empty());
    }

    #[test]
    fn registration_can_be_invalidated_by_a_cached_writer_while_draining() {
        let watches = WriteWatch::default();
        let mappings = Arc::new(tracked(&watches));
        let memory = MappedTestMemory::observed(mappings, &[0; 4096], watches.tracker());
        let mut cached = memory.cache_range(0, 4096);
        let (published, publication) = std::sync::mpsc::sync_channel(0);
        std::thread::scope(|threads| {
            guestmem::cached::with_access(|scope| {
                let access = cached.access(scope);
                threads.spawn(|| published.send(watch(&watches, 0..4096)).unwrap());
                let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
                loop {
                    if watches
                        .watches
                        .0
                        .try_lock()
                        .is_some_and(|index| index.pages.contains_key(&0))
                    {
                        break;
                    }
                    assert!(
                        std::time::Instant::now() < deadline,
                        "watch publication held its index lock across the grace period"
                    );
                    std::thread::yield_now();
                }
                access.write_plain(8, &42u64).unwrap();
                assert!(watches.watches.0.lock().pages.is_empty());
                assert!(matches!(
                    publication.try_recv(),
                    Err(std::sync::mpsc::TryRecvError::Empty)
                ));
            });
            let observation = publication
                .recv_timeout(std::time::Duration::from_secs(5))
                .unwrap();
            assert!(!observation.is_valid());
        });
        assert_eq!(memory.read_plain::<u64>(8).unwrap(), 42);
    }

    #[test]
    fn overlapping_notifications_revoke_only_overlapping_range_watches() {
        let watches = WriteWatch::default();
        let first = watch(&watches, 0x1000..0x1008);
        let neighbor = watch(&watches, 0x1008..0x1010);
        watches.tracker().notify_write(0x1007, 1).unwrap();
        assert!(!first.is_valid());
        assert!(neighbor.is_valid());
        watches.tracker().notify_write(0x1008, 8).unwrap();
        assert!(!neighbor.is_valid());
        assert!(watches.watches.0.lock().ranges.is_empty());
        let fresh = watch(&watches, 0x1000..0x1008);
        assert!(fresh.is_valid());
        assert!(!first.is_valid());
    }

    #[test]
    fn suspended_mmu_store_uses_new_watch_permissions_when_its_batch_resumes() {
        let watches = WriteWatch::default();
        let mappings = Arc::new(tracked(&watches));
        let memory = MappedTestMemory::observed(
            mappings.clone(),
            &crate::shared_mmu_tests::bytes(),
            watches.tracker(),
        );
        let mut mmu = Translator::new(crate::shared_mmu_tests::config(), 0);
        assert!(mmu.begin_word(0, WordAccess::Write(0x1122_3344_5566_7788), false));
        let mut suspended = false;
        {
            let access = mappings.access();
            let ram = access.ram();
            for _ in 0..128 {
                if matches!(
                    mmu.request(),
                    Request::WriteBytes {
                        address: 0x5000,
                        ..
                    }
                ) {
                    suspended = true;
                    break;
                }
                assert!(matches!(mmu.run(&ram, 1).unwrap(), Progress::Yield));
            }
        }
        assert!(
            suspended,
            "stop after translation but before the physical write"
        );
        let token = mappings.capture_code::<8>(0x5000).unwrap();
        assert_eq!(*token.value(), 0xa1u64.to_le_bytes());
        {
            let access = mappings.access();
            let ram = access.ram();
            assert!(matches!(
                mmu.run(&ram, 1).unwrap(),
                Progress::CompleteWord(_)
            ));
        }
        assert!(!token.is_valid());
        assert_eq!(*token.value(), 0xa1u64.to_le_bytes());
        assert_eq!(
            memory.read_plain::<u64>(0x5000).unwrap(),
            0x1122_3344_5566_7788
        );
    }
}
