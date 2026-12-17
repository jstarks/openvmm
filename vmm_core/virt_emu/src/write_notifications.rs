// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Connect the backing's notification bitmap to Strudel's RAM owner.
//! No watch records, validity tokens, or code-cache policy live in this adapter.

use guestmem::WriteBitmap;
use guestmem::WriteNotifierError;
use guestmem::WriteObserver;
use std::ops::Range;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::Weak;
use x86_system::ram_ranges::ExternalWriters;
use x86_system::ram_ranges::PartitionRam;

pub use x86_system::ram_ranges::Watched;

#[derive(Debug, Default)]
struct State {
    bitmap: OnceLock<WriteBitmap>,
    ram: OnceLock<Weak<PartitionRam>>,
}

#[derive(Debug, Clone, Default)]
pub(crate) struct WriteNotifications(Arc<State>);

impl WriteNotifications {
    pub(crate) fn observer(&self) -> Arc<dyn WriteObserver> {
        Arc::new(self.clone())
    }

    pub(crate) fn bind(&self, ram: &Arc<PartitionRam>) {
        self.0
            .ram
            .set(Arc::downgrade(ram))
            .expect("one RAM owner per partition");
    }

    pub(crate) fn validate_end(&self, end: u64) -> Result<(), WriteNotifierError> {
        self.0
            .bitmap
            .get()
            .ok_or(WriteNotifierError::Unobserved)?
            .with_offset(end)?;
        Ok(())
    }
}

impl WriteObserver for WriteNotifications {
    fn write_bitmap(&self, range: Range<u64>) -> Result<WriteBitmap, WriteNotifierError> {
        if range.start != 0 {
            return Err(WriteNotifierError::InvalidRange);
        }
        if self.0.bitmap.get().is_none() {
            let _ = self.0.bitmap.set(WriteBitmap::new(range.clone())?);
        }
        let bitmap = self.0.bitmap.get().expect("bitmap initialized");
        bitmap.with_offset(range.end)?;
        Ok(bitmap.clone())
    }

    fn notify_write(&self, range: Range<u64>) {
        if let Some(ram) = self.0.ram.get().and_then(Weak::upgrade) {
            ram.external_write(range);
        }
    }
}

impl ExternalWriters for WriteNotifications {
    fn arm(&self, range: Range<u64>) {
        self.0
            .bitmap
            .get()
            .expect("backing attached before code is observed")
            .arm(range)
            .expect("mapped RAM fits the backing's notification bitmap");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mapped_test_memory::MappedTestMemory;
    use crate::native_memory::PartitionMemory;
    use test_with_tracing::test;
    use x86_system::memory::physical::PhysicalRam;

    #[test]
    fn existing_guest_memory_views_invalidate_core_owned_page_observations() {
        let writes = WriteNotifications::default();
        let mappings = Arc::new(PartitionMemory::with_write_notifications(
            &writes,
            vec![0..8192],
        ));
        let memory = MappedTestMemory::observed(mappings.clone(), &[0; 8192], writes.observer());
        let mut cached = memory.cache_range(0, 8192);
        assert!(mappings.access().ram().code_token(0, 1).is_none());
        mappings.prepare_code_pages();
        let first = {
            let access = mappings.access();
            access.ram().code_token(0, 1).unwrap().clone()
        };
        memory.write_at(4096, &[1]).unwrap();
        assert!(first.is_valid());
        memory.write_at(8, &[2]).unwrap();
        assert!(!first.is_valid());
        assert!(mappings.access().ram().code_token(0, 1).is_none());
        mappings.prepare_code_pages();
        let renewed = {
            let access = mappings.access();
            access.ram().code_token(0, 1).unwrap().clone()
        };
        guestmem::cached::with_access(|scope| {
            cached.access(scope).write_plain(16, &42u64).unwrap();
            assert!(!renewed.is_valid());
        });
        assert_eq!(memory.read_plain::<u64>(16).unwrap(), 42);
    }
}
