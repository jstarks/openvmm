// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Strudel backend for the AMD PSP PCI mailbox.

use ::psp::CommandBackend;
use ::psp::RingMemory;
use ::psp::RingQueue;
use ::psp::RingSetup;
use ::psp::resolver::ResolvedPspBackend;
use guestmem::GuestMemory;
use psp_resources::PspBackendKind;
use std::convert::Infallible;
use std::task::Context;
use std::task::Poll;
use strudel_snp_firmware::Firmware;
use strudel_snp_firmware::Memory;
use strudel_snp_firmware::RingBuffers;
use vm_resource::PlatformResource;
use vm_resource::ResolveResource;
use x86_system::arch::snp::RmpLayout;
use x86_system::memory::physical::RmpDomain;

#[derive(Clone)]
struct PhysicalMemory(GuestMemory, RmpDomain);

impl Memory for PhysicalMemory {
    type Error = guestmem::GuestMemoryError;

    fn rmp_domain(&self) -> &RmpDomain {
        &self.1
    }

    fn read_at(&self, address: u64, bytes: &mut [u8]) -> Result<(), Self::Error> {
        self.0.read_at(address, bytes).inspect_err(|error| {
            tracing::debug!(address, len = bytes.len(), %error, "invalid PSP read");
        })
    }

    fn write_at(&self, address: u64, bytes: &[u8]) -> Result<(), Self::Error> {
        self.0.write_at(address, bytes).inspect_err(|error| {
            tracing::debug!(address, len = bytes.len(), %error, "invalid PSP write");
        })
    }

    fn read_rmp_word(&self, address: u64) -> Result<u64, Self::Error> {
        self.0.read_plain(address).map(u64::from_le)
    }

    fn write_rmp_word(&self, address: u64, word: u64) -> Result<(), Self::Error> {
        self.0.write_plain(address, &word.to_le())
    }
}

struct StrudelBackend {
    firmware: Firmware,
    ram: PhysicalMemory,
}

impl CommandBackend for StrudelBackend {
    fn poll_execute(&mut self, cx: &mut Context<'_>, command: u32, address: u64) -> Poll<u16> {
        let Ok(status) = self
            .firmware
            .execute(command, address, &self.ram, cx.waker())
        else {
            return Poll::Pending;
        };
        tracing::trace!(command, address, status, rmp = ?self.ram.rmp_domain().layout(), "PSP command completed");
        if status != 0 {
            tracing::debug!(command, status, "PSP command rejected");
        }
        Poll::Ready(status)
    }

    fn poll_acquire_ring(
        &mut self,
        cx: &mut Context<'_>,
        address: u64,
    ) -> Poll<Result<RingSetup, u16>> {
        let Poll::Ready(buffers) = self
            .firmware
            .poll_acquire_ring(address, &self.ram, cx.waker())
        else {
            return Poll::Pending;
        };
        let buffers = buffers?;
        Poll::Ready(Ok(RingSetup {
            low_threshold: buffers.low_threshold(),
            high_threshold: buffers.high_threshold(),
            interrupt_on_empty: buffers.interrupt_on_empty(),
            memory: Box::new(StrudelRingMemory {
                buffers,
                ram: self.ram.clone(),
            }),
        }))
    }

    fn reset(&mut self) {
        if !self.firmware.reset() {
            tracelimit::warn_ratelimited!("PSP reset retained active SNP firmware state");
        }
    }
}

struct StrudelRingMemory {
    buffers: RingBuffers,
    ram: PhysicalMemory,
}

impl RingMemory for StrudelRingMemory {
    fn poll_read_descriptor(
        &mut self,
        cx: &mut Context<'_>,
        queue: RingQueue,
        index: u8,
    ) -> Poll<Result<[u8; 16], u16>> {
        self.buffers
            .poll_read_descriptor(queue == RingQueue::High, index, &self.ram, cx.waker())
    }

    fn poll_write_status(
        &mut self,
        cx: &mut Context<'_>,
        queue: RingQueue,
        index: u8,
        status: &[u8; 16],
    ) -> Poll<Result<(), u16>> {
        self.buffers.poll_write_status(
            queue == RingQueue::High,
            index,
            status,
            &self.ram,
            cx.waker(),
        )
    }

    fn poll_close(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), u16>> {
        self.buffers.poll_close(&self.ram, cx.waker())
    }
}

#[derive(Clone)]
pub(crate) struct StrudelPspBackendResolver {
    memory: PhysicalMemory,
    rmp: Option<RmpLayout>,
}

impl StrudelPspBackendResolver {
    pub(crate) fn new(ram: GuestMemory, domain: RmpDomain, rmp: Option<RmpLayout>) -> Self {
        Self {
            memory: PhysicalMemory(ram, domain),
            rmp,
        }
    }
}

#[derive(Debug)]
pub(crate) struct RmpDomainResolver(pub RmpDomain);

impl iommu_common::SnpRmpLayout for RmpDomainResolver {
    fn layout(&self) -> Option<(u64, u64)> {
        self.0
            .layout()
            .map(|layout| (layout.base(), layout.limit() + 1))
    }
}

impl ResolveResource<pci_resources::SnpRmpLayoutKind, PlatformResource> for RmpDomainResolver {
    type Output = std::sync::Arc<dyn iommu_common::SnpRmpLayout>;
    type Error = Infallible;

    fn resolve(&self, _: PlatformResource, _: ()) -> Result<Self::Output, Infallible> {
        Ok(std::sync::Arc::new(Self(self.0.clone())))
    }
}

impl ResolveResource<PspBackendKind, PlatformResource> for StrudelPspBackendResolver {
    type Output = ResolvedPspBackend;
    type Error = Infallible;

    fn resolve(&self, _: PlatformResource, _: ()) -> Result<Self::Output, Self::Error> {
        let mut chip_id = [0; 64];
        for chunk in chip_id.chunks_exact_mut(16) {
            chunk.copy_from_slice(&<[u8; 16]>::from(guid::Guid::new_random()));
        }
        Ok(ResolvedPspBackend(Box::new(StrudelBackend {
            firmware: Firmware::new(self.rmp).with_chip_id(chip_id),
            ram: self.memory.clone(),
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pci_resources::snp_bootstrap_rmp;

    #[test]
    fn bootstrap_profiles_cover_ram_without_overrunning_the_rmp() {
        for memory_size in [512 << 20, 2 << 30] {
            let (base, end) = snp_bootstrap_rmp(memory_size).unwrap();
            let layout = RmpLayout::new(base, end - 1, memory_size).unwrap();
            let last_entry = layout.entry_address(memory_size - 4096).unwrap();
            assert!(last_entry >= base && last_entry + 16 <= end);
            assert!(base < end && end <= memory_size);
        }
        assert!(snp_bootstrap_rmp(1 << 30).is_none());
    }

    #[test]
    fn firmware_and_cpu_leases_share_the_resolved_domain() {
        let partition = crate::native_memory::PartitionMemory::new();
        let resolver = RmpDomainResolver(partition.rmp_domain().clone());
        let firmware = StrudelPspBackendResolver::new(
            GuestMemory::empty(),
            partition.rmp_domain().clone(),
            None,
        )
        .memory;
        let cpu = partition.partition();
        let mutation = firmware.rmp_domain().begin_mutation().unwrap();
        assert!(cpu.rmp_domain().begin_mutation().is_none());
        drop(mutation);
        let mutation = cpu.rmp_domain().begin_mutation().unwrap();
        assert!(firmware.rmp_domain().begin_mutation().is_none());
        let layout = RmpLayout::new(0x12000, 0x17fff, 0).unwrap();
        let provider =
            <RmpDomainResolver as ResolveResource<pci_resources::SnpRmpLayoutKind, _>>::resolve(
                &resolver,
                PlatformResource,
                (),
            )
            .unwrap();
        assert_eq!(provider.layout(), None);
        mutation.claim_layout(layout).unwrap();
        assert_eq!(provider.layout(), Some((0x12000, 0x18000)));
        drop(mutation);
    }
}
