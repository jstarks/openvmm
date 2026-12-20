// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Strudel backend for the AMD PSP PCI mailbox.

use ::psp::CommandBackend;
use ::psp::resources::PspBackendKind;
use ::psp::resources::ResolvedPspBackend;
use guestmem::GuestMemory;
use mesh::MeshPayload;
use std::convert::Infallible;
use std::task::Context;
use std::task::Poll;
use strudel_snp_firmware::Firmware;
use strudel_snp_firmware::Memory;
use vm_resource::AsyncResolveResource;
use vm_resource::IntoResource;
use vm_resource::PlatformResource;
use vm_resource::ResourceId;
use vm_resource::ResourceResolver;
use vm_resource::declare_static_async_resolver;
use x86_system::arch::snp::RmpLayout;
use x86_system::memory::physical::RmpDomain;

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

    fn poll_ring(
        &mut self,
        cx: &mut Context<'_>,
        control: u32,
        tail: u32,
    ) -> Poll<::psp::RingProgress> {
        let Ok(progress) = self
            .firmware
            .poll_ring(control, tail, &self.ram, cx.waker())
        else {
            return Poll::Pending;
        };
        let Some(progress) = progress else {
            tracing::error!("PSP transport polled an unconfigured firmware ring");
            return Poll::Ready(::psp::RingProgress {
                control: (1 << 31) | 0x1f,
                head: 0,
                in_ring_mode: false,
                interrupt: true,
                pending: false,
            });
        };
        tracing::trace!(control, tail, ?progress, "PSP ring progress");
        Poll::Ready(::psp::RingProgress {
            control: progress.control,
            head: progress.head,
            in_ring_mode: progress.in_ring_mode,
            interrupt: progress.interrupt,
            pending: progress.pending,
        })
    }

    fn reset(&mut self) {
        if !self.firmware.reset() {
            tracelimit::warn_ratelimited!("PSP reset retained active SNP firmware state");
        }
    }
}

/// Resource handle for the Strudel PSP command provider.
#[derive(MeshPayload)]
pub struct StrudelPspBackendHandle;

impl ResourceId<PspBackendKind> for StrudelPspBackendHandle {
    const ID: &'static str = "strudel";
}

pub use pci_resources::SNP_BOOTSTRAP_RMP_BASE;
pub use pci_resources::SNP_BOOTSTRAP_RMP_END;
pub use pci_resources::snp_bootstrap_rmp;

/// Resolves the Strudel PSP command provider.
pub struct StrudelPspBackendResolver;

#[derive(Debug)]
pub(crate) struct RmpDomainResolver(pub RmpDomain);

impl iommu_common::SnpRmpLayout for RmpDomainResolver {
    fn layout(&self) -> Option<(u64, u64)> {
        self.0
            .layout()
            .map(|layout| (layout.base(), layout.limit() + 1))
    }
}

impl vm_resource::ResolveResource<pci_resources::SnpRmpLayoutKind, PlatformResource>
    for RmpDomainResolver
{
    type Output = std::sync::Arc<dyn iommu_common::SnpRmpLayout>;
    type Error = Infallible;

    fn resolve(&self, _: PlatformResource, _: ()) -> Result<Self::Output, Infallible> {
        Ok(std::sync::Arc::new(Self(self.0.clone())))
    }
}

pub(crate) enum RmpDomainKind {}

impl vm_resource::ResourceKind for RmpDomainKind {
    const NAME: &'static str = "strudel_rmp_domain";
}

impl vm_resource::CanResolveTo<RmpDomain> for RmpDomainKind {
    type Input<'a> = ();
}

impl vm_resource::ResolveResource<RmpDomainKind, PlatformResource> for RmpDomainResolver {
    type Output = RmpDomain;
    type Error = Infallible;

    fn resolve(&self, _: PlatformResource, _: ()) -> Result<RmpDomain, Infallible> {
        Ok(self.0.clone())
    }
}

declare_static_async_resolver!(
    StrudelPspBackendResolver,
    (PspBackendKind, StrudelPspBackendHandle),
);

#[async_trait::async_trait]
impl AsyncResolveResource<PspBackendKind, StrudelPspBackendHandle> for StrudelPspBackendResolver {
    type Output = ResolvedPspBackend;
    type Error = anyhow::Error;

    async fn resolve(
        &self,
        resolver: &ResourceResolver,
        _resource: StrudelPspBackendHandle,
        _input: <PspBackendKind as vm_resource::CanResolveTo<Self::Output>>::Input<'_>,
    ) -> Result<Self::Output, Self::Error> {
        let host = resolver
            .resolve::<pci_resources::PspHostMemoryKind, _>(PlatformResource.into_resource(), ())
            .await?;
        let domain = resolver
            .resolve::<RmpDomainKind, _>(PlatformResource.into_resource(), ())
            .await?;
        let rmp = if let Some(size) = host.snp_bootstrap_memory_size {
            let (base, end) = snp_bootstrap_rmp(size)
                .ok_or_else(|| anyhow::anyhow!("unsupported SNP bootstrap memory size"))?;
            Some(
                RmpLayout::new(base, end - 1, size)
                    .map_err(|error| anyhow::anyhow!("invalid SNP bootstrap RMP: {error:?}"))?,
            )
        } else {
            None
        };
        let mut chip_id = [0; 64];
        for chunk in chip_id.chunks_exact_mut(16) {
            chunk.copy_from_slice(&<[u8; 16]>::from(guid::Guid::new_random()));
        }
        Ok(ResolvedPspBackend(Box::new(StrudelBackend {
            firmware: Firmware::new(rmp).with_chip_id(chip_id),
            ram: PhysicalMemory(host.memory, domain),
        })))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use vm_resource::ResolveResource;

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
        let domain = <RmpDomainResolver as ResolveResource<RmpDomainKind, _>>::resolve(
            &resolver,
            PlatformResource,
            (),
        )
        .unwrap();
        let firmware = PhysicalMemory(GuestMemory::empty(), domain);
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
