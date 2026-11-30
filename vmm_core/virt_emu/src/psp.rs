// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Strudel backend for the AMD PSP PCI mailbox.

use guestmem::GuestMemory;
use mesh::MeshPayload;
use pci_resources::{ResolvePciDeviceHandleParams, ResolvedPciDevice};
use strudel_snp_firmware::{Firmware, Memory};
use vm_resource::kind::PciDeviceHandleKind;
use vm_resource::{
    AsyncResolveResource, IntoResource, PlatformResource, ResolveError, ResourceId,
    ResourceResolver, declare_static_async_resolver,
};
use x86_system::arch::snp::RmpLayout;

struct PhysicalMemory(GuestMemory);

impl Memory for PhysicalMemory {
    type Error = guestmem::GuestMemoryError;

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

impl ::psp::CommandBackend for StrudelBackend {
    fn execute(&mut self, command: u32, address: u64) -> u16 {
        let status = self.firmware.execute(command, address, &self.ram);
        if status != 0 {
            tracing::debug!(command, status, "PSP command rejected");
        }
        status
    }

    fn reset(&mut self) {
        self.firmware.reset();
    }
}

/// Resource handle for the prototype PSP endpoint.
#[derive(MeshPayload)]
pub struct PspHandle;

/// Resource handle for the fixed 512 MiB SNP platform bootstrap.
#[derive(MeshPayload)]
pub struct PspSnpBootstrapHandle;

impl ResourceId<PciDeviceHandleKind> for PspHandle {
    const ID: &'static str = pci_resources::STRUDEL_PSP_RESOURCE_ID;
}

impl ResourceId<PciDeviceHandleKind> for PspSnpBootstrapHandle {
    const ID: &'static str = pci_resources::STRUDEL_SNP_BOOTSTRAP_RESOURCE_ID;
}

pub use pci_resources::{SNP_BOOTSTRAP_RMP_BASE, SNP_BOOTSTRAP_RMP_END};

/// Resolves the Strudel PSP endpoint.
pub struct PspResolver;

declare_static_async_resolver!(
    PspResolver,
    (PciDeviceHandleKind, PspHandle),
    (PciDeviceHandleKind, PspSnpBootstrapHandle),
);

#[async_trait::async_trait]
impl AsyncResolveResource<PciDeviceHandleKind, PspHandle> for PspResolver {
    type Output = ResolvedPciDevice;
    type Error = ResolveError;

    async fn resolve(
        &self,
        resolver: &ResourceResolver,
        _resource: PspHandle,
        input: ResolvePciDeviceHandleParams<'_>,
    ) -> Result<Self::Output, Self::Error> {
        self.resolve_psp(resolver, input, None).await
    }
}

#[async_trait::async_trait]
impl AsyncResolveResource<PciDeviceHandleKind, PspSnpBootstrapHandle> for PspResolver {
    type Output = ResolvedPciDevice;
    type Error = ResolveError;

    async fn resolve(
        &self,
        resolver: &ResourceResolver,
        _resource: PspSnpBootstrapHandle,
        input: ResolvePciDeviceHandleParams<'_>,
    ) -> Result<Self::Output, Self::Error> {
        let rmp = RmpLayout::new(
            SNP_BOOTSTRAP_RMP_BASE,
            SNP_BOOTSTRAP_RMP_END - 1,
            SNP_BOOTSTRAP_RMP_END,
        )
        .expect("fixed RMP profile covers bootstrap RAM");
        self.resolve_psp(resolver, input, Some(rmp)).await
    }
}

impl PspResolver {
    async fn resolve_psp(
        &self,
        resolver: &ResourceResolver,
        input: ResolvePciDeviceHandleParams<'_>,
        rmp: Option<RmpLayout>,
    ) -> Result<ResolvedPciDevice, ResolveError> {
        let pci_resources::PspHostMemory(ram) = resolver
            .resolve::<pci_resources::PspHostMemoryKind, _>(PlatformResource.into_resource(), ())
            .await?;
        Ok(::psp::new_device(
            input,
            Box::new(StrudelBackend {
                firmware: Firmware::new(rmp),
                ram: PhysicalMemory(ram),
            }),
        ))
    }
}
