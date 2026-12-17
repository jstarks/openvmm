// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Resource definitions for PCI devices.

#![forbid(unsafe_code)]

use chipset_device::mmio::RegisterMmioIntercept;
use chipset_device_resources::ErasedChipsetDevice;
use chipset_device_resources::ResolvedChipsetDevice;
use guestmem::DoorbellRegistration;
use guestmem::MemoryMapper;
use pci_core::dma::DmaTarget;
use std::sync::Arc;
use vm_resource::CanResolveTo;
use vm_resource::kind::PciDeviceHandleKind;
use vmcore::vm_task::VmTaskDriverSource;

/// Resolves L1 system-physical memory for the Strudel PSP firmware mailbox.
pub enum PspHostMemoryKind {}

impl vm_resource::ResourceKind for PspHostMemoryKind {
    const NAME: &'static str = "psp_host_memory";
}

/// PSP command buffers use system physical addresses, not PCI DMA IOVAs.
pub struct PspHostMemory(pub guestmem::GuestMemory);

impl CanResolveTo<PspHostMemory> for PspHostMemoryKind {
    type Input<'a> = ();
}

/// Resolve the platform's shared immutable SNP RMP geometry.
pub enum SnpRmpLayoutKind {}

impl vm_resource::ResourceKind for SnpRmpLayoutKind {
    const NAME: &'static str = "snp_rmp_layout";
}

impl CanResolveTo<Arc<dyn iommu_common::SnpRmpLayout>> for SnpRmpLayoutKind {
    type Input<'a> = ();
}

/// PCI resource ID for the explicitly configured Strudel PSP endpoint.
pub const STRUDEL_PSP_RESOURCE_ID: &str = "strudel_psp";
/// PCI resource ID for PSP with the experimental SNP platform bootstrap.
pub const STRUDEL_SNP_BOOTSTRAP_RESOURCE_ID: &str = "strudel_snp_bootstrap";
/// Base of the reserved RMP within the fixed 512 MiB bootstrap platform.
pub const SNP_BOOTSTRAP_RMP_BASE: u64 = 508 << 20;
/// Exclusive end of the reserved RMP.
pub const SNP_BOOTSTRAP_RMP_END: u64 = 512 << 20;

/// Fixed experimental RAM/RMP layouts for Linux-direct and UEFI SNP hosts.
pub fn snp_bootstrap_rmp(memory_size: u64) -> Option<(u64, u64)> {
    match memory_size {
        SNP_BOOTSTRAP_RMP_END => Some((SNP_BOOTSTRAP_RMP_BASE, SNP_BOOTSTRAP_RMP_END)),
        size if size == 2 << 30 => Some((size - (16 << 20), size)),
        _ => None,
    }
}

impl CanResolveTo<ResolvedPciDevice> for PciDeviceHandleKind {
    type Input<'a> = ResolvePciDeviceHandleParams<'a>;
}

/// A resolved PCI device.
pub struct ResolvedPciDevice(pub ErasedChipsetDevice, bool);

impl ResolvedPciDevice {
    /// Opts this endpoint into removal without a guest acknowledgment.
    pub fn with_forced_removal(mut self) -> Self {
        self.1 = true;
        self
    }

    /// Whether this endpoint can be removed without a guest acknowledgment.
    pub fn supports_forced_removal(&self) -> bool {
        self.1
    }
}

impl<T: Into<ResolvedChipsetDevice>> From<T> for ResolvedPciDevice {
    fn from(value: T) -> Self {
        Self(value.into().0, false)
    }
}

/// Parameters used when resolving a resource with kind [`PciDeviceHandleKind`].
pub struct ResolvePciDeviceHandleParams<'a> {
    /// DMA and MSI target for the device.
    pub dma_target: &'a DmaTarget,
    /// An object with which to register MMIO regions.
    pub register_mmio: &'a mut (dyn RegisterMmioIntercept + Send),
    /// The VM's task driver source.
    pub driver_source: &'a VmTaskDriverSource,
    /// An object with which to register doorbell regions.
    pub doorbell_registration: Option<Arc<dyn DoorbellRegistration>>,
    /// An object with which to register shared memory regions.
    pub shared_mem_mapper: Option<&'a dyn MemoryMapper>,
}
