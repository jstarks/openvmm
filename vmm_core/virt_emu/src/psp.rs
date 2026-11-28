// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Experimental PSP SEV command mailbox, without a cryptographic processor.

use chipset_device::ChipsetDevice;
use chipset_device::io::{IoError, IoResult};
use chipset_device::mmio::MmioIntercept;
use chipset_device::pci::{ByteEnabledDwordRead, ByteEnabledDwordWrite, PciConfigSpace};
use device_emulators::{ReadWriteRequestType, read_as_u32_chunks, write_as_u32_chunks};
use guestmem::GuestMemory;
use mesh::MeshPayload;
use pci_core::capabilities::msix::MsixEmulator;
use pci_core::cfg_space_emu::{BarMemoryKind, ConfigSpaceType0Emulator, DeviceBars};
use pci_core::spec::hwid::{ClassCode, HardwareIds, ProgrammingInterface, Subclass};
use pci_resources::{ResolvePciDeviceHandleParams, ResolvedPciDevice};
use sha2::{Digest, Sha384};
use std::collections::BTreeMap;
use vm_resource::kind::PciDeviceHandleKind;
use vm_resource::{
    AsyncResolveResource, IntoResource, PlatformResource, ResolveError, ResourceId,
    ResourceResolver, declare_static_async_resolver,
};
use vmcore::device_state::ChangeDeviceState;
use vmcore::interrupt::Interrupt;
use vmcore::save_restore::{RestoreError, SaveError, SaveRestore, SavedStateNotSupported};
use x86_system::arch::snp::RmpLayout;

const BAR_SIZE: u64 = 0x20000;
const RESPONSE: u32 = 1 << 31;
const IOC: u32 = 1;
const COMPLETE: u32 = 1 << 1;
const PLATFORM_STATUS: u32 = 0x004;
const SNP_PLATFORM_STATUS: u32 = 0x083;
const SNP_INIT: u32 = 0x081;
const SNP_DF_FLUSH: u32 = 0x084;
const INVALID_PLATFORM_STATE: u16 = 1;
const INVALID_CONFIG: u16 = 3;
const INVALID_ADDRESS: u16 = 9;
const INVALID_COMMAND: u16 = 0x11;
const INVALID_PAGE_STATE: u16 = 0x1a;
const INVALID_GUEST_STATE: u16 = 2;
const INVALID_ASID: u16 = 0x0d;
const INVALID_GUEST: u16 = 0x10;
const C_BIT: u64 = 1 << 47;
const RMP_IMMUTABLE: u64 = 1 << 2;
const RMP_VMSA: u64 = 1 << 61;
const RMP_VALIDATED: u64 = 1 << 62;

#[derive(Clone, Copy, PartialEq, Eq)]
enum GuestState {
    Init,
    Launching,
    Running,
}

struct SnpGuest {
    state: GuestState,
    asid: Option<u16>,
    digest: [u8; 48],
    has_vmsa: bool,
    gosvw: [u8; 16],
}

#[derive(inspect::Inspect, Default)]
struct Mailbox {
    address: u64,
    #[inspect(hex)]
    response: u32,
    interrupt_enable: u32,
    interrupt_status: u32,
    #[inspect(skip)]
    rmp: Option<RmpLayout>,
    snp_initialized: bool,
    legacy_initialized: bool,
    #[inspect(skip)]
    guests: BTreeMap<u64, SnpGuest>,
}

impl Mailbox {
    fn read(&self, offset: u64) -> u32 {
        match offset {
            0x10580 => self.response,
            0x105e0 => self.address as u32,
            0x105e4 => (self.address >> 32) as u32,
            0x105fc => 1, // SEV mailbox available.
            0x10610 => self.interrupt_enable,
            0x10614 => self.interrupt_status,
            _ => u32::MAX,
        }
    }

    fn write(&mut self, offset: u64, value: u32, ram: &GuestMemory) -> bool {
        match offset {
            0x105e0 => self.address = (self.address & !u64::from(u32::MAX)) | u64::from(value),
            0x105e4 => {
                self.address = (self.address & u64::from(u32::MAX)) | (u64::from(value) << 32)
            }
            0x10610 => self.interrupt_enable = value & COMPLETE,
            0x10614 => self.interrupt_status &= !value,
            0x10580 if value & RESPONSE == 0 => {
                let command = (value >> 16) & 0x7ff;
                let status = self.command(command, ram);
                self.response = RESPONSE | (command << 16) | u32::from(status);
                if value & IOC != 0 {
                    self.interrupt_status |= COMPLETE;
                    return self.interrupt_enable & COMPLETE != 0;
                }
            }
            _ => {}
        }
        false
    }

    fn command(&mut self, command: u32, ram: &GuestMemory) -> u16 {
        let mut response = [0; 32];
        response[..2].copy_from_slice(&[1, 51]);
        let (address, length) = match command {
            PLATFORM_STATUS => {
                response[2] = u8::from(self.legacy_initialized);
                (self.address, 12)
            }
            SNP_PLATFORM_STATUS => {
                let mut address = [0; 8];
                if self.address == 0 || ram.read_at(self.address, &mut address).is_err() {
                    return INVALID_ADDRESS;
                }
                response[2] = u8::from(self.snp_initialized);
                response[3] = u8::from(self.snp_initialized);
                response[12..16].copy_from_slice(&(self.guests.len() as u32).to_le_bytes());
                (u64::from_le_bytes(address), 32)
            }
            SNP_INIT if self.rmp.is_some() => {
                if self.snp_initialized {
                    return INVALID_PLATFORM_STATE;
                }
                if self.address != 0 {
                    return INVALID_CONFIG;
                }
                let mut page = [0; 4096];
                let rmp = self.rmp.unwrap();
                for spa in (rmp.base()..=rmp.limit()).step_by(page.len()) {
                    if ram.read_at(spa, &mut page).is_err() {
                        return INVALID_ADDRESS;
                    }
                    if page.iter().any(|&byte| byte != 0) {
                        return INVALID_CONFIG;
                    }
                }
                self.snp_initialized = true;
                return 0;
            }
            SNP_DF_FLUSH if self.rmp.is_some() => {
                return if self.snp_initialized {
                    0
                } else {
                    INVALID_PLATFORM_STATE
                };
            }
            0x01 | 0x0a | 0x90 | 0x91 | 0x93 | 0xa0 | 0xa1 | 0xa2 | 0xc7 if self.rmp.is_some() => {
                return self.launch_command(command, ram).err().unwrap_or(0);
            }
            _ => {
                tracing::debug!(command, "unsupported PSP command");
                return INVALID_COMMAND;
            }
        };
        if address == 0 {
            return INVALID_ADDRESS;
        }
        if let Err(error) = ram.write_at(address, &response[..length]) {
            tracing::debug!(command, %error, "invalid PSP command buffer");
            return INVALID_ADDRESS;
        }
        0
    }

    fn launch_command(&mut self, command: u32, ram: &GuestMemory) -> Result<(), u16> {
        let rmp = self.rmp.ok_or(INVALID_PLATFORM_STATE)?;
        if !self.snp_initialized {
            return Err(INVALID_PLATFORM_STATE);
        }
        let length = match command {
            0x01 => 20,
            0x0a => {
                return if self.address == 0 && self.legacy_initialized {
                    Ok(())
                } else {
                    Err(INVALID_PLATFORM_STATE)
                };
            }
            0x90 | 0x93 | 0xc7 => 8,
            0x91 => 12,
            0xa0 => 48,
            0xa1 => 32,
            0xa2 => 64,
            _ => return Err(INVALID_COMMAND),
        };
        let mut bytes = [0; 64];
        if self.address == 0
            || ram
                .read_at(self.address & !C_BIT, &mut bytes[..length])
                .is_err()
        {
            return Err(INVALID_ADDRESS);
        }
        let word = |offset| u64::from_le_bytes(bytes[offset..offset + 8].try_into().unwrap());
        let pointer = |offset| word(offset) & !C_BIT;
        if command == 0x01 {
            if self.legacy_initialized || word(0) & !1 != 0 {
                return Err(INVALID_PLATFORM_STATE);
            }
            if word(0) & 1 != 0 {
                let start = pointer(8);
                let size = u32::from_le_bytes(bytes[16..20].try_into().unwrap());
                if size != 2 << 20 || start & ((1 << 21) - 1) != 0 {
                    return Err(INVALID_CONFIG);
                }
                for spa in (start..start.checked_add(u64::from(size)).ok_or(INVALID_ADDRESS)?)
                    .step_by(4096)
                {
                    if read_rmp(rmp, ram, spa)?.1 != 5 {
                        return Err(INVALID_PAGE_STATE);
                    }
                }
            } else if word(8) != 0 || bytes[16..20] != [0; 4] {
                return Err(INVALID_CONFIG);
            }
            self.legacy_initialized = true;
            return Ok(());
        }
        let context = pointer(0);
        match command {
            0x93 => {
                let (entry, raw) = read_rmp(rmp, ram, context)?;
                if raw != 5 || self.guests.contains_key(&context) {
                    return Err(INVALID_PAGE_STATE);
                }
                ram.write_plain(entry, &(raw | RMP_VMSA))
                    .map_err(|_| INVALID_ADDRESS)?;
                self.guests.insert(
                    context,
                    SnpGuest {
                        state: GuestState::Init,
                        asid: None,
                        digest: [0; 48],
                        has_vmsa: false,
                        gosvw: [0; 16],
                    },
                );
            }
            0x90 => {
                let (entry, raw) = read_rmp(rmp, ram, context)?;
                if raw != (5 | RMP_VMSA) || !self.guests.contains_key(&context) {
                    return Err(INVALID_GUEST);
                }
                ram.write_plain(entry, &1u64).map_err(|_| INVALID_ADDRESS)?;
                self.guests.remove(&context);
            }
            0xc7 => {
                let (entry, raw) = read_rmp(rmp, ram, context)?;
                if self.guests.contains_key(&context) {
                    return Err(INVALID_PAGE_STATE);
                }
                ram.write_plain(entry, &(raw & !RMP_IMMUTABLE))
                    .map_err(|_| INVALID_ADDRESS)?;
            }
            0x91 => {
                let asid = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
                if !(1..=15).contains(&asid)
                    || self.guests.values().any(|g| g.asid == Some(asid as u16))
                {
                    return Err(INVALID_ASID);
                }
                let guest = self.guests.get_mut(&context).ok_or(INVALID_GUEST)?;
                if guest.state != GuestState::Launching || guest.asid.is_some() {
                    return Err(INVALID_GUEST_STATE);
                }
                guest.asid = Some(asid as u16);
            }
            0xa0 => {
                let guest = self.guests.get_mut(&context).ok_or(INVALID_GUEST)?;
                if guest.state != GuestState::Init {
                    return Err(INVALID_GUEST_STATE);
                }
                if word(8) & (1 << 17) == 0
                    || word(8) & !0x001b_ffff != 0
                    || word(16) != 0
                    || word(24) != 0
                {
                    return Err(INVALID_CONFIG);
                }
                guest.state = GuestState::Launching;
                guest.gosvw.copy_from_slice(&bytes[32..48]);
            }
            0xa1 => {
                let guest = self.guests.get_mut(&context).ok_or(INVALID_GUEST)?;
                if guest.state != GuestState::Launching {
                    return Err(INVALID_GUEST_STATE);
                }
                let page_type = (bytes[8] >> 1) & 7;
                if !matches!(page_type, 1..=6)
                    || word(8) != u64::from(page_type) << 1
                    || word(24) != 0
                {
                    return Err(INVALID_CONFIG);
                }
                let spa = pointer(16);
                let (entry, raw) = read_rmp(rmp, ram, spa)?;
                let asid = ((raw >> 51) & 1023) as u16;
                let gpa = raw & 0x0007_ffff_ffff_f000;
                if guest.asid != Some(asid) || raw & 7 != 5 || raw & (RMP_VALIDATED | RMP_VMSA) != 0
                {
                    return Err(INVALID_PAGE_STATE);
                }
                let mut info = [0; 0x70];
                info[..48].copy_from_slice(&guest.digest);
                info[0x60..0x62].copy_from_slice(&0x70u16.to_le_bytes());
                info[0x62] = page_type;
                info[0x68..].copy_from_slice(&gpa.to_le_bytes());
                if matches!(page_type, 1 | 2) {
                    let mut page = [0; 4096];
                    ram.read_at(spa, &mut page).map_err(|_| INVALID_ADDRESS)?;
                    if page_type == 2 {
                        if u64::from_le_bytes(page[0x3b0..0x3b8].try_into().unwrap()) != 1
                            || page[0xca] != 0
                        {
                            return Err(INVALID_CONFIG);
                        }
                        page[0x2f0..0x300].fill(0);
                    }
                    info[48..96].copy_from_slice(&Sha384::digest(page));
                } else if page_type == 3 {
                    ram.write_at(spa, &[0; 4096]).map_err(|_| INVALID_ADDRESS)?;
                } else if page_type == 5 {
                    let mut page = [0; 4096];
                    page[..4].copy_from_slice(&3u32.to_le_bytes());
                    page[8..12]
                        .copy_from_slice(&x86_system::arch::profile::cpuid(1, 0)[0].to_le_bytes());
                    page[0x10..0x20].copy_from_slice(&guest.gosvw);
                    // This profile does not provide authenticated guest messages.
                    ram.write_at(spa, &page).map_err(|_| INVALID_ADDRESS)?;
                } else if page_type == 6 {
                    let mut page = [0; 4096];
                    ram.read_at(spa, &mut page).map_err(|_| INVALID_ADDRESS)?;
                    let count = u32::from_le_bytes(page[0..4].try_into().unwrap()) as usize;
                    if count > 64
                        || page[4..16] != [0; 12]
                        || page[16..16 + count * 48]
                            .chunks_exact(48)
                            .any(|record| record[40..48] != [0; 8])
                    {
                        return Err(INVALID_CONFIG);
                    }
                }
                let raw = (raw & !RMP_IMMUTABLE)
                    | RMP_VALIDATED
                    | if page_type == 2 { RMP_VMSA } else { 0 };
                ram.write_plain(entry, &raw).map_err(|_| INVALID_ADDRESS)?;
                guest.digest = Sha384::digest(info).into();
                guest.has_vmsa |= page_type == 2;
            }
            0xa2 => {
                let guest = self.guests.get_mut(&context).ok_or(INVALID_GUEST)?;
                if guest.state != GuestState::Launching || guest.asid.is_none() || !guest.has_vmsa {
                    return Err(INVALID_GUEST_STATE);
                }
                if word(8) != 0 || word(16) != 0 || word(24) & !4 != 0 {
                    return Err(INVALID_CONFIG);
                }
                guest.state = GuestState::Running;
            }
            _ => return Err(INVALID_COMMAND),
        }
        Ok(())
    }
}

fn read_rmp(layout: RmpLayout, ram: &GuestMemory, spa: u64) -> Result<(u64, u64), u16> {
    if spa & 4095 != 0 || (layout.base()..=layout.limit()).contains(&spa) {
        return Err(INVALID_ADDRESS);
    }
    let address = layout.entry_address(spa).ok_or(INVALID_ADDRESS)?;
    let raw = ram
        .read_plain::<u64>(address)
        .map_err(|_| INVALID_ADDRESS)?;
    Ok((address, raw))
}

#[derive(inspect::InspectMut)]
struct Psp {
    config: ConfigSpaceType0Emulator,
    mailbox: Mailbox,
    #[inspect(skip)]
    msix: MsixEmulator,
    #[inspect(skip)]
    interrupt: Interrupt,
    #[inspect(skip)]
    ram: GuestMemory,
}

impl ChipsetDevice for Psp {
    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        Some(self)
    }

    fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
        Some(self)
    }
}

impl PciConfigSpace for Psp {
    fn pci_cfg_read(&mut self, offset: u16, value: ByteEnabledDwordRead<'_>) -> IoResult {
        self.config.read_byte_enabled(offset, value)
    }

    fn pci_cfg_write(&mut self, offset: u16, value: ByteEnabledDwordWrite) -> IoResult {
        self.config.write_byte_enabled(offset, value)
    }
}

impl MmioIntercept for Psp {
    fn mmio_read(&mut self, addr: u64, data: &mut [u8]) -> IoResult {
        match self.config.find_bar(addr) {
            Some((2, offset)) => {
                read_as_u32_chunks(offset, data, |offset| self.mailbox.read(offset))
            }
            Some((4, offset)) => {
                read_as_u32_chunks(offset, data, |offset| self.msix.read_u32(offset))
            }
            _ => return IoResult::Err(IoError::InvalidRegister),
        }
        IoResult::Ok
    }

    fn mmio_write(&mut self, addr: u64, data: &[u8]) -> IoResult {
        match self.config.find_bar(addr) {
            Some((2, offset)) => {
                if offset % 4 != 0 || data.len() != 4 {
                    return IoResult::Err(IoError::InvalidAccessSize);
                }
                if self.mailbox.write(
                    offset,
                    u32::from_le_bytes(data.try_into().unwrap()),
                    &self.ram,
                ) {
                    self.interrupt.deliver();
                }
            }
            Some((4, offset)) => {
                write_as_u32_chunks(offset, data, |offset, ty| match ty {
                    ReadWriteRequestType::Read => Some(self.msix.read_u32(offset)),
                    ReadWriteRequestType::Write(value) => {
                        self.msix.write_u32(offset, value);
                        None
                    }
                });
            }
            _ => return IoResult::Err(IoError::InvalidRegister),
        }
        IoResult::Ok
    }
}

impl ChangeDeviceState for Psp {
    fn start(&mut self) {}

    async fn stop(&mut self) {}

    async fn reset(&mut self) {
        self.config.reset();
        self.mailbox = Mailbox {
            rmp: self.mailbox.rmp,
            ..Mailbox::default()
        };
    }
}

impl SaveRestore for Psp {
    type SavedState = SavedStateNotSupported;

    fn save(&mut self) -> Result<Self::SavedState, SaveError> {
        Err(SaveError::NotSupported)
    }

    fn restore(&mut self, state: Self::SavedState) -> Result<(), RestoreError> {
        match state {}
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

/// Resolves the prototype PSP endpoint.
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
        self.resolve_psp(resolver, input, false).await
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
        self.resolve_psp(resolver, input, true).await
    }
}

impl PspResolver {
    async fn resolve_psp(
        &self,
        resolver: &ResourceResolver,
        input: ResolvePciDeviceHandleParams<'_>,
        snp_bootstrap: bool,
    ) -> Result<ResolvedPciDevice, ResolveError> {
        let pci_resources::PspHostMemory(ram) = resolver
            .resolve::<pci_resources::PspHostMemoryKind, _>(PlatformResource.into_resource(), ())
            .await?;
        let (msix, capability) = MsixEmulator::new(4, 1, input.dma_target.msi_target());
        let interrupt = msix.interrupt(0).expect("one MSI-X vector");
        let regs = input.register_mmio.new_io_region("psp", BAR_SIZE);
        let table = input.register_mmio.new_io_region("msix", msix.bar_len());
        let config = ConfigSpaceType0Emulator::new(
            HardwareIds {
                vendor_id: 0x1022,
                device_id: 0x1456,
                revision_id: 0,
                prog_if: ProgrammingInterface(0),
                sub_class: Subclass(0x80),
                base_class: ClassCode::ENCRYPTION_CONTROLLER,
                type0_sub_vendor_id: 0,
                type0_sub_system_id: 0,
            },
            vec![Box::new(capability)],
            Vec::new(),
            DeviceBars::new()
                .bar2(BAR_SIZE, BarMemoryKind::Intercept(regs))
                .bar4(msix.bar_len(), BarMemoryKind::Intercept(table)),
        );
        Ok(Psp {
            config,
            mailbox: Mailbox {
                rmp: snp_bootstrap.then(|| {
                    RmpLayout::new(
                        SNP_BOOTSTRAP_RMP_BASE,
                        SNP_BOOTSTRAP_RMP_END - 1,
                        SNP_BOOTSTRAP_RMP_END,
                    )
                    .expect("fixed RMP profile covers bootstrap RAM")
                }),
                ..Mailbox::default()
            },
            msix,
            interrupt,
            ram,
        }
        .into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snp_launch_requires_assignment_and_a_measured_vmsa() {
        let ram = GuestMemory::allocate(0x40000);
        let rmp = RmpLayout::new(0x30000, 0x35fff, 0x40000).unwrap();
        let mut mailbox = Mailbox {
            rmp: Some(rmp),
            ..Default::default()
        };
        assert_eq!(mailbox.command(SNP_DF_FLUSH, &ram), INVALID_PLATFORM_STATE);
        assert_eq!(mailbox.command(SNP_INIT, &ram), 0);
        assert_eq!(mailbox.command(SNP_DF_FLUSH, &ram), 0);

        mailbox.address = 0x1000;
        ram.write_plain(0x1000, &0x2000u64).unwrap();
        assert_eq!(mailbox.command(0x93, &ram), INVALID_PAGE_STATE);
        let (gctx, _) = read_rmp(rmp, &ram, 0x2000).unwrap();
        ram.write_plain(gctx, &5u64).unwrap();
        assert_eq!(mailbox.command(0x93, &ram), 0);
        assert_eq!(mailbox.command(0xa2, &ram), INVALID_GUEST_STATE);
        ram.write_plain(0x1008, &(1u64 << 17)).unwrap();
        ram.write_at(0x1020, &[0x5a; 16]).unwrap();
        assert_eq!(mailbox.command(0xa0, &ram), 0);
        ram.write_plain(0x1008, &1u64).unwrap();
        assert_eq!(mailbox.command(0x91, &ram), 0);

        let (secret_record, _) = read_rmp(rmp, &ram, 0x4000).unwrap();
        ram.write_plain(secret_record, &(5 | (1u64 << 51) | 0x8000))
            .unwrap();
        ram.write_plain(0x1008, &10u64).unwrap();
        ram.write_plain(0x1010, &0x4000u64).unwrap();
        assert_eq!(mailbox.command(0xa1, &ram), 0);
        assert_eq!(ram.read_plain::<u32>(0x4000).unwrap(), 3);
        assert_eq!(ram.read_plain::<[u8; 16]>(0x4010).unwrap(), [0x5a; 16]);

        let (cpuid_record, _) = read_rmp(rmp, &ram, 0x5000).unwrap();
        let pre_guest = 5 | (1u64 << 51) | 0x9000;
        ram.write_plain(cpuid_record, &pre_guest).unwrap();
        ram.write_plain(0x1008, &12u64).unwrap();
        ram.write_plain(0x1010, &0x5000u64).unwrap();
        ram.write_plain(0x5000, &65u32).unwrap();
        assert_eq!(mailbox.command(0xa1, &ram), INVALID_CONFIG);
        assert_eq!(ram.read_plain::<u64>(cpuid_record).unwrap(), pre_guest);
        ram.write_plain(0x5000, &1u32).unwrap();
        assert_eq!(mailbox.command(0xa1, &ram), 0);
        assert_eq!(ram.read_plain::<u32>(0x5000).unwrap(), 1);
        assert_eq!(
            ram.read_plain::<u64>(cpuid_record).unwrap(),
            (pre_guest & !RMP_IMMUTABLE) | RMP_VALIDATED
        );

        let (record, _) = read_rmp(rmp, &ram, 0x3000).unwrap();
        ram.write_plain(record, &(5 | (1u64 << 51) | 0xffff_ffff_f000))
            .unwrap();
        ram.write_plain(0x33b0, &1u64).unwrap();
        ram.write_plain(0x1008, &4u64).unwrap();
        ram.write_plain(0x1010, &0x3000u64).unwrap();
        assert_eq!(mailbox.command(0xa1, &ram), 0);
        assert_eq!(mailbox.command(0xa1, &ram), INVALID_PAGE_STATE);
        assert_eq!(
            read_rmp(rmp, &ram, 0x3000).unwrap().1,
            1 | (1 << 51) | 0xffff_ffff_f000 | RMP_VMSA | RMP_VALIDATED,
        );
        assert_ne!(mailbox.guests[&0x2000].digest, [0; 48]);
        ram.write_at(0x1008, &[0; 56]).unwrap();
        assert_eq!(mailbox.command(0xa2, &ram), 0);
        assert_eq!(mailbox.command(0xa2, &ram), INVALID_GUEST_STATE);
        assert_eq!(mailbox.command(0x90, &ram), 0);
        assert_eq!(read_rmp(rmp, &ram, 0x2000).unwrap().1, 1);
    }

    #[test]
    fn mailbox_completes_status_dma_before_interrupt_and_clears_status() {
        let ram = GuestMemory::allocate(0x2000);
        let mut mailbox = Mailbox::default();
        mailbox.write(0x10610, u32::MAX, &ram);
        mailbox.write(0x105e0, 0x1000, &ram);
        assert!(mailbox.write(0x10580, (PLATFORM_STATUS << 16) | IOC, &ram));
        assert_eq!(mailbox.read(0x10580), RESPONSE | (PLATFORM_STATUS << 16));
        assert_eq!(mailbox.read(0x10614), COMPLETE);
        let mut bytes = [0xff; 12];
        ram.read_at(0x1000, &mut bytes).unwrap();
        assert_eq!(bytes, [1, 51, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        mailbox.write(0x10614, COMPLETE, &ram);
        assert_eq!(mailbox.read(0x10614), 0);
    }

    #[test]
    fn mailbox_reports_invalid_dma_and_does_not_claim_launch_support() {
        let ram = GuestMemory::allocate(0x1000);
        let mut mailbox = Mailbox::default();
        mailbox.write(0x105e4, 1, &ram);
        assert!(!mailbox.write(0x10580, SNP_PLATFORM_STATUS << 16, &ram));
        assert_eq!(mailbox.read(0x10580) as u16, INVALID_ADDRESS);
        assert!(!mailbox.write(0x10580, 0xa0 << 16, &ram));
        assert_eq!(mailbox.read(0x10580) as u16, INVALID_COMMAND);
    }

    #[test]
    fn snp_status_writes_the_output_page_not_the_command_buffer() {
        let ram = GuestMemory::allocate(0x3000);
        let address = 0x2000u64.to_le_bytes();
        ram.write_at(0x1000, &address).unwrap();
        let mut mailbox = Mailbox::default();
        mailbox.write(0x105e0, 0x1000, &ram);
        assert!(!mailbox.write(0x10580, SNP_PLATFORM_STATUS << 16, &ram));
        assert_eq!(mailbox.read(0x10580) as u16, 0);
        let mut actual = [0; 8];
        ram.read_at(0x1000, &mut actual).unwrap();
        assert_eq!(actual, address);
        let mut status = [0xff; 32];
        ram.read_at(0x2000, &mut status).unwrap();
        assert_eq!(&status[..4], &[1, 51, 0, 0]);
        assert!(status[4..].iter().all(|&byte| byte == 0));
    }
}
