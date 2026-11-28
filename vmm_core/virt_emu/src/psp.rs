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
use vm_resource::kind::PciDeviceHandleKind;
use vm_resource::{
    AsyncResolveResource, IntoResource, PlatformResource, ResolveError, ResourceId, ResourceResolver,
    declare_static_async_resolver,
};
use vmcore::device_state::ChangeDeviceState;
use vmcore::interrupt::Interrupt;
use vmcore::save_restore::{RestoreError, SaveError, SaveRestore, SavedStateNotSupported};

const BAR_SIZE: u64 = 0x20000;
const RESPONSE: u32 = 1 << 31;
const IOC: u32 = 1;
const COMPLETE: u32 = 1 << 1;
const PLATFORM_STATUS: u32 = 0x004;
const SNP_PLATFORM_STATUS: u32 = 0x083;
const INVALID_ADDRESS: u16 = 9;
const INVALID_COMMAND: u16 = 0x11;

#[derive(inspect::Inspect, Default)]
struct Mailbox {
    address: u64,
    #[inspect(hex)]
    response: u32,
    interrupt_enable: u32,
    interrupt_status: u32,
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

    fn command(&self, command: u32, ram: &GuestMemory) -> u16 {
        let mut response = [0; 32];
        response[..2].copy_from_slice(&[1, 51]);
        let (address, length) = match command {
            PLATFORM_STATUS => (self.address, 12),
            SNP_PLATFORM_STATUS => {
                let mut address = [0; 8];
                if self.address == 0 || ram.read_at(self.address, &mut address).is_err() {
                    return INVALID_ADDRESS;
                }
                (u64::from_le_bytes(address), 32)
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
        self.mailbox = Mailbox::default();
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

impl ResourceId<PciDeviceHandleKind> for PspHandle {
    const ID: &'static str = pci_resources::STRUDEL_PSP_RESOURCE_ID;
}

/// Resolves the prototype PSP endpoint.
pub struct PspResolver;

declare_static_async_resolver!(PspResolver, (PciDeviceHandleKind, PspHandle));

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
            mailbox: Mailbox::default(),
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
