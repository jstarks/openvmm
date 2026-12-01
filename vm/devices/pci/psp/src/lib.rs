// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! AMD PSP PCI mailbox transport, independent of the command backend.

use chipset_device::ChipsetDevice;
use chipset_device::io::{IoError, IoResult};
use chipset_device::mmio::MmioIntercept;
use chipset_device::pci::{ByteEnabledDwordRead, ByteEnabledDwordWrite, PciConfigSpace};
use chipset_device::poll_device::PollDevice;
use device_emulators::{ReadWriteRequestType, read_as_u32_chunks, write_as_u32_chunks};
use pal_async::timer::{Instant, PolledTimer};
use pci_core::capabilities::msix::MsixEmulator;
use pci_core::cfg_space_emu::{BarMemoryKind, ConfigSpaceType0Emulator, DeviceBars};
use pci_core::spec::hwid::{ClassCode, HardwareIds, ProgrammingInterface, Subclass};
use pci_resources::{ResolvePciDeviceHandleParams, ResolvedPciDevice};
use std::task::{Context, Waker};
use std::time::Duration;
use vmcore::device_state::ChangeDeviceState;
use vmcore::interrupt::Interrupt;
use vmcore::save_restore::{RestoreError, SaveError, SaveRestore, SavedStateNotSupported};

const BAR_SIZE: u64 = 0x20000;
const RESPONSE: u32 = 1 << 31;
const IOC: u32 = 1;
const COMPLETE: u32 = 1 << 1;

/// Executes PSP commands for this VM. The backend owns address validation,
/// memory access, and command state; the device owns registers and interrupts.
pub trait CommandBackend: Send {
    /// Execute a command at a VM system physical address, completing all
    /// response writes before returning the firmware status. A hardware
    /// backend must not pass guest addresses or commands directly to the PSP.
    /// `None` retains the request for retry, without publishing completion.
    fn execute(&mut self, command: u32, address: u64) -> Option<u16>;

    /// Reset this VM's command state, not the physical platform.
    fn reset(&mut self);
}

#[derive(inspect::Inspect, Default)]
struct Mailbox {
    address: u64,
    #[inspect(hex)]
    response: u32,
    interrupt_enable: u32,
    interrupt_status: u32,
    pending: Option<Command>,
}

#[derive(inspect::Inspect)]
struct Command {
    id: u32,
    address: u64,
    ioc: bool,
}

impl Mailbox {
    fn read(&self, offset: u64) -> u32 {
        match offset {
            0x10580 => self.response,
            0x105e0 => self.address as u32,
            0x105e4 => (self.address >> 32) as u32,
            0x105fc => 1,
            0x10610 => self.interrupt_enable,
            0x10614 => self.interrupt_status,
            _ => u32::MAX,
        }
    }

    fn write(&mut self, offset: u64, value: u32, backend: &mut dyn CommandBackend) -> bool {
        match offset {
            0x105e0 => self.address = (self.address & !u64::from(u32::MAX)) | u64::from(value),
            0x105e4 => {
                self.address = (self.address & u64::from(u32::MAX)) | (u64::from(value) << 32)
            }
            0x10610 => self.interrupt_enable = value & COMPLETE,
            0x10614 => self.interrupt_status &= !value,
            0x10580 if value & RESPONSE == 0 && self.pending.is_none() => {
                let command = (value >> 16) & 0x7ff;
                self.response = value;
                self.pending = Some(Command {
                    id: command,
                    address: self.address,
                    ioc: value & IOC != 0,
                });
                return self.retry(backend);
            }
            _ => {}
        }
        false
    }

    fn retry(&mut self, backend: &mut dyn CommandBackend) -> bool {
        let Some(command) = &self.pending else {
            return false;
        };
        let Some(status) = backend.execute(command.id, command.address) else {
            return false;
        };
        self.response = RESPONSE | (command.id << 16) | u32::from(status);
        let ioc = command.ioc;
        self.pending = None;
        if ioc {
            self.interrupt_status |= COMPLETE;
        }
        ioc && self.interrupt_enable & COMPLETE != 0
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
    backend: Box<dyn CommandBackend>,
    #[inspect(skip)]
    waker: Option<Waker>,
    #[inspect(skip)]
    retry_timer: PolledTimer,
    #[inspect(skip)]
    retry_at: Option<Instant>,
}

/// Attach a PSP using the caller's command backend.
pub fn new_device(
    input: ResolvePciDeviceHandleParams<'_>,
    backend: Box<dyn CommandBackend>,
) -> ResolvedPciDevice {
    let retry_timer = PolledTimer::new(&input.driver_source.simple());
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
    Psp {
        config,
        mailbox: Mailbox::default(),
        msix,
        interrupt,
        backend,
        waker: None,
        retry_timer,
        retry_at: None,
    }
    .into()
}

impl ChipsetDevice for Psp {
    fn supports_mmio(&mut self) -> Option<&mut dyn MmioIntercept> {
        Some(self)
    }

    fn supports_pci(&mut self) -> Option<&mut dyn PciConfigSpace> {
        Some(self)
    }

    fn supports_poll_device(&mut self) -> Option<&mut dyn PollDevice> {
        Some(self)
    }
}

impl PollDevice for Psp {
    fn poll_device(&mut self, cx: &mut Context<'_>) {
        self.waker = Some(cx.waker().clone());
        if self.mailbox.pending.is_none() {
            return;
        }
        if let Some(deadline) = self.retry_at
            && self.retry_timer.poll_until(cx, deadline).is_pending()
        {
            return;
        }
        self.retry_at = None;
        if self.mailbox.retry(self.backend.as_mut()) {
            self.interrupt.deliver();
        }
        if self.mailbox.pending.is_some() {
            let deadline = Instant::now().saturating_add(Duration::from_millis(1));
            self.retry_at = Some(deadline);
            if self.retry_timer.poll_until(cx, deadline).is_ready() {
                cx.waker().wake_by_ref();
            }
        }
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
                    self.backend.as_mut(),
                ) {
                    self.interrupt.deliver();
                }
                if self.mailbox.pending.is_some()
                    && let Some(waker) = &self.waker
                {
                    waker.wake_by_ref();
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
        self.retry_at = None;
        self.backend.reset();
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

#[cfg(test)]
mod tests {
    use super::*;

    #[derive(Default)]
    struct Backend(Vec<(u32, u64)>);

    impl CommandBackend for Backend {
        fn execute(&mut self, command: u32, address: u64) -> Option<u16> {
            self.0.push((command, address));
            Some(0x1a)
        }

        fn reset(&mut self) {
            self.0.clear();
        }
    }

    #[test]
    fn retries_captured_command_without_early_completion() {
        struct BusyBackend {
            ready: bool,
            calls: Vec<(u32, u64)>,
        }
        impl CommandBackend for BusyBackend {
            fn execute(&mut self, command: u32, address: u64) -> Option<u16> {
                self.calls.push((command, address));
                self.ready.then_some(0)
            }
            fn reset(&mut self) {}
        }
        let mut mailbox = Mailbox::default();
        let mut backend = BusyBackend {
            ready: false,
            calls: Vec::new(),
        };
        mailbox.write(0x10610, COMPLETE, &mut backend);
        mailbox.write(0x105e0, 0x1234, &mut backend);
        assert!(!mailbox.write(0x10580, (0xa1 << 16) | IOC, &mut backend));
        assert_eq!(mailbox.read(0x10580) & RESPONSE, 0);
        assert_eq!(mailbox.read(0x10614), 0);
        mailbox.write(0x105e0, 0x5678, &mut backend);
        assert!(!mailbox.write(0x10580, 0xa2 << 16, &mut backend));
        assert!(!mailbox.retry(&mut backend));
        backend.ready = true;
        assert!(mailbox.retry(&mut backend));
        assert_eq!(backend.calls, [(0xa1, 0x1234); 3]);
        assert_eq!(mailbox.read(0x10580), RESPONSE | (0xa1 << 16));
        assert_eq!(mailbox.read(0x10614), COMPLETE);
        assert!(!mailbox.retry(&mut backend));
        assert_eq!(backend.calls.len(), 3);
    }

    #[test]
    fn dispatches_command_before_reporting_completion() {
        let mut mailbox = Mailbox::default();
        let mut backend = Backend::default();
        assert!(!mailbox.write(0x10610, u32::MAX, &mut backend));
        assert!(!mailbox.write(0x105e0, 0x1234, &mut backend));
        assert!(!mailbox.write(0x105e4, 0x5678, &mut backend));
        assert!(mailbox.write(0x10580, (0xa1 << 16) | IOC, &mut backend));
        assert_eq!(backend.0, [(0xa1, 0x5678_0000_1234)]);
        assert_eq!(mailbox.read(0x10580), RESPONSE | (0xa1 << 16) | 0x1a);
        assert_eq!(mailbox.read(0x10614), COMPLETE);
        assert!(!mailbox.write(0x10580, RESPONSE | IOC, &mut backend));
        assert_eq!(backend.0.len(), 1);
        assert!(!mailbox.write(0x10614, COMPLETE, &mut backend));
        assert_eq!(mailbox.read(0x10614), 0);
    }
}
