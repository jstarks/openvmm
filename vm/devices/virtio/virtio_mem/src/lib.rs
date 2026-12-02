// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Virtio memory hotplug over a manager-owned dynamic RAM capability.

#![forbid(unsafe_code)]

pub mod resolver;

use anyhow::Context;
use futures::StreamExt;
use guestmem::GuestMemory;
use inspect::InspectMut;
use pal_async::wait::PolledWait;
use parking_lot::Mutex;
use std::sync::Arc;
use task_control::{AsyncRun, Cancelled, InspectTaskMut, StopTask, TaskControl};
use virtio::queue::QueueState;
use virtio::spec::{VirtioDeviceFeatures, VirtioDeviceType};
use virtio::{ConfigChangeNotifier, DeviceTraits, QueueResources, VirtioDevice, VirtioQueue};
use vmcore::ram_control::{RamControl, RamError, RamState};
use vmcore::vm_task::{VmTaskDriver, VmTaskDriverSource};
use zerocopy::byteorder::{LittleEndian, U16, U64};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

const UNPLUGGED_INACCESSIBLE: u32 = 1 << 1;
const ACPI_PXM: u32 = 1;
const ACK: u16 = 0;
const NACK: u16 = 1;
const BUSY: u16 = 2;
const ERROR: u16 = 3;

#[repr(C)]
#[derive(Default, FromBytes, IntoBytes, KnownLayout, Immutable)]
struct Request {
    kind: U16<LittleEndian>,
    padding: [u8; 6],
    address: U64<LittleEndian>,
    blocks: U16<LittleEndian>,
    padding2: [u8; 6],
}

#[repr(C)]
#[derive(IntoBytes, Immutable, KnownLayout)]
struct Response {
    status: U16<LittleEndian>,
    padding: [u8; 6],
    state: U16<LittleEndian>,
}

impl Response {
    fn new(status: u16) -> Self {
        Self {
            status: status.into(),
            padding: [0; 6],
            state: 0.into(),
        }
    }
}

#[repr(C)]
#[derive(IntoBytes, Immutable, KnownLayout)]
struct Config {
    block_size: U64<LittleEndian>,
    node_id: U16<LittleEndian>,
    padding: [u8; 6],
    address: U64<LittleEndian>,
    region_size: U64<LittleEndian>,
    usable_region_size: U64<LittleEndian>,
    plugged_size: U64<LittleEndian>,
    requested_size: U64<LittleEndian>,
}

struct Policy {
    requested_size: u64,
    last_plugged_size: u64,
    failed: Option<String>,
    notifier: ConfigChangeNotifier,
}

impl Policy {
    fn update_plugged_size(&mut self, size: u64) {
        if self.last_plugged_size != size {
            self.last_plugged_size = size;
            self.notifier.mark_changed();
        }
    }
}

fn validate_target(memory: &dyn RamControl, size: u64) -> anyhow::Result<()> {
    anyhow::ensure!(
        size <= memory.size() && size.is_multiple_of(memory.block_size()),
        "target must be block-aligned and no larger than the virtio-mem capacity"
    );
    Ok(())
}

fn set_target(memory: &dyn RamControl, policy: &mut Policy, size: u64) -> anyhow::Result<()> {
    validate_target(memory, size)?;
    anyhow::ensure!(policy.failed.is_none(), "virtio-mem backing has failed");
    if policy.requested_size != size {
        policy.requested_size = size;
        policy.notifier.notify();
    }
    Ok(())
}

fn report_failure(policy: &Mutex<Policy>, error: &RamError) {
    let mut policy = policy.lock();
    if policy.failed.is_none() {
        tracelimit::error_ratelimited!(%error, "virtio-mem backing failed");
        policy.failed = Some(error.to_string());
    }
    policy.notifier.request_reset();
}

/// A single-queue virtio-mem device. RAM state remains in the memory owner.
#[derive(InspectMut)]
pub struct Device {
    driver: VmTaskDriver,
    memory: Arc<dyn RamControl>,
    proximity_domain: Option<u16>,
    #[inspect(skip)]
    policy: Arc<Mutex<Policy>>,
    #[inspect(mut)]
    worker: TaskControl<Worker, MemQueue>,
}

impl Device {
    /// Constructs a device with fixed window geometry and a host target.
    pub async fn new(
        driver_source: &VmTaskDriverSource,
        memory: Arc<dyn RamControl>,
        requested_size: u64,
        proximity_domain: Option<u16>,
    ) -> anyhow::Result<Self> {
        let block = memory.block_size();
        anyhow::ensure!(
            block.is_power_of_two()
                && block >= 4096
                && memory.base().is_multiple_of(block)
                && memory.size() != 0
                && memory.size().is_multiple_of(block)
                && memory.base().checked_add(memory.size()).is_some(),
            "invalid virtio-mem window"
        );
        validate_target(memory.as_ref(), requested_size)?;
        let plugged = memory.plugged_size().await?;
        anyhow::ensure!(
            plugged <= memory.size() && plugged.is_multiple_of(block),
            "invalid plugged size from memory owner"
        );
        let policy = Arc::new(Mutex::new(Policy {
            requested_size,
            last_plugged_size: plugged,
            failed: None,
            notifier: ConfigChangeNotifier::default(),
        }));
        Ok(Self {
            driver: driver_source.simple(),
            worker: TaskControl::new(Worker {
                memory: memory.clone(),
                policy: policy.clone(),
            }),
            memory,
            policy,
            proximity_domain,
        })
    }

    /// Updates the host-authoritative target, notifying the guest on change.
    pub fn set_requested_size(&mut self, size: u64) -> anyhow::Result<()> {
        set_target(self.memory.as_ref(), &mut self.policy.lock(), size)
    }
}

impl VirtioDevice for Device {
    fn set_config_change_notifier(&mut self, notifier: ConfigChangeNotifier) {
        self.policy.lock().notifier = notifier;
    }

    fn traits(&self) -> DeviceTraits {
        DeviceTraits {
            device_id: VirtioDeviceType::MEM,
            device_features: VirtioDeviceFeatures::new()
                .with_device_specific_low(
                    UNPLUGGED_INACCESSIBLE
                        | if self.proximity_domain.is_some() {
                            ACPI_PXM
                        } else {
                            0
                        },
                )
                .with_ring_event_idx(true)
                .with_ring_indirect_desc(true)
                .with_ring_packed(true),
            max_queues: 1,
            device_register_length: size_of::<Config>() as u32,
            ..Default::default()
        }
    }

    async fn read_registers_u32(&mut self, offset: u16) -> u32 {
        match self.memory.plugged_size().await {
            Ok(size) => self.policy.lock().update_plugged_size(size),
            Err(error) => report_failure(&self.policy, &error),
        }
        let policy = self.policy.lock();
        // On backing failure retain the last reported count and request reset;
        // never present a fabricated zero as a fresh successful observation.
        let config = Config {
            block_size: self.memory.block_size().into(),
            node_id: self.proximity_domain.unwrap_or(0).into(),
            padding: [0; 6],
            address: self.memory.base().into(),
            region_size: self.memory.size().into(),
            usable_region_size: self.memory.size().into(),
            plugged_size: policy.last_plugged_size.into(),
            requested_size: policy.requested_size.into(),
        };
        match config
            .as_bytes()
            .get(usize::from(offset)..usize::from(offset) + 4)
        {
            Some(bytes) => u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
            None => 0,
        }
    }

    async fn write_registers_u32(&mut self, _offset: u16, _value: u32) {}

    async fn start_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            idx == 0 && !self.worker.has_state(),
            "invalid virtio-mem queue start"
        );
        anyhow::ensure!(
            features.device_specific_low() & UNPLUGGED_INACCESSIBLE != 0,
            "virtio-mem requires UNPLUGGED_INACCESSIBLE"
        );
        let event = PolledWait::new(&self.driver, resources.event)
            .context("failed to create virtio-mem queue wait")?;
        let queue = VirtioQueue::new(
            *features,
            resources.params,
            resources.guest_memory.clone(),
            resources.notify,
            event,
            initial_state,
        )
        .context("failed to create virtio-mem queue")?;
        self.worker.insert(
            self.driver.clone(),
            "virtio-mem",
            MemQueue {
                queue,
                memory: resources.guest_memory,
            },
        );
        self.worker.start();
        Ok(())
    }

    async fn stop_queue(&mut self, idx: u16) -> Option<QueueState> {
        if idx != 0 || !self.worker.has_state() {
            return None;
        }
        self.worker.stop().await;
        Some(self.worker.remove().queue.queue_state())
    }
}

struct Worker {
    memory: Arc<dyn RamControl>,
    policy: Arc<Mutex<Policy>>,
}

#[derive(InspectMut)]
struct MemQueue {
    queue: VirtioQueue,
    memory: GuestMemory,
}

impl InspectTaskMut<MemQueue> for Worker {
    fn inspect_mut(&mut self, req: inspect::Request<'_>, state: Option<&mut MemQueue>) {
        let mut policy = self.policy.lock();
        req.respond()
            .field_mut_with("requested_size", |update| {
                if let Some(value) = update {
                    let size = value
                        .parse::<u64>()
                        .context("target must be decimal bytes")?;
                    set_target(self.memory.as_ref(), &mut policy, size)?;
                }
                Ok::<_, anyhow::Error>(policy.requested_size)
            })
            .field("capacity", self.memory.size())
            .field("last_config_plugged_size", policy.last_plugged_size)
            .field("failed", &policy.failed)
            .merge(state);
    }
}

impl Worker {
    async fn handle(&self, request: &Request) -> Response {
        {
            let policy = self.policy.lock();
            if policy.failed.is_some() {
                policy.notifier.request_reset();
                return Response::new(ERROR);
            }
        }
        let kind = request.kind.get();
        if kind > 3 {
            return Response::new(ERROR);
        }
        let result = if kind == 2 {
            self.memory.unplug_all().await.map(|()| None)
        } else {
            let address = request.address.get();
            let Some(len) = self
                .memory
                .block_size()
                .checked_mul(u64::from(request.blocks.get()))
            else {
                return Response::new(ERROR);
            };
            if len == 0
                || !address.is_multiple_of(self.memory.block_size())
                || address < self.memory.base()
                || address
                    .checked_add(len)
                    .is_none_or(|end| end > self.memory.base() + self.memory.size())
            {
                return Response::new(ERROR);
            }
            match kind {
                0 => {
                    match self.memory.state(address, len).await {
                        Ok(RamState::Unplugged) => {}
                        Ok(_) => return Response::new(ERROR),
                        Err(error) => return self.error(error),
                    }
                    let plugged = match self.memory.plugged_size().await {
                        Ok(size) => size,
                        Err(error) => return self.error(error),
                    };
                    // This check is the admission linearization point relative
                    // to host target changes; the guest may later need to shrink.
                    if plugged
                        .checked_add(len)
                        .is_none_or(|size| size > self.policy.lock().requested_size)
                    {
                        return Response::new(NACK);
                    }
                    self.memory.plug(address, len).await.map(|()| None)
                }
                1 => self.memory.unplug(address, len).await.map(|()| None),
                3 => self.memory.state(address, len).await.map(Some),
                _ => return Response::new(ERROR),
            }
        };
        match result {
            Ok(state) => {
                match self.memory.plugged_size().await {
                    Ok(size) => self.policy.lock().update_plugged_size(size),
                    Err(error) => return self.error(error),
                }
                let mut response = Response::new(ACK);
                response.state = match state {
                    Some(RamState::Plugged) => 0,
                    Some(RamState::Unplugged) => 1,
                    Some(RamState::Mixed) => 2,
                    None => 0,
                }
                .into();
                response
            }
            Err(error) => self.error(error),
        }
    }

    fn error(&self, error: RamError) -> Response {
        Response::new(match error {
            RamError::Busy => BUSY,
            RamError::InvalidRange | RamError::WrongState => ERROR,
            error @ RamError::Failed(_) => {
                report_failure(&self.policy, &error);
                ERROR
            }
        })
    }
}

impl AsyncRun<MemQueue> for Worker {
    async fn run(
        &mut self,
        stop: &mut StopTask<'_>,
        state: &mut MemQueue,
    ) -> Result<(), Cancelled> {
        loop {
            let Some(work) = stop.until_stopped(state.queue.next()).await? else {
                return Ok(());
            };
            let work = match work {
                Ok(work) => work,
                Err(error) => {
                    tracelimit::error_ratelimited!(%error, "virtio-mem queue failed");
                    self.policy.lock().notifier.request_reset();
                    return Ok(());
                }
            };
            let mut request = Request::default();
            let response = if work.get_payload_length(false) != size_of::<Request>() as u64
                || work.get_payload_length(true) < size_of::<Response>() as u64
            {
                tracelimit::warn_ratelimited!("invalid virtio-mem descriptor lengths");
                Response::new(ERROR)
            } else {
                match work.read(&state.memory, request.as_mut_bytes()) {
                    Ok(_) => self.handle(&request).await,
                    Err(error) => {
                        tracelimit::warn_ratelimited!(%error, "failed to read virtio-mem request");
                        Response::new(ERROR)
                    }
                }
            };
            let written = match work.write(&state.memory, response.as_bytes()) {
                Ok(()) => size_of::<Response>() as u32,
                Err(error) => {
                    tracelimit::warn_ratelimited!(%error, "failed to write virtio-mem response");
                    0
                }
            };
            // Accepted transitions and their completion finish before observing stop.
            state.queue.complete(work, written);
        }
    }
}

#[cfg(test)]
mod tests;
