// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Per-queue virtio device trait (`VirtioDevice`) and object-safe wrapper
//! (`DynVirtioDevice`).

use crate::DEFAULT_QUEUE_SIZE;
use crate::DeviceTraits;
use crate::QueueResources;
use crate::queue::QueueState;
use crate::spec::VirtioDeviceFeatures;
use guestmem::MappedMemoryRegion;
use inspect::InspectMut;
use parking_lot::Mutex;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::Waker;

/// Signals a device configuration change independently of queue activity.
#[derive(Debug, Clone, Default)]
pub struct ConfigChangeNotifier(Arc<Mutex<ConfigChangeState>>);

#[derive(Debug, Default)]
struct ConfigChangeState {
    generation: u32,
    changed_since_read: bool,
    driver_ok: bool,
    pending: ConfigChange,
    waker: Option<Waker>,
}

#[derive(Debug, Default)]
pub(crate) struct ConfigChange {
    pub notify: bool,
    pub needs_reset: bool,
}

impl ConfigChangeState {
    fn mark_changed(&mut self) {
        if !self.changed_since_read {
            self.generation = self.generation.wrapping_add(1);
            self.changed_since_read = true;
        }
    }

    fn notify(&mut self) -> bool {
        if !self.driver_ok {
            return false;
        }
        self.pending.notify = true;
        true
    }
}

impl inspect::Inspect for ConfigChangeNotifier {
    fn inspect(&self, req: inspect::Request<'_>) {
        req.respond().field("config_generation", self.generation());
    }
}

impl ConfigChangeNotifier {
    /// Records a configuration change without requesting an interrupt.
    ///
    /// Serialize configuration reads with updates, and call this before making
    /// the new values visible, such as before releasing the configuration lock.
    /// Updates without intervening configuration-data reads coalesce so an
    /// unobserved burst cannot wrap the byte-sized PCI generation counter.
    pub fn mark_changed(&self) {
        self.0.lock().mark_changed();
    }

    /// Records changed configuration and requests an interrupt when DRIVER_OK
    /// is set. Call under the publication lock as with [`Self::mark_changed`].
    pub fn notify(&self) {
        let waker = {
            let mut state = self.0.lock();
            state.mark_changed();
            if !state.notify() {
                return;
            }
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Reports an unrecoverable device failure to the driver.
    pub fn request_reset(&self) {
        let waker = {
            let mut state = self.0.lock();
            state.pending.needs_reset = true;
            state.notify();
            state.waker.take()
        };
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    pub(crate) fn generation(&self) -> u32 {
        self.0.lock().generation
    }

    pub(crate) fn observe_config_read(&self) {
        self.0.lock().changed_since_read = false;
    }

    pub(crate) fn set_driver_ok(&self, driver_ok: bool) {
        self.0.lock().driver_ok = driver_ok;
    }

    pub(crate) fn needs_reset(&self) -> bool {
        self.0.lock().pending.needs_reset
    }

    pub(crate) fn restore(&self, generation: u32, driver_ok: bool) {
        let mut state = self.0.lock();
        state.generation = generation;
        state.changed_since_read = false;
        state.driver_ok = driver_ok;
        state.pending = ConfigChange::default();
    }

    pub(crate) fn register_waker(&self, cx: &mut std::task::Context<'_>) {
        let waker = cx.waker().clone();
        let old = self.0.lock().waker.replace(waker);
        drop(old);
    }

    pub(crate) fn take_pending(&self) -> Option<ConfigChange> {
        let pending = std::mem::take(&mut self.0.lock().pending);
        (pending.notify || pending.needs_reset).then_some(pending)
    }

    pub(crate) fn clear(&self) {
        let mut state = self.0.lock();
        state.driver_ok = false;
        state.pending = ConfigChange::default();
    }
}

/// Per-queue virtio device trait. Ergonomic async fn — not object-safe.
///
/// Devices implement this trait. The blanket impl converts any
/// `VirtioDevice` into a `DynVirtioDevice` for use behind `Box<dyn>`.
pub trait VirtioDevice: InspectMut + Send {
    /// Installs the transport's configuration-change notifier before queues start.
    fn set_config_change_notifier(&mut self, _notifier: ConfigChangeNotifier) {}

    /// Device identity and capabilities.
    fn traits(&self) -> DeviceTraits;

    /// The queue size for the given queue index.
    ///
    /// This is the initial value the transport advertises to the guest
    /// (e.g. via `QUEUE_NUM_MAX` on MMIO, or `QUEUE_SIZE` on PCI). The
    /// transport does not enforce this as a per-device cap; the only hard
    /// limit is [`crate::MAX_QUEUE_SIZE`].
    ///
    /// Must be a power of two, >0, and ≤ [`crate::MAX_QUEUE_SIZE`]. The
    /// transport validates these invariants at construction time.
    ///
    /// `queue_index` must be less than `traits().max_queues`. The caller
    /// is responsible for bounds checking; implementations may panic on
    /// out-of-range indices.
    ///
    /// Override to provide per-device or per-queue sizes. The default
    /// returns [`DEFAULT_QUEUE_SIZE`] (256).
    fn queue_size(&self, _queue_index: u16) -> u16 {
        DEFAULT_QUEUE_SIZE
    }

    /// Read device-specific config registers.
    fn read_registers_u32(&mut self, offset: u16) -> impl Future<Output = u32> + Send;

    /// Write device-specific config registers.
    fn write_registers_u32(&mut self, offset: u16, val: u32) -> impl Future<Output = ()> + Send;

    /// Provide the shared memory region to the device.
    ///
    /// Called before `start_queue` when the device advertises a shared
    /// memory region (e.g., virtio-pmem, virtio-fs with DAX). Corresponds
    /// to `VHOST_USER_GET_SHARED_MEMORY_REGIONS` in the vhost-user protocol.
    ///
    /// Default: no-op.
    fn set_shared_memory_region(
        &mut self,
        _region: &Arc<dyn MappedMemoryRegion>,
    ) -> anyhow::Result<()> {
        Ok(())
    }

    /// Start a single queue.
    ///
    /// Called when a queue becomes active — either because the guest set
    /// DRIVER_OK (transport starts all enabled queues), or a vhost-user
    /// frontend activated a specific queue.
    ///
    /// `idx` is in `0..DeviceTraits::max_queues`. The caller will never
    /// pass an index outside that range.
    ///
    /// `initial_state` provides restored queue indices for save/restore
    /// or vhost-user `SET_VRING_BASE`. If `None`, the queue starts fresh
    /// (indices at 0).
    fn start_queue(
        &mut self,
        idx: u16,
        resources: QueueResources,
        features: &VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> impl Future<Output = anyhow::Result<()>> + Send;

    /// Stop a single queue and return its state.
    ///
    /// `idx` is in `0..DeviceTraits::max_queues`. The caller will never
    /// pass an index outside that range.
    ///
    /// Returns the queue's `QueueState` on completion, or `None` if the
    /// queue was not active.
    ///
    /// This must be idempotent: calling it on a queue that was never
    /// started (or has already been stopped) must return `None`
    /// immediately. Transports rely on this during reset/disable by
    /// iterating all queue indices, not just active ones.
    fn stop_queue(&mut self, idx: u16) -> impl Future<Output = Option<QueueState>> + Send;

    /// Reset device-internal state to initial values.
    ///
    /// Called after all queues have been stopped on guest-initiated reset.
    /// Default: no-op.
    fn reset(&mut self) -> impl Future<Output = ()> + Send {
        async {}
    }

    /// Whether the device supports save/restore.
    ///
    /// Devices that return `false` will cause the transport's `save()` to
    /// fail with `SaveError::NotSupported`. Devices with host-side session
    /// state that cannot be serialized (e.g., virtio-9p, virtiofs) should
    /// leave this as `false`.
    fn supports_save_restore(&self) -> bool {
        false
    }
}

/// Object-safe wrapper for [`VirtioDevice`].
///
/// Uses boxed futures instead of `async fn` for object safety. The blanket
/// impl converts any `T: VirtioDevice` into a `DynVirtioDevice`.
///
/// The device task, backend server, and resolver hold `Box<dyn DynVirtioDevice>`.
pub trait DynVirtioDevice: InspectMut + Send {
    /// Installs the transport's configuration-change notifier.
    fn set_config_change_notifier(&mut self, notifier: ConfigChangeNotifier);

    /// Device identity and capabilities.
    fn traits(&self) -> DeviceTraits;

    /// The queue size for the given queue index.
    fn queue_size(&self, queue_index: u16) -> u16;

    /// Read device-specific config registers.
    fn read_registers_u32(&mut self, offset: u16)
    -> Pin<Box<dyn Future<Output = u32> + Send + '_>>;

    /// Write device-specific config registers.
    fn write_registers_u32(
        &mut self,
        offset: u16,
        val: u32,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

    /// Provide the shared memory region to the device.
    fn set_shared_memory_region(
        &mut self,
        region: &Arc<dyn MappedMemoryRegion>,
    ) -> anyhow::Result<()>;

    /// Start a single queue.
    fn start_queue<'a>(
        &'a mut self,
        idx: u16,
        resources: QueueResources,
        features: &'a VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>>;

    /// Stop a single queue and return its state.
    fn stop_queue(
        &mut self,
        idx: u16,
    ) -> Pin<Box<dyn Future<Output = Option<QueueState>> + Send + '_>>;

    /// Reset device-internal state.
    fn reset(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;

    /// Whether the device supports save/restore.
    fn supports_save_restore(&self) -> bool;
}

impl<T: VirtioDevice> DynVirtioDevice for T {
    fn set_config_change_notifier(&mut self, notifier: ConfigChangeNotifier) {
        VirtioDevice::set_config_change_notifier(self, notifier);
    }

    fn traits(&self) -> DeviceTraits {
        VirtioDevice::traits(self)
    }

    fn queue_size(&self, queue_index: u16) -> u16 {
        VirtioDevice::queue_size(self, queue_index)
    }

    fn read_registers_u32(
        &mut self,
        offset: u16,
    ) -> Pin<Box<dyn Future<Output = u32> + Send + '_>> {
        Box::pin(VirtioDevice::read_registers_u32(self, offset))
    }

    fn write_registers_u32(
        &mut self,
        offset: u16,
        val: u32,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(VirtioDevice::write_registers_u32(self, offset, val))
    }

    fn set_shared_memory_region(
        &mut self,
        region: &Arc<dyn MappedMemoryRegion>,
    ) -> anyhow::Result<()> {
        VirtioDevice::set_shared_memory_region(self, region)
    }

    fn start_queue<'a>(
        &'a mut self,
        idx: u16,
        resources: QueueResources,
        features: &'a VirtioDeviceFeatures,
        initial_state: Option<QueueState>,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + Send + 'a>> {
        Box::pin(VirtioDevice::start_queue(
            self,
            idx,
            resources,
            features,
            initial_state,
        ))
    }

    fn stop_queue(
        &mut self,
        idx: u16,
    ) -> Pin<Box<dyn Future<Output = Option<QueueState>> + Send + '_>> {
        Box::pin(VirtioDevice::stop_queue(self, idx))
    }

    fn reset(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(VirtioDevice::reset(self))
    }

    fn supports_save_restore(&self) -> bool {
        VirtioDevice::supports_save_restore(self)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Wake, Waker},
    };
    use test_with_tracing::test;

    #[test]
    fn config_notification_wakes_registered_transport() {
        #[derive(Default)]
        struct CountWake(AtomicUsize);
        impl Wake for CountWake {
            fn wake(self: Arc<Self>) {
                self.0.fetch_add(1, Ordering::Relaxed);
            }
        }
        let notifier = ConfigChangeNotifier::default();
        let wakes = Arc::new(CountWake::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        notifier.register_waker(&mut cx);
        assert!(notifier.take_pending().is_none());
        notifier.notify();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 0);
        assert_eq!(notifier.generation(), 1);
        assert!(notifier.take_pending().is_none());
        notifier.request_reset();
        assert!(notifier.needs_reset());
        let pending = notifier.take_pending().unwrap();
        assert!(pending.needs_reset);
        assert!(!pending.notify);
        assert_eq!(notifier.generation(), 1);

        notifier.observe_config_read();
        notifier.mark_changed();
        assert!(notifier.take_pending().is_none());
        assert_eq!(wakes.0.load(Ordering::Relaxed), 1);
        notifier.set_driver_ok(true);
        notifier.register_waker(&mut cx);
        notifier.clone().notify();
        notifier.notify();
        assert_eq!(wakes.0.load(Ordering::Relaxed), 2);
        assert_eq!(notifier.generation(), 2);
        assert_eq!(notifier.generation(), 2);
        let pending = notifier.take_pending().unwrap();
        assert!(pending.notify);
        assert!(!pending.needs_reset);
        assert!(notifier.take_pending().is_none());
        notifier.request_reset();
        let pending = notifier.take_pending().unwrap();
        assert!(pending.notify);
        assert!(pending.needs_reset);
        assert_eq!(notifier.generation(), 2);
        notifier.clear();
        notifier.observe_config_read();
        notifier.notify();
        assert_eq!(notifier.generation(), 3);
        assert!(notifier.take_pending().is_none());
        notifier.restore(19, true);
        notifier.notify();
        assert_eq!(notifier.generation(), 20);
    }

    #[test]
    fn config_generation_coalesces_until_data_is_read() {
        let notifier = ConfigChangeNotifier::default();
        for generation in 1..=256u32 {
            notifier.observe_config_read();
            for _ in 0..256 {
                notifier.mark_changed();
                assert_eq!(notifier.generation(), generation);
            }
        }
        assert!(notifier.take_pending().is_none());
        notifier.restore(u32::MAX, false);
        notifier.mark_changed();
        assert_eq!(notifier.generation(), 0);
    }
}
