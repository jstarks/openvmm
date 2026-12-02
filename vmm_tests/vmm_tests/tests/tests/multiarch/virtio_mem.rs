// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use anyhow::Context;
use openvmm_defs::config::{
    MemoryAllocationConfig, MemoryAllocationKind, VirtioBus, VirtioMemConfig,
};
use pal_async::{DefaultDriver, timer::PolledTimer};
use petri::openvmm::OpenVmmPetriBackend;
use petri::pipette::cmd;
use petri::{MemoryConfig, PetriVm, PetriVmBuilder};
use std::time::{Duration, Instant};
use vmm_test_macros::vmm_test_with;

const MB: u64 = 1024 * 1024;
const TARGET: u64 = 128 * MB;

async fn plugged(vm: &PetriVm<OpenVmmPetriBackend>, transport: &str) -> anyhow::Result<u64> {
    inspect_unsigned(vm, &format!("{transport}/device/memory/plugged_size")).await
}

async fn inspect_unsigned(vm: &PetriVm<OpenVmmPetriBackend>, path: &str) -> anyhow::Result<u64> {
    match vm.inspect_vmm(path).await? {
        inspect::Node::Value(inspect::Value {
            kind: inspect::ValueKind::Unsigned(size),
            ..
        }) => Ok(size),
        node => anyhow::bail!("expected unsigned inspect value at {path}: {node}"),
    }
}

async fn resize(
    vm: &PetriVm<OpenVmmPetriBackend>,
    transport: &str,
    size: u64,
    driver: &DefaultDriver,
) -> anyhow::Result<()> {
    vm.inspect_update_vmm(
        &format!("{transport}/device/worker/requested_size"),
        &size.to_string(),
    )
    .await?;
    let deadline = Instant::now() + Duration::from_secs(120);
    let mut timer = PolledTimer::new(driver);
    loop {
        let actual = plugged(vm, transport).await?;
        if actual == size {
            return Ok(());
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "virtio-mem did not converge: requested {size}, plugged {actual}"
        );
        timer.sleep(Duration::from_millis(100)).await;
    }
}

fn total_memory(meminfo: &str) -> anyhow::Result<u64> {
    let line = meminfo
        .lines()
        .find(|line| line.starts_with("MemTotal:"))
        .context("guest MemTotal is missing")?;
    Ok(line
        .split_whitespace()
        .nth(1)
        .context("guest MemTotal value is missing")?
        .parse::<u64>()?
        * 1024)
}

#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn virtio_mem_grow_shrink_reset(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    run_test(config, driver, AllocationMode::Legacy).await
}

#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn virtio_mem_independent_allocations(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    run_test(config, driver, AllocationMode::Independent).await
}

#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn virtio_mem_private(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    run_test(config, driver, AllocationMode::Private).await
}

#[derive(Clone, Copy)]
enum AllocationMode {
    Legacy,
    Independent,
    Private,
}

async fn run_test(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    driver: DefaultDriver,
    mode: AllocationMode,
) -> anyhow::Result<()> {
    let (mut vm, agent) = config
        .with_memory(MemoryConfig {
            startup_bytes: 1024 * MB,
            private_memory: Some(false),
            ..Default::default()
        })
        .modify_backend(move |backend| {
            backend
                .without_save_restore()
                .with_custom_config(move |config| {
                    let allocation =
                        if matches!(mode, AllocationMode::Independent | AllocationMode::Private) {
                            let mut boot = config.numa.nodes[0].mem.take().unwrap();
                            boot.mem_size /= 2;
                            boot.private_memory = true;
                            config.memory_allocations.push(MemoryAllocationConfig {
                                id: "boot-private".into(),
                                vnode: 0,
                                kind: MemoryAllocationKind::Boot,
                                memory: boot,
                                file: None,
                            });
                            boot.private_memory = false;
                            config.memory_allocations.push(MemoryAllocationConfig {
                                id: "boot-shared".into(),
                                vnode: 0,
                                kind: MemoryAllocationKind::Boot,
                                memory: boot,
                                file: None,
                            });
                            config.memory_allocations.push(MemoryAllocationConfig {
                                id: "hot".into(),
                                vnode: 0,
                                kind: MemoryAllocationKind::Dynamic,
                                memory: openvmm_defs::config::MemoryConfig {
                                    mem_size: 1024 * MB,
                                    prefetch_memory: false,
                                    private_memory: matches!(mode, AllocationMode::Private),
                                    transparent_hugepages: false,
                                    hugepages: false,
                                    hugepage_size: None,
                                    host_numa_node: None,
                                },
                                file: None,
                            });
                            Some("hot".into())
                        } else {
                            None
                        };
                    config.virtio_mem = vec![VirtioMemConfig {
                        capacity: if allocation.is_some() { 0 } else { 1024 * MB },
                        allocation,
                        requested_size: 0,
                        bus: VirtioBus::Mmio,
                    }];
                })
        })
        .run()
        .await?;
    let shell = agent.unix_shell();
    agent
        .write_file(
            "/sys/devices/system/memory/auto_online_blocks",
            b"online_movable".as_slice(),
        )
        .await
        .context("guest kernel requires memory-hotplug support")?;
    let inspect::Node::Dir(entries) = vm.inspect_vmm("").await? else {
        anyhow::bail!("VMM inspect root is not a directory");
    };
    let transport = entries
        .into_iter()
        .find(|entry| entry.name.starts_with("virtio-mem-"))
        .context("virtio-mem MMIO transport missing from inspect")?
        .name;
    anyhow::ensure!(
        plugged(&vm, &transport).await? == 0,
        "initial target should be empty"
    );
    let baseline = total_memory(&cmd!(shell, "cat /proc/meminfo").read().await?)?;
    resize(&vm, &transport, TARGET, &driver).await?;
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut timer = PolledTimer::new(&driver);
    loop {
        if total_memory(&cmd!(shell, "cat /proc/meminfo").read().await?)? >= baseline + TARGET / 2 {
            break;
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "guest did not online hotplugged RAM"
        );
        timer.sleep(Duration::from_millis(100)).await;
    }

    // Keep movable tmpfs pages live while Linux evacuates unplugged blocks.
    cmd!(shell, "mkdir -p /mnt/virtio-mem").run().await?;
    cmd!(shell, "mount -t tmpfs -o size=128m tmpfs /mnt/virtio-mem")
        .run()
        .await?;
    cmd!(
        shell,
        "dd if=/dev/urandom of=/mnt/virtio-mem/sentinel bs=1M count=64"
    )
    .run()
    .await?;
    let expected = cmd!(shell, "sha256sum /mnt/virtio-mem/sentinel")
        .read()
        .await?;
    for size in [2 * TARGET, TARGET, 0, TARGET, 0] {
        resize(&vm, &transport, size, &driver).await?;
        let actual = cmd!(shell, "sha256sum /mnt/virtio-mem/sentinel")
            .read()
            .await?;
        anyhow::ensure!(
            actual == expected,
            "guest contents changed while resizing to {size}"
        );
    }

    // Rebind only after unplugging everything: Linux driver removal with live
    // online memory has separate unsupported teardown behavior.
    let devices = cmd!(shell, "ls -1 /sys/bus/virtio/drivers/virtio_mem")
        .read()
        .await?;
    let device = devices
        .lines()
        .find(|name| name.starts_with("virtio"))
        .context("guest virtio_mem driver is not bound")?;
    agent
        .write_file(
            "/sys/bus/virtio/drivers/virtio_mem/unbind",
            device.as_bytes(),
        )
        .await?;
    agent
        .write_file("/sys/bus/virtio/drivers/virtio_mem/bind", device.as_bytes())
        .await?;
    resize(&vm, &transport, TARGET, &driver).await?;
    let actual = cmd!(shell, "sha256sum /mnt/virtio-mem/sentinel")
        .read()
        .await?;
    anyhow::ensure!(
        actual == expected,
        "guest contents changed across driver rebind"
    );
    cmd!(shell, "umount /mnt/virtio-mem").run().await?;
    drop(shell);
    drop(agent);

    // Reset while paused so the guest cannot replug before observing the
    // memory owner's reset result. The host target is deliberately retained.
    vm.backend().pause().await?;
    vm.backend().reset().await?;
    anyhow::ensure!(
        plugged(&vm, &transport).await? == 0,
        "VM reset retained dynamic RAM"
    );
    vm.backend().resume().await?;
    let agent = vm.backend().wait_for_agent(false).await?;
    resize(&vm, &transport, TARGET, &driver).await?;
    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}
