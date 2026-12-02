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

// xtask-fmt allow-target-arch oneoff-petri-host-arch WHP ARM64 cannot resolve deferred memory faults.
#[cfg(all(windows, target_arch = "x86_64"))]
async fn dynamic_promotions(
    vm: &PetriVm<OpenVmmPetriBackend>,
    transport: &str,
) -> anyhow::Result<u64> {
    let base = inspect_unsigned(vm, &format!("{transport}/device/memory/base")).await?;
    let capacity = inspect_unsigned(vm, &format!("{transport}/device/memory/capacity")).await?;
    let range = memory_range::MemoryRange::new(base..base + capacity);
    let path = format!("memory/mappings/{range}/soft_large_pages");
    Ok(
        inspect_unsigned(vm, &format!("{path}/host_promotions")).await?
            + inspect_unsigned(vm, &format!("{path}/guest_promotions")).await?,
    )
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

#[cfg(target_os = "linux")]
#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn virtio_mem_grow_shrink_reset(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    run_test(config, driver, AllocationMode::Legacy).await
}

#[cfg(target_os = "linux")]
#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn virtio_mem_independent_allocations(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    run_test(config, driver, AllocationMode::Independent).await
}

#[vmm_test_with(openvmm, configs(linux_direct_x64, linux_direct_aarch64))]
async fn virtio_mem_private(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    run_test(config, driver, AllocationMode::Private).await
}

#[cfg(target_os = "linux")]
#[vmm_test_with(openvmm, requires(virtio_mem_hugetlb), configs(linux_direct_x64))]
async fn virtio_mem_hugetlb(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    run_test(config, driver, AllocationMode::Hugetlb).await
}

#[cfg(target_os = "linux")]
async fn wait_for_node_memory(
    agent: &petri::pipette::PipetteClient,
    node: u32,
    minimum: u64,
    driver: &DefaultDriver,
) -> anyhow::Result<()> {
    let shell = agent.unix_shell();
    let probe = format!(
        "if [ -f /sys/devices/system/node/node{node}/meminfo ]; then printf present; else printf pending; fi"
    );
    let deadline = Instant::now() + Duration::from_secs(60);
    let mut timer = PolledTimer::new(driver);
    loop {
        if cmd!(shell, "sh -c {probe}").read().await? == "present"
            && super::numa::guest_node_mem_bytes(agent, node).await? >= minimum
        {
            return Ok(());
        }
        anyhow::ensure!(
            Instant::now() < deadline,
            "guest did not online RAM on node {node}"
        );
        timer.sleep(Duration::from_millis(100)).await;
    }
}

#[cfg(target_os = "linux")]
#[vmm_test_with(openvmm, configs(linux_direct_x64))]
async fn virtio_mem_multinode(
    config: PetriVmBuilder<OpenVmmPetriBackend>,
    _: (),
    driver: DefaultDriver,
) -> anyhow::Result<()> {
    use openvmm_defs::config::{LoadMode, NumaNode, NumaTopology, VpAssignment};
    let (mut vm, agent) = config
        .with_memory(MemoryConfig {
            startup_bytes: 1024 * MB,
            private_memory: Some(false),
            ..Default::default()
        })
        .modify_backend(|backend| {
            backend.without_save_restore().with_custom_config(|config| {
                let boot = config.numa.nodes[0].mem.take().unwrap();
                config.numa = NumaTopology {
                    nodes: vec![
                        NumaNode {
                            mem: None,
                            vps: VpAssignment::FromTopology,
                        },
                        NumaNode {
                            mem: None,
                            vps: VpAssignment::Empty,
                        },
                    ],
                    distances: vec![],
                };
                config.memory_allocations.push(MemoryAllocationConfig {
                    id: "boot".into(),
                    vnode: 0,
                    kind: MemoryAllocationKind::Boot,
                    memory: boot,
                    file: None,
                });
                for node in 0..2 {
                    let id = format!("hot{node}");
                    let mut memory = boot;
                    memory.mem_size = 512 * MB;
                    memory.private_memory = node == 1;
                    config.memory_allocations.push(MemoryAllocationConfig {
                        id: id.clone(),
                        vnode: node,
                        kind: MemoryAllocationKind::Dynamic,
                        memory,
                        file: None,
                    });
                    config.virtio_mem.push(VirtioMemConfig {
                        allocation: Some(id),
                        capacity: 0,
                        requested_size: 0,
                        bus: VirtioBus::Mmio,
                    });
                }
                if let LoadMode::Linux { cmdline, .. } = &mut config.load_mode {
                    cmdline.push_str(" memhp_default_state=online_movable");
                }
            })
        })
        .run()
        .await?;
    let inspect::Node::Dir(entries) = vm.inspect_vmm("").await? else {
        anyhow::bail!("VMM inspect root is not a directory");
    };
    let mut paths = [None, None];
    for entry in entries
        .into_iter()
        .filter(|entry| entry.name.starts_with("virtio-mem-"))
    {
        let node =
            inspect_unsigned(&vm, &format!("{}/device/proximity_domain", entry.name)).await?;
        anyhow::ensure!(
            node < 2 && paths[node as usize].is_none(),
            "unexpected virtio-mem proximity domain {node}"
        );
        paths[node as usize] = Some(entry.name);
    }
    let first = paths[0].as_ref().context("missing node 0 memory device")?;
    let second = paths[1].as_ref().context("missing node 1 memory device")?;
    anyhow::ensure!(
        plugged(&vm, first).await? == 0 && plugged(&vm, second).await? == 0,
        "dynamic windows did not start unplugged"
    );
    let baseline = super::numa::guest_node_mem_bytes(&agent, 0).await?;
    resize(&vm, first, TARGET, &driver).await?;
    wait_for_node_memory(&agent, 0, baseline + TARGET / 2, &driver).await?;
    resize(&vm, second, 2 * TARGET, &driver).await?;
    wait_for_node_memory(&agent, 1, TARGET, &driver).await?;
    let shell = agent.unix_shell();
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
    resize(&vm, second, 0, &driver).await?;
    anyhow::ensure!(
        plugged(&vm, first).await? == TARGET,
        "node 1 shrink changed node 0"
    );
    resize(&vm, second, TARGET, &driver).await?;
    wait_for_node_memory(&agent, 1, TARGET / 2, &driver).await?;
    resize(&vm, first, 0, &driver).await?;
    anyhow::ensure!(
        plugged(&vm, second).await? == TARGET,
        "node 0 shrink changed node 1"
    );
    anyhow::ensure!(
        cmd!(shell, "sha256sum /mnt/virtio-mem/sentinel")
            .read()
            .await?
            == expected,
        "guest data changed across multi-node resizing"
    );
    cmd!(shell, "umount /mnt/virtio-mem").run().await?;
    drop(shell);
    drop(agent);
    vm.backend().pause().await?;
    vm.backend().reset().await?;
    anyhow::ensure!(
        plugged(&vm, first).await? == 0 && plugged(&vm, second).await? == 0,
        "system reset retained a dynamic window"
    );
    vm.backend().resume().await?;
    let agent = vm.backend().wait_for_agent(false).await?;
    resize(&vm, second, TARGET, &driver).await?;
    wait_for_node_memory(&agent, 1, TARGET / 2, &driver).await?;
    anyhow::ensure!(
        plugged(&vm, first).await? == 0,
        "system reset changed node 0 target"
    );
    agent.power_off().await?;
    vm.wait_for_clean_teardown().await?;
    Ok(())
}

#[derive(Clone, Copy)]
#[cfg_attr(
    windows,
    expect(dead_code, reason = "only private backing is supported on Windows")
)]
enum AllocationMode {
    Legacy,
    Independent,
    Private,
    Hugetlb,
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
                    let allocation = if matches!(
                        mode,
                        AllocationMode::Independent
                            | AllocationMode::Private
                            | AllocationMode::Hugetlb
                    ) {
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
                                mem_size: if matches!(mode, AllocationMode::Hugetlb) {
                                    2 * 1024 * MB
                                } else {
                                    1024 * MB
                                },
                                prefetch_memory: false,
                                private_memory: matches!(mode, AllocationMode::Private),
                                transparent_hugepages: matches!(mode, AllocationMode::Private),
                                hugepages: matches!(mode, AllocationMode::Hugetlb),
                                hugepage_size: matches!(mode, AllocationMode::Hugetlb)
                                    .then_some(2 * MB),
                                host_numa_node: matches!(mode, AllocationMode::Hugetlb)
                                    .then_some(0),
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
    // xtask-fmt allow-target-arch oneoff-petri-host-arch WHP ARM64 cannot resolve deferred memory faults.
    #[cfg(all(windows, target_arch = "x86_64"))]
    anyhow::ensure!(
        dynamic_promotions(&vm, &transport).await? > 0,
        "plugged RAM did not enter the soft-large-page path"
    );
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
