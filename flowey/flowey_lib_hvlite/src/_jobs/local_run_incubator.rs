// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Prepare a standalone Incubator using reusable build/acquisition nodes.

use crate::common::CommonArch;
use crate::common::CommonProfile;
use crate::common::CommonTriple;
use flowey::node::prelude::*;
use sha2::Digest as _;

flowey_request! {
    pub struct Params {
        pub target: CommonTriple,
        pub profile: CommonProfile,
        pub source_profile: String,
        pub working_dir: PathBuf,
        pub kernel: Option<PathBuf>,
        pub initrd: Option<PathBuf>,
        pub firmware: Option<PathBuf>,
        pub boot_artifacts: Option<PathBuf>,
        pub share: PathBuf,
        pub dir: PathBuf,
        pub kernel_cmdline: Option<String>,
        pub hypervisor_cmdline: Option<String>,
        pub prepare_only: bool,
        pub incubator_args: Vec<String>,
        pub done: WriteVar<SideEffect>,
    }
}

new_simple_flow_node!(struct Node);

impl SimpleFlowNode for Node {
    type Request = Params;

    fn imports(ctx: &mut ImportCtx<'_>) {
        ctx.import::<crate::build_openvmm::Node>();
        ctx.import::<crate::build_incubator::Node>();
        ctx.import::<crate::build_pipette::Node>();
        ctx.import::<crate::build_mshv_host_boot::Node>();
        ctx.import::<crate::resolve_mshv_boot_artifacts::Node>();
        ctx.import::<crate::resolve_openvmm_test_initrd::Node>();
        ctx.import::<crate::resolve_openvmm_test_linux_kernel::Node>();
        ctx.import::<crate::download_uefi_mu_msvm::Node>();
    }

    fn process_request(request: Self::Request, ctx: &mut NodeCtx<'_>) -> anyhow::Result<()> {
        let Params {
            target,
            profile,
            source_profile,
            working_dir,
            kernel,
            initrd,
            firmware,
            boot_artifacts,
            share,
            dir,
            kernel_cmdline,
            hypervisor_cmdline,
            prepare_only,
            incubator_args,
            done,
        } = request;
        let source = parse_source_profile(&source_profile)?;
        let mshv = source["boot"]["type"].as_str() == Some("mshv");
        let strudel = source["incubator"]
            .get("hypervisor")
            .and_then(|v| v.as_str())
            == Some("strudel");
        anyhow::ensure!(
            !strudel || !mshv || firmware.is_some(),
            "Strudel mshv boot requires --firmware with loader-supplied timer support"
        );
        let arch = match source["incubator"]["arch"].as_str() {
            Some("aarch64") => CommonArch::Aarch64,
            Some("x86-64") => CommonArch::X86_64,
            _ => unreachable!("source profile architecture was validated"),
        };
        let windows = matches!(
            target.as_triple().operating_system,
            target_lexicon::OperatingSystem::Windows
        );
        ctx.config(crate::resolve_mshv_boot_artifacts::Config {
            local_path: boot_artifacts.map(|path| ConfigVar(ReadVar::from_static(path))),
        });
        let openvmm = ctx.reqv(|openvmm| crate::build_openvmm::Request {
            params: crate::build_openvmm::OpenvmmBuildParams {
                target: target.clone(),
                profile,
                features: if strudel {
                    [crate::build_openvmm::OpenvmmFeature::Strudel].into()
                } else {
                    Default::default()
                },
            },
            openvmm,
        });
        let incubator = ctx.reqv(|incubator| crate::build_incubator::Request {
            target,
            guest_arch: Some(arch),
            profile: if profile.to_release() {
                crate::run_cargo_build::BuildProfile::Release
            } else {
                crate::run_cargo_build::BuildProfile::Light
            },
            incubator,
        });
        let pipette = ctx.reqv(|pipette| crate::build_pipette::Request {
            target: match arch {
                CommonArch::X86_64 => CommonTriple::X86_64_LINUX_MUSL,
                CommonArch::Aarch64 => CommonTriple::AARCH64_LINUX_MUSL,
            },
            profile,
            pipette,
        });
        let host_boot = mshv.then(|| {
            ctx.reqv(|host_boot| crate::build_mshv_host_boot::Request { profile, host_boot })
        });
        let artifacts = mshv.then(|| {
            ctx.reqv(|artifacts| crate::resolve_mshv_boot_artifacts::Request { arch, artifacts })
        });
        let kernel = kernel.map(ReadVar::from_static).unwrap_or_else(|| {
            ctx.reqv(|kernel| {
                crate::resolve_openvmm_test_linux_kernel::Request::Get(
                    match (arch, mshv) {
                        (CommonArch::X86_64, true) => {
                            crate::resolve_openvmm_test_linux_kernel::OpenvmmTestKernelFile::BzImage
                        }
                        _ => {
                            crate::resolve_openvmm_test_linux_kernel::OpenvmmTestKernelFile::Kernel
                        }
                    },
                    arch,
                    if mshv {
                        crate::resolve_openvmm_test_linux_kernel::LinuxTestKernelVersion::MshvTest
                    } else {
                        crate::resolve_openvmm_test_linux_kernel::DEFAULT_LINUX_TEST_KERNEL_VERSION
                    },
                    kernel,
                )
            })
        });
        let initrd = initrd.map(ReadVar::from_static).unwrap_or_else(|| {
            ctx.reqv(|initrd| crate::resolve_openvmm_test_initrd::Request::Get(arch, initrd))
        });
        let firmware = if !mshv {
            None
        } else {
            Some(match firmware {
                Some(path) => ReadVar::from_static(path),
                None => ctx.reqv(|msvm_fd| crate::download_uefi_mu_msvm::Request::GetMsvmFd {
                    arch,
                    flavor: None,
                    msvm_fd,
                }),
            })
        };

        ctx.emit_rust_step("prepare standalone Incubator profile and command", |ctx| {
            let openvmm = openvmm.claim(ctx);
            let incubator = incubator.claim(ctx);
            let pipette = pipette.claim(ctx);
            let host_boot = host_boot.claim(ctx);
            let artifacts = artifacts.claim(ctx);
            let kernel = kernel.claim(ctx);
            let initrd = initrd.claim(ctx);
            let firmware = firmware.claim(ctx);
            done.claim(ctx);
            move |rt| {
                let runner = rt.read(incubator).executable();
                let launcher = match rt.read(openvmm) {
                    crate::build_openvmm::OpenvmmOutput::LinuxBin { bin, .. } => bin,
                    crate::build_openvmm::OpenvmmOutput::WindowsBin { exe, .. } => exe,
                };
                let crate::build_pipette::PipetteOutput::LinuxBin { bin: pipette, .. } =
                    rt.read(pipette)
                else {
                    unreachable!()
                };
                let host_boot = rt.read(host_boot).map(|output| output.efi);
                let artifacts = rt.read(artifacts).map(|output| output.directory);
                let kernel = rt.read(kernel);
                let firmware = rt.read(firmware);
                let initrd = rt.read(initrd);
                fs_err::create_dir_all(&dir)?;
                let launcher_name = if windows { "launcher.exe" } else { "launcher" };
                let runner_name = if windows {
                    "incubator.exe"
                } else {
                    "incubator"
                };
                let mut files = vec![
                    (launcher_name, launcher.as_path()),
                    (runner_name, runner.as_path()),
                    ("pipette", pipette.as_path()),
                ];
                if let Some(host_boot) = &host_boot {
                    files.push(("mshv_host_boot.efi", host_boot.as_path()));
                }
                let runtime = stage_runtime(&dir.join("runtime"), &files)?;
                let launcher = runtime.join(launcher_name);
                let runner = runtime.join(runner_name);
                let host_boot = host_boot.map(|_| runtime.join("mshv_host_boot.efi"));
                let pipette_path = runtime.join("pipette");
                let relative_pipette = pipette_path.strip_prefix(&share)?;
                let guest_pipette = format!("/share/{}", path_str(relative_pipette)?);
                let windows_via_wsl = windows && flowey_lib_common::_util::running_in_wsl(rt);
                let convert_path = |path: &Path| {
                    if windows_via_wsl {
                        flowey_lib_common::_util::wslpath::linux_to_win(rt, path)
                    } else {
                        Ok(path.to_path_buf())
                    }
                };
                let launcher = convert_path(&launcher)?;
                let config = if mshv {
                    resolve_profile(
                        &source_profile,
                        &launcher,
                        &convert_path(&host_boot.context("missing host boot application")?)?,
                        &convert_path(&firmware.context("missing mshv firmware")?)?,
                        &convert_path(&artifacts.context("missing mshv payloads")?)?,
                        kernel_cmdline.as_deref(),
                        hypervisor_cmdline.as_deref(),
                    )?
                } else {
                    let mut config = parse_source_profile(&source_profile)?;
                    config["incubator"]["binary"] = toml_edit::value(path_str(&launcher)?);
                    config.to_string()
                };
                let profile_path = dir.join("profile.toml");
                let profile_file = tempfile::NamedTempFile::new_in(&dir)?;
                fs_err::write(profile_file.path(), config)?;
                profile_file.persist(&profile_path)?;
                let args = vec![
                    "--profile".into(),
                    path_str(&convert_path(&profile_path)?)?.into(),
                    "--kernel".into(),
                    path_str(&convert_path(&kernel)?)?.into(),
                    "--initrd".into(),
                    path_str(&convert_path(&initrd)?)?.into(),
                    "--share".into(),
                    path_str(&convert_path(&share)?)?.into(),
                    "--guest-pipette".into(),
                    guest_pipette,
                    "--output-dir".into(),
                    path_str(&convert_path(&dir.join("results"))?)?.into(),
                ];
                log::info!("Prepared profile: {}", profile_path.display());
                if prepare_only {
                    let default_command: &[&str] = if windows {
                        &["--no-pty", "--", "/bin/true"]
                    } else {
                        &["--", "/bin/sh"]
                    };
                    let command = std::iter::once(path_str(&runner)?)
                        .chain(args.iter().map(String::as_str))
                        .chain(default_command.iter().copied())
                        .map(shell_word)
                        .collect::<Vec<_>>()
                        .join(" ");
                    log::info!("Run directly: {command}");
                } else {
                    rt.sh.change_dir(&working_dir);
                    flowey::shell_cmd!(rt, "{runner}")
                        .args(args)
                        .args(incubator_args)
                        .run_interactive()?;
                }
                Ok(())
            }
        });
        Ok(())
    }
}

/// Validate the provisioning recipe selected by an Incubator profile.
pub fn parse_source_profile(contents: &str) -> anyhow::Result<toml_edit::DocumentMut> {
    let config: toml_edit::DocumentMut = contents.parse()?;
    let incubator = config.get("incubator").context("missing [incubator]")?;
    let boot = config.get("boot").context("missing [boot]")?;
    anyhow::ensure!(
        matches!(
            (
                incubator.get("type").and_then(|v| v.as_str()),
                incubator.get("arch").and_then(|v| v.as_str())
            ),
            (Some("openvmm"), Some("x86-64" | "aarch64"))
        ),
        "Incubator provisioning supports OpenVMM profiles"
    );
    anyhow::ensure!(
        match boot.get("type").and_then(|v| v.as_str()) {
            Some("linux-direct") =>
                incubator.get("type").and_then(|v| v.as_str()) == Some("openvmm"),
            Some("mshv") => incubator.get("arch").and_then(|v| v.as_str()) == Some("x86-64"),
            _ => false,
        },
        "Incubator provisioning supports OpenVMM Linux-direct or x64 mshv"
    );
    if incubator.get("arch").and_then(|v| v.as_str()) == Some("aarch64") {
        anyhow::ensure!(
            incubator.get("nested-virt").and_then(|v| v.as_bool()) != Some(true),
            "OpenVMM ARM64 Incubator does not support nested virtualization"
        );
    }
    let hypervisor = incubator
        .get("hypervisor")
        .map(|value| {
            value
                .as_str()
                .context("Incubator hypervisor must be a string")
        })
        .transpose()?;
    match hypervisor {
        None | Some("native") => {}
        Some("strudel") => anyhow::ensure!(
            incubator.get("arch").and_then(|v| v.as_str()) == Some("x86-64")
                && incubator.get("processors").and_then(|v| v.as_integer()) == Some(1),
            "Strudel Incubator currently supports one x86-64 VP"
        ),
        _ => anyhow::bail!("unsupported Incubator hypervisor"),
    }
    Ok(config)
}

fn resolve_profile(
    source: &str,
    openvmm: &Path,
    host_boot: &Path,
    firmware: &Path,
    artifacts: &Path,
    kernel_cmdline: Option<&str>,
    hypervisor_cmdline: Option<&str>,
) -> anyhow::Result<String> {
    let mut config = parse_source_profile(source)?;
    config["incubator"]["binary"] = toml_edit::value(path_str(openvmm)?);
    config["boot"]["host-boot"] = toml_edit::value(path_str(host_boot)?);
    config["boot"]["firmware"] = toml_edit::value(path_str(firmware)?);
    config["boot"]["boot-artifacts"] = toml_edit::value(path_str(artifacts)?);
    if let Some(value) = kernel_cmdline {
        config["boot"]["kernel-cmdline"] = toml_edit::value(value);
    }
    if let Some(value) = hypervisor_cmdline {
        config["boot"]["hypervisor-cmdline"] = toml_edit::value(value);
    }
    Ok(config.to_string())
}

fn path_str(path: &Path) -> anyhow::Result<&str> {
    path.to_str()
        .with_context(|| format!("path is not valid UTF-8: {}", path.display()))
}

fn shell_word(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

// Build outputs live in Flowey's replaceable work directory. Keep an immutable
// pair for direct runs, without copying unchanged binaries on each kernel edit.
fn stage_runtime(root: &Path, files: &[(&str, &Path)]) -> anyhow::Result<PathBuf> {
    let mut hash = sha2::Sha256::new();
    let mut hashes = Vec::new();
    for (name, source) in files {
        let digest = sha2::Sha256::digest(fs_err::read(source)?);
        hash.update(name.as_bytes());
        hash.update([0]);
        hash.update(digest);
        hashes.push((*name, digest));
    }
    let key = hash
        .finalize()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    fs_err::create_dir_all(root)?;
    let output = root.join(key);
    if !output.exists() {
        let scratch = tempfile::Builder::new()
            .prefix(".prepare-")
            .tempdir_in(root)?;
        for (name, source) in files {
            fs_err::copy(source, scratch.path().join(name))?;
        }
        match fs_err::rename(scratch.path(), &output) {
            Ok(()) => {}
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::AlreadyExists | std::io::ErrorKind::DirectoryNotEmpty
                ) =>
            {
                log::debug!("another writer staged runtime {}", output.display());
            }
            Err(error) => return Err(error.into()),
        }
    }
    for (name, digest) in hashes {
        let path = output.join(name);
        anyhow::ensure!(
            fs_err::symlink_metadata(&path)?.file_type().is_file()
                && sha2::Sha256::digest(fs_err::read(&path)?) == digest,
            "staged Incubator runtime was modified: {}",
            path.display()
        );
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use test_with_tracing::test;

    const SOURCE_PROFILE: &str =
        include_str!("../../../../petri/incubator/profiles/x86_64-mshv.toml");
    const ARM64_DIRECT_PROFILE: &str =
        include_str!("../../../../petri/incubator/profiles/aarch64-openvmm.toml");
    const STRUDEL_PROFILE: &str =
        include_str!("../../../../petri/incubator/profiles/x86_64-strudel-mshv.toml");

    #[test]
    fn strudel_selection_survives_windows_artifact_resolution() -> anyhow::Result<()> {
        let output = resolve_profile(
            STRUDEL_PROFILE,
            Path::new("C:\\runtime\\launcher.exe"),
            Path::new("C:\\runtime\\mshv_host_boot.efi"),
            Path::new("C:\\firmware\\MSVM.fd"),
            Path::new("C:\\payloads"),
            None,
            None,
        )?;
        let config = parse_source_profile(&output)?;
        assert_eq!(config["incubator"]["hypervisor"].as_str(), Some("strudel"));
        assert_eq!(config["incubator"]["arch"].as_str(), Some("x86-64"));
        assert_eq!(config["incubator"]["processors"].as_integer(), Some(1));
        assert_eq!(
            config["boot"]["firmware"].as_str(),
            Some("C:\\firmware\\MSVM.fd")
        );
        for invalid in [
            STRUDEL_PROFILE.replace("processors = 1", "processors = 2"),
            STRUDEL_PROFILE.replace("hypervisor = \"strudel\"", "hypervisor = 1"),
            STRUDEL_PROFILE.replace("hypervisor = \"strudel\"", "hypervisor = \"unknown\""),
        ] {
            assert!(parse_source_profile(&invalid).is_err());
        }
        Ok(())
    }

    #[test]
    fn arm64_linux_direct_needs_no_mshv_artifacts_or_nested_virtualization() -> anyhow::Result<()> {
        let config = parse_source_profile(ARM64_DIRECT_PROFILE)?;
        assert_eq!(config["boot"]["type"].as_str(), Some("linux-direct"));
        assert!(config["boot"].get("boot-artifacts").is_none());
        assert!(
            parse_source_profile(
                &ARM64_DIRECT_PROFILE.replace("nested-virt = false", "nested-virt = true")
            )
            .is_err()
        );
        assert!(
            parse_source_profile(&ARM64_DIRECT_PROFILE.replace("linux-direct", "mshv")).is_err()
        );
        Ok(())
    }

    #[test]
    fn unsupported_profiles_are_rejected_before_provisioning() {
        for source in [
            SOURCE_PROFILE.replace("type = \"openvmm\"", "type = \"qemu-tcg\""),
            SOURCE_PROFILE.replace("arch = \"x86-64\"", "arch = \"aarch64\""),
            SOURCE_PROFILE.replace("type = \"mshv\"", "type = \"unknown\""),
            "[incubator]\ntype = 'openvmm'\narch = 'x86-64'\n".into(),
        ] {
            assert!(parse_source_profile(&source).is_err());
        }
    }

    #[test]
    fn source_settings_survive_path_resolution_and_explicit_overrides() -> anyhow::Result<()> {
        let source = SOURCE_PROFILE
            .replace("memory = \"8G\"", "memory = \"12G\"")
            .replace("processors = 2", "processors = 4");
        let paths = [
            Path::new("/resolved/openvmm"),
            Path::new("/resolved/host-boot"),
            Path::new("/resolved/firmware"),
            Path::new("/resolved/artifacts"),
        ];
        let resolved =
            resolve_profile(&source, paths[0], paths[1], paths[2], paths[3], None, None)?;
        let config = parse_source_profile(&resolved)?;
        assert_eq!(config["incubator"]["memory"].as_str(), Some("12G"));
        assert_eq!(config["incubator"]["processors"].as_integer(), Some(4));
        assert_eq!(
            config["incubator"]["binary"].as_str(),
            Some("/resolved/openvmm")
        );
        assert_eq!(
            config["boot"]["host-boot"].as_str(),
            Some("/resolved/host-boot")
        );
        assert_eq!(
            config["boot"]["firmware"].as_str(),
            Some("/resolved/firmware")
        );
        assert_eq!(
            config["boot"]["boot-artifacts"].as_str(),
            Some("/resolved/artifacts")
        );
        let original = parse_source_profile(&source)?;
        assert_eq!(
            config["boot"]["kernel-cmdline"].as_str(),
            original["boot"]["kernel-cmdline"].as_str()
        );
        assert_eq!(
            config["boot"]["hypervisor-cmdline"].as_str(),
            original["boot"]["hypervisor-cmdline"].as_str()
        );
        let overridden = resolve_profile(
            &source,
            paths[0],
            paths[1],
            paths[2],
            paths[3],
            Some("debug"),
            Some("MSHV_ENABLE=TRUE"),
        )?;
        let config = parse_source_profile(&overridden)?;
        assert_eq!(config["boot"]["kernel-cmdline"].as_str(), Some("debug"));
        assert_eq!(
            config["boot"]["hypervisor-cmdline"].as_str(),
            Some("MSHV_ENABLE=TRUE")
        );
        Ok(())
    }

    #[test]
    fn retains_coherent_runtime_snapshots_across_builds() -> anyhow::Result<()> {
        let scratch = tempfile::tempdir()?;
        let source = scratch.path().join("ephemeral-build");
        let cache = scratch.path().join("runtime");
        fs_err::write(&source, b"old build")?;
        let old = stage_runtime(&cache, &[("incubator", &source)])?;
        assert_eq!(stage_runtime(&cache, &[("incubator", &source)])?, old);
        fs_err::write(&source, b"new build")?;
        let new = stage_runtime(&cache, &[("incubator", &source)])?;
        assert_ne!(new, old);
        fs_err::remove_file(&source)?;
        assert_eq!(fs_err::read(old.join("incubator"))?, b"old build");
        assert_eq!(fs_err::read(new.join("incubator"))?, b"new build");
        fs_err::write(&source, b"new build")?;
        fs_err::write(new.join("incubator"), b"corrupt")?;
        assert!(stage_runtime(&cache, &[("incubator", &source)]).is_err());
        Ok(())
    }
}
