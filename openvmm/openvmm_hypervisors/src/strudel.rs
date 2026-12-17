// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Explicit-only Strudel software backend.
#![cfg(all(
    any(target_os = "linux", windows),
    guest_arch = "x86_64",
    feature = "strudel"
))]

use anyhow::Context as _;
use hypervisor_resources::HypervisorKind;
use hypervisor_resources::HypervisorProbe;
use hypervisor_resources::StrudelHandle;
use vm_resource::IntoResource;
use vm_resource::Resource;

/// User-selected software execution, never a fallback for missing hardware.
pub struct StrudelProbe;

impl HypervisorProbe for StrudelProbe {
    fn name(&self) -> &str {
        "strudel"
    }

    fn try_new_resource(&self) -> anyhow::Result<Option<Resource<HypervisorKind>>> {
        Ok(None)
    }

    fn new_resource(&self, params: &[(&str, &str)]) -> anyhow::Result<Resource<HypervisorKind>> {
        Ok(parse_params(params)?.into_resource())
    }
}

fn parse_params(params: &[(&str, &str)]) -> anyhow::Result<StrudelHandle> {
    let mut handle = StrudelHandle {
        sev_probe: false,
        snp_bootstrap: false,
        code_cache_mib: None,
    };
    let mut profile = None;
    for &(key, value) in params {
        match (key, value) {
            ("code_cache_mib", value) => {
                anyhow::ensure!(handle.code_cache_mib.is_none(), "duplicate {key} parameter");
                let mib = value
                    .parse::<std::num::NonZeroU32>()
                    .context("code_cache_mib must be a positive 32-bit MiB count")?;
                handle.code_cache_mib = Some(mib.get());
            }
            ("sev_probe" | "snp_bootstrap", "true") => {
                anyhow::ensure!(
                    profile.replace(key).is_none(),
                    "duplicate or conflicting Strudel profile parameters"
                );
                handle.sev_probe = true;
                handle.snp_bootstrap = key == "snp_bootstrap";
            }
            _ => anyhow::bail!("unsupported strudel parameter: {key}={value}"),
        }
    }
    Ok(handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cache_budget_composes_with_profiles_in_either_order() {
        let default = parse_params(&[]).unwrap();
        assert_eq!(default.code_cache_mib, None);
        for profile in ["sev_probe", "snp_bootstrap"] {
            for params in [
                [(profile, "true"), ("code_cache_mib", "512")],
                [("code_cache_mib", "512"), (profile, "true")],
            ] {
                let handle = parse_params(&params).unwrap();
                assert_eq!(handle.code_cache_mib, Some(512));
                assert!(handle.sev_probe);
                assert_eq!(handle.snp_bootstrap, profile == "snp_bootstrap");
            }
        }
    }

    #[test]
    fn invalid_and_duplicate_cache_parameters_are_rejected() {
        for value in ["0", "-1", "1.5", "2G", "4294967296"] {
            assert!(parse_params(&[("code_cache_mib", value)]).is_err());
        }
        assert!(parse_params(&[("code_cache_mib", "1"), ("code_cache_mib", "2")]).is_err());
        assert!(parse_params(&[("unknown", "512")]).is_err());
        assert!(parse_params(&[("sev_probe", "true"), ("snp_bootstrap", "true")]).is_err());
    }
}
