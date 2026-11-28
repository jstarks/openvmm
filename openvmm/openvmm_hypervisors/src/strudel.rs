// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Explicit-only Strudel software backend.
#![cfg(all(
    any(target_os = "linux", windows),
    guest_arch = "x86_64",
    feature = "strudel"
))]

use hypervisor_resources::{HypervisorKind, HypervisorProbe, StrudelHandle};
use vm_resource::{IntoResource, Resource};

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
        let sev_probe = match params {
            [] => false,
            [("sev_probe", "true")] => true,
            _ => anyhow::bail!("unsupported strudel parameters: {params:?}"),
        };
        Ok(StrudelHandle { sev_probe }.into_resource())
    }
}
