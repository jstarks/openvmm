// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Strudel native-JIT backend resolver.
#![cfg(all(
    any(target_os = "linux", windows),
    guest_arch = "x86_64",
    feature = "strudel"
))]

use hypervisor_resources::HypervisorKind;
use hypervisor_resources::StrudelHandle;
use openvmm_core::hypervisor_backend::ResolvedHypervisorBackend;

/// Constructs the strict native-JIT software partition backend.
pub struct StrudelResolver;

impl vm_resource::ResolveResource<HypervisorKind, StrudelHandle> for StrudelResolver {
    type Output = ResolvedHypervisorBackend;
    type Error = std::convert::Infallible;

    fn resolve(&self, handle: StrudelHandle, _: ()) -> Result<Self::Output, Self::Error> {
        Ok(ResolvedHypervisorBackend::new(
            virt_emu::backend::NativeHypervisor {
                sev_probe: handle.sev_probe,
                snp_bootstrap: handle.snp_bootstrap,
                code_cache_mib: handle.code_cache_mib,
            },
        ))
    }
}

vm_resource::declare_static_resolver!(StrudelResolver, (HypervisorKind, StrudelHandle),);
