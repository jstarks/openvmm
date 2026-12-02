// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Local and remote access to the serialized dynamic RAM owner.

use mesh::MeshPayload;
use mesh::rpc::{Rpc, RpcSend};
use vm_resource::ResolveResource;
use vm_resource::kind::{RamControlHandle, RamControlHandleKind};
use vmcore::ram_control::{RamControl, RamError, RamState, ResolvedRamControl};

#[derive(MeshPayload)]
pub(super) enum RamRequest {
    Inspect(inspect::Deferred),
    Plug(Rpc<(u64, u64), Result<(), RamError>>),
    Unplug(Rpc<(u64, u64), Result<(), RamError>>),
    UnplugAll(Rpc<(), Result<(), RamError>>),
    State(Rpc<(u64, u64), Result<RamState, RamError>>),
    PluggedSize(Rpc<(), Result<u64, RamError>>),
}

/// Serializable client for a manager-owned RAM window.
#[derive(Debug, Clone, MeshPayload)]
pub struct DynamicRamClient {
    base: u64,
    size: u64,
    block_size: u64,
    send: mesh::Sender<RamRequest>,
}

impl DynamicRamClient {
    pub(super) fn new(
        base: u64,
        size: u64,
        block_size: u64,
        send: mesh::Sender<RamRequest>,
    ) -> Self {
        Self {
            base,
            size,
            block_size,
            send,
        }
    }
}

/// Resolves allocation IDs to backing-owner clients in local or remote workers.
#[derive(Debug, Clone, MeshPayload)]
pub struct DynamicRamResolver {
    clients: Vec<(String, DynamicRamClient)>,
}

impl DynamicRamResolver {
    /// Creates a resolver for independently controlled allocations.
    pub fn new(clients: Vec<(String, DynamicRamClient)>) -> Self {
        Self { clients }
    }
}

impl ResolveResource<RamControlHandleKind, RamControlHandle> for DynamicRamResolver {
    type Output = ResolvedRamControl;
    type Error = std::io::Error;

    fn resolve(&self, resource: RamControlHandle, _input: ()) -> Result<Self::Output, Self::Error> {
        self.clients
            .iter()
            .find(|(id, _)| id == &resource.id)
            .map(|(_, client)| client.clone().into())
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::NotFound,
                    format!("unknown dynamic RAM allocation {}", resource.id),
                )
            })
    }
}

impl inspect::Inspect for DynamicRamClient {
    fn inspect(&self, req: inspect::Request<'_>) {
        self.send.send(RamRequest::Inspect(req.defer()));
    }
}

#[async_trait::async_trait]
impl RamControl for DynamicRamClient {
    fn base(&self) -> u64 {
        self.base
    }
    fn size(&self) -> u64 {
        self.size
    }
    fn block_size(&self) -> u64 {
        self.block_size
    }

    async fn plug(&self, address: u64, len: u64) -> Result<(), RamError> {
        self.send
            .call(RamRequest::Plug, (address, len))
            .await
            .map_err(|error| RamError::Failed(error.to_string()))?
    }

    async fn unplug(&self, address: u64, len: u64) -> Result<(), RamError> {
        self.send
            .call(RamRequest::Unplug, (address, len))
            .await
            .map_err(|error| RamError::Failed(error.to_string()))?
    }

    async fn unplug_all(&self) -> Result<(), RamError> {
        self.send
            .call(RamRequest::UnplugAll, ())
            .await
            .map_err(|error| RamError::Failed(error.to_string()))?
    }

    async fn state(&self, address: u64, len: u64) -> Result<RamState, RamError> {
        self.send
            .call(RamRequest::State, (address, len))
            .await
            .map_err(|error| RamError::Failed(error.to_string()))?
    }

    async fn plugged_size(&self) -> Result<u64, RamError> {
        self.send
            .call(RamRequest::PluggedSize, ())
            .await
            .map_err(|error| RamError::Failed(error.to_string()))?
    }
}
