// proton-sync/src/status.rs
use serde::{Deserialize, Serialize};

/// Why a run failed; decides whether the user is asked for credentials.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Failure {
    /// Login or keys rejected: the user has to update the credentials.
    Auth,
    /// No connection or server unavailable: the next sync may just work.
    Network,
    Internal,
}

impl From<&proton_api::ProtonError> for Failure {
    fn from(err: &proton_api::ProtonError) -> Self {
        if err.is_network() {
            Failure::Network
        } else if err.is_auth() {
            Failure::Auth
        } else {
            Failure::Internal
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default, PartialEq)]
pub struct SyncStatus {
    pub state: String, // "idle", "syncing", "error", "complete", "needs_2fa"
    pub progress: f32, // 0.0 - 1.0
    pub total_contacts: u32,
    pub synced_contacts: u32,
    pub error: Option<String>,
    /// Set with `state == "error"`.
    pub failure: Option<Failure>,
    pub last_sync: Option<String>,
}
