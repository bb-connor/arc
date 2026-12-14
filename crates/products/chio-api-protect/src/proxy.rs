//! Reverse proxy server that evaluates requests and forwards to upstream.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::{Path, Query, State};
use axum::http::{header::AUTHORIZATION, Request, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get, post};
use axum::Json;
use axum::Router;
use chio_http_serve::{CappedPeerAddr, MaxConnListener};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tracing::{info, warn};

use chio_core_types::capability::{
    scope::{ChioScope, Operation, PromptGrant, ResourceGrant, ToolGrant},
    token::{CapabilityToken, CapabilityTokenBody},
};
use chio_core_types::crypto::PublicKey;
use chio_core_types::receipt::{
    body::ChioReceipt, body::ChioReceiptBody, decision::Decision, decision::ToolCallAction,
    kinds::BoundaryClass, kinds::ObservationOutcome, kinds::ReceiptKind, kinds::RedactionMode,
    kinds::ToolOrigin, kinds::TrustLevel,
};
use chio_http_core::{
    client_builder_with_contract, handle_batch_respond, handle_create_threshold_proposal,
    handle_deliver_threshold_approval, handle_get_approval, handle_get_threshold_proposal,
    handle_list_pending, handle_respond, handle_submit_threshold_approval,
    http_status_metadata_decision, http_status_metadata_final, send_with_contract, ApprovalAdmin,
    ApprovalHandlerError, BatchRespondRequest, CallerIdentity, ChioHttpRequest,
    CreateThresholdProposalRequest, EvaluateResponse, HealthResponse, HttpEgressContract,
    HttpMethod, HttpReceipt, HttpReceiptBody, PendingQuery, ReceiptRefusal, ReceiptVerification,
    RefusalReason, RespondRequest, SidecarStatus, SubmitThresholdApprovalRequest, Verdict,
};
use chio_kernel::{
    ApprovalOutcome, ApprovalRequest, ApprovalStore, InMemoryApprovalStore,
    InMemoryThresholdApprovalCollectorStore, ThresholdApprovalCollector,
    ThresholdApprovalCollectorStore, ThresholdApprovalContextResolver,
};
use chio_openapi::{ChioExtensions, DefaultPolicy};
use chio_store_sqlite::SqliteApprovalStore;

use crate::error::ProtectError;
use crate::evaluator::{
    DurableAdmissionStores, OriginalAdmissionCustody, RequestEvaluator, RouteEntry,
};
use crate::spec_discovery::default_upstream_egress_contract;

#[path = "proxy/approval_authority.rs"]
mod approval_authority;
pub use approval_authority::ProtectApprovalConfig;

#[path = "proxy/approval.rs"]
mod approval;
#[path = "proxy/attenuation.rs"]
mod attenuation;
#[path = "proxy/clock.rs"]
mod clock;
#[path = "proxy/config.rs"]
mod config;
#[path = "proxy/control.rs"]
mod control;
#[path = "proxy/decision.rs"]
mod decision;
#[path = "proxy/evidence.rs"]
mod evidence;
mod retention;
use evidence::{ProtectSigners, SqliteReceiptStore};
pub use retention::ProtectRetentionConfig;

#[path = "proxy/errors.rs"]
mod errors;
#[path = "proxy/http.rs"]
mod http;
#[path = "proxy/input.rs"]
mod input;
#[path = "proxy/mediated.rs"]
pub(crate) mod mediated;
#[path = "proxy/receipts.rs"]
mod receipts;
#[path = "proxy/request_ids.rs"]
mod request_ids;
#[path = "proxy/router.rs"]
mod router;
#[path = "proxy/scope_subset.rs"]
mod scope_subset;
#[path = "proxy/sidecar.rs"]
mod sidecar;
#[path = "proxy/spec_authority.rs"]
mod spec_authority;
#[path = "proxy/state.rs"]
mod state;
#[path = "proxy/stop_routes.rs"]
mod stop_routes;
use request_ids::*;

pub(crate) use self::approval::*;
pub(crate) use self::attenuation::*;
pub(crate) use self::control::*;
pub(crate) use self::decision::*;
pub(crate) use self::errors::*;
pub(crate) use self::http::*;
pub(crate) use self::mediated::{
    build_budget_store, build_mediation_kernel, load_revocation_db_ids, MediationBudget,
};
pub(crate) use self::receipts::*;
pub(crate) use self::router::*;
pub(crate) use self::scope_subset::*;
pub(crate) use self::sidecar::*;
pub(crate) use self::state::*;
pub(crate) use self::stop_routes::*;

pub use self::config::{ProtectConfig, ProtectRoleCustody, DEFAULT_UPSTREAM_REQUEST_TIMEOUT};
pub use self::state::{ProtectProxy, ProtectThresholdApprovals};

#[cfg(test)]
#[path = "proxy/test_custody.rs"]
pub(crate) mod test_custody;

#[cfg(test)]
#[path = "proxy/nonce_tests.rs"]
mod nonce_tests;

#[cfg(test)]
#[path = "proxy/tests.rs"]
mod tests;
