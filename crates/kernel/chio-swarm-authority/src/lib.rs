#![cfg_attr(
    not(test),
    deny(
        clippy::indexing_slicing,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::unreachable,
        clippy::dbg_macro,
        clippy::print_stdout,
        clippy::print_stderr,
        clippy::as_conversions,
    )
)]
#![forbid(unsafe_code)]
mod error;
mod evolution;
pub mod finding_pool;
mod types;
mod verifier;

pub use error::SwarmAuthorityError;
pub use evolution::verify_swarm_authority_extension;
pub use types::{
    SwarmAuthorityBundle, SwarmAuthorityVerifierReport, SwarmBudgetAllocation,
    SwarmBudgetAllocationState, SwarmBudgetFanInReleaseRequest, SwarmBudgetFanoutAllocationRequest,
    SwarmBudgetFanoutReservationRequest, SwarmBudgetPool, SwarmContinuationMode,
    SwarmContinuationToken, SwarmContinuationTokenMintRequest, SwarmDelegationWitnessChain,
    SwarmDelegationWitnessHop, SwarmGraphEdge, SwarmGraphJoin, SwarmGraphNode,
    SwarmJoinParentReceipt, SwarmJoinReceipt, SwarmJoinReceiptMintRequest, SwarmRevocationEpoch,
    SwarmRoutePlanReceipt, SwarmTaskGraph, SwarmTerminalBudgetRollup, SwarmTerminalGraphReceipt,
    CHIO_SWARM_AUTHORITY_VERIFIER_REPORT_SCHEMA, CHIO_SWARM_BUDGET_POOL_SCHEMA,
    CHIO_SWARM_CONTINUATION_TOKEN_SCHEMA, CHIO_SWARM_DELEGATION_WITNESS_CHAIN_SCHEMA,
    CHIO_SWARM_JOIN_RECEIPT_SCHEMA, CHIO_SWARM_REVOCATION_EPOCH_SCHEMA,
    CHIO_SWARM_ROUTE_PLAN_RECEIPT_SCHEMA, CHIO_SWARM_TASK_GRAPH_SCHEMA,
    CHIO_SWARM_TERMINAL_GRAPH_RECEIPT_SCHEMA, CLAIM_SWARM_ATTENUATION_WITNESS_CHAIN_BOUND,
    CLAIM_SWARM_BUDGET_POOL_BOUND, CLAIM_SWARM_CONTINUATION_FRESH, CLAIM_SWARM_JOIN_RECEIPT_BOUND,
    CLAIM_SWARM_REVOCATION_EPOCH_BOUND, CLAIM_SWARM_ROUTE_PLAN_BOUND, CLAIM_SWARM_TASK_GRAPH_BOUND,
    CLAIM_SWARM_TERMINAL_GRAPH_RECEIPT_BOUND, MAX_SWARM_GRAPH_EDGES, MAX_SWARM_GRAPH_JOINS,
    MAX_SWARM_GRAPH_TASKS,
};
pub use verifier::{
    mint_swarm_continuation_token, mint_swarm_join_receipt, release_swarm_budget_fanin,
    reserve_swarm_budget_fanout, sign_swarm_continuation_token, sign_swarm_delegation_witness_hop,
    sign_swarm_join_receipt, sign_swarm_revocation_epoch, sign_swarm_route_plan_receipt,
    sign_swarm_task_graph, sign_swarm_terminal_graph_receipt, swarm_task_graph_ref,
    swarm_witness_chain_ref, validate_swarm_budget_pool_accounting, verify_swarm_authority_bundle,
    verify_swarm_authority_for_admission,
};
