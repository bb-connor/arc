#[cfg(feature = "std")]
use super::{
    DecoyArtifactLookup, DecoyScan, PortResult, SealedDecoyCasRequest, SealedDecoyPage,
    SealedDecoyRecord, SealedMarkerLookup,
};

#[cfg(feature = "std")]
pub trait SealedDecoyRegistryStore: Send + Sync {
    fn load_by_id(&self, id: &DecoyArtifactLookup) -> PortResult<Option<SealedDecoyRecord>>;
    fn load_by_marker(&self, lookup: &SealedMarkerLookup) -> PortResult<Option<SealedDecoyRecord>>;
    fn compare_and_swap(&self, request: &SealedDecoyCasRequest) -> PortResult<SealedDecoyRecord>;
    fn scan(&self, scan: &DecoyScan) -> PortResult<SealedDecoyPage>;
}
