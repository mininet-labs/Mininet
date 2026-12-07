use mini_bearer::Bearer;
use mini_shielded_verify::exchange::{
    ingest, serve, ClaimRequest, ClaimResponse, ExchangeError, IngestReport,
};
use mini_shielded_verify::ClaimEvidencePoolV3;
use mini_transport_security::{AuthenticatedConnection, TransportPurpose, TransportSecurityError};

use crate::quota::{QuotaDenied, ServeQuota};

/// Fixed associated data: a frame sealed for claim fetching cannot be replayed
/// into any other protocol sharing the same connection keys.
const CLAIM_FETCH_AAD: &[u8] = b"mininet/claim-transport/v1";

#[derive(Debug)]
pub enum ClaimTransportError {
    /// The connection was authenticated for a different purpose.
    WrongPurpose,
    /// The peer's request or response did not parse or broke a bound.
    Exchange(ExchangeError),
    /// The server refused to serve this peer right now.
    Quota(QuotaDenied),
    Transport(TransportSecurityError),
}

impl From<TransportSecurityError> for ClaimTransportError {
    fn from(error: TransportSecurityError) -> Self {
        Self::Transport(error)
    }
}
impl From<ExchangeError> for ClaimTransportError {
    fn from(error: ExchangeError) -> Self {
        Self::Exchange(error)
    }
}

impl core::fmt::Display for ClaimTransportError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::WrongPurpose => write!(f, "connection was not authenticated for claim fetch"),
            Self::Exchange(error) => write!(f, "claim exchange: {error:?}"),
            Self::Quota(denied) => write!(f, "peer over quota: {denied:?}"),
            Self::Transport(error) => write!(f, "transport: {error:?}"),
        }
    }
}
impl std::error::Error for ClaimTransportError {}

/// What one served exchange did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServeOutcome {
    pub ids_requested: usize,
    pub claims_sent: usize,
    pub bytes_sent: usize,
}

fn require_purpose<B: Bearer>(
    connection: &AuthenticatedConnection<B>,
) -> Result<(), ClaimTransportError> {
    if connection.peer().purpose != TransportPurpose::ClaimFetch {
        return Err(ClaimTransportError::WrongPurpose);
    }
    Ok(())
}

/// Answer exactly one fetch request on `connection` from `pool`.
///
/// The peer is charged against `quota` *before* any pool lookup, so a refused
/// peer costs the server one decode and no storage reads. When the quota
/// refuses, an empty response is NOT sent -- the connection is simply dropped
/// by the caller on the returned error, which a client sees as a failure and
/// back-pressures on.
pub fn serve_claims<B: Bearer>(
    connection: &mut AuthenticatedConnection<B>,
    pool: &ClaimEvidencePoolV3,
    quota: &mut ServeQuota,
    now_ms: u64,
) -> Result<ServeOutcome, ClaimTransportError> {
    require_purpose(connection)?;
    let peer = connection.peer().endpoint_id.to_bytes();
    let request = ClaimRequest::decode(&connection.recv(CLAIM_FETCH_AAD)?)?;
    quota
        .admit_request(peer, request.ids().len(), now_ms)
        .map_err(ClaimTransportError::Quota)?;
    let response = serve(pool, &request);
    let bytes_sent: usize = response.claims().iter().map(Vec::len).sum();
    // Bytes are charged after the fact (the pool decides what it holds); the
    // *next* request from an over-budget peer is the one that is refused.
    quota.charge_bytes(peer, bytes_sent, now_ms);
    connection.send(&response.encode(), CLAIM_FETCH_AAD)?;
    Ok(ServeOutcome {
        ids_requested: request.ids().len(),
        claims_sent: response.claims().len(),
        bytes_sent,
    })
}

/// Ask the peer on `connection` for `request`'s claims and store whatever it
/// returns that was asked for. Unsolicited or malformed claims are counted in
/// the report and never stored; the report says what is still missing so the
/// caller can ask someone else.
pub fn fetch_claims<B: Bearer>(
    connection: &mut AuthenticatedConnection<B>,
    pool: &ClaimEvidencePoolV3,
    request: &ClaimRequest,
) -> Result<IngestReport, ClaimTransportError> {
    require_purpose(connection)?;
    connection.send(&request.encode(), CLAIM_FETCH_AAD)?;
    let response = ClaimResponse::decode(&connection.recv(CLAIM_FETCH_AAD)?)?;
    Ok(ingest(pool, request, &response))
}
