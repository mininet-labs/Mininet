use std::net::{SocketAddr, TcpListener};
use std::thread;

use did_mini::{Capabilities, Controller, FreshnessPins};
use mini_bearer::{Bearer, Responder, TcpBearer};
use mini_claim_transport::{
    fetch_claims, serve_claims, ClaimFetchScheduler, ClaimTransportError, QuotaDenied, QuotaLimits,
    RetentionLedger, RetentionPolicy, SchedulerPolicy, ServeQuota,
};
use mini_crypto::{AgreementPublicKey, AgreementSecretKey};
use mini_private_payment::{
    build_v3, quote_fee_micro, InMemoryOutputSet, PaymentPurpose, PaymentRequestV3, RecipientV3,
    SpendableOutputV3, RING_SIZE_V3,
};
use mini_shielded_verify::exchange::ClaimRequest;
use mini_shielded_verify::ClaimEvidencePoolV3;
use mini_transport_security::{
    authenticate_established_responder, connect_authenticated_tcp, AuthenticatedDialTarget,
    LocalSessionIdentity, PeerAdvertisement, PeerExpectation, ReplayCache, TransportPurpose,
    VerifiedPeerAdvertisement,
};
use mini_value::{public_amount_commitment_v2, StealthKeypair};

const NETWORK_ID: [u8; 32] = [7; 32];
const NETWORK: [u8; 32] = [0x59; 32];
const FEE_POLICY: [u8; 32] = [0x77; 32];

struct Identity {
    root: Controller,
    device: Controller,
    routing: AgreementPublicKey,
}
impl Identity {
    fn new(seed: u8) -> Self {
        let mut root = Controller::incept_single_from_seeds(&[seed; 32], &[seed + 1; 32]).unwrap();
        let device = Controller::incept_device_single_from_seeds(
            &root.did(),
            &[seed + 2; 32],
            &[seed + 3; 32],
        )
        .unwrap();
        root.delegate_device(&device.did(), Capabilities::primary())
            .unwrap();
        let routing = AgreementSecretKey::from_seed(&[seed + 4; 32]).public_key();
        Self {
            root,
            device,
            routing,
        }
    }
    fn local(&self) -> LocalSessionIdentity<'_> {
        LocalSessionIdentity::new(self.root.did(), &self.device, self.routing)
    }
}

fn advertisement(identity: &Identity, address: SocketAddr) -> VerifiedPeerAdvertisement {
    let ad = PeerAdvertisement::issue(
        NETWORK_ID,
        &identity.root.did(),
        &identity.device,
        identity.routing,
        address,
        1_000,
        2_000,
    )
    .unwrap();
    ad.verify(
        NETWORK_ID,
        1_500,
        &identity.root.kel(),
        &identity.device.kel(),
        &mut FreshnessPins::new(),
        &mut ReplayCache::new(16).unwrap(),
    )
    .unwrap()
}

fn responder_channel(mut bearer: TcpBearer) -> (TcpBearer, mini_bearer::Channel) {
    let hello = bearer.recv().unwrap();
    let (channel, response) = Responder::respond_default(&hello).unwrap();
    bearer.send(&response).unwrap();
    (bearer, channel)
}

/// Three real, distinct V3 claims (each spends a different genesis output).
fn claims() -> Vec<Vec<u8>> {
    let owners: Vec<_> = (0..RING_SIZE_V3 + 3)
        .map(|_| StealthKeypair::generate().unwrap())
        .collect();
    let mut outputs = InMemoryOutputSet::new();
    for owner in &owners {
        outputs.push(
            owner.spend_public_bytes().to_vec(),
            public_amount_commitment_v2(10_000).to_vec(),
        );
    }
    let recipient = StealthKeypair::generate().unwrap();
    let fee = quote_fee_micro(&FEE_POLICY, 1, 1);
    (0..3)
        .map(|i| {
            build_v3(
                &PaymentRequestV3 {
                    network_id: NETWORK,
                    fee_policy_id: FEE_POLICY,
                    spends: vec![SpendableOutputV3 {
                        set_index: i,
                        one_time_secret: owners[i].spend_secret_bytes(),
                        value_micro: 10_000,
                        blinding: [0; 32],
                    }],
                    recipients: vec![RecipientV3 {
                        spend_public: recipient.spend_public_bytes().to_vec(),
                        view_public: recipient.view_public_bytes().to_vec(),
                        amount_micro: 10_000 - fee,
                        purpose: PaymentPurpose::new(b"claim-transport-test".to_vec()),
                    }],
                },
                &outputs,
            )
            .unwrap()
            .0
            .encode()
        })
        .collect()
}

fn id_of(bytes: &[u8]) -> [u8; 32] {
    ClaimEvidencePoolV3::claim_id_of(bytes).unwrap()
}

/// Run `exchanges` requests from one client over TCP against a server holding
/// `server_pool`, with the client authenticated for `client_purpose` and the
/// server expecting `server_purpose`. Returns what each client call returned.
fn run(
    server_pool: ClaimEvidencePoolV3,
    quota_limits: QuotaLimits,
    requests: Vec<ClaimRequest>,
    client_pool: &ClaimEvidencePoolV3,
) -> Vec<Result<mini_shielded_verify::exchange::IngestReport, ClaimTransportError>> {
    let client = Identity::new(10);
    let server = Identity::new(40);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let ad = advertisement(&server, address);
    let (server_root, server_device) = (server.root.kel(), server.device.kel());
    let (client_root, client_device) = (client.root.kel(), client.device.kel());
    let n = requests.len();

    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let (bearer, channel) = responder_channel(TcpBearer::from_stream(stream).unwrap());
        let mut connection = authenticate_established_responder(
            bearer,
            channel,
            server.local(),
            TransportPurpose::ClaimFetch,
            1_000,
            2_000,
            1_500,
            PeerExpectation::identity(&client_root, &client_device),
            &mut FreshnessPins::new(),
            &mut ReplayCache::new(32).unwrap(),
        )
        .unwrap();
        let mut quota = ServeQuota::new(quota_limits);
        for i in 0..n {
            if serve_claims(&mut connection, &server_pool, &mut quota, 1_000 + i as u64).is_err() {
                break;
            }
        }
    });

    let mut connection = connect_authenticated_tcp(
        client.local(),
        TransportPurpose::ClaimFetch,
        1_000,
        2_000,
        1_500,
        AuthenticatedDialTarget::new(&ad, &server_root, &server_device),
        5_000,
        &mut FreshnessPins::new(),
        &mut ReplayCache::new(32).unwrap(),
    )
    .unwrap();
    let mut results = Vec::new();
    for request in &requests {
        let r = fetch_claims(&mut connection, client_pool, request);
        let failed = r.is_err();
        results.push(r);
        if failed {
            break;
        }
    }
    drop(connection);
    handle.join().unwrap();
    results
}

#[test]
fn a_peer_fetches_exactly_what_it_asked_for_over_authenticated_tcp() {
    let all = claims();
    let ids: Vec<_> = all.iter().map(|c| id_of(c)).collect();
    let server_pool = ClaimEvidencePoolV3::new();
    for c in &all {
        server_pool.insert(c.clone()).unwrap();
    }
    let mine = ClaimEvidencePoolV3::new();
    // Ask for two of the three, plus one the server has never seen.
    let request = ClaimRequest::new([ids[0], ids[2], [9; 32]]).unwrap();
    let out = run(server_pool, QuotaLimits::default(), vec![request], &mine);
    let report = out.into_iter().next().unwrap().unwrap();
    let mut want_stored = vec![ids[0], ids[2]];
    want_stored.sort();
    assert_eq!(report.stored, want_stored);
    assert_eq!(
        report.still_missing,
        vec![[9; 32]],
        "absent claim reported, not invented"
    );
    assert_eq!(mine.len(), 2);
    assert!(
        mine.get(&ids[1]).is_none(),
        "the unrequested claim never arrives"
    );
    assert_eq!(mine.get(&ids[0]).unwrap(), all[0]);
}

#[test]
fn a_server_over_quota_stops_answering_and_the_client_sees_a_failure() {
    let all = claims();
    let ids: Vec<_> = all.iter().map(|c| id_of(c)).collect();
    let server_pool = ClaimEvidencePoolV3::new();
    for c in &all {
        server_pool.insert(c.clone()).unwrap();
    }
    let mine = ClaimEvidencePoolV3::new();
    let limits = QuotaLimits {
        max_requests: 1,
        ..QuotaLimits::default()
    };
    let out = run(
        server_pool,
        limits,
        vec![
            ClaimRequest::new([ids[0]]).unwrap(),
            ClaimRequest::new([ids[1]]).unwrap(),
        ],
        &mine,
    );
    assert!(out[0].is_ok());
    assert!(
        out[1].is_err(),
        "second request in the window gets no answer"
    );
    assert_eq!(mine.len(), 1);
}

#[test]
fn a_connection_authenticated_for_another_purpose_is_refused_before_any_bytes_move() {
    let client = Identity::new(10);
    let server = Identity::new(40);
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let ad = advertisement(&server, address);
    let (server_root, server_device) = (server.root.kel(), server.device.kel());
    let (client_root, client_device) = (client.root.kel(), client.device.kel());
    let handle = thread::spawn(move || {
        let (stream, _) = listener.accept().unwrap();
        let (bearer, channel) = responder_channel(TcpBearer::from_stream(stream).unwrap());
        let mut connection = authenticate_established_responder(
            bearer,
            channel,
            server.local(),
            TransportPurpose::SearchQuery,
            1_000,
            2_000,
            1_500,
            PeerExpectation::identity(&client_root, &client_device),
            &mut FreshnessPins::new(),
            &mut ReplayCache::new(32).unwrap(),
        )
        .unwrap();
        let pool = ClaimEvidencePoolV3::new();
        let mut quota = ServeQuota::default();
        matches!(
            serve_claims(&mut connection, &pool, &mut quota, 1_000),
            Err(ClaimTransportError::WrongPurpose)
        )
    });
    let mut connection = connect_authenticated_tcp(
        client.local(),
        TransportPurpose::SearchQuery,
        1_000,
        2_000,
        1_500,
        AuthenticatedDialTarget::new(&ad, &server_root, &server_device),
        5_000,
        &mut FreshnessPins::new(),
        &mut ReplayCache::new(32).unwrap(),
    )
    .unwrap();
    let mine = ClaimEvidencePoolV3::new();
    let request = ClaimRequest::new([[1; 32]]).unwrap();
    assert!(matches!(
        fetch_claims(&mut connection, &mine, &request),
        Err(ClaimTransportError::WrongPurpose)
    ));
    assert!(
        handle.join().unwrap(),
        "server refused on purpose, not by accident"
    );
}

#[test]
fn quota_windows_reset_and_the_tracked_peer_table_is_bounded() {
    let limits = QuotaLimits {
        window_ms: 1_000,
        max_requests: 2,
        max_ids: 10,
        max_bytes: 100,
        max_tracked_peers: 2,
    };
    let mut q = ServeQuota::new(limits);
    let p = [1; 32];
    assert!(q.admit_request(p, 4, 0).is_ok());
    assert_eq!(q.admit_request(p, 7, 1), Err(QuotaDenied::Ids));
    assert!(q.admit_request(p, 1, 2).is_ok());
    assert_eq!(q.admit_request(p, 1, 3), Err(QuotaDenied::Requests));
    // New window.
    assert!(q.admit_request(p, 1, 1_001).is_ok());
    q.charge_bytes(p, 100, 1_002);
    assert_eq!(q.admit_request(p, 1, 1_003), Err(QuotaDenied::Bytes));
    // Many identities cannot grow the table.
    for i in 0..50u8 {
        let _ = q.admit_request([i + 10; 32], 1, 5_000 + i as u64);
    }
    assert!(q.tracked_peers() <= 2);
}

#[test]
fn scheduler_routes_around_withholding_and_only_then_calls_a_claim_unavailable() {
    use mini_shielded_verify::exchange::IngestReport;
    let (a, b) = ([0xA; 32], [0xB; 32]);
    let id = [5; 32];
    let mut s = ClaimFetchScheduler::new(SchedulerPolicy::default());
    assert_eq!(s.want([id, id]), 1);

    let req_a = s.next_request(a, 0, 8).unwrap();
    // Leased to A: B is not asked for the same claim at the same time.
    assert!(s.next_request(b, 1, 8).is_none());
    s.record_report(
        a,
        &req_a,
        &IngestReport {
            still_missing: vec![id],
            ..IngestReport::default()
        },
        2,
    );
    // A withheld: not asked again; B is.
    assert!(s.next_request(a, 3, 8).is_none());
    assert!(s.unavailable(&[a, b]).is_empty(), "B not tried yet");
    let req_b = s.next_request(b, 4, 8).unwrap();
    s.record_report(
        b,
        &req_b,
        &IngestReport {
            still_missing: vec![id],
            ..IngestReport::default()
        },
        5,
    );
    assert_eq!(s.unavailable(&[a, b]), vec![id]);
    assert!(
        s.unavailable(&[]).is_empty(),
        "nobody to ask means nothing learned"
    );
    assert!(s.is_pending(&id), "still wanted; never silently dropped");

    // A later delivery clears it.
    s.reset_tried();
    let req = s.next_request(a, 10, 8).unwrap();
    s.record_report(
        a,
        &req,
        &IngestReport {
            stored: vec![id],
            ..IngestReport::default()
        },
        11,
    );
    assert_eq!(s.pending_len(), 0);
}

#[test]
fn scheduler_leases_expire_and_misbehaving_peers_are_set_aside() {
    use mini_shielded_verify::exchange::IngestReport;
    let policy = SchedulerPolicy {
        lease_ms: 100,
        max_strikes: 2,
        ban_ms: 1_000,
        ..SchedulerPolicy::default()
    };
    let (a, b) = ([0xA; 32], [0xB; 32]);
    let id = [5; 32];
    let mut s = ClaimFetchScheduler::new(policy);
    s.want([id]);
    let _ = s.next_request(a, 0, 8).unwrap();
    assert!(s.next_request(b, 50, 8).is_none(), "lease still held");
    assert!(
        s.next_request(b, 101, 8).is_some(),
        "silent peer cannot stall a claim"
    );

    // Two failures ban A for a while; the claim is not marked withheld by A.
    let req = ClaimRequest::new([id]).unwrap();
    s.record_failure(a, &req, 200);
    s.record_failure(a, &req, 201);
    assert!(s.is_banned(&a, 202));
    assert!(s.next_request(a, 202, 8).is_none());
    assert!(!s.is_banned(&a, 1_300));
    // Unsolicited bytes also strike.
    s.record_report(
        b,
        &req,
        &IngestReport {
            unsolicited: 1,
            still_missing: vec![id],
            ..IngestReport::default()
        },
        300,
    );
    s.record_report(
        b,
        &req,
        &IngestReport {
            refused: 1,
            still_missing: vec![id],
            ..IngestReport::default()
        },
        301,
    );
    assert!(s.is_banned(&b, 302));
}

#[test]
fn pending_set_survives_a_restart_and_corrupt_state_is_refused() {
    let policy = SchedulerPolicy::default();
    let mut s = ClaimFetchScheduler::new(policy);
    s.want([[3; 32], [1; 32], [2; 32]]);
    let bytes = s.encode();
    let back = ClaimFetchScheduler::decode(&bytes, policy).unwrap();
    assert_eq!(back.pending_len(), 3);
    assert!(back.is_pending(&[2; 32]));
    assert!(ClaimFetchScheduler::decode(&bytes[..bytes.len() - 1], policy).is_err());
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(ClaimFetchScheduler::decode(&trailing, policy).is_err());
    let mut bad = bytes.clone();
    let n = bad.len();
    let first: Vec<u8> = bad[n - 96..n - 64].to_vec();
    bad[n - 32..].copy_from_slice(&first); // unsorted / duplicate
    assert!(ClaimFetchScheduler::decode(&bad, policy).is_err());
    let small = SchedulerPolicy {
        max_pending: 2,
        ..policy
    };
    assert!(ClaimFetchScheduler::decode(&bytes, small).is_err());
}

#[test]
fn pruned_evidence_is_missing_again_and_can_be_fetched_back() {
    use std::collections::BTreeSet;
    let all = claims();
    let ids: Vec<_> = all.iter().map(|c| id_of(c)).collect();
    let pool = ClaimEvidencePoolV3::new();
    for c in &all {
        pool.insert(c.clone()).unwrap();
    }
    let keep: BTreeSet<_> = [ids[0]].into_iter().collect();
    let report = pool.prune_except(&keep);
    assert_eq!(report.removed, 2);
    assert_eq!(pool.len(), 1);
    assert_eq!(pool.total_bytes(), all[0].len());
    assert_eq!(report.freed_bytes, all[1].len() + all[2].len());
    assert!(pool.get(&ids[1]).is_none());
    // A peer that kept them serves them back; the scheduler tracks the gap.
    let peer = ClaimEvidencePoolV3::new();
    for c in &all {
        peer.insert(c.clone()).unwrap();
    }
    let mut s = ClaimFetchScheduler::new(SchedulerPolicy::default());
    s.want(ids.iter().copied().filter(|id| pool.get(id).is_none()));
    assert_eq!(s.pending_len(), 2);
    let request = s.next_request([1; 32], 0, 8).unwrap();
    let response = mini_shielded_verify::exchange::serve(&peer, &request);
    let rep = mini_shielded_verify::exchange::ingest(&pool, &request, &response);
    s.record_report([1; 32], &request, &rep, 1);
    assert_eq!(s.pending_len(), 0);
    assert_eq!(pool.len(), 3);
}

#[test]
fn a_full_local_pool_is_not_blamed_on_the_peer_that_delivered() {
    use mini_shielded_verify::exchange::{ingest, serve};
    use mini_shielded_verify::EvidenceLimits;
    use std::collections::BTreeSet;
    let all = claims();
    let ids: Vec<_> = all.iter().map(|c| id_of(c)).collect();
    let peer_pool = ClaimEvidencePoolV3::new();
    for c in &all {
        peer_pool.insert(c.clone()).unwrap();
    }
    // Room for one claim only.
    let mine = ClaimEvidencePoolV3::with_limits(EvidenceLimits {
        max_claims: 1,
        ..EvidenceLimits::default()
    });
    let peer = [0xA; 32];
    let mut s = ClaimFetchScheduler::new(SchedulerPolicy {
        max_strikes: 1,
        ..SchedulerPolicy::default()
    });
    s.want([ids[0], ids[1]]);
    let request = s.next_request(peer, 0, 8).unwrap();
    let report = ingest(&mine, &request, &serve(&peer_pool, &request));
    assert_eq!(report.stored.len(), 1);
    assert_eq!(report.local_full.len(), 1, "delivered, but we had no room");
    assert!(report.still_missing.is_empty(), "not the peer withholding");
    assert_eq!(report.refused, 0, "not the peer sending bad bytes");
    s.record_report(peer, &request, &report, 1);

    // The honest peer is neither banned (max_strikes is 1) nor marked as
    // withholding, and the claim we could not store is still wanted.
    assert!(!s.is_banned(&peer, 2));
    assert_eq!(s.pending_len(), 1);
    assert!(s.unavailable(&[peer]).is_empty());
    // After the host frees space the same peer is asked again and delivers.
    mine.prune_except(&BTreeSet::new());
    let again = s.next_request(peer, 3, 8).expect("peer is retried");
    let report = ingest(&mine, &again, &serve(&peer_pool, &again));
    s.record_report(peer, &again, &report, 4);
    assert_eq!(s.pending_len(), 0);
}

#[test]
fn per_claim_withholding_history_stays_within_the_peer_bound() {
    use mini_shielded_verify::exchange::IngestReport;
    let id = [5; 32];
    let mut s = ClaimFetchScheduler::new(SchedulerPolicy {
        max_peers: 3,
        ..SchedulerPolicy::default()
    });
    s.want([id]);
    // Far more distinct peers than the bound, each withholding the claim.
    for i in 0..40u8 {
        let peer = [i + 1; 32];
        let request = s.next_request(peer, i as u64 * 10, 8).unwrap();
        s.record_report(
            peer,
            &request,
            &IngestReport {
                still_missing: vec![id],
                ..IngestReport::default()
            },
            i as u64 * 10 + 1,
        );
    }
    // Only the last `max_peers` peers can still be remembered as withholding:
    // an evicted peer is asked afresh rather than being remembered forever.
    assert!(s.next_request([1; 32], 1_000, 8).is_some());
    assert!(s.next_request([40; 32], 1_000, 8).is_none());
}

#[test]
fn retention_drops_only_finalized_claims_past_depth_and_keeps_everything_else() {
    let all = claims();
    let pool = ClaimEvidencePoolV3::new();
    let ids: Vec<[u8; 32]> = all
        .iter()
        .map(|c| pool.insert(c.clone()).unwrap())
        .collect();
    let mut ledger = RetentionLedger::new(RetentionPolicy::new(10).unwrap(), 16);
    // Only the first claim is known to be finalized (at height 100).
    ledger.record_finalized([ids[0]], 100).unwrap();

    // Too early: nothing is dropped.
    assert_eq!(ledger.prune(&pool, 109).removed, 0);
    assert_eq!(pool.len(), 3);

    // Depth reached: exactly the finalized claim goes; the two claims never
    // reported as finalized stay, however far the tip advances.
    let report = ledger.prune(&pool, 10_000);
    assert_eq!(report.removed, 1);
    assert!(pool.get(&ids[0]).is_none());
    assert!(pool.get(&ids[1]).is_some() && pool.get(&ids[2]).is_some());
    assert_eq!(ledger.tracked_len(), 0);

    // A pruned claim is simply missing again and can be re-admitted.
    pool.insert(all[0].clone()).unwrap();
    assert!(pool.get(&ids[0]).is_some());
}
