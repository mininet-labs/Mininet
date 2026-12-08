use super::*;
use mini_app_protocol::{Command, ErrorCode, Reply};
use mini_social::{
    build_community, build_post, build_reaction, set_membership, MembershipMode, ReactionKind,
};

struct Board {
    core: Core<MemoryVault>,
    community: String,
    target: String,
    a: did_mini::Controller,
    b: did_mini::Controller,
}

/// A community with two foreign members, `a` voting yes and `b` voting no.
fn board(tag: &str) -> Board {
    let root = temp_root(tag);
    let mut core = Core::open_inner(root, MemoryVault::seeded(), false).unwrap();
    core.handle(Command::UnlockIdentity).unwrap();

    // Build the board directly in the store, authored by two foreign identities.
    let a = did_mini::Controller::incept_single_from_seeds(&[70; 32], &[71; 32]).unwrap();
    let b = did_mini::Controller::incept_single_from_seeds(&[80; 32], &[81; 32]).unwrap();
    let a_dev =
        did_mini::Controller::incept_device_single_from_seeds(&a.did(), &[72; 32], &[73; 32])
            .unwrap();
    let b_dev =
        did_mini::Controller::incept_device_single_from_seeds(&b.did(), &[82; 32], &[83; 32])
            .unwrap();
    let community = build_community(
        &a.did(),
        &a_dev,
        "board",
        "charter",
        MembershipMode::Open,
        1,
        1,
    )
    .unwrap();
    core.store.insert(&community).unwrap();
    let cid = community.id().clone();
    let post = build_post(&a.did(), &a_dev, "proposal", 1, 2).unwrap();
    core.store.insert(&post).unwrap();
    let target = post.id().clone();
    for (who, dev) in [(&a, &a_dev), (&b, &b_dev)] {
        set_membership(&mut core.store, &who.did(), dev, &cid, true, 2, 1).unwrap();
    }
    core.store
        .insert(
            &build_reaction(&a.did(), &a_dev, &target, ReactionKind::Upvote, true, 5, 1).unwrap(),
        )
        .unwrap();
    core.store
        .insert(
            &build_reaction(
                &b.did(),
                &b_dev,
                &target,
                ReactionKind::Downvote,
                true,
                5,
                1,
            )
            .unwrap(),
        )
        .unwrap();
    Board {
        core,
        community: cid.as_str().into(),
        target: target.as_str().into(),
        a,
        b,
    }
}

fn vote(board: &mut Board) -> Reply {
    board
        .core
        .handle(Command::CommunityVote {
            community_id: board.community.clone(),
            target_id: board.target.clone(),
            closes_at_ms: 100,
        })
        .unwrap()
}

#[test]
fn with_no_personhood_evidence_no_ballot_counts_and_every_one_is_reported() {
    // BETA policy (D-0640). This test used to assert that both ballots were
    // counted with `standing_checked: false`, because no evidence store existed.
    // Now an empty evidence store means every root is Unvouched: nothing is
    // counted, both ballots are visible in `not_counted`, and the reply says
    // standing was checked. "Everyone counts" is no longer the silent default.
    let mut board = board("community-vote-empty");
    assert_eq!(
        vote(&mut board),
        Reply::CommunityVote {
            yes: 0,
            no: 0,
            not_counted: 2,
            standing_checked: true
        }
    );

    let bad = board
        .core
        .handle(Command::CommunityVote {
            community_id: "not-an-id".into(),
            target_id: board.target.clone(),
            closes_at_ms: 100,
        })
        .unwrap_err();
    assert_eq!(bad.code, ErrorCode::BadRequest);
}

#[test]
fn only_roots_with_full_standing_in_the_evidence_store_have_their_ballots_counted() {
    let mut board = board("community-vote-standing");
    let store = mini_standing::StandingStore::at(board.core.standing_dir.clone());

    // This device trusts `a` as an anchor: a's yes counts, b's no is reported.
    store.seed_add(&board.a.did()).unwrap();
    assert_eq!(
        vote(&mut board),
        Reply::CommunityVote {
            yes: 1,
            no: 0,
            not_counted: 1,
            standing_checked: true
        }
    );

    // Trusting `b` as well counts both, equal weight, one ballot per root.
    store.seed_add(&board.b.did()).unwrap();
    assert_eq!(
        vote(&mut board),
        Reply::CommunityVote {
            yes: 1,
            no: 1,
            not_counted: 0,
            standing_checked: true
        }
    );

    // Removing the anchor takes the ballot out again: standing is re-judged on
    // every request, never cached.
    store.seed_remove(&board.a.did()).unwrap();
    assert_eq!(
        vote(&mut board),
        Reply::CommunityVote {
            yes: 0,
            no: 1,
            not_counted: 1,
            standing_checked: true
        }
    );
}

#[test]
fn an_unreadable_evidence_store_is_an_error_never_everyone_counts() {
    let mut board = board("community-vote-corrupt");
    std::fs::create_dir_all(&board.core.standing_dir).unwrap();
    std::fs::write(board.core.standing_dir.join("seeds.list"), "not-a-did\n").unwrap();
    let error = board
        .core
        .handle(Command::CommunityVote {
            community_id: board.community.clone(),
            target_id: board.target.clone(),
            closes_at_ms: 100,
        })
        .unwrap_err();
    assert_eq!(error.code, ErrorCode::Storage);
}

#[test]
fn a_downvote_is_published_idempotently_and_conflicting_reuse_is_refused() {
    let root = temp_root("downvote");
    let mut core = Core::open_inner(root, MemoryVault::seeded(), false).unwrap();
    core.handle(Command::UnlockIdentity).unwrap();
    let Reply::Published(post) = core
        .handle(Command::PublishPost {
            operation_id: "post:1".into(),
            text: "proposal".into(),
        })
        .unwrap()
    else {
        panic!("post");
    };
    let command = Command::SetDownvote {
        operation_id: "down:1".into(),
        target_id: post.object_id.clone(),
        active: true,
    };
    let first = core.handle(command.clone()).unwrap();
    let again = core.handle(command).unwrap();
    let (Reply::Published(a), Reply::Published(b)) = (first, again) else {
        panic!("published");
    };
    assert_eq!(a.object_id, b.object_id);
    assert!(b.duplicate);
    // A different payload under the same operation ID is refused.
    assert!(core
        .handle(Command::SetDownvote {
            operation_id: "down:1".into(),
            target_id: post.object_id,
            active: false,
        })
        .is_err());
}
