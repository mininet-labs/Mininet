//! `mini vouch ...` and `mini standing ...`: beta identity-root standing.
//!
//! A mutual vouch is a three-step file exchange between two homes (neither
//! needs to be online at the same time as the other):
//!
//! ```text
//! A: mini vouch offer   --out offer.txt
//! B: mini vouch accept  --offer offer.txt --peer A_ROOT --out partial.txt
//! A: mini vouch finish  --partial partial.txt --peer B_ROOT --out vouch.txt
//! B: mini vouch import  --bundle vouch.txt
//! ```
//!
//! Anyone holding `vouch.txt` can `mini vouch verify` / `import` it. A vouch is
//! evidence about **identity roots**; `mini standing show` turns the evidence a
//! home has stored into the beta standing function's answer. Nothing here is
//! verified personhood: see `mini-standing`'s crate docs and D-0640.
//!
//! Every artifact is hex text. `--out FILE` writes it (refusing to overwrite);
//! without `--out` it is printed, and `--json` always carries it in `artifact`.
//! `--standing-dir PATH` overrides the default `<home>/standing`.

use std::path::{Path, PathBuf};

use did_mini::Did;
use mini_standing::{
    armor, standing_label, unarmor, BetaStandingPolicy, StandingError, StandingStore, VouchBundle,
    VouchId, VouchOffer, VouchPartial, VouchRevocation, POLICY_LABEL,
};

use crate::beta::{extract_flag, next, reject_remaining, required_flag};
use crate::error::{CliError, Result};
use crate::identity;
use crate::json::{CommandResult, JsonValue};
use crate::sequence;

const NOT_PERSONHOOD: &str = "identity-root standing from a device-local web of trust; not verified personhood, not one human one vote";
/// Largest input file the CLI reads (hex text of a maximum-size artifact, plus slack).
const MAX_INPUT_BYTES: u64 = (mini_standing::MAX_ARTIFACT_BYTES as u64) * 2 + 64;

/// `CliError` now lives in `mini-journey`, so this conversion can no longer be
/// a `From` impl here (orphan rule); `.map_err(standing_err)` does the same.
fn standing_err(error: StandingError) -> CliError {
    CliError::Standing {
        code: error.code(),
        message: error.to_string(),
    }
}

fn parse_u64(value: &str, what: &str) -> Result<u64> {
    value
        .trim()
        .parse::<u64>()
        .map_err(|_| CliError::Usage(format!("{what} must be an unsigned integer")))
}

fn parse_did(value: &str, what: &str) -> Result<Did> {
    Did::parse(value.trim()).map_err(|_| CliError::Usage(format!("{what} is not a did:mini id")))
}

fn read_artifact(path: &str) -> Result<Vec<u8>> {
    let path = Path::new(path);
    let meta = std::fs::symlink_metadata(path).map_err(|e| CliError::Io(e.to_string()))?;
    if !meta.is_file() || meta.len() > MAX_INPUT_BYTES {
        return Err(CliError::Usage(
            "input must be a regular file of a plausible size".into(),
        ));
    }
    let text = std::fs::read_to_string(path).map_err(|e| CliError::Io(e.to_string()))?;
    unarmor(&text).map_err(standing_err)
}

/// Refuse an unusable `--out` before any state is mutated: an existing path or
/// a destination whose directory is missing or read-only.
fn check_out(out: &Option<String>) -> Result<()> {
    let Some(out) = out else { return Ok(()) };
    let path = Path::new(out);
    if std::fs::symlink_metadata(path).is_ok() {
        return Err(CliError::Usage(format!("{out} already exists")));
    }
    let parent = match path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    match std::fs::metadata(parent) {
        Ok(m) if m.is_dir() && !m.permissions().readonly() => Ok(()),
        _ => Err(CliError::Usage(format!(
            "{out}: destination directory is missing or not writable"
        ))),
    }
}

/// Write `bytes` as armored hex to `out` (refusing to overwrite) or just return it.
fn emit(bytes: &[u8], out: Option<String>) -> Result<(String, Option<String>)> {
    let armored = armor(bytes);
    let Some(out) = out else {
        return Ok((armored, None));
    };
    let path = PathBuf::from(&out);
    if std::fs::symlink_metadata(&path).is_ok() {
        return Err(CliError::Usage(format!("{out} already exists")));
    }
    mini_durable::atomic_replace(&path, armored.as_bytes())
        .map_err(|e| CliError::Io(e.to_string()))?;
    Ok((armored, Some(out)))
}

fn artifact_result(
    headline: String,
    armored: String,
    written: Option<String>,
    kind: &str,
) -> CommandResult {
    let human = match &written {
        Some(path) => format!("{headline}\nwrote {kind} to {path}"),
        None => format!("{headline}\n{kind}:\n{}", armored.trim_end()),
    };
    CommandResult::new(human)
        .field("artifact", JsonValue::str(armored.trim_end()))
        .field("written_to", JsonValue::opt_str(written))
}

struct Ctx {
    store: StandingStore,
}

fn context(home: &Path, args: &mut Vec<String>) -> Ctx {
    let dir = extract_flag(args, "--standing-dir")
        .map(PathBuf::from)
        .unwrap_or_else(|| home.join("standing"));
    Ctx {
        store: StandingStore::at(dir),
    }
}

fn now_or(args: &mut Vec<String>) -> Result<u64> {
    match extract_flag(args, "--at-ms") {
        Some(v) => parse_u64(&v, "--at-ms"),
        None => Ok(sequence::now_ms()),
    }
}

/// Route `mini vouch <sub> ...`.
pub fn dispatch_vouch(home: &Path, mut args: Vec<String>, json: bool) -> Result<String> {
    let sub = next(&mut args, "vouch")?;
    let ctx = context(home, &mut args);
    let (kind, result) = match sub.as_str() {
        "offer" => ("vouch.offer", offer(home, &ctx, args)),
        "accept" => ("vouch.accept", accept(home, args)),
        "finish" => ("vouch.finish", finish(home, &ctx, args)),
        "import" => ("vouch.import", import(&ctx, args)),
        "verify" => ("vouch.verify", verify(args)),
        "list" => ("vouch.list", list(&ctx, args)),
        "revoke" => ("vouch.revoke", revoke(home, &ctx, args)),
        "cancel-offers" => ("vouch.cancel-offers", cancel_offers(&ctx, args)),
        "export" => ("vouch.export", export(&ctx, args, false)),
        "export-revocation" => ("vouch.export-revocation", export(&ctx, args, true)),
        "import-revocation" => ("vouch.import-revocation", import_revocation(&ctx, args)),
        other => (
            "vouch.unknown",
            Err(CliError::Usage(format!(
                "unknown `vouch` subcommand: {other:?}"
            ))),
        ),
    };
    result.map(|value| value.render(json, kind))
}

/// Route `mini standing <sub> ...`.
pub fn dispatch_standing(home: &Path, mut args: Vec<String>, json: bool) -> Result<String> {
    let sub = next(&mut args, "standing")?;
    let ctx = context(home, &mut args);
    let (kind, result) = match sub.as_str() {
        "seed" => ("standing.seed", seed(&ctx, args)),
        "show" => ("standing.show", show(home, &ctx, args)),
        other => (
            "standing.unknown",
            Err(CliError::Usage(format!(
                "unknown `standing` subcommand: {other:?}"
            ))),
        ),
    };
    result.map(|value| value.render(json, kind))
}

fn offer(home: &Path, ctx: &Ctx, mut args: Vec<String>) -> Result<CommandResult> {
    const CTX: &str = "vouch offer";
    let out = extract_flag(&mut args, "--out");
    reject_remaining(args, CTX)?;
    check_out(&out)?;
    let who = identity::load(home)?;
    let offer = VouchOffer::create(&who.human, &who.device).map_err(standing_err)?;
    ctx.store
        .record_offer(&offer, sequence::now_ms())
        .map_err(standing_err)?;
    let (armored, written) = emit(&offer.encode(), out)?;
    Ok(artifact_result(
        format!(
            "vouch offer from {}\nGive this to the person you want to vouch with; it is single-use. They run `mini vouch accept`.",
            who.human_did()
        ),
        armored,
        written,
        "offer",
    )
    .field("root", JsonValue::str(who.human_did().as_str())))
}

fn accept(home: &Path, mut args: Vec<String>) -> Result<CommandResult> {
    const CTX: &str = "vouch accept";
    let offer_path = required_flag(&mut args, "--offer", CTX)?;
    let peer = parse_did(&required_flag(&mut args, "--peer", CTX)?, "--peer")?;
    let out = extract_flag(&mut args, "--out");
    let at_ms = now_or(&mut args)?;
    reject_remaining(args, CTX)?;
    check_out(&out)?;
    let offer = VouchOffer::decode(&read_artifact(&offer_path)?).map_err(standing_err)?;
    if offer.root_did() != peer {
        return Err(standing_err(StandingError::PeerMismatch));
    }
    let who = identity::load(home)?;
    let partial = offer
        .accept(&who.human, &who.device, at_ms)
        .map_err(standing_err)?;
    let (armored, written) = emit(&partial.encode(), out)?;
    Ok(artifact_result(
        format!(
            "signed your half of a vouch with {peer}\nSend this back; they run `mini vouch finish`."
        ),
        armored,
        written,
        "partial",
    )
    .field("peer", JsonValue::str(peer.as_str())))
}

fn finish(home: &Path, ctx: &Ctx, mut args: Vec<String>) -> Result<CommandResult> {
    const CTX: &str = "vouch finish";
    let partial_path = required_flag(&mut args, "--partial", CTX)?;
    let peer = parse_did(&required_flag(&mut args, "--peer", CTX)?, "--peer")?;
    let out = extract_flag(&mut args, "--out");
    reject_remaining(args, CTX)?;
    let partial = VouchPartial::decode(&read_artifact(&partial_path)?).map_err(standing_err)?;
    if partial.peer_root_did() != peer {
        return Err(standing_err(StandingError::PeerMismatch));
    }
    check_out(&out)?;
    // Sign only an offer this home issued and has not already answered.
    if !ctx.store.offer_is_pending(&partial.offer_nonce()) {
        return Err(standing_err(StandingError::UnknownOffer));
    }
    let who = identity::load(home)?;
    let bundle = partial
        .countersign(&who.human, &who.device)
        .map_err(standing_err)?;
    let imported = ctx
        .store
        .import_vouch(&bundle.encode(), sequence::now_ms())
        .map_err(standing_err)?;
    ctx.store
        .consume_offer(&partial.offer_nonce())
        .map_err(standing_err)?;
    let (armored, written) = emit(&bundle.encode(), out)?;
    Ok(artifact_result(
        format!(
            "vouch {} between {} and {} stored on this home\nGive the bundle to {peer}; they run `mini vouch import`.",
            imported.id.to_hex(),
            imported.verdict.a_root,
            imported.verdict.b_root
        ),
        armored,
        written,
        "bundle",
    )
    .field("vouch_id", JsonValue::str(imported.id.to_hex()))
    .field("peer", JsonValue::str(peer.as_str())))
}

fn verdict_fields(result: CommandResult, id: &VouchId, a: &Did, b: &Did, at: u64) -> CommandResult {
    result
        .field("vouch_id", JsonValue::str(id.to_hex()))
        .field("a_root", JsonValue::str(a.as_str()))
        .field("b_root", JsonValue::str(b.as_str()))
        .field("asserted_at_ms", JsonValue::num(at))
}

fn import(ctx: &Ctx, mut args: Vec<String>) -> Result<CommandResult> {
    const CTX: &str = "vouch import";
    let path = required_flag(&mut args, "--bundle", CTX)?;
    reject_remaining(args, CTX)?;
    let bytes = read_artifact(&path)?;
    let imported = ctx
        .store
        .import_vouch(&bytes, sequence::now_ms())
        .map_err(standing_err)?;
    let v = &imported.verdict;
    Ok(verdict_fields(
        CommandResult::new(format!(
            "stored vouch {} between {} and {}",
            imported.id.to_hex(),
            v.a_root,
            v.b_root
        )),
        &imported.id,
        &v.a_root,
        &v.b_root,
        v.at_ms,
    ))
}

fn verify(mut args: Vec<String>) -> Result<CommandResult> {
    const CTX: &str = "vouch verify";
    let path = required_flag(&mut args, "--bundle", CTX)?;
    reject_remaining(args, CTX)?;
    let bundle = VouchBundle::decode(&read_artifact(&path)?).map_err(standing_err)?;
    let verdict = bundle.verify_standalone().map_err(standing_err)?;
    Ok(verdict_fields(
        CommandResult::new(format!(
            "valid vouch {} between {} and {} (signatures and delegations verified as supplied; not stored, not checked for freshness or replay)",
            bundle.id().to_hex(),
            verdict.a_root,
            verdict.b_root
        )),
        &bundle.id(),
        &verdict.a_root,
        &verdict.b_root,
        verdict.at_ms,
    ))
}

fn list(ctx: &Ctx, args: Vec<String>) -> Result<CommandResult> {
    reject_remaining(args, "vouch list")?;
    let loaded = ctx.store.load().map_err(standing_err)?;
    let mut human = format!(
        "{} stored vouch(es), {} unreadable file(s) ignored\n",
        loaded.vouches.len(),
        loaded.unreadable
    );
    let mut rows = Vec::new();
    for v in &loaded.vouches {
        let status = if v.revoked_at_ms.is_some() {
            "withdrawn"
        } else {
            "active"
        };
        human.push_str(&format!(
            "{}  {}  {}  at {}  {status}\n",
            v.id.to_hex(),
            v.verdict.a_root,
            v.verdict.b_root,
            v.verdict.at_ms
        ));
        rows.push(JsonValue::Object(vec![
            ("vouch_id".into(), JsonValue::str(v.id.to_hex())),
            ("a_root".into(), JsonValue::str(v.verdict.a_root.as_str())),
            ("b_root".into(), JsonValue::str(v.verdict.b_root.as_str())),
            ("asserted_at_ms".into(), JsonValue::num(v.verdict.at_ms)),
            ("status".into(), JsonValue::str(status)),
            (
                "withdrawn_at_ms".into(),
                v.revoked_at_ms.map_or(JsonValue::Null, JsonValue::num),
            ),
        ]));
    }
    human.push_str(NOT_PERSONHOOD);
    Ok(CommandResult::new(human)
        .field("vouches", JsonValue::Array(rows))
        .field("unreadable", JsonValue::num(loaded.unreadable as u64))
        .field("notice", JsonValue::str(NOT_PERSONHOOD)))
}

fn revoke(home: &Path, ctx: &Ctx, mut args: Vec<String>) -> Result<CommandResult> {
    const CTX: &str = "vouch revoke";
    let id = VouchId::from_hex(&next(&mut args, CTX)?).map_err(standing_err)?;
    let out = extract_flag(&mut args, "--out");
    let at_ms = now_or(&mut args)?;
    reject_remaining(args, CTX)?;
    check_out(&out)?;
    let who = identity::load(home)?;
    let revocation = VouchRevocation::create(id, &who.device, at_ms);
    ctx.store
        .import_revocation(&revocation.encode())
        .map_err(standing_err)?;
    let (armored, written) = emit(&revocation.encode(), out)?;
    Ok(artifact_result(
        format!(
            "withdrew vouch {}\nGive this to the other party so their home stops counting it too.",
            id.to_hex()
        ),
        armored,
        written,
        "revocation",
    )
    .field("vouch_id", JsonValue::str(id.to_hex())))
}

fn cancel_offers(ctx: &Ctx, args: Vec<String>) -> Result<CommandResult> {
    reject_remaining(args, "vouch cancel-offers")?;
    let removed = ctx.store.cancel_offers().map_err(standing_err)?;
    Ok(CommandResult::new(format!(
        "cancelled {removed} pending offer(s); a partial answering one can no longer be finished"
    ))
    .field("cancelled", JsonValue::num(removed as u64)))
}

/// Re-export an already-stored vouch bundle or withdrawal (for example after a
/// failed `--out`), without mutating any state.
fn export(ctx: &Ctx, mut args: Vec<String>, revocation: bool) -> Result<CommandResult> {
    const CTX: &str = "vouch export";
    let id = VouchId::from_hex(&next(&mut args, CTX)?).map_err(standing_err)?;
    let out = extract_flag(&mut args, "--out");
    reject_remaining(args, CTX)?;
    check_out(&out)?;
    let (bytes, kind) = if revocation {
        (
            ctx.store.revocation_bytes(&id).map_err(standing_err)?,
            "revocation",
        )
    } else {
        (ctx.store.vouch_bytes(&id).map_err(standing_err)?, "bundle")
    };
    let (armored, written) = emit(&bytes, out)?;
    Ok(artifact_result(
        format!("stored {kind} for vouch {}", id.to_hex()),
        armored,
        written,
        kind,
    )
    .field("vouch_id", JsonValue::str(id.to_hex())))
}

fn import_revocation(ctx: &Ctx, mut args: Vec<String>) -> Result<CommandResult> {
    const CTX: &str = "vouch import-revocation";
    let path = required_flag(&mut args, "--revocation", CTX)?;
    reject_remaining(args, CTX)?;
    let id = ctx
        .store
        .import_revocation(&read_artifact(&path)?)
        .map_err(standing_err)?;
    Ok(
        CommandResult::new(format!("vouch {} is withdrawn", id.to_hex()))
            .field("vouch_id", JsonValue::str(id.to_hex())),
    )
}

fn seed(ctx: &Ctx, mut args: Vec<String>) -> Result<CommandResult> {
    const CTX: &str = "standing seed";
    let action = next(&mut args, CTX)?;
    match action.as_str() {
        "add" | "remove" => {
            let root = parse_did(&next(&mut args, CTX)?, "root")?;
            reject_remaining(args, CTX)?;
            let changed = if action == "add" {
                ctx.store.seed_add(&root).map_err(standing_err)?
            } else {
                ctx.store.seed_remove(&root).map_err(standing_err)?
            };
            Ok(CommandResult::new(format!(
                "{action} {root}: {}\nSeeds are this device's own trust anchors; they count as full standing here and nowhere else.",
                if changed { "done" } else { "no change" }
            ))
            .field("root", JsonValue::str(root.as_str()))
            .field("changed", JsonValue::Bool(changed)))
        }
        "list" => {
            reject_remaining(args, CTX)?;
            let seeds = ctx.store.seeds().map_err(standing_err)?;
            let mut human = format!("{} seed(s)\n", seeds.len());
            for s in &seeds {
                human.push_str(&format!("{s}\n"));
            }
            Ok(CommandResult::new(human)
                .field("seeds", JsonValue::strs(seeds.iter().map(Did::as_str))))
        }
        other => Err(CliError::Usage(format!(
            "unknown `standing seed` action: {other:?}"
        ))),
    }
}

fn show(home: &Path, ctx: &Ctx, mut args: Vec<String>) -> Result<CommandResult> {
    const CTX: &str = "standing show";
    let at_ms = now_or(&mut args)?;
    let only_me = crate::beta::extract_bool_flag(&mut args, "--me");
    let target = if only_me {
        Some(identity::load(home)?.human_did())
    } else if args.is_empty() {
        None
    } else {
        Some(parse_did(&next(&mut args, CTX)?, "root")?)
    };
    reject_remaining(args, CTX)?;

    let policy = BetaStandingPolicy::beta();
    let book = ctx.store.book(&policy, at_ms).map_err(standing_err)?;
    let rows: Vec<(Did, mini_standing::StandingReport)> = match &target {
        Some(root) => vec![(root.clone(), book.report_of(root))],
        None => book
            .reports()
            .into_iter()
            .map(|(d, r)| (d.clone(), r))
            .collect(),
    };
    let mut human = format!(
        "{POLICY_LABEL}\nas of {at_ms} ms; {} counted vouch edge(s), {} seed(s)\n",
        book.edges, book.anchors
    );
    let mut json_rows = Vec::new();
    for (root, report) in &rows {
        human.push_str(&format!(
            "{root}  {}  strength {}  vouchers {}  basis {}\n",
            standing_label(report.standing),
            report.vouch_strength,
            report.vouchers,
            report.basis.label()
        ));
        json_rows.push(JsonValue::Object(vec![
            ("root".into(), JsonValue::str(root.as_str())),
            (
                "standing".into(),
                JsonValue::str(standing_label(report.standing)),
            ),
            (
                "vouch_strength".into(),
                JsonValue::num(u64::from(report.vouch_strength)),
            ),
            (
                "vouchers".into(),
                JsonValue::num(u64::from(report.vouchers)),
            ),
            ("basis".into(), JsonValue::str(report.basis.label())),
        ]));
    }
    if rows.is_empty() {
        human.push_str("no evidence stored: every root is unvouched\n");
    }
    human.push_str(NOT_PERSONHOOD);
    Ok(CommandResult::new(human)
        .field("policy", JsonValue::str(POLICY_LABEL))
        .field(
            "policy_digest",
            JsonValue::str(crate::beta::hex(&book.policy_digest)),
        )
        .field("as_of_ms", JsonValue::num(at_ms))
        .field("edges", JsonValue::num(book.edges as u64))
        .field("seeds", JsonValue::num(book.anchors as u64))
        .field("standings", JsonValue::Array(json_rows))
        .field("notice", JsonValue::str(NOT_PERSONHOOD)))
}
