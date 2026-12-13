use super::*;
use serde_json::json;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};

#[test]
fn execution_reads_the_epoch_anchor_once_and_binds_its_checkpoint() {
    struct Changing<'a>(&'a Fixture);
    impl QuorumEpochAnchor for Changing<'_> {
        fn resolve_epoch_checkpoint(
            &self,
            scope: &str,
        ) -> Result<QuorumAnchoredEpoch, QuorumVerificationError> {
            let mut epoch = self.0.resolve_epoch_checkpoint(scope)?;
            if self.0.epoch_reads.get() > 1 {
                epoch.checkpoint.body.key_epoch += 1;
            }
            Ok(epoch)
        }
    }
    let f = Fixture::new();
    let changing = Changing(&f);
    let ctx = QuorumExecutionContext {
        epoch_anchor: &changing,
        ..f.context()
    };
    let verified = ok(verify_for_execution(&f.proof, &f.expected(), &ctx, 120));
    assert_eq!(
        verified.epoch_checkpoint_id(),
        ok(f.epoch.checkpoint.checkpoint_id())
    );
    assert_eq!((f.epoch_reads.get(), f.slot_reads.get()), (1, 1));
    assert!(verify_for_execution(&f.proof, &f.expected(), &ctx, 120).is_err());
    assert_eq!((f.epoch_reads.get(), f.slot_reads.get()), (2, 1));
}

#[test]
fn expired_and_clock_behind_high_water_are_refused() {
    let f = Fixture::new();
    for now in [89, 99, 109, 200, 301] {
        assert!(verify_for_execution(&f.proof, &f.expected(), &f.context(), now).is_err());
    }
    ok(verify_for_execution(
        &f.proof,
        &f.expected(),
        &f.context(),
        110,
    ));
    let mut expect = f.expected();
    expect.action_digest = ZERO;
    assert!(verify_for_execution(&f.proof, &expect, &f.context(), 110).is_err());
}

#[test]
fn bound_or_burned_slot_is_refused_at_execution() {
    let mut f = Fixture::new();
    let body = f.proof.body.clone();
    let bound = bound(&body);
    f.set_bound(&body);
    ok(verify_bound_quorum_authorization_slot(
        &body,
        &f.context(),
        120,
    ));
    ok(verify_quorum_authorization_slot_bind(
        &body,
        &f.context(),
        120,
    ));
    assert!(f.execute().is_err());
    let burn = ok(verify_quorum_authorization_slot_burn(
        &body, &bound, &f.trust, 121,
    ));
    let mut terminal = bound.body.clone();
    terminal.clock_high_water = burn.clock_high_water();
    terminal.state = QuorumSlotState::Burned;
    terminal.slot_version = 2;
    terminal.predecessor_checkpoint_id = Some(burn.expected_bound_checkpoint_id());
    f.slot.checkpoint = signed_slot(terminal.clone());
    f.slot.bound = Some(bound.clone());
    ok(verify_burned_quorum_authorization_slot(
        &body, &bound, &f.slot, &f.trust, 121,
    ));
    assert!(f.execute().is_err());
    terminal.resource_id = "substitute".into();
    f.slot.checkpoint = signed_slot(terminal);
    assert!(
        verify_burned_quorum_authorization_slot(&body, &bound, &f.slot, &f.trust, 121).is_err()
    );
}

#[test]
fn completed_slot_with_another_signer_set_is_refused() {
    let mut f = Fixture::new();
    let original = bound(&f.proof.body);
    ok(verify_completed_quorum_authorization_slot(
        &f.proof,
        &original,
        &f.context(),
        120,
    ));
    let request = ok(verify_quorum_authorization_slot_completion(
        &original,
        &f.proof,
        &f.context(),
        "archive",
        120,
    ));
    assert_eq!(
        request.expected_bound_checkpoint_id(),
        ok(original.checkpoint_id())
    );
    let mut other = f.proof.clone();
    other.signatures = ok(QuorumSignatures::try_from(
        votes(&other.body, &[1, 2, 3])[1..].to_vec(),
    ));
    ok(verify::verify_quorum_signatures(&other, &f.verify()));
    assert!(verify_for_execution(&other, &f.expected(), &f.context(), 120).is_err());
    f.slot.authorization_blob = Some(ok(other.canonical_bytes()));
    assert!(f.execute().is_err());
    let mut bad = f.proof.clone();
    bad.signatures = ok(QuorumSignatures::try_from(votes(&bad.body, &[9, 8])));
    f.slot.authorization_blob = Some(ok(bad.canonical_bytes()));
    assert!(f.execute().is_err());
    f.slot.authorization_blob = None;
    assert!(f.execute().is_err());
}

#[test]
fn slot_recomputes_message_and_session_and_rejects_substitution() {
    let f = Fixture::new();
    let b = &f.proof.body;
    let original = bound(b);
    let wrapper = ok(b.signing_bytes());
    assert_eq!(wrapper.len(), 152);
    assert_eq!(
        Digest32::hash(&wrapper),
        original.body.signing_message_digest
    );
    for field in ["message", "session", "wrapper", "slot", "resource"] {
        let mut change = original.body.clone();
        match field {
            "message" => change.signing_message_digest = ZERO,
            "session" => change.session_id = ZERO,
            "wrapper" => {
                let mut wrong = wrapper.clone();
                wrong[24] ^= 1;
                change.signing_message_digest = Digest32::hash(&wrong);
                change.session_id = ok(wire::prefixed(
                    b"chio.quorum.authorization.session.id.v1\0",
                    &json!({
                        "authorizationId":change.authorization_id,"signingMessageDigest":change.signing_message_digest,
                        "rosterDigest":change.roster_digest,
                    }),
                ));
                ok(change.validate());
            }
            "slot" => change.slot_id = ZERO,
            _ => change.resource_fence += 1,
        }
        let altered = signed_slot(change);
        assert!(verify_quorum_authorization_slot_completion(
            &altered,
            &f.proof,
            &f.context(),
            "archive",
            120
        )
        .is_err());
        assert!(verify_quorum_authorization_slot_burn(b, &altered, &f.trust, 120).is_err());
    }
}

#[test]
fn slot_state_rejects_illegal_combinations_and_positional_records() {
    for bad in [
        json!("bound"),
        json!(["bound"]),
        json!({"status":"bound","other":3}),
        json!({"status":"burned","availabilityReceipt":null}),
        json!({"status":"completed","signerSetDigest":ZERO}),
        json!({"status":"completed","availabilityReceipt":"a"}),
        json!({"status":"completed","signerSetDigest":ZERO,"availabilityReceipt":" "}),
    ] {
        assert!(serde_json::from_value::<QuorumSlotState>(bad).is_err());
    }
    let f = Fixture::new();
    let slot = &f.slot.checkpoint;
    assert_eq!(
        ok(serde_json::from_value::<QuorumSlotCheckpointV1>(ok(
            serde_json::to_value(slot)
        ))),
        *slot
    );
    assert!(
        serde_json::from_value::<QuorumSlotCheckpointV1>(json!([slot.body, slot.signature]))
            .is_err()
    );
    let mut epoch = ok(serde_json::to_value(&f.epoch.checkpoint));
    epoch["body"]["predecessorCheckpointId"] = json!(null);
    assert!(serde_json::from_value::<QuorumEpochCheckpointV1>(epoch).is_err());
}

#[derive(Default)]
struct Count(Cell<usize>);
impl SignOnceLedger for Count {
    fn record(&self, _: Digest32, _: &MemberId, _: Digest32) -> Result<(), AlreadySignedOther> {
        self.0.set(self.0.get() + 1);
        Ok(())
    }
}

#[test]
fn member_refuses_a_body_whose_action_preimage_differs() {
    let mut f = Fixture::new();
    let mut request = QuorumSignRequestV1 {
        body: f.proof.body.clone(),
        action_preimage: clearing(),
    };
    f.set_bound(&request.body);
    let ledger = Count::default();
    assert!(authorize_and_sign(&request, &f.context(), &seat(0), &member(2), &ledger).is_err());
    assert!(authorize_and_sign(&request, &f.context(), &seat(9), &member(1), &ledger).is_err());
    if let QuorumActionPreimageV1::ClearingRoundFinalize(action) = &mut request.action_preimage {
        action.output_manifest_root = "ff".repeat(32);
    }
    assert!(authorize_and_sign(&request, &f.context(), &seat(0), &member(1), &ledger).is_err());
    assert_eq!(ledger.0.get(), 0);
    request.action_preimage = clearing();
    let signature = ok(authorize_and_sign(
        &request,
        &f.context(),
        &seat(0),
        &member(1),
        &ledger,
    ));
    assert!(verify::valid_member(&request.body, &f.verify(), &signature));
    assert_eq!(ledger.0.get(), 1);
}

// A tiny durable single-writer test model. Production must supply its own
// transactional store. No fixture key bytes are written.
struct TestDir(PathBuf);
impl TestDir {
    fn new() -> Self {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "chio-quorum-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        ok(fs::create_dir(&dir));
        Self(dir)
    }
}
impl Drop for TestDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

struct DiskLedger<'a> {
    dir: &'a TestDir,
    interrupt: bool,
}

impl SignOnceLedger for DiskLedger<'_> {
    fn record(
        &self,
        slot: Digest32,
        id: &MemberId,
        authorization: Digest32,
    ) -> Result<(), AlreadySignedOther> {
        let name = self
            .dir
            .0
            .join(format!("{slot}-{}", hex::encode(id.as_str())));
        match OpenOptions::new().write(true).create_new(true).open(&name) {
            Ok(mut file) => {
                file.write_all(authorization.as_bytes())
                    .and_then(|()| file.sync_all())
                    .map_err(|_| AlreadySignedOther)?;
                #[cfg(unix)]
                fs::File::open(&self.dir.0)
                    .and_then(|dir| dir.sync_all())
                    .map_err(|_| AlreadySignedOther)?;
                if self.interrupt {
                    panic!("injected stop after durable record");
                }
                Ok(())
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::AlreadyExists
                    && fs::read(&name)
                        .is_ok_and(|data| data.as_slice() == authorization.as_bytes()) =>
            {
                Ok(())
            }
            Err(_) => Err(AlreadySignedOther),
        }
    }
}

fn restart(interrupt: bool) {
    let dir = TestDir::new();
    let mut f = Fixture::new();
    let mut request = QuorumSignRequestV1 {
        body: f.proof.body.clone(),
        action_preimage: clearing(),
    };
    f.set_bound(&request.body);
    let call = |f: &Fixture, request: &QuorumSignRequestV1, interrupt| {
        authorize_and_sign(
            request,
            &f.context(),
            &seat(0),
            &member(1),
            &DiskLedger {
                dir: &dir,
                interrupt,
            },
        )
    };
    if interrupt {
        let stopped =
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| call(&f, &request, true)));
        assert!(stopped.is_err());
    } else {
        ok(call(&f, &request, false));
    }
    let original = request.clone();
    let before = ok(quorum_authorization_slot_id(&request.body));
    let saved = ok(fs::read(
        dir.0
            .join(format!("{before}-{}", hex::encode(seat(0).as_str()))),
    ));
    assert_eq!(saved.as_slice(), request.body.authorization_id.as_bytes());
    let session = ok(quorum_authorization_session_id(&request.body));
    request.body.expires_at += 1;
    request.body.authorization_id = ok(request.body.recompute_authorization_id());
    f.set_bound(&request.body);
    assert_eq!(before, ok(quorum_authorization_slot_id(&request.body)));
    assert_ne!(session, ok(quorum_authorization_session_id(&request.body)));
    assert!(matches!(
        call(&f, &request, false),
        Err(QuorumSignerError::Ledger(_))
    ));
    f.set_bound(&original.body);
    ok(call(&f, &original, false));
}

#[test]
fn sign_once_record_survives_a_restart_and_refuses_a_second_authorization() {
    restart(false);
}

#[test]
fn crash_between_record_and_return_never_yields_a_second_signature() {
    restart(true);
}

#[test]
fn completed_slot_is_refused_after_a_restart() {
    let f = Fixture::new();
    let dir = TestDir::new();
    let filename = dir.0.join("checkpoint");
    let bytes = ok(wire::canonical(&f.slot.checkpoint));
    // Simulate the durable, single-assignment terminal slot. A stale
    // request still built from the old binding cannot replace that file.
    let original = bound(&f.proof.body);
    let request = ok(verify_quorum_authorization_slot_completion(
        &original,
        &f.proof,
        &f.context(),
        "archive",
        120,
    ));
    let terminal_file = |request: &VerifiedQuorumAuthorizationSlotCompletion| {
        assert_eq!(
            request.expected_bound_checkpoint_id(),
            ok(original.checkpoint_id())
        );
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&filename)
    };
    let mut file = ok(terminal_file(&request));
    ok(file.write_all(&bytes));
    ok(file.sync_all());
    drop(file);
    let reopened: QuorumSlotCheckpointV1 = ok(wire::decode(&ok(fs::read(&filename))));
    let stale = ok(verify_quorum_authorization_slot_completion(
        &original,
        &f.proof,
        &f.context(),
        "archive",
        120,
    ));
    assert!(terminal_file(&stale).is_err_and(|e| e.kind() == std::io::ErrorKind::AlreadyExists));
    assert!(verify_quorum_authorization_slot_completion(
        &reopened,
        &f.proof,
        &f.context(),
        "archive",
        120
    )
    .is_err());
    assert!(
        verify_quorum_authorization_slot_burn(&f.proof.body, &reopened, &f.trust, 120).is_err()
    );
}
