//! S-3 purchase standing. The purchase record verifies only under the
//! pinned Subject purchase-record key and the reservation receipt only
//! under the pinned FindingPool reservation key. Capture renews the current
//! status of each authority separately; success under one never stands in
//! for the other.

use std::sync::Arc;

use chio_core_types::canonical::canonical_json_bytes_zeroizing;
use chio_core_types::crypto::{AuthorityRole, DisjointRoleKeys, PublicKey};
use chio_core_types::receipt::lineage::SignedBodyRef;
use chio_finding::{
    verify_signed_purchase_record, FindingPurchaseRecord, SignedFindingPurchaseRecord,
};
use chio_kernel::finding_denial::FindingDenial;
use chio_kernel::finding_purchase::{
    FindingPoolFunding, PurchaseSubjectUse, VerifiedFindingPurchase,
};
use chio_kernel::ToolCallRequest;
use chio_open_market::bidding::{ReservationReceipt, VerifiedReservationReceipt};
use chio_security_types::clock::Clock;
use chio_store_sqlite::SqliteFindingMarketStore;

use super::{OriginalCaller, OriginalPurchase, TrustedPurchaseAuthority};
use chio_kernel::finding_purchase::FindingCallerBinding;

/// One of the two independently pinned purchase authorities.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::trust_control) enum PurchaseAuthority {
    /// Subject signer of the purchase record, bound to the configured
    /// purchase authority.
    PurchaseRecord,
    /// FindingPool signer of the reservation receipt.
    Reservation,
}

/// Current-status source for the two purchase authorities.
pub(in crate::trust_control) trait PurchaseAuthorityStatus:
    Send + Sync
{
    /// Refuse unless `authority` holds a fresh current status at `now`. An
    /// unavailable reading refuses.
    fn require_current(&self, authority: PurchaseAuthority, now: u64) -> Result<(), FindingDenial>;
}

/// Grant a capture only when both authorities are current, each on its own
/// reading.
pub(in crate::trust_control) fn authorize_purchase_capture(
    status: &dyn PurchaseAuthorityStatus,
    now: u64,
) -> Result<(), FindingDenial> {
    for authority in [
        PurchaseAuthority::PurchaseRecord,
        PurchaseAuthority::Reservation,
    ] {
        status.require_current(authority, now)?;
    }
    Ok(())
}

/// The two pinned purchase authority keys. The purchase-record key comes
/// from the configured purchase authority, never from the buyer.
#[derive(Clone)]
pub(in crate::trust_control) struct PurchaseAuthorityPins {
    purchase_record: PublicKey,
    reservation: PublicKey,
}

impl PurchaseAuthorityPins {
    pub(in crate::trust_control) fn new(
        purchase_record: PublicKey,
        reservation: PublicKey,
    ) -> Result<Self, FindingDenial> {
        if purchase_record.id() == reservation.id() {
            return Err(FindingDenial::authority_invalid(
                "purchase record and reservation authorities must be distinct keys",
            ));
        }
        Ok(Self {
            purchase_record,
            reservation,
        })
    }

    fn single(role: AuthorityRole, key: &PublicKey) -> Result<DisjointRoleKeys, FindingDenial> {
        DisjointRoleKeys::from_pins([(role, key.clone())])
            .map_err(|_| FindingDenial::authority_invalid("purchase authority pin is invalid"))
    }

    /// Verify a purchase record under the Subject purchase-record pin only.
    pub(in crate::trust_control) fn verify_purchase_record(
        &self,
        record: &SignedFindingPurchaseRecord,
    ) -> Result<(), FindingDenial> {
        let keys = Self::single(AuthorityRole::Subject, &self.purchase_record)?;
        verify_signed_purchase_record(record, &self.purchase_record.id(), &keys).map_err(|_| {
            FindingDenial::authority_invalid("purchase record is not signed by the purchase pin")
        })
    }

    /// Verify a reservation receipt under the FindingPool reservation pin
    /// only.
    pub(in crate::trust_control) fn verify_reservation(
        &self,
        receipt: &chio_open_market::bidding::SignedReservationReceipt,
    ) -> Result<VerifiedReservationReceipt, FindingDenial> {
        let keys = Self::single(AuthorityRole::FindingPool, &self.reservation)?;
        VerifiedReservationReceipt::from_signed(receipt, &self.reservation.id(), &keys).map_err(
            |_| {
                FindingDenial::authority_invalid("reservation is not signed by the reservation pin")
            },
        )
    }

    /// Load the retained purchase record by its body ref and verify it.
    pub(in crate::trust_control) fn load_purchase_record(
        &self,
        store: &SqliteFindingMarketStore,
        record_ref: &SignedBodyRef,
    ) -> Result<SignedFindingPurchaseRecord, FindingDenial> {
        let record = store
            .get_signed_artifact::<FindingPurchaseRecord>(record_ref)
            .map_err(|_| FindingDenial::unavailable("purchase record store is unavailable"))?
            .ok_or_else(|| FindingDenial::unavailable("purchase record is not retained"))?;
        self.verify_purchase_record(&record)?;
        Ok(record)
    }

    /// Load the retained reservation receipt by its body ref and verify it.
    pub(in crate::trust_control) fn load_reservation(
        &self,
        store: &SqliteFindingMarketStore,
        reservation_ref: &SignedBodyRef,
    ) -> Result<VerifiedReservationReceipt, FindingDenial> {
        let receipt = store
            .get_signed_artifact::<ReservationReceipt>(reservation_ref)
            .map_err(|_| FindingDenial::unavailable("reservation store is unavailable"))?
            .ok_or_else(|| FindingDenial::unavailable("reservation receipt is not retained"))?;
        self.verify_reservation(&receipt)
    }
}

/// The authenticated terms of one purchase operation, retained by the host
/// and selected by an exact canonical match on the kernel's request. The
/// admission, tenant and durable operation come from the kernel's caller
/// binding. The reservation is read back by ref under its own pin, and once
/// a purchase record exists it is read back by ref under the purchase pin.
pub(in crate::trust_control) struct RetainedPurchaseOriginal {
    pub request: ToolCallRequest,
    pub buyer: PublicKey,
    pub purchase: VerifiedFindingPurchase,
    pub payer: PublicKey,
    pub funding: FindingPoolFunding,
    pub bid_request_ref: SignedBodyRef,
    pub accepted_bid_ref: SignedBodyRef,
    pub venue_admission_ref: SignedBodyRef,
    pub reservation_ref: SignedBodyRef,
    pub purchase_record_ref: Option<SignedBodyRef>,
}

/// Store-backed trusted purchase authority for one operation.
pub(in crate::trust_control) struct StorePurchaseAuthority {
    original: RetainedPurchaseOriginal,
    pins: PurchaseAuthorityPins,
    store: SqliteFindingMarketStore,
    status: Arc<dyn PurchaseAuthorityStatus>,
    clock: Arc<dyn Clock>,
}

impl StorePurchaseAuthority {
    pub(in crate::trust_control) fn new(
        original: RetainedPurchaseOriginal,
        pins: PurchaseAuthorityPins,
        store: SqliteFindingMarketStore,
        status: Arc<dyn PurchaseAuthorityStatus>,
        clock: Arc<dyn Clock>,
    ) -> Self {
        Self {
            original,
            pins,
            store,
            status,
            clock,
        }
    }

    /// The retained reservation must name this purchase's reservation and
    /// amount.
    fn check_reservation(&self) -> Result<(), FindingDenial> {
        let reservation = self
            .pins
            .load_reservation(&self.store, &self.original.reservation_ref)?;
        let purchase = &self.original.purchase;
        if reservation.receipt_id() != purchase.reservation_id
            || reservation.reserved_amount() != &purchase.accepted_price
        {
            return Err(FindingDenial::binding_mismatch(
                "retained reservation does not bind this purchase",
            ));
        }
        Ok(())
    }

    /// A retained purchase record must name this purchase's terms.
    fn check_purchase_record(&self, record_ref: &SignedBodyRef) -> Result<(), FindingDenial> {
        let record = self.pins.load_purchase_record(&self.store, record_ref)?;
        let body = &record.body;
        let original = &self.original;
        let purchase = &original.purchase;
        if body.purchase_intent_id != purchase.purchase_intent_id
            || body.authoritative_payment_operation_id
                != purchase.authoritative_payment_operation_id
            || body.finding_id != purchase.finding_id
            || body.listing_id != purchase.listing_id
            || body.accepted_price != purchase.accepted_price
            || body.payer != original.payer.id()
            || body.buyer != original.buyer.id()
            || body.accepted_bid_ref != original.accepted_bid_ref
            || body.venue_admission_ref != original.venue_admission_ref
        {
            return Err(FindingDenial::binding_mismatch(
                "retained purchase record does not bind this purchase",
            ));
        }
        Ok(())
    }
}

impl TrustedPurchaseAuthority for StorePurchaseAuthority {
    fn original<'a>(
        &'a self,
        caller: FindingCallerBinding<'a>,
        usage: PurchaseSubjectUse,
    ) -> Result<OriginalPurchase<'a>, FindingDenial> {
        // One operation asks for both uses: fresh verification before the
        // status proof is attached and historical funding and capture after.
        let original = &self.original;
        // Include per-attempt proofs: the retained terms belong only to the
        // exact request the kernel authenticated.
        let retained = canonical_json_bytes_zeroizing(&original.request)
            .map_err(|_| FindingDenial::unavailable("retained finding request unavailable"))?;
        let supplied = canonical_json_bytes_zeroizing(caller.request)
            .map_err(|_| FindingDenial::carrier_invalid("invalid finding request"))?;
        if retained.as_slice() != supplied.as_slice() {
            return Err(FindingDenial::binding_mismatch(
                "no retained purchase terms for this request",
            ));
        }
        self.check_reservation()?;
        if let Some(record_ref) = &original.purchase_record_ref {
            self.check_purchase_record(record_ref)?;
        }
        Ok(OriginalPurchase {
            caller: OriginalCaller {
                binding: caller,
                buyer: &original.buyer,
            },
            usage,
            purchase: &original.purchase,
            payer: &original.payer,
            funding: &original.funding,
            bid_request_ref: original.bid_request_ref,
            accepted_bid_ref: original.accepted_bid_ref,
            venue_admission_ref: original.venue_admission_ref,
        })
    }

    fn authorize_capture(
        &self,
        original: &OriginalPurchase<'_>,
        now_unix_secs: u64,
    ) -> Result<(), FindingDenial> {
        if original.purchase != &self.original.purchase {
            return Err(FindingDenial::binding_mismatch(
                "capture names another purchase",
            ));
        }
        self.check_reservation()?;
        authorize_purchase_capture(self.status.as_ref(), now_unix_secs)
    }

    fn clock(&self) -> &dyn Clock {
        self.clock.as_ref()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chio_core_types::capability::scope::MonetaryAmount;
    use chio_core_types::crypto::{Keypair, RoleSigner};
    use chio_finding::{derive_purchase_key, FINDING_PURCHASE_RECORD_SCHEMA_V1};
    use chio_kernel::finding_denial::FindingDenialCode;
    use chio_open_market::bidding::{SignedReservationReceipt, RESERVATION_RECEIPT_SCHEMA};
    use std::collections::BTreeSet;
    use std::sync::Mutex;

    type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

    fn record_body(buyer: &PublicKey, payer: &PublicKey) -> TestResult<FindingPurchaseRecord> {
        let accepted_bid_ref = SignedBodyRef::from_hex(&"a".repeat(64))?;
        let operation = "payment-operation-42".to_owned();
        Ok(FindingPurchaseRecord {
            schema: FINDING_PURCHASE_RECORD_SCHEMA_V1.to_owned(),
            purchase_key: derive_purchase_key(&accepted_bid_ref, &operation),
            purchase_intent_id: "purchase-intent-42".to_owned(),
            authoritative_payment_operation_id: operation,
            buyer: buyer.id(),
            payer: payer.id(),
            finding_id: "b".repeat(64),
            listing_id: "finding-listing-01".to_owned(),
            accepted_bid_ref,
            venue_admission_ref: SignedBodyRef::from_hex(&"c".repeat(64))?,
            accepted_price: MonetaryAmount {
                units: 450,
                currency: "USD".to_owned(),
            },
            realized_spend: MonetaryAmount {
                units: 450,
                currency: "USD".to_owned(),
            },
            seller_backing_ref: SignedBodyRef::from_hex(&"d".repeat(64))?,
            encumbrance_id: "encumbrance-42".to_owned(),
            delivery_receipt_id: "delivery-receipt-42".to_owned(),
            payment_reference: "rail:venue-ledger:payment-42".to_owned(),
            payout_destination: "0x1111111111111111111111111111111111111111".to_owned(),
            recorded_at: 1_750_000_000,
        })
    }

    fn reservation_body() -> ReservationReceipt {
        ReservationReceipt {
            schema: RESERVATION_RECEIPT_SCHEMA.to_owned(),
            receipt_id: "reservation-42".to_owned(),
            agent_id: "agent".to_owned(),
            listing_id: "finding-listing-01".to_owned(),
            ask_digest: "e".repeat(64),
            reserved_amount: MonetaryAmount {
                units: 450,
                currency: "USD".to_owned(),
            },
        }
    }

    struct Keys {
        record: Arc<Keypair>,
        reservation: Arc<Keypair>,
        pins: PurchaseAuthorityPins,
    }

    fn keys() -> TestResult<Keys> {
        let record = Arc::new(Keypair::generate());
        let reservation = Arc::new(Keypair::generate());
        let pins = PurchaseAuthorityPins::new(record.public_key(), reservation.public_key())
            .map_err(|error| format!("{error}"))?;
        Ok(Keys {
            record,
            reservation,
            pins,
        })
    }

    #[test]
    fn reservation_key_cannot_authorize_purchase_record() -> TestResult {
        let keys = keys()?;
        let buyer = Keypair::generate().public_key();
        let payer = Keypair::generate().public_key();
        let genuine = SignedFindingPurchaseRecord::sign(
            record_body(&buyer, &payer)?,
            &RoleSigner::new(AuthorityRole::Subject, keys.record.clone()),
        )?;
        assert!(keys.pins.verify_purchase_record(&genuine).is_ok());
        let forged = SignedFindingPurchaseRecord::sign(
            record_body(&buyer, &payer)?,
            &RoleSigner::new(AuthorityRole::Subject, keys.reservation.clone()),
        )?;
        assert!(matches!(keys.pins.verify_purchase_record(&forged),
            Err(denial) if denial.code() == FindingDenialCode::AuthorityInvalid));
        Ok(())
    }

    #[test]
    fn record_key_cannot_authorize_reservation() -> TestResult {
        let keys = keys()?;
        let genuine = SignedReservationReceipt::sign(
            reservation_body(),
            &RoleSigner::new(AuthorityRole::FindingPool, keys.reservation.clone()),
        )?;
        assert!(keys.pins.verify_reservation(&genuine).is_ok());
        let forged = SignedReservationReceipt::sign(
            reservation_body(),
            &RoleSigner::new(AuthorityRole::FindingPool, keys.record.clone()),
        )?;
        assert!(matches!(keys.pins.verify_reservation(&forged),
            Err(denial) if denial.code() == FindingDenialCode::AuthorityInvalid));
        assert!(
            PurchaseAuthorityPins::new(keys.record.public_key(), keys.record.public_key()).is_err()
        );
        Ok(())
    }

    /// Status source that records each reading and refuses the listed
    /// authorities.
    struct Status {
        refused: BTreeSet<u8>,
        unavailable: bool,
        read: Mutex<Vec<PurchaseAuthority>>,
    }

    fn tag(authority: PurchaseAuthority) -> u8 {
        match authority {
            PurchaseAuthority::PurchaseRecord => 0,
            PurchaseAuthority::Reservation => 1,
        }
    }

    impl PurchaseAuthorityStatus for Status {
        fn require_current(
            &self,
            authority: PurchaseAuthority,
            _now: u64,
        ) -> Result<(), FindingDenial> {
            if let Ok(mut read) = self.read.lock() {
                read.push(authority);
            }
            if self.unavailable {
                return Err(FindingDenial::unavailable("status source unavailable"));
            }
            if self.refused.contains(&tag(authority)) {
                return Err(FindingDenial::stale_or_superseded("authority revoked"));
            }
            Ok(())
        }
    }

    fn status(refused: &[PurchaseAuthority], unavailable: bool) -> Status {
        Status {
            refused: refused.iter().copied().map(tag).collect(),
            unavailable,
            read: Mutex::new(Vec::new()),
        }
    }

    #[test]
    fn each_purchase_authority_must_be_current() {
        for revoked in [
            PurchaseAuthority::PurchaseRecord,
            PurchaseAuthority::Reservation,
        ] {
            let source = status(&[revoked], false);
            assert!(authorize_purchase_capture(&source, 60).is_err());
        }
        let source = status(&[], true);
        assert!(matches!(authorize_purchase_capture(&source, 60),
            Err(denial) if denial.code() == FindingDenialCode::Unavailable));
    }

    #[test]
    fn capture_proceeds_when_both_authorities_are_current() -> TestResult {
        let source = status(&[], false);
        authorize_purchase_capture(&source, 60).map_err(|error| format!("{error}"))?;
        let read = source
            .read
            .lock()
            .map_err(|_| "status reading log is poisoned")?;
        assert_eq!(
            read.as_slice(),
            &[
                PurchaseAuthority::PurchaseRecord,
                PurchaseAuthority::Reservation
            ]
        );
        Ok(())
    }
}
