use super::*;

#[test]
fn nonce_issuer_readers_refuse_noncanonical_and_oversized_keys() -> TestResult {
    for table in [
        "admission_execution_nonce_issuances",
        "admission_execution_nonce_reservations",
    ] {
        for variant in ["uppercase", "prefix", "oversized", "receipt", "wire", "nul"] {
            let mut fixture = nonce_fixture()?;
            fixture.operation = fixture
                .fixture
                .store
                .reserve_execution_nonce_and_commit_admission(
                    &reserve_command(&fixture)?,
                    &fixture.reservation,
                    now_ms(),
                )?
                .into_operation();
            let operation_id = fixture.operation.binding().operation_id();
            assert!(fixture
                .fixture
                .store
                .load_execution_nonce_issuance(operation_id, &fixture.fixture.fence, now_ms(),)?
                .is_some());
            assert!(fixture
                .fixture
                .store
                .load_execution_nonce_reservation(operation_id, &fixture.fixture.fence, now_ms(),)?
                .is_some());
            let canonical = fixture.originals.snapshot.dispatch_key().id().to_hex();
            let stored: String = fixture.fixture.store.connection()?.query_row(
                &format!("SELECT issuer FROM {table} WHERE operation_id = ?1"),
                [operation_id.as_str()],
                |row| row.get(0),
            )?;
            assert_eq!(stored, canonical);
            assert_eq!(stored.len(), 64);
            let changed = match variant {
                "uppercase" => "A".repeat(64),
                "nul" => format!("{}\0", "a".repeat(63)),
                "prefix" => format!("0x{canonical}"),
                "receipt" => fixture.originals.signer.public_key().id().to_hex(),
                "wire" => fixture.originals.snapshot.dispatch_key().to_text(),
                _ => "a".repeat(4_130),
            };
            assert_ne!(changed, canonical);
            let expected = if variant == "receipt" {
                "nonce issuer index differs from the original Dispatch key"
            } else if table.ends_with("issuances") {
                "durable nonce issuance exceeds its storage bound"
            } else {
                "durable nonce reservation exceeds its storage bound"
            };
            let connection = fixture.fixture.store.connection()?;
            connection.execute_batch(&format!("DROP TRIGGER {table}_immutable;"))?;
            let update = format!("UPDATE {table} SET issuer = ?1");
            if variant != "receipt" {
                assert!(connection.execute(&update, [&changed]).is_err());
                connection.execute_batch("PRAGMA ignore_check_constraints = ON;")?;
            }
            assert_eq!(connection.execute(&update, [&changed])?, 1);
            connection.execute_batch("PRAGMA ignore_check_constraints = OFF;")?;
            drop(connection);
            let result = if table.ends_with("issuances") {
                fixture.fixture.store.load_execution_nonce_issuance(
                    operation_id,
                    &fixture.fixture.fence,
                    now_ms(),
                )
            } else {
                fixture.fixture.store.load_execution_nonce_reservation(
                    operation_id,
                    &fixture.fixture.fence,
                    now_ms(),
                )
            };
            let error = result
                .err()
                .ok_or("alternate issuer entered durable history")?;
            assert!(
                matches!(error, AdmissionOperationStoreError::Invariant(ref detail) if detail == expected),
                "{error}"
            );
        }
    }
    Ok(())
}

#[test]
fn nonce_issuer_storage_bounds_match_the_public_key_wire_bound() {
    // The storage index is exclusively a lowercase Dispatch KeyId, never a pk1 key.
    let predicate = "octet_length(issuer) = 64 * octet_length('0') AND length(issuer) = 64 AND instr(issuer, char(0)) = 0 AND issuer NOT GLOB '*[^0-9a-f]*'";
    for (source, count) in [
        (include_str!("../../admission_operation_nonce.sql"), 2),
        (
            include_str!("../../admission_operation_store/execution_nonce.rs"),
            1,
        ),
        (
            include_str!("../../admission_operation_store/execution_nonce/issuance/record.rs"),
            1,
        ),
    ] {
        assert_eq!(source.matches(predicate).count(), count);
    }
}
