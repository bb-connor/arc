//! One sequenced test; `support` records what splitting it needs first.

use std::collections::BTreeSet;
use std::error::Error;
use std::time::{SystemTime, UNIX_EPOCH};

use chio_core_types::crypto::Keypair;
use chio_core_types::receipt::lineage::SignedExportEnvelope;
use chio_core_types::{canonical_json_bytes, sha256_hex};
use chio_finding::{
    compute_finding_id, sign_finding, Finding, FindingDescriptor, FindingEvidenceClass,
    FindingGuaranteeClass, FindingOutcomeClass, FINDING_SCHEMA_V1,
};
use chio_finding_market_store_postgres::HostedDomainUse;
use chio_finding_market_store_postgres::{
    HostedAggregateKind, HostedCapabilityAdmissionOutcome, HostedDomainWrite, HostedJobState,
    HostedJobWriteOutcome, HostedMarketDomainArtifact, HostedMarketDomainEvent,
    HostedMarketDomainEventKind, HostedMarketStoreError, HostedPrincipalRole, HostedTenantId,
    HostedTenantLimits, PostgresFindingMarketMigrator, PostgresFindingMarketStore,
};
use sqlx::Row as _;

#[path = "postgres_store/domain_fixtures.rs"]
mod domain_fixtures;
mod support;

use support::{
    assert_admission_and_accounting_invariants, assert_admission_binds_its_request,
    assert_atomic_purchase_recovery, assert_catalog_retractions,
    assert_concurrent_duplicates_replay, assert_disabled_tenant_blocks_worker_transitions,
    assert_forged_job_digest_rejected, assert_multi_replica_leases_and_shutdown_refunds,
    assert_paged_aggregate_history, assert_prior_release_writes_keep_accumulators,
    assert_tenant_disablement_serializes, assert_worker_job_boundary, migrate_fixture,
};

#[tokio::test]
async fn tenant_isolation_exact_replay_and_lease_recovery() -> Result<(), Box<dyn Error>> {
    let database_url = std::env::var("CHIO_TEST_POSTGRES_URL")?;
    let migrator_url = std::env::var("CHIO_TEST_POSTGRES_MIGRATOR_URL")?;
    let runtime_url = std::env::var("CHIO_TEST_POSTGRES_RUNTIME_URL")?;
    let worker_url = std::env::var("CHIO_TEST_POSTGRES_WORKER_URL")?;
    let admin_pool = sqlx::PgPool::connect(&database_url).await?;
    let database_name: String = sqlx::query_scalar("SELECT current_database()")
        .fetch_one(&admin_pool)
        .await?;
    if matches!(
        database_name.as_str(),
        "postgres" | "template0" | "template1"
    ) {
        return Err(std::io::Error::other(
            "postgres integration tests require a dedicated non-system database",
        )
        .into());
    }
    sqlx::raw_sql(
        r#"
        DROP SCHEMA IF EXISTS public CASCADE;
        CREATE SCHEMA public;
        REVOKE ALL ON SCHEMA public FROM PUBLIC;
        "#,
    )
    .execute(&admin_pool)
    .await?;
    sqlx::raw_sql(
        r#"
        DO $role$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'chio_market_migrator_test') THEN
                CREATE ROLE chio_market_migrator_test LOGIN PASSWORD 'test-only-password'
                    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
            END IF;
            ALTER ROLE chio_market_migrator_test LOGIN PASSWORD 'test-only-password'
                NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION BYPASSRLS;
            EXECUTE format(
                'REVOKE CREATE, TEMPORARY ON DATABASE %I FROM chio_market_migrator_test',
                current_database()
            );
        END
        $role$;
        GRANT USAGE, CREATE ON SCHEMA public TO chio_market_migrator_test;
        "#,
    )
    .execute(&admin_pool)
    .await?;
    migrate_fixture(&admin_pool, &migrator_url).await?;
    sqlx::raw_sql(
        r#"
        DO $role$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'chio_market_runtime_test') THEN
                CREATE ROLE chio_market_runtime_test LOGIN PASSWORD 'test-only-password'
                    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
            END IF;
            ALTER ROLE chio_market_runtime_test LOGIN PASSWORD 'test-only-password'
                NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
            EXECUTE format(
                'REVOKE TEMPORARY ON DATABASE %I FROM PUBLIC',
                current_database()
            );
            EXECUTE format(
                'REVOKE CREATE, TEMPORARY ON DATABASE %I FROM chio_market_runtime_test',
                current_database()
            );
        END
        $role$;
        GRANT USAGE ON SCHEMA public TO chio_market_runtime_test;
        GRANT SELECT ON _sqlx_migrations TO chio_market_runtime_test;
        REVOKE ALL ON chio_finding_market_tenants, chio_finding_market_jobs,
            chio_finding_market_principals, chio_finding_market_api_keys,
            chio_finding_market_dpop_nonces, chio_finding_market_dpop_admission_state,
            chio_finding_market_capability_uses,
            chio_finding_market_capability_request_admissions,
            chio_finding_market_security_events, chio_finding_market_aggregate_events,
            chio_finding_market_aggregate_heads,
            chio_finding_market_spend_reservations,
            chio_finding_market_spend_periods,
            chio_finding_market_domain_event_contracts,
            chio_finding_market_domain_projections,
            chio_finding_market_principal_key_overlaps,
            chio_finding_market_authority_state
            FROM chio_market_runtime_test;
        GRANT SELECT, INSERT, UPDATE ON chio_finding_market_tenants TO chio_market_runtime_test;
        GRANT SELECT, INSERT, UPDATE ON chio_finding_market_jobs TO chio_market_runtime_test;
        GRANT SELECT ON chio_finding_market_principals TO chio_market_runtime_test;
        GRANT SELECT, INSERT, UPDATE ON chio_finding_market_api_keys TO chio_market_runtime_test;
        GRANT SELECT, INSERT, DELETE ON chio_finding_market_dpop_nonces TO chio_market_runtime_test;
        GRANT SELECT, INSERT, UPDATE ON chio_finding_market_dpop_admission_state TO chio_market_runtime_test;
        GRANT SELECT, INSERT, UPDATE, DELETE ON chio_finding_market_capability_uses TO chio_market_runtime_test;
        GRANT SELECT, INSERT, DELETE ON chio_finding_market_capability_request_admissions TO chio_market_runtime_test;
        GRANT SELECT, INSERT ON chio_finding_market_security_events TO chio_market_runtime_test;
        GRANT SELECT ON chio_finding_market_aggregate_events TO chio_market_runtime_test;
        GRANT SELECT ON chio_finding_market_aggregate_heads TO chio_market_runtime_test;
        GRANT SELECT, INSERT, UPDATE ON chio_finding_market_spend_reservations TO chio_market_runtime_test;
        GRANT SELECT ON chio_finding_market_spend_periods TO chio_market_runtime_test;
        GRANT SELECT ON chio_finding_market_domain_event_contracts,
            chio_finding_market_domain_projections,
            chio_finding_market_principal_key_overlaps,
            chio_finding_market_authority_state
            TO chio_market_runtime_test;
        GRANT EXECUTE ON FUNCTION chio_finding_market_append_domain_event(
            TEXT, TEXT, TEXT, BIGINT, TEXT, TEXT, TEXT, TEXT, TEXT, BYTEA, TEXT, BIGINT
        ) TO chio_market_runtime_test;
        GRANT EXECUTE ON FUNCTION chio_finding_market_claim_jobs(TEXT, TEXT, BIGINT, BIGINT),
            chio_finding_market_renew_job_lease(TEXT, TEXT, TEXT, BIGINT, BIGINT),
            chio_finding_market_complete_job(TEXT, TEXT, TEXT, BIGINT, TEXT, BYTEA),
            chio_finding_market_fail_job(TEXT, TEXT, TEXT, BIGINT, TEXT, BIGINT),
            chio_finding_market_relinquish_job_lease(TEXT, TEXT, TEXT, BIGINT),
            chio_finding_market_exhaust_job(TEXT, TEXT, TEXT, BIGINT, TEXT)
            TO chio_market_runtime_test;
        "#,
    )
    .execute(&admin_pool)
    .await?;
    sqlx::raw_sql(
        r#"
        DO $role$
        BEGIN
            IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'chio_market_worker_test') THEN
                CREATE ROLE chio_market_worker_test LOGIN PASSWORD 'test-only-password'
                    NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
            END IF;
            ALTER ROLE chio_market_worker_test LOGIN PASSWORD 'test-only-password'
                NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOREPLICATION NOBYPASSRLS;
            EXECUTE format(
                'REVOKE CREATE, TEMPORARY ON DATABASE %I FROM chio_market_worker_test',
                current_database()
            );
        END
        $role$;
        GRANT USAGE ON SCHEMA public TO chio_market_worker_test;
        GRANT SELECT ON _sqlx_migrations, chio_finding_market_tenants
            TO chio_market_worker_test;
        GRANT SELECT ON chio_finding_market_jobs TO chio_market_worker_test;
        GRANT EXECUTE ON FUNCTION chio_finding_market_claim_jobs(TEXT, TEXT, BIGINT, BIGINT),
            chio_finding_market_renew_job_lease(TEXT, TEXT, TEXT, BIGINT, BIGINT),
            chio_finding_market_complete_job(TEXT, TEXT, TEXT, BIGINT, TEXT, BYTEA),
            chio_finding_market_fail_job(TEXT, TEXT, TEXT, BIGINT, TEXT, BIGINT),
            chio_finding_market_relinquish_job_lease(TEXT, TEXT, TEXT, BIGINT),
            chio_finding_market_exhaust_job(TEXT, TEXT, TEXT, BIGINT, TEXT)
            TO chio_market_worker_test;
        "#,
    )
    .execute(&admin_pool)
    .await?;
    let runtime_pool = sqlx::PgPool::connect(&runtime_url).await?;
    let store =
        PostgresFindingMarketStore::from_pool_for_integration_tests(runtime_pool.clone(), 8);
    store
        .verify_runtime_boundary_for_integration_tests()
        .await?;
    let worker_pool = sqlx::PgPool::connect(&worker_url).await?;
    let worker_store =
        PostgresFindingMarketStore::from_pool_for_integration_tests(worker_pool.clone(), 8);
    worker_store
        .verify_worker_boundary_for_integration_tests()
        .await?;
    let migration_ledger_tamper = sqlx::query("DELETE FROM _sqlx_migrations WHERE version = 1")
        .execute(&runtime_pool)
        .await;
    assert!(migration_ledger_tamper.is_err());

    sqlx::raw_sql(
        "GRANT UPDATE ON chio_finding_market_aggregate_events TO chio_market_runtime_test",
    )
    .execute(&admin_pool)
    .await?;
    assert!(matches!(
        store.verify_runtime_boundary_for_integration_tests().await,
        Err(HostedMarketStoreError::Configuration)
    ));
    sqlx::raw_sql(
        "REVOKE UPDATE ON chio_finding_market_aggregate_events FROM chio_market_runtime_test",
    )
    .execute(&admin_pool)
    .await?;
    store
        .verify_runtime_boundary_for_integration_tests()
        .await?;

    sqlx::raw_sql(
        "CREATE ROLE chio_market_runtime_parent NOLOGIN; GRANT chio_market_runtime_parent TO chio_market_runtime_test",
    )
    .execute(&admin_pool)
    .await?;
    assert!(matches!(
        store.verify_runtime_boundary_for_integration_tests().await,
        Err(HostedMarketStoreError::Configuration)
    ));
    sqlx::raw_sql(
        "REVOKE chio_market_runtime_parent FROM chio_market_runtime_test; DROP ROLE chio_market_runtime_parent",
    )
    .execute(&admin_pool)
    .await?;
    store
        .verify_runtime_boundary_for_integration_tests()
        .await?;

    sqlx::raw_sql(
        "DROP POLICY IF EXISTS chio_finding_market_tenants_drift_probe ON chio_finding_market_tenants; CREATE POLICY chio_finding_market_tenants_drift_probe ON chio_finding_market_tenants USING (TRUE) WITH CHECK (TRUE)",
    )
    .execute(&admin_pool)
    .await?;
    assert!(matches!(
        store.verify_runtime_boundary_for_integration_tests().await,
        Err(HostedMarketStoreError::Configuration)
    ));
    sqlx::raw_sql(
        "DROP POLICY chio_finding_market_tenants_drift_probe ON chio_finding_market_tenants",
    )
    .execute(&admin_pool)
    .await?;
    store
        .verify_runtime_boundary_for_integration_tests()
        .await?;
    sqlx::raw_sql(
        r#"
        DROP POLICY chio_finding_market_tenants_tenant_isolation
            ON chio_finding_market_tenants;
        CREATE POLICY chio_finding_market_tenants_tenant_isolation
            ON chio_finding_market_tenants
            USING (
                tenant_id = NULLIF(current_setting('chio.tenant_id', TRUE), '')
                OR TRUE
            )
            WITH CHECK (
                tenant_id = NULLIF(current_setting('chio.tenant_id', TRUE), '')
                OR TRUE
            );
        "#,
    )
    .execute(&admin_pool)
    .await?;
    assert!(matches!(
        store.verify_runtime_boundary_for_integration_tests().await,
        Err(HostedMarketStoreError::Configuration)
    ));
    sqlx::raw_sql(
        r#"
        DROP POLICY chio_finding_market_tenants_tenant_isolation
            ON chio_finding_market_tenants;
        CREATE POLICY chio_finding_market_tenants_tenant_isolation
            ON chio_finding_market_tenants
            USING (
                tenant_id = NULLIF(current_setting('chio.tenant_id', TRUE), '')
            )
            WITH CHECK (
                tenant_id = NULLIF(current_setting('chio.tenant_id', TRUE), '')
            );
        "#,
    )
    .execute(&admin_pool)
    .await?;
    store
        .verify_runtime_boundary_for_integration_tests()
        .await?;

    let nonce = SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
    let tenant_a = HostedTenantId::new(format!("integration-a-{nonce}"))?;
    let tenant_b = HostedTenantId::new(format!("integration-b-{nonce}"))?;
    let concurrency_tenant = HostedTenantId::new(format!("integration-concurrency-{nonce}"))?;
    let tenant_limits = HostedTenantLimits::new(1, 8, 10_000, "integration-revision-1")?;
    store
        .register_tenant(&tenant_a, &tenant_limits, 1_700_000_000)
        .await?;
    store
        .register_tenant(&tenant_b, &tenant_limits, 1_700_000_000)
        .await?;
    store
        .register_tenant(
            &concurrency_tenant,
            &HostedTenantLimits::new(3, 8, 10_000, "integration-concurrency-revision-1")?,
            1_700_000_000,
        )
        .await?;
    assert_worker_job_boundary(&worker_pool, &tenant_a).await?;
    assert_tenant_disablement_serializes(&store, &runtime_pool, &tenant_a).await?;
    assert_disabled_tenant_blocks_worker_transitions(&store, &worker_pool, nonce).await?;
    store
        .verify_tenant_limits(&tenant_a, &tenant_limits)
        .await?;
    assert!(matches!(
        store
            .register_tenant(
                &tenant_a,
                &HostedTenantLimits::new(2, 8, 10_000, "integration-revision-1")?,
                1_700_000_000,
            )
            .await,
        Err(HostedMarketStoreError::Conflict)
    ));
    assert_eq!(
        store
            .reserve_monthly_spend(&tenant_a, "purchase-spend-1", 6_000)
            .await?,
        HostedJobWriteOutcome::Inserted
    );
    assert_eq!(
        store
            .reserve_monthly_spend(&tenant_a, "purchase-spend-1", 6_000)
            .await?,
        HostedJobWriteOutcome::ExactReplay
    );
    assert!(matches!(
        store
            .reserve_monthly_spend(&tenant_a, "purchase-spend-2", 4_001)
            .await,
        Err(HostedMarketStoreError::Capacity)
    ));
    assert_eq!(
        store
            .commit_monthly_spend(&tenant_a, "purchase-spend-1")
            .await?,
        HostedJobWriteOutcome::Inserted
    );
    assert_eq!(
        store
            .commit_monthly_spend(&tenant_a, "purchase-spend-1")
            .await?,
        HostedJobWriteOutcome::ExactReplay
    );
    assert!(matches!(
        store
            .reserve_monthly_spend(&tenant_a, "purchase-spend-1", 6_000)
            .await,
        Err(HostedMarketStoreError::Conflict)
    ));
    assert!(matches!(
        store
            .release_monthly_spend(&tenant_a, "purchase-spend-1")
            .await,
        Err(HostedMarketStoreError::Conflict)
    ));
    let committed_spend = store
        .monthly_spend_reservation(&tenant_a, "purchase-spend-1")
        .await?
        .ok_or("monthly spend reservation missing")?;
    assert_eq!(
        committed_spend.state,
        chio_finding_market_store_postgres::HostedSpendState::Committed
    );
    let period_from_database_timestamp: String = sqlx::query_scalar(
        "SELECT to_char(to_timestamp($1::double precision) AT TIME ZONE 'UTC', 'YYYY-MM')",
    )
    .bind(i64::try_from(committed_spend.created_at)?)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(
        committed_spend.billing_period,
        period_from_database_timestamp
    );
    let database_now: i64 =
        sqlx::query_scalar("SELECT FLOOR(EXTRACT(EPOCH FROM CURRENT_TIMESTAMP))::BIGINT")
            .fetch_one(&admin_pool)
            .await?;
    assert!(committed_spend.created_at <= u64::try_from(database_now)?);
    assert!(committed_spend.updated_at >= committed_spend.created_at);
    assert!(store
        .monthly_spend_reservation(&tenant_b, "purchase-spend-1")
        .await?
        .is_none());
    store
        .reserve_monthly_spend(&tenant_a, "purchase-spend-release", 4_000)
        .await?;
    assert_eq!(
        store
            .release_monthly_spend(&tenant_a, "purchase-spend-release")
            .await?,
        HostedJobWriteOutcome::Inserted
    );
    assert_eq!(
        store
            .release_monthly_spend(&tenant_a, "purchase-spend-release")
            .await?,
        HostedJobWriteOutcome::ExactReplay
    );
    assert_eq!(
        store
            .reserve_monthly_spend(&tenant_a, "purchase-spend-after-release", 4_000,)
            .await?,
        HostedJobWriteOutcome::Inserted
    );

    let unscoped_tenant_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM chio_finding_market_tenants")
            .fetch_one(&runtime_pool)
            .await?;
    assert_eq!(
        unscoped_tenant_count, 0,
        "tenant registry must require tenant context"
    );
    let mut tenant_a_transaction = runtime_pool.begin().await?;
    sqlx::query("SELECT set_config('chio.tenant_id', $1, TRUE)")
        .bind(tenant_a.as_str())
        .execute(&mut *tenant_a_transaction)
        .await?;
    let cross_tenant_update =
        sqlx::query("UPDATE chio_finding_market_tenants SET enabled = FALSE WHERE tenant_id = $1")
            .bind(tenant_b.as_str())
            .execute(&mut *tenant_a_transaction)
            .await?;
    assert_eq!(cross_tenant_update.rows_affected(), 0);
    tenant_a_transaction.rollback().await?;

    // No principal exists yet, so every lookup refuses (fail closed).
    let buyer_capability_key = Keypair::from_seed(&[88_u8; 32]).public_key().id();
    let rotated_capability_key = Keypair::from_seed(&[86_u8; 32]).public_key().id();
    assert!(store.get_principal(&tenant_a, "buyer-a").await?.is_none());
    assert!(store
        .get_principal_by_capability_key(&tenant_a, &buyer_capability_key, 1_700_000_050)
        .await?
        .is_none());
    assert!(matches!(
        store
            .put_api_key(
                &tenant_a,
                "key-without-principal",
                "buyer-a",
                &"c".repeat(64),
                &["finding.purchase".to_owned()]
                    .into_iter()
                    .collect::<BTreeSet<_>>(),
                1_700_000_000,
                1_700_003_600,
                None,
                1_700_000_000,
            )
            .await,
        Err(HostedMarketStoreError::NotFound)
    ));
    // The runtime role has no principal write path; provisioning needs a card.
    let mut runtime_insert = runtime_pool.begin().await?;
    sqlx::query("SELECT set_config('chio.tenant_id', $1, TRUE)")
        .bind(tenant_a.as_str())
        .execute(&mut *runtime_insert)
        .await?;
    let unprovisioned_insert = sqlx::query(
        "INSERT INTO chio_finding_market_principals (tenant_id, principal_id, role, capability_key_id, enabled, created_at, updated_at) VALUES ($1, 'buyer-a', 'buyer', $2, TRUE, 1700000000, 1700000000)",
    )
    .bind(tenant_a.as_str())
    .bind(rotated_capability_key.to_hex())
    .execute(&mut *runtime_insert)
    .await;
    assert!(unprovisioned_insert.is_err());
    runtime_insert.rollback().await?;
    // Out-of-band provisioning stands in for the card: the current key plus
    // the previous key's rotation window.
    sqlx::query(
        "INSERT INTO chio_finding_market_principals (tenant_id, principal_id, role, capability_key_id, enabled, created_at, updated_at) VALUES ($1, 'buyer-a', 'buyer', $2, TRUE, 1700000000, 1700000010)",
    )
    .bind(tenant_a.as_str())
    .bind(rotated_capability_key.to_hex())
    .execute(&admin_pool)
    .await?;
    sqlx::query(
        "INSERT INTO chio_finding_market_principal_key_overlaps (tenant_id, principal_id, capability_key_id, valid_through) VALUES ($1, 'buyer-a', $2, 1700000100)",
    )
    .bind(tenant_a.as_str())
    .bind(buyer_capability_key.to_hex())
    .execute(&admin_pool)
    .await?;
    let provisioned = store
        .get_principal(&tenant_a, "buyer-a")
        .await?
        .ok_or("provisioned principal missing")?;
    assert_eq!(provisioned.role, HostedPrincipalRole::Buyer);
    assert_eq!(provisioned.capability_key, Some(rotated_capability_key));
    assert!(store.get_principal(&tenant_b, "buyer-a").await?.is_none());
    assert!(store
        .get_principal_by_capability_key(&tenant_a, &buyer_capability_key, 1_700_000_050)
        .await?
        .is_some());
    assert!(store
        .get_principal_by_capability_key(&tenant_a, &buyer_capability_key, 1_700_000_101)
        .await?
        .is_none());
    assert!(store
        .get_principal_by_capability_key(&tenant_a, &rotated_capability_key, 1_700_000_101)
        .await?
        .is_some());
    assert!(store
        .get_principal_by_capability_key(&tenant_b, &rotated_capability_key, 1_700_000_101)
        .await?
        .is_none());
    store
        .put_api_key(
            &tenant_a,
            "key-a",
            "buyer-a",
            &"c".repeat(64),
            &["finding.purchase".to_owned()]
                .into_iter()
                .collect::<BTreeSet<_>>(),
            1_700_000_000,
            1_700_003_600,
            None,
            1_700_000_000,
        )
        .await?;
    assert!(store
        .get_active_api_key(&tenant_a, "key-a", 1_700_000_001)
        .await?
        .is_some());
    assert!(store
        .get_active_api_key(&tenant_b, "key-a", 1_700_000_001)
        .await?
        .is_none());
    let actions = ["finding.purchase".to_owned()]
        .into_iter()
        .collect::<BTreeSet<_>>();
    assert_eq!(
        store
            .put_api_key_with_security_event(
                &tenant_a,
                "key-b",
                "buyer-a",
                &"e".repeat(64),
                &actions,
                1_700_000_000,
                1_700_003_600,
                Some("key-a"),
                "event-key-b-issued",
                "hosted.api_key.issued",
                br#"{"event":"issue"}"#,
                1_700_000_000,
            )
            .await?,
        HostedJobWriteOutcome::Inserted
    );

    let domain_signer = Keypair::from_seed(&[90_u8; 32]);
    let fixtures = domain_fixtures::prepare(&tenant_a, &domain_signer)?;
    let store = store.with_domain_authority(fixtures.authority);
    let aggregate_payload = fixtures.aggregate;
    let market_finding: Finding = serde_json::from_slice(&aggregate_payload)?;
    let market_finding_id = market_finding.finding_id.clone();
    let market_artifact = HostedMarketDomainArtifact::Finding(market_finding.clone());
    assert!(matches!(
        HostedMarketDomainEvent::from_artifact(
            store.domain_context(&tenant_a, HostedDomainUse::Fresh),
            "wrong-finding-id",
            "wrong-finding-identity",
            &market_artifact,
        ),
        Err(HostedMarketStoreError::Invalid("domain aggregate identity"))
    ));
    let submitted_event = HostedMarketDomainEvent::from_artifact(
        store.domain_context(&tenant_a, HostedDomainUse::Fresh),
        market_finding_id.clone(),
        "challenge-a-submitted",
        &market_artifact,
    )?;
    let authority_now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    assert_eq!(
        store
            .append_domain_event(&tenant_a, &submitted_event, 0, None, authority_now)
            .await?,
        HostedJobWriteOutcome::Inserted
    );
    assert_eq!(
        store
            .append_domain_event(&tenant_a, &submitted_event, 0, None, authority_now)
            .await?,
        HostedJobWriteOutcome::ExactReplay
    );
    let catalog = store.catalog_findings(&tenant_a, None, 10).await?;
    assert_eq!(catalog.items.len(), 1);
    assert_eq!(catalog.items[0].aggregate_id, market_finding_id);
    assert!(catalog.next_cursor.is_none());
    assert!(store
        .catalog_findings(&tenant_b, None, 10)
        .await?
        .items
        .is_empty());
    assert!(matches!(
        store.catalog_findings(&tenant_a, None, 0).await,
        Err(HostedMarketStoreError::Invalid("catalog limit"))
    ));
    let head = store
        .aggregate_head(&tenant_a, HostedAggregateKind::Finding, &market_finding_id)
        .await?
        .ok_or("aggregate head missing")?;
    assert_eq!(head.revision, 1);
    assert!(store
        .aggregate_head(&tenant_b, HostedAggregateKind::Finding, &market_finding_id,)
        .await?
        .is_none());
    assert_eq!(
        store
            .publish_finding(
                &tenant_a,
                &market_finding,
                &HostedDomainWrite::new("challenge-a-submitted", 0, None, authority_now)?,
            )
            .await?,
        HostedJobWriteOutcome::ExactReplay
    );
    let advanced_event = HostedMarketDomainEvent::from_artifact(
        store.domain_context(&tenant_a, HostedDomainUse::Fresh),
        market_finding_id.clone(),
        "challenge-a-evaluating",
        &market_artifact,
    )?;
    assert_eq!(
        store
            .append_domain_event(
                &tenant_a,
                &advanced_event,
                head.revision,
                Some(&head.event_sha256),
                authority_now,
            )
            .await?,
        HostedJobWriteOutcome::Inserted
    );
    let retained_advanced_event = HostedMarketDomainEvent::from_artifact(
        store.domain_context(&tenant_a, HostedDomainUse::Retained),
        market_finding_id.clone(),
        "challenge-a-evaluating",
        &market_artifact,
    )?;
    assert_eq!(
        store
            .append_domain_event(
                &tenant_a,
                &retained_advanced_event,
                head.revision,
                Some(&head.event_sha256),
                authority_now,
            )
            .await?,
        HostedJobWriteOutcome::ExactReplay,
        "an exact response-loss retry must replay"
    );
    assert_eq!(
        store
            .append_domain_event(
                &tenant_a,
                &retained_advanced_event,
                head.revision,
                Some(&head.event_sha256),
                1_900_000_001,
            )
            .await?,
        HostedJobWriteOutcome::ExactReplay,
        "server-owned retry time must not change the idempotent event identity"
    );
    let expired_payload = fixtures.expired;
    let expired_finding: Finding = serde_json::from_slice(&expired_payload)?;
    let expired_finding_id = expired_finding.finding_id.clone();
    let expired_event = HostedMarketDomainEvent::from_artifact(
        store.domain_context(&tenant_a, HostedDomainUse::Fresh),
        &expired_finding_id,
        "expired-fresh-publication",
        &HostedMarketDomainArtifact::Finding(expired_finding),
    )?;
    assert!(matches!(
        store
            .append_domain_event(&tenant_a, &expired_event, 0, None, 1_900_000_001)
            .await,
        Err(HostedMarketStoreError::Invalid(
            "finding artifact freshness"
        ))
    ));
    let advanced_projection_revision: i64 = sqlx::query_scalar(
        "SELECT revision FROM chio_finding_market_domain_projections WHERE tenant_id = $1 AND aggregate_kind = 'finding' AND aggregate_id = $2",
    )
    .bind(tenant_a.as_str())
    .bind(&market_finding_id)
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(advanced_projection_revision, 2);
    let projection_tamper = sqlx::query(
        "UPDATE chio_finding_market_domain_projections SET updated_at = updated_at + 1 WHERE tenant_id = $1 AND aggregate_kind = 'finding' AND aggregate_id = $2",
    )
    .bind(tenant_a.as_str())
    .bind(&market_finding_id)
    .execute(&admin_pool)
    .await;
    assert!(projection_tamper.is_err());
    let unmirrored_payload = fixtures.unmirrored;
    let unmirrored_finding: Finding = serde_json::from_slice(&unmirrored_payload)?;
    let unmirrored_finding_id = unmirrored_finding.finding_id.clone();
    let unmirrored_event = HostedMarketDomainEvent::from_artifact(
        store.domain_context(&tenant_a, HostedDomainUse::Fresh),
        unmirrored_finding_id,
        "challenge-unmirrored-submitted",
        &HostedMarketDomainArtifact::Finding(unmirrored_finding),
    )?;
    assert!(matches!(
        store
            .append_domain_event(&tenant_a, &unmirrored_event, 0, None, 1_700_000_003)
            .await,
        Err(HostedMarketStoreError::Conflict)
    ));
    assert_atomic_purchase_recovery(
        &store,
        &tenant_a,
        &domain_signer,
        &market_finding_id,
        authority_now,
    )
    .await?;
    assert_catalog_retractions(
        &store,
        &tenant_a,
        &tenant_b,
        &domain_signer,
        &market_finding_id,
        authority_now,
    )
    .await?;
    let history = store
        .aggregate_history(
            &tenant_a,
            HostedAggregateKind::Finding,
            &market_finding_id,
            10,
        )
        .await?;
    assert_eq!(history.len(), 2);
    assert_eq!(
        history[1].previous_event_sha256.as_deref(),
        Some(history[0].event_sha256.as_str())
    );
    assert!(matches!(
        store
            .aggregate_history(
                &tenant_a,
                HostedAggregateKind::Finding,
                &market_finding_id,
                1,
            )
            .await,
        Err(HostedMarketStoreError::Capacity)
    ));
    assert_paged_aggregate_history(&store, &tenant_a, &market_finding_id).await?;

    assert!(matches!(
        store
            .append_domain_event(
                &tenant_a,
                &HostedMarketDomainEvent::from_artifact(
                    store.domain_context(&tenant_a, HostedDomainUse::Fresh),
                    market_finding_id.clone(),
                    "challenge-a-stale",
                    &market_artifact,
                )?,
                head.revision,
                Some(&head.event_sha256),
                1_700_000_003,
            )
            .await,
        Err(HostedMarketStoreError::Conflict)
    ));

    let aggregate_tamper = sqlx::query(
        "UPDATE chio_finding_market_aggregate_events SET event_sha256 = $1 WHERE tenant_id = $2 AND event_id = $3",
    )
    .bind("f".repeat(64))
    .bind(tenant_a.as_str())
    .bind("challenge-a-submitted")
    .execute(&admin_pool)
    .await;
    assert!(aggregate_tamper.is_err());

    let unscoped_aggregate_count: i64 =
        sqlx::query_scalar("SELECT COUNT(*) FROM chio_finding_market_aggregate_events")
            .fetch_one(&runtime_pool)
            .await?;
    assert_eq!(unscoped_aggregate_count, 0);
    assert_eq!(
        store
            .revoke_api_key_with_security_event(
                &tenant_a,
                "key-b",
                1_700_000_100,
                "event-key-b-revoked",
                "hosted.api_key.revoked",
                br#"{"event":"revoke"}"#,
            )
            .await?,
        HostedJobWriteOutcome::Inserted
    );
    assert!(store
        .get_active_api_key(&tenant_a, "key-b", 1_700_000_101)
        .await?
        .is_none());
    let mut event_transaction = runtime_pool.begin().await?;
    sqlx::query("SELECT set_config('chio.tenant_id', $1, TRUE)")
        .bind(tenant_a.as_str())
        .execute(&mut *event_transaction)
        .await?;
    let event_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chio_finding_market_security_events WHERE tenant_id = $1 AND event_id IN ('event-key-b-issued', 'event-key-b-revoked')",
    )
    .bind(tenant_a.as_str())
    .fetch_one(&mut *event_transaction)
    .await?;
    assert_eq!(event_count, 2);
    event_transaction.rollback().await?;
    let security_event_tamper = sqlx::query(
        "DELETE FROM chio_finding_market_security_events WHERE tenant_id = $1 AND event_id = $2",
    )
    .bind(tenant_a.as_str())
    .bind("event-key-b-issued")
    .execute(&admin_pool)
    .await;
    assert!(security_event_tamper.is_err());
    let first_nonce = "d".repeat(64);
    let second_nonce = "e".repeat(64);
    let first_binding = "4".repeat(64);
    let second_binding = "5".repeat(64);
    let (first_admission, second_admission) = tokio::join!(
        store.consume_capability_dpop_admission(
            &tenant_a,
            "capability-atomic",
            &first_nonce,
            Some(&first_binding),
            1_700_000_300,
            2,
            1_700_000_300,
            1_700_000_001,
            8,
        ),
        store.consume_capability_dpop_admission(
            &tenant_a,
            "capability-atomic",
            &second_nonce,
            Some(&second_binding),
            1_700_000_300,
            2,
            1_700_000_300,
            1_700_000_002,
            8,
        ),
    );
    assert_eq!(first_admission?, HostedCapabilityAdmissionOutcome::Admitted);
    assert_eq!(
        second_admission?,
        HostedCapabilityAdmissionOutcome::Admitted
    );
    assert_eq!(
        store
            .consume_capability_dpop_admission(
                &tenant_a,
                "capability-atomic",
                &"f".repeat(64),
                Some(&"c".repeat(64)),
                1_700_000_300,
                2,
                1_700_000_300,
                1_700_000_003,
                8,
            )
            .await?,
        HostedCapabilityAdmissionOutcome::BudgetExceeded
    );
    assert_eq!(
        store
            .consume_capability_dpop_admission(
                &tenant_a,
                "capability-atomic",
                &"d".repeat(64),
                Some(&"a".repeat(64)),
                1_700_000_300,
                2,
                1_700_000_300,
                1_700_000_004,
                8,
            )
            .await?,
        HostedCapabilityAdmissionOutcome::Replay
    );
    assert_admission_binds_its_request(&store, &tenant_a, &first_nonce, &first_binding).await?;

    let rejected_nonce_count: i64 = sqlx::query_scalar(
        "SELECT COUNT(*) FROM chio_finding_market_dpop_nonces WHERE tenant_id = $1 AND capability_id = $2 AND nonce_sha256 = $3",
    )
    .bind(tenant_a.as_str())
    .bind("capability-atomic")
    .bind("f".repeat(64))
    .fetch_one(&admin_pool)
    .await?;
    assert_eq!(rejected_nonce_count, 0);

    assert_concurrent_duplicates_replay(&store, nonce).await?;
    assert_prior_release_writes_keep_accumulators(&store, &runtime_pool, nonce).await?;
    assert_admission_and_accounting_invariants(&store, &runtime_pool, &admin_pool, nonce).await?;

    let request = "a".repeat(64);
    let payload_a =
        br#"{"findingId":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}"#;
    let payload_b =
        br#"{"findingId":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"}"#;
    let queue_tenant = HostedTenantId::new(format!("integration-queue-{nonce}"))?;
    let queue_limits = HostedTenantLimits::new(1, 1, 10_000, "integration-revision-1")?;
    store
        .register_tenant(&queue_tenant, &queue_limits, 1_700_000_000)
        .await?;
    assert_eq!(
        store
            .put_job(
                &queue_tenant,
                "queue-job-1",
                "finding.verify",
                &request,
                payload_a,
                1_700_000_000,
                1_700_000_000,
            )
            .await?,
        HostedJobWriteOutcome::Inserted
    );
    assert_eq!(
        store
            .put_job(
                &queue_tenant,
                "queue-job-1",
                "finding.verify",
                &request,
                payload_a,
                1_700_000_000,
                1_700_000_001,
            )
            .await?,
        HostedJobWriteOutcome::ExactReplay
    );
    assert!(matches!(
        store
            .put_job(
                &queue_tenant,
                "queue-job-2",
                "finding.verify",
                &request,
                payload_b,
                1_700_000_000,
                1_700_000_001,
            )
            .await,
        Err(HostedMarketStoreError::Capacity)
    ));
    assert_eq!(
        store
            .put_job(
                &tenant_a,
                "job-1",
                "finding.purchase",
                &request,
                payload_a,
                1_700_000_000,
                1_700_000_000,
            )
            .await?,
        HostedJobWriteOutcome::Inserted
    );

    let unscoped_count: i64 = sqlx::query_scalar("SELECT COUNT(*) FROM chio_finding_market_jobs")
        .fetch_one(&runtime_pool)
        .await?;
    assert_eq!(unscoped_count, 0, "missing tenant context must fail closed");
    let mut raw_transaction = runtime_pool.begin().await?;
    sqlx::query("SELECT set_config('chio.tenant_id', $1, TRUE)")
        .bind(tenant_a.as_str())
        .execute(&mut *raw_transaction)
        .await?;
    let visible = sqlx::query("SELECT tenant_id FROM chio_finding_market_jobs")
        .fetch_all(&mut *raw_transaction)
        .await?;
    assert_eq!(visible.len(), 1);
    assert_eq!(visible[0].try_get::<String, _>(0)?, tenant_a.as_str());
    raw_transaction.rollback().await?;
    assert_eq!(
        store
            .put_job(
                &tenant_a,
                "job-1",
                "finding.purchase",
                &request,
                payload_a,
                1_700_000_000,
                1_700_000_001,
            )
            .await?,
        HostedJobWriteOutcome::ExactReplay
    );
    assert_eq!(
        store
            .put_job(
                &tenant_b,
                "job-1",
                "finding.purchase",
                &request,
                payload_b,
                1_700_000_000,
                1_700_000_000,
            )
            .await?,
        HostedJobWriteOutcome::Inserted
    );

    assert_eq!(
        store
            .get_job(&tenant_a, "job-1")
            .await?
            .ok_or("tenant A job missing")?
            .payload_sha256,
        sha256_hex(payload_a)
    );
    assert_eq!(
        store
            .get_job(&tenant_b, "job-1")
            .await?
            .ok_or("tenant B job missing")?
            .payload_sha256,
        sha256_hex(payload_b)
    );
    store
        .put_job(
            &tenant_a,
            "job-concurrent",
            "finding.verify",
            &"c".repeat(64),
            br#"{"findingId":"concurrency-bound"}"#,
            1_700_000_000,
            1_700_000_009,
        )
        .await?;

    let first_lease = store.claim_due_jobs(&tenant_a, "worker-a", 10, 1).await?;
    assert_eq!(first_lease.len(), 1);
    assert_eq!(first_lease[0].state, HostedJobState::Leased);
    assert!(store
        .claim_due_jobs(&tenant_a, "worker-b", 10, 2)
        .await?
        .is_empty());
    assert!(store
        .claim_due_jobs(&tenant_a, "worker-b", 10, 1)
        .await?
        .is_empty());

    assert_multi_replica_leases_and_shutdown_refunds(&store, &admin_pool, &concurrency_tenant)
        .await?;
    let first_claim = chio_finding_market_store_postgres::HostedJobLease::new(
        "worker-a",
        first_lease[0].lease_fence,
    )?;
    let renewed = store
        .renew_job_lease(&tenant_a, "job-1", &first_claim, 20)
        .await?;
    assert!(
        renewed.expires_at
            > first_lease[0]
                .lease_expires_at
                .ok_or("lease expiry missing")?,
        "renewal must return a later database-authored expiry"
    );
    sqlx::query(
        "UPDATE chio_finding_market_jobs SET lease_expires_at = floor(extract(epoch from clock_timestamp()))::bigint - 1 WHERE tenant_id = $1 AND job_id = $2",
    )
    .bind(tenant_a.as_str())
    .bind("job-1")
    .execute(&admin_pool)
    .await?;
    let recovered = store.claim_due_jobs(&tenant_a, "worker-a", 10, 1).await?;
    assert_eq!(recovered.len(), 1);
    assert_eq!(recovered[0].attempt_count, 2);
    assert!(recovered[0].lease_fence > first_lease[0].lease_fence);
    let stale_lease = chio_finding_market_store_postgres::HostedJobLease::new(
        "worker-a",
        first_lease[0].lease_fence,
    )?;
    let recovered_lease = chio_finding_market_store_postgres::HostedJobLease::new(
        "worker-a",
        recovered[0].lease_fence,
    )?;

    let result = br#"{"status":"settled"}"#;
    assert!(store
        .complete_job(&tenant_a, "job-1", &stale_lease, result)
        .await
        .is_err());
    assert_forged_job_digest_rejected(&worker_pool, &tenant_a, "job-1", &recovered_lease, result)
        .await?;
    assert_eq!(
        store
            .complete_job(&tenant_a, "job-1", &recovered_lease, result)
            .await?,
        HostedJobWriteOutcome::Inserted
    );
    let completed = store
        .get_job(&tenant_a, "job-1")
        .await?
        .ok_or("completed job missing")?;
    assert_eq!(completed.state, HostedJobState::Completed);
    assert_eq!(
        completed.result_sha256.as_deref(),
        Some(sha256_hex(result).as_str())
    );
    let second_lease = store.claim_due_jobs(&tenant_a, "worker-b", 10, 1).await?;
    assert_eq!(second_lease.len(), 1);
    assert_eq!(second_lease[0].job_id, "job-concurrent");
    let second_claim = chio_finding_market_store_postgres::HostedJobLease::new(
        "worker-b",
        second_lease[0].lease_fence,
    )?;
    store
        .complete_job(&tenant_a, "job-concurrent", &second_claim, result)
        .await?;
    store
        .put_job(
            &tenant_a,
            "job-exhausted",
            "finding.verify",
            &"b".repeat(64),
            br#"{"findingId":"terminal"}"#,
            1_700_000_025,
            1_700_000_025,
        )
        .await?;
    let exhausted_lease = store.claim_due_jobs(&tenant_a, "worker-c", 10, 1).await?;
    assert_eq!(exhausted_lease.len(), 1);
    let exhausted_claim = chio_finding_market_store_postgres::HostedJobLease::new(
        "worker-c",
        exhausted_lease[0].lease_fence,
    )?;
    store
        .exhaust_job(
            &tenant_a,
            "job-exhausted",
            &exhausted_claim,
            "attempt_budget_exhausted",
        )
        .await?;
    let exhausted = store
        .get_job(&tenant_a, "job-exhausted")
        .await?
        .ok_or("exhausted job missing")?;
    assert_eq!(exhausted.state, HostedJobState::Exhausted);
    assert!(store
        .claim_due_jobs(&tenant_a, "worker-d", 10, 1)
        .await?
        .is_empty());
    store.set_tenant_enabled(&tenant_a, false).await?;
    assert!(matches!(
        store.get_job(&tenant_a, "job-1").await,
        Err(HostedMarketStoreError::TenantDisabled)
    ));
    Ok(())
}
