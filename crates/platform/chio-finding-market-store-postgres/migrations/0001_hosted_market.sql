-- Hosted cognition-market schema: tables, guarded functions, row-level
-- security and the domain event contract registry.

CREATE TABLE public.chio_finding_market_jobs (
    tenant_id text NOT NULL,
    job_id text NOT NULL,
    job_kind text NOT NULL,
    request_sha256 character(64) NOT NULL,
    payload_sha256 character(64) NOT NULL,
    payload_json bytea NOT NULL,
    state text NOT NULL,
    attempt_count bigint DEFAULT 0 NOT NULL,
    available_at bigint NOT NULL,
    lease_owner text,
    lease_expires_at bigint,
    result_sha256 character(64),
    result_json bytea,
    last_error_code text,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    lease_fence bigint DEFAULT 0 NOT NULL,
    CONSTRAINT chio_finding_market_jobs_attempt_count_check CHECK ((attempt_count >= 0)),
    CONSTRAINT chio_finding_market_jobs_available_at_check CHECK ((available_at > 0)),
    CONSTRAINT chio_finding_market_jobs_created_at_check CHECK ((created_at > 0)),
    CONSTRAINT chio_finding_market_jobs_error_v1 CHECK ((((state = ANY (ARRAY['pending'::text, 'completed'::text, 'leased'::text])) AND (last_error_code IS NULL)) OR ((state = ANY (ARRAY['failed'::text, 'exhausted'::text])) AND (last_error_code IS NOT NULL)))),
    CONSTRAINT chio_finding_market_jobs_fence_v13 CHECK (((lease_fence >= attempt_count) AND ((state = 'pending'::text) OR ((state <> 'pending'::text) AND (attempt_count > 0) AND (lease_fence > 0))))),
    CONSTRAINT chio_finding_market_jobs_lease_fence_check CHECK ((lease_fence >= 0)),
    CONSTRAINT chio_finding_market_jobs_lease_v1 CHECK ((((state = 'leased'::text) AND (lease_owner IS NOT NULL) AND (lease_expires_at IS NOT NULL)) OR ((state <> 'leased'::text) AND (lease_owner IS NULL) AND (lease_expires_at IS NULL)))),
    CONSTRAINT chio_finding_market_jobs_result_v1 CHECK ((((state = 'completed'::text) AND (result_sha256 IS NOT NULL) AND (result_json IS NOT NULL)) OR ((state <> 'completed'::text) AND (result_sha256 IS NULL) AND (result_json IS NULL)))),
    CONSTRAINT chio_finding_market_jobs_state_v1 CHECK ((state = ANY (ARRAY['pending'::text, 'leased'::text, 'completed'::text, 'failed'::text, 'exhausted'::text]))),
    CONSTRAINT chio_finding_market_jobs_updated_at_check CHECK ((updated_at > 0))
);

ALTER TABLE ONLY public.chio_finding_market_jobs FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_aggregate_events (
    tenant_id text NOT NULL,
    aggregate_kind text NOT NULL,
    aggregate_id text NOT NULL,
    revision bigint NOT NULL,
    event_id text NOT NULL,
    event_kind text NOT NULL,
    previous_event_sha256 character(64),
    payload_sha256 character(64) NOT NULL,
    payload_json bytea NOT NULL,
    event_sha256 character(64) NOT NULL,
    committed_at bigint NOT NULL,
    CONSTRAINT chio_finding_market_aggregate_events_check CHECK ((((revision = 1) AND (previous_event_sha256 IS NULL)) OR ((revision > 1) AND (previous_event_sha256 IS NOT NULL)))),
    CONSTRAINT chio_finding_market_aggregate_events_committed_at_check CHECK ((committed_at > 0)),
    CONSTRAINT chio_finding_market_aggregate_events_digest_v1 CHECK (((payload_sha256 !~ '[^0-9a-f]'::text) AND (event_sha256 !~ '[^0-9a-f]'::text) AND ((previous_event_sha256 IS NULL) OR (previous_event_sha256 !~ '[^0-9a-f]'::text)))),
    CONSTRAINT chio_finding_market_aggregate_events_identifier_v1 CHECK ((((octet_length(aggregate_id) >= 1) AND (octet_length(aggregate_id) <= 256)) AND (aggregate_id !~ '[^A-Za-z0-9_.:/-]'::text) AND ((octet_length(event_id) >= 1) AND (octet_length(event_id) <= 256)) AND (event_id !~ '[^A-Za-z0-9_.:/-]'::text) AND ((octet_length(event_kind) >= 1) AND (octet_length(event_kind) <= 96)) AND (event_kind !~ '[^A-Za-z0-9_.:/-]'::text))),
    CONSTRAINT chio_finding_market_aggregate_events_kind_v1 CHECK ((aggregate_kind = ANY (ARRAY['finding'::text, 'recipe'::text, 'profile'::text, 'collateral'::text, 'listing'::text, 'admission'::text, 'participation'::text, 'purchase'::text, 'reveal'::text, 'delivery'::text, 'purchase_terminal'::text, 'failed_delivery'::text, 'challenge'::text, 'challenge_outcome'::text, 'verified_fix'::text, 'retraction'::text, 'liability'::text, 'appeal'::text, 'penalty'::text, 'enforcement'::text, 'settlement'::text, 'status_epoch'::text, 'audit_round'::text]))),
    CONSTRAINT chio_finding_market_aggregate_events_payload_size_v1 CHECK (((octet_length(payload_json) >= 1) AND (octet_length(payload_json) <= 4194304))),
    CONSTRAINT chio_finding_market_aggregate_events_revision_check CHECK ((revision > 0))
);

ALTER TABLE ONLY public.chio_finding_market_aggregate_events FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_aggregate_heads (
    tenant_id text NOT NULL,
    aggregate_kind text NOT NULL,
    aggregate_id text NOT NULL,
    revision bigint NOT NULL,
    event_sha256 character(64) NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT chio_finding_market_aggregate_heads_digest_v1 CHECK ((event_sha256 !~ '[^0-9a-f]'::text)),
    CONSTRAINT chio_finding_market_aggregate_heads_identifier_v1 CHECK ((((octet_length(aggregate_id) >= 1) AND (octet_length(aggregate_id) <= 256)) AND (aggregate_id !~ '[^A-Za-z0-9_.:/-]'::text))),
    CONSTRAINT chio_finding_market_aggregate_heads_kind_v1 CHECK ((aggregate_kind = ANY (ARRAY['finding'::text, 'recipe'::text, 'profile'::text, 'collateral'::text, 'listing'::text, 'admission'::text, 'participation'::text, 'purchase'::text, 'reveal'::text, 'delivery'::text, 'purchase_terminal'::text, 'failed_delivery'::text, 'challenge'::text, 'challenge_outcome'::text, 'verified_fix'::text, 'retraction'::text, 'liability'::text, 'appeal'::text, 'penalty'::text, 'enforcement'::text, 'settlement'::text, 'status_epoch'::text, 'audit_round'::text]))),
    CONSTRAINT chio_finding_market_aggregate_heads_revision_check CHECK ((revision > 0)),
    CONSTRAINT chio_finding_market_aggregate_heads_updated_at_check CHECK ((updated_at > 0))
);

ALTER TABLE ONLY public.chio_finding_market_aggregate_heads FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_api_keys (
    tenant_id text NOT NULL,
    key_id text NOT NULL,
    principal_id text NOT NULL,
    verifier_sha256 character(64) NOT NULL,
    allowed_actions text[] NOT NULL,
    active_from bigint NOT NULL,
    expires_at bigint NOT NULL,
    revoked_at bigint,
    rotated_from_key_id text,
    created_at bigint NOT NULL,
    CONSTRAINT chio_finding_market_api_keys_active_from_check CHECK ((active_from > 0)),
    CONSTRAINT chio_finding_market_api_keys_allowed_actions_check CHECK (((cardinality(allowed_actions) >= 1) AND (cardinality(allowed_actions) <= 64))),
    CONSTRAINT chio_finding_market_api_keys_check CHECK ((expires_at > active_from)),
    CONSTRAINT chio_finding_market_api_keys_check1 CHECK (((revoked_at IS NULL) OR (revoked_at >= active_from))),
    CONSTRAINT chio_finding_market_api_keys_created_at_check CHECK ((created_at > 0))
);

ALTER TABLE ONLY public.chio_finding_market_api_keys FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_authority_state (
    tenant_id text NOT NULL,
    authority text NOT NULL,
    authority_epoch bigint NOT NULL,
    mode text NOT NULL,
    configuration_revision text NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT chio_finding_market_authority_state_authority_check CHECK ((authority = 'postgres'::text)),
    CONSTRAINT chio_finding_market_authority_state_authority_epoch_check CHECK ((authority_epoch = 1)),
    CONSTRAINT chio_finding_market_authority_state_mode_check CHECK ((mode = 'authoritative'::text)),
    CONSTRAINT chio_finding_market_authority_state_revision_v1 CHECK ((((octet_length(configuration_revision) >= 1) AND (octet_length(configuration_revision) <= 256)) AND (configuration_revision !~ '[^A-Za-z0-9_.:/-]'::text))),
    CONSTRAINT chio_finding_market_authority_state_updated_at_check CHECK ((updated_at > 0))
);

ALTER TABLE ONLY public.chio_finding_market_authority_state FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_capability_request_admissions (
    tenant_id text NOT NULL,
    capability_id text NOT NULL,
    request_sha256 character(64) NOT NULL,
    admitted_at bigint NOT NULL,
    expires_at bigint NOT NULL,
    CONSTRAINT chio_finding_market_capability_request_admiss_admitted_at_check CHECK ((admitted_at > 0)),
    CONSTRAINT chio_finding_market_capability_request_admissi_expires_at_check CHECK ((expires_at > 0)),
    CONSTRAINT chio_finding_market_capability_request_digest_v1 CHECK ((request_sha256 !~ '[^0-9a-f]'::text))
);

ALTER TABLE ONLY public.chio_finding_market_capability_request_admissions FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_capability_uses (
    tenant_id text NOT NULL,
    capability_id text NOT NULL,
    used_count bigint NOT NULL,
    max_invocations bigint NOT NULL,
    expires_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT chio_finding_market_capability_uses_check CHECK ((used_count <= max_invocations)),
    CONSTRAINT chio_finding_market_capability_uses_expires_at_check CHECK ((expires_at > 0)),
    CONSTRAINT chio_finding_market_capability_uses_max_invocations_check CHECK ((max_invocations > 0)),
    CONSTRAINT chio_finding_market_capability_uses_updated_at_check CHECK ((updated_at > 0)),
    CONSTRAINT chio_finding_market_capability_uses_used_count_check CHECK ((used_count > 0))
);

ALTER TABLE ONLY public.chio_finding_market_capability_uses FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_domain_event_contracts (
    aggregate_kind text NOT NULL,
    event_kind text NOT NULL,
    artifact_schema text NOT NULL,
    signed_artifact boolean NOT NULL,
    CONSTRAINT chio_finding_market_domain_event_contracts_identifier_v1 CHECK ((((octet_length(aggregate_kind) >= 1) AND (octet_length(aggregate_kind) <= 96)) AND (aggregate_kind !~ '[^A-Za-z0-9_.:/-]'::text) AND ((octet_length(event_kind) >= 1) AND (octet_length(event_kind) <= 96)) AND (event_kind !~ '[^A-Za-z0-9_.:/-]'::text) AND ((octet_length(artifact_schema) >= 1) AND (octet_length(artifact_schema) <= 256)) AND (artifact_schema !~ '[^A-Za-z0-9_.:/-]'::text)))
);

CREATE TABLE public.chio_finding_market_domain_projections (
    tenant_id text NOT NULL,
    aggregate_kind text NOT NULL,
    aggregate_id text NOT NULL,
    revision bigint NOT NULL,
    event_sha256 character(64) NOT NULL,
    event_kind text NOT NULL,
    artifact_schema text NOT NULL,
    payload_sha256 character(64) NOT NULL,
    payload_json bytea NOT NULL,
    updated_at bigint NOT NULL,
    subject_finding_id text,
    CONSTRAINT chio_finding_market_domain_projection_status_subject_v1 CHECK ((((aggregate_kind = ANY (ARRAY['retraction'::text, 'enforcement'::text])) AND (octet_length(subject_finding_id) = 64) AND (subject_finding_id !~ '[^0-9a-f]'::text)) OR ((aggregate_kind <> ALL (ARRAY['retraction'::text, 'enforcement'::text])) AND (subject_finding_id IS NULL)))),
    CONSTRAINT chio_finding_market_domain_projections_identifier_v1 CHECK ((((octet_length(aggregate_id) >= 1) AND (octet_length(aggregate_id) <= 256)) AND (aggregate_id !~ '[^A-Za-z0-9_.:/-]'::text) AND (payload_sha256 !~ '[^0-9a-f]'::text) AND ((octet_length(payload_json) >= 1) AND (octet_length(payload_json) <= 4194304)))),
    CONSTRAINT chio_finding_market_domain_projections_revision_check CHECK ((revision > 0)),
    CONSTRAINT chio_finding_market_domain_projections_updated_at_check CHECK ((updated_at > 0))
);

ALTER TABLE ONLY public.chio_finding_market_domain_projections FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_dpop_admission_state (
    tenant_id text NOT NULL,
    live_nonces bigint DEFAULT 0 NOT NULL,
    last_swept_at bigint DEFAULT 0 NOT NULL,
    live_request_bindings bigint DEFAULT 0 NOT NULL,
    CONSTRAINT chio_finding_market_dpop_admission__live_request_bindings_check CHECK ((live_request_bindings >= 0)),
    CONSTRAINT chio_finding_market_dpop_admission_state_last_swept_at_check CHECK ((last_swept_at >= 0)),
    CONSTRAINT chio_finding_market_dpop_admission_state_live_nonces_check CHECK ((live_nonces >= 0))
);

ALTER TABLE ONLY public.chio_finding_market_dpop_admission_state FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_dpop_nonces (
    tenant_id text NOT NULL,
    capability_id text NOT NULL,
    nonce_sha256 character(64) NOT NULL,
    valid_through bigint NOT NULL,
    created_at bigint NOT NULL,
    CONSTRAINT chio_finding_market_dpop_nonces_created_at_check CHECK ((created_at > 0)),
    CONSTRAINT chio_finding_market_dpop_nonces_valid_through_check CHECK ((valid_through > 0))
);

ALTER TABLE ONLY public.chio_finding_market_dpop_nonces FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_principal_key_overlaps (
    tenant_id text NOT NULL,
    principal_id text NOT NULL,
    capability_key_id character(64) NOT NULL,
    valid_through bigint NOT NULL,
    CONSTRAINT chio_finding_market_principal_key_overlaps_identifier_v1 CHECK ((((octet_length(principal_id) >= 1) AND (octet_length(principal_id) <= 256)) AND (principal_id !~ '[^A-Za-z0-9_.:/-]'::text) AND (capability_key_id !~ '[^0-9a-f]'::text))),
    CONSTRAINT chio_finding_market_principal_key_overlaps_valid_through_check CHECK ((valid_through > 0))
);

ALTER TABLE ONLY public.chio_finding_market_principal_key_overlaps FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_principals (
    tenant_id text NOT NULL,
    principal_id text NOT NULL,
    role text NOT NULL,
    capability_key_id character(64),
    enabled boolean DEFAULT true NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT chio_finding_market_principals_capability_key_id_check CHECK (((capability_key_id IS NULL) OR (capability_key_id !~ '[^0-9a-f]'::text))),
    CONSTRAINT chio_finding_market_principals_created_at_check CHECK ((created_at > 0)),
    CONSTRAINT chio_finding_market_principals_role_check CHECK ((role = ANY (ARRAY['buyer'::text, 'seller'::text, 'evaluator'::text, 'auditor'::text, 'operator'::text]))),
    CONSTRAINT chio_finding_market_principals_updated_at_check CHECK ((updated_at > 0))
);

ALTER TABLE ONLY public.chio_finding_market_principals FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_security_events (
    tenant_id text NOT NULL,
    event_id text NOT NULL,
    event_kind text NOT NULL,
    artifact_sha256 character(64) NOT NULL,
    artifact_json bytea NOT NULL,
    created_at bigint NOT NULL,
    CONSTRAINT chio_finding_market_security_events_created_at_check CHECK ((created_at > 0))
);

ALTER TABLE ONLY public.chio_finding_market_security_events FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_spend_periods (
    tenant_id text NOT NULL,
    billing_period character(7) NOT NULL,
    consumed_units bigint DEFAULT 0 NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT chio_finding_market_spend_periods_billing_period_check CHECK ((billing_period ~ '^[0-9]{4}-[0-9]{2}$'::text)),
    CONSTRAINT chio_finding_market_spend_periods_consumed_units_check CHECK ((consumed_units >= 0)),
    CONSTRAINT chio_finding_market_spend_periods_updated_at_check CHECK ((updated_at >= 0))
);

ALTER TABLE ONLY public.chio_finding_market_spend_periods FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_spend_reservations (
    tenant_id text NOT NULL,
    reservation_id text NOT NULL,
    billing_period character(7) NOT NULL,
    units bigint NOT NULL,
    state text NOT NULL,
    created_at bigint NOT NULL,
    updated_at bigint NOT NULL,
    CONSTRAINT chio_finding_market_spend_reservations_created_at_check CHECK ((created_at > 0)),
    CONSTRAINT chio_finding_market_spend_reservations_state_check CHECK ((state = ANY (ARRAY['reserved'::text, 'committed'::text, 'released'::text]))),
    CONSTRAINT chio_finding_market_spend_reservations_units_check CHECK (((units >= 1) AND (units <= '9007199254740991'::bigint))),
    CONSTRAINT chio_finding_market_spend_reservations_updated_at_check CHECK ((updated_at > 0))
);

ALTER TABLE ONLY public.chio_finding_market_spend_reservations FORCE ROW LEVEL SECURITY;

CREATE TABLE public.chio_finding_market_tenants (
    tenant_id text NOT NULL,
    enabled boolean DEFAULT true NOT NULL,
    created_at bigint NOT NULL,
    max_concurrent_jobs integer DEFAULT 1 NOT NULL,
    max_queued_jobs bigint DEFAULT 1 NOT NULL,
    max_monthly_spend_units bigint DEFAULT 1 NOT NULL,
    configuration_revision text DEFAULT 'unconfigured'::text NOT NULL,
    CONSTRAINT chio_finding_market_tenants_configuration_revision_check CHECK (((length(configuration_revision) >= 1) AND (length(configuration_revision) <= 256))),
    CONSTRAINT chio_finding_market_tenants_created_at_check CHECK ((created_at > 0)),
    CONSTRAINT chio_finding_market_tenants_max_concurrent_jobs_check CHECK (((max_concurrent_jobs >= 1) AND (max_concurrent_jobs <= 1024))),
    CONSTRAINT chio_finding_market_tenants_max_monthly_spend_units_check CHECK (((max_monthly_spend_units >= 1) AND (max_monthly_spend_units <= '9007199254740991'::bigint))),
    CONSTRAINT chio_finding_market_tenants_max_queued_jobs_check CHECK (((max_queued_jobs >= 1) AND (max_queued_jobs <= 10000000)))
);

ALTER TABLE ONLY public.chio_finding_market_tenants FORCE ROW LEVEL SECURITY;

CREATE FUNCTION public.chio_finding_market_append_aggregate_event(requested_tenant_id text, requested_aggregate_kind text, requested_aggregate_id text, expected_revision bigint, expected_event_sha256 text, requested_event_id text, requested_event_kind text, requested_payload_sha256 text, requested_payload_json bytea, requested_event_sha256 text, requested_committed_at bigint) RETURNS smallint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $$
DECLARE
    existing_event public.chio_finding_market_aggregate_events%ROWTYPE;
    existing_head public.chio_finding_market_aggregate_heads%ROWTYPE;
    requested_revision BIGINT;
BEGIN
    IF requested_tenant_id IS NULL
        OR requested_tenant_id <> NULLIF(current_setting('chio.tenant_id', TRUE), '')
    THEN
        RAISE EXCEPTION 'tenant context does not match append request'
            USING ERRCODE = '42501';
    END IF;
    IF expected_revision < 0
        OR (expected_revision = 0 AND expected_event_sha256 IS NOT NULL)
        OR (expected_revision > 0 AND expected_event_sha256 IS NULL)
    THEN
        RETURN 2;
    END IF;
    requested_revision := expected_revision + 1;

    PERFORM pg_advisory_xact_lock(
        hashtextextended(
            'chio.finding.hosted.aggregate-event-id.v1:'
                || requested_tenant_id || ':' || requested_event_id,
            0
        )
    );
    PERFORM pg_advisory_xact_lock(
        hashtextextended(
            'chio.finding.hosted.aggregate-lock.v1:'
                || requested_tenant_id || ':' || requested_aggregate_kind
                || ':' || requested_aggregate_id,
            0
        )
    );
    SELECT * INTO existing_event
    FROM public.chio_finding_market_aggregate_events
    WHERE tenant_id = requested_tenant_id
      AND event_id = requested_event_id
    FOR UPDATE;
    IF FOUND THEN
        IF existing_event.aggregate_kind = requested_aggregate_kind
            AND existing_event.aggregate_id = requested_aggregate_id
            AND existing_event.revision = requested_revision
            AND existing_event.event_kind = requested_event_kind
            AND existing_event.previous_event_sha256 IS NOT DISTINCT FROM expected_event_sha256
            AND existing_event.payload_sha256 = requested_payload_sha256
            AND existing_event.payload_json = requested_payload_json
            AND existing_event.event_sha256 = requested_event_sha256
            AND existing_event.committed_at = requested_committed_at
        THEN
            RETURN 1;
        END IF;
        RETURN 2;
    END IF;

    SELECT * INTO existing_head
    FROM public.chio_finding_market_aggregate_heads
    WHERE tenant_id = requested_tenant_id
      AND aggregate_kind = requested_aggregate_kind
      AND aggregate_id = requested_aggregate_id
    FOR UPDATE;
    IF FOUND THEN
        IF existing_head.revision <> expected_revision
            OR existing_head.event_sha256 IS DISTINCT FROM expected_event_sha256
        THEN
            RETURN 2;
        END IF;
    ELSIF expected_revision <> 0 THEN
        RETURN 2;
    END IF;

    INSERT INTO public.chio_finding_market_aggregate_events (
        tenant_id, aggregate_kind, aggregate_id, revision, event_id,
        event_kind, previous_event_sha256, payload_sha256, payload_json,
        event_sha256, committed_at
    ) VALUES (
        requested_tenant_id, requested_aggregate_kind, requested_aggregate_id,
        requested_revision, requested_event_id, requested_event_kind,
        expected_event_sha256, requested_payload_sha256, requested_payload_json,
        requested_event_sha256, requested_committed_at
    );
    INSERT INTO public.chio_finding_market_aggregate_heads (
        tenant_id, aggregate_kind, aggregate_id, revision, event_sha256, updated_at
    ) VALUES (
        requested_tenant_id, requested_aggregate_kind, requested_aggregate_id,
        requested_revision, requested_event_sha256, requested_committed_at
    )
    ON CONFLICT (tenant_id, aggregate_kind, aggregate_id)
    DO UPDATE SET revision = EXCLUDED.revision,
                  event_sha256 = EXCLUDED.event_sha256,
                  updated_at = EXCLUDED.updated_at;
    RETURN 0;
END
$$;

CREATE FUNCTION public.chio_finding_market_append_domain_event(requested_tenant_id text, requested_aggregate_kind text, requested_aggregate_id text, expected_revision bigint, expected_event_sha256 text, requested_event_id text, requested_event_kind text, requested_artifact_schema text, requested_payload_sha256 text, requested_payload_json bytea, requested_event_sha256 text, requested_committed_at bigint) RETURNS smallint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $$
DECLARE
    append_outcome SMALLINT;
    requested_revision BIGINT;
    retained_event public.chio_finding_market_aggregate_events%ROWTYPE;
    retained_projection public.chio_finding_market_domain_projections%ROWTYPE;
    authority_row public.chio_finding_market_authority_state%ROWTYPE;
BEGIN
    SELECT * INTO authority_row
    FROM public.chio_finding_market_authority_state
    WHERE tenant_id = requested_tenant_id
    FOR UPDATE;
    IF requested_tenant_id IS NULL
        OR requested_tenant_id <> NULLIF(current_setting('chio.tenant_id', TRUE), '')
        OR NOT FOUND
        OR authority_row.authority <> 'postgres'
        OR authority_row.mode <> 'authoritative'
    THEN
        RETURN 2;
    END IF;
    requested_revision := expected_revision + 1;
    SELECT * INTO retained_event
    FROM public.chio_finding_market_aggregate_events
    WHERE tenant_id = requested_tenant_id
      AND event_id = requested_event_id;
    IF FOUND THEN
        SELECT * INTO retained_projection
        FROM public.chio_finding_market_domain_projections
        WHERE tenant_id = requested_tenant_id
          AND aggregate_kind = requested_aggregate_kind
          AND aggregate_id = requested_aggregate_id;
        IF retained_event.aggregate_kind = requested_aggregate_kind
            AND retained_event.aggregate_id = requested_aggregate_id
            AND retained_event.revision = requested_revision
            AND retained_event.event_kind = requested_event_kind
            AND retained_event.previous_event_sha256 IS NOT DISTINCT FROM expected_event_sha256
            AND retained_event.payload_sha256 = requested_payload_sha256
            AND retained_event.payload_json = requested_payload_json
            AND retained_event.event_sha256 = requested_event_sha256
            AND retained_event.committed_at = requested_committed_at
            AND FOUND
            AND retained_projection.revision = requested_revision
            AND retained_projection.event_sha256 = requested_event_sha256
            AND retained_projection.event_kind = requested_event_kind
            AND retained_projection.artifact_schema = requested_artifact_schema
            AND retained_projection.payload_sha256 = requested_payload_sha256
            AND retained_projection.payload_json = requested_payload_json
        THEN
            RETURN 1;
        END IF;
        RETURN 2;
    END IF;
    IF requested_committed_at > floor(extract(epoch from clock_timestamp()))::bigint + 30
        OR requested_committed_at < floor(extract(epoch from clock_timestamp()))::bigint - 30
        OR NOT EXISTS (
            SELECT 1
            FROM public.chio_finding_market_domain_event_contracts
            WHERE aggregate_kind = requested_aggregate_kind
              AND event_kind = requested_event_kind
              AND artifact_schema = requested_artifact_schema
        )
    THEN
        RETURN 2;
    END IF;
    append_outcome := public.chio_finding_market_append_aggregate_event(
        requested_tenant_id, requested_aggregate_kind,
        requested_aggregate_id, expected_revision,
        expected_event_sha256, requested_event_id, requested_event_kind,
        requested_payload_sha256, requested_payload_json,
        requested_event_sha256, requested_committed_at
    );
    IF append_outcome = 2 THEN
        RETURN 2;
    END IF;
    IF append_outcome = 1 THEN
        SELECT * INTO retained_projection
        FROM public.chio_finding_market_domain_projections
        WHERE tenant_id = requested_tenant_id
          AND aggregate_kind = requested_aggregate_kind
          AND aggregate_id = requested_aggregate_id;
        IF NOT FOUND
            OR retained_projection.revision <> requested_revision
            OR retained_projection.event_sha256 <> requested_event_sha256
            OR retained_projection.event_kind <> requested_event_kind
            OR retained_projection.artifact_schema <> requested_artifact_schema
            OR retained_projection.payload_sha256 <> requested_payload_sha256
            OR retained_projection.payload_json <> requested_payload_json
        THEN
            RETURN 2;
        END IF;
        RETURN 1;
    END IF;
    INSERT INTO public.chio_finding_market_domain_projections (
        tenant_id, aggregate_kind, aggregate_id, revision, event_sha256,
        event_kind, artifact_schema, payload_sha256, payload_json, updated_at
    ) VALUES (
        requested_tenant_id, requested_aggregate_kind,
        requested_aggregate_id, requested_revision, requested_event_sha256,
        requested_event_kind, requested_artifact_schema,
        requested_payload_sha256, requested_payload_json,
        requested_committed_at
    )
    ON CONFLICT (tenant_id, aggregate_kind, aggregate_id)
    DO UPDATE SET revision = EXCLUDED.revision,
                  event_sha256 = EXCLUDED.event_sha256,
                  event_kind = EXCLUDED.event_kind,
                  artifact_schema = EXCLUDED.artifact_schema,
                  payload_sha256 = EXCLUDED.payload_sha256,
                  payload_json = EXCLUDED.payload_json,
                  updated_at = EXCLUDED.updated_at;
    RETURN 0;
END
$$;

CREATE FUNCTION public.chio_finding_market_claim_jobs(requested_tenant_id text, requested_worker_id text, requested_lease_duration_secs bigint, requested_limit bigint) RETURNS SETOF public.chio_finding_market_jobs
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $_$
DECLARE
    configured_limit BIGINT;
    active_leases BIGINT;
    available_slots BIGINT;
BEGIN
    IF requested_tenant_id IS NULL
        OR requested_tenant_id <> NULLIF(current_setting('chio.tenant_id', TRUE), '')
        OR requested_worker_id IS NULL
        OR octet_length(requested_worker_id) NOT BETWEEN 1 AND 256
        OR requested_worker_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]*$'
        OR requested_lease_duration_secs NOT BETWEEN 1 AND 3600
        OR requested_limit NOT BETWEEN 1 AND 100
    THEN
        RETURN;
    END IF;
    PERFORM pg_advisory_xact_lock(hashtextextended(requested_tenant_id, 2));
    SELECT max_concurrent_jobs INTO configured_limit
    FROM public.chio_finding_market_tenants
    WHERE tenant_id = requested_tenant_id AND enabled
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN;
    END IF;
    SELECT COUNT(*) INTO active_leases
    FROM public.chio_finding_market_jobs
    WHERE tenant_id = requested_tenant_id
      AND state = 'leased'
      AND lease_expires_at > floor(extract(epoch from clock_timestamp()))::bigint;
    available_slots := configured_limit - active_leases;
    IF available_slots <= 0 THEN
        RETURN;
    END IF;
    RETURN QUERY
    WITH clock AS (
        SELECT floor(extract(epoch from clock_timestamp()))::bigint AS now_secs
    ), due AS (
        SELECT jobs.tenant_id, jobs.job_id
        FROM public.chio_finding_market_jobs AS jobs CROSS JOIN clock
        WHERE jobs.tenant_id = requested_tenant_id
          AND jobs.available_at <= clock.now_secs
          AND (
              jobs.state IN ('pending', 'failed')
              OR (jobs.state = 'leased' AND jobs.lease_expires_at <= clock.now_secs)
          )
        ORDER BY jobs.available_at, jobs.created_at, jobs.job_id
        FOR UPDATE OF jobs SKIP LOCKED
        LIMIT LEAST(available_slots, requested_limit)
    )
    UPDATE public.chio_finding_market_jobs AS jobs
    SET state = 'leased', lease_owner = requested_worker_id,
        lease_expires_at = clock.now_secs + requested_lease_duration_secs,
        attempt_count = jobs.attempt_count + 1,
        lease_fence = jobs.lease_fence + 1,
        updated_at = clock.now_secs,
        last_error_code = NULL
    FROM due CROSS JOIN clock
    WHERE jobs.tenant_id = due.tenant_id AND jobs.job_id = due.job_id
    RETURNING jobs.*;
END
$_$;

CREATE FUNCTION public.chio_finding_market_complete_job(requested_tenant_id text, requested_job_id text, requested_worker_id text, requested_lease_fence bigint, requested_result_sha256 text, requested_result_json bytea) RETURNS smallint
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $_$
DECLARE
    retained public.chio_finding_market_jobs%ROWTYPE;
BEGIN
    IF requested_tenant_id IS NULL
        OR requested_tenant_id <> NULLIF(current_setting('chio.tenant_id', TRUE), '')
        OR requested_result_sha256 !~ '^[0-9a-f]{64}$'
        OR requested_result_json IS NULL
        OR octet_length(requested_result_json) NOT BETWEEN 1 AND 4194304
        OR requested_result_sha256 <> encode(sha256(requested_result_json), 'hex')
    THEN
        RETURN 4;
    END IF;
    PERFORM 1
    FROM public.chio_finding_market_tenants
    WHERE tenant_id = requested_tenant_id AND enabled
    FOR SHARE;
    IF NOT FOUND THEN
        RETURN 4;
    END IF;
    SELECT * INTO retained
    FROM public.chio_finding_market_jobs
    WHERE tenant_id = requested_tenant_id AND job_id = requested_job_id
    FOR UPDATE;
    IF NOT FOUND THEN
        RETURN 3;
    END IF;
    IF retained.state = 'completed' THEN
        IF retained.result_sha256 = requested_result_sha256
            AND retained.result_json = requested_result_json
        THEN
            RETURN 1;
        END IF;
        RETURN 2;
    END IF;
    IF retained.state <> 'leased'
        OR retained.lease_owner <> requested_worker_id
        OR retained.lease_fence <> requested_lease_fence
        OR retained.lease_expires_at <= floor(extract(epoch from clock_timestamp()))::bigint
    THEN
        RETURN 4;
    END IF;
    UPDATE public.chio_finding_market_jobs
    SET state = 'completed', lease_owner = NULL, lease_expires_at = NULL,
        result_sha256 = requested_result_sha256,
        result_json = requested_result_json,
        updated_at = floor(extract(epoch from clock_timestamp()))::bigint
    WHERE tenant_id = requested_tenant_id AND job_id = requested_job_id
      AND state = 'leased' AND lease_owner = requested_worker_id
      AND lease_fence = requested_lease_fence
      AND lease_expires_at > floor(extract(epoch from clock_timestamp()))::bigint;
    IF NOT FOUND THEN
        RETURN 4;
    END IF;
    RETURN 0;
END
$_$;

CREATE FUNCTION public.chio_finding_market_derive_status_subject() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public'
    AS $$
BEGIN
    IF NEW.aggregate_kind IN ('retraction', 'enforcement') THEN
        NEW.subject_finding_id := convert_from(NEW.payload_json, 'UTF8')::jsonb
            #>> '{body,finding_id}';
    ELSE
        NEW.subject_finding_id := NULL;
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION public.chio_finding_market_exhaust_job(requested_tenant_id text, requested_job_id text, requested_worker_id text, requested_lease_fence bigint, requested_error_code text) RETURNS boolean
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $_$
    WITH enabled_tenant AS MATERIALIZED (
        SELECT 1
        FROM public.chio_finding_market_tenants
        WHERE tenant_id = requested_tenant_id AND enabled
        FOR SHARE
    ), changed AS (
        UPDATE public.chio_finding_market_jobs
        SET state = 'exhausted', lease_owner = NULL, lease_expires_at = NULL,
            last_error_code = requested_error_code,
            updated_at = floor(extract(epoch from clock_timestamp()))::bigint
        WHERE requested_tenant_id = NULLIF(current_setting('chio.tenant_id', TRUE), '')
          AND EXISTS (SELECT 1 FROM enabled_tenant)
          AND requested_error_code ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
          AND tenant_id = requested_tenant_id AND job_id = requested_job_id
          AND state = 'leased' AND lease_owner = requested_worker_id
          AND lease_fence = requested_lease_fence
          AND lease_expires_at > floor(extract(epoch from clock_timestamp()))::bigint
        RETURNING 1
    ) SELECT EXISTS(SELECT 1 FROM changed)
$_$;

CREATE FUNCTION public.chio_finding_market_fail_job(requested_tenant_id text, requested_job_id text, requested_worker_id text, requested_lease_fence bigint, requested_error_code text, requested_retry_delay_secs bigint) RETURNS boolean
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $_$
    WITH enabled_tenant AS MATERIALIZED (
        SELECT 1
        FROM public.chio_finding_market_tenants
        WHERE tenant_id = requested_tenant_id AND enabled
        FOR SHARE
    ), changed AS (
        UPDATE public.chio_finding_market_jobs
        SET state = 'failed', lease_owner = NULL, lease_expires_at = NULL,
            last_error_code = requested_error_code,
            available_at = floor(extract(epoch from clock_timestamp()))::bigint
                + requested_retry_delay_secs,
            updated_at = floor(extract(epoch from clock_timestamp()))::bigint
        WHERE requested_tenant_id = NULLIF(current_setting('chio.tenant_id', TRUE), '')
          AND EXISTS (SELECT 1 FROM enabled_tenant)
          AND requested_retry_delay_secs BETWEEN 1 AND 3600
          AND requested_error_code ~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$'
          AND tenant_id = requested_tenant_id AND job_id = requested_job_id
          AND state = 'leased' AND lease_owner = requested_worker_id
          AND lease_fence = requested_lease_fence
          AND lease_expires_at > floor(extract(epoch from clock_timestamp()))::bigint
        RETURNING 1
    ) SELECT EXISTS(SELECT 1 FROM changed)
$_$;

CREATE FUNCTION public.chio_finding_market_guard_domain_projection_mutation() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public'
    AS $$
BEGIN
    IF session_user <> current_user
       AND current_user = pg_get_userbyid((
           SELECT relowner FROM pg_class WHERE oid = TG_RELID
       ))
    THEN
        IF TG_OP = 'UPDATE'
           AND NEW.tenant_id = OLD.tenant_id
           AND NEW.aggregate_kind = OLD.aggregate_kind
           AND NEW.aggregate_id = OLD.aggregate_id
           AND NEW.revision = OLD.revision + 1
           AND NEW.updated_at >= OLD.updated_at
        THEN
            RETURN NEW;
        END IF;
        IF TG_OP = 'DELETE' AND pg_trigger_depth() > 1 THEN
            RETURN OLD;
        END IF;
    END IF;
    RAISE EXCEPTION 'cognition-market domain projection cannot be mutated directly'
        USING ERRCODE = '55000';
END
$$;

CREATE FUNCTION public.chio_finding_market_initialize_authority_state() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $$
BEGIN
    INSERT INTO public.chio_finding_market_authority_state (
        tenant_id, authority, authority_epoch, mode,
        configuration_revision, updated_at
    ) VALUES (
        NEW.tenant_id, 'postgres', 1, 'authoritative',
        NEW.configuration_revision, NEW.created_at
    );
    RETURN NEW;
END
$$;

CREATE FUNCTION public.chio_finding_market_maintain_dpop_live_nonces() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $$
DECLARE
    subject TEXT;
    delta BIGINT;
BEGIN
    IF TG_OP = 'INSERT' THEN
        subject := NEW.tenant_id;
        delta := 1;
    ELSE
        subject := OLD.tenant_id;
        delta := -1;
    END IF;
    INSERT INTO public.chio_finding_market_dpop_admission_state
        (tenant_id, live_nonces, last_swept_at)
    VALUES (subject, 0, 0)
    ON CONFLICT (tenant_id) DO NOTHING;
    -- This counter clamps where the spend accumulator denies, because the
    -- expiry sweep deletes a tenant's stale nonces and then resets this
    -- counter from an exact count. Raising here would fail the statement
    -- that repairs the skew; an undercount survives only until that sweep.
    UPDATE public.chio_finding_market_dpop_admission_state
    SET live_nonces = GREATEST(live_nonces + delta, 0)
    WHERE tenant_id = subject;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION public.chio_finding_market_maintain_request_bindings() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $$
DECLARE
    subject TEXT;
    delta BIGINT;
BEGIN
    IF TG_OP = 'INSERT' THEN
        subject := NEW.tenant_id;
        delta := 1;
    ELSE
        subject := OLD.tenant_id;
        delta := -1;
    END IF;
    INSERT INTO public.chio_finding_market_dpop_admission_state
        (tenant_id, live_nonces, last_swept_at)
    VALUES (subject, 0, 0)
    ON CONFLICT (tenant_id) DO NOTHING;
    -- Clamped for the same reason as the nonce counter: the expiry sweep
    -- re-derives it from an exact count, and raising here would fail the
    -- statement that repairs the skew.
    UPDATE public.chio_finding_market_dpop_admission_state
    SET live_request_bindings = GREATEST(live_request_bindings + delta, 0)
    WHERE tenant_id = subject;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$$;

CREATE FUNCTION public.chio_finding_market_maintain_spend_period() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $$
DECLARE
    charged BIGINT := 0;
    consumed BIGINT;
    maximum BIGINT;
    period public.chio_finding_market_spend_reservations%ROWTYPE;
BEGIN
    IF TG_OP = 'INSERT' THEN
        IF NEW.state IN ('reserved', 'committed') THEN
            charged := NEW.units;
        END IF;
    ELSIF TG_OP = 'DELETE' THEN
        IF OLD.state IN ('reserved', 'committed') THEN
            charged := -OLD.units;
        END IF;
    ELSE
        -- A reservation records what it charged, so only its state moves
        -- after it is written. Allowing its units to change would let a
        -- writer enlarge a reservation that is already charged without any
        -- state transition to account for, leaving the accumulator, and the
        -- ceiling enforced against it, holding the original amount.
        IF NEW.tenant_id <> OLD.tenant_id
           OR NEW.reservation_id <> OLD.reservation_id
           OR NEW.billing_period <> OLD.billing_period
           OR NEW.units <> OLD.units THEN
            RAISE EXCEPTION 'spend reservation identity and units are immutable'
                USING ERRCODE = '23000';
        END IF;
        IF OLD.state IN ('reserved', 'committed') AND NEW.state = 'released' THEN
            charged := -OLD.units;
        ELSIF OLD.state = 'released' AND NEW.state IN ('reserved', 'committed') THEN
            charged := NEW.units;
        END IF;
    END IF;
    IF charged = 0 THEN
        RETURN COALESCE(NEW, OLD);
    END IF;
    period := COALESCE(NEW, OLD);
    INSERT INTO public.chio_finding_market_spend_periods
        (tenant_id, billing_period, consumed_units, updated_at)
    VALUES (period.tenant_id, period.billing_period, 0, period.updated_at)
    ON CONFLICT (tenant_id, billing_period) DO NOTHING;
    SELECT consumed_units INTO consumed
    FROM public.chio_finding_market_spend_periods
    WHERE tenant_id = period.tenant_id
      AND billing_period = period.billing_period
    FOR UPDATE;
    IF consumed IS NULL THEN
        RAISE EXCEPTION 'spend period accumulator is not readable in this tenant context'
            USING ERRCODE = '42501';
    END IF;
    consumed := consumed + charged;
    -- Clamping a negative result at zero would discard the skew that
    -- produced it: the accumulator would then undercount the reservations
    -- still charged, and a later insert would pass a ceiling that actual
    -- reserved and committed spend already exceeds. Nothing re-derives this
    -- accumulator at runtime, so an underflow is unrecoverable accounting
    -- and denies rather than becoming authoritative.
    IF consumed < 0 THEN
        RAISE EXCEPTION 'spend period accumulator underflowed for tenant %', period.tenant_id
            USING ERRCODE = '23000';
    END IF;
    UPDATE public.chio_finding_market_spend_periods
    SET consumed_units = consumed,
        updated_at = period.updated_at
    WHERE tenant_id = period.tenant_id
      AND billing_period = period.billing_period;
    IF charged > 0 THEN
        SELECT max_monthly_spend_units INTO maximum
        FROM public.chio_finding_market_tenants
        WHERE tenant_id = period.tenant_id;
        IF maximum IS NULL OR consumed > maximum THEN
            RAISE EXCEPTION 'tenant monthly spend ceiling exceeded'
                USING ERRCODE = '23514',
                      CONSTRAINT = 'chio_finding_market_spend_period_ceiling_v1';
        END IF;
    END IF;
    RETURN COALESCE(NEW, OLD);
END
$$;

CREATE FUNCTION public.chio_finding_market_reject_immutable_mutation() RETURNS trigger
    LANGUAGE plpgsql
    SET search_path TO 'pg_catalog', 'public'
    AS $$
BEGIN
    IF session_user <> current_user
       AND current_user = pg_get_userbyid((
           SELECT relowner FROM pg_class WHERE oid = TG_RELID
       ))
    THEN
        RETURN OLD;
    END IF;
    RAISE EXCEPTION 'append-only cognition-market row cannot be mutated'
        USING ERRCODE = '55000';
END
$$;

CREATE FUNCTION public.chio_finding_market_relinquish_job_lease(requested_tenant_id text, requested_job_id text, requested_worker_id text, requested_lease_fence bigint) RETURNS boolean
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $$
    WITH enabled_tenant AS MATERIALIZED (
        SELECT 1
        FROM public.chio_finding_market_tenants
        WHERE tenant_id = requested_tenant_id AND enabled
        FOR SHARE
    ), changed AS (
        UPDATE public.chio_finding_market_jobs
        SET state = 'pending', lease_owner = NULL, lease_expires_at = NULL,
            attempt_count = attempt_count - 1,
            available_at = floor(extract(epoch from clock_timestamp()))::bigint,
            last_error_code = NULL,
            updated_at = floor(extract(epoch from clock_timestamp()))::bigint
        WHERE requested_tenant_id = NULLIF(current_setting('chio.tenant_id', TRUE), '')
          AND EXISTS (SELECT 1 FROM enabled_tenant)
          AND tenant_id = requested_tenant_id AND job_id = requested_job_id
          AND state = 'leased' AND lease_owner = requested_worker_id
          AND lease_fence = requested_lease_fence AND attempt_count > 0
        RETURNING 1
    ) SELECT EXISTS(SELECT 1 FROM changed)
$$;

CREATE FUNCTION public.chio_finding_market_renew_job_lease(requested_tenant_id text, requested_job_id text, requested_worker_id text, requested_lease_fence bigint, requested_lease_duration_secs bigint) RETURNS bigint
    LANGUAGE sql SECURITY DEFINER
    SET search_path TO 'pg_catalog', 'public'
    AS $$
    WITH enabled_tenant AS MATERIALIZED (
        SELECT 1
        FROM public.chio_finding_market_tenants
        WHERE tenant_id = requested_tenant_id AND enabled
        FOR SHARE
    )
    UPDATE public.chio_finding_market_jobs
    SET lease_expires_at = floor(extract(epoch from clock_timestamp()))::bigint
            + requested_lease_duration_secs,
        updated_at = floor(extract(epoch from clock_timestamp()))::bigint
    WHERE requested_tenant_id = NULLIF(current_setting('chio.tenant_id', TRUE), '')
      AND EXISTS (SELECT 1 FROM enabled_tenant)
      AND requested_lease_duration_secs BETWEEN 1 AND 3600
      AND tenant_id = requested_tenant_id AND job_id = requested_job_id
      AND state = 'leased' AND lease_owner = requested_worker_id
      AND lease_fence = requested_lease_fence
      AND lease_expires_at > floor(extract(epoch from clock_timestamp()))::bigint
    RETURNING lease_expires_at
$$;

ALTER TABLE ONLY public.chio_finding_market_aggregate_events
    ADD CONSTRAINT chio_finding_market_aggregate_events_pkey PRIMARY KEY (tenant_id, aggregate_kind, aggregate_id, revision);

ALTER TABLE ONLY public.chio_finding_market_aggregate_events
    ADD CONSTRAINT chio_finding_market_aggregate_events_revision_digest_v1 UNIQUE (tenant_id, aggregate_kind, aggregate_id, revision, event_sha256);

ALTER TABLE ONLY public.chio_finding_market_aggregate_events
    ADD CONSTRAINT chio_finding_market_aggregate_events_tenant_id_event_id_key UNIQUE (tenant_id, event_id);

ALTER TABLE ONLY public.chio_finding_market_aggregate_heads
    ADD CONSTRAINT chio_finding_market_aggregate_heads_pkey PRIMARY KEY (tenant_id, aggregate_kind, aggregate_id);

ALTER TABLE ONLY public.chio_finding_market_api_keys
    ADD CONSTRAINT chio_finding_market_api_keys_pkey PRIMARY KEY (tenant_id, key_id);

ALTER TABLE ONLY public.chio_finding_market_authority_state
    ADD CONSTRAINT chio_finding_market_authority_state_pkey PRIMARY KEY (tenant_id);

ALTER TABLE ONLY public.chio_finding_market_capability_request_admissions
    ADD CONSTRAINT chio_finding_market_capability_request_admissions_pkey PRIMARY KEY (tenant_id, capability_id, request_sha256);

ALTER TABLE ONLY public.chio_finding_market_capability_uses
    ADD CONSTRAINT chio_finding_market_capability_uses_pkey PRIMARY KEY (tenant_id, capability_id);

ALTER TABLE ONLY public.chio_finding_market_domain_event_contracts
    ADD CONSTRAINT chio_finding_market_domain_event_contracts_pkey PRIMARY KEY (aggregate_kind, event_kind, artifact_schema);

ALTER TABLE ONLY public.chio_finding_market_domain_projections
    ADD CONSTRAINT chio_finding_market_domain_projections_pkey PRIMARY KEY (tenant_id, aggregate_kind, aggregate_id);

ALTER TABLE ONLY public.chio_finding_market_dpop_admission_state
    ADD CONSTRAINT chio_finding_market_dpop_admission_state_pkey PRIMARY KEY (tenant_id);

ALTER TABLE ONLY public.chio_finding_market_dpop_nonces
    ADD CONSTRAINT chio_finding_market_dpop_nonces_pkey PRIMARY KEY (tenant_id, capability_id, nonce_sha256);

ALTER TABLE ONLY public.chio_finding_market_jobs
    ADD CONSTRAINT chio_finding_market_jobs_pkey PRIMARY KEY (tenant_id, job_id);

ALTER TABLE ONLY public.chio_finding_market_principal_key_overlaps
    ADD CONSTRAINT chio_finding_market_principal_key_overlaps_pkey PRIMARY KEY (tenant_id, principal_id, capability_key_id);

ALTER TABLE ONLY public.chio_finding_market_principals
    ADD CONSTRAINT chio_finding_market_principals_tenant_id_capability_key_id_key UNIQUE (tenant_id, capability_key_id);

ALTER TABLE ONLY public.chio_finding_market_principals
    ADD CONSTRAINT chio_finding_market_principals_pkey PRIMARY KEY (tenant_id, principal_id);

ALTER TABLE ONLY public.chio_finding_market_security_events
    ADD CONSTRAINT chio_finding_market_security_events_pkey PRIMARY KEY (tenant_id, event_id);

ALTER TABLE ONLY public.chio_finding_market_spend_periods
    ADD CONSTRAINT chio_finding_market_spend_periods_pkey PRIMARY KEY (tenant_id, billing_period);

ALTER TABLE ONLY public.chio_finding_market_spend_reservations
    ADD CONSTRAINT chio_finding_market_spend_reservations_pkey PRIMARY KEY (tenant_id, reservation_id);

ALTER TABLE ONLY public.chio_finding_market_tenants
    ADD CONSTRAINT chio_finding_market_tenants_pkey PRIMARY KEY (tenant_id);

CREATE INDEX chio_finding_market_aggregate_events_history ON public.chio_finding_market_aggregate_events USING btree (tenant_id, aggregate_kind, aggregate_id, revision);

CREATE INDEX chio_finding_market_api_keys_principal ON public.chio_finding_market_api_keys USING btree (tenant_id, principal_id, active_from, expires_at);

CREATE INDEX chio_finding_market_capability_request_expiry ON public.chio_finding_market_capability_request_admissions USING btree (tenant_id, expires_at);

CREATE INDEX chio_finding_market_capability_uses_expiry ON public.chio_finding_market_capability_uses USING btree (tenant_id, expires_at);

CREATE INDEX chio_finding_market_domain_projection_status_subject_v1 ON public.chio_finding_market_domain_projections USING btree (tenant_id, subject_finding_id, aggregate_kind, aggregate_id) WHERE (subject_finding_id IS NOT NULL);

CREATE INDEX chio_finding_market_dpop_nonces_expiry ON public.chio_finding_market_dpop_nonces USING btree (tenant_id, valid_through);

CREATE INDEX chio_finding_market_jobs_due ON public.chio_finding_market_jobs USING btree (tenant_id, state, available_at, created_at, job_id);

CREATE INDEX chio_finding_market_spend_period ON public.chio_finding_market_spend_reservations USING btree (tenant_id, billing_period, state);

ALTER TABLE ONLY public.chio_finding_market_aggregate_events
    ADD CONSTRAINT chio_finding_market_aggregate_events_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

ALTER TABLE ONLY public.chio_finding_market_aggregate_heads
    ADD CONSTRAINT chio_finding_market_aggregate_heads_event_fk FOREIGN KEY (tenant_id, aggregate_kind, aggregate_id, revision) REFERENCES public.chio_finding_market_aggregate_events(tenant_id, aggregate_kind, aggregate_id, revision);

ALTER TABLE ONLY public.chio_finding_market_aggregate_heads
    ADD CONSTRAINT chio_finding_market_aggregate_heads_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

ALTER TABLE ONLY public.chio_finding_market_api_keys
    ADD CONSTRAINT chio_finding_market_api_keys_tenant_id_principal_id_fkey FOREIGN KEY (tenant_id, principal_id) REFERENCES public.chio_finding_market_principals(tenant_id, principal_id);

ALTER TABLE ONLY public.chio_finding_market_api_keys
    ADD CONSTRAINT chio_finding_market_api_keys_tenant_id_rotated_from_key_id_fkey FOREIGN KEY (tenant_id, rotated_from_key_id) REFERENCES public.chio_finding_market_api_keys(tenant_id, key_id);

ALTER TABLE ONLY public.chio_finding_market_authority_state
    ADD CONSTRAINT chio_finding_market_authority_state_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

ALTER TABLE ONLY public.chio_finding_market_capability_request_admissions
    ADD CONSTRAINT chio_finding_market_capability_request_admission_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

ALTER TABLE ONLY public.chio_finding_market_capability_uses
    ADD CONSTRAINT chio_finding_market_capability_uses_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

ALTER TABLE ONLY public.chio_finding_market_domain_projections
    ADD CONSTRAINT chio_finding_market_domain_projection_contract_v1 FOREIGN KEY (aggregate_kind, event_kind, artifact_schema) REFERENCES public.chio_finding_market_domain_event_contracts(aggregate_kind, event_kind, artifact_schema);

ALTER TABLE ONLY public.chio_finding_market_domain_projections
    ADD CONSTRAINT chio_finding_market_domain_projection_head_v1 FOREIGN KEY (tenant_id, aggregate_kind, aggregate_id, revision, event_sha256) REFERENCES public.chio_finding_market_aggregate_events(tenant_id, aggregate_kind, aggregate_id, revision, event_sha256) ON DELETE CASCADE;

ALTER TABLE ONLY public.chio_finding_market_domain_projections
    ADD CONSTRAINT chio_finding_market_domain_projections_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

ALTER TABLE ONLY public.chio_finding_market_dpop_admission_state
    ADD CONSTRAINT chio_finding_market_dpop_admission_state_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

ALTER TABLE ONLY public.chio_finding_market_dpop_nonces
    ADD CONSTRAINT chio_finding_market_dpop_nonces_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

ALTER TABLE ONLY public.chio_finding_market_jobs
    ADD CONSTRAINT chio_finding_market_jobs_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

ALTER TABLE ONLY public.chio_finding_market_principal_key_overlaps
    ADD CONSTRAINT chio_finding_market_principal_key_overlaps_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

ALTER TABLE ONLY public.chio_finding_market_principals
    ADD CONSTRAINT chio_finding_market_principals_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

ALTER TABLE ONLY public.chio_finding_market_security_events
    ADD CONSTRAINT chio_finding_market_security_events_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

ALTER TABLE ONLY public.chio_finding_market_spend_periods
    ADD CONSTRAINT chio_finding_market_spend_periods_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

ALTER TABLE ONLY public.chio_finding_market_spend_reservations
    ADD CONSTRAINT chio_finding_market_spend_reservations_tenant_id_fkey FOREIGN KEY (tenant_id) REFERENCES public.chio_finding_market_tenants(tenant_id);

CREATE TRIGGER chio_finding_market_aggregate_events_immutable BEFORE DELETE OR UPDATE ON public.chio_finding_market_aggregate_events FOR EACH ROW EXECUTE FUNCTION public.chio_finding_market_reject_immutable_mutation();

CREATE TRIGGER chio_finding_market_domain_event_contracts_immutable BEFORE DELETE OR UPDATE ON public.chio_finding_market_domain_event_contracts FOR EACH ROW EXECUTE FUNCTION public.chio_finding_market_reject_immutable_mutation();

CREATE TRIGGER chio_finding_market_domain_projections_derive_status_subject BEFORE INSERT OR UPDATE ON public.chio_finding_market_domain_projections FOR EACH ROW EXECUTE FUNCTION public.chio_finding_market_derive_status_subject();

CREATE TRIGGER chio_finding_market_domain_projections_immutable BEFORE DELETE OR UPDATE ON public.chio_finding_market_domain_projections FOR EACH ROW EXECUTE FUNCTION public.chio_finding_market_guard_domain_projection_mutation();

CREATE TRIGGER chio_finding_market_dpop_nonce_accounting AFTER INSERT OR DELETE ON public.chio_finding_market_dpop_nonces FOR EACH ROW EXECUTE FUNCTION public.chio_finding_market_maintain_dpop_live_nonces();

CREATE TRIGGER chio_finding_market_principal_key_overlaps_immutable BEFORE DELETE OR UPDATE ON public.chio_finding_market_principal_key_overlaps FOR EACH ROW EXECUTE FUNCTION public.chio_finding_market_reject_immutable_mutation();

CREATE TRIGGER chio_finding_market_request_binding_accounting AFTER INSERT OR DELETE ON public.chio_finding_market_capability_request_admissions FOR EACH ROW EXECUTE FUNCTION public.chio_finding_market_maintain_request_bindings();

CREATE TRIGGER chio_finding_market_security_events_immutable BEFORE DELETE OR UPDATE ON public.chio_finding_market_security_events FOR EACH ROW EXECUTE FUNCTION public.chio_finding_market_reject_immutable_mutation();

CREATE TRIGGER chio_finding_market_spend_period_accounting AFTER INSERT OR DELETE OR UPDATE ON public.chio_finding_market_spend_reservations FOR EACH ROW EXECUTE FUNCTION public.chio_finding_market_maintain_spend_period();

CREATE TRIGGER chio_finding_market_tenants_initialize_authority_state AFTER INSERT ON public.chio_finding_market_tenants FOR EACH ROW EXECUTE FUNCTION public.chio_finding_market_initialize_authority_state();

ALTER TABLE public.chio_finding_market_aggregate_events ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_aggregate_heads ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_api_keys ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_authority_state ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_capability_request_admissions ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_capability_uses ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_domain_projections ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_dpop_admission_state ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_dpop_nonces ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_jobs ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_principal_key_overlaps ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_principals ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_security_events ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_spend_periods ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_spend_reservations ENABLE ROW LEVEL SECURITY;

ALTER TABLE public.chio_finding_market_tenants ENABLE ROW LEVEL SECURITY;

CREATE POLICY chio_finding_market_aggregate_events_tenant_isolation ON public.chio_finding_market_aggregate_events USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_aggregate_heads_tenant_isolation ON public.chio_finding_market_aggregate_heads USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_api_keys_tenant_isolation ON public.chio_finding_market_api_keys USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_authority_state_tenant_isolation ON public.chio_finding_market_authority_state USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_capability_request_admissions_tenant_isolat ON public.chio_finding_market_capability_request_admissions USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_capability_uses_tenant_isolation ON public.chio_finding_market_capability_uses USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_domain_projections_tenant_isolation ON public.chio_finding_market_domain_projections USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_dpop_admission_state_tenant_isolation ON public.chio_finding_market_dpop_admission_state USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_dpop_nonces_tenant_isolation ON public.chio_finding_market_dpop_nonces USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_jobs_tenant_isolation ON public.chio_finding_market_jobs USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_principal_key_overlaps_tenant_isolation ON public.chio_finding_market_principal_key_overlaps USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_principals_tenant_isolation ON public.chio_finding_market_principals USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_security_events_tenant_isolation ON public.chio_finding_market_security_events USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_spend_periods_tenant_isolation ON public.chio_finding_market_spend_periods USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_spend_reservations_tenant_isolation ON public.chio_finding_market_spend_reservations USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

CREATE POLICY chio_finding_market_tenants_tenant_isolation ON public.chio_finding_market_tenants USING ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text))) WITH CHECK ((tenant_id = NULLIF(current_setting('chio.tenant_id'::text, true), ''::text)));

REVOKE ALL ON FUNCTION public.chio_finding_market_append_aggregate_event(requested_tenant_id text, requested_aggregate_kind text, requested_aggregate_id text, expected_revision bigint, expected_event_sha256 text, requested_event_id text, requested_event_kind text, requested_payload_sha256 text, requested_payload_json bytea, requested_event_sha256 text, requested_committed_at bigint) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.chio_finding_market_append_domain_event(requested_tenant_id text, requested_aggregate_kind text, requested_aggregate_id text, expected_revision bigint, expected_event_sha256 text, requested_event_id text, requested_event_kind text, requested_artifact_schema text, requested_payload_sha256 text, requested_payload_json bytea, requested_event_sha256 text, requested_committed_at bigint) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.chio_finding_market_claim_jobs(requested_tenant_id text, requested_worker_id text, requested_lease_duration_secs bigint, requested_limit bigint) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.chio_finding_market_complete_job(requested_tenant_id text, requested_job_id text, requested_worker_id text, requested_lease_fence bigint, requested_result_sha256 text, requested_result_json bytea) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.chio_finding_market_derive_status_subject() FROM PUBLIC;

REVOKE ALL ON FUNCTION public.chio_finding_market_exhaust_job(requested_tenant_id text, requested_job_id text, requested_worker_id text, requested_lease_fence bigint, requested_error_code text) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.chio_finding_market_fail_job(requested_tenant_id text, requested_job_id text, requested_worker_id text, requested_lease_fence bigint, requested_error_code text, requested_retry_delay_secs bigint) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.chio_finding_market_initialize_authority_state() FROM PUBLIC;

REVOKE ALL ON FUNCTION public.chio_finding_market_maintain_dpop_live_nonces() FROM PUBLIC;

REVOKE ALL ON FUNCTION public.chio_finding_market_maintain_request_bindings() FROM PUBLIC;

REVOKE ALL ON FUNCTION public.chio_finding_market_maintain_spend_period() FROM PUBLIC;

REVOKE ALL ON FUNCTION public.chio_finding_market_relinquish_job_lease(requested_tenant_id text, requested_job_id text, requested_worker_id text, requested_lease_fence bigint) FROM PUBLIC;

REVOKE ALL ON FUNCTION public.chio_finding_market_renew_job_lease(requested_tenant_id text, requested_job_id text, requested_worker_id text, requested_lease_fence bigint, requested_lease_duration_secs bigint) FROM PUBLIC;

INSERT INTO public.chio_finding_market_domain_event_contracts (
    aggregate_kind, event_kind, artifact_schema, signed_artifact
) VALUES
    ('admission', 'admission.admitted', 'chio.finding.admission.v1', TRUE),
    ('appeal', 'appeal.finalized', 'chio.finding.challenge-enforcement.v1', TRUE),
    ('audit_round', 'audit.finalized', 'chio.finding.audit-report.v1', TRUE),
    ('challenge', 'challenge.submitted', 'chio.finding.challenge.v1', TRUE),
    ('challenge_outcome', 'challenge.finalized', 'chio.finding.challenge-outcome.v1', TRUE),
    ('collateral', 'collateral.registered', 'chio.finding.bond-backing.v1', TRUE),
    ('delivery', 'delivery.accepted', 'chio.finding.hosted-authenticated-delivery.v1', TRUE),
    ('enforcement', 'enforcement.finalized', 'chio.finding.challenge-enforcement.v1', TRUE),
    ('failed_delivery', 'delivery.failed', 'chio.finding.failed-delivery.v1', TRUE),
    ('finding', 'finding.published', 'chio.finding.v1', TRUE),
    ('liability', 'liability.assessed', 'chio.finding.liability.v1', TRUE),
    ('listing', 'listing.activated', 'chio.finding.market-terms.v1', TRUE),
    ('participation', 'participation.admitted', 'chio.finding.claim-allocation.v1', TRUE),
    ('penalty', 'penalty.assessed', 'chio.registry.market-penalty.v1', TRUE),
    ('profile', 'profile.registered', 'chio.finding.challenge-verifier-profile.v1', TRUE),
    ('purchase', 'purchase.authorized', 'chio.finding.purchase-record.v1', TRUE),
    ('purchase_terminal', 'purchase.settled', 'chio.finding.purchase-result.v1', TRUE),
    ('recipe', 'recipe.registered', 'chio.finding.replay-recipe-input.v1', FALSE),
    ('retraction', 'retraction.voluntary', 'chio.finding.voluntary-retraction.v1', TRUE),
    ('reveal', 'reveal.committed', 'chio.finding.purchase-result.v1', TRUE),
    ('settlement', 'settlement.terminal', 'chio.commerce.settlement-packet.v1', FALSE),
    ('status_epoch', 'status.published', 'chio.finding.status-epoch.v1', TRUE),
    ('verified_fix', 'verified_fix.submitted', 'chio.finding.verified-fix-submission.v1', TRUE);
