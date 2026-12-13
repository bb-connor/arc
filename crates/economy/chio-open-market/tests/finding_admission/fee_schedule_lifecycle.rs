#[test]
fn fee_schedule_issued_after_the_verification_clock_rejects() {
    with_fiscal(|resolver| {
        let mut web = base_web();
        let schedule_body = &web.schedule.body;
        let request = OpenMarketFeeScheduleIssueRequest {
            scope: schedule_body.scope.clone(),
            publication_fee: schedule_body.publication_fee.clone(),
            dispute_fee: schedule_body.dispute_fee.clone(),
            market_participation_fee: schedule_body.market_participation_fee.clone(),
            bond_requirements: schedule_body.bond_requirements.clone(),
            issued_by: schedule_body.issued_by.clone(),
            issued_at: Some(NOW + 1),
            expires_at: schedule_body.expires_at,
            note: schedule_body.note.clone(),
        };
        let future_schedule = build_open_market_fee_schedule_artifact(
            &schedule_body.governing_operator_id,
            schedule_body.governing_operator_name.clone(),
            &request,
            NOW + 1,
        )
        .test_expect("build future-issued fee schedule");
        web.schedule = SignedOpenMarketFeeSchedule::sign(
            future_schedule,
            &signer(AuthorityRole::OperatorConfig, &keypair(22)),
        )
        .test_expect("sign future-issued fee schedule");
        web.schedule_ref = web
            .schedule
            .body_ref()
            .test_expect("future schedule digest");
        web.backing = signed_backing(
            &keypair(4),
            &web.seller,
            &web.finding,
            &web.authorization_ref,
            &web.schedule_ref,
            &web.terms_ref,
        );
        web.backing_ref = web
            .backing
            .body_ref()
            .test_expect("future schedule backing digest");
        let bindings = web.bindings();
        web.admission = signed_admission(&web.venue, &web.finding, &bindings);

        let mut context = web.context(resolver);
        context.fee_schedule_gate = FindingFeeScheduleGate::Ungoverned;
        context.allocation_snapshot.status = FindingAllocationStatus::Available;
        context.allocation_snapshot.active_admission_id = None;
        assert_eq!(
            verify_finding_admission_for_activation(&web.admission, &context).err(),
            Some(FindingAdmissionError::FeeScheduleNotYetLive)
        );
    });
}

#[test]
fn fiscal_fallback_requires_the_selected_operator_config_key() {
    with_fiscal(|resolver| {
        let mut web = base_web();
        verify_finding_admission(&web.admission, &web.context(resolver))
            .test_expect("the selected operator signed the fallback schedule");
        web.authority.fee_schedule = id(25);
        assert!(matches!(
            verify_finding_admission(&web.admission, &web.context(resolver)),
            Err(FindingAdmissionError::FeeScheduleUnauthorized(
                chio_open_market::fiscal_adapter::FiscalOpenMarketError::InvalidFeeSchedule(_)
            ))
        ));
    });
}
