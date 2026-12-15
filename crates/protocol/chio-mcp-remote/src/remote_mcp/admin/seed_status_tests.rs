use super::*;

#[tokio::test]
async fn seed_rotation_refuses_without_opening_custody() -> Result<(), axum::Error> {
    for (configured, expected) in [
        (
            true,
            "the kernel's Capability role key rotates through the key log: chio key rotate",
        ),
        (
            false,
            "remote authority admin requires --kernel-capability-key",
        ),
    ] {
        let response = seed_rotation_refusal(configured);
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(response.into_body(), 256).await?;
        assert_eq!(body.as_ref(), expected.as_bytes());
    }
    Ok(())
}
