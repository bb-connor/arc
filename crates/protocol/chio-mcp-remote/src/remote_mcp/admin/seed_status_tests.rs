use super::*;

#[tokio::test]
async fn seed_rotation_refuses_without_opening_custody() -> Result<(), axum::Error> {
    for (configured, expected) in [
        (
            true,
            "seed-file authority rotates through the key log: chio key rotate",
        ),
        (
            false,
            "remote authority admin requires --authority-seed-file or --authority-db",
        ),
    ] {
        let response = seed_rotation_refusal(configured);
        assert_eq!(response.status(), StatusCode::CONFLICT);
        let body = axum::body::to_bytes(response.into_body(), 256).await?;
        assert_eq!(body.as_ref(), expected.as_bytes());
    }
    Ok(())
}
