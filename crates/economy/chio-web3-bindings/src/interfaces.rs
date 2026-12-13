//! Artifact-derived Alloy bindings for the official Chio web3 contract family.

pub(crate) mod anchor_registry_bindings {
    use alloy::sol;

    sol!(
        IChioAnchorRegistry,
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/artifacts/interfaces/IChioAnchorRegistry.json"
        )
    );
}

pub(crate) mod escrow_bindings {
    use alloy::sol;

    sol!(
        IChioEscrow,
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/artifacts/interfaces/IChioEscrow.json"
        )
    );
}

pub(crate) mod bond_vault_bindings {
    use alloy::sol;

    sol!(
        IChioBondVault,
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/artifacts/interfaces/IChioBondVault.json"
        )
    );
}

pub(crate) mod price_resolver_bindings {
    use alloy::sol;

    sol!(
        IChioPriceResolver,
        concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/artifacts/interfaces/IChioPriceResolver.json"
        )
    );
}

pub use anchor_registry_bindings::IChioAnchorRegistry;
pub use bond_vault_bindings::IChioBondVault;
pub use escrow_bindings::IChioEscrow;
pub use price_resolver_bindings::IChioPriceResolver;
