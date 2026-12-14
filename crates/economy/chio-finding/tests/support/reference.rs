pub fn reference(text: &str) -> chio_core_types::receipt::lineage::SignedBodyRef {
    match chio_core_types::receipt::lineage::SignedBodyRef::from_hex(text) {
        Ok(reference) => reference,
        Err(error) => panic!("invalid test reference {error}"),
    }
}
