#[path = "../proof_fixture_build.rs"]
mod proof_fixture_build;

fn main() -> Result<(), Box<dyn std::error::Error>> {
    proof_fixture_build::generate()
}
