#[path = "manifest_admission/consumer_corpus.rs"]
mod consumer_corpus;

use consumer_corpus::{consumer_corpus_path, consumer_corpus_text};

#[test]
#[ignore = "regenerator: rewrite tests/bindings/fixtures/manifest-consumers.json from the manifest builder; run with --ignored"]
fn regenerate_manifest_consumer_corpus() {
    let path = consumer_corpus_path();
    std::fs::write(&path, consumer_corpus_text())
        .unwrap_or_else(|error| panic!("write {}: {error}", path.display()));
}
