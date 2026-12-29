//! The committed generated code is what the generator produces today.

#[test]
fn generated_code_is_up_to_date() {
    for (path, source) in xtask::generate().expect("generator") {
        let committed = std::fs::read_to_string(xtask::root().join(&path)).unwrap_or_default();
        assert!(
            committed == source,
            "{path} is out of date: run `cargo xtask gen`"
        );
    }
}
