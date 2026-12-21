use std::process::Command;

#[test]
fn interactive_ui_is_portable_and_separate_from_the_static_export() {
    let result = Command::new(env!("CARGO_BIN_EXE_lasr-review")).arg("ui").output().unwrap();
    assert!(result.status.success());
    let page = String::from_utf8(result.stdout).unwrap();
    for expected in ["connect-src 'none'", "type=\"file\"", "Open JSON", "Export", "Cases", "Metrics",
                     "/* report validation:start */", "MAX_JSON_DEPTH=66", "MAX_FINALIZED_AT=80",
                     "Duplicate JSON key.", "Too many nested levels.", "data-focus=\"pager:next\""] {
        assert!(page.contains(expected), "missing {expected}");
    }
    for forbidden in ["<script src=", "<iframe", "localStorage", "fetch(", "XMLHttpRequest"] {
        assert!(!page.contains(forbidden), "unexpected {forbidden}");
    }
}

#[test]
fn ui_does_not_copy_private_inputs_to_html() {
    let output = Command::new(env!("CARGO_BIN_EXE_lasr-review"))
        .args(["ui", "examples/graded.json"]).output().unwrap();
    assert_eq!(output.status.code(), Some(2));
    assert!(output.stdout.is_empty());
}
