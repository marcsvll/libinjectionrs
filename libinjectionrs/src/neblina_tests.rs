//! Regression tests of the fixes this fork carries. Every expected fingerprint
//! is what the C library (libinjection 85e252a) returns for the same input.

use crate::detect_sqli;

fn fingerprint(input: &str) -> Option<String> {
    let result = detect_sqli(input.as_bytes());
    result
        .is_injection()
        .then(|| result.fingerprint.map(|f| f.as_str().to_string()))
        .flatten()
}

#[test]
fn keywords_of_three_words_are_assembled() {
    for (input, expected) in [
        ("1 IN BOOLEAN MODE) AND 1", "1k)&1"),
        ("1' IN BOOLEAN MODE) AND 1", "sk)&1"),
        ("1' in boolean mode) and 1", "sk)&1"),
        ("1 LOCK IN SHARE MODE UNION SELECT 1", "1kUE1"),
        ("1; CREATE OR REPLACE FUNCTION SLEEP(int)", "1;Tkf"),
        ("1 WHERE 1=1; CREATE OR REPLACE FUNCTION", "1k1;T"),
    ] {
        assert_eq!(fingerprint(input).as_deref(), Some(expected), "{input:?}");
    }
}

#[test]
fn the_words_of_such_a_keyword_alone_are_still_not_an_injection() {
    for input in ["IN BOOLEAN MODE", "1 IN BOOLEAN MODE", "1 IN BOOLEAN", "LOCK IN SHARE MODE", "1; CREATE OR REPLACE"] {
        assert_eq!(fingerprint(input), None, "{input:?}");
    }
}

#[test]
fn into_outfile_is_recognized_in_any_case() {
    for (input, expected) in [
        ("1 INTO OUTFILE 'a'", "1ks"),
        ("1 into outfile 'a'", "1ks"),
        ("1 Into Outfile 1", "1k1"),
        ("1 into dumpfile 'a'", "1ks"),
    ] {
        assert_eq!(fingerprint(input).as_deref(), Some(expected), "{input:?}");
    }
}
