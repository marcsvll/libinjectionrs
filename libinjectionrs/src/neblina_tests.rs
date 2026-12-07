//! Regression tests of the fixes this fork carries. Every expected fingerprint
//! is what the C library (libinjection 85e252a) returns for the same input; the XSS
//! verdicts below are those of libinjection 4.0.3 (`src/test_error_handling.c`).

use crate::{detect_sqli, detect_xss};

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

/// GHSA-r97g-xfh2-h3jj: browsers strip TAB, LF and CR anywhere in a URL, so a scheme
/// split by one, raw or as a character reference, is still that scheme. The cases are
/// libinjection 4.0.3's `test_xss_url_whitespace`.
#[test]
fn a_url_scheme_split_by_tab_lf_or_cr_is_still_that_scheme() {
    for input in [
        "<a href=\"ja\tvascript:alert(1)\">x</a>",
        "<a href=\"ja\rvascript:alert(1)\">x</a>",
        "<a href=\"ja&#9;vascript:alert(1)\">x</a>",
        "<a href=\"ja&#x09;vascript:alert(1)\">x</a>",
        "<a href=\"ja&#13;vascript:alert(1)\">x</a>",
        "<a href=\"ja&#10;vascript:alert(1)\">x</a>",
        "<a href=\"ja&Tab;vascript:alert(1)\">x</a>",
        "<a href=\"ja&NewLine;vascript:alert(1)\">x</a>",
        "<a href=\"&Tab;javascript:alert(1)\">x</a>",
        "<form action=\"ja\tvascript:alert(1)\">",
        "<button formaction=\"ja&#9;vascript:alert(1)\">x</button>",
        "<a href=\"vb&#9;script:x\">x</a>",
        "<a href=\"da&#9;ta:text/html,x\">x</a>",
        "<a href=\"vb&NewLine;script:x\">x</a>",
        "<a href=\"view-so&Tab;urce:http://x\">x</a>",
        "<a href=\"ja&Tab;&Tab;vascript:alert(1)\">x</a>",
        "<a href=\"ja&#9;&#0;vascript:alert(1)\">x</a>",
        "<a href='ja&Tab;vascript:alert(1)'>x</a>",
        "<a href=ja&Tab;vascript:alert(1)>x</a>",
        "<a href=`ja&Tab;vascript:alert(1)`>x</a>",
        "<a href=\"java&#330;\">x</a>",
        "<a href=\"data&#x1004A;:\">x</a>",
        "<a href=\"java\t\">x</a>",
        "<a href=\"view-so\t&#9;urce:http://x\">x</a>",
    ] {
        assert!(detect_xss(input.as_bytes()).is_injection(), "{input:?}");
    }
}

#[test]
fn only_what_browsers_strip_is_skipped_in_a_url_scheme() {
    for input in [
        "<a href=\"http://ex&#9;ample.com/&Tab;\">x</a>",
        "<a href=\"ja&tab;vascript:alert(1)\">x</a>",
        "<a href=\"ja&Tabvascript:alert(1)\">x</a>",
        "<a href=\"ja\x0bvascript:alert(1)\">x</a>",
        "<a href=\"&#330;avascript:alert(1)\">x</a>",
        "<a href=\"ja&Tab",
        "<a href=\"ja&NewLin",
        "<a href=\"ja&NewLinvascript:alert(1)\">x</a>",
        "<a href=\"ht&Tab;tp://x\">x</a>",
    ] {
        assert!(!detect_xss(input.as_bytes()).is_injection(), "{input:?}");
    }
}

/// libinjection 4.0.0: "1.e", "10.10E", ".E" are no token, as MySQL's parser ignores them,
/// so "1' or 1.e(1)" reads as "1' or (1)". They used to be a bareword, which hid the
/// injection around them.
#[test]
fn a_number_with_e_and_no_exponent_is_no_token() {
    assert_eq!(fingerprint("1' or 1.e(1)--").as_deref(), Some("s&(1)"));
    for input in ["1 1.e/1", "SELECT 1.e.table_name", "Hi, 1.e be happy to assist"] {
        assert_eq!(fingerprint(input), None, "{input:?}");
    }
}

/// libinjection 4.0.1 (#94): after an operand, LIKE is the operator even before a
/// parenthesis; only a LIKE that opens an expression (`SELECT LIKE(...`) is a function.
#[test]
fn like_after_an_operand_is_the_operator() {
    for (input, expected) in [
        ("1' LIKE (SELECT 1)--", "so(E1"),
        ("1 LIKE (SELECT 1)", "1o(E1"),
        ("admin' AND 1=1 LIKE (1)--", "s&1o("),
    ] {
        assert_eq!(fingerprint(input).as_deref(), Some(expected), "{input:?}");
    }
}

/// libinjection 4.0.2 (#101): the MySQL charset introducers `_utf8mb4`, `_utf8mb3`,
/// `_utf16`, `_utf16le`, `_utf32`, `_ucs2`, `_gb18030` and `_cp1256` are SQL types; the
/// misspelt `_usc2` is gone.
#[test]
fn mysql_charset_introducers_are_sql_types() {
    for (input, expected) in [
        ("1' UNION SELECT _utf8mb4'admin'--", "sUEsc"),
        ("1' UNION SELECT _UTF16'a'--", "sUEsc"),
        ("' or _gb18030'1'='1", "s&sos"),
        ("1' union select _ucs2 0x41--", "sUE1c"),
    ] {
        assert_eq!(fingerprint(input).as_deref(), Some(expected), "{input:?}");
    }
}

/// libinjection 4.0.1 (#93): a 0xFF byte is not the end of the input in the HTML5
/// tokenizer. C read it as CHAR_EOF where char is signed, and this port copied that, so
/// an attribute after the byte was never seen.
#[test]
fn a_byte_0xff_is_not_the_end_of_the_input() {
    assert!(detect_xss(b"<a \xff onerror=alert(1)>").is_injection());
    assert!(!detect_xss(b"<p \xff>").is_injection());
}

/// libinjection 4.0.3's event-handler names (updated from the WebKit, Blink and Gecko
/// lists in 2025), compared as C compares them: an event name that starts the attribute's
/// name counts (`onerrorx` is `onerror`), over the shorter of the two.
#[test]
fn event_handlers_are_libinjection_4_0_3s() {
    for input in ["<img onerrorx=alert(1)>", "<div onbeforematch=alert(1)>", "<x oncontextlost=alert(1)>"] {
        assert!(detect_xss(input.as_bytes()).is_injection(), "{input:?}");
    }
    // Names the browsers dropped, and C with them.
    for input in ["<x onwebkitwillrevealbottom=alert(1)>", "<x ondomfocusin=alert(1)>"] {
        assert!(!detect_xss(input.as_bytes()).is_injection(), "{input:?}");
    }
}

/// A fingerprint that ends in a comment is an injection when the input holds
/// `sp_password`. The port looked for it in the input read as UTF-8, so one byte that is
/// not UTF-8 hid it. Found by the engine's differential fuzz target on raw bytes; C 4.0.3
/// reports `nc` for the same bytes.
#[test]
fn sp_password_is_found_in_input_that_is_not_utf8() {
    let input = b"\x92|_U#\x92\x92sp_passwordFU#";
    let result = detect_sqli(input);
    assert!(result.is_injection());
    assert_eq!(result.fingerprint.map(|f| f.as_str().to_string()).as_deref(), Some("nc"));
}
