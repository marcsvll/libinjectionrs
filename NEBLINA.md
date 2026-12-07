# This fork

`neblina/patches` is the libinjection port the Neblina/Crivo WAF engine
(<https://github.com/marcsvll/zentinel-modsec>) builds, maintained as that project's own
code. It started from <https://github.com/saarw/libinjectionrs> at `a43ca33`, the commit
published as `libinjectionrs` 0.1.1 on crates.io, a translation of the C libinjection at
`85e252a`. Since 0.4.0 it follows libinjection 4.0.3 (`40946c5`): the changes of the C
library since `85e252a` that change a verdict are ported, and the test suite reads 4.0.3's
vectors. The license is unchanged (BSD-3-Clause, `LICENSE`).

The crate builds from what is committed here and nothing else. Upstream kept the C
library as a git submodule and generated the keyword tables from it in a build script
when the checkout was there; a build of this crate as a git dependency therefore
cloned the C library too. Since 0.2.1 the committed tables
(`libinjectionrs/src/sqli/generated_data.rs`, byte for byte what the script produced)
are the only source, the build script is gone, and the C library is fetched by
`fetch-c.sh` (by commit, sha256 checked, not committed) for the test suite alone. To
regenerate the tables from another version of the C library, the script is
`libinjectionrs/build.rs` at tag `neblina-libinjectionrs-v0.2.0`.

Versions are this fork's own, tagged `neblina-libinjectionrs-v<major>.<minor>.<patch>`.
A change in what is detected is a minor version. Each change is one commit with a
regression test in `libinjectionrs/src/neblina_tests.rs`, and the expected values are
what the C library returns: the engine's repository has the comparison with the C
library (`differential/` there), which is how the defects below were found.

```
./fetch-c.sh                    # the C library's test vectors, used by the test suite
./gate.sh                       # what every commit pushed here has passed
```

The gate is the crate's test suite. It does not run rustfmt or clippy: the code as
received is not clean under either (466 clippy warnings at `a43ca33`), and reformatting
a translation that is compared line by line with its C source would cost more than it
gives.

## Changes

| Version | Commit | What |
|---|---|---|
| 0.2.0 | `libinjectionrs: keywords of three words are assembled, as in C` | `IN BOOLEAN MODE`, `LOCK IN SHARE MODE`, `CREATE OR REPLACE` and the like never formed, so inputs such as `1' IN BOOLEAN MODE) AND 1` were not reported. |
| 0.2.0 | `libinjectionrs: INTO OUTFILE is recognized in any case, as in C` | `1 into outfile 'a'` was let through; only upper-case `INTO` was recognized. |
| 0.2.1 | `libinjectionrs: build from the committed tables; the C library is no longer a submodule` | No change in what is detected. The build reads nothing outside the crate and has no build script. |
| 0.2.2 | `libinjectionrs: keyword lookups allocate nothing` | No change in what is detected. Every word looked up in the keyword table made an upper-case copy on the heap, every fingerprint check made two, and every pair of adjacent words two more; the table is now searched without case and the merged pair is built on the stack. |
| 0.3.0 | `libinjectionrs: a URL scheme split by TAB, LF or CR is still that scheme (GHSA-r97g-xfh2-h3jj)` | `<a href="ja&#9;vascript:alert(1)">` and the same with a raw TAB or CR, `&#13;`, `&Tab;` or `&NewLine;` were not reported: the scheme comparison skipped only LF, while browsers strip TAB, LF and CR anywhere in a URL. Ported from libinjection 4.0.3 (`95f6df2`, `fdcb5fc`): `&Tab;` and `&NewLine;` decode, TAB, LF and CR are skipped, and a reference above 0xFF ends the comparison. Its cases are 4.0.3's `test_xss_url_whitespace`. |
| 0.4.0 | `libinjectionrs: 1.e and the like are no token, as MySQL reads them` | libinjection 4.0.0. `1' or 1.e(1)--` was not reported: MySQL ignores `1.e`, the port read it as a bareword. |
| 0.4.0 | `libinjectionrs: LIKE after an operand is the operator, before a parenthesis too` | libinjection 4.0.1 (#94). Fingerprints only: `1' LIKE (SELECT 1)--` is `so(E1`, was `sf(E1`. |
| 0.4.0 | `libinjectionrs: the MySQL charset introducers of libinjection 4.0.2` | #101. `_utf8mb4`, `_utf16`, `_gb18030` and five more are SQL types; `' or _gb18030'1'='1` was not reported. |
| 0.4.0 | `libinjectionrs: a 0xFF byte is not the end of the input in the HTML5 tokenizer` | libinjection 4.0.1 (#93). C read 0xFF as the end where char is signed, and the port copied it: `<a \xff onerror=alert(1)>` was not reported. |
| 0.4.0 | `libinjectionrs: the event-handler names of libinjection 4.0.3, compared as C compares them` | 432 names (145 added, 11 dropped), and an event name that starts the attribute's counts, over the shorter length (C's bounded prefix comparison; the port compared whole names). |
| 0.4.0 | `libinjectionrs: sp_password is found in input that is not UTF-8` | Not from C: the port searched the input converted to `&str`, which one byte that is not UTF-8 emptied, so a comment-ending fingerprint with `sp_password` was let through. Found by the engine's differential fuzz target on raw bytes. |
| 0.4.0 | `libinjectionrs: the test vectors of libinjection 4.0.3 (0.4.0)` | `fetch-c.sh` fetches 4.0.3. Over every sample file of 4.0.3's `data/` (3,572 inputs), the port and C 4.0.3 give the same fingerprint and the same XSS verdict; the port at 0.3.0 differed on 25. |

## What 0.4.0 stops reporting

Following libinjection 4.0.3 is not only additions. Against 0.3.0 (C `85e252a` plus the
advisory's fix), on 531,945 values of the engine's comparison corpus, SQL injection is
reported for 301 more and 68 fewer, XSS for 185 more and none fewer:

- the 68 are browser-test XSS payloads still percent-encoded, which the old tokenizer
  happened to read as SQL;
- `1.e` being no token lets through inputs that read as SQL only with it, such as
  `1'||1.e#` or `x' or 1.eunion select 1--` (a syntax error in MySQL, which ignores
  `1.e`); `-1 union select 1.e,2--`, valid where `1.e` reads as `1.` with an alias, is
  still reported by other CRS rules at paranoia 1;
- the 11 event names browsers dropped are no longer XSS attributes: `ondomfocusin`,
  `ondomfocusout`, `onforminput`, `onoverconstrained`, `onwebglcontextchanged`,
  `onwebkitregionoversetchange`, `onwebkitspeechchange`, `onwebkitwillrevealbottom`,
  `onwebkitwillrevealleft`, `onwebkitwillrevealright`, `onwebkitwillrevealtop`.

## Known differences from the C library, kept

- SQLi: a fingerprint that ends in a comment is an injection when the input contains
  `sp_password`; C looks for it in lower case only, this port ignores case.
- Values with a NUL inside have not been compared in detail.
