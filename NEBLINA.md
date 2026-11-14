# This fork

`neblina/patches` is the libinjection port the Neblina/Crivo WAF engine
(<https://github.com/marcsvll/zentinel-modsec>) builds, maintained as that project's own
code. It started from <https://github.com/saarw/libinjectionrs> at `a43ca33`, the commit
published as `libinjectionrs` 0.1.1 on crates.io, a translation of the C libinjection at
`85e252a` (the `libinjection-c` submodule). The license is unchanged (BSD-3-Clause,
`LICENSE`).

Versions are this fork's own, tagged `neblina-libinjectionrs-v<major>.<minor>.<patch>`.
A change in what is detected is a minor version. Each change is one commit with a
regression test in `libinjectionrs/src/neblina_tests.rs`, and the expected values are
what the C library returns: the engine's repository has the comparison with the C
library (`differential/` there), which is how the defects below were found.

```
git submodule update --init     # the C library's test vectors, used by the test suite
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

## Known differences from the C library, kept

- XSS: C compares an attribute name with each `on…` event-handler name as a prefix
  (`onerrorx` counts as `onerror`); this port compares the whole name.
- SQLi: a fingerprint that ends in a comment is an injection when the input contains
  `sp_password`; C looks for it in lower case only, this port ignores case.
- Values with a NUL inside have not been compared in detail.
