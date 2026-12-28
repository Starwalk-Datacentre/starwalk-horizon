# Seeds of the fuzz targets that read binary files

`cargo xtask fuzz` starts each fuzz target from the files that it names in `xtask/src/fuzz.rs`. The documents of
the text format start from `tests/vectors/`. The two targets that read DER start from the files here.

| Folder | Target | Made by |
|---|---|---|
| `cert_read/` | `cert_read` (C7 14) | `cargo run -p sw-pki --example cert_read_seeds -- tests/fuzz-seeds/cert_read` |
| `package_parse/` | `package_parse` (C7 14) | `cargo run -p sw-pkcs12 --example package_parse_seeds -- tests/fuzz-seeds/package_parse` |

The two targets of C8 that read the API's bytes start from the files made by hand in `http_parse/` (a request as a
method, a target and header lines, and three responses) and `parts_parse/` (lists of one, two and four parts).
`sums_parse/` holds a `SHA256SUMS` of made up files, for the parser of a release's list (C9 4).
`string/` and `line/` hold a text, its written form, and version lines with a few tags below them (C1 3.4.1, 3.4.2).
`log_file/` holds the log files of one and of two containers as Podman writes them (C9 9.2), with a byte for the size
of a page before them and 0xFF between two files.
`registry_json/` holds, made by hand, what a registry sends to the lookup (C10 5.1): how to sign in, the word that lets
one in, a list of tags, an image for many kinds of computer and for one, and what it says about itself.
`window_frames/` holds one of each message between StarWalk's window and `sw` (C10 3.4).
`backup_parse/` holds the two headers of C9 10.2 and a body of made up entries. Its keys are single letters.

The certificates are public data: one of each kind that Horizon makes, for a made up organisation and address.
The packages hold no key. The reader wants a DER sequence where a key goes, and the generator puts a line of
text inside one. They are made with 3 iterations and another passphrase than the target's, so that they pass the
shape and stop at the MAC, and a changed copy reads in microseconds.

Make them again when a profile of C7 changes, and run the tests of both crates: each holds its entry on these
files and on changed copies of them.
