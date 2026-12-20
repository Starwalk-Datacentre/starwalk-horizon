# Test vectors

Plain files that any implementation can use to check its readers against a second, independent reading of the contracts. They are made by `sw-ref`, the second reader in `crates/sw-ref/`, which shares no code with the product. Every verdict is the answer of that reader.

A case is a few files with the same name and different endings, inside the folder of its group:

```
tests/vectors/<group>/<case>.in         the input, exactly these bytes
tests/vectors/<group>/<case>.verdict    one line and an LF
```

The verdict is one of:

- `accept sha256:<64 hex>`. The input is good. The digest is of the canonical bytes, which are what the writer makes from the parsed input. For a good document they are the input itself.
- `refuse <code>`. The input is refused with this code. The codes are those of C1 7 and of the contract of the document.

A few groups have a different kind of accept line, or more input files. The table says which.

## The groups

Documents. The input is `<case>.in`, and the verdict is `accept sha256:...` or `refuse <code>`. A document is read under its schema and its own field rules. Anything that needs a clock, the node's own state or the policy in force is not here.

| Group | Contract | What is read |
|---|---|---|
| `intent` | C2 3 and 5 step 4 | An intent, with the field rules of C2 3 |
| `policy` | C3 3 | A policy, with the rules of C3 3.1 to 3.3. That `applies_to` names this node is the node's check, and is in `bundle` |
| `owner` | C4 3 | The owner file |
| `hello`, `welcome`, `bye`, `work`, `workack`, `read`, `stored`, `csr` | C5 5 | The header documents. A `bye` carries only the words of C5 5, a `workack` has a `code` only with `refused`, and a `read` has `app`, `lines` and `since` only with `logs` |
| `receipt`, `report`, `logs` | C6 5 to 7 | At most 8 signature sections in a receipt, `rseq` at least 1, and `ref`, `app` and `generation` only for an intent. At most 200 apps in a report |
| `denylist` | C7 10 | With at most 300 entries |
| `challenge`, `session`, `proposals`, `error`, `enrol`, `nodeconf`, `keys` | C8 | The documents of the API |
| `config`, `person` | C9 7 and 8 | The config and the first person |
| `nodestate`, `nodekey`, `issuerstate`, `noderecord`, `nodeserials` | C10 | With the caps and the rules of C10 6.1 and 8 |
| `hcall`, `icall` | C10 4.3 and 8 | A call, for the verb in `<case>.verb`: it must have exactly the keys of that verb |
| `hcall-answer`, `icall-answer` | C10 4.2 and 8 | The call document of an `OK` answer, for the verb in `<case>.verb` |

More than one input.

| Group | Contract | Files | Verdict |
|---|---|---|---|
| `bundle` | C4 5 steps 1 to 4 | `.in` the policy, `.owner` the node's owner file, `.node` the node's name and an LF, `.sig1` to `.sig4` the signature files | `accept sha256:` of the policy, or the refusal. Steps 5 and 6 need the node's state and are not here |
| `intent-signed` | C2 5 steps 1 to 4 | `.in` the intent, `.keys` the signer keys of the policy, `.sig1` to `.sig9` | The same. The signatures are checked before the intent is read |
| `sshsig` | C1 6.4 | `.msg` the signed bytes, `.sig` the signature file, `.keys` one public key on each line in OpenSSH text, `.ns` the namespace, with no LF added | `accept`, or for a hardware key `accept flags=<n> counter=<n>`, or `refuse <code>` |
| `frame` | C5 4 | `.in` one frame, `.sender` is `node` or `horizon` and an LF | `accept sha256:` of the frame packed again, or the refusal |
| `lframe` | C10 3.2 | `.in` one frame, `.table` is `agent`, `root`, `answer` or `issuer` and an LF. For `agent` the verbs of the root door are `wrong_door`, and the other way round | The same |
| `sshsig-file` | C1 6.2 | `.in` a signature file | `accept sha256:` of the blob inside it, or the refusal |
| `sshsig-blob` | C1 6.3 | `.in` the blob, as the file decodes | `accept sha256:` of the blob, or the refusal. Only the shape of the blob is read here, so a non empty reserved string still parses |
| `receipt-position` | C10 9.3 | `.in` a receipt | `accept epoch=<n> rseq=<n>`, or `refuse bad_format` |

## OpenSSH

The group `sshsig` was also run through `ssh-keygen -Y verify`, and `crates/sw-ref/tests/openssh.rs` does it again when `ssh-keygen` is there. It was run with OpenSSH 9.6 (Ubuntu 24.04), 10.0 (Debian 13) and 10.5 (macOS). Every accept and refuse agrees, except in three places where C1 is stricter than OpenSSH on purpose. OpenSSH does not look at the `reserved` string, and C1 6.4 step 3 refuses a non empty one. OpenSSH has no size limit on a signature file, and C1 3.6 sets 4096 bytes. And the second half of a signature must be below the group order (C1 6.4): 9.6 and 10.0 accept one that is not, 10.5 refuses it. Those cases are left out of the comparison. OpenSSH also refuses an empty namespace, so no case has one that is meant to verify.

## How a case is used

1. Read the files of the case.
2. Do what the group asks, with your own code.
3. Compare your answer with the verdict line, as a whole.

`crates/sw-ref/tests/vectors_on_disk.rs` does this for every case, and is a short example. A verdict of one reader is not a proof. If your answer differs, find out which of the two readings the contract supports, and change the contract first if neither does.

## The names of the cases

| Start of the name | What it is |
|---|---|
| `valid-` | One of the worked examples of `docs/contracts/examples/`, or a variation that must still be good |
| `type-` | A type of C1 3.4 at a boundary, just inside or just outside |
| `form-` | One way a document fails to be canonical: a space, a tab, CRLF, keys in another order, no final LF, an empty line in the wrong place, a repeated or unknown key or section, a byte above 0x7E, a wrong version |
| `rule-` | One field rule of C2, C3, C4 or C10, at its boundary |
| `limit-` | A limit of C1 3.6 or of a contract, at the limit and one over |
| `verb-` | One verb of a call, with a key missing, an extra key, or a reason that is not allowed |
| `armor-`, `blob-`, `bit-flipped-`, `key-not-trusted-`, `wrong-namespace-` | The refusals of C1 section 10 |
| `mut-` | One byte of an example replaced, removed or inserted, from a fixed seed. Most are refused. A few are still good documents, and then the digest is that of the changed document |
| `amb-` | The case rests on a reading that the contract text does not settle. See below |

Other names say what they test.

## Readings the text does not settle

The product and the second reader were compared, and these are the places where the contract is still silent or can be read two ways. Revision 5 (`conventions.md` section 11) wrote the others into the contracts. Where both have a reader, both read these the same way. A case that rests on one starts with `amb-`, and a `mut-` case may rest on one without saying so.

- `key_3` needs `key_2`, and `key_4` needs `key_3`, in a policy and in the owner file. The text says that the keys are used in order.
- A `workack` that says `refused` is accepted without a `code`. The text says that a `code` comes only with `refused`.
- A `read` of `logs` is accepted without an `app`. The text says that `app` comes only with `logs`.
- For a receipt position, the receipt ends in LF and is at most 16384 bytes.
- An `ERROR` answer on a local socket is at most 1024 bytes. C10 4.5 gives no limit for it, and a `starwalk-error` needs far less.

## What is not here

- The 1 MiB limit of the documents that have no smaller one of their own (the report, the denylist, the logs header, and the API documents). A file of that size is too big for this set.
- Anything that needs time, state or a policy in force: C2 5 steps 5 to 9, C4 5 steps 5 and 6, and the checks of a node's files.
- What a signature counts for. A signature that verifies is reported with its flags and its counter, and what to do with them is in C2 4.1. The one exception is the `bundle` group, which asks for a touch (C4 5 step 2).
- Certificates and the access package (C7, C9).

## Making them again

The set is made from the examples in `docs/contracts/examples/` and from fixed seeds, so it is the same every time. From the root of the repository:

```
cargo run --locked -p sw-ref -- vectors --check    # exit 0 if the folder is what the program makes, 1 if not
cargo run --locked -p sw-ref -- vectors --write    # make the folder match, and remove files it no longer makes
```

Both name every file that differs, is missing or is extra. `--write` removes only files below a group folder. This file is not one. Keep the files byte for byte: in git they are marked `-text`. The whole set stays under 2 MiB, and the program refuses to write a larger one.

## What an attacker gets

| If this happens | They get |
|---|---|
| Someone reads this folder | Test inputs and verdicts for public formats. Every key in them is a fixed test seed, and trusted by no real system |
| A case is changed to make a bad reader pass | `vectors --check` and the test `vectors_on_disk` fail, because the folder is no longer what the second reader makes |
| The product and the second reader share a mistake | Nothing here finds it. The reader was written from the contract text and the phase 0 tools, and an outside review is still needed |
