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
| `denylist` | C7 10 | With at most 300 entries, each serial 32 lowercase hex characters (C7 4), and none twice (the text is silent: the stricter reading) |
| `challenge`, `session`, `proposals`, `error`, `enrol`, `nodeconf`, `keys` | C8 | The documents of the API |
| `config`, `person` | C9 7 and 8 | The config and the first person |
| `nodestate`, `nodekey`, `issuerstate`, `noderecord`, `nodeserials` | C10 | With the caps and the rules of C10 6.1 and 8 |
| `hcall`, `icall` | C10 4.3 and 8 | A call, for the verb in `<case>.verb`: it must have exactly the keys of that verb |
| `hcall-answer`, `icall-answer` | C10 4.2 and 8 | The call document of an `OK` answer, for the verb in `<case>.verb` |
| `policy-2` | C3 3 | A policy of version 2, with the rules of C3 3.1 to 3.3 and what is never lent (6.1) |
| `click` | C2 9.1 | A click: the verb, and what it is for |
| `work-2`, `workack-2`, `read-2` | C5 5 | The header documents of version 2. A `read` has the keys of its kind and no others |
| `receipt-2`, `report-2`, `logs-2` | C6 5 to 7.1 | The same documents as above in version 2. At most 500 apps and 1,000 of their containers in a report |
| `nodestate-2`, `appstate` | C10 6.1 | What a server keeps about itself and about one app |
| `intent-2`, `list` | C2 3 and 4.2 | An approval of version 2, with the rules of C2 3.5, and a list of 2 to 24 approvals. That the files are there and match is the node's check |
| `lookup`, `found`, `versions` | C10 5.1.1 and 6.1 | A question to the lookup, its answer, and what a server saw of one source |
| `hcall-2`, `hcall-2-answer` | C10 4.2 and 4.3 | A call of version 2 and the call document of an `OK` answer, for the verb in `<case>.verb` |
| `types` | C1 3.3, 3.4 and 3.6 | A small format that no contract has, with one key for each type that revision 23 added. Its keys are below |

More than one input.

| Group | Contract | Files | Verdict |
|---|---|---|---|
| `bundle` | C4 5 steps 1 to 4 | `.in` the policy, `.owner` the node's owner file, `.node` the node's name and an LF, `.sig1` to `.sig4` the signature files | `accept sha256:` of the policy, or the refusal. Steps 5 and 6 need the node's state and are not here |
| `intent-signed` | C2 5 steps 1 to 4 | `.in` the intent, `.keys` the signer keys of the policy, `.sig1` to `.sig9` | The same. The signatures are checked before the intent is read |
| `sshsig` | C1 6.4 | `.msg` the signed bytes, `.sig` the signature file, `.keys` one public key on each line in OpenSSH text, `.ns` the namespace, with no LF added | `accept`, or for a hardware key `accept flags=<n> counter=<n>`, or `refuse <code>` |
| `frame` | C5 4 | `.in` one frame, `.sender` is `node` or `horizon` and an LF | `accept sha256:` of the frame packed again, or the refusal |
| `lframe` | C10 3.2 | `.in` one frame, `.table` is `agent`, `root`, `answer` or `issuer`, or one of the first three with `-2` at its end for version 2, and an LF. For `agent` the verbs of the root door are `wrong_door`, and the other way round | The same |
| `sshsig-file` | C1 6.2 | `.in` a signature file | `accept sha256:` of the blob inside it, or the refusal |
| `sshsig-blob` | C1 6.3 | `.in` the blob, as the file decodes | `accept sha256:` of the blob, or the refusal. Only the shape of the blob is read here, so a non empty reserved string still parses |
| `sshsig-ecdsa` | C1 6.4 step 6 | `.in` the signature blob of a hardware key on P-256 | `accept sha256:` of the blob, or the refusal. Only its form is read here: the type, the two numbers, the flags and the counter |
| `receipt-position` | C10 9.3 | `.in` a receipt | `accept epoch=<n> rseq=<n>`, or `refuse bad_format` |
| `line-order` | C1 3.4.2 | `.in` three lines: a `line`, a `tag` and a second `tag` | `accept first` or `accept second` for the tag that is higher, `accept same` for one tag twice, `accept outside` when one of them is not in the line. `refuse bad_format` when the first is no `line` or another is no `tag` |

## The format of the group `types`

`starwalk-types`, version 1, at most 131072 bytes, 4096 lines, and 16640 bytes a line. These are the limits of an approval (C2 3). The keys stand in this order, and only `mark` is required.

| Key | Type | Repeats |
|---|---|---|
| `names` | `set(name)` | |
| `folders` | `set(folder)` | |
| `choice` | a `set` of `restart`, `start` and `stop`. Another `name` in it breaks a rule of the document (C1 3.8, step 6) | |
| `source`, `tag`, `line` | the types of these names | |
| `docker` | `dockerid` | |
| `alias` | `alias` | up to 3, sorted |
| `user` | `who` | |
| `inside`, `folder`, `link` | the types of these names | |
| `text` | `string` | |
| `word` | `string` | up to 3, given |
| `setting` | `<setting>=<string>` | up to 3, by the setting |
| `port` | `<port>` or `<port>/udp` | |
| `image` | `<name> <tag> <digest or ->` | up to 3, by the name |
| `mount` | `<name> <folder>` | up to 3, by the folder |
| `mirror` | `<registry> <registry or source>` | |
| `moment` | `moment` | |
| `device` | a `folder` that starts with `/dev/` (C3 3.1) | |
| `mark` | `uint` | |

Then up to 2100 sections `[part <name>]`, each with up to 2 lines `word`, given.

## OpenSSH

The group `sshsig` was also run through `ssh-keygen -Y verify`, and `crates/sw-ref/tests/openssh.rs` does it again when `ssh-keygen` is there. It was run with OpenSSH 9.6 (Ubuntu 24.04), 10.0 (Debian 13) and 10.5 (macOS). Every accept and refuse agrees, except in three places where C1 is stricter than OpenSSH on purpose. OpenSSH does not look at the `reserved` string, and C1 6.4 step 3 refuses a non empty one. OpenSSH has no size limit on a signature file, and C1 3.6 sets 4096 bytes. And the second half of a signature must be below the group order (C1 6.4): 9.6 and 10.0 accept one that is not, 10.5 refuses it. Those cases are left out of the comparison. OpenSSH also refuses an empty namespace, so no case has one that is meant to verify.

## How a case is used

1. Read the files of the case.
2. Do what the group asks, with your own code.
3. Compare your answer with the verdict line, as a whole.

`crates/sw-ref/tests/vectors_on_disk.rs` does this for every case, and is a short example. A verdict of one reader is not a proof. If your answer differs, find out which of the two readings the contract supports, and change the contract first if neither does.

## More cases than these

`sw-ref more <seed> <count>` makes changed copies of these cases, one on each line, with the verdict of the second reader. `sw-check lines <file>` reads them with the product and shows every case where the two differ.

```
cargo build --locked --release -p sw-ref -p sw-check
target/release/sw-ref more 1 1000000 | target/release/sw-check lines /dev/stdin
```

A difference is settled by the contract, and then becomes a case of its own here.

## The names of the cases

| Start of the name | What it is |
|---|---|
| `valid-` | One of the worked examples of `docs/contracts/examples/`, or a variation that must still be good |
| `type-` | A type of C1 3.4 at a boundary, just inside or just outside |
| `form-` | One way a document fails to be canonical: a space, a tab, CRLF, keys in another order, no final LF, an empty line in the wrong place, a repeated or unknown key or section, a byte above 0x7E, a wrong version |
| `rule-` | One field rule of C2, C3, C4 or C10, at its boundary. In `types`: how a key repeats, and which fault decides when there are two |
| `limit-` | A limit of C1 3.6 or of a contract, at the limit and one over |
| `verb-` | One verb of a call, with a key missing, an extra key, or a reason that is not allowed |
| `armor-`, `blob-`, `bit-flipped-`, `key-not-trusted-`, `wrong-namespace-` | The refusals of C1 section 10 |
| `mut-` | One byte of an example replaced, removed or inserted, from a fixed seed. Most are refused. A few are still good documents, and then the digest is that of the changed document |
| `amb-` | The case rests on a reading that the contract text does not settle. See below |

In the groups of version 2 the first word is the document that a case starts from, and the rest says what is different: `policy-lend-etc` is the policy with `/etc` lent. `<document>-without-<key>` has one required key less, and a number at the end is a limit, at it and one over.

Other names say what they test.

## Readings the text does not settle

None at present. Where the product and the second reader were compared and the text did not settle a reading, revisions 5, 6 and 25 (`conventions.md` section 11) wrote it into the contracts. A case that rests on a new one starts with `amb-`, and a `mut-` case may rest on one without saying so.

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

Both name every file that differs, is missing or is extra. `--write` removes only files below a group folder. This file is not one. Keep the files byte for byte: in git they are marked `-text`. The whole set stays under 4 MiB, and the program refuses to write a larger one.

## What an attacker gets

| If this happens | They get |
|---|---|
| Someone reads this folder | Test inputs and verdicts for public formats. Every key in them is a fixed test seed, and trusted by no real system |
| A case is changed to make a bad reader pass | `vectors --check` and the test `vectors_on_disk` fail, because the folder is no longer what the second reader makes |
| The product and the second reader share a mistake | Nothing here finds it. The reader was written from the contract text and the phase 0 tools, and an outside review is still needed |
