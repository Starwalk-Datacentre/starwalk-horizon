# The second reading

Python, standard library only. These are the throwaway tools of phase 0, kept so that the Rust code has a second, independent reader to be checked against (docs/phase1-plan.md, step 1.1).

- `swtext.py`: a strict reader and writer of the text format of C1, with the schemas of C2 to C4, and the type checks.
- `swvec.py`: Ed25519 as RFC 8032 describes it, an SSHSIG reader and verifier, and a software stand-in for a security key.
- `examples-tools/`: the scripts that made the worked examples in `docs/contracts/examples/`, and the schemas of batches B and C. They hold fixed test seeds for the stand-in keys and paths into a scratch folder, so they are a record of how the examples were made, not scripts to run as they are. Step 1.1 turns the schemas into the vector files in `tests/vectors/`.

The stand-in keys are known test values. They are trusted by no real system. Run anything here with `python3 -I`.
