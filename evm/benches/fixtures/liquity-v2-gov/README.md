# Liquity v2 Governance fixture

Input for `evm/benches/liquity.rs`, which compares the revm and evm2 backends on the same transactions. The bench prints how many transactions reverted and how much coverage they reached, so it also shows whether the two backends behave the same, not only which is faster. The target is one of scfuzzbench's benchmark targets.

| File | Contents |
| --- | --- |
| `initcode.hex` | Creation bytecode of `CryticTester`. Its constructor runs `setup()`, which deploys the whole system. |
| `codehash_map.json` | The metadata-hash to codehash map that the campaign builds from every compiled contract, as sorted `[metadata_hash, bytecode_len, codehash]` triples. |
| `corpus.json` | Coverage-increasing sequences from one recon-fuzzer run, up to 2,000 transactions. |

## Provenance

- Target: `https://github.com/scfuzzbench/liquity-V2-gov-scfuzzbench`, commit `5610870e7e91fe6e29f8cfb0c0ae316fe9784e10` (scfuzzbench `benchmarks/targets.json`), solc 0.8.24 from its `foundry.toml`.
- Corpus recorded 2026-12-15 by recon-fuzzer `8f7ce5c` (release build) with forge 1.10.1, seed 1, 8 workers, 900 s, using the command below. The run made 19,987,418 calls (about 20.4k/s), reached 24,201 unique instructions and kept 29 sequences; 20 of them (1,963 transactions) fit in the fixture.
- Replay on revm, as the bench prints it:

  ```
  liquity fixture (Full): 20 sequences, 1963 txs, 785 reverted, 0 exec errors, 17812 coverage points
  liquity fixture (Edge): 20 sequences, 1963 txs, 785 reverted, 0 exec errors, 1629 coverage points
  ```

## Regenerating

Regenerate only on purpose. Both sides of a comparison must use the same files.

1. Clone the target at the commit above, with `git submodule update --init --recursive`.
2. Record a corpus with a release build of recon-fuzzer. `recon fuzz` runs `forge build` itself. `FOUNDRY_DYNAMIC_TEST_LINKING=false` matches scfuzzbench (forge 1.8 and later link tests dynamically by default).

   ```bash
   FOUNDRY_DYNAMIC_TEST_LINKING=false timeout --signal=SIGINT 900 \
     recon fuzz . --format text --config echidna.yaml --contract CryticTester \
     --workers 8 --corpus-dir <empty dir> --shrink-limit 1 --test-limit 1000000000 --seed 1
   ```

3. Write the fixture from the build output and the corpus:

   ```bash
   cargo run --release -p evm --example liquity_fixture -- <target dir> <corpus dir>
   ```

   The generator refuses if `CryticTester` needs libraries deployed first, because the bench deploys only the harness.
4. Run `cargo bench -p evm --bench liquity` once. Check the `liquity fixture` lines it prints: some transactions should succeed, and the coverage points should be well above what deploying alone gives. If every call reverts, the replay doesn't match how the campaign ran.
