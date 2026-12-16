//! Writes the fixture for the `liquity` bench into
//! `evm/benches/fixtures/liquity-v2-gov/`. See the README there for how the
//! target is built and the corpus recorded.
//!
//!   cargo run --release -p evm --example liquity_fixture -- \
//!       <target dir> <recon corpus dir> [max txs]

use std::{
    env, fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use alloy_primitives::{address, Address, B256};
use evm::{
    coverage::build_codehash_map,
    exec::{CoverageMap, EvmState},
    foundry::{find_contract, FoundryProject},
    types::Tx,
};
use parking_lot::RwLock;

// Must match the bench (`benches/liquity.rs`).
const CONTRACT_ADDR: Address = address!("7FA9385bE102ac3EAc297483Dd6233D62b3e1496");
const DEPLOYER: Address = address!("1804c8AB1F12E6bbf3894d4083f33e07309d1f38");

/// Enough transactions that one replay takes long enough to time, few enough
/// that the fixture stays small.
const DEFAULT_MAX_TXS: usize = 2_000;

fn main() -> anyhow::Result<()> {
    let args: Vec<String> = env::args().skip(1).collect();
    let (target, corpus, max_txs) = match args.as_slice() {
        [target, corpus] => (target, corpus, DEFAULT_MAX_TXS),
        [target, corpus, max] => (target, corpus, max.parse()?),
        _ => anyhow::bail!("usage: liquity_fixture <target dir> <recon corpus dir> [max txs]"),
    };
    let out = Path::new(env!("CARGO_MANIFEST_DIR")).join("benches/fixtures/liquity-v2-gov");
    fs::create_dir_all(&out)?;

    let mut project = FoundryProject::load(Path::new(target))?;
    anyhow::ensure!(
        find_contract(&project.contracts, Some("CryticTester")).is_some(),
        "CryticTester not found in {target}/out"
    );

    // The metadata-hash -> codehash map the campaign builds from every compiled
    // contract (`campaign/src/config.rs`), flattened and sorted so the file is
    // stable across runs.
    let codehash_map = build_codehash_map(&project.contracts);
    let mut entries: Vec<(B256, usize, B256)> = codehash_map
        .iter()
        .flat_map(|(meta, v)| v.iter().map(move |&(len, codehash)| (*meta, len, codehash)))
        .collect();
    entries.sort();
    fs::write(out.join("codehash_map.json"), serde_json::to_string(&entries)?)?;

    // Creation bytecode of the harness as the CLI deploys it, after library
    // linking. Its constructor runs `setup()`, which deploys the whole system.
    // The bench deploys only this contract, so a harness that needs libraries
    // deployed first is refused.
    let mut vm = EvmState::new();
    let initcode = project.deploy_libraries_and_link(
        &mut vm,
        "CryticTester",
        DEPLOYER,
        Some(CONTRACT_ADDR),
        &Arc::new(RwLock::new(CoverageMap::default())),
        &Arc::new(RwLock::new(codehash_map)),
    )?;
    anyhow::ensure!(
        project.get_deployed_library_addresses().is_empty(),
        "CryticTester links libraries; the bench does not deploy them"
    );
    fs::write(out.join("initcode.hex"), hex::encode(&initcode))?;

    // Coverage-increasing sequences the campaign saved, in file-name order,
    // until the next one would pass `max_txs`.
    let mut files: Vec<PathBuf> = fs::read_dir(Path::new(corpus).join("coverage"))?
        .map(|e| e.map(|e| e.path()))
        .collect::<Result<_, _>>()?;
    files.sort();
    let mut seqs: Vec<Vec<Tx>> = Vec::new();
    let mut n_txs = 0;
    for file in &files {
        let seq: Vec<Tx> = serde_json::from_str(&fs::read_to_string(file)?)?;
        if n_txs + seq.len() > max_txs {
            break;
        }
        n_txs += seq.len();
        seqs.push(seq);
    }
    fs::write(out.join("corpus.json"), serde_json::to_string(&seqs)?)?;

    println!(
        "wrote {}: initcode {} bytes, {} codehash entries, {} of {} sequences ({} txs)",
        out.display(),
        initcode.len(),
        entries.len(),
        seqs.len(),
        files.len(),
        n_txs
    );
    Ok(())
}
