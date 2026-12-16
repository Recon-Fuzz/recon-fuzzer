//! Execution benchmarks on a real target: the Liquity v2 Governance harness
//! from scfuzzbench, replaying transaction sequences recon-fuzzer recorded on it.
//! The fixture and how to regenerate it are described in
//! `benches/fixtures/liquity-v2-gov/README.md`.
//!
//! Groups:
//! - `liquity/vm_clone`: cloning the post-setup state, done once per sequence.
//! - `liquity/replay/{full,edge}/{warm,cold}`: every corpus sequence from a
//!   fresh clone through `exec_tx_check_new_cov`, as a fuzz worker runs it.
//!   `warm` starts from a coverage map that has already seen the corpus (the
//!   steady state of a campaign); `cold` starts from an empty one (every new
//!   point takes the write path). Throughput is in transactions per second.
//!
//! Run with:
//!   cargo bench -p evm --bench liquity
//!   cargo bench -p evm --bench liquity -- --save-baseline main
//!   cargo bench -p evm --bench liquity -- --baseline main
//!
//! With `LIQUITY_COVERAGE_DUMP=<dir>`, the report replay also writes its
//! coverage map to `<dir>/coverage-{full,edge}.json`, as sorted
//! `[codehash, pc, depth bits, result bits]` entries, so two backends can be
//! diffed point by point.

use std::{fs, hint::black_box, path::Path, sync::Arc, time::Duration};

use alloy_primitives::{address, uint, Address, Bytes, B256, U256};
use criterion::{criterion_group, criterion_main, BatchSize, Criterion, Throughput};
use parking_lot::RwLock;

use evm::coverage::{CoverageMode, MetadataToCodehash};
use evm::exec::{CoverageMap, EvmState};
use evm::types::Tx;

const FIXTURE_DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/benches/fixtures/liquity-v2-gov");

// Echidna's defaults (`SolConf::default`); the target's `echidna.yaml` keeps them.
const CONTRACT_ADDR: Address = address!("7FA9385bE102ac3EAc297483Dd6233D62b3e1496");
const DEPLOYER: Address = address!("1804c8AB1F12E6bbf3894d4083f33e07309d1f38");
// `balanceAddr` and `balanceContract` in the target's `echidna.yaml` (300 ether).
const BALANCE: U256 = uint!(0x1043561a8829300000_U256);

// A replay runs thousands of transactions, so it gets a longer budget than
// criterion's default, as evm2 does for its replay cases
// (`crates/cli/benches/evm.rs`).
const WARM_UP: Duration = Duration::from_secs(3);
const MEASUREMENT: Duration = Duration::from_secs(15);
const SAMPLE_SIZE: usize = 10;

struct Fixture {
    initcode: Bytes,
    codehash_map: Arc<RwLock<MetadataToCodehash>>,
    corpus: Vec<Vec<Tx>>,
    n_txs: u64,
}

fn read_fixture(name: &str) -> String {
    let path = Path::new(FIXTURE_DIR).join(name);
    fs::read_to_string(&path).unwrap_or_else(|e| {
        panic!("{}: {e}; generate the fixture as described in README.md there", path.display())
    })
}

fn load_fixture() -> Fixture {
    let initcode = Bytes::from(hex::decode(read_fixture("initcode.hex").trim()).expect("initcode.hex"));

    let entries: Vec<(B256, usize, B256)> =
        serde_json::from_str(&read_fixture("codehash_map.json")).expect("codehash_map.json");
    let mut codehash_map = MetadataToCodehash::default();
    for (meta, len, codehash) in entries {
        codehash_map.entry(meta).or_default().push((len, codehash));
    }

    let corpus: Vec<Vec<Tx>> =
        serde_json::from_str(&read_fixture("corpus.json")).expect("corpus.json");
    let n_txs = corpus.iter().map(|s| s.len() as u64).sum();

    Fixture { initcode, codehash_map: Arc::new(RwLock::new(codehash_map)), corpus, n_txs }
}

/// The state a campaign starts every sequence from: funded deployer and
/// senders, and the harness deployed (its constructor runs `setup()`).
/// Mirrors the CLI's setup (`cli/src/main.rs`, "Deploy contract at configured address").
fn deployed_vm(fx: &Fixture, mode: CoverageMode) -> EvmState {
    let mut vm = EvmState::new();
    vm.set_coverage_mode(mode);
    vm.fund_account(DEPLOYER, BALANCE);
    for sender in primitives::default_senders() {
        vm.fund_account(sender, BALANCE);
    }
    let init_cov = Arc::new(RwLock::new(CoverageMap::default()));
    vm.deploy_contract_at(DEPLOYER, CONTRACT_ADDR, fx.initcode.clone(), BALANCE, &init_cov, &fx.codehash_map)
        .expect("deploying CryticTester");
    // As the CLI does once setup is done.
    vm.db.freeze();
    vm
}

fn replay(
    initial: &EvmState,
    corpus: &[Vec<Tx>],
    cov: &Arc<RwLock<CoverageMap>>,
    codehash_map: &Arc<RwLock<MetadataToCodehash>>,
) {
    for seq in corpus {
        let mut vm = initial.clone();
        for tx in seq {
            let _ = black_box(vm.exec_tx_check_new_cov(black_box(tx), cov, codehash_map));
        }
    }
}

/// Replays the corpus once and prints what it did, so a fixture that no longer
/// matches the code (every call reverting, no coverage) shows up before the
/// timings are read.
fn report(fx: &Fixture, initial: &EvmState, mode: CoverageMode) -> Arc<RwLock<CoverageMap>> {
    let cov = Arc::new(RwLock::new(CoverageMap::default()));
    let (mut errors, mut reverted) = (0, 0);
    for seq in &fx.corpus {
        let mut vm = initial.clone();
        for tx in seq {
            match vm.exec_tx_check_new_cov(tx, &cov, &fx.codehash_map) {
                Ok((result, _)) if result.is_error() => reverted += 1,
                Ok(_) => {}
                Err(_) => errors += 1,
            }
        }
    }
    let points: usize = cov.read().values().map(|v| v.len()).sum();
    eprintln!(
        "liquity fixture ({mode:?}): {} sequences, {} txs, {reverted} reverted, {errors} exec errors, {points} coverage points",
        fx.corpus.len(),
        fx.n_txs
    );
    if let Some(dir) = std::env::var_os("LIQUITY_COVERAGE_DUMP") {
        let mut entries: Vec<(B256, usize, u64, u64)> = cov
            .read()
            .iter()
            .flat_map(|(hash, pcs)| pcs.iter().map(move |(&pc, &(d, r))| (*hash, pc, d, r)))
            .collect();
        entries.sort_unstable();
        let path = Path::new(&dir).join(format!("coverage-{}.json", format!("{mode:?}").to_lowercase()));
        fs::write(&path, serde_json::to_string(&entries).unwrap()).unwrap();
        eprintln!("wrote {}", path.display());
    }
    cov
}

fn bench_liquity(c: &mut Criterion) {
    let fx = load_fixture();

    let mut group = c.benchmark_group("liquity");
    group.warm_up_time(WARM_UP).measurement_time(MEASUREMENT).sample_size(SAMPLE_SIZE);

    let initial = deployed_vm(&fx, CoverageMode::Full);
    group.bench_function("vm_clone", |b| b.iter(|| black_box(initial.clone())));

    group.throughput(Throughput::Elements(fx.n_txs));
    for (label, mode) in [("full", CoverageMode::Full), ("edge", CoverageMode::Edge)] {
        let initial = deployed_vm(&fx, mode);
        let warm_cov = report(&fx, &initial, mode);

        group.bench_function(format!("replay/{label}/warm"), |b| {
            b.iter(|| replay(&initial, &fx.corpus, &warm_cov, &fx.codehash_map))
        });
        group.bench_function(format!("replay/{label}/cold"), |b| {
            b.iter_batched(
                || Arc::new(RwLock::new(CoverageMap::default())),
                |cov| {
                    replay(&initial, &fx.corpus, &cov, &fx.codehash_map);
                    cov // dropped outside the timed region
                },
                BatchSize::PerIteration,
            )
        });
    }
    group.finish();
}

criterion_group!(benches, bench_liquity);
criterion_main!(benches);
