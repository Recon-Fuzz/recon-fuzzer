//! The one place recon runs a transaction on evm2.
//!
//! Each thread keeps one `Evm`. A transaction points it at the `EvmState`'s
//! shared base (only when the base changed), swaps the state's overlay in as
//! evm2's accepted overlay, runs, then swaps the overlay back out. Nothing is
//! cloned per transaction or per sequence.

use std::cell::RefCell;

use alloy::consensus::{transaction::Recovered, TxLegacy};
use alloy_primitives::{Address, Bytes, TxKind, U256};
use evm2::{
    env::BlockEnvExt,
    ethereum::{ethereum_tx_registry, TxEnvelope},
    evm::DbRef,
    BaseEvmTypes, Evm, EvmFeatures, ExecutionConfig, Inspector, Precompiles, SpecId, Version,
};

use crate::fork::ForkableDb;
use crate::types::ExecOutcome;

use super::helpers::outcome_from_evm2;
use super::ExecError;

/// The values of one transaction.
pub(super) struct ExecEnv {
    pub caller: Address,
    pub kind: TxKind,
    pub value: U256,
    pub data: Bytes,
    pub gas_limit: u64,
    pub nonce: u64,
    pub gas_price: u128,
    pub chain_id: u64,
    pub block_number: u64,
    pub timestamp: u64,
    pub block_gas_limit: u64,
}

/// What a transaction did, read before it was committed or discarded.
pub(super) struct Executed {
    pub outcome: ExecOutcome,
    /// Whether the transaction's writes were kept.
    pub committed: bool,
    /// Accounts created with code, in no particular order.
    pub created: Vec<Address>,
    /// Storage slots whose value changed: (address, slot, old, new).
    pub storage_diff: Vec<(Address, U256, U256, U256)>,
}

/// The execution config every transaction runs with. Besides the chain id, it
/// lifts the code size limits and the per-tx gas caps (EIP-7825, on since
/// Osaka), and turns off the chain id, nonce, balance, block gas limit,
/// EIP-3607 (sender has code) and base fee checks.
///
/// `BALANCE_TOP_UP` stays on: with the balance check off it credits the sender
/// up to `gas_limit * gas_price + value` before charging the fee, which leaves
/// `max(balance - fee, value)`, the balance revm's `disable_balance_check` left.
fn exec_config(chain_id: u64) -> ExecutionConfig<BaseEvmTypes> {
    let mut version = Version::new(SpecId::OSAKA);
    version.chain_id = chain_id;
    version.features.remove(
        EvmFeatures::TX_CHAIN_ID_CHECK
            | EvmFeatures::NONCE_CHECK
            | EvmFeatures::BALANCE_CHECK
            | EvmFeatures::BLOCK_GAS_LIMIT_CHECK
            | EvmFeatures::EIP3607
            | EvmFeatures::BASE_FEE_CHECK
            | EvmFeatures::CODE_SIZE_CHECK,
    );
    version.tx_gas_limit_cap = u64::MAX;
    version.tx_total_gas_cap = u64::MAX;
    ExecutionConfig::for_spec_and_version(SpecId::OSAKA, version)
}

struct ThreadEvm {
    evm: Evm<'static, BaseEvmTypes>,
    base_id: usize,
    chain_id: u64,
}

thread_local! {
    static THREAD_EVM: RefCell<Option<Box<ThreadEvm>>> = const { RefCell::new(None) };
}

fn new_thread_evm(db: &ForkableDb, chain_id: u64) -> Box<ThreadEvm> {
    let evm = Evm::new_with_execution_config(
        exec_config(chain_id),
        SpecId::OSAKA,
        BlockEnvExt::default(),
        ethereum_tx_registry(SpecId::OSAKA),
        DbRef::new(db.base_view()),
        Precompiles::base(SpecId::OSAKA),
    );
    Box::new(ThreadEvm { evm, base_id: db.base_id(), chain_id })
}

/// Runs one transaction against `db` with `inspector`. The writes are kept
/// when the transaction succeeds and `discard` returns false for the inspector.
pub(super) fn run_tx<I: Inspector<BaseEvmTypes>>(
    db: &mut ForkableDb,
    env: ExecEnv,
    inspector: &mut I,
    discard: impl FnOnce(&I) -> bool,
) -> Result<Executed, ExecError> {
    // Taken out of the thread-local for the run: a panic drops it, and a
    // transaction started from inside this one gets a fresh `Evm`.
    let mut slot = THREAD_EVM.with(|cell| cell.borrow_mut().take());
    let thread_evm = match slot.as_mut() {
        Some(t) if t.chain_id == env.chain_id => {
            if t.base_id != db.base_id() {
                t.evm.set_database(DbRef::new(db.base_view()));
                t.base_id = db.base_id();
            }
            t
        }
        _ => slot.insert(new_thread_evm(db, env.chain_id)),
    };
    let evm = &mut thread_evm.evm;

    std::mem::swap(&mut db.overlay, &mut evm.state_mut().overlay_db_mut().cache);
    evm.set_block(BlockEnvExt {
        number: U256::from(env.block_number),
        timestamp: U256::from(env.timestamp),
        gas_limit: U256::from(env.block_gas_limit),
        ..BlockEnvExt::default()
    });
    let tx = Recovered::new_unchecked(
        TxEnvelope::Legacy(TxLegacy {
            chain_id: Some(env.chain_id),
            nonce: env.nonce,
            gas_price: env.gas_price,
            gas_limit: env.gas_limit,
            to: env.kind,
            value: env.value,
            input: env.data,
        }),
        env.caller,
    );

    let result = match evm.transact_with_inspector(&tx, inspector) {
        Ok(executed) => {
            let success = executed.result().stop.is_success();
            let commit = success && !discard(inspector);
            let mut created = Vec::new();
            let mut storage_diff = Vec::new();
            if commit {
                for change in executed.account_changes() {
                    if change.created
                        && change.current.is_some_and(|info| !info.is_empty_code_hash())
                    {
                        created.push(change.address);
                    }
                    for (slot, value) in change.storage.changed_slots() {
                        storage_diff.push((change.address, *slot, value.original, value.current));
                    }
                }
            }
            let tx_result = if commit { executed.commit() } else { executed.discard() };
            Ok(Executed { outcome: outcome_from_evm2(tx_result), committed: commit, created, storage_diff })
        }
        Err(err) => Err(ExecError::EvmError(format!("{err:?}"))),
    };

    std::mem::swap(&mut db.overlay, &mut evm.state_mut().overlay_db_mut().cache);
    THREAD_EVM.with(|cell| *cell.borrow_mut() = slot);
    result
}
