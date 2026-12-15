//! Transaction execution methods for EvmState
//!
//! Contains all exec_tx* variants and deployment functions.

use alloy_primitives::{Address, Bytes, TxKind, U256};
use evm2::{bytecode::Bytecode, AccountInfo, BaseEvmTypes, Inspector};
use evm2_inspectors::tracing::{CallTraceArena, TracingInspector, TracingInspectorConfig};
use rustc_hash::FxHashMap;

use crate::cheatcodes::CheatcodeState;
use crate::types::{ExecOutcome, ExecStatus, Tx, TxCall, TxResult};

use super::helpers::{classify_execution_result, encode_call};
use super::runner::{run_tx, ExecEnv, Executed};
use super::{CoverageMap, EvmState, ExecError};

thread_local! {
    static COV_INSPECTOR: std::cell::RefCell<Option<Box<crate::coverage::CombinedInspector>>> =
        const { std::cell::RefCell::new(None) };
}

/// The block and time to restore if a transaction reverts.
#[derive(Clone, Copy)]
struct Restore {
    initial_block: u64,
    initial_timestamp: u64,
}

impl EvmState {
    /// Deploy a contract at a specific address with coverage tracking AND trace capture
    /// This runs the constructor DIRECTLY at the target address so that address(this)
    /// returns the correct value during constructor execution.
    ///
    /// The approach:
    /// 1. Create an account at target_addr with init code
    /// 2. Execute init code as a CALL (not CREATE) so address(this) == target_addr
    /// 3. Track coverage using DeploymentPcCounter
    /// 4. Capture traces for extracting dictionary values from constructor calls
    /// 5. Replace init code with the returned runtime code
    ///
    /// Returns: (deployed_address, call_traces) - traces can be used to extract dictionary values
    pub fn deploy_contract_at(
        &mut self,
        deployer: Address,
        target_addr: Address,
        bytecode: Bytes,
        value: U256,
        coverage_ref: &std::sync::Arc<parking_lot::RwLock<CoverageMap>>,
        codehash_map: &std::sync::Arc<parking_lot::RwLock<crate::coverage::MetadataToCodehash>>,
    ) -> Result<(Address, CallTraceArena), ExecError> {
        tracing::info!(
            "deploy_contract_at: target={:?}, gas_limit={}, bytecode_len={}",
            target_addr,
            self.gas_limit,
            bytecode.len()
        );

        let env = self.deploy_env(deployer, target_addr, bytecode.clone(), value);

        // TracingInspector first, so it starts its trace before the cheatcode
        // inspector answers HEVM calls.
        let mut cheatcode_inspector = crate::cheatcodes::CheatcodeInspector::new();
        cheatcode_inspector.storage_layouts = self.storage_layouts.clone();
        cheatcode_inspector.available_layouts = self.available_layouts.clone();
        let mut pc_counter = crate::coverage::DeploymentPcCounter::new(codehash_map.clone());
        let mut tracing_inspector =
            TracingInspector::new(TracingInspectorConfig::default_parity().with_state_diffs());

        let executed = {
            let mut inspector =
                (&mut tracing_inspector, (&mut cheatcode_inspector, &mut pc_counter));
            run_tx(&mut self.db, env, &mut inspector, |_| false)?
        };
        let outcome = executed.outcome;
        tracing::debug!("Constructor execution result: {:?}", outcome);

        // Track the deployed contract itself plus any contracts created during
        // its constructor (internal CREATEs). The target_addr isn't reported as
        // created because we pre-inserted the account for the CALL-based
        // deployment trick, so include it explicitly.
        self.last_created_addresses.clear();
        self.last_created_addresses.push(target_addr);
        self.last_created_addresses
            .extend(executed.created.into_iter().filter(|addr| *addr != target_addr));
        self.auto_register_storage_layouts();

        // Persist vm.warp/vm.roll/vm.chainId effects (Foundry parity)
        self.persist_env_cheatcodes(&cheatcode_inspector.state);

        // Extract labels from cheatcode inspector and store in vm state
        for (addr, label) in cheatcode_inspector.state.labels.drain() {
            self.labels.insert(addr, label);
        }

        self.merge_storage_layouts_from(&cheatcode_inspector.storage_layouts);

        // Step 3: Merge constructor coverage into the coverage map
        if !pc_counter.touched.is_empty() {
            let mut coverage = coverage_ref.write();
            for &(codehash, pc, depth) in &pc_counter.touched {
                let contract_cov = coverage.entry(codehash).or_insert_with(FxHashMap::default);
                let depth_bit = if depth < 64 { 1u64 << depth } else { 1u64 << 63 };
                let entry = contract_cov.entry(pc).or_insert((0, 0));
                entry.0 |= depth_bit;
                // Constructor is a successful execution (result bit 0)
                entry.1 |= 1;
            }
            tracing::debug!("Deployment coverage: {} PCs tracked", pc_counter.touched.len());
        }

        // Step 4: Extract runtime code from the return value
        let runtime_code = match outcome.status {
            ExecStatus::Returned => {
                tracing::info!(
                    "Constructor succeeded, gas_used={}, runtime_code_len={}",
                    outcome.gas_used,
                    outcome.output.len()
                );
                outcome.output
            }
            ExecStatus::Reverted => {
                eprintln!("\n=== Constructor Revert - Running with traces ===");
                if let Ok(mut traces) = self.deploy_contract_at_with_tracing(
                    deployer,
                    target_addr,
                    bytecode,
                    value,
                ) {
                    self.print_deployment_traces(&mut traces);
                }
                return Err(ExecError::EvmError(format!(
                    "Constructor reverted: gas_used={}, output=0x{}",
                    outcome.gas_used,
                    hex::encode(&outcome.output)
                )));
            }
            _ => {
                return Err(ExecError::EvmError(format!("Constructor failed: {:?}", outcome)));
            }
        };

        // Step 5: Replace init code with runtime code at target address
        if let Some(info) = self.db.account(target_addr) {
            let runtime_bytecode = Bytecode::new_raw(runtime_code);
            let code_hash = runtime_bytecode.hash_slow();
            self.db.insert_account_info(
                target_addr,
                AccountInfo::new(info.balance, info.nonce, code_hash, Some(runtime_bytecode)),
            );
        }

        Ok((target_addr, tracing_inspector.into_traces()))
    }

    /// Deploy a contract at a specific address with full tracing
    /// Used when deployment fails to get detailed traces for debugging
    pub fn deploy_contract_at_with_tracing(
        &mut self,
        deployer: Address,
        target_addr: Address,
        bytecode: Bytes,
        value: U256,
    ) -> Result<CallTraceArena, ExecError> {
        let env = self.deploy_env(deployer, target_addr, bytecode, value);
        let mut inspector =
            TracingInspector::new(TracingInspectorConfig::default_parity().with_state_diffs());
        run_tx(&mut self.db, env, &mut inspector, |_| true)?;
        Ok(inspector.into_traces())
    }

    /// Puts `bytecode` at `target_addr` as its code and returns the call that
    /// runs it there, the first half of the deployment trick.
    fn deploy_env(
        &mut self,
        deployer: Address,
        target_addr: Address,
        bytecode: Bytes,
        value: U256,
    ) -> ExecEnv {
        let init_bytecode = Bytecode::new_raw(bytecode);
        let init_code_hash = init_bytecode.hash_slow();
        // Contracts start with nonce 1
        self.db.insert_account_info(
            target_addr,
            AccountInfo::new(value, 1, init_code_hash, Some(init_bytecode)),
        );

        ExecEnv {
            caller: deployer,
            kind: TxKind::Call(target_addr),
            value: U256::ZERO,
            data: Bytes::new(),
            gas_limit: self.gas_limit,
            // Read after inserting the target, in case deployer == target_addr
            nonce: self.get_nonce(deployer),
            gas_price: 0,
            chain_id: self.chain_id,
            block_number: self.block_number,
            timestamp: self.timestamp,
            block_gas_limit: self.gas_limit,
        }
    }

    /// Print deployment traces in a human-readable format
    /// Note: For richer output with contract names, use campaign::output::print_deployment_traces
    pub fn print_deployment_traces(
        &mut self,
        traces: &mut CallTraceArena,
    ) {
        use crate::tracing::{format_traces_decoded_with_state, TraceDecoder};
        use std::io::Write;

        eprintln!("\nDeployment Call Trace:");
        eprintln!("=======================");

        // Create a trace decoder - it will resolve addresses from state
        let mut decoder = TraceDecoder::new();

        // Format traces with the decoder, resolving addresses from VM state
        let trace_output =
            format_traces_decoded_with_state(traces, &mut decoder, &self.db, true);

        if !trace_output.is_empty() {
            for line in trace_output.lines() {
                eprintln!("  {}", line);
            }
        }

        eprintln!("=======================\n");
        let _ = std::io::stderr().flush();
    }

    /// Runs a zero-value call from `caller` to `target` under `inspector`, with
    /// no delay and no cheatcode handling. Keeps the writes if the call
    /// succeeds; returns whether it did.
    pub fn call_with_inspector<I: Inspector<BaseEvmTypes>>(
        &mut self,
        caller: Address,
        target: Address,
        calldata: Bytes,
        inspector: &mut I,
    ) -> Result<bool, ExecError> {
        let env = ExecEnv {
            caller,
            kind: TxKind::Call(target),
            value: U256::ZERO,
            data: calldata,
            gas_limit: self.gas_limit,
            nonce: self.get_nonce(caller),
            gas_price: 0,
            chain_id: self.chain_id,
            block_number: self.block_number,
            timestamp: self.timestamp,
            block_gas_limit: self.gas_limit,
        };
        Ok(run_tx(&mut self.db, env, inspector, |_| false)?.committed)
    }

    /// Applies the delay and builds the call for `tx`. Returns `None` for a
    /// `NoCall`, which only moves block and time.
    fn prepare(&mut self, tx: &Tx) -> Result<Option<(ExecEnv, Restore)>, ExecError> {
        // Ensure the sender exists and is funded
        self.ensure_account_exists(tx.src);

        let initial_block = self.block_number;
        let initial_timestamp = self.timestamp;

        self.timestamp += tx.delay.0;
        self.block_number += tx.delay.1;

        let (calldata, is_create) = match &tx.call {
            TxCall::NoCall => {
                self.last_result = None;
                self.last_calldata = Bytes::new();
                self.last_call_target = None;
                return Ok(None);
            }
            TxCall::SolCall { name, args } => (encode_call(name, args)?, false),
            TxCall::SolCalldata(data) => (data.clone(), false),
            TxCall::SolCreate(code) => (code.clone(), true),
        };

        // Record calldata and target for assertion test precision
        self.last_calldata = calldata.clone();
        self.last_call_target = if is_create { None } else { Some(tx.dst) };

        let env = ExecEnv {
            caller: tx.src,
            kind: if is_create { TxKind::Create } else { TxKind::Call(tx.dst) },
            value: tx.value,
            data: calldata,
            gas_limit: tx.gas,
            nonce: self.get_nonce(tx.src),
            gas_price: tx.gasprice.saturating_to(),
            chain_id: self.chain_id,
            block_number: self.block_number,
            timestamp: self.timestamp,
            block_gas_limit: 1_000_000_000_000,
        };
        Ok(Some((env, Restore { initial_block, initial_timestamp })))
    }

    /// Records the outcome of a transaction that wasn't skipped by `vm.assume`.
    /// A reverted transaction left no writes; its block and time are restored.
    fn finish(
        &mut self,
        prepared: Restore,
        outcome: ExecOutcome,
        committed: bool,
        cheatcodes: &CheatcodeState,
        layouts: &std::sync::Arc<std::collections::HashMap<Address, crate::storage_layout::StorageLayout>>,
    ) -> TxResult {
        let tx_result = classify_execution_result(&outcome);
        if committed {
            self.auto_register_storage_layouts();
            self.merge_storage_layouts_from(layouts);
            self.persist_env_cheatcodes(cheatcodes);
        } else {
            if let ExecStatus::Reverted = outcome.status {
                tracing::debug!("Revert output: {}", hex::encode(&outcome.output));
            }
            self.block_number = prepared.initial_block;
            self.timestamp = prepared.initial_timestamp;
        }
        self.last_result = Some(outcome);
        tx_result
    }

    /// Persist vm.warp/vm.roll/vm.chainId effects (Foundry parity)
    fn persist_env_cheatcodes(&mut self, cheatcodes: &CheatcodeState) {
        if let Some(warped) = cheatcodes.warp_timestamp {
            self.timestamp = warped.saturating_to();
        }
        if let Some(rolled) = cheatcodes.roll_block {
            self.block_number = rolled.saturating_to();
        }
        if let Some(new_id) = cheatcodes.chain_id {
            self.chain_id = new_id.saturating_to();
        }
    }

    fn generate_calls_ctx(&self) -> Option<crate::cheatcodes::GenerateCallsContext> {
        self.generate_calls_context.as_ref().map(|gc| crate::cheatcodes::GenerateCallsContext {
            fuzzable_functions: gc.fuzzable_functions.clone(),
            gen_dict: gc.gen_dict.clone(),
            rng_seed: gc.rng_seed,
            call_count: 0,
            call_index: 0,
            return_masks: gc.return_masks.clone(),
            captured_records: Vec::new(),
        })
    }

    /// Execute a transaction
    pub fn exec_tx(&mut self, tx: &Tx) -> Result<TxResult, ExecError> {
        let Some((env, prepared)) = self.prepare(tx)? else { return Ok(TxResult::Stop) };

        let mut inspector = crate::cheatcodes::CheatcodeInspector::new();
        inspector.storage_layouts = self.storage_layouts.clone();
        inspector.available_layouts = self.available_layouts.clone();
        // Shrink replays call exec_tx directly; the context makes them
        // reproduce the failing run's `vm.generateCalls()` byte-for-byte.
        inspector.generate_calls_ctx = self.generate_calls_ctx();

        let Executed { outcome, committed, .. } = run_tx(
            &mut self.db,
            env,
            &mut inspector,
            |_| false,
        )?;

        // Propagate any-depth assertion-failure flags from the cheatcode
        // inspector. Critical for shrink replays which call `exec_tx`
        // directly — without this, `check_assertion` reads a stale flag
        // and every shrink candidate is rejected.
        self.last_nested_panic_1 = inspector.nested_panic_1;
        self.last_nested_invalid_fe = inspector.nested_invalid_fe;
        self.last_generate_calls_records = inspector
            .generate_calls_ctx
            .as_mut()
            .map(|c| std::mem::take(&mut c.captured_records))
            .unwrap_or_default();

        Ok(self.finish(prepared, outcome, committed, &inspector.state, &inspector.storage_layouts))
    }

    /// Execute a transaction and check for new coverage with minimal locking
    /// Takes a reference to RwLock<CoverageMap> and only locks briefly to merge
    /// This reduces lock contention for multi-threaded fuzzing
    pub fn exec_tx_check_new_cov(
        &mut self,
        tx: &Tx,
        coverage_ref: &std::sync::Arc<parking_lot::RwLock<CoverageMap>>,
        codehash_map: &std::sync::Arc<parking_lot::RwLock<crate::coverage::MetadataToCodehash>>,
    ) -> Result<(TxResult, bool), ExecError> {
        // One coverage inspector per thread, reused so its buffers and code
        // resolutions outlive the transaction. Taken out for the run, so a
        // nested call or a panic just gets a fresh one.
        let mut inspector = COV_INSPECTOR.with(|cell| cell.borrow_mut().take()).unwrap_or_else(|| {
            Box::new(crate::coverage::CombinedInspector::with_codehash_map(codehash_map.clone()))
        });
        inspector.begin_tx(codehash_map, self.coverage_mode);
        let result = self.check_new_cov_with(tx, coverage_ref, &mut inspector);
        COV_INSPECTOR.with(|cell| *cell.borrow_mut() = Some(inspector));
        result
    }

    fn check_new_cov_with(
        &mut self,
        tx: &Tx,
        coverage_ref: &std::sync::Arc<parking_lot::RwLock<CoverageMap>>,
        inspector: &mut crate::coverage::CombinedInspector,
    ) -> Result<(TxResult, bool), ExecError> {
        let Some((env, prepared)) = self.prepare(tx)? else { return Ok((TxResult::Stop, false)) };

        inspector.cheatcode.storage_layouts = self.storage_layouts.clone();
        inspector.cheatcode.available_layouts = self.available_layouts.clone();
        // Context for vm.generateCalls() (on-demand reentrancy testing)
        inspector.cheatcode.generate_calls_ctx = self.generate_calls_ctx();

        let Executed { outcome, committed, created, storage_diff } = run_tx(
            &mut self.db,
            env,
            inspector,
            |i| i.cheatcode_state().assume_failed,
        )?;

        // Propagate any-depth assertion-failure flags from the inspector.
        self.last_nested_panic_1 = inspector.nested_panic_1;
        self.last_nested_invalid_fe = inspector.nested_invalid_fe;

        // Drain captured `vm.generateCalls()` records so the campaign layer
        // can stamp seed + records onto the failing reproducer's tx for
        // deterministic shrink replay.
        self.last_generate_calls_records = inspector
            .cheatcode
            .generate_calls_ctx
            .as_mut()
            .map(|c| std::mem::take(&mut c.captured_records))
            .unwrap_or_default();

        // assume() failed: the transaction never happened
        if inspector.cheatcode_state().assume_failed {
            self.block_number = prepared.initial_block;
            self.timestamp = prepared.initial_timestamp;
            self.last_result = None;
            self.last_created_addresses.clear();
            return Ok((TxResult::Stop, false));
        }

        // Created addresses feed the dictionary; the state diff is for display.
        self.last_created_addresses = created;
        self.last_state_diff.clear();
        for (addr, slot, old, new) in storage_diff {
            self.last_state_diff.insert((addr, slot), (old, new));
        }
        let tx_result = self.finish(
            prepared,
            outcome,
            committed,
            &inspector.cheatcode.state,
            &inspector.cheatcode.storage_layouts,
        );

        // 3. Check for new coverage - ONLY take write lock if there's actually new coverage
        let result_bit = 1u64 << tx_result.to_bit_index();
        // An out-of-gas tx stops wherever the gas happened to run out, so its terminal
        // PC carries no information about reaching new behaviour. Counting it makes the
        // result dimension unbounded: measured on Drips, 98% of corpus growth came from
        // OOG txs ending at ever-different PCs while instruction coverage stayed flat.
        let track_result = !matches!(tx_result, TxResult::ErrorOutOfGas);
        // In edge mode the recorded key is a medusa marker, which already encodes
        // how control reached the location AND how the frame exited (REVERT/RETURN
        // markers). The result dimension is therefore redundant; the depth dimension
        // degenerates to "marker never seen", which is exactly medusa's novelty rule
        // (`newCoverage := previousVal == 0`).
        let edge_mode = self.coverage_mode == crate::coverage::CoverageMode::Edge;
        let track_result = track_result && !edge_mode;
        let mut has_new_coverage = false;

        let crate::coverage::CombinedInspector { touched, contracts, local, last_touch, .. } =
            inspector;
        let depth_bit = |depth: u32| if depth < 64 { 1u64 << depth } else { 1u64 << 63 };
        // The result bit goes on the transaction's last pc (Full mode only).
        let is_last =
            |t: &crate::coverage::Touch| track_result && Some((t.code, t.key)) == *last_touch;
        let result_of = |t: &crate::coverage::Touch| is_last(t).then_some(result_bit);
        local.bind(coverage_ref);
        let known_locally = touched
            .iter()
            .all(|t| local.covers(t, edge_mode, depth_bit(t.depth), result_of(t)));

        if !known_locally {
            let touched = &*touched;
            let codes = &contracts.keys;
            let len = touched.len();

            // First pass: check if any of our coverage might be new (with read lock).
            // Consecutive entries usually share a code, so fetch the contract's map once per run.
            let might_have_new = {
                let coverage = coverage_ref.read();
                let mut found_new = false;
                let mut i = 0;
                'outer: while i < len {
                    let code = touched[i].code;
                    let contract_cov = coverage.get(&codes[code as usize]);
                    let mut j = i;
                    while j < len && touched[j].code == code {
                        let t = &touched[j];
                        let is_new = match contract_cov.and_then(|cc| cc.get(&(t.key as usize))) {
                            // Edge mode pins depth to 0, so this reads as "marker never seen".
                            Some(&(depths, results)) => {
                                (depths & depth_bit(t.depth)) == 0
                                    || (is_last(t) && (results & result_bit) == 0)
                            }
                            None => true, // New codehash or pc = new coverage
                        };
                        if is_new {
                            found_new = true;
                            break 'outer;
                        }
                        j += 1;
                    }
                    i = j;
                }
                found_new
            };

            // Second pass: ONLY if we might have new coverage, take write lock and merge.
            if might_have_new {
                let mut coverage = coverage_ref.write();
                let mut i = 0;
                while i < len {
                    let code = touched[i].code;
                    let contract_cov =
                        coverage.entry(codes[code as usize]).or_insert_with(FxHashMap::default);
                    let mut j = i;
                    while j < len && touched[j].code == code {
                        let t = &touched[j];
                        let bit = depth_bit(t.depth);
                        let entry = contract_cov.entry(t.key as usize).or_insert((0, 0));
                        let set_result = is_last(t);
                        if (entry.0 & bit) == 0 || (set_result && (entry.1 & result_bit) == 0) {
                            has_new_coverage = true;
                        }
                        entry.0 |= bit;
                        // Result bit ONLY for last PC, and never for out-of-gas
                        if set_result {
                            entry.1 |= result_bit;
                        }
                        j += 1;
                    }
                    i = j;
                }
            }

            // The shared map now holds all of these.
            for t in touched {
                local.record(t, edge_mode, depth_bit(t.depth), result_of(t));
            }
        }

        Ok((tx_result, has_new_coverage))
    }

    /// Execute a transaction with the evm2-inspectors TracingInspector for detailed call traces
    /// This provides Foundry-style trace output with call tree, gas usage, and storage changes
    /// Uses TracingWithCheatcodes for consistent cheatcode handling with fuzzing
    ///
    /// Returns: (TxResult, CallTraceArena, storage_changes, storage_reads, output_bytes, logs, pcs_hit)
    #[allow(clippy::type_complexity)]
    pub fn exec_tx_with_tracing(
        &mut self,
        tx: &Tx,
    ) -> Result<
        (
            TxResult,
            CallTraceArena,
            Vec<(Address, U256, U256, U256)>,
            FxHashMap<(Address, U256), U256>,
            Bytes,
            Vec<alloy_primitives::Log>,
            Vec<(alloy_primitives::B256, usize)>, // PCs hit: (codehash, pc) for solver tracking
        ),
        ExecError,
    > {
        let Some((env, prepared)) = self.prepare(tx)? else {
            return Ok((
                TxResult::Stop,
                CallTraceArena::default(),
                vec![],
                FxHashMap::default(),
                Bytes::new(),
                vec![],
                vec![],
            ));
        };

        // TracingWithCheatcodes always starts the trace before the cheatcode
        // inspector handles pranks and HEVM calls, so pranks behave as when fuzzing.
        let tracing_config = TracingInspectorConfig::default_parity()
            .with_state_diffs()
            .record_logs();
        let mut inspector = crate::coverage::TracingWithCheatcodes::new(tracing_config);
        inspector.cheatcode.storage_layouts = self.storage_layouts.clone();
        inspector.cheatcode.available_layouts = self.available_layouts.clone();
        // Context for vm.generateCalls() (for trace display of reentrancy)
        inspector.cheatcode.generate_calls_ctx = self.generate_calls_ctx();

        let Executed { outcome, committed, storage_diff, .. } =
            run_tx(&mut self.db, env, &mut inspector, |_| false)?;

        let output_bytes = outcome.output.clone();
        let logs = outcome.logs.clone();

        self.last_state_diff.clear();
        for &(addr, slot, old, new) in &storage_diff {
            self.last_state_diff.insert((addr, slot), (old, new));
        }
        let tx_result = self.finish(
            prepared,
            outcome,
            committed,
            &inspector.cheatcode.state,
            &inspector.cheatcode.storage_layouts,
        );

        // Extract labels from cheatcode state
        for (addr, label) in &inspector.cheatcode.state.labels {
            self.labels.insert(*addr, label.clone());
        }
        self.merge_storage_layouts_from(&inspector.cheatcode.storage_layouts);

        // Storage reads captured during execution (actual SLOAD operations)
        let storage_reads = std::mem::take(&mut inspector.storage_reads);
        // PCs hit during execution (for solver closest approach tracking)
        let pcs_hit = std::mem::take(&mut inspector.pcs_hit);
        let traces = inspector.into_traces();

        Ok((tx_result, traces, storage_diff, storage_reads, output_bytes, logs, pcs_hit))
    }
}
