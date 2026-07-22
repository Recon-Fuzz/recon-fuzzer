//! Test execution and checking

use alloy_primitives::{Address, I256};

use super::verdict::{self, Outcome, PropertyGoal};
use super::types::{CallTestPredicate, EchidnaTest, TestState, TestType, TestValue};
use evm::exec::EvmState;
use evm::types::{Tx, TxResult};

/// Check an echidna test after executing a transaction sequence
pub fn check_etest(
    vm: &mut EvmState,
    test: &EchidnaTest,
    sender: Address,
) -> anyhow::Result<(TestValue, TxResult)> {
    match &test.test_type {
        TestType::Exploration => {
            // Exploration tests always pass
            Ok((TestValue::BoolValue(true), TxResult::Stop))
        }

        TestType::PropertyTest { name, addr, goal } => {
            check_property(vm, name, *addr, sender, *goal)
        }

        TestType::OptimizationTest { name, addr } => check_optimization(vm, name, *addr, sender),

        TestType::AssertionTest {
            signature, addr, ..
        } => check_assertion(vm, signature, *addr),

        TestType::CallTest { predicate, .. } => check_call_test_predicate(vm, predicate),
    }
}

/// Check a call test predicate (public for use in campaign)
pub fn check_call_test_predicate(
    vm: &EvmState,
    predicate: &CallTestPredicate,
) -> anyhow::Result<(TestValue, TxResult)> {
    match predicate {
        CallTestPredicate::AssertionFailed => {
            // Echidna's checkAssertionTest ONLY checks for AssertionFailed(string) events
            // It does NOT check for Panic(1) or InvalidFEOpcode - those are caught by
            // specific AssertionTests for each function.
            // This ensures that if counter_setNumber(22) triggers Panic(1), only the
            // counter_setNumber AssertionTest fails, while AssertionFailed(..) passes.
            let has_assertion_event = vm.get_last_logs().iter().any(|log| {
                log.topics().first().is_some_and(|t| *t == ASSERTION_FAILED_TOPIC)
            });

            if has_assertion_event {
                Ok((TestValue::BoolValue(false), TxResult::ErrorAssertionFailed))
            } else {
                Ok((TestValue::BoolValue(true), TxResult::Stop))
            }
        }

        CallTestPredicate::SelfDestructTarget(addr) => {
            // Check if target contract was self-destructed
            let is_destroyed = vm.has_selfdestructed(*addr);
            Ok((TestValue::BoolValue(!is_destroyed), TxResult::Stop))
        }

        CallTestPredicate::AnySelfDestruct => {
            // Check if any contract was self-destructed
            // For now, we don't track this - would need VM changes
            Ok((TestValue::BoolValue(true), TxResult::Stop))
        }
    }
}

/// Check a property test by calling the property function and applying Echidna's
/// property-mode rules. All the decision logic lives in [`verdict`], which is pure;
/// this function only executes the call and observes the outcome.
///
/// Assertion failures are NOT consulted here — `assert(false)` anywhere is the job of
/// assertion mode, which covers every mutating function regardless of its name.
fn check_property(
    vm: &mut EvmState,
    name: &str,
    addr: Address,
    sender: Address,
    goal: PropertyGoal,
) -> anyhow::Result<(TestValue, TxResult)> {
    // Upstream's `checkProperty` is
    // `case vm.result of Just (VMSuccess _) -> evaluate; _ -> pass` — a property is
    // evaluated only when the sequence's LAST transaction succeeded, and `Nothing`
    // takes the passing branch too. Read before `exec_tx` overwrites `last_result`
    // with the property call's own result.
    let last_tx_succeeded = matches!(
        vm.last_result,
        Some(revm::context_interface::result::ExecutionResult::Success { .. })
    );

    let tx = Tx::call(name, vec![], sender, addr, (0, 0));
    let result = vm.exec_tx(&tx)?;
    let output = vm.get_last_output();

    let outcome = match result {
        TxResult::ErrorRevert => Outcome::Reverted,
        TxResult::Stop | TxResult::ReturnTrue | TxResult::ReturnFalse => {
            Outcome::classify_success(&output)
        }
        _ => Outcome::Other,
    };
    let passed = verdict::property_passed(goal, last_tx_succeeded, outcome);

    tracing::debug!(
        "check_property({name}) goal={goal:?} outcome={outcome:?} \
         last_tx_succeeded={last_tx_succeeded} -> passed={passed}"
    );

    Ok((TestValue::BoolValue(passed), result))
}

/// The assertion-failure signals recon-fuzzer extracts from a call.
///
/// Mirrors `Echidna.Test.checkStatefulAssertion`'s `isAssertionFailure` + `eventFailure`.
/// Upstream decodes the assert panic from the OUTER frame only
/// (`Echidna.Events.decodeRevert` feeding `checkPanicEvent "1"`); honoring nested frames
/// here is a deliberate superset — see [`AssertionSignals::any`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AssertionSignals {
    /// INVALID / `0xfe` opcode, or an unknown opcode, in the outer frame or a sub-call.
    pub invalid_opcode: bool,
    /// `Panic(0x01)` revert data, in the outer frame or a sub-call.
    pub assert_panic: bool,
    /// An `AssertionFailed(string)` event anywhere in the call tree. Upstream matches
    /// this event from any frame too (`Echidna.Events.extractEvents` walks the trace
    /// forest), so this one is straight parity.
    pub assertion_event: bool,
}

impl AssertionSignals {
    /// Whether any signal fired.
    ///
    /// DELIBERATE DEVIATION FROM UPSTREAM: `assert_panic` and `invalid_opcode` here
    /// include sub-call frames, where upstream inspects only the outer frame. This is a
    /// superset — it catches an assert that fires inside a helper the target calls,
    /// which upstream misses — and is retained knowingly rather than "fixed" back.
    pub fn any(&self) -> bool {
        self.invalid_opcode || self.assert_panic || self.assertion_event
    }
}

/// Extract the assertion-failure signals from the last executed call.
///
/// Single source of truth for the assertion-test path. Mirrors `Echidna.Test.checkStatefulAssertion`'s `isAssertionFailure` + `eventFailure`,
/// with the documented nested-frame superset described on [`AssertionSignals::any`].
pub fn extract_assertion_signals(vm: &EvmState) -> AssertionSignals {
    use revm::context_interface::result::{ExecutionResult, HaltReason};

    let invalid_opcode = vm.last_nested_invalid_fe
        || matches!(
            vm.last_result,
            Some(ExecutionResult::Halt {
                reason: HaltReason::InvalidFEOpcode | HaltReason::OpcodeNotFound,
                ..
            })
        );

    let assert_panic = vm.last_nested_panic_1
        || matches!(
            &vm.last_result,
            Some(ExecutionResult::Revert { output, .. })
                if output.len() >= 4 + 32
                    && output[..4] == hex_literal::hex!("4e487b71")
                    // Panic code 1 = assertion failure
                    && output[4..][31] == 1
        );

    let assertion_event = vm.get_last_logs().iter().any(|log| {
        log.topics().first().is_some_and(|t| *t == ASSERTION_FAILED_TOPIC)
    });

    AssertionSignals {
        invalid_opcode,
        assert_panic,
        assertion_event,
    }
}

/// `keccak256("AssertionFailed(string)")`
const ASSERTION_FAILED_TOPIC: alloy_primitives::B256 =
    alloy_primitives::B256::new(hex_literal::hex!(
        "b42604cb1052b6c312aa2193cb523f39d846b04f7988352656360c441c888806"
    ));

/// Check an optimization test
/// Calls the function and extracts the int256 return value
fn check_optimization(
    vm: &mut EvmState,
    name: &str,
    addr: Address,
    sender: Address,
) -> anyhow::Result<(TestValue, TxResult)> {
    let tx = Tx::call(name, vec![], sender, addr, (0, 0));
    let result = vm.exec_tx(&tx)?;

    let value = if matches!(
        result,
        TxResult::Stop | TxResult::ReturnTrue | TxResult::ReturnFalse
    ) {
        let output = vm.get_last_output();
        if output.len() >= 32 {
            // Decode I256 (int256)
            let bytes: [u8; 32] = output[..32].try_into().unwrap();
            let val = I256::from_be_bytes(bytes);
            TestValue::IntValue(val)
        } else {
            TestValue::IntValue(I256::MIN) // Default minBound if succeed but empty (parity with Echidna)
        }
    } else {
        TestValue::IntValue(I256::MIN)
    };

    Ok((value, result))
}

/// Check an assertion test
/// Checks if the last transaction caused an assertion failure
pub fn check_assertion(
    vm: &EvmState,
    signature: &(String, Vec<String>),
    addr: Address,
) -> anyhow::Result<(TestValue, TxResult)> {
    // Echidna checks:
    // 1. isCorrectFn: last call matches function signature
    // 2. isCorrectAddr: last call targets correct contract
    // 3. isAssertionFailure: opcode 0xfe or AssertionFailed event or Panic(1)
    // Test passes if NOT (isCorrectTarget AND isFailure)

    // Check if last call matches the target function 
    let calldata = vm.get_last_calldata();
    let sig_str = format!("{}({})", signature.0, signature.1.join(","));
    let expected_selector = alloy_primitives::keccak256(sig_str.as_bytes());

    let is_correct_fn = if calldata.len() >= 4 {
        &calldata[..4] == &expected_selector[..4]
    } else {
        false
    };

    // Check if last call targets correct contract
    let is_correct_addr = vm.get_last_call_target() == Some(addr);
    let is_correct_target = is_correct_fn && is_correct_addr;

    let signals = extract_assertion_signals(vm);
    let is_failure = signals.any();

    tracing::debug!(
        "check_assertion: fn={} is_correct_fn={is_correct_fn} is_correct_addr={is_correct_addr} \
         signals={signals:?} is_failure={is_failure}",
        signature.0
    );

    // Test fails only if the correct target was called AND an assertion failure occurred
    // This matches Echidna's precise behavior
    if is_correct_target && is_failure {
        Ok((TestValue::BoolValue(false), TxResult::ErrorAssertionFailed))
    } else {
        Ok((TestValue::BoolValue(true), TxResult::Stop))
    }
}

/// Update a test based on the result of checking it.
///
/// `gen_dict_snapshot` is the worker's `gen_dict` wrapped in an `Arc` at
/// failure time; it's stored on the test so shrink replays can re-run
/// `vm.generateCalls()` against the exact same dict that produced the
/// failure (otherwise the dict drifts as the campaign continues, breaking
/// determinism). Pass `None` for tests that don't involve the cheatcode
/// (no harm — the snapshot is only consulted when the reproducer's tx
/// has a `generate_calls_seed`).
pub fn update_open_test(
    test: &mut EchidnaTest,
    reproducer: Vec<Tx>,
    test_value: TestValue,
    result: TxResult,
    worker_id: usize,
    _vm: &EvmState, // Note: We don't store VM - shrinking uses initial_vm
    gen_dict_snapshot: Option<std::sync::Arc<abi::types::GenDict>>,
) -> bool {
    if !test.is_open() {
        return false;
    }

    match (&test_value, &test.value) {
        // Property test failed
        (TestValue::BoolValue(false), _) => {
            test.state = TestState::Large(0);
            test.reproducer = reproducer;
            test.result = result;
            test.value = test_value;
            test.worker_id = Some(worker_id);
            test.gen_dict_snapshot = gen_dict_snapshot;
            // Note: We don't store test.vm here - shrinking uses initial_vm
            true
        }

        // Optimization test found better value
        // Keep test Open - it will be closed for shrinking after test limit
        // Do NOT set worker_id here! This allows ALL workers
        // to continue competing to find better values. worker_id is only set
        // when closeOptimizationTest is called after test limit.
        (TestValue::IntValue(new), TestValue::IntValue(old)) if *new > *old => {
            test.reproducer = reproducer;
            test.result = result;
            test.value = test_value;
            test.gen_dict_snapshot = gen_dict_snapshot;
            // Note: We don't store test.vm here - shrinking uses initial_vm
            // State stays Open - closeOptimizationTest will set Large(0) after limit
            // worker_id is NOT set - all workers can continue optimizing!
            true
        }

        _ => false,
    }
}
