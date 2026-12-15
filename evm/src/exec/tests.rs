//! Tests for EVM execution

use alloy_primitives::{Address, Bytes, U256};
use revm::Database;

use crate::types::{Tx, TxCall, TxResult, INITIAL_BLOCK_NUMBER, INITIAL_TIMESTAMP};

use super::EvmState;

#[test]
fn test_evm_state_creation() {
    let state = EvmState::new();
    assert_eq!(state.block_number, INITIAL_BLOCK_NUMBER);
    assert_eq!(state.timestamp, INITIAL_TIMESTAMP);
}

#[test]
fn test_fund_account() {
    let mut state = EvmState::new();
    let addr = Address::repeat_byte(0x42);
    state.fund_account(addr, U256::from(1000));

    let balance = state.db.basic(addr).ok().flatten().map(|a| a.balance);
    assert_eq!(balance, Some(U256::from(1000)));
}

#[test]
fn test_nonce_increment() {
    let mut state = EvmState::new();
    let addr = Address::repeat_byte(0x42);

    assert_eq!(state.get_nonce(addr), 0);
    state.increment_nonce(addr);
    assert_eq!(state.get_nonce(addr), 1);
}

#[test]
fn test_no_call_tx() {
    let mut state = EvmState::new();
    let tx = Tx {
        call: TxCall::NoCall,
        src: Address::ZERO,
        dst: Address::ZERO,
        gas: 100000,
        gasprice: U256::ZERO,
        value: U256::ZERO,
        delay: (10, 5),
        generate_calls_seed: None,
        generate_calls: Vec::new(),
    };

    let initial_timestamp = state.timestamp;
    let initial_block = state.block_number;

    let result = state.exec_tx(&tx).unwrap();
    assert_eq!(result, TxResult::Stop);
    assert_eq!(state.timestamp, initial_timestamp + 10);
    assert_eq!(state.block_number, initial_block + 5);
}

// ---------------------------------------------------------------------------
// Prank on value-bearing calls (issue 001): sender is spoofed, value is paid by
// the REAL caller, and the transfer is rolled back if the call fails. Exercised
// through BOTH inspectors (exec_tx = CheatcodeInspector, exec_tx_check_new_cov =
// CombinedInspector) so the main fuzzer and the operator are both covered.
// ---------------------------------------------------------------------------

use alloy_sol_types::SolCall;
use crate::coverage::{CoverageMap, MetadataToCodehash};

fn balance(state: &mut EvmState, addr: Address) -> U256 {
    state.db.basic(addr).ok().flatten().map(|a| a.balance).unwrap_or(U256::ZERO)
}

/// CALLER -> slot 0, CALLVALUE -> slot 1, STOP.
fn target_records_caller_and_value() -> Bytes {
    Bytes::from_static(&[0x33, 0x5f, 0x55, 0x34, 0x60, 0x01, 0x55, 0x00])
}

/// PUSH0 PUSH0 REVERT — always reverts with empty returndata.
fn target_reverts() -> Bytes {
    Bytes::from_static(&[0x5f, 0x5f, 0xfd])
}

fn push1(code: &mut Vec<u8>, v: u8) { code.extend_from_slice(&[0x60, v]); }
fn push20(code: &mut Vec<u8>, a: Address) { code.push(0x73); code.extend_from_slice(a.as_slice()); }
fn push32(code: &mut Vec<u8>, w: [u8; 32]) { code.push(0x7f); code.extend_from_slice(&w); }

fn address_word(a: Address) -> U256 {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a.as_slice());
    U256::from_be_bytes(w)
}

/// Harness bytecode: `prank(actor)` via the HEVM cheatcode, then CALL `target`
/// forwarding `value_byte` wei.
fn harness_pranks_then_calls_with_value(actor: Address, target: Address, value_byte: u8) -> Bytes {
    let mut code = Vec::new();
    // Lay out prank(address) calldata (selector ++ left-padded address = 0x24 bytes) in memory.
    let mut word0 = [0u8; 32];
    word0[0..4].copy_from_slice(&crate::cheatcodes::prankCall::SELECTOR);
    word0[16..32].copy_from_slice(&actor.as_slice()[..16]);
    push32(&mut code, word0);
    push1(&mut code, 0);
    code.push(0x52); // MSTORE
    let mut word1 = [0u8; 32];
    word1[0..4].copy_from_slice(&actor.as_slice()[16..]);
    push32(&mut code, word1);
    push1(&mut code, 0x20);
    code.push(0x52); // MSTORE
    // CALL HEVM with the prank calldata (no value).
    push1(&mut code, 0);    // retSize
    push1(&mut code, 0);    // retOffset
    push1(&mut code, 0x24); // argsSize
    push1(&mut code, 0);    // argsOffset
    push1(&mut code, 0);    // value
    push20(&mut code, crate::cheatcodes::HEVM_ADDRESS);
    code.push(0x5a);        // GAS
    code.push(0xf1);        // CALL
    code.push(0x50);        // POP
    // CALL target forwarding value.
    push1(&mut code, 0);
    push1(&mut code, 0);
    push1(&mut code, 0);
    push1(&mut code, 0);
    push1(&mut code, value_byte); // value
    push20(&mut code, target);
    code.push(0x5a);        // GAS
    code.push(0xf1);        // CALL
    code.push(0x50);        // POP
    code.push(0x00);        // STOP
    Bytes::from(code)
}

fn run_tx(state: &mut EvmState, tx: &Tx, combined: bool) -> TxResult {
    if combined {
        let cov = std::sync::Arc::new(parking_lot::RwLock::new(CoverageMap::default()));
        let chm = std::sync::Arc::new(parking_lot::RwLock::new(MetadataToCodehash::default()));
        state.exec_tx_check_new_cov(tx, &cov, &chm).unwrap().0
    } else {
        state.exec_tx(tx).unwrap()
    }
}

fn tx_to(harness: Address) -> Tx {
    Tx {
        call: TxCall::SolCalldata(Bytes::new()),
        src: Address::repeat_byte(0x11),
        dst: harness,
        gas: 5_000_000,
        gasprice: U256::ZERO,
        value: U256::ZERO,
        delay: (0, 0),
        generate_calls_seed: None,
        generate_calls: Vec::new(),
    }
}

#[test]
fn test_prank_value_call_spoofs_sender_and_real_caller_pays() {
    let actor = Address::repeat_byte(0xaa);
    let harness = Address::repeat_byte(0xbb);
    let target = Address::repeat_byte(0xcc);
    for combined in [false, true] {
        let mut state = EvmState::new();
        state.set_code(target, target_records_caller_and_value());
        state.set_code(harness, harness_pranks_then_calls_with_value(actor, target, 1));
        state.fund_account(harness, U256::from(10));

        let res = run_tx(&mut state, &tx_to(harness), combined);
        assert_eq!(res, TxResult::Stop, "combined={combined}");
        // Callee saw the PRANKED actor and the forwarded value.
        assert_eq!(state.get_storage(target, U256::ZERO), Some(address_word(actor)), "sender combined={combined}");
        assert_eq!(state.get_storage(target, U256::from(1)), Some(U256::from(1)), "value combined={combined}");
        // Value was paid by the REAL caller (harness), not the pranked actor.
        assert_eq!(balance(&mut state, harness), U256::from(9), "harness debited combined={combined}");
        assert_eq!(balance(&mut state, target), U256::from(1), "target credited combined={combined}");
        assert_eq!(balance(&mut state, actor), U256::ZERO, "actor untouched combined={combined}");
    }
}

#[test]
fn test_prank_value_call_revert_rolls_back_transfer() {
    let actor = Address::repeat_byte(0xaa);
    let harness = Address::repeat_byte(0xbb);
    let target = Address::repeat_byte(0xcc);
    for combined in [false, true] {
        let mut state = EvmState::new();
        state.set_code(target, target_reverts());
        state.set_code(harness, harness_pranks_then_calls_with_value(actor, target, 1));
        state.fund_account(harness, U256::from(10));

        let res = run_tx(&mut state, &tx_to(harness), combined);
        assert_eq!(res, TxResult::Stop, "combined={combined}");
        // The inner call reverted → the manual value transfer must be fully unwound.
        assert_eq!(balance(&mut state, harness), U256::from(10), "harness restored combined={combined}");
        assert_eq!(balance(&mut state, target), U256::ZERO, "target not credited combined={combined}");
    }
}

#[test]
fn test_prank_value_call_insufficient_balance_no_transfer() {
    let actor = Address::repeat_byte(0xaa);
    let harness = Address::repeat_byte(0xbb);
    let target = Address::repeat_byte(0xcc);
    for combined in [false, true] {
        let mut state = EvmState::new();
        state.set_code(target, target_records_caller_and_value());
        state.set_code(harness, harness_pranks_then_calls_with_value(actor, target, 1));
        // harness has no balance → the value transfer can't happen.
        let res = run_tx(&mut state, &tx_to(harness), combined);
        assert_eq!(res, TxResult::Stop, "combined={combined}");
        // No transfer, target never ran.
        assert_eq!(balance(&mut state, harness), U256::ZERO, "combined={combined}");
        assert_eq!(balance(&mut state, target), U256::ZERO, "combined={combined}");
        // Target never executed → it did NOT record the actor as caller (slot stays unset/zero).
        assert_ne!(
            state.get_storage(target, U256::ZERO),
            Some(address_word(actor)),
            "target must not have run combined={combined}"
        );
    }
}

// ---------------------------------------------------------------------------
// Cheatcodes, through both inspectors. These pin today's behaviour so the evm2
// port can be checked against it. A tx sent straight to the HEVM address takes
// the same inspector `call` path as a contract calling it.
// ---------------------------------------------------------------------------

use alloy_primitives::{keccak256, B256};
use crate::cheatcodes::{
    chainIdCall, dealCall, etchCall, generateCallsCall, loadCall, rollCall, storeCall, warpCall,
    HEVM_ADDRESS,
};

fn hevm_tx(calldata: Vec<u8>) -> Tx {
    Tx { call: TxCall::SolCalldata(calldata.into()), dst: HEVM_ADDRESS, ..tx_to(Address::ZERO) }
}

/// Bytecode that CALLs the HEVM address with `calldata` (at most 255 bytes),
/// pops the success flag, then runs `tail`.
fn harness_calls_hevm(calldata: &[u8], tail: &[u8]) -> Bytes {
    let mut code = Vec::new();
    for (i, chunk) in calldata.chunks(32).enumerate() {
        let mut w = [0u8; 32];
        w[..chunk.len()].copy_from_slice(chunk);
        push32(&mut code, w);
        push1(&mut code, (i * 32) as u8);
        code.push(0x52); // MSTORE
    }
    push1(&mut code, 0); // retSize
    push1(&mut code, 0); // retOffset
    push1(&mut code, calldata.len() as u8); // argsSize
    push1(&mut code, 0); // argsOffset
    push1(&mut code, 0); // value
    push20(&mut code, HEVM_ADDRESS);
    code.push(0x5a); // GAS
    code.push(0xf1); // CALL
    code.push(0x50); // POP
    code.extend_from_slice(tail);
    Bytes::from(code)
}

/// Opcode that pushes one block/tx value, then PUSH0 SSTORE STOP: stores it in slot 0.
fn store_opcode_result(op: u8) -> [u8; 4] {
    [op, 0x5f, 0x55, 0x00]
}

#[test]
fn test_cheatcode_deal_sets_balance() {
    let who = Address::repeat_byte(0xd1);
    for combined in [false, true] {
        let mut state = EvmState::new();
        let call = dealCall { who, newBalance: U256::from(12345) };
        let res = run_tx(&mut state, &hevm_tx(call.abi_encode()), combined);
        assert_eq!(res, TxResult::Stop, "combined={combined}");
        assert_eq!(balance(&mut state, who), U256::from(12345), "combined={combined}");
    }
}

#[test]
fn test_cheatcode_etch_sets_code_that_runs() {
    let target = Address::repeat_byte(0xe1);
    // PUSH1 42 PUSH0 SSTORE STOP
    let code = Bytes::from_static(&[0x60, 0x2a, 0x5f, 0x55, 0x00]);
    for combined in [false, true] {
        let mut state = EvmState::new();
        let call = etchCall { target, code: code.clone() };
        let res = run_tx(&mut state, &hevm_tx(call.abi_encode()), combined);
        assert_eq!(res, TxResult::Stop, "combined={combined}");
        assert_eq!(state.get_code_hash(target), keccak256(&code), "combined={combined}");

        let res = run_tx(&mut state, &tx_to(target), combined);
        assert_eq!(res, TxResult::Stop, "combined={combined}");
        assert_eq!(state.get_storage(target, U256::ZERO), Some(U256::from(42)), "combined={combined}");
    }
}

#[test]
fn test_cheatcode_store_then_load() {
    let target = Address::repeat_byte(0x5e);
    let slot = B256::with_last_byte(7);
    let value = B256::with_last_byte(9);
    for combined in [false, true] {
        let mut state = EvmState::new();
        let res = run_tx(&mut state, &hevm_tx(storeCall { target, slot, value }.abi_encode()), combined);
        assert_eq!(res, TxResult::Stop, "combined={combined}");
        assert_eq!(state.get_storage(target, U256::from(7)), Some(U256::from(9)), "combined={combined}");

        run_tx(&mut state, &hevm_tx(loadCall { target, slot }.abi_encode()), combined);
        assert_eq!(state.get_last_output(), Bytes::copy_from_slice(value.as_slice()), "combined={combined}");
    }
}

/// `warp`, `roll` and `chainId` change what TIMESTAMP, NUMBER and CHAINID return
/// later in the same tx, and carry into `EvmState` for the next tx.
#[test]
fn test_cheatcode_warp_roll_chain_id() {
    let harness = Address::repeat_byte(0xbb);
    let cases: [(&str, Vec<u8>, u8, u64); 3] = [
        ("warp", warpCall { newTimestamp: U256::from(5_000_000u64) }.abi_encode(), 0x42, 5_000_000),
        ("roll", rollCall { newNumber: U256::from(777u64) }.abi_encode(), 0x43, 777),
        ("chainId", chainIdCall { newChainId: U256::from(31337u64) }.abi_encode(), 0x46, 31337),
    ];
    for (name, calldata, op, expected) in cases {
        for combined in [false, true] {
            let mut state = EvmState::new();
            state.set_code(harness, harness_calls_hevm(&calldata, &store_opcode_result(op)));
            let res = run_tx(&mut state, &tx_to(harness), combined);
            assert_eq!(res, TxResult::Stop, "{name} combined={combined}");
            assert_eq!(
                state.get_storage(harness, U256::ZERO),
                Some(U256::from(expected)),
                "{name} seen in the same tx, combined={combined}"
            );
            let persisted = match name {
                "warp" => state.timestamp,
                "roll" => state.block_number,
                _ => state.chain_id,
            };
            assert_eq!(persisted, expected, "{name} carried into the next tx, combined={combined}");
        }
    }
}

/// Without a generateCalls context both inspectors return the same (empty) array.
#[test]
fn test_cheatcode_generate_calls_same_in_both_inspectors() {
    let calldata = generateCallsCall { count: U256::from(3) }.abi_encode();
    let mut outputs = Vec::new();
    for combined in [false, true] {
        let mut state = EvmState::new();
        run_tx(&mut state, &hevm_tx(calldata.clone()), combined);
        outputs.push(state.get_last_output());
    }
    assert_eq!(outputs[0], outputs[1]);
    assert!(!outputs[0].is_empty());
}
