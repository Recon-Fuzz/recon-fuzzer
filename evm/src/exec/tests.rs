//! Tests for EVM execution

use alloy_primitives::{Address, Bytes, U256};
use alloy_sol_types::SolCall;
use revm::Database;

use crate::coverage::{CoverageMap, MetadataToCodehash};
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

#[test]
fn test_prank_applies_to_value_call_sender() {
    let mut state = EvmState::new();
    let sender = Address::repeat_byte(0x11);
    let actor = Address::repeat_byte(0xaa);
    let harness = Address::repeat_byte(0xbb);
    let target = Address::repeat_byte(0xcc);

    state.set_code(target, target_records_caller_and_value());
    state.set_code(harness, harness_pranks_then_calls_with_value(actor, target));

    let tx = Tx {
        call: TxCall::SolCalldata(Bytes::new()),
        src: sender,
        dst: harness,
        gas: 1_000_000,
        gasprice: U256::ZERO,
        value: U256::from(1),
        delay: (0, 0),
        generate_calls_seed: None,
        generate_calls: Vec::new(),
    };

    let coverage = std::sync::Arc::new(parking_lot::RwLock::new(CoverageMap::default()));
    let codehash_map = std::sync::Arc::new(parking_lot::RwLock::new(MetadataToCodehash::default()));
    let (result, _) = state
        .exec_tx_check_new_cov(&tx, &coverage, &codehash_map)
        .unwrap();

    assert_eq!(result, TxResult::Stop);
    assert_eq!(
        state.get_storage(target, U256::ZERO),
        Some(address_word(actor))
    );
    assert_eq!(
        state.get_storage(target, U256::from(1)),
        Some(U256::from(1))
    );
}

fn target_records_caller_and_value() -> Bytes {
    // CALLER; PUSH0; SSTORE; CALLVALUE; PUSH1 1; SSTORE; STOP
    Bytes::from_static(&[0x33, 0x5f, 0x55, 0x34, 0x60, 0x01, 0x55, 0x00])
}

fn harness_pranks_then_calls_with_value(actor: Address, target: Address) -> Bytes {
    let mut code = Vec::new();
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

    push1(&mut code, 0); // out size
    push1(&mut code, 0); // out offset
    push1(&mut code, 0x24); // in size
    push1(&mut code, 0); // in offset
    push1(&mut code, 0); // value
    push20(&mut code, crate::cheatcodes::HEVM_ADDRESS);
    code.push(0x5a); // GAS
    code.push(0xf1); // CALL
    code.push(0x50); // POP

    push1(&mut code, 0); // out size
    push1(&mut code, 0); // out offset
    push1(&mut code, 0); // in size
    push1(&mut code, 0); // in offset
    push1(&mut code, 1); // value
    push20(&mut code, target);
    code.push(0x5a); // GAS
    code.push(0xf1); // CALL
    code.push(0x50); // POP
    code.push(0x00); // STOP

    Bytes::from(code)
}

fn push1(code: &mut Vec<u8>, value: u8) {
    code.extend_from_slice(&[0x60, value]);
}

fn push20(code: &mut Vec<u8>, value: Address) {
    code.push(0x73);
    code.extend_from_slice(value.as_slice());
}

fn push32(code: &mut Vec<u8>, value: [u8; 32]) {
    code.push(0x7f);
    code.extend_from_slice(&value);
}

fn address_word(address: Address) -> U256 {
    let mut word = [0u8; 32];
    word[12..].copy_from_slice(address.as_slice());
    U256::from_be_bytes(word)
}
