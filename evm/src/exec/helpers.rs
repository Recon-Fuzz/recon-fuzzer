//! Helper functions for EVM execution
//!
//! Contains utility functions for result classification and calldata encoding.

use alloy_dyn_abi::DynSolValue;
use alloy_primitives::Bytes;
use evm2::{evm::TxResult as Evm2TxResult, interpreter::InstrStop};

use crate::types::{ExecOutcome, ExecStatus, HaltKind, TxResult};

use super::ExecError;

/// Convert evm2's result into recon's [`ExecOutcome`].
pub fn outcome_from_evm2(result: Evm2TxResult) -> ExecOutcome {
    let gas_used = result.total_gas_spent;
    let stop = result.stop;
    if stop.is_success() {
        let status = match result.created_address {
            Some(addr) => ExecStatus::Created(Some(addr)),
            None => ExecStatus::Returned,
        };
        return ExecOutcome { status, output: result.output, logs: result.logs, gas_used };
    }
    let (status, output) = if stop.is_frame_revert() {
        (ExecStatus::Reverted, result.output)
    } else {
        let kind = if stop.is_out_of_gas() {
            HaltKind::OutOfGas
        } else if matches!(stop, InstrStop::OpcodeNotFound | InstrStop::InvalidFEOpcode) {
            HaltKind::InvalidOpcode
        } else {
            HaltKind::Other
        };
        (ExecStatus::Halted(kind), Bytes::new())
    };
    ExecOutcome { status, output, logs: Vec::new(), gas_used }
}

/// Classify an execution outcome into our TxResult
pub fn classify_execution_result(outcome: &ExecOutcome) -> TxResult {
    match outcome.status {
        ExecStatus::Returned => {
            let data = &outcome.output;
            if data.len() >= 32 {
                let last_byte = data[31];
                if last_byte == 1 {
                    TxResult::ReturnTrue
                } else if last_byte == 0 {
                    TxResult::ReturnFalse
                } else {
                    TxResult::Stop
                }
            } else {
                TxResult::Stop
            }
        }
        ExecStatus::Created(addr) => {
            if addr.is_some() {
                TxResult::Stop
            } else {
                TxResult::ErrorRevert
            }
        }
        ExecStatus::Reverted => TxResult::ErrorRevert,
        ExecStatus::Halted(HaltKind::OutOfGas) => TxResult::ErrorOutOfGas,
        ExecStatus::Halted(HaltKind::InvalidOpcode) => TxResult::ErrorAssertionFailed,
        ExecStatus::Halted(HaltKind::Other) => TxResult::ErrorRevert,
    }
}

/// Encode a function call to calldata
pub fn encode_call(name: &str, args: &[DynSolValue]) -> Result<Bytes, ExecError> {
    let param_types: Vec<_> = args.iter().filter_map(|a| a.sol_type_name()).collect();
    let sig = format!("{}({})", name, param_types.join(","));
    let selector = alloy_primitives::keccak256(sig.as_bytes());
    let selector_bytes = &selector[..4];

    tracing::trace!(
        "encode_call: name={}, sig={}, selector=0x{}",
        name,
        sig,
        hex::encode(selector_bytes)
    );

    let encoded_args = if args.is_empty() {
        vec![]
    } else {
        let tuple = DynSolValue::Tuple(args.to_vec());
        tuple.abi_encode_params()
    };

    let mut calldata = Vec::with_capacity(4 + encoded_args.len());
    calldata.extend_from_slice(selector_bytes);
    calldata.extend_from_slice(&encoded_args);

    Ok(Bytes::from(calldata))
}
