//! Property-check verdicts, as pure data.
//!
//! This module owns the single decision "did this property pass?", with no VM, no
//! config lookup and no I/O, so every outcome can be unit-tested directly.
//!
//! # Parity with Echidna
//!
//! Property mode here reproduces upstream rule for rule. The constructs mirrored are,
//! in `crytic/echidna`:
//!
//! - `Echidna.Test.classifyRes` — the returndata classification, which compares for
//!   EXACT equality against the ABI encoding of `true` / `false`.
//! - `Echidna.Config.testConfParser` — the classifier and its goal: the goal is
//!   "reverted" for a name under the derived `<prefix>revert_` prefix and "returned
//!   true" otherwise, and the verdict is equality between observed and goal.
//! - `Echidna.Test.checkProperty` — the guard that evaluates a property only when the
//!   last transaction of the sequence succeeded.
//! - `Echidna.Solidity.mkTests` — discovery partitions the ABI by NAME PREFIX alone.
//!   The return type plays no part in deciding what is a property.
//!
//! Property mode has NO assertion handling: no invalid opcode, no assert panic, no
//! `AssertionFailed` event. A body that trips `assert(false)` is caught by ASSERTION
//! mode, which registers a test for every mutating function regardless of its name or
//! signature. The two modes are deliberately separate and must stay that way — mixing
//! assertion signals into property verdicts is what makes a reverting `echidna_*`
//! property wrongly pass.

/// What a property must do to pass — upstream's `goal`, which depends only on the
/// function's name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub enum PropertyGoal {
    /// The ordinary case: the property passes only by returning ABI-encoded `true`.
    /// Returning `false`, returning anything else, and REVERTING all fail it.
    ReturnsTrue,
    /// A property under the derived `<prefix>revert_` prefix, whose goal upstream
    /// inverts: it passes only when the call reverts.
    Reverts,
}

impl PropertyGoal {
    /// Derive the goal from the property's name and the configured test prefix,
    /// mirroring `goal fname` in `Echidna.Config.testConfParser`.
    pub fn for_name(name: &str, test_prefix: &str) -> Self {
        if name.starts_with(&revert_prefix(test_prefix)) {
            PropertyGoal::Reverts
        } else {
            PropertyGoal::ReturnsTrue
        }
    }
}

/// The derived prefix upstream uses for inverted "this must revert" properties.
///
/// `Echidna.Config.testConfParser` builds it as `fprefix <> "revert_"`, so a suite
/// configured with `prefix: echidna_` gets `echidna_revert_`.
pub fn revert_prefix(test_prefix: &str) -> String {
    format!("{test_prefix}revert_")
}

/// What a property call did, classified the way upstream's `classifyRes` classifies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Outcome {
    ReturnedTrue,
    ReturnedFalse,
    Reverted,
    Other,
}

impl Outcome {
    /// Classify a successful call's returndata, mirroring `classifyRes`.
    ///
    /// Upstream compares the whole buffer against `encodeAbiValue (AbiBool True)` /
    /// `False`, so the match is EXACT: 32 bytes, all zero but for a final `0x01` or
    /// `0x00`. Returndata of any other length or shape — a void function's empty
    /// buffer, a multi-value return, a word with dirty upper bytes — is `Other`.
    pub fn classify_success(return_data: &[u8]) -> Self {
        if return_data.len() != 32 || return_data[..31].iter().any(|b| *b != 0) {
            return Outcome::Other;
        }
        match return_data[31] {
            1 => Outcome::ReturnedTrue,
            0 => Outcome::ReturnedFalse,
            _ => Outcome::Other,
        }
    }
}

/// Decide whether a property passed.
///
/// `last_tx_succeeded` is whether the final transaction of the sequence ended in
/// success. Upstream's `checkProperty` does not call the property at all otherwise and
/// treats it as passing, so a sequence ending in a revert can never falsify a property.
pub fn property_passed(goal: PropertyGoal, last_tx_succeeded: bool, outcome: Outcome) -> bool {
    if !last_tx_succeeded {
        return true;
    }
    // `classify fname vm = maybe ResOther classifyRes vm.result == goal fname`
    match goal {
        PropertyGoal::ReturnsTrue => outcome == Outcome::ReturnedTrue,
        PropertyGoal::Reverts => outcome == Outcome::Reverted,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PREFIX: &str = "echidna_";

    fn abi_bool(v: bool) -> Vec<u8> {
        let mut b = vec![0u8; 32];
        b[31] = v as u8;
        b
    }

    fn passed(name: &str, outcome: Outcome) -> bool {
        property_passed(PropertyGoal::for_name(name, PREFIX), true, outcome)
    }

    // --- classifyRes parity ---

    #[test]
    fn classify_matches_exact_abi_encoding() {
        assert_eq!(Outcome::classify_success(&abi_bool(true)), Outcome::ReturnedTrue);
        assert_eq!(Outcome::classify_success(&abi_bool(false)), Outcome::ReturnedFalse);
    }

    #[test]
    fn classify_rejects_non_boolean_shapes() {
        // Upstream compares the WHOLE buffer, so none of these are booleans.
        assert_eq!(Outcome::classify_success(&[]), Outcome::Other, "empty (void fn)");
        assert_eq!(Outcome::classify_success(&[0u8; 31]), Outcome::Other, "short word");

        // `returns (bool, uint256)` -> (true, 5): 64 bytes, not a bool.
        let mut multi = abi_bool(true);
        multi.extend_from_slice(&[0u8; 31]);
        multi.push(5);
        assert_eq!(Outcome::classify_success(&multi), Outcome::Other, "multi-return");

        // A 32-byte word whose final byte is 1 but with dirty upper bytes. Reading only
        // the last byte would call this `true`; upstream does not.
        let mut dirty = abi_bool(true);
        dirty[30] = 1;
        assert_eq!(Outcome::classify_success(&dirty), Outcome::Other, "dirty upper bytes");

        let mut odd = vec![0u8; 32];
        odd[31] = 2;
        assert_eq!(Outcome::classify_success(&odd), Outcome::Other, "neither 0 nor 1");
    }

    // --- goal derivation ---

    #[test]
    fn revert_prefix_is_derived_from_the_configured_prefix() {
        assert_eq!(revert_prefix("echidna_"), "echidna_revert_");
        assert_eq!(revert_prefix("prop_"), "prop_revert_");
    }

    #[test]
    fn goal_follows_the_name_under_the_configured_prefix() {
        assert_eq!(PropertyGoal::for_name("echidna_x", PREFIX), PropertyGoal::ReturnsTrue);
        assert_eq!(PropertyGoal::for_name("echidna_revert_x", PREFIX), PropertyGoal::Reverts);
        // The same name is an ordinary property under a different configured prefix.
        assert_eq!(PropertyGoal::for_name("echidna_revert_x", "prop_"), PropertyGoal::ReturnsTrue);
        assert_eq!(PropertyGoal::for_name("prop_revert_x", "prop_"), PropertyGoal::Reverts);
    }

    // --- ordinary properties: `goal == ResTrue` ---

    #[test]
    fn passes_only_on_true() {
        assert!(passed("echidna_x", Outcome::ReturnedTrue));
        assert!(!passed("echidna_x", Outcome::ReturnedFalse));
        assert!(!passed("echidna_x", Outcome::Other));
    }

    #[test]
    fn revert_is_a_failure() {
        // The regression this guards: treating a plain revert as "not an assertion
        // failure, therefore passing" hides bugs upstream reports.
        assert!(!passed("echidna_x", Outcome::Reverted));
    }

    // --- inverted properties: `goal == ResRevert` ---

    #[test]
    fn revert_property_inverts_the_goal() {
        assert!(passed("echidna_revert_x", Outcome::Reverted));
        assert!(!passed("echidna_revert_x", Outcome::ReturnedTrue));
        assert!(!passed("echidna_revert_x", Outcome::Other));
    }

    // --- checkProperty's success guard ---

    #[test]
    fn property_is_not_evaluated_when_the_last_tx_failed() {
        for goal in [PropertyGoal::ReturnsTrue, PropertyGoal::Reverts] {
            assert!(
                property_passed(goal, false, Outcome::ReturnedFalse),
                "{goal:?} must auto-pass when the sequence's last tx did not succeed"
            );
        }
    }
}
