//! Coverage inspectors
//!
//! Runtime coverage tracking using evm2 inspectors.
//! Provides CombinedInspector for main fuzzing loop and TracingWithCheatcodes for detailed tracing.

use alloy_primitives::{keccak256, Address, B256, U256};
use evm2::{
    interpreter::{InstrStop, Interpreter, Message, MessageResult},
    BaseEvmTypes, Inspector, InspectorConfig, OpcodeSet,
};
use rustc_hash::{FxHashMap, FxHashSet};

use crate::cheatcodes::{env_opcodes, CheatcodeInspector, CheatcodeState};

/// JUMPI opcode (0x57) - conditional branch
const OP_JUMPI: u8 = 0x57;
/// JUMP opcode. With JUMPI, marks the frame so the NEXT opcode emits an edge.
const OP_JUMP: u8 = 0x56;
/// Opcodes that end a frame
const OP_STOP: u8 = 0x00;
const OP_RETURN: u8 = 0xf3;
const OP_REVERT: u8 = 0xfd;
const OP_INVALID: u8 = 0xfe;
const OP_SELFDESTRUCT: u8 = 0xff;

/// Known CBOR metadata prefixes in Solidity bytecode
/// These mark the start of the metadata section which is identical
/// for all deployments of the same contract (regardless of constructor args/immutables)
const KNOWN_METADATA_PREFIXES: &[&[u8]] = &[
    // a2 64 "ipfs" 0x58 0x22 (solc >= 0.6.0) - most common, check first
    &[0xa2, 0x64, 0x69, 0x70, 0x66, 0x73, 0x58, 0x22],
    // a2 65 "bzzr1" 0x58 0x20 (solc >= 0.5.11)
    &[0xa2, 0x65, 98, 122, 122, 114, 49, 0x58, 0x20],
    // a2 65 "bzzr0" 0x58 0x20 (solc >= 0.5.9)
    &[0xa2, 0x65, 98, 122, 122, 114, 48, 0x58, 0x20],
    // a1 65 "bzzr0" 0x58 0x20 (solc <= 0.5.8)
    &[0xa1, 0x65, 98, 122, 122, 114, 48, 0x58, 0x20],
];

/// Fixed size for metadata extraction - prefix (8 bytes) + IPFS/bzzr hash (34 bytes) = 42 bytes
/// This ensures consistent hashing regardless of constructor arguments or trailing data
const METADATA_FIXED_SIZE: usize = 42;

/// Maximum range from end of bytecode to search for metadata
/// Real CBOR metadata is typically in the last ~100-200 bytes, but we allow more for safety
/// This prevents false matches from immutable data or other code that happens to contain
/// bytes matching the metadata prefix pattern
const METADATA_SEARCH_RANGE: usize = 300;

/// EIP-1167 Minimal Proxy pattern detection
/// Format: 363d3d373d3d3d363d73 + <20-byte implementation address> + 5af43d82803e903d91602b57fd5bf3
/// Total length: 10 + 20 + 15 = 45 bytes
const EIP1167_PREFIX: &[u8] = &[0x36, 0x3d, 0x3d, 0x37, 0x3d, 0x3d, 0x3d, 0x36, 0x3d, 0x73];
const EIP1167_SUFFIX: &[u8] = &[0x5a, 0xf4, 0x3d, 0x82, 0x80, 0x3e, 0x90, 0x3d, 0x91, 0x60, 0x2b, 0x57, 0xfd, 0x5b, 0xf3];
const EIP1167_LENGTH: usize = 45;

/// Check if bytecode is an EIP-1167 minimal proxy and extract the implementation address
/// Returns Some(implementation_address) if it's a minimal proxy, None otherwise
fn extract_eip1167_implementation(bytecode: &[u8]) -> Option<Address> {
    // Check exact length
    if bytecode.len() != EIP1167_LENGTH {
        return None;
    }

    // Check prefix (first 10 bytes)
    if !bytecode.starts_with(EIP1167_PREFIX) {
        return None;
    }

    // Check suffix (last 15 bytes)
    if !bytecode.ends_with(EIP1167_SUFFIX) {
        return None;
    }

    // Extract implementation address (bytes 10-30)
    let impl_bytes: [u8; 20] = bytecode[10..30].try_into().ok()?;
    Some(Address::from(impl_bytes))
}

/// Extract a fixed-size portion of the metadata section from bytecode
/// This is the same for all deployments of a contract, regardless of constructor args or immutables
///
/// IMPORTANT: For init code, constructor args may be appended AFTER the metadata.
/// We extract only a FIXED portion of the metadata (prefix + IPFS hash = 42 bytes)
/// to ensure the hash matches regardless of what follows the metadata.
///
/// Returns a fixed-size metadata portion if found, otherwise falls back to bytecode length hash
fn extract_bytecode_metadata(bytecode: &[u8]) -> &[u8] {
    // Only search the last METADATA_SEARCH_RANGE bytes to avoid false matches
    // from immutable data or code that happens to contain metadata-like bytes
    let search_start = bytecode.len().saturating_sub(METADATA_SEARCH_RANGE);
    let search_slice = &bytecode[search_start..];

    for prefix in KNOWN_METADATA_PREFIXES {
        if let Some(relative_pos) = rfind_subsequence(search_slice, prefix) {
            // Convert relative position to absolute position in original bytecode
            let metadata_start = search_start + relative_pos;
            let available = bytecode.len() - metadata_start;
            let extract_len = METADATA_FIXED_SIZE.min(available);
            return &bytecode[metadata_start..metadata_start + extract_len];
        }
    }
    // No metadata found - fall back to full bytecode (will likely use length-based fallback)
    bytecode
}

/// Find last occurrence of a subsequence in a byte slice (search from end)
fn rfind_subsequence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    if needle.len() > haystack.len() {
        return None;
    }
    // Search backwards from end
    for i in (0..=(haystack.len() - needle.len())).rev() {
        if &haystack[i..i + needle.len()] == needle {
            return Some(i);
        }
    }
    None
}

/// Compute the metadata hash for a bytecode
/// This is used as a key to look up the compile-time codehash
pub fn compute_metadata_hash(bytecode: &[u8]) -> B256 {
    let metadata = extract_bytecode_metadata(bytecode);
    keccak256(metadata)
}

/// Build a map from metadata hash to compile-time codehash
/// This is built from all compiled contracts at startup
/// Include BOTH creation (init) bytecode AND deployed (runtime) bytecode
/// This ensures coverage is tracked correctly for constructor execution, not just runtime
///
/// NOTE: Multiple contracts may share the same metadata hash (e.g., if they inherit from
/// the same base contract). We store (bytecode_len, codehash) pairs and use bytecode length
/// as a tiebreaker at runtime.
pub fn build_codehash_map(contracts: &[crate::foundry::CompiledContract]) -> MetadataToCodehash {
    let mut map: MetadataToCodehash = FxHashMap::default();

    for contract in contracts {
        // Add deployed (runtime) bytecode
        if !contract.deployed_bytecode.is_empty() {
            let compile_time_codehash = keccak256(&contract.deployed_bytecode);
            let metadata_hash = compute_metadata_hash(&contract.deployed_bytecode);
            let bytecode_len = contract.deployed_bytecode.len();

            map.entry(metadata_hash)
                .or_insert_with(Vec::new)
                .push((bytecode_len, compile_time_codehash));

            tracing::debug!(
                "CodehashMap (deployed): {} -> metadata={:?} -> codehash={:?} (len={})",
                contract.name,
                metadata_hash,
                compile_time_codehash,
                bytecode_len
            );
        }

        // Also add creation (init) bytecode
        // This ensures constructor coverage is tracked with the correct codehash,
        // not grouped by bytecode length in the fallback path
        if !contract.bytecode.is_empty() {
            let creation_codehash = keccak256(&contract.bytecode);
            let creation_metadata_hash = compute_metadata_hash(&contract.bytecode);
            let bytecode_len = contract.bytecode.len();

            map.entry(creation_metadata_hash)
                .or_insert_with(Vec::new)
                .push((bytecode_len, creation_codehash));

            tracing::debug!(
                "CodehashMap (creation): {} -> metadata={:?} -> codehash={:?} (len={})",
                contract.name,
                creation_metadata_hash,
                creation_codehash,
                bytecode_len
            );
        }
    }

    let total_entries: usize = map.values().map(|v| v.len()).sum();
    tracing::info!("Built codehash map with {} metadata hashes, {} total entries", map.len(), total_entries);
    map
}

/// Look up codehash by metadata hash and bytecode length
/// Uses bytecode length as tiebreaker when multiple contracts share the same metadata hash
pub fn lookup_codehash(map: &MetadataToCodehash, metadata_hash: &B256, bytecode_len: usize) -> Option<B256> {
    map.get(metadata_hash).and_then(|entries| {
        // First try exact length match
        for &(len, codehash) in entries {
            if len == bytecode_len {
                return Some(codehash);
            }
        }
        // If no exact match, find closest length (for cases with constructor args)
        // Constructor args add bytes, so look for the closest shorter length
        let mut best_match: Option<(usize, B256)> = None;
        for &(len, codehash) in entries {
            if len <= bytecode_len {
                match best_match {
                    None => best_match = Some((len, codehash)),
                    Some((best_len, _)) if len > best_len => best_match = Some((len, codehash)),
                    _ => {}
                }
            }
        }
        best_match.map(|(_, codehash)| codehash)
    })
}

/// Fallback lookup by bytecode length when metadata lookup fails
/// This handles contracts with immutables where metadata might differ
/// Returns the codehash if exactly one contract matches the length, otherwise None
pub fn lookup_codehash_by_length(map: &MetadataToCodehash, bytecode_len: usize) -> Option<B256> {
    let mut matches: Vec<B256> = Vec::new();
    for entries in map.values() {
        for &(len, codehash) in entries {
            if len == bytecode_len {
                if !matches.contains(&codehash) {
                    matches.push(codehash);
                }
            }
        }
    }
    // Only return if exactly one unique contract matches
    // Multiple matches means ambiguity - fall back to length-based grouping
    if matches.len() == 1 {
        Some(matches[0])
    } else {
        None
    }
}

/// Compute a deterministic codehash for an EIP-1167 minimal proxy
/// Groups all proxies pointing to the same implementation address together
///
/// This is correct semantically because:
/// 1. The proxy's bytecode is identical except for the implementation address
/// 2. Coverage of the proxy setup code is the same for all proxies
/// 3. Actual execution happens via DELEGATECALL to the implementation (tracked separately)
pub fn compute_eip1167_codehash(impl_address: Address) -> B256 {
    // Create a deterministic hash that includes both:
    // 1. A marker to identify this as an EIP-1167 proxy
    // 2. The implementation address
    let mut data = Vec::with_capacity(32 + 20);
    // Use a fixed prefix to distinguish from regular codehashes
    data.extend_from_slice(b"EIP1167_PROXY_IMPL:");
    data.extend_from_slice(impl_address.as_slice());
    keccak256(&data)
}

/// Try to resolve a codehash for bytecode, with special handling for EIP-1167 minimal proxies
/// This is the main entry point for codehash resolution during coverage tracking
///
/// Resolution order:
/// 1. Check if it's an EIP-1167 minimal proxy -> use implementation-based codehash
/// 2. Try metadata hash lookup
/// 3. Try length-based fallback
/// 4. Return None (caller will use final fallback)
pub fn resolve_codehash(
    map: &MetadataToCodehash,
    bytecode: &[u8],
) -> Option<B256> {
    // Check for EIP-1167 minimal proxy FIRST
    // These are 45-byte contracts that delegate to an implementation
    if let Some(impl_address) = extract_eip1167_implementation(bytecode) {
        let codehash = compute_eip1167_codehash(impl_address);
        tracing::debug!(
            "EIP-1167 proxy detected: impl={:?} -> codehash={:?}",
            impl_address, codehash
        );
        return Some(codehash);
    }

    // Standard resolution: metadata hash lookup
    let metadata_hash = compute_metadata_hash(bytecode);
    if let Some(codehash) = lookup_codehash(map, &metadata_hash, bytecode.len()) {
        return Some(codehash);
    }

    // Fallback: length-based lookup
    lookup_codehash_by_length(map, bytecode.len())
}

/// Map from metadata hash to list of (bytecode_len, codehash) pairs
/// Multiple contracts may share the same metadata hash, so we store all of them
/// and use bytecode length as a tiebreaker at runtime
pub type MetadataToCodehash = FxHashMap<B256, Vec<(usize, B256)>>;

/// Minimal PC counter for deployment coverage tracking
///
/// This inspector ONLY tracks (codehash, pc, call_depth) tuples.
/// It doesn't handle cheatcodes - use with tuple inspector: (CheatcodeInspector, DeploymentPcCounter)
/// This ensures cheatcode handling is identical to standalone CheatcodeInspector.
#[derive(Debug)]
pub struct DeploymentPcCounter {
    /// Touched PCs: (codehash, pc, call_depth)
    pub touched: Vec<(B256, usize, usize)>,
    /// Call depth tracking
    pub call_depth: usize,
    /// Metadata hash -> compile-time codehash mapping
    metadata_to_codehash: std::sync::Arc<parking_lot::RwLock<MetadataToCodehash>>,
    /// Cache: bytecode pointer -> codehash (fast lookup within single tx)
    bytecode_ptr_cache: FxHashMap<(usize, usize), B256>,
    /// Stack of codehashes for nested CREATE contexts
    /// When CREATE is called, we compute and push the init code's codehash
    /// This ensures we track the correct codehash during constructor execution
    create_codehash_stack: Vec<B256>,
}

impl DeploymentPcCounter {
    pub fn new(metadata_to_codehash: std::sync::Arc<parking_lot::RwLock<MetadataToCodehash>>) -> Self {
        Self {
            touched: Vec::with_capacity(TOUCHED_INITIAL_CAPACITY),
            call_depth: 0,
            metadata_to_codehash,
            bytecode_ptr_cache: FxHashMap::default(),
            create_codehash_stack: Vec::new(),
        }
    }
}

impl Inspector<BaseEvmTypes> for DeploymentPcCounter {
    fn step(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>) {
        let pc = interp.pc();
        let depth = self.call_depth;

        // If we're in a CREATE context, use the pre-computed codehash from the stack
        // This is more reliable because we compute it from the exact init_code passed to CREATE
        // (before any potential issues with how REVM presents the bytecode in the interpreter)
        let codehash = if let Some(&create_codehash) = self.create_codehash_stack.last() {
            // We're inside a CREATE - use the codehash computed in create()
            create_codehash
        } else {
            // Not in a CREATE context - compute codehash from interpreter's bytecode
            let contract_addr = interp.message().destination;

            // Log first step at each depth to verify we're tracking correctly
            if pc == 0 {
                let bytecode = interp.original_bytecode_slice();
                tracing::debug!(
                    "DeploymentPcCounter::step first PC (non-CREATE): depth={}, addr={:?}, bytecode_len={}",
                    depth, contract_addr, bytecode.len()
                );
            }

            if contract_addr.is_zero() {
                return; // Skip if no valid address
            }

            let bytecode = interp.original_bytecode_slice();
            let bytecode_ptr = bytecode.as_ptr() as usize;
            let bytecode_len = bytecode.len();
            let ptr_key = (bytecode_ptr, bytecode_len);

            if let Some(&cached) = self.bytecode_ptr_cache.get(&ptr_key) {
                cached
            } else {
                // Use unified resolve_codehash which handles EIP-1167 proxies and standard contracts
                let codehash = {
                    let map = self.metadata_to_codehash.read();
                    resolve_codehash(&map, bytecode)
                }
                .unwrap_or_else(|| {
                    // Final fallback: use bytecode length as pseudo-hash
                    tracing::debug!(
                        "DeploymentPcCounter fallback: bytecode_len={}, addr={:?}",
                        bytecode.len(), contract_addr
                    );
                    let mut len_bytes = [0u8; 32];
                    len_bytes[24..32].copy_from_slice(&(bytecode.len() as u64).to_be_bytes());
                    B256::from(len_bytes)
                });
                self.bytecode_ptr_cache.insert(ptr_key, codehash);
                codehash
            }
        };

        self.touched.push((codehash, pc, depth));
    }

    fn call(&mut self, _interp: &mut Interpreter<'_, '_, BaseEvmTypes>, _message: &mut Message) -> Option<MessageResult> {
        self.call_depth += 1;
        None // Let CheatcodeInspector handle cheatcodes
    }

    fn call_end(&mut self, _interp: &mut Interpreter<'_, '_, BaseEvmTypes>, _message: &Message, _result: &mut MessageResult) {
        if self.call_depth > 0 {
            self.call_depth -= 1;
        }
    }

    fn create(&mut self, _interp: &mut Interpreter<'_, '_, BaseEvmTypes>, message: &mut Message) -> Option<MessageResult> {
        self.call_depth += 1;

        // Compute the codehash for this CREATE's init code
        // This is pushed onto a stack so we know which codehash to use during constructor execution
        let init_code = message.code.original_byte_slice();
        let init_code_len = init_code.len();
        let codehash = {
            let map = self.metadata_to_codehash.read();
            // Use unified resolve_codehash which handles EIP-1167 proxies and standard contracts
            resolve_codehash(&map, init_code)
        }
        .unwrap_or_else(|| {
            // Final fallback: use init code LENGTH as pseudo-codehash
            // This groups contracts by size, preventing explosion from different constructor args
            tracing::debug!(
                "DeploymentPcCounter::create fallback: init_code_len={}",
                init_code_len
            );
            let mut len_bytes = [0u8; 32];
            len_bytes[24..32].copy_from_slice(&(init_code_len as u64).to_be_bytes());
            B256::from(len_bytes)
        });

        tracing::debug!(
            "DeploymentPcCounter::create: depth={}, init_code_len={}, codehash={:?}",
            self.call_depth,
            init_code_len,
            codehash
        );

        self.create_codehash_stack.push(codehash);
        None
    }

    fn create_end(&mut self, _interp: &mut Interpreter<'_, '_, BaseEvmTypes>, _message: &Message, result: &mut MessageResult) {
        tracing::debug!(
            "DeploymentPcCounter::create_end: depth={}, result={:?}, address={:?}",
            self.call_depth,
            result.stop,
            result.created_address
        );

        // Pop the codehash for this CREATE context
        self.create_codehash_stack.pop();

        if self.call_depth > 0 {
            self.call_depth -= 1;
        }
    }
}

/// Coverage tracking mode
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageMode {
    /// Track every opcode as a point: `(codehash, pc, depth)`. Most granular,
    /// but pays a map lookup and a `Vec` push on every instruction.
    Full,
    /// Medusa-equivalent EDGE coverage. See [`edge`] for the encoding.
    ///
    /// Records only three events — frame entry, jump landing, frame exit — so
    /// almost every opcode exits the hook after two field writes. An edge also
    /// carries more information than a point: it distinguishes *which* branch
    /// reached a block, where a bare `JUMPDEST` hit does not.
    Edge,
}

impl CoverageMode {
    pub fn from_str(s: &str) -> Self {
        match s.to_lowercase().as_str() {
            "branch" | "branches" | "fast" | "edge" | "medusa" => CoverageMode::Edge,
            _ => CoverageMode::Full,
        }
    }
}

/// Edge-coverage markers, byte-identical to medusa's `fuzzing/coverage`.
///
/// A marker is a `u64` holding a source in the high 32 bits and a destination in
/// the low 32: `ROTL64(source, 32) ^ dest`. Medusa records three kinds
/// (`coverage_tracer.go` / `coverage_maps.go`):
///
/// - **frame entry** — `ENTER_MARKER_XOR -> first pc executed`
/// - **jump landing** — `pc of the JUMP/JUMPI -> pc landed on`
/// - **frame exit** — `pc of the exiting opcode -> REVERT_MARKER_XOR | RETURN_MARKER_XOR`
///
/// The XOR constants sit above 2^30 so they cannot collide with real program
/// counters.
pub mod edge {
    pub const REVERT_MARKER_XOR: u64 = 0x40000000;
    pub const RETURN_MARKER_XOR: u64 = 0x80000000;
    pub const ENTER_MARKER_XOR: u64 = 0xC0000000;

    /// `ROTL64(source, 32) ^ dest`, medusa's marker encoding.
    #[inline(always)]
    pub fn marker(source: u64, dest: u64) -> u64 {
        source.rotate_left(32) ^ dest
    }
}

/// Per-call-frame state for [`CoverageMode::Edge`], mirroring medusa's
/// `coverageTracerCallFrameState`. Indexed by call depth, as medusa indexes
/// `callFrameStates[callDepth]`.
#[derive(Debug, Clone, Copy, Default)]
pub struct EdgeFrame {
    /// False until the frame's first opcode, which emits the entry marker.
    pub initialized: bool,
    /// Whether the previous opcode in this frame was a JUMP or JUMPI.
    pub just_jumped: bool,
    /// PC of the previous opcode in this frame.
    pub last_pc: u64,
    /// Contract id of this frame (an index into `ContractTable::keys`), set
    /// with the entry marker. `None` exits are recorded under `B256::ZERO`.
    pub code: Option<u32>,
}

/// One coverage entry recorded during a transaction. `code` is a
/// [`ContractTable`] id; `key` is the pc in Full mode and the medusa
/// marker in Edge mode, where `depth` is always 0. 16 bytes; `code` comes
/// first in the sort order, so a sorted buffer groups each contract's entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Touch {
    pub code: u32,
    pub depth: u32,
    pub key: u64,
}

/// Initial capacity for touched Vec - avoids reallocation for most transactions
/// A typical transaction touches 1000-10000 opcodes, pre-allocate for common case
pub const TOUCHED_INITIAL_CAPACITY: usize = 4096;

/// Selector keccak256("Panic(uint256)")[..4] — Solidity 0.8+ Panic revert prefix.
const PANIC_SELECTOR: [u8; 4] = [0x4e, 0x48, 0x7b, 0x71];

/// Codes by dense id, with their coverage key as a column. Keyed by runtime
/// code hash, as Echidna, Foundry's edge coverage and driller key theirs;
/// codes that share a compile-time codehash share a coverage key.
#[derive(Debug, Clone, Default)]
pub struct ContractTable {
    ids: FxHashMap<B256, u32>,
    /// Coverage key (compile-time codehash) of each id.
    pub keys: Vec<B256>,
}

impl ContractTable {
    /// The id of the code hashed `code_hash`, adding a row the first time.
    fn id(
        &mut self,
        code_hash: B256,
        bytecode: &[u8],
        metadata_to_codehash: &parking_lot::RwLock<MetadataToCodehash>,
    ) -> u32 {
        if let Some(&id) = self.ids.get(&code_hash) {
            return id;
        }
        let key = resolve_codehash(&metadata_to_codehash.read(), bytecode).unwrap_or_else(|| {
            // Unknown code: group by length, so proxies and constructor
            // arguments don't each make a new contract.
            let mut len_bytes = [0u8; 32];
            len_bytes[24..32].copy_from_slice(&(bytecode.len() as u64).to_be_bytes());
            B256::from(len_bytes)
        });
        self.push(code_hash, key)
    }

    /// The row with coverage key `B256::ZERO`, for an Edge exit marker of a
    /// frame whose entry recorded no code.
    fn zero_id(&mut self) -> u32 {
        // No code hashes to zero, so this can't collide with a real row.
        match self.ids.get(&B256::ZERO) {
            Some(&id) => id,
            None => self.push(B256::ZERO, B256::ZERO),
        }
    }

    fn push(&mut self, code_hash: B256, key: B256) -> u32 {
        let id = self.keys.len() as u32;
        self.keys.push(key);
        self.ids.insert(code_hash, id);
        id
    }
}

/// A worker's dense view of the shared [`CoverageMap`]: only bits it has
/// seen the shared map hold, so a transaction whose entries are all here adds
/// nothing and skips the shared map and its lock. Indexed by [`ContractTable`]
/// id, so it is reset with the table, and when the shared map is replaced.
#[derive(Debug, Clone, Default)]
pub struct LocalCoverage {
    /// The shared map these bits came from. A `Weak` keeps its allocation
    /// from being reused by a new map while this view exists.
    map: std::sync::Weak<parking_lot::RwLock<CoverageMap>>,
    /// Full mode: `[contract id][pc]` -> (depth bits, result bits).
    full: Vec<Vec<(u64, u64)>>,
    /// Edge mode: markers seen, per contract id.
    edge: Vec<FxHashSet<u64>>,
}

impl LocalCoverage {
    /// Points the view at `map`, clearing it if that's a different map.
    pub fn bind(&mut self, map: &std::sync::Arc<parking_lot::RwLock<CoverageMap>>) {
        if !std::ptr::eq(self.map.as_ptr(), std::sync::Arc::as_ptr(map)) {
            *self = Self { map: std::sync::Arc::downgrade(map), ..Self::default() };
        }
    }

    /// Whether the shared map is known to hold `t`'s depth bit, and
    /// `result_bit` if given.
    #[inline]
    pub fn covers(&self, t: &Touch, edge: bool, depth_bit: u64, result_bit: Option<u64>) -> bool {
        if edge {
            return self.edge.get(t.code as usize).is_some_and(|set| set.contains(&t.key));
        }
        let Some(&(depths, results)) =
            self.full.get(t.code as usize).and_then(|pcs| pcs.get(t.key as usize))
        else {
            return false;
        };
        depths & depth_bit != 0 && result_bit.is_none_or(|bit| results & bit != 0)
    }

    /// Records that the shared map holds `t`'s bits.
    pub fn record(&mut self, t: &Touch, edge: bool, depth_bit: u64, result_bit: Option<u64>) {
        let code = t.code as usize;
        if edge {
            if self.edge.len() <= code {
                self.edge.resize_with(code + 1, FxHashSet::default);
            }
            self.edge[code].insert(t.key);
            return;
        }
        if self.full.len() <= code {
            self.full.resize_with(code + 1, Vec::new);
        }
        let pcs = &mut self.full[code];
        let pc = t.key as usize;
        if pcs.len() <= pc {
            pcs.resize(pc + 1, (0, 0));
        }
        pcs[pc].0 |= depth_bit;
        if let Some(bit) = result_bit {
            pcs[pc].1 |= bit;
        }
    }
}

/// Combined inspector for coverage tracking AND cheatcode handling
#[derive(Debug, Clone)]
pub struct CombinedInspector {
    /// Coverage entries of the current transaction, in execution order.
    pub touched: Vec<Touch>,
    /// Contract table: each code this worker has run gets a dense id, its
    /// row here, the first time a frame (or a CREATE) meets it. Kept across
    /// transactions; `Touch::code` is an id into it.
    pub contracts: ContractTable,
    /// Coverage this worker knows the shared map holds, by contract id.
    pub local: LocalCoverage,
    /// Current call depth (number of nested CALL frames)
    /// Incremented in call(), decremented in call_end()
    /// this tracks `length vm.frames`
    pub call_depth: u64,
    /// Set to true if any sub-call (any depth) reverted with `Panic(0x01)` —
    /// the encoding solc uses for `assert(false)` in 0.8+. Detection is a
    /// 4-byte selector + single-byte panic-code compare in `call_end`.
    pub nested_panic_1: bool,
    /// Set to true if any sub-call halted with `InvalidFEOpcode` — the older
    /// encoding for `assert` (0xfe). Detection is one match arm in `call_end`.
    pub nested_invalid_fe: bool,
    /// Map from metadata hash to compile-time codehash (shared, built at startup)
    pub metadata_to_codehash: std::sync::Arc<parking_lot::RwLock<MetadataToCodehash>>,
    /// Cheatcode state
    pub cheatcode: CheatcodeInspector,
    /// Addresses created during the current transaction (internal CREATE/CREATE2)
    pub created_addresses: Vec<Address>,
    /// Coverage mode: Full (every opcode) or Branch (only JUMPI/JUMPDEST)
    pub coverage_mode: CoverageMode,

    /// Per-frame state for [`CoverageMode::Edge`], indexed by call depth.
    /// Grown on demand; never shrunk, so a deep sequence pays the allocation once.
    pub edge_frames: Vec<EdgeFrame>,
    /// Coverage key of the running frame at each call depth, resolved once in
    /// `initialize_interp` so `step` doesn't look it up per opcode. `None` for
    /// a frame that records nothing.
    frame_codes: Vec<Option<u32>>,
    /// Full mode: index into `seen` of the running frame at each call depth.
    frame_seen: Vec<u32>,
    /// Full mode: per (code id, depth), a bitset of the pcs already pushed to
    /// `touched` this transaction, so a loop records each pc once.
    seen: Vec<Vec<u64>>,
    /// How many of `seen` this transaction uses; the rest are zeroed spares.
    seen_used: usize,
    seen_ids: FxHashMap<(u32, u32), u32>,
    /// Full mode: the transaction's last stepped `(code id, pc)`, which gets
    /// the result bit. `touched` holds each pc once, so its last entry isn't it.
    pub last_touch: Option<(u32, u64)>,
    /// Stack of codehashes for nested CREATE contexts
    /// When CREATE is called, we compute and push the init code's codehash
    /// This ensures we track the correct codehash during constructor execution
    pub create_codehash_stack: Vec<u32>,
}

impl Default for CombinedInspector {
    fn default() -> Self {
        Self::new()
    }
}

impl CombinedInspector {
    pub fn new() -> Self {
        Self {
            touched: Vec::with_capacity(TOUCHED_INITIAL_CAPACITY),
            contracts: ContractTable::default(),
            local: LocalCoverage::default(),
            call_depth: 0, // Start at 0, incremented on first call
            nested_panic_1: false,
            nested_invalid_fe: false,
            metadata_to_codehash: std::sync::Arc::new(parking_lot::RwLock::new(FxHashMap::default())),
            cheatcode: CheatcodeInspector::new(),
            created_addresses: Vec::new(),
            coverage_mode: CoverageMode::Full,
            edge_frames: Vec::new(),
            frame_codes: Vec::new(),
            frame_seen: Vec::new(),
            seen: Vec::new(),
            seen_used: 0,
            seen_ids: FxHashMap::default(),
            last_touch: None,
            create_codehash_stack: Vec::new(),
        }
    }

    /// Create with a shared metadata-to-codehash map
    pub fn with_codehash_map(
        metadata_to_codehash: std::sync::Arc<parking_lot::RwLock<MetadataToCodehash>>,
    ) -> Self {
        Self {
            touched: Vec::with_capacity(TOUCHED_INITIAL_CAPACITY),
            contracts: ContractTable::default(),
            local: LocalCoverage::default(),
            call_depth: 0,
            nested_panic_1: false,
            nested_invalid_fe: false,
            metadata_to_codehash,
            cheatcode: CheatcodeInspector::new(),
            created_addresses: Vec::new(),
            coverage_mode: CoverageMode::Full,
            edge_frames: Vec::new(),
            frame_codes: Vec::new(),
            frame_seen: Vec::new(),
            seen: Vec::new(),
            seen_used: 0,
            seen_ids: FxHashMap::default(),
            last_touch: None,
            create_codehash_stack: Vec::new(),
        }
    }

    /// Readies a reused inspector for the next transaction: clears per-tx
    /// state and keeps buffer capacity and the contract table, which is reset
    /// only if `metadata_to_codehash` is a different map.
    pub fn begin_tx(
        &mut self,
        metadata_to_codehash: &std::sync::Arc<parking_lot::RwLock<MetadataToCodehash>>,
        mode: CoverageMode,
    ) {
        self.reset_for_new_tx();
        self.cheatcode = CheatcodeInspector::new();
        self.coverage_mode = mode;
        if !std::sync::Arc::ptr_eq(&self.metadata_to_codehash, metadata_to_codehash) {
            self.metadata_to_codehash = metadata_to_codehash.clone();
            self.contracts = ContractTable::default();
            self.local = LocalCoverage::default();
        }
    }

    /// Set coverage mode (Full or Edge)
    pub fn set_coverage_mode(&mut self, mode: CoverageMode) {
        self.coverage_mode = mode;
    }

    /// Get the cheatcode state
    pub fn cheatcode_state(&self) -> &CheatcodeState {
        &self.cheatcode.state
    }

    /// Get mutable cheatcode state
    pub fn cheatcode_state_mut(&mut self) -> &mut CheatcodeState {
        &mut self.cheatcode.state
    }

    /// Set context for vm.generateCalls() cheatcode
    /// The cheatcode uses gen_abi_call_m directly - identical to main fuzzer.
    /// `return_masks` lets the caller restrict which subset of generated
    /// calls is returned to the harness; pass `Vec::new()` for capture mode.
    pub fn set_generate_calls_context(
        &mut self,
        fuzzable_functions: Vec<(alloy_primitives::FixedBytes<4>, String, Vec<alloy_dyn_abi::DynSolType>)>,
        gen_dict: std::sync::Arc<abi::types::GenDict>,
        rng_seed: u64,
        return_masks: Vec<Option<Vec<bool>>>,
    ) {
        use crate::cheatcodes::GenerateCallsContext;
        self.cheatcode.generate_calls_ctx = Some(GenerateCallsContext {
            fuzzable_functions,
            gen_dict,
            rng_seed,
            call_count: 0,
            call_index: 0,
            return_masks,
            captured_records: Vec::new(),
        });
    }

    /// Clear the generate_calls context
    pub fn clear_generate_calls(&mut self) {
        self.cheatcode.generate_calls_ctx = None;
    }

    /// Clear touched coverage data while retaining allocated capacity
    /// Call this at the start of each transaction for efficient reuse
    #[inline]
    pub fn clear_touched(&mut self) {
        self.touched.clear();
    }

    /// Reset inspector for a new transaction (clears all per-tx state)
    /// More efficient than creating a new inspector
    #[inline]
    pub fn reset_for_new_tx(&mut self) {
        self.touched.clear();
        // Keep the bitsets' allocations for the next transaction.
        for bits in &mut self.seen[..self.seen_used] {
            bits.fill(0);
        }
        self.seen_used = 0;
        self.seen_ids.clear();
        self.edge_frames.clear();
        self.last_touch = None;
        self.created_addresses.clear();
        self.call_depth = 0;
        self.create_codehash_stack.clear();
        self.nested_panic_1 = false;
        self.nested_invalid_fe = false;
    }
}

impl CombinedInspector {
    /// The contract id of the running frame's code. `None` for a frame with
    /// no address, which records nothing.
    fn frame_code(&mut self, interp: &Interpreter<'_, '_, BaseEvmTypes>) -> Option<u32> {
        // Inside a CREATE, every frame is credited to the init code.
        if let Some(&create_code) = self.create_codehash_stack.last() {
            return Some(create_code);
        }
        if interp.message().destination.is_zero() {
            return None;
        }
        // evm2 seeds the code's hash from the account it was loaded from.
        let code_hash = interp.original_bytecode_hash();
        Some(self.contracts.id(code_hash, interp.original_bytecode_slice(), &self.metadata_to_codehash))
    }

    /// The running frame's code id, as resolved in `initialize_interp`.
    #[inline]
    fn current_code(&self) -> Option<u32> {
        self.frame_codes.get(self.call_depth as usize).copied().flatten()
    }

    /// Records an edge marker for the running frame. Edge mode records the
    /// MARKER in the slot that holds a pc in Full mode. Depth is not part of
    /// medusa's model — an edge already encodes where control came from — so
    /// it is pinned to 0.
    fn push_edge(&mut self, marker: u64) {
        if let Some(code) = self.current_code() {
            self.edge_frames[self.call_depth as usize].code = Some(code);
            self.touched.push(Touch { code, key: marker, depth: 0 });
        }
    }

    fn edge_frame(&mut self) -> &mut EdgeFrame {
        let depth = self.call_depth as usize;
        if self.edge_frames.len() <= depth {
            self.edge_frames.resize(depth + 1, EdgeFrame::default());
        }
        &mut self.edge_frames[depth]
    }
}

/// The opcodes Edge mode steps: the jumps, whose landing is the edge, and the
/// opcodes that end a frame, whose pc goes into the exit marker.
fn edge_opcodes() -> OpcodeSet {
    let mut set = OpcodeSet::EMPTY;
    for op in [OP_JUMP, OP_JUMPI, OP_STOP, OP_RETURN, OP_REVERT, OP_INVALID, OP_SELFDESTRUCT] {
        set.insert(op);
    }
    set
}

impl Inspector<BaseEvmTypes> for CombinedInspector {
    fn inspector_config(&self) -> InspectorConfig {
        match self.coverage_mode {
            CoverageMode::Full => InspectorConfig::new(),
            CoverageMode::Edge => {
                let mut steps = edge_opcodes();
                if self.cheatcode.state.has_opcode_cheatcodes {
                    steps = steps.union(env_opcodes());
                }
                InspectorConfig::new().with_steps(steps)
            }
        }
    }

    fn initialize_interp(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>) {
        let depth = self.call_depth as usize;
        if self.frame_codes.len() <= depth {
            self.frame_codes.resize(depth + 1, None);
        }
        let code = self.frame_code(interp);
        self.frame_codes[depth] = code;

        // FULL MODE: pick this frame's pc bitset, sized to cover its code.
        if let (CoverageMode::Full, Some(code)) = (self.coverage_mode, code) {
            let next = self.seen_used as u32;
            let set = *self.seen_ids.entry((code, depth as u32)).or_insert(next);
            if set == next {
                if self.seen.len() == self.seen_used {
                    self.seen.push(Vec::new());
                }
                self.seen_used += 1;
            }
            // An executed pc is at most the code length (the implicit STOP).
            let words = (interp.original_bytecode_slice().len() >> 6) + 1;
            let bits = &mut self.seen[set as usize];
            if bits.len() < words {
                bits.resize(words, 0);
            }
            if self.frame_seen.len() <= depth {
                self.frame_seen.resize(depth + 1, 0);
            }
            self.frame_seen[depth] = set;
        }

        // EDGE MODE: medusa's `OnOpcode` for a frame's first opcode:
        //   frame.lastPC = pc;  frame.justJumped = op == JUMP || op == JUMPI
        //   marker = ENTER_MARKER_XOR -> pc ; frame.initialized = true
        // Edge mode doesn't step every opcode, so the entry is recorded here.
        // A frame without code runs no opcode and records nothing.
        if self.coverage_mode != CoverageMode::Edge || interp.original_bytecode_slice().is_empty() {
            return;
        }
        let pc = interp.pc();
        let opcode = interp.opcode();
        let frame = self.edge_frame();
        frame.initialized = true;
        frame.last_pc = pc as u64;
        frame.just_jumped = opcode == OP_JUMP || opcode == OP_JUMPI;
        self.push_edge(edge::marker(edge::ENTER_MARKER_XOR, pc as u64));
    }

    fn step(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>) {
        // Delegate to cheatcode inspector for opcode tracking (warp/roll)
        if self.cheatcode.state.has_opcode_cheatcodes {
            self.cheatcode.step(interp);
        }

        let pc = interp.pc();

        // EDGE MODE: medusa's `OnOpcode`. Only the stepped opcodes reach here;
        // the edge out of a jump is recorded in `step_end`, where the landing
        // pc is known, so a step only moves the frame's last pc.
        if self.coverage_mode == CoverageMode::Edge {
            let opcode = interp.opcode();
            let frame = self.edge_frame();
            frame.last_pc = pc as u64;
            frame.just_jumped = opcode == OP_JUMP || opcode == OP_JUMPI;
            return;
        }

        // NOT stack_len (EVM operand stack 0-1024) which was causing 44% coverage gap
        let depth = self.call_depth;
        if let Some(code) = self.current_code() {
            // Push each (code, depth, pc) once per transaction.
            let set = self.frame_seen[depth as usize] as usize;
            let word = &mut self.seen[set][pc >> 6];
            let bit = 1u64 << (pc & 63);
            if *word & bit == 0 {
                *word |= bit;
                self.touched.push(Touch { code, key: pc as u64, depth: depth as u32 });
            }
            self.last_touch = Some((code, pc as u64));
        }
    }

    fn step_end(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>) {
        // Delegate to cheatcode inspector for warp/roll handling
        if self.cheatcode.state.has_opcode_cheatcodes {
            self.cheatcode.step_end(interp);
        }

        // EDGE MODE: a jump that ran moved the pc to where it landed (taken or
        // fall-through): record `lastPC -> pc`, which medusa records when the
        // landing opcode steps. A jump that failed left the pc on itself and
        // ends the frame, keeping it as the frame's last pc.
        if self.coverage_mode == CoverageMode::Edge {
            let pc = interp.pc() as u64;
            let frame = self.edge_frame();
            if frame.just_jumped && pc != frame.last_pc {
                let marker = edge::marker(frame.last_pc, pc);
                frame.last_pc = pc;
                frame.just_jumped = false;
                self.push_edge(marker);
            }
        }
    }

    fn call(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>, message: &mut Message) -> Option<MessageResult> {
        // Increment call depth for coverage tracking (length vm.frames)
        self.call_depth += 1;

        tracing::debug!(
            "Inspector call() to {:?}, caller: {:?}, depth: {}",
            message.destination,
            message.caller,
            self.call_depth
        );

        // CheatcodeInspector answers HEVM calls (it never lets one through) and
        // applies pranks to the rest. `call_end` runs for a call answered here
        // too, and decrements the depth then.
        self.cheatcode.call(interp, message)
    }

    fn call_end(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>, message: &Message, result: &mut MessageResult) {
        // Resolve a pending pranked value transfer (no-op unless one is pending).
        self.cheatcode.finish_prank_value_transfer(interp, message, result);

        // Edge mode: medusa's `OnExit` records how the frame left —
        // `lastPC -> REVERT_MARKER_XOR` or `lastPC -> RETURN_MARKER_XOR`. Skipped
        // for a frame that never executed an opcode, where `lastPC`/codehash are
        // unset (medusa guards on `initialized` for the same reason).
        if self.coverage_mode == CoverageMode::Edge {
            let depth = self.call_depth as usize;
            if let Some(frame) = self.edge_frames.get(depth).copied() {
                // An out-of-gas frame stops wherever the gas happened to run out,
                // so `last_pc` is arbitrary and every such exit would mint a marker
                // that has never been seen — an unbounded novelty source, the same
                // one already excluded from the result dimension.
                let out_of_gas = matches!(
                    result.stop,
                    InstrStop::OutOfGas
                        | InstrStop::MemoryOOG
                        | InstrStop::MemoryLimitOOG
                        | InstrStop::PrecompileOOG
                        | InstrStop::InvalidOperandOOG
                );
                if frame.initialized && !out_of_gas {
                    let xor = if result.stop.is_revert() {
                        edge::REVERT_MARKER_XOR
                    } else {
                        edge::RETURN_MARKER_XOR
                    };
                    let marker = edge::marker(frame.last_pc, xor);
                    let code = match frame.code {
                        Some(code) => code,
                        None => self.contracts.zero_id(),
                    };
                    self.touched.push(Touch { code, key: marker, depth: 0 });
                }
                // The slot is reused by the next frame at this depth.
                self.edge_frames[depth] = EdgeFrame::default();
            }
        }

        // Cheap any-depth assertion-failure detection. Both flags are sticky
        // for the tx — once set they stay set. Cost: at most a 4-byte selector
        // + 1-byte panic-code compare per CALL frame.
        match result.stop {
            // assert(false) on solc 0.8+ → Revert with Panic(uint256) selector + code 1.
            InstrStop::Revert if !self.nested_panic_1 => {
                let out = &result.output;
                if out.len() >= 4 + 32
                    && out[..4] == PANIC_SELECTOR
                    && out[4 + 31] == 1
                {
                    self.nested_panic_1 = true;
                }
            }
            // Pre-0.8 `assert(false)` compiles to INVALID (0xFE).
            InstrStop::InvalidFEOpcode | InstrStop::OpcodeNotFound => {
                self.nested_invalid_fe = true;
            }
            _ => {}
        }

        // Decrement call depth when call returns
        if self.call_depth > 0 {
            self.call_depth -= 1;
        }
    }

    fn create(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>, message: &mut Message) -> Option<MessageResult> {
        // Increment depth for consistency, though CREATE implies a new context
        self.call_depth += 1;

        // Frames inside this CREATE are credited to its init code.
        let init_code = &message.code;
        let code = self.contracts.id(
            init_code.hash_slow(),
            init_code.original_byte_slice(),
            &self.metadata_to_codehash,
        );
        self.create_codehash_stack.push(code);

        // Delegate to cheatcode inspector for prank handling on CREATE
        self.cheatcode.create(interp, message)
    }

    fn create_end(&mut self, _interp: &mut Interpreter<'_, '_, BaseEvmTypes>, _message: &Message, result: &mut MessageResult) {
        tracing::debug!(
            "CombinedInspector::create_end: depth={}, result={:?}, address={:?}",
            self.call_depth,
            result.stop,
            result.created_address
        );

        // Pop the codehash for this CREATE context
        self.create_codehash_stack.pop();

        if self.call_depth > 0 {
            self.call_depth -= 1;
        }

        // Capture successfully created addresses
        if let InstrStop::Return = result.stop {
            if let Some(addr) = result.created_address {
                tracing::debug!("CombinedInspector captured created address: {:?}", addr);
                self.created_addresses.push(addr);
            }
        }
    }
}

/// Coverage map type: Codehash -> PC -> (StackBits, ResultBits)
/// Using codehash (keccak256 of bytecode) instead of address ensures
/// the same contract deployed to different addresses is tracked once
pub type CoverageMap = FxHashMap<B256, FxHashMap<usize, (u64, u64)>>;

/// Calculate coverage statistics
/// Returns (points, numCodehashes)
pub fn coverage_stats(
    init_coverage: &CoverageMap,
    runtime_coverage: &CoverageMap,
) -> (usize, usize) {
    // Combine both coverage maps
    let mut all_points = 0usize;
    let mut codehashes = FxHashSet::default();

    for (codehash, pcs) in init_coverage.iter().chain(runtime_coverage.iter()) {
        codehashes.insert(*codehash);
        all_points += pcs.len();
    }

    (all_points, codehashes.len())
}

/// Calculate coverage points (total unique PC locations hit)
pub fn coverage_points(coverage: &CoverageMap) -> usize {
    coverage.values().map(|pcs| pcs.len()).sum()
}

/// Get number of unique contracts covered
pub fn num_codehashes(coverage: &CoverageMap) -> usize {
    coverage.len()
}

/// Combined inspector for tracing with cheatcode support
/// This wraps CheatcodeInspector + TracingInspector and ensures both get called properly.
/// Unlike the tuple impl which uses or_else for call(), this ALWAYS calls both inspectors.
pub struct TracingWithCheatcodes {
    pub cheatcode: CheatcodeInspector,
    pub tracing: evm2_inspectors::tracing::TracingInspector,
    /// Storage reads captured during execution: (address, slot) -> value
    pub storage_reads: FxHashMap<(Address, U256), U256>,
    /// Pending SLOAD: slot being loaded (set in step, value captured in step_end)
    pending_sload: Option<(Address, U256)>,
    /// PCs hit during execution: (codehash, pc) for solver closest approach tracking
    pub pcs_hit: Vec<(B256, usize)>,
    /// Current contract codehash being executed
    current_codehash: Option<B256>,
}

impl TracingWithCheatcodes {
    pub fn new(config: evm2_inspectors::tracing::TracingInspectorConfig) -> Self {
        Self {
            cheatcode: CheatcodeInspector::new(),
            tracing: evm2_inspectors::tracing::TracingInspector::new(config),
            storage_reads: FxHashMap::default(),
            pending_sload: None,
            pcs_hit: Vec::new(),
            current_codehash: None,
        }
    }

    pub fn into_traces(self) -> evm2_inspectors::tracing::CallTraceArena {
        self.tracing.into_traces()
    }

    /// Get captured storage reads from this transaction
    pub fn get_storage_reads(&self) -> &FxHashMap<(Address, U256), U256> {
        &self.storage_reads
    }

    /// Take storage reads (consumes the map)
    pub fn take_storage_reads(&mut self) -> FxHashMap<(Address, U256), U256> {
        std::mem::take(&mut self.storage_reads)
    }

    /// Get PCs hit during execution (for solver closest approach tracking)
    pub fn get_pcs_hit(&self) -> &[(B256, usize)] {
        &self.pcs_hit
    }

    /// Take PCs hit (consumes the vec)
    pub fn take_pcs_hit(&mut self) -> Vec<(B256, usize)> {
        std::mem::take(&mut self.pcs_hit)
    }
}

impl Inspector<BaseEvmTypes> for TracingWithCheatcodes {
    fn inspector_config(&self) -> InspectorConfig {
        // Every step: PCs and SLOADs are recorded here, whatever the tracer records.
        InspectorConfig::new()
    }

    fn initialize_interp(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>) {
        self.cheatcode.initialize_interp(interp);
        self.tracing.initialize_interp(interp);
    }

    fn step(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>) {
        self.cheatcode.step(interp);
        self.tracing.step(interp);

        // PC tracking: capture current PC for solver closest approach analysis
        let pc = interp.pc();

        // Compute codehash from bytecode if we haven't already
        if self.current_codehash.is_none() && !interp.original_bytecode_slice().is_empty() {
            self.current_codehash = Some(interp.original_bytecode_hash());
        }

        // Track PC with current codehash (if we know it)
        if let Some(codehash) = self.current_codehash {
            self.pcs_hit.push((codehash, pc));
        }

        // SLOAD tracking: capture storage slot being loaded for solver state resolution
        const OP_SLOAD: u8 = 0x54;
        if interp.opcode() == OP_SLOAD {
            if let Some(&slot) = interp.stack().as_slice().last() {
                let contract_addr = interp.message().destination;
                // Record pending SLOAD - we'll capture the value in step_end
                self.pending_sload = Some((contract_addr, slot));
                tracing::trace!(
                    "TracingWithCheatcodes SLOAD: addr={:?}, slot={:?}",
                    contract_addr, slot
                );
            }
        }
    }

    fn step_end(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>) {
        self.cheatcode.step_end(interp);
        self.tracing.step_end(interp);

        // Capture SLOAD result: after SLOAD executes, the value is on top of stack
        if let Some((addr, slot)) = self.pending_sload.take() {
            if let Some(&value) = interp.stack().as_slice().last() {
                self.storage_reads.insert((addr, slot), value);
                tracing::trace!(
                    "TracingWithCheatcodes SLOAD result: addr={:?}, slot={:?}, value={:?}",
                    addr, slot, value
                );
            }
        }
    }

    fn log(&mut self, log: &alloy_primitives::Log, host: &mut evm2::Evm<'_, BaseEvmTypes>) {
        self.cheatcode.log(log, host);
        Inspector::<BaseEvmTypes>::log(&mut self.tracing, log, host);
    }

    fn call(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>, message: &mut Message) -> Option<MessageResult> {
        // ALWAYS call tracing first to start the trace, before the cheatcode
        // inspector rewrites the caller for pranks or answers HEVM calls.
        let _ = self.tracing.call(interp, message);
        self.cheatcode.call(interp, message)
    }

    fn call_end(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>, message: &Message, result: &mut MessageResult) {
        self.cheatcode.call_end(interp, message, result);
        self.tracing.call_end(interp, message, result);

        // Clear current codehash when exiting a call
        // Note: this is simplified - nested calls would need a stack
        self.current_codehash = None;
    }

    fn create(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>, message: &mut Message) -> Option<MessageResult> {
        // ALWAYS call tracing first
        let _ = self.tracing.create(interp, message);
        self.cheatcode.create(interp, message)
    }

    fn create_end(&mut self, interp: &mut Interpreter<'_, '_, BaseEvmTypes>, message: &Message, result: &mut MessageResult) {
        self.cheatcode.create_end(interp, message, result);
        self.tracing.create_end(interp, message, result);
    }

    fn selfdestruct(
        &mut self,
        contract: &Address,
        target: &Address,
        value: &U256,
        host: &mut evm2::Evm<'_, BaseEvmTypes>,
    ) {
        Inspector::<BaseEvmTypes>::selfdestruct(&mut self.tracing, contract, target, value, host);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_rfind_subsequence() {
        // Basic case
        let haystack = b"hello world hello";
        let needle = b"hello";
        assert_eq!(rfind_subsequence(haystack, needle), Some(12)); // Last occurrence

        // Not found
        assert_eq!(rfind_subsequence(haystack, b"xyz"), None);

        // Needle longer than haystack
        assert_eq!(rfind_subsequence(b"hi", b"hello"), None);

        // Single byte
        assert_eq!(rfind_subsequence(b"abcabc", b"c"), Some(5));
    }

    #[test]
    fn test_extract_bytecode_metadata_ipfs() {
        // Simulated bytecode with IPFS metadata at end
        // Real metadata starts with: a2 64 69 70 66 73 58 22
        let mut bytecode = vec![0x60, 0x80, 0x60, 0x40]; // Some opcodes
        bytecode.extend_from_slice(&[0xa2, 0x64, 0x69, 0x70, 0x66, 0x73, 0x58, 0x22]); // IPFS prefix
        bytecode.extend_from_slice(&[0x00; 34]); // IPFS hash (34 bytes)
        bytecode.extend_from_slice(&[0x00, 0x33]); // Length suffix

        let metadata = extract_bytecode_metadata(&bytecode);
        // Should return from the a2 64 prefix onwards
        assert!(metadata.starts_with(&[0xa2, 0x64, 0x69, 0x70, 0x66, 0x73]));
    }

    #[test]
    fn test_extract_bytecode_metadata_no_metadata() {
        // Bytecode without any recognized metadata
        let bytecode = vec![0x60, 0x80, 0x60, 0x40, 0x52];

        let metadata = extract_bytecode_metadata(&bytecode);
        // Should return full bytecode as fallback
        assert_eq!(metadata, &bytecode[..]);
    }

    #[test]
    fn test_compute_metadata_hash_deterministic() {
        let bytecode = vec![
            0x60, 0x80, 0x60, 0x40, 0x52, 0xa2, 0x64, 0x69, 0x70, 0x66, 0x73, 0x58, 0x22,
        ];

        let hash1 = compute_metadata_hash(&bytecode);
        let hash2 = compute_metadata_hash(&bytecode);

        assert_eq!(hash1, hash2, "Hash should be deterministic");
    }

    #[test]
    fn test_coverage_stats_empty() {
        let init: CoverageMap = Default::default();
        let runtime: CoverageMap = Default::default();

        let (points, codehashes) = coverage_stats(&init, &runtime);
        assert_eq!(points, 0);
        assert_eq!(codehashes, 0);
    }

    #[test]
    fn test_coverage_stats_combined() {
        let mut init: CoverageMap = Default::default();
        let mut runtime: CoverageMap = Default::default();

        let codehash1 = B256::repeat_byte(0x01);
        let codehash2 = B256::repeat_byte(0x02);

        // Init coverage: codehash1 with 3 PCs
        let mut pcs1 = FxHashMap::default();
        pcs1.insert(10, (1u64, 1u64));
        pcs1.insert(20, (1u64, 1u64));
        pcs1.insert(30, (1u64, 1u64));
        init.insert(codehash1, pcs1);

        // Runtime coverage: codehash2 with 2 PCs
        let mut pcs2 = FxHashMap::default();
        pcs2.insert(100, (1u64, 1u64));
        pcs2.insert(200, (1u64, 1u64));
        runtime.insert(codehash2, pcs2);

        let (points, codehashes) = coverage_stats(&init, &runtime);
        assert_eq!(points, 5); // 3 + 2
        assert_eq!(codehashes, 2);
    }

    #[test]
    fn test_coverage_points() {
        let mut coverage: CoverageMap = Default::default();

        let codehash = B256::repeat_byte(0x01);
        let mut pcs = FxHashMap::default();
        pcs.insert(10, (1u64, 1u64));
        pcs.insert(20, (1u64, 1u64));
        coverage.insert(codehash, pcs);

        assert_eq!(coverage_points(&coverage), 2);
    }

    #[test]
    fn test_num_codehashes() {
        let mut coverage: CoverageMap = Default::default();

        coverage.insert(B256::repeat_byte(0x01), FxHashMap::default());
        coverage.insert(B256::repeat_byte(0x02), FxHashMap::default());
        coverage.insert(B256::repeat_byte(0x03), FxHashMap::default());

        assert_eq!(num_codehashes(&coverage), 3);
    }

    #[test]
    fn test_coverage_mode_from_str() {
        assert_eq!(CoverageMode::from_str("branch"), CoverageMode::Edge);
        assert_eq!(CoverageMode::from_str("branches"), CoverageMode::Edge);
        assert_eq!(CoverageMode::from_str("fast"), CoverageMode::Edge);
        assert_eq!(CoverageMode::from_str("BRANCH"), CoverageMode::Edge);
        assert_eq!(CoverageMode::from_str("full"), CoverageMode::Full);
        assert_eq!(CoverageMode::from_str("anything_else"), CoverageMode::Full);
    }

    #[test]
    fn test_combined_inspector_reset() {
        let mut inspector = CombinedInspector::new();

        // Add some data
        inspector.touched.push(Touch { code: 0, key: 100, depth: 1 });
        inspector.call_depth = 5;
        inspector.created_addresses.push(Address::ZERO);

        // Reset
        inspector.reset_for_new_tx();

        assert!(inspector.touched.is_empty());
        assert_eq!(inspector.call_depth, 0);
        assert!(inspector.created_addresses.is_empty());
    }

    #[test]
    fn test_combined_inspector_clear_touched_preserves_capacity() {
        let mut inspector = CombinedInspector::new();

        // Add data to grow the vec
        for i in 0..1000 {
            inspector.touched.push(Touch { code: 0, key: i, depth: 1 });
        }

        let capacity_before = inspector.touched.capacity();
        inspector.clear_touched();

        // Length should be 0, but capacity preserved
        assert!(inspector.touched.is_empty());
        assert_eq!(inspector.touched.capacity(), capacity_before);
    }
}
