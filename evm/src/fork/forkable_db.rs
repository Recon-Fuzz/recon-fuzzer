//! ForkableDb - recon's state: a frozen, shared base plus a per-sequence overlay.
//!
//! The base holds the state reached after setup (and, in fork mode, the RPC
//! backend). It sits behind an `Arc`, so cloning an `EvmState` to start a
//! sequence copies only the overlay, which holds what the sequence changed and
//! what it read from the base.

use alloy_primitives::{keccak256, Address, B256, U256};
use evm2::{
    bytecode::Bytecode,
    evm::{AccountStorageCache, Cache, DatabaseRef},
    AccountInfo,
};
use std::path::Path;
use std::sync::Arc;

use super::error::ForkError;
use super::fork_db::{ForkDb, ForkOptions};

/// Default cache directory for fork data
pub fn default_cache_dir() -> std::path::PathBuf {
    dirs::cache_dir()
        .unwrap_or_else(|| std::path::PathBuf::from("."))
        .join("recon")
        .join("fork_cache")
}

/// Read-only state shared by every clone: frozen local state over an optional fork.
#[derive(Debug, Default)]
pub struct BaseState {
    local: Cache,
    fork: Option<ForkDb>,
}

/// The database evm2 reads through when a transaction misses the overlay.
#[derive(Clone, Debug)]
pub struct BaseView(pub Arc<BaseState>);

impl DatabaseRef for BaseView {
    type Error = ForkError;

    fn get_account(&self, address: &Address) -> Result<Option<AccountInfo>, ForkError> {
        self.0.account(address)
    }

    fn get_code_by_hash(&self, code_hash: &B256) -> Result<Bytecode, ForkError> {
        Ok(self.0.local.contracts.get(code_hash).cloned().unwrap_or_default())
    }

    fn get_storage(&self, address: &Address, key: &U256) -> Result<U256, ForkError> {
        self.0.storage(address, key)
    }

    fn get_block_hash(&self, number: &U256) -> Result<B256, ForkError> {
        if let Some(hash) = self.0.local.block_hashes.get(number) {
            return Ok(*hash);
        }
        match &self.0.fork {
            Some(fork) => fork.block_hash(number.saturating_to()),
            // revm's and evm2's EmptyDB hash.
            None => Ok(keccak256(number.to_string().as_bytes())),
        }
    }
}

impl BaseState {
    fn account(&self, address: &Address) -> Result<Option<AccountInfo>, ForkError> {
        if let Some(entry) = self.local.accounts.get(address) {
            return Ok(entry.clone());
        }
        match &self.fork {
            Some(fork) => fork.fetch_account(*address).map(Some),
            None => Ok(None),
        }
    }

    fn storage(&self, address: &Address, key: &U256) -> Result<U256, ForkError> {
        if let Some(storage) = self.local.storage.get(address) {
            if let Some(value) = storage.slots.get(key) {
                return Ok(*value);
            }
            if storage.wiped {
                return Ok(U256::ZERO);
            }
        }
        if self.local.accounts.get(address).is_some_and(Option::is_none) {
            return Ok(U256::ZERO);
        }
        match &self.fork {
            Some(fork) => fork.fetch_storage(*address, *key),
            None => Ok(U256::ZERO),
        }
    }

    fn code(&self, code_hash: &B256) -> Option<Bytecode> {
        self.local.contracts.get(code_hash).cloned()
    }
}

/// recon's state: a shared base plus this clone's overlay.
#[derive(Clone, Debug)]
pub struct ForkableDb {
    base: Arc<BaseState>,
    /// Changes and base reads since the base was frozen. evm2's accepted overlay
    /// while a transaction runs.
    pub overlay: Cache,
}

impl ForkableDb {
    /// Create new empty database (no forking)
    pub fn new_empty() -> Self {
        Self { base: Arc::default(), overlay: Cache::default() }
    }

    /// Create new forked database with all optimizations
    ///
    /// This is the single, unified entry point for fork mode:
    /// 1. Automatic disk cache loading/saving (persists RPC responses)
    /// 2. Optional storage dump mode (requires debug API, fetches full contract storage at once)
    /// 3. Shared caches across clones (cheap Clone for multi-threaded fuzzing)
    /// 4. Rate limiting with exponential backoff
    pub fn new_fork(
        rpc_url: &str,
        block: Option<u64>,
        options: ForkOptions,
    ) -> Result<Self, ForkError> {
        let cache_path = options.cache_dir.clone().unwrap_or_else(default_cache_dir);

        let fork_db = ForkDb::new(rpc_url, block, options)?;
        let chain_id = fork_db.chain_id();
        let block_num = fork_db.block_number().unwrap_or(0);

        // Try to load existing cache from the chain-scoped default location.
        // (Callers can also load from an explicit corpus dir via
        // `load_cache_from_dir` after construction.)
        let chain_cache_dir = cache_path.join(format!("chain_{}", chain_id));
        if let Some(cache) = ForkDb::load_cache(&chain_cache_dir, block_num) {
            tracing::info!(
                "Loaded fork cache: {} contracts, {} slots",
                cache.contracts.len(),
                cache.slots.len()
            );
            fork_db.load_cache_data(&cache);
        } else {
            tracing::info!("No existing cache, starting fresh");
        }

        Ok(Self {
            base: Arc::new(BaseState { local: Cache::default(), fork: Some(fork_db) }),
            overlay: Cache::default(),
        })
    }

    /// The shared base, as evm2 reads it.
    pub fn base_view(&self) -> BaseView {
        BaseView(Arc::clone(&self.base))
    }

    /// Identity of the base, to tell whether an `Evm` already reads from it.
    pub fn base_id(&self) -> usize {
        Arc::as_ptr(&self.base) as usize
    }

    /// Moves the overlay into a new base, so clones made afterwards start with
    /// an empty overlay. Call once setup is done.
    pub fn freeze(&mut self) {
        let mut local = self.base.local.clone();
        local.merge(std::mem::take(&mut self.overlay));
        self.base = Arc::new(BaseState { local, fork: self.base.fork.clone() });
    }

    fn fork(&self) -> Option<&ForkDb> {
        self.base.fork.as_ref()
    }

    /// Check if database is in fork mode
    pub fn is_fork(&self) -> bool {
        self.fork().is_some()
    }

    /// Get chain ID (only available in fork mode)
    pub fn chain_id(&self) -> Option<u64> {
        self.fork().map(ForkDb::chain_id)
    }

    /// Get RPC call count (only available in fork mode)
    pub fn rpc_call_count(&self) -> usize {
        self.fork().map_or(0, ForkDb::rpc_call_count)
    }

    /// Save RPC cache to disk (fork mode only)
    pub fn save_rpc_cache(&self, cache_dir: &Path, block: u64) -> Result<(), ForkError> {
        match self.fork() {
            Some(fork) => fork.save_cache(cache_dir, block),
            None => Ok(()),
        }
    }

    /// Save cache to the default chain-scoped location.
    /// File: `{default_cache_dir}/chain_{chain_id}/rpc-cache-{block}.json`
    pub fn save_to_default_cache(&self) -> Result<(), ForkError> {
        match self.fork() {
            Some(fork) => {
                let block = fork.block_number().unwrap_or(0);
                let cache_dir = default_cache_dir().join(format!("chain_{}", fork.chain_id()));
                fork.save_cache(&cache_dir, block)
            }
            None => Ok(()),
        }
    }

    /// Snapshot external contracts (`(address, bytecode)`) that the fork has
    /// observed during this run. Empty-code accounts (EOAs) are skipped.
    /// Returns an empty vec for non-fork databases.
    pub fn cached_contracts_with_code(&self) -> Vec<(Address, alloy_primitives::Bytes)> {
        self.fork().map(ForkDb::cached_contracts_with_code).unwrap_or_default()
    }

    /// Load any pre-existing `rpc-cache-<block>.json` from a user-supplied
    /// directory (e.g. the project's corpus dir) into this fork's caches.
    /// No-op for non-fork databases or when the file isn't present.
    pub fn load_cache_from_dir(&self, dir: &Path) -> Result<bool, ForkError> {
        let Some(fork) = self.fork() else { return Ok(false) };
        let Some(block) = fork.block_number() else { return Ok(false) };
        if let Some(cache) = ForkDb::load_cache(dir, block) {
            tracing::info!(
                "Loaded fork cache from {:?}: {} contracts, {} slots",
                dir,
                cache.contracts.len(),
                cache.slots.len()
            );
            fork.load_cache_data(&cache);
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Get the block number being forked (for cache identification)
    pub fn fork_block_number(&self) -> Option<u64> {
        self.fork().and_then(ForkDb::block_number)
    }

    /// Get the block timestamp of the forked block
    pub fn fork_block_timestamp(&self) -> Option<u64> {
        self.fork().map(ForkDb::block_timestamp)
    }

    /// Sets an account's info, keeping its code in the contract cache the way
    /// evm2's `CacheDB::insert_account_info` does.
    pub fn insert_account_info(&mut self, address: Address, mut info: AccountInfo) {
        if info.code_hash.is_zero() {
            info.code_hash = alloy_primitives::KECCAK256_EMPTY;
        }
        if let Some(code) = info.code.take() {
            if !code.is_empty() {
                if info.is_empty_code_hash() {
                    info.code_hash = code.hash_slow();
                }
                self.overlay.contracts.entry(info.code_hash).or_insert(code);
            }
        }
        self.overlay.accounts.insert(address, Some(info));
    }

    /// Account info with its code attached; `None` if the account does not exist.
    pub fn account(&self, address: Address) -> Option<AccountInfo> {
        let mut info = match self.overlay.accounts.get(&address) {
            Some(entry) => entry.clone()?,
            None => self.base.account(&address).ok().flatten()?,
        };
        if info.code.is_none() && !info.is_empty_code_hash() && !info.code_hash.is_zero() {
            info.code = self.code_by_hash(&info.code_hash);
        }
        Some(info)
    }

    fn code_by_hash(&self, code_hash: &B256) -> Option<Bytecode> {
        self.overlay.contracts.get(code_hash).cloned().or_else(|| self.base.code(code_hash))
    }

    /// Get storage slot value
    pub fn get_storage(&self, address: Address, slot: U256) -> Option<U256> {
        if let Some(storage) = self.overlay.storage.get(&address) {
            if let Some(value) = storage.slots.get(&slot) {
                return Some(*value);
            }
            if storage.wiped {
                return Some(U256::ZERO);
            }
        }
        if self.overlay.accounts.get(&address).is_some_and(Option::is_none) {
            return Some(U256::ZERO);
        }
        self.base.storage(&address, &slot).ok()
    }

    /// Sets a storage slot without touching the account's info.
    pub fn insert_storage(&mut self, address: Address, slot: U256, value: U256) {
        self.overlay
            .storage
            .entry(address)
            .or_insert_with(AccountStorageCache::default)
            .slots
            .insert(slot, value);
    }

    /// Get code for an address
    pub fn get_code(&self, address: Address) -> Option<alloy_primitives::Bytes> {
        let code = self.account(address)?.code?;
        (!code.is_empty()).then(|| code.original_bytes())
    }
}
