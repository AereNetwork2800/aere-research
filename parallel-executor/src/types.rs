//! Core value types shared across the executor.
//!
//! State model (intentionally EVM-shaped but minimal):
//!   - `Key::Balance(account)`      -> the native-token balance of an account
//!   - `Key::Storage(contract, slot)` -> a single key/value contract storage slot
//!
//! Values are `u128`. This is enough to model realistic EVM-style workloads:
//! plain transfers (two balance touches), value-dependent sweeps, shared
//! counters (the canonical serializability stress test), and constant-product
//! AMM swaps (two-slot conflicting DeFi writes).

use std::collections::HashMap;

/// A single addressable state location.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug)]
pub enum Key {
    /// Native-token balance of `account`.
    Balance(u64),
    /// Contract storage: `(contract_id, slot)`.
    Storage(u64, u64),
}

/// Stored value type. Absent key == 0.
pub type Value = u128;

/// A transaction version: `(txn_index, incarnation)`.
///
/// `txn_index` is the position of the transaction in the block's preferred
/// serialization order (0..n). `incarnation` counts how many times this
/// transaction has been (re-)executed; it starts at 0 and is bumped on abort.
pub type TxnIndex = usize;
pub type Incarnation = usize;
pub type Version = (TxnIndex, Incarnation);

/// The kinds of transaction the toy VM understands. Each one has genuine EVM
/// characteristics: conditional control flow that depends on reads, and writes
/// whose *values* depend on reads (so a stale read produces a wrong result and
/// MUST be caught by validation + re-execution).
#[derive(Clone, Debug)]
pub enum TxKind {
    /// Move `amount` from `from` to `to` if `from` can afford it.
    /// Control flow depends on reading `from`'s balance.
    Transfer { from: u64, to: u64, amount: Value },
    /// Move the ENTIRE balance of `from` into `to`. The written values depend
    /// directly on the read balance, so a stale read is silently wrong unless
    /// caught (a strong serializability probe).
    Sweep { from: u64, to: u64 },
    /// `storage[contract][slot] += 1`. When many txns hit the same slot this is
    /// the classic all-conflict counter: sequential result is start + count, and
    /// the parallel executor MUST reproduce exactly that despite reordering.
    Increment { contract: u64, slot: u64 },
    /// Constant-product-style swap against a two-slot pool. Reads and writes two
    /// slots; models a hot DeFi pool that conflicts across concurrent swaps.
    AmmSwap { contract: u64, x_slot: u64, y_slot: u64, dx: Value },
}

#[derive(Clone, Debug)]
pub struct Txn {
    pub kind: TxKind,
    /// Simulated EVM execution cost in "compute units". Real EVM transactions
    /// spend microseconds in the interpreter (opcode dispatch, keccak, ecrecover,
    /// SLOAD/SSTORE bookkeeping). A pure state-transition toy tx costs only
    /// nanoseconds, so a parallel executor over it measures nothing but its own
    /// scheduling overhead. `gas` makes each tx pay a realistic, deterministic
    /// amount of CPU (identical in the sequential and parallel paths), so the
    /// benchmark measures the executor doing real work. It does NOT affect the
    /// resulting state, so correctness is independent of `gas`.
    pub gas: u32,
}

/// A plain materialized state snapshot: `Key -> Value` (absent == 0).
pub type StateMap = HashMap<Key, Value>;
