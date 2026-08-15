//! The transaction execution semantics.
//!
//! CRITICAL DESIGN POINT: there is exactly ONE implementation of what a
//! transaction *does*, `execute_txn`. It runs against an abstract `VmView`.
//!
//!   - The SEQUENTIAL oracle drives it with a view backed directly by the live
//!     state map.
//!   - The PARALLEL Block-STM executor drives it with a view backed by the
//!     multi-version memory (which records the read set and can signal that the
//!     execution must abort because it read an ESTIMATE placeholder).
//!
//! Because both paths share this exact function, the parallel result can only
//! ever differ from the sequential result if the *concurrency control* is
//! wrong. That is precisely the property the correctness harness proves.

use crate::types::{Key, TxKind, Txn, Value};

/// Simulate the CPU cost of executing an EVM transaction: `gas` rounds of real
/// keccak256 seeded by `seed`. This is deterministic and input-dependent so the
/// optimizer cannot elide it, and it is pure (does not touch shared state), so
/// it models interpreter/hashing cost without adding artificial conflicts. Both
/// the sequential oracle and the parallel executor run this identically.
#[inline(never)]
fn evm_work(gas: u32, seed: u128) -> u128 {
    let mut acc = seed ^ 0x9E3779B97F4A7C15_9E3779B97F4A7C15u128;
    let mut buf = [0u8; 16];
    for _ in 0..gas {
        buf.copy_from_slice(&acc.to_le_bytes());
        let h = crate::keccak::keccak256(&buf);
        acc = u128::from_le_bytes(h[0..16].try_into().unwrap());
    }
    acc
}

fn work_seed(kind: &TxKind) -> u128 {
    match kind {
        TxKind::Transfer { from, to, amount } => {
            (*from as u128) << 96 ^ (*to as u128) << 32 ^ *amount
        }
        TxKind::Sweep { from, to } => (*from as u128) << 64 ^ (*to as u128),
        TxKind::Increment { contract, slot } => (*contract as u128) << 64 ^ (*slot as u128),
        TxKind::AmmSwap { contract, dx, .. } => (*contract as u128) << 96 ^ *dx,
    }
}

/// Abstract view over state that a transaction reads/writes.
pub trait VmView {
    /// Read the current value of `key`.
    ///
    /// Returns `None` to mean "this execution must abort right now" (the
    /// parallel view returns `None` when it reads an ESTIMATE written by a
    /// not-yet-final lower transaction). The sequential view never returns
    /// `None`. Callers propagate `None` with `?`.
    fn read(&mut self, key: Key) -> Option<Value>;

    /// Buffer a write to `key`. Writes are visible to later reads *within the
    /// same transaction* (read-your-writes).
    fn write(&mut self, key: Key, value: Value);
}

/// Execute one transaction against `view`.
///
/// Returns `Some(())` on a completed execution and `None` if the execution was
/// aborted mid-way because a read hit an ESTIMATE (parallel path only). All
/// arithmetic is saturating so that both paths behave identically and never
/// panic on overflow.
pub fn execute_txn<V: VmView>(txn: &Txn, view: &mut V) -> Option<()> {
    match &txn.kind {
        TxKind::Transfer { from, to, amount } => {
            let from_bal = view.read(Key::Balance(*from))?;
            if from_bal >= *amount {
                view.write(Key::Balance(*from), from_bal - *amount);
                let to_bal = view.read(Key::Balance(*to))?;
                view.write(Key::Balance(*to), to_bal.saturating_add(*amount));
            }
            // insufficient funds -> no-op (still a valid, committed no-op)
        }
        TxKind::Sweep { from, to } => {
            let from_bal = view.read(Key::Balance(*from))?;
            if from_bal > 0 {
                view.write(Key::Balance(*from), 0);
                let to_bal = view.read(Key::Balance(*to))?;
                view.write(Key::Balance(*to), to_bal.saturating_add(from_bal));
            }
        }
        TxKind::Increment { contract, slot } => {
            let cur = view.read(Key::Storage(*contract, *slot))?;
            view.write(Key::Storage(*contract, *slot), cur.saturating_add(1));
        }
        TxKind::AmmSwap {
            contract,
            x_slot,
            y_slot,
            dx,
        } => {
            let x = view.read(Key::Storage(*contract, *x_slot))?;
            let y = view.read(Key::Storage(*contract, *y_slot))?;
            let new_x = x.saturating_add(*dx);
            if new_x > 0 {
                // constant-product: dy = y * dx / (x + dx)
                let dy = (y.saturating_mul(*dx)) / new_x;
                view.write(Key::Storage(*contract, *x_slot), new_x);
                let dy = if dy > y { y } else { dy };
                view.write(Key::Storage(*contract, *y_slot), y - dy);
            }
        }
    }
    // Pay the simulated EVM execution cost. Pure CPU; does not affect state.
    if txn.gas > 0 {
        std::hint::black_box(evm_work(txn.gas, work_seed(&txn.kind)));
    }
    Some(())
}
