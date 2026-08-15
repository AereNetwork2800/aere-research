//! PERFECT predicted soft-dependencies (theoretical upper bound of a predictive
//! scheduler).
//!
//! MOTIVATION
//! ----------
//! Block-STM discovers conflicts *dynamically*: a transaction executes
//! optimistically, and only when validation catches a stale read does it abort
//! and re-execute. Aborts are wasted work. A "predictive scheduler" tries to
//! avoid that waste by predicting conflicts up front and pre-ordering / parking
//! conflicting transactions so their first execution already sees the right
//! values.
//!
//! The open question is how much headroom such a predictor could ever buy. To
//! answer it we cheat in the predictor's favor: we compute the EXACT read/write
//! sets from the real serial execution of the batch, so the prediction is
//! PERFECT. Any real predictor (static analysis, access-list hints, a learned
//! model) is strictly worse than this oracle, so the abort-rate reduction and
//! wall-time delta measured here are an UPPER BOUND on what prediction can do.
//!
//! ADVISORY-ONLY (correctness invariant)
//! -------------------------------------
//! The predicted predecessors are used ONLY to decide *when* to (re-)attempt a
//! transaction's first execution -- i.e. to pre-park it behind conflicting
//! lower-index transactions. They never gate the committed result: the ordinary
//! Block-STM read-set validation still runs and is the sole authority on
//! correctness. If a prediction is wrong (or, in a real deployment, merely
//! approximate) the worst that can happen is a transaction executes too early
//! and aborts exactly as it would have without any prediction. Predictions can
//! therefore NEVER produce an incorrect state root; at worst they fail to help.
//!
//! WHY THE HIGHEST PRIOR WRITER PER READ KEY IS SUFFICIENT
//! ------------------------------------------------------
//! A Block-STM validation abort is caused by a READ whose provenance changed:
//! the transaction read some key `k` and the value it observed was later
//! superseded by a lower-index write. In the true serial order the value of `k`
//! that transaction `i` must observe is written by the HIGHEST-index transaction
//! `j < i` that writes `k`. If every such `j` (over all keys `i` reads) has
//! already reached `Executed` before `i` first runs, then `i`'s reads all resolve
//! to their final serial values and `i` cannot be validation-aborted. So the
//! minimal perfect predecessor set for `i` is exactly
//!   { last_writer(k) : k in reads(i) }.
//! Parking `i` behind the maximum still-pending member of that set, re-checking
//! each time it is resumed, guarantees all of them are `Executed` before `i`
//! runs. This is what [`compute_predicted_preds`] returns.

use std::collections::{HashMap, HashSet};

use crate::types::{Key, StateMap, Txn, Value};
use crate::vm::{execute_txn, VmView};

/// A `VmView` that executes against a live state map (exactly like the
/// sequential oracle) while additionally recording the set of keys read and the
/// set of keys written. Because it writes through to `state`, later transactions
/// observe committed values, so the recorded sets are the true serial-order
/// read/write sets.
struct RecordingView<'a> {
    state: &'a mut StateMap,
    reads: HashSet<Key>,
    writes: HashSet<Key>,
}

impl<'a> VmView for RecordingView<'a> {
    fn read(&mut self, key: Key) -> Option<Value> {
        self.reads.insert(key);
        Some(*self.state.get(&key).unwrap_or(&0))
    }
    fn write(&mut self, key: Key, value: Value) {
        self.writes.insert(key);
        self.state.insert(key, value);
    }
}

/// Compute, for every transaction, its PERFECT soft-dependency predecessors: the
/// ascending, de-duplicated list of lower-index transactions that wrote a key
/// this transaction reads (keeping, per read key, the highest such writer).
///
/// This is a single extra sequential pass over the batch (same cost class as the
/// sequential oracle plus O(reads) bookkeeping). It is only ever used to drive
/// advisory pre-parking; see the module docs for the correctness argument.
pub fn compute_predicted_preds(base: &StateMap, txns: &[Txn]) -> Vec<Vec<usize>> {
    let mut state = base.clone();
    // key -> highest txn index seen so far that wrote it
    let mut last_writer: HashMap<Key, usize> = HashMap::new();
    let mut preds: Vec<Vec<usize>> = Vec::with_capacity(txns.len());

    for (i, txn) in txns.iter().enumerate() {
        let mut view = RecordingView {
            state: &mut state,
            reads: HashSet::new(),
            writes: HashSet::new(),
        };
        // Sequential execution never aborts (the recording view never returns
        // None), so this always completes.
        let _ = execute_txn(txn, &mut view);

        // Dependency = highest prior writer of each key we READ. `last_writer`
        // only holds entries for j < i because we update it *after* this txn, so
        // a transaction never lists itself (read-your-own-write is not a
        // cross-transaction dependency).
        let mut dep_set: HashSet<usize> = HashSet::new();
        for k in &view.reads {
            if let Some(&j) = last_writer.get(k) {
                dep_set.insert(j);
            }
        }
        let mut deps: Vec<usize> = dep_set.into_iter().collect();
        deps.sort_unstable();
        preds.push(deps);

        // Record this transaction as the newest writer of each key it wrote.
        for k in &view.writes {
            last_writer.insert(*k, i);
        }
    }

    preds
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Key, StateMap, TxKind, Txn};

    #[test]
    fn shared_counter_forms_a_chain() {
        // N txns incrementing the same slot: perfect prediction should make each
        // txn depend on exactly the immediately preceding one (a linear chain).
        let mut base = StateMap::new();
        base.insert(Key::Storage(0, 0), 0);
        let n = 8usize;
        let txns: Vec<Txn> = (0..n)
            .map(|_| Txn {
                kind: TxKind::Increment { contract: 0, slot: 0 },
                gas: 0,
            })
            .collect();
        let preds = compute_predicted_preds(&base, &txns);
        assert_eq!(preds[0], Vec::<usize>::new());
        for i in 1..n {
            assert_eq!(preds[i], vec![i - 1], "txn {i} should depend on {}", i - 1);
        }
    }

    #[test]
    fn disjoint_slots_have_no_dependencies() {
        // Increments of DISTINCT slots never conflict, so no predecessors.
        let mut base = StateMap::new();
        for s in 0..6u64 {
            base.insert(Key::Storage(0, s), 0);
        }
        let txns: Vec<Txn> = (0..6u64)
            .map(|s| Txn {
                kind: TxKind::Increment { contract: 0, slot: s },
                gas: 0,
            })
            .collect();
        let preds = compute_predicted_preds(&base, &txns);
        for (i, p) in preds.iter().enumerate() {
            assert!(p.is_empty(), "txn {i} should have no predecessors, got {p:?}");
        }
    }
}
