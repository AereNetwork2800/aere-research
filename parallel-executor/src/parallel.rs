//! The parallel Block-STM executor driver.
//!
//! Spawns `num_threads` workers. Each worker loops: ask the scheduler for a
//! task, run it (execute or validate), feed the result back to the scheduler,
//! repeat, until the scheduler says Done. Shared state lives in the MVMemory and
//! the per-txn read-set / written-key-set tables.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};
use std::thread;

use crate::mvmemory::{MvMemory, ReadDescriptor, ReadResult};
use crate::scheduler::{Scheduler, Task};
use crate::types::{Key, StateMap, TxnIndex, Txn, Value};
use crate::vm::{execute_txn, VmView};

/// Aggregate stats returned alongside the final state.
#[derive(Clone, Debug, Default)]
pub struct ExecStats {
    pub num_txns: usize,
    pub num_threads: usize,
    /// Total incarnations executed (executions >= num_txns; excess = re-executions).
    pub total_executions: usize,
    /// Total validation tasks run.
    pub total_validations: usize,
    /// Total aborts (validation failures that triggered re-execution).
    pub total_aborts: usize,
    /// Number of times a transaction's first/retry execution attempt was
    /// pre-parked behind a predicted conflicting predecessor. 0 when prediction
    /// is disabled. This is advisory bookkeeping only.
    pub total_predicted_parks: usize,
}

/// A capturing view over MVMemory for one transaction execution.
struct MvView<'a> {
    txn_idx: TxnIndex,
    mv: &'a MvMemory,
    /// immutable base state; a read that resolves to `Base` returns from here
    base: &'a StateMap,
    /// buffered writes for read-your-writes and later commit
    writes: HashMap<Key, Value>,
    /// recorded read set: (key, what-we-observed)
    reads: Vec<(Key, ReadDescriptor)>,
    /// set when a read hit an ESTIMATE; execution aborts and we park on this txn
    blocked_on: Option<TxnIndex>,
}

impl<'a> VmView for MvView<'a> {
    fn read(&mut self, key: Key) -> Option<Value> {
        // read-your-writes first (not recorded as a dependency read)
        if let Some(v) = self.writes.get(&key) {
            return Some(*v);
        }
        match self.mv.read(&key, self.txn_idx) {
            ReadResult::Ok(ReadDescriptor::Base, _) => {
                // no lower txn wrote this key: value comes from immutable base state
                self.reads.push((key, ReadDescriptor::Base));
                Some(*self.base.get(&key).unwrap_or(&0))
            }
            ReadResult::Ok(desc, v) => {
                self.reads.push((key, desc));
                Some(v)
            }
            ReadResult::Blocked(blocking) => {
                self.blocked_on = Some(blocking);
                None
            }
        }
    }
    fn write(&mut self, key: Key, value: Value) {
        self.writes.insert(key, value);
    }
}

struct Shared {
    scheduler: Scheduler,
    mv: MvMemory,
    txns: Vec<Txn>,
    base: StateMap,
    /// last recorded read set per txn (for validation)
    last_reads: Vec<Mutex<Vec<(Key, ReadDescriptor)>>>,
    /// keys written by the last incarnation per txn (for stale-entry cleanup)
    last_write_keys: Vec<Mutex<HashSet<Key>>>,
    /// PERFECT predicted soft-dependencies, `Some` only when prediction is on.
    /// `predicted_preds[i]` = ascending lower-index transactions that conflict
    /// with `i` (highest prior writer per key `i` reads). Advisory only; never
    /// gates correctness. See `predict.rs`.
    predicted_preds: Option<Vec<Vec<TxnIndex>>>,
    // counters
    executions: std::sync::atomic::AtomicUsize,
    validations: std::sync::atomic::AtomicUsize,
    aborts: std::sync::atomic::AtomicUsize,
    predicted_parks: std::sync::atomic::AtomicUsize,
}

/// Execute one incarnation of `idx`. Returns Some(follow-up task) or None
/// (worker should ask the scheduler for the next task). Loops internally to
/// re-run immediately when a dependency was already resolved.
fn try_execute(shared: &Shared, mut idx: TxnIndex, mut inc: usize) -> Task {
    loop {
        // ADVISORY predictive pre-parking (perfect-prediction upper bound).
        // Before running the VM, if we have predicted conflicting predecessors
        // for `idx`, park behind the HIGHEST one that has not yet reached
        // `Executed`. Re-checked on every (re)attempt, so by the time `idx`
        // actually executes all of its conflicting predecessors are committed and
        // its optimistic reads see final values -> the abort is avoided instead of
        // paid-for-then-undone. This only changes *when* `idx` runs; the ordinary
        // read-set validation below is unchanged and remains the sole authority on
        // the committed state, so a wrong/approximate prediction can never corrupt
        // the result -- at worst it fails to prevent an abort.
        if let Some(preds) = &shared.predicted_preds {
            let mut blocker = None;
            for &j in preds[idx].iter().rev() {
                if !shared.scheduler.is_executed(j) {
                    blocker = Some(j);
                    break;
                }
            }
            if let Some(b) = blocker {
                if shared.scheduler.add_dependency(idx, b) {
                    shared
                        .predicted_parks
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    return Task::NoTask; // parked; task dropped, worker asks for next
                }
                // `b` reached Executed between our check and the park attempt;
                // re-scan for the next still-pending predecessor (or none).
                continue;
            }
        }

        let mut view = MvView {
            txn_idx: idx,
            mv: &shared.mv,
            base: &shared.base,
            writes: HashMap::new(),
            reads: Vec::new(),
            blocked_on: None,
        };
        shared
            .executions
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let completed = execute_txn(&shared.txns[idx], &mut view);

        if completed.is_none() {
            // hit an ESTIMATE -> either park, or (if already resolved) retry
            let blocking = view.blocked_on.expect("blocked without a blocker");
            if shared.scheduler.add_dependency(idx, blocking) {
                return Task::NoTask; // parked; task dropped
            } else {
                continue; // dependency resolved meanwhile; re-execute same version
            }
        }

        // Completed. Commit read set + apply write set to MVMemory.
        let prev_keys: HashSet<Key> = {
            let g = shared.last_write_keys[idx].lock().unwrap();
            g.clone()
        };
        let new_keys: HashSet<Key> = view.writes.keys().cloned().collect();

        let wrote_new_path =
            shared
                .mv
                .apply_write_set(idx, inc, &view.writes, &prev_keys);

        *shared.last_reads[idx].lock().unwrap() = view.reads;
        *shared.last_write_keys[idx].lock().unwrap() = new_keys;

        let t = shared
            .scheduler
            .finish_execution(idx, inc, wrote_new_path);
        // finish_execution may hand us a Validation task for the same idx; if it
        // hands an Execution task that never happens (finish_execution only
        // returns Validation/NoTask), so just return it.
        let _ = (&mut idx, &mut inc);
        return t;
    }
}

/// Validate `idx`'s recorded read set against current MVMemory. Returns a
/// follow-up task (a re-execution) or NoTask.
fn try_validate(shared: &Shared, idx: TxnIndex, inc: usize) -> Task {
    shared
        .validations
        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let reads = { shared.last_reads[idx].lock().unwrap().clone() };
    let mut valid = true;
    for (key, observed) in &reads {
        let now = shared.mv.read(key, idx);
        let matches = match (observed, now) {
            (ReadDescriptor::Base, ReadResult::Ok(ReadDescriptor::Base, _)) => true,
            (
                ReadDescriptor::Version(j, k),
                ReadResult::Ok(ReadDescriptor::Version(j2, k2), _),
            ) => *j == j2 && *k == k2,
            // Estimate now, or provenance changed -> invalid
            _ => false,
        };
        if !matches {
            valid = false;
            break;
        }
    }

    let aborted = !valid && shared.scheduler.try_validation_abort(idx, inc);
    if aborted {
        shared
            .aborts
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        // mark this txn's writes as ESTIMATE so concurrent readers block on it
        let keys = { shared.last_write_keys[idx].lock().unwrap().clone() };
        shared.mv.mark_estimates(idx, &keys);
    }
    shared.scheduler.finish_validation(idx, aborted)
}

fn worker(shared: &Shared) {
    let mut task = shared.scheduler.next_task();
    loop {
        task = match task {
            Task::Done => break,
            Task::NoTask => shared.scheduler.next_task(),
            Task::Execution(idx, inc) => try_execute(shared, idx, inc),
            Task::Validation(idx, inc) => try_validate(shared, idx, inc),
        };
    }
}

/// Execute `txns` starting from `base` using Block-STM on `num_threads` threads.
/// Returns the final committed state plus execution statistics.
///
/// This is the original, unchanged public entry point: it runs pure Block-STM
/// with NO prediction (the `WITHOUT` arm of the A/B experiment).
pub fn execute_block_parallel(
    base: &StateMap,
    txns: &[Txn],
    num_threads: usize,
) -> (StateMap, ExecStats) {
    let (s, st, _e, _c) = execute_block_parallel_inner(base, txns, num_threads, None);
    (s, st)
}

/// Same as [`execute_block_parallel`] but ALSO returns a phase-timing split for
/// honest end-to-end pipeline measurement:
///   - `exec`   = wall time of the PARALLEL Block-STM phase (workers running:
///                execution + validation + re-execution). This is the
///                parallelizable part; it is what scales with `num_threads`.
///   - `commit` = wall time of `MvMemory::snapshot_final`, the SERIAL
///                materialization of the multi-version memory into the flat
///                committed `StateMap`. This does NOT parallelize.
///
/// The caller adds the (also serial) `keccak::state_root` cost on top to obtain
/// the full block-production pipeline time. Splitting the phases lets us report
/// the real Amdahl serial fraction rather than an execution-phase-only speedup.
pub fn execute_block_parallel_split(
    base: &StateMap,
    txns: &[Txn],
    num_threads: usize,
) -> (StateMap, ExecStats, std::time::Duration, std::time::Duration) {
    execute_block_parallel_inner(base, txns, num_threads, None)
}

/// Same as [`execute_block_parallel`] but with advisory predictive pre-parking
/// enabled: `predicted_preds[i]` lists the lower-index transactions `i`
/// conflicts with (see [`crate::predict::compute_predicted_preds`]). This is the
/// `WITH` arm of the A/B experiment. The predictions are advisory only and never
/// change the committed state; they only reduce optimistic aborts.
pub fn execute_block_parallel_predicted(
    base: &StateMap,
    txns: &[Txn],
    num_threads: usize,
    predicted_preds: Vec<Vec<TxnIndex>>,
) -> (StateMap, ExecStats) {
    let (s, st, _e, _c) =
        execute_block_parallel_inner(base, txns, num_threads, Some(predicted_preds));
    (s, st)
}

fn execute_block_parallel_inner(
    base: &StateMap,
    txns: &[Txn],
    num_threads: usize,
    predicted_preds: Option<Vec<Vec<TxnIndex>>>,
) -> (StateMap, ExecStats, std::time::Duration, std::time::Duration) {
    let n = txns.len();
    if n == 0 {
        return (
            base.clone(),
            ExecStats {
                num_threads,
                ..Default::default()
            },
            std::time::Duration::ZERO,
            std::time::Duration::ZERO,
        );
    }
    debug_assert!(
        predicted_preds.as_ref().map(|p| p.len()).unwrap_or(n) == n,
        "predicted_preds must have one entry per transaction"
    );

    let mut last_reads = Vec::with_capacity(n);
    let mut last_write_keys = Vec::with_capacity(n);
    for _ in 0..n {
        last_reads.push(Mutex::new(Vec::new()));
        last_write_keys.push(Mutex::new(HashSet::new()));
    }

    let shared = Arc::new(Shared {
        scheduler: Scheduler::new(n),
        mv: MvMemory::new(),
        txns: txns.to_vec(),
        base: base.clone(),
        last_reads,
        last_write_keys,
        predicted_preds,
        executions: std::sync::atomic::AtomicUsize::new(0),
        validations: std::sync::atomic::AtomicUsize::new(0),
        aborts: std::sync::atomic::AtomicUsize::new(0),
        predicted_parks: std::sync::atomic::AtomicUsize::new(0),
    });

    let threads = num_threads.max(1);
    let exec_t0 = std::time::Instant::now();
    let mut handles = Vec::with_capacity(threads);
    for _ in 0..threads {
        let s = Arc::clone(&shared);
        handles.push(thread::spawn(move || worker(&s)));
    }
    for h in handles {
        h.join().unwrap();
    }
    let exec_dur = exec_t0.elapsed();

    let commit_t0 = std::time::Instant::now();
    let final_state = shared.mv.snapshot_final(&shared.base);
    let commit_dur = commit_t0.elapsed();
    let stats = ExecStats {
        num_txns: n,
        num_threads: threads,
        total_executions: shared
            .executions
            .load(std::sync::atomic::Ordering::Relaxed),
        total_validations: shared
            .validations
            .load(std::sync::atomic::Ordering::Relaxed),
        total_aborts: shared.aborts.load(std::sync::atomic::Ordering::Relaxed),
        total_predicted_parks: shared
            .predicted_parks
            .load(std::sync::atomic::Ordering::Relaxed),
    };
    (final_state, stats, exec_dur, commit_dur)
}
