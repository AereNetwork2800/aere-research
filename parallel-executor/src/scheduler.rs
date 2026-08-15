//! The Block-STM collaborative scheduler (Gelashvili et al. 2022, Algorithm 3).
//!
//! It hands out two kinds of task to a pool of worker threads:
//!   - EXECUTION tasks: run incarnation `k` of transaction `i`.
//!   - VALIDATION tasks: re-check that an already-executed transaction's read
//!     set is still valid against current MVMemory.
//!
//! Two monotone-ish cursors drive it: `execution_idx` and `validation_idx`.
//! Validation of a lower index always takes priority over execution of a higher
//! one. When a transaction aborts (validation fails) or writes a new path, the
//! relevant cursor is *decreased* so the affected range is revisited. The block
//! is done when both cursors have passed the end AND no task is in flight AND no
//! decrease happened during the check.
//!
//! Dependencies are handled WITHOUT condvars: when execution of `i` reads an
//! ESTIMATE from `j`, `i` is parked on `j`'s dependency list and its task is
//! dropped; when `j` finishes it re-arms `i` (ReadyToExecute) and decreases
//! `execution_idx` so a worker re-picks it.
//!
//! Correctness of this module is not asserted by inspection -- it is proven
//! empirically by the harness, which runs thousands of adversarial, conflicting
//! batches and checks that the committed state equals the sequential oracle.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Mutex;

use crate::types::{Incarnation, TxnIndex};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Status {
    ReadyToExecute(Incarnation),
    Executing(Incarnation),
    Suspended(Incarnation),
    Executed(Incarnation),
    Aborting(Incarnation),
}

/// A unit of work for a worker, or a control signal.
#[derive(Clone, Copy, Debug)]
pub enum Task {
    Execution(TxnIndex, Incarnation),
    Validation(TxnIndex, Incarnation),
    NoTask,
    Done,
}

pub struct Scheduler {
    num_txns: usize,
    execution_idx: AtomicUsize,
    validation_idx: AtomicUsize,
    decrease_cnt: AtomicUsize,
    num_active_tasks: AtomicUsize,
    done: AtomicBool,
    status: Vec<Mutex<Status>>,
    dependencies: Vec<Mutex<Vec<TxnIndex>>>,
}

impl Scheduler {
    pub fn new(num_txns: usize) -> Self {
        let mut status = Vec::with_capacity(num_txns);
        let mut dependencies = Vec::with_capacity(num_txns);
        for _ in 0..num_txns {
            status.push(Mutex::new(Status::ReadyToExecute(0)));
            dependencies.push(Mutex::new(Vec::new()));
        }
        Scheduler {
            num_txns,
            execution_idx: AtomicUsize::new(0),
            validation_idx: AtomicUsize::new(0),
            decrease_cnt: AtomicUsize::new(0),
            num_active_tasks: AtomicUsize::new(0),
            done: AtomicBool::new(false),
            status,
            dependencies,
        }
    }

    pub fn done(&self) -> bool {
        self.done.load(Ordering::SeqCst)
    }

    /// True iff `idx` is currently in the `Executed` state. Used ONLY by the
    /// advisory predictive pre-parking hook (see `predict.rs`): before a
    /// transaction's first execution we check whether each predicted conflicting
    /// predecessor has already reached `Executed`, and if not we park on it. This
    /// never affects the committed result -- it only reorders *when* work is
    /// attempted. A predecessor that has aborted and is re-executing reports
    /// `false` here, which correctly causes the dependent to wait for it again.
    pub fn is_executed(&self, idx: TxnIndex) -> bool {
        matches!(*self.status[idx].lock().unwrap(), Status::Executed(_))
    }

    fn decrease_execution_idx(&self, target: TxnIndex) {
        self.execution_idx.fetch_min(target, Ordering::SeqCst);
        self.decrease_cnt.fetch_add(1, Ordering::SeqCst);
    }

    fn decrease_validation_idx(&self, target: TxnIndex) {
        self.validation_idx.fetch_min(target, Ordering::SeqCst);
        self.decrease_cnt.fetch_add(1, Ordering::SeqCst);
    }

    fn check_done(&self) {
        let observed = self.decrease_cnt.load(Ordering::SeqCst);
        if self.execution_idx.load(Ordering::SeqCst) >= self.num_txns
            && self.validation_idx.load(Ordering::SeqCst) >= self.num_txns
            && self.num_active_tasks.load(Ordering::SeqCst) == 0
            && self.decrease_cnt.load(Ordering::SeqCst) == observed
        {
            self.done.store(true, Ordering::SeqCst);
        }
    }

    /// Try to move `idx` from ReadyToExecute -> Executing. On success returns the
    /// execution version (keeping the active-task unit). On failure it releases
    /// the active-task unit and returns None.
    fn try_incarnate(&self, idx: TxnIndex) -> Option<Task> {
        if idx < self.num_txns {
            let mut st = self.status[idx].lock().unwrap();
            if let Status::ReadyToExecute(inc) = *st {
                *st = Status::Executing(inc);
                return Some(Task::Execution(idx, inc));
            }
        }
        self.num_active_tasks.fetch_sub(1, Ordering::SeqCst);
        None
    }

    fn next_version_to_execute(&self) -> Option<Task> {
        if self.execution_idx.load(Ordering::SeqCst) >= self.num_txns {
            self.check_done();
            return None;
        }
        self.num_active_tasks.fetch_add(1, Ordering::SeqCst);
        let idx = self.execution_idx.fetch_add(1, Ordering::SeqCst);
        self.try_incarnate(idx)
    }

    fn next_version_to_validate(&self) -> Option<Task> {
        if self.validation_idx.load(Ordering::SeqCst) >= self.num_txns {
            self.check_done();
            return None;
        }
        self.num_active_tasks.fetch_add(1, Ordering::SeqCst);
        let idx = self.validation_idx.fetch_add(1, Ordering::SeqCst);
        if idx < self.num_txns {
            let st = *self.status[idx].lock().unwrap();
            if let Status::Executed(inc) = st {
                return Some(Task::Validation(idx, inc));
            }
        }
        self.num_active_tasks.fetch_sub(1, Ordering::SeqCst);
        None
    }

    /// Main entry point workers spin on. Returns a task, NoTask (retry), or Done.
    pub fn next_task(&self) -> Task {
        loop {
            if self.done.load(Ordering::SeqCst) {
                return Task::Done;
            }
            let v = self.validation_idx.load(Ordering::SeqCst);
            let e = self.execution_idx.load(Ordering::SeqCst);
            let task = if v < e {
                self.next_version_to_validate()
            } else {
                self.next_version_to_execute()
            };
            match task {
                Some(t) => return t,
                None => {
                    // both cursors may be exhausted; loop re-checks done marker
                    if self.done.load(Ordering::SeqCst) {
                        return Task::Done;
                    }
                    continue;
                }
            }
        }
    }

    /// Register that `idx` depends on `blocking` (it read `blocking`'s ESTIMATE).
    /// Returns true if `idx` was parked (caller drops the task), false if
    /// `blocking` already finished (caller should just re-execute `idx`).
    pub fn add_dependency(&self, idx: TxnIndex, blocking: TxnIndex) -> bool {
        // Hold the blocking txn's status lock across the whole critical section so
        // it cannot transition to Executed and drain its dependency list between
        // our check and our push (which would lose the wakeup).
        let bstatus = self.status[blocking].lock().unwrap();
        if let Status::Executed(_) = *bstatus {
            return false; // resolved already; re-execute instead of parking
        }
        self.dependencies[blocking].lock().unwrap().push(idx);
        // park idx (it was Executing at its current incarnation)
        {
            let mut st = self.status[idx].lock().unwrap();
            if let Status::Executing(inc) = *st {
                *st = Status::Suspended(inc);
            }
        }
        drop(bstatus);
        self.num_active_tasks.fetch_sub(1, Ordering::SeqCst);
        true
    }

    fn resume(&self, idx: TxnIndex) {
        let mut st = self.status[idx].lock().unwrap();
        if let Status::Suspended(inc) = *st {
            *st = Status::ReadyToExecute(inc);
        }
    }

    fn set_ready_after_abort(&self, idx: TxnIndex) {
        let mut st = self.status[idx].lock().unwrap();
        if let Status::Aborting(inc) = *st {
            *st = Status::ReadyToExecute(inc + 1);
        }
    }

    fn set_executed(&self, idx: TxnIndex, inc: Incarnation) {
        let mut st = self.status[idx].lock().unwrap();
        *st = Status::Executed(inc);
    }

    /// Called after an execution task completes. `wrote_new_path` = the set of
    /// written keys changed vs the previous incarnation. Returns a follow-up
    /// task (inheriting the active-task unit) or NoTask (releasing it).
    pub fn finish_execution(
        &self,
        idx: TxnIndex,
        inc: Incarnation,
        wrote_new_path: bool,
    ) -> Task {
        self.set_executed(idx, inc);

        // Resume any transactions parked on this one.
        let deps: Vec<TxnIndex> = {
            let mut d = self.dependencies[idx].lock().unwrap();
            std::mem::take(&mut *d)
        };
        if !deps.is_empty() {
            let min_dep = *deps.iter().min().unwrap();
            for d in &deps {
                self.resume(*d);
            }
            self.decrease_execution_idx(min_dep);
        }

        if self.validation_idx.load(Ordering::SeqCst) > idx {
            if wrote_new_path {
                // new/removed keys can invalidate the suffix -> revalidate from idx
                self.decrease_validation_idx(idx);
                self.num_active_tasks.fetch_sub(1, Ordering::SeqCst);
                Task::NoTask
            } else {
                // only this txn needs (re)validation right now
                Task::Validation(idx, inc)
            }
        } else {
            self.num_active_tasks.fetch_sub(1, Ordering::SeqCst);
            Task::NoTask
        }
    }

    /// Attempt to win the right to abort `idx` at `inc`. Returns true iff this
    /// caller flipped Executed(inc) -> Aborting(inc). Used to ensure only one
    /// validator aborts a given incarnation.
    pub fn try_validation_abort(&self, idx: TxnIndex, inc: Incarnation) -> bool {
        let mut st = self.status[idx].lock().unwrap();
        if *st == Status::Executed(inc) {
            *st = Status::Aborting(inc);
            true
        } else {
            false
        }
    }

    /// Called after a validation task. `aborted` = the validation failed AND we
    /// won `try_validation_abort`. Returns a follow-up execution task (inheriting
    /// the active-task unit) or NoTask (releasing it).
    pub fn finish_validation(&self, idx: TxnIndex, aborted: bool) -> Task {
        if aborted {
            self.set_ready_after_abort(idx); // bump incarnation
            self.decrease_validation_idx(idx + 1);
            if self.execution_idx.load(Ordering::SeqCst) > idx {
                // re-execute idx now (keeps the active-task unit if incarnate succeeds)
                return self.try_incarnate(idx).unwrap_or(Task::NoTask);
            }
        }
        self.num_active_tasks.fetch_sub(1, Ordering::SeqCst);
        Task::NoTask
    }
}
