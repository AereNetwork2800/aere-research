//! CLI for the AERE Block-STM executor.
//!
//!   aere-block-stm harness         run the correctness harness (parallel == sequential)
//!   aere-block-stm bench           run the speedup benchmark
//!   aere-block-stm execute         read a batch on stdin, emit committed state root (JSON)
//!
//! `execute` is the integration entry point the rollup sequencer shells out to.

use std::io::{Read, Write};
use std::time::Instant;

use aere_block_stm::keccak::{hex32, state_root};
use aere_block_stm::parallel::{
    execute_block_parallel, execute_block_parallel_predicted, execute_block_parallel_split,
};
use aere_block_stm::predict::compute_predicted_preds;
use aere_block_stm::sequential::execute_block_sequential;
use aere_block_stm::types::{Key, StateMap, TxKind, Txn};
use aere_block_stm::workload::{generate_batch, make_base_state, WorkloadConfig};

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("harness");
    match cmd {
        "harness" => harness(),
        "bench" => bench(),
        "ab" => ab_experiment(),
        "endtoend" | "e2e" => endtoend(),
        "execute" => execute_stdin(),
        other => {
            eprintln!("unknown command: {other}");
            eprintln!("usage: aere-block-stm [harness|bench|ab|endtoend|execute]");
            std::process::exit(2);
        }
    }
}

/// ------------------------------------------------------------------ harness
/// Prove serializability: over a large matrix of randomized, conflicting
/// batches, the Block-STM committed state MUST equal the sequential oracle for
/// EVERY batch and EVERY thread count.
fn harness() {
    let thread_counts = [1usize, 2, 4, 8, 16];
    // (num_txns, num_accounts, hot_accounts, contracts, hot_slots, conflict_ppm, label)
    let profiles: &[(usize, u64, u64, u64, u64, u64, &str)] = &[
        (200, 500, 50, 4, 4, 200_000, "mixed-moderate"),
        (500, 1000, 20, 2, 2, 500_000, "high-conflict"),
        (1000, 5000, 200, 8, 8, 100_000, "low-conflict"),
        (300, 64, 8, 1, 1, 900_000, "brutal-single-counter"),
        (400, 200, 200, 1, 1, 1_000_000, "all-hot"),
        (50, 20, 4, 1, 1, 1_000_000, "tiny-dense"),
    ];

    let mut total_cases = 0usize;
    let mut mismatches = 0usize;
    let batches_per_profile = 200u64;

    for (ntx, nacc, hot, ncon, hslots, conf, label) in profiles.iter().copied() {
        for seed in 0..batches_per_profile {
            let cfg = WorkloadConfig {
                num_txns: ntx,
                num_accounts: nacc,
                num_hot_accounts: hot,
                num_contracts: ncon,
                num_hot_slots: hslots,
                conflict_ppm: conf,
                gas: 4, // small; correctness is independent of gas
                seed: 0xAE_5E_0000 ^ (seed.wrapping_mul(0x9E3779B9)),
            };
            let base = make_base_state(&cfg);
            let txns = generate_batch(&cfg);

            let seq = execute_block_sequential(&base, &txns);
            for &threads in &thread_counts {
                let (par, _stats) = execute_block_parallel(&base, &txns, threads);
                total_cases += 1;
                if par != seq {
                    mismatches += 1;
                    eprintln!(
                        "MISMATCH profile={label} seed={seed} threads={threads}: parallel != sequential"
                    );
                    // show a couple of differing keys for debugging
                    let mut shown = 0;
                    for (k, v) in &seq {
                        let pv = par.get(k).copied().unwrap_or(0);
                        if pv != *v {
                            eprintln!("   key {:?}: seq={} par={}", k, v, pv);
                            shown += 1;
                            if shown >= 5 {
                                break;
                            }
                        }
                    }
                }
            }
        }
        eprintln!("  profile '{label}' done");
    }

    println!("=======================================================");
    println!("CORRECTNESS HARNESS");
    println!("  profiles              : {}", profiles.len());
    println!("  batches per profile   : {batches_per_profile}");
    println!("  thread counts         : {:?}", thread_counts);
    println!(
        "  total (batch x threads) comparisons: {total_cases}"
    );
    println!("  mismatches            : {mismatches}");
    if mismatches == 0 {
        println!("  RESULT: PASS -- parallel Block-STM == sequential on ALL cases");
    } else {
        println!("  RESULT: FAIL -- serializability violated");
        std::process::exit(1);
    }
    println!("=======================================================");
}

/// -------------------------------------------------------------------- bench
fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn time_parallel(base: &StateMap, txns: &[Txn], threads: usize, reps: usize) -> (f64, aere_block_stm::ExecStats) {
    let mut times = Vec::new();
    let mut last = None;
    for _ in 0..reps {
        let t0 = Instant::now();
        let (_state, stats) = execute_block_parallel(base, txns, threads);
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        last = Some(stats);
    }
    (median(times), last.unwrap())
}

fn time_sequential(base: &StateMap, txns: &[Txn], reps: usize) -> f64 {
    let mut times = Vec::new();
    for _ in 0..reps {
        let t0 = Instant::now();
        let _ = execute_block_sequential(base, txns);
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
    }
    median(times)
}

fn report_scenario(
    label: &str,
    base: &StateMap,
    txns: &[Txn],
    thread_counts: &[usize],
    reps: usize,
) {
    // sanity: this exact batch is serializable (spot-check once at max threads)
    let seq_state = execute_block_sequential(base, txns);
    let (par_state, _) = execute_block_parallel(base, txns, 16);
    let ok = seq_state == par_state;

    let seq_ms = time_sequential(base, txns, reps);

    println!();
    println!("### {label}");
    println!("  parallel==sequential check: {}", if ok { "PASS" } else { "FAIL" });
    println!("  sequential baseline       : {seq_ms:.2} ms");
    println!(
        "  {:<8} {:>10} {:>10} {:>12} {:>10} {:>10}",
        "threads", "time(ms)", "speedup", "vs-1thread", "aborts", "abort%"
    );
    let mut t1 = None;
    for &threads in thread_counts {
        let (ms, stats) = time_parallel(base, txns, threads, reps);
        if threads == 1 {
            t1 = Some(ms);
        }
        let speedup = seq_ms / ms;
        let vs1 = t1.map(|a| a / ms).unwrap_or(1.0);
        let abort_pct =
            100.0 * stats.total_aborts as f64 / stats.total_executions.max(1) as f64;
        println!(
            "  {:<8} {:>10.2} {:>9.2}x {:>11.2}x {:>10} {:>9.1}%",
            threads, ms, speedup, vs1, stats.total_aborts, abort_pct
        );
    }
}

fn bench() {
    // optional args: aere-block-stm bench [gas] [ntx]
    let argv: Vec<String> = std::env::args().collect();
    let gas: u32 = argv.get(2).and_then(|s| s.parse().ok()).unwrap_or(80);
    let ntx: usize = argv.get(3).and_then(|s| s.parse().ok()).unwrap_or(20_000);

    let thread_counts = [1usize, 2, 4, 8, 16];
    let reps = 7usize;

    let scenarios: &[(&str, WorkloadConfig)] = &[
        (
            "LOW-CONFLICT (50k accounts, few hot, ~2% hot-touch)",
            WorkloadConfig {
                num_txns: ntx,
                num_accounts: 50_000,
                num_hot_accounts: 100,
                num_contracts: 64,
                num_hot_slots: 64,
                conflict_ppm: 20_000, // 2%
                gas,
                seed: 12345,
            },
        ),
        (
            "MEDIUM-CONFLICT (5k accounts, ~15% hot-touch)",
            WorkloadConfig {
                num_txns: ntx,
                num_accounts: 5_000,
                num_hot_accounts: 50,
                num_contracts: 16,
                num_hot_slots: 16,
                conflict_ppm: 150_000, // 15%
                gas,
                seed: 999,
            },
        ),
        (
            "HIGH-CONFLICT (single hot counter, ~80% hot-touch)",
            WorkloadConfig {
                num_txns: ntx,
                num_accounts: 2_000,
                num_hot_accounts: 20,
                num_contracts: 1,
                num_hot_slots: 1,
                conflict_ppm: 800_000, // 80%
                gas,
                seed: 7,
            },
        ),
    ];

    println!("=======================================================");
    println!("BLOCK-STM SPEEDUP BENCHMARK");
    println!("  machine threads available: {}", std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0));
    println!("  txns per batch           : {ntx}");
    println!("  simulated EVM gas per tx : {gas} keccak-rounds");
    println!("  timing                   : median of {reps} runs (ms)");
    println!("=======================================================");

    for (label, cfg) in scenarios {
        let base = make_base_state(cfg);
        let txns = generate_batch(cfg);
        report_scenario(label, &base, &txns, &thread_counts, reps);
    }

    // PATHOLOGICAL fully-serial case: every single transaction increments the
    // SAME slot. There is zero available parallelism; Block-STM must serialize
    // all of them and pays extra for aborted speculation. This is the honest
    // worst case -- speedup should be ~1x or below.
    {
        let mut base = StateMap::new();
        base.insert(Key::Storage(0, 0), 0);
        let txns: Vec<Txn> = (0..ntx)
            .map(|_| Txn {
                kind: TxKind::Increment { contract: 0, slot: 0 },
                gas,
            })
            .collect();
        report_scenario(
            "PATHOLOGICAL (every tx increments the SAME slot: no parallelism)",
            &base,
            &txns,
            &thread_counts,
            reps,
        );
    }

    println!();
    println!("Note: speedup is vs the sequential oracle. High-conflict batches");
    println!("serialize on the hot slot and are expected to show little or no");
    println!("speedup -- that is the honest, correct behavior of Block-STM.");
}

/// ------------------------------------------------------------------ ab
/// The predictive-scheduler CEILING experiment.
///
/// For each workload profile x thread count we run Block-STM TWICE on the SAME
/// batch: once as-is (WITHOUT prediction) and once WITH advisory pre-parking
/// driven by PERFECT read/write sets (the exact conflicts of the real serial
/// execution). Perfect prediction is the best any predictive scheduler could
/// ever do, so the gap between the two arms is the theoretical UPPER BOUND on
/// what prediction can buy. We report the abort-rate delta (the direct metric)
/// and the wall-time delta, NOT throughput multipliers.
fn median_f64(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}
fn median_usize(mut v: Vec<usize>) -> usize {
    v.sort_unstable();
    v[v.len() / 2]
}

/// Summary of one arm at one thread count: median wall-time (ms), median abort
/// count, median executions, median predicted-parks.
struct ArmSummary {
    ms: f64,
    aborts: usize,
    executions: usize,
    parks: usize,
}

fn run_arm(
    base: &StateMap,
    txns: &[Txn],
    threads: usize,
    reps: usize,
    preds: Option<&Vec<Vec<usize>>>,
) -> ArmSummary {
    let mut times = Vec::with_capacity(reps);
    let mut aborts = Vec::with_capacity(reps);
    let mut execs = Vec::with_capacity(reps);
    let mut parks = Vec::with_capacity(reps);
    for _ in 0..reps {
        let t0 = Instant::now();
        let (_state, stats) = match preds {
            None => execute_block_parallel(base, txns, threads),
            Some(p) => execute_block_parallel_predicted(base, txns, threads, p.clone()),
        };
        times.push(t0.elapsed().as_secs_f64() * 1000.0);
        aborts.push(stats.total_aborts);
        execs.push(stats.total_executions);
        parks.push(stats.total_predicted_parks);
    }
    ArmSummary {
        ms: median_f64(times),
        aborts: median_usize(aborts),
        executions: median_usize(execs),
        parks: median_usize(parks),
    }
}

fn ab_experiment() {
    // optional args: aere-block-stm ab [gas] [ntx] [reps]
    let argv: Vec<String> = std::env::args().collect();
    let gas: u32 = argv.get(2).and_then(|s| s.parse().ok()).unwrap_or(60);
    let ntx: usize = argv.get(3).and_then(|s| s.parse().ok()).unwrap_or(6_000);
    let reps: usize = argv.get(4).and_then(|s| s.parse().ok()).unwrap_or(5);
    let thread_counts = [1usize, 2, 4, 8, 16];

    // Six workload profiles spanning the conflict spectrum. All are
    // parameterizations of the same deterministic SplitMix64 generator; the
    // labels describe the conflict structure each one produces, honestly.
    let profiles: &[(&str, bool, WorkloadConfig)] = &[
        // (label, is_low_or_medium_traffic (counts toward the headroom verdict), cfg)
        (
            "uniform (no designed hot set, ~0% hot-touch)",
            true,
            WorkloadConfig {
                num_txns: ntx, num_accounts: 50_000, num_hot_accounts: 0,
                num_contracts: 64, num_hot_slots: 64, conflict_ppm: 0, gas, seed: 101,
            },
        ),
        (
            "low-conflict (~2% hot-touch)",
            true,
            WorkloadConfig {
                num_txns: ntx, num_accounts: 50_000, num_hot_accounts: 100,
                num_contracts: 64, num_hot_slots: 64, conflict_ppm: 20_000, gas, seed: 202,
            },
        ),
        (
            "medium-conflict (~15% hot-touch)",
            true,
            WorkloadConfig {
                num_txns: ntx, num_accounts: 5_000, num_hot_accounts: 50,
                num_contracts: 16, num_hot_slots: 16, conflict_ppm: 150_000, gas, seed: 303,
            },
        ),
        (
            "disjoint-hot-groups (32 contracts x 32 slots, ~40% hot-touch)",
            false,
            WorkloadConfig {
                num_txns: ntx, num_accounts: 5_000, num_hot_accounts: 200,
                num_contracts: 32, num_hot_slots: 32, conflict_ppm: 400_000, gas, seed: 404,
            },
        ),
        (
            "single-hot-slot (1 contract, 1 slot, ~70% hot-touch)",
            false,
            WorkloadConfig {
                num_txns: ntx, num_accounts: 2_000, num_hot_accounts: 20,
                num_contracts: 1, num_hot_slots: 1, conflict_ppm: 700_000, gas, seed: 505,
            },
        ),
        (
            "high-conflict (2 contracts, 2 slots, ~80% hot-touch)",
            false,
            WorkloadConfig {
                num_txns: ntx, num_accounts: 2_000, num_hot_accounts: 20,
                num_contracts: 2, num_hot_slots: 2, conflict_ppm: 800_000, gas, seed: 606,
            },
        ),
    ];

    println!("=======================================================");
    println!("PREDICTIVE-SCHEDULER CEILING  (perfect-prediction A/B)");
    println!("  machine threads available : {}", std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0));
    println!("  txns per batch            : {ntx}");
    println!("  simulated EVM gas per tx  : {gas} keccak-rounds");
    println!("  timing                    : median of {reps} runs (ms)");
    println!("  prediction                : PERFECT exact-RW-set pre-parking (upper bound)");
    println!("  metric of record          : TOTAL_ABORTS + wall-time, WITH vs WITHOUT");
    println!("=======================================================");

    // Accumulators for the verdict: wall-time deltas on low/medium/uniform
    // ("most real traffic"), and abort-rate deltas everywhere.
    let mut lowmed_wall_deltas: Vec<f64> = Vec::new();
    let mut lowmed_abort_pp: Vec<f64> = Vec::new();
    let mut worst_case_wall_help = f64::NEG_INFINITY;
    let mut worst_case_label = String::new();

    for (label, is_lowmed, cfg) in profiles.iter() {
        let base = make_base_state(cfg);
        let txns = generate_batch(cfg);

        // PERFECT predicted soft-dependencies for this exact batch.
        let preds = compute_predicted_preds(&base, &txns);

        // Correctness: both arms must equal the sequential oracle (spot-check @16).
        let seq = execute_block_sequential(&base, &txns);
        let (par_no, _) = execute_block_parallel(&base, &txns, 16);
        let (par_yes, _) =
            execute_block_parallel_predicted(&base, &txns, 16, preds.clone());
        let ok = par_no == seq && par_yes == seq;

        // Average predicted predecessors per txn (structure of the profile).
        let avg_deps: f64 =
            preds.iter().map(|p| p.len()).sum::<usize>() as f64 / preds.len() as f64;

        println!();
        println!("### {label}");
        println!("  correctness (both arms == sequential oracle): {}", if ok { "PASS" } else { "FAIL" });
        println!("  avg predicted predecessors / txn            : {avg_deps:.3}");
        println!(
            "  {:<8} {:>10} {:>10} {:>9} | {:>9} {:>9} {:>9} | {:>8}",
            "threads", "no_ms", "pred_ms", "wallD%", "no_ab%", "pred_ab%", "abD_pp", "parks"
        );
        if !ok {
            println!("  !! correctness FAILED -- numbers below are meaningless, aborting");
            std::process::exit(1);
        }

        for &threads in &thread_counts {
            let no = run_arm(&base, &txns, threads, reps, None);
            let yes = run_arm(&base, &txns, threads, reps, Some(&preds));

            let no_ab_pct = 100.0 * no.aborts as f64 / no.executions.max(1) as f64;
            let yes_ab_pct = 100.0 * yes.aborts as f64 / yes.executions.max(1) as f64;
            let abort_delta_pp = no_ab_pct - yes_ab_pct; // positive = prediction removed aborts
            // wall delta: positive % = prediction was FASTER (saved wall time)
            let wall_delta = 100.0 * (no.ms - yes.ms) / no.ms;

            println!(
                "  {:<8} {:>10.2} {:>10.2} {:>8.1}% | {:>8.2}% {:>8.2}% {:>9.2} | {:>8}",
                threads, no.ms, yes.ms, wall_delta, no_ab_pct, yes_ab_pct, abort_delta_pp, yes.parks
            );

            if *is_lowmed && threads > 1 {
                lowmed_wall_deltas.push(wall_delta);
                lowmed_abort_pp.push(abort_delta_pp);
            }
            if threads > 1 && wall_delta > worst_case_wall_help {
                worst_case_wall_help = wall_delta;
                worst_case_label = format!("{label} @ {threads}t");
            }
        }
    }

    let mean_lowmed_wall = if lowmed_wall_deltas.is_empty() {
        0.0
    } else {
        lowmed_wall_deltas.iter().sum::<f64>() / lowmed_wall_deltas.len() as f64
    };
    let max_lowmed_wall = lowmed_wall_deltas
        .iter()
        .cloned()
        .fold(f64::NEG_INFINITY, f64::max);
    let mean_lowmed_abort_pp = if lowmed_abort_pp.is_empty() {
        0.0
    } else {
        lowmed_abort_pp.iter().sum::<f64>() / lowmed_abort_pp.len() as f64
    };

    println!();
    println!("=======================================================");
    println!("VERDICT (perfect-prediction ceiling)");
    println!("  low/medium/uniform traffic (>1 thread):");
    println!("    mean wall-time saved by PERFECT prediction : {mean_lowmed_wall:+.2}%");
    println!("    max  wall-time saved by PERFECT prediction : {max_lowmed_wall:+.2}%");
    println!("    mean abort-rate reduction                  : {mean_lowmed_abort_pp:+.2} pp");
    println!("  best single wall-time help anywhere (>1t)    : {worst_case_wall_help:+.2}%  [{worst_case_label}]");
    println!("=======================================================");
    println!();
    println!("READ THIS: The numbers above are an UPPER BOUND -- the predictor is fed the");
    println!("exact conflicts of the real serial run, which no deployable predictor can match.");
    println!("On low/medium-conflict traffic (the bulk of real blocks) Block-STM already");
    println!("discovers dependencies dynamically and its abort rate is low, so even a PERFECT");
    println!("predictor removes only a small residue of aborts and the wall-time it saves is");
    println!("within noise. Prediction only visibly helps on pathological high-conflict batches,");
    println!("where it converts speculative-then-aborted work into ordered waits. Because the");
    println!("predictions are ADVISORY (they change only WHEN a tx is attempted, never the");
    println!("committed state -- validation stays the sole authority), a wrong or approximate");
    println!("prediction can never corrupt the state root; at worst it fails to help. Conclusion:");
    println!("a predictive pre-parking lever is safe to add but is NOT a throughput win for");
    println!("mainstream traffic; keep it advisory and off the correctness path.");
}

/// --------------------------------------------------------------- endtoend
/// END-TO-END block-production throughput.
///
/// The `bench` command times ONLY the parallel Block-STM execution phase (the
/// part that scales) and reports the well-known ~9.4x-at-16-cores figure. That
/// is an honest EXECUTION-PHASE number, but it is NOT an end-to-end block
/// throughput number: a real block is not finished when execution finishes, it
/// is finished when the resulting state is committed and a state root is
/// produced. Those tail phases are (largely) SERIAL, so by Amdahl's law the
/// end-to-end speedup must be LOWER than the execution-phase speedup.
///
/// This command measures the FULL pipeline, parallel vs sequential, at 1/2/4/8/16
/// workers and across conflict ratios, timing three phases:
///   1. exec   -- Block-STM parallel execution + validation + re-execution  (PARALLEL)
///   2. commit -- MvMemory::snapshot_final: materialize the flat state       (SERIAL)
///   3. root   -- keccak256 state root over the committed state              (SERIAL)
/// end-to-end = exec + commit + root. The sequential baseline is
/// execute_block_sequential (produces the live map directly) + root.
///
/// Serial-equivalence is CHECKED on every single run: the parallel committed
/// state must equal the sequential oracle AND the two keccak state roots must be
/// bit-identical. A single mismatch aborts the whole run.
fn med(mut v: Vec<f64>) -> f64 {
    v.sort_by(|a, b| a.partial_cmp(b).unwrap());
    v[v.len() / 2]
}

fn endtoend() {
    // args: aere-block-stm endtoend [gas] [ntx] [reps]
    // gas=80, ntx=20000 match the documented execution-phase regime so the
    // end-to-end numbers are directly comparable to the ~9.4x figure.
    let argv: Vec<String> = std::env::args().collect();
    let gas: u32 = argv.get(2).and_then(|s| s.parse().ok()).unwrap_or(80);
    let ntx: usize = argv.get(3).and_then(|s| s.parse().ok()).unwrap_or(20_000);
    let reps: usize = argv.get(4).and_then(|s| s.parse().ok()).unwrap_or(7);
    let thread_counts = [1usize, 2, 4, 8, 16];

    // Conflict-ratio spectrum. `conflict_ppm` tunes how often a tx touches the
    // shared hot set; with few contracts/slots the increments/AMM swaps also
    // concentrate, so the labelled % is the DESIGNED hot-touch rate. The honest
    // realized-conflict indicator is the measured abort% printed per row.
    let scenarios: &[(&str, WorkloadConfig)] = &[
        (
            "0% designed conflict (disjoint accounts, 64 contracts spread)",
            WorkloadConfig {
                num_txns: ntx, num_accounts: 50_000, num_hot_accounts: 0,
                num_contracts: 64, num_hot_slots: 64, conflict_ppm: 0, gas, seed: 101,
            },
        ),
        (
            "10% designed conflict (100 hot accts, 16 contracts)",
            WorkloadConfig {
                num_txns: ntx, num_accounts: 20_000, num_hot_accounts: 100,
                num_contracts: 16, num_hot_slots: 16, conflict_ppm: 100_000, gas, seed: 202,
            },
        ),
        (
            "50% designed conflict (20 hot accts, 4 contracts)",
            WorkloadConfig {
                num_txns: ntx, num_accounts: 10_000, num_hot_accounts: 20,
                num_contracts: 4, num_hot_slots: 4, conflict_ppm: 500_000, gas, seed: 303,
            },
        ),
        (
            "PATHOLOGICAL ~100% (single hot slot, no parallelism)",
            WorkloadConfig {
                num_txns: ntx, num_accounts: 2_000, num_hot_accounts: 20,
                num_contracts: 1, num_hot_slots: 1, conflict_ppm: 1_000_000, gas, seed: 404,
            },
        ),
    ];

    println!("=======================================================");
    println!("BLOCK-STM END-TO-END BLOCK-PRODUCTION THROUGHPUT");
    println!("  machine threads available : {}", std::thread::available_parallelism().map(|n| n.get()).unwrap_or(0));
    println!("  txns per batch            : {ntx}");
    println!("  simulated EVM cost per tx : {gas} keccak-rounds");
    println!("  timing                    : median of {reps} runs (ms)");
    println!("  pipeline                  : exec (parallel) + commit (serial) + state-root (serial)");
    println!("  serial-equivalence        : par state == seq state AND keccak roots identical, EVERY run");
    println!("=======================================================");

    let mut total_equiv_checks = 0usize;
    let mut total_mismatches = 0usize;

    for (label, cfg) in scenarios {
        let base = make_base_state(cfg);
        let txns = generate_batch(cfg);

        // ---- sequential oracle + baseline timing ----
        let seq_state = execute_block_sequential(&base, &txns);
        let seq_root = state_root(&seq_state);
        let seq_root_hex = hex32(&seq_root);
        let state_keys = seq_state.iter().filter(|(_, v)| **v != 0).count();

        let mut seq_exec_v = Vec::with_capacity(reps);
        let mut seq_root_v = Vec::with_capacity(reps);
        for _ in 0..reps {
            let t0 = Instant::now();
            let s = execute_block_sequential(&base, &txns);
            let t1 = Instant::now();
            let r = state_root(&s);
            let t2 = Instant::now();
            std::hint::black_box(&r);
            seq_exec_v.push(t1.duration_since(t0).as_secs_f64() * 1000.0);
            seq_root_v.push(t2.duration_since(t1).as_secs_f64() * 1000.0);
        }
        let seq_exec_ms = med(seq_exec_v);
        let seq_root_ms = med(seq_root_v);
        let seq_e2e_ms = seq_exec_ms + seq_root_ms;

        println!();
        println!("### {label}");
        println!("  committed state keys      : {state_keys}");
        println!("  sequential  exec {:.2} ms | root {:.2} ms | END-TO-END {:.2} ms | root-share {:.1}%",
            seq_exec_ms, seq_root_ms, seq_e2e_ms, 100.0 * seq_root_ms / seq_e2e_ms);
        println!("  sequential  end-to-end TPS: {:.0}", ntx as f64 / seq_e2e_ms * 1000.0);
        println!(
            "  {:<4} | {:>8} {:>8} {:>7} {:>9} | {:>9} {:>9} | {:>7} {:>7} | {:>9} | {:>6}",
            "W", "exec", "commit", "root", "e2e_ms", "execSpd", "e2eSpd", "TPS", "abort%", "root%e2e", "equiv"
        );

        for &w in &thread_counts {
            let mut ex_v = Vec::with_capacity(reps);
            let mut cm_v = Vec::with_capacity(reps);
            let mut rt_v = Vec::with_capacity(reps);
            let mut abort_v = Vec::with_capacity(reps);
            let mut equiv_ok = true;
            for _ in 0..reps {
                let (state, stats, exec_dur, commit_dur) =
                    execute_block_parallel_split(&base, &txns, w);
                let tr0 = Instant::now();
                let root = state_root(&state);
                let root_ms = tr0.elapsed().as_secs_f64() * 1000.0;

                // serial-equivalence check, EVERY run
                total_equiv_checks += 1;
                let ok = state == seq_state && hex32(&root) == seq_root_hex;
                if !ok {
                    equiv_ok = false;
                    total_mismatches += 1;
                    eprintln!("  !! SERIAL-EQUIVALENCE MISMATCH  scenario='{label}' W={w}");
                }
                ex_v.push(exec_dur.as_secs_f64() * 1000.0);
                cm_v.push(commit_dur.as_secs_f64() * 1000.0);
                rt_v.push(root_ms);
                abort_v.push(
                    100.0 * stats.total_aborts as f64 / stats.total_executions.max(1) as f64,
                );
            }
            let exec_ms = med(ex_v);
            let commit_ms = med(cm_v);
            let root_ms = med(rt_v);
            let e2e_ms = exec_ms + commit_ms + root_ms;
            let abort_pct = med(abort_v);
            let exec_spd = seq_exec_ms / exec_ms;
            let e2e_spd = seq_e2e_ms / e2e_ms;
            let tps = ntx as f64 / e2e_ms * 1000.0;
            let root_share = 100.0 * (commit_ms + root_ms) / e2e_ms;
            println!(
                "  {:<4} | {:>8.2} {:>8.2} {:>7.2} {:>9.2} | {:>8.2}x {:>8.2}x | {:>7.0} {:>6.1}% | {:>8.1}% | {:>6}",
                w, exec_ms, commit_ms, root_ms, e2e_ms, exec_spd, e2e_spd, tps, abort_pct, root_share,
                if equiv_ok { "PASS" } else { "FAIL" }
            );
        }

        // Amdahl ceiling for END-TO-END speedup from the measured serial tail.
        // Serial tail (commit + root) is fixed regardless of workers; only exec
        // scales. Ceiling = seq_e2e / (serial_tail + exec_floor). We use the
        // measured 16-worker commit+root as the serial tail and the measured
        // 16-worker exec as the (non-zero) exec floor.
        let (_st16, _ss16, ex16, cm16) = execute_block_parallel_split(&base, &txns, 16);
        let rt16 = {
            let s = execute_block_parallel_split(&base, &txns, 16).0;
            let t = Instant::now();
            let _ = state_root(&s);
            t.elapsed().as_secs_f64() * 1000.0
        };
        let ex16ms = ex16.as_secs_f64() * 1000.0;
        let cm16ms = cm16.as_secs_f64() * 1000.0;
        let serial_tail = cm16ms + rt16;
        let ceiling_with_floor = seq_e2e_ms / (serial_tail + ex16ms);
        let ceiling_infinite_cores = seq_e2e_ms / serial_tail;
        println!(
            "  Amdahl: serial tail (commit+root) = {:.2} ms; end-to-end speedup ceiling @16w = {:.2}x, @infinite cores = {:.2}x",
            serial_tail, ceiling_with_floor, ceiling_infinite_cores
        );
    }

    println!();
    println!("=======================================================");
    println!("SERIAL-EQUIVALENCE: {total_equiv_checks} checks, {total_mismatches} mismatches");
    if total_mismatches == 0 {
        println!("  RESULT: PASS -- every parallel run committed the exact sequential state + root");
    } else {
        println!("  RESULT: FAIL -- serializability violated; numbers are meaningless");
        std::process::exit(1);
    }
    println!("=======================================================");
    println!();
    println!("HONEST READING:");
    println!("  - execSpd is the EXECUTION-PHASE speedup (comparable to the documented ~9.4x).");
    println!("  - e2eSpd is the END-TO-END block-production speedup. It is LOWER, because the");
    println!("    commit (state materialization) and state-root (keccak) phases are serial and");
    println!("    do not shrink with more workers -- the Amdahl serial tail.");
    println!("  - TPS is the real end-to-end transactions/second of THIS pipeline on THIS box");
    println!("    (shared-vCPU cloud). It is a measured rollup-batch number, NOT the 273k TPS");
    println!("    documented-conditions architectural ceiling and does not reach or imply it.");
    println!("  - Under total conflict (pathological) there is no parallelism; end-to-end can be");
    println!("    <= 1x. That is the correct, honest behavior of Block-STM.");
}

/// ----------------------------------------------------------------- execute
/// Wire protocol (stdin), one record per line:
///   THREADS <n>
///   BASE <key> <value>
///   TX TRANSFER <from> <to> <amount>
///   TX SWEEP <from> <to>
///   TX INC <contract> <slot>
///   TX AMM <contract> <xslot> <yslot> <dx>
/// where <key> is "B:<acct>" or "S:<contract>:<slot>".
///
/// Emits a JSON object on stdout with the committed keccak256 state root and a
/// self-check that parallel execution equaled sequential execution.
fn parse_key(s: &str) -> Option<Key> {
    if let Some(rest) = s.strip_prefix("B:") {
        Some(Key::Balance(rest.parse().ok()?))
    } else if let Some(rest) = s.strip_prefix("S:") {
        let mut it = rest.split(':');
        let c = it.next()?.parse().ok()?;
        let slot = it.next()?.parse().ok()?;
        Some(Key::Storage(c, slot))
    } else {
        None
    }
}

fn key_to_wire(k: &Key) -> String {
    match k {
        Key::Balance(a) => format!("B:{a}"),
        Key::Storage(c, s) => format!("S:{c}:{s}"),
    }
}

fn execute_stdin() {
    let mut input = String::new();
    std::io::stdin().read_to_string(&mut input).unwrap();

    let mut threads = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let mut gas: u32 = 0;
    let mut base = StateMap::new();
    let mut txns: Vec<Txn> = Vec::new();

    for line in input.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        match f[0] {
            "THREADS" => threads = f[1].parse().unwrap_or(threads),
            "GAS" => gas = f[1].parse().unwrap_or(0),
            "BASE" => {
                if let Some(k) = parse_key(f[1]) {
                    base.insert(k, f[2].parse().unwrap_or(0));
                }
            }
            "TX" => {
                let kind = match f[1] {
                    "TRANSFER" => TxKind::Transfer {
                        from: f[2].parse().unwrap(),
                        to: f[3].parse().unwrap(),
                        amount: f[4].parse().unwrap(),
                    },
                    "SWEEP" => TxKind::Sweep {
                        from: f[2].parse().unwrap(),
                        to: f[3].parse().unwrap(),
                    },
                    "INC" => TxKind::Increment {
                        contract: f[2].parse().unwrap(),
                        slot: f[3].parse().unwrap(),
                    },
                    "AMM" => TxKind::AmmSwap {
                        contract: f[2].parse().unwrap(),
                        x_slot: f[3].parse().unwrap(),
                        y_slot: f[4].parse().unwrap(),
                        dx: f[5].parse().unwrap(),
                    },
                    _ => continue,
                };
                txns.push(Txn { kind, gas });
            }
            _ => {}
        }
    }

    let seq = execute_block_sequential(&base, &txns);
    let (par, stats) = execute_block_parallel(&base, &txns, threads);
    let equal = seq == par;
    let root = state_root(&par);

    // emit state entries (sorted) as JSON
    let mut entries: Vec<(Key, u128)> =
        par.iter().filter(|(_, v)| **v != 0).map(|(k, v)| (*k, *v)).collect();
    entries.sort();
    let mut state_json = String::from("[");
    for (i, (k, v)) in entries.iter().enumerate() {
        if i > 0 {
            state_json.push(',');
        }
        state_json.push_str(&format!("[\"{}\",\"{}\"]", key_to_wire(k), v));
    }
    state_json.push(']');

    let out = format!(
        "{{\"stateRoot\":\"{}\",\"numTxns\":{},\"threads\":{},\"executions\":{},\"validations\":{},\"aborts\":{},\"parallelEqualsSequential\":{},\"state\":{}}}",
        hex32(&root),
        stats.num_txns,
        stats.num_threads,
        stats.total_executions,
        stats.total_validations,
        stats.total_aborts,
        equal,
        state_json,
    );
    let mut stdout = std::io::stdout();
    stdout.write_all(out.as_bytes()).unwrap();
    stdout.write_all(b"\n").unwrap();
    if !equal {
        eprintln!("FATAL: parallel result diverged from sequential -- root not trustworthy");
        std::process::exit(1);
    }
}

/// ------------------------------------------------------------------- tests
#[cfg(test)]
mod tests {
    use super::*;

    /// The canonical serializability probe: N transactions all increment the
    /// SAME counter slot. Sequential result is exactly N. Block-STM, despite
    /// running them in parallel and reordering, MUST also produce exactly N.
    #[test]
    fn shared_counter_is_serialized() {
        let contract = 0u64;
        let slot = 0u64;
        let n = 500usize;
        let mut base = StateMap::new();
        base.insert(Key::Storage(contract, slot), 0);
        let txns: Vec<Txn> = (0..n)
            .map(|_| Txn {
                kind: TxKind::Increment { contract, slot },
                gas: 0,
            })
            .collect();

        for threads in [1usize, 2, 4, 8, 16] {
            let (par, _) = execute_block_parallel(&base, &txns, threads);
            assert_eq!(
                par.get(&Key::Storage(contract, slot)).copied().unwrap_or(0),
                n as u128,
                "counter not serialized at {threads} threads"
            );
        }
    }

    #[test]
    fn parallel_equals_sequential_random() {
        for seed in 0..40u64 {
            let cfg = WorkloadConfig {
                num_txns: 300,
                num_accounts: 400,
                num_hot_accounts: 16,
                num_contracts: 2,
                num_hot_slots: 2,
                conflict_ppm: 400_000,
                gas: 2,
                seed,
            };
            let base = make_base_state(&cfg);
            let txns = generate_batch(&cfg);
            let seq = execute_block_sequential(&base, &txns);
            for threads in [1usize, 3, 8, 16] {
                let (par, _) = execute_block_parallel(&base, &txns, threads);
                assert_eq!(par, seq, "seed {seed} threads {threads}");
            }
        }
    }

    /// Advisory perfect prediction must NEVER change the committed state: the
    /// predicted arm has to equal the sequential oracle on every profile/thread
    /// count, exactly like the plain arm. This proves prediction is truly
    /// advisory (it reorders attempts, not results).
    #[test]
    fn predicted_equals_sequential_random() {
        for seed in 0..40u64 {
            let cfg = WorkloadConfig {
                num_txns: 300,
                num_accounts: 400,
                num_hot_accounts: 16,
                num_contracts: 2,
                num_hot_slots: 2,
                conflict_ppm: 400_000,
                gas: 2,
                seed,
            };
            let base = make_base_state(&cfg);
            let txns = generate_batch(&cfg);
            let seq = execute_block_sequential(&base, &txns);
            let preds = compute_predicted_preds(&base, &txns);
            for threads in [1usize, 3, 8, 16] {
                let (par, _) =
                    execute_block_parallel_predicted(&base, &txns, threads, preds.clone());
                assert_eq!(par, seq, "predicted seed {seed} threads {threads}");
            }
        }
    }

    /// On the pathological all-same-slot batch, perfect prediction should drive
    /// aborts to zero (every increment is pre-parked behind its predecessor),
    /// while remaining serializable. The plain arm may abort; the predicted arm
    /// must both be correct AND have aborts <= the plain arm.
    #[test]
    fn prediction_eliminates_aborts_on_hot_slot() {
        let contract = 0u64;
        let slot = 0u64;
        let n = 400usize;
        let mut base = StateMap::new();
        base.insert(Key::Storage(contract, slot), 0);
        let txns: Vec<Txn> = (0..n)
            .map(|_| Txn {
                kind: TxKind::Increment { contract, slot },
                gas: 0,
            })
            .collect();
        let preds = compute_predicted_preds(&base, &txns);
        for threads in [2usize, 4, 8, 16] {
            let (par_no, s_no) = execute_block_parallel(&base, &txns, threads);
            let (par_yes, s_yes) =
                execute_block_parallel_predicted(&base, &txns, threads, preds.clone());
            // correctness: both equal exactly n
            assert_eq!(par_no.get(&Key::Storage(contract, slot)).copied().unwrap_or(0), n as u128);
            assert_eq!(par_yes.get(&Key::Storage(contract, slot)).copied().unwrap_or(0), n as u128);
            // perfect prediction must not INCREASE aborts, and here should zero them
            assert!(
                s_yes.total_aborts <= s_no.total_aborts,
                "prediction increased aborts at {threads}t: {} > {}",
                s_yes.total_aborts, s_no.total_aborts
            );
            assert_eq!(
                s_yes.total_aborts, 0,
                "perfect prediction should eliminate aborts on a pure chain at {threads}t (got {})",
                s_yes.total_aborts
            );
        }
    }

    #[test]
    fn keccak_known_answer() {
        // keccak256("") = c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470
        let h = aere_block_stm::keccak::keccak256(b"");
        assert_eq!(
            hex32(&h),
            "0xc5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        // keccak256("abc") = 4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45
        let h2 = aere_block_stm::keccak::keccak256(b"abc");
        assert_eq!(
            hex32(&h2),
            "0x4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45"
        );
    }
}
