// SPDX-License-Identifier: GPL-2.0

//! Compare running each testcase in a fresh fork of a checkpoint with reusing
//! one fork through [`Checkpoint::rebranch`].
//!
//! Run with the bundled guest (guest/fork-bench.c):
//!
//! ```text
//! cargo run --release -p bedrock-lab --example fork_bench -- \
//!     --vmlinux <vmlinux> --initramfs $(nix build .#fork-bench-initrd --no-link --print-out-paths)
//! ```
//!
//! Each of its testcases writes `--dirty-pages` pages of a `--working-set-pages`
//! working set, and the testcases come from `--variants` page sets. The
//! `--*-every` options mix in testcases that fail, time out or shut the guest
//! down. To measure a real harness that uses `HYPERCALL_FUZZ_NEXT_INPUT`, pass
//! its initramfs, `--cmdline` and `--inputs <dir>` instead.
//!
//! Testcases run in a shuffled order, so a reused fork starts from many
//! different predecessors. A testcase must give the same outcome, instruction
//! count and feedback buffers wherever it runs, or the run fails. The first
//! `--warmup` testcases of each strategy are reported apart: they take the
//! fork's first copy-on-write faults, and the first reset copies every page
//! back. To measure contention, run several copies under `taskset`.

use std::collections::hash_map::DefaultHasher;
use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fs;
use std::hash::{Hash, Hasher};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bedrock_lab::{
    Branch, Checkpoint, Event, EventSink, LabOpts, RngMode, RunOutcome, VirtDuration, VirtTime,
};
use bedrock_vm::fuzz_input::FUZZ_INPUT_BUFFER_ID;
use bedrock_vm::{load_kernel, ExitKind, ExitStats, LinuxBootConfig, VmBuilder};
use clap::{Parser, ValueEnum};

type BoxError = Box<dyn Error>;

const BOOT_RNG_SEED: u64 = 0xbed0_0001;

/// guest/fork-bench.c's testcase flags.
const FLAG_FAIL: u32 = 1;
const FLAG_SPIN: u32 = 2;
const FLAG_SHUTDOWN: u32 = 4;

#[derive(Parser)]
struct Args {
    /// Guest kernel ELF.
    #[arg(long)]
    vmlinux: PathBuf,
    /// Guest initramfs: `nix build .#fork-bench-initrd`, or a harness's own.
    #[arg(long)]
    initramfs: PathBuf,
    /// Kernel command line. The bundled guest also gets FORK_BENCH_PAGES.
    #[arg(
        long,
        default_value = "console=ttyS0 nopti nokaslr mitigations=off audit=0"
    )]
    cmdline: String,
    /// Guest memory. Fork cost grows with it, so match the fuzzer's.
    #[arg(long, default_value_t = 4096)]
    memory_mb: usize,
    /// Testcase files to run instead of generating them for the bundled guest.
    #[arg(long)]
    inputs: Option<PathBuf>,
    /// Bundled guest: pages the checkpoint holds that testcases may write.
    #[arg(long, default_value_t = 16384)]
    working_set_pages: u32,
    /// Bundled guest: pages each testcase writes.
    #[arg(long, default_value_t = 2048)]
    dirty_pages: u32,
    /// Bundled guest: distinct testcases. With 1, every testcase writes the
    /// same pages.
    #[arg(long, default_value_t = 64)]
    variants: u64,
    /// Bundled guest: every Nth variant reports a failure (0: none).
    #[arg(long, default_value_t = 0)]
    fail_every: u64,
    /// Bundled guest: every Nth variant spins until its deadline (0: none).
    #[arg(long, default_value_t = 0)]
    spin_every: u64,
    /// Bundled guest: every Nth variant shuts the guest down (0: none).
    #[arg(long, default_value_t = 0)]
    shutdown_every: u64,
    /// Testcases each strategy runs, warm-up included.
    #[arg(long, default_value_t = 1000)]
    execs: usize,
    /// Testcases per strategy reported apart as warm-up.
    #[arg(long, default_value_t = 50)]
    warmup: usize,
    /// Virtual-time budget per testcase [default: 100, or 1000 with --inputs].
    #[arg(long)]
    timeout_ms: Option<u64>,
    /// Virtual-time budget for boot and setup up to the first testcase.
    #[arg(long, default_value_t = 600)]
    setup_timeout_secs: u64,
    #[arg(long, value_enum, default_value_t = Strategies::Both)]
    strategies: Strategies,
    /// Seed for the testcase order.
    #[arg(long, default_value_t = 1)]
    seed: u64,
    /// Print the guest's serial console.
    #[arg(long)]
    console: bool,
}

#[derive(Clone, Copy, PartialEq, ValueEnum)]
enum Strategies {
    Both,
    Fork,
    Rebranch,
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Strategy {
    /// [`Checkpoint::branch`] per testcase, dropping the branch after.
    Fork,
    /// [`Checkpoint::rebranch`] of the previous testcase's branch.
    Rebranch,
}

impl Strategy {
    fn name(self) -> &'static str {
        match self {
            Self::Fork => "fork",
            Self::Rebranch => "rebranch",
        }
    }
}

struct Console(bool);

impl EventSink for Console {
    fn on_event(&self, event: Event<'_>) {
        if let Event::SerialLine { line, .. } = event {
            if self.0 {
                println!("guest: {}", String::from_utf8_lossy(line));
            }
        }
    }
}

/// A guest checkpointed at its first `HYPERCALL_FUZZ_NEXT_INPUT`.
struct Target {
    checkpoint: Checkpoint,
    /// Feedback buffers registered by then, other than the input buffer.
    feedback_ids: Vec<Vec<u8>>,
}

/// What a testcase did; the same wherever it runs when reuse is exact.
#[derive(Clone, PartialEq, Debug)]
struct Observed {
    outcome: String,
    end: u64,
    feedback_hash: u64,
}

/// One testcase run.
struct Sample {
    input: usize,
    observed: Observed,
    /// Forking, or for rebranch resetting the previous testcase's VM.
    branch: Duration,
    run: Duration,
    feedback: Duration,
    teardown: Duration,
    exits: ExitStats,
}

impl Sample {
    fn total(&self) -> Duration {
        self.branch + self.run + self.feedback + self.teardown
    }
}

fn main() -> Result<(), BoxError> {
    let args = Args::parse();
    if args.warmup >= args.execs {
        return Err("--warmup must be below --execs".into());
    }
    let inputs = testcases(&args)?;
    let host_hz = host_tsc_hz();
    let target = boot(&args)?;
    println!(
        "checkpoint at {:.3}s virtual; {} testcases per strategy ({} warm-up) over {} inputs",
        target.checkpoint.time().as_secs_f64(),
        args.execs,
        args.warmup,
        inputs.len()
    );

    let strategies: &[Strategy] = match args.strategies {
        Strategies::Both => &[Strategy::Fork, Strategy::Rebranch],
        Strategies::Fork => &[Strategy::Fork],
        Strategies::Rebranch => &[Strategy::Rebranch],
    };
    let order = order(&args, inputs.len());
    let mut execs_per_sec = Vec::new();
    let mut expected: HashMap<usize, (Observed, String)> = HashMap::new();
    let mut mismatches = Vec::new();
    for &strategy in strategies {
        let (samples, steady_wall) = run(&target, strategy, &order, &inputs, &args)?;
        execs_per_sec.push(report(
            strategy,
            &samples,
            steady_wall,
            args.warmup,
            host_hz,
        ));
        for (position, sample) in samples.iter().enumerate() {
            let here = format!("{} #{position}", strategy.name());
            match expected.get(&sample.input) {
                None => {
                    expected.insert(sample.input, (sample.observed.clone(), here));
                }
                Some((first, there)) if *first != sample.observed => mismatches.push(format!(
                    "input {}: {there} gave {first:?}, {here} gave {:?}",
                    sample.input, sample.observed
                )),
                Some(_) => {}
            }
        }
    }

    // Checked before the speedup: a diverged testcase may end early.
    if let Some(first) = mismatches.first() {
        return Err(format!(
            "{} testcase runs differ from the first run of their input; first: {first}",
            mismatches.len()
        )
        .into());
    }
    println!("every run of each input matched in outcome, instruction count and feedback");
    if let [fork, rebranch] = execs_per_sec[..] {
        println!(
            "rebranch runs {:.2}x as many testcases per second as fork",
            rebranch / fork
        );
    }
    Ok(())
}

/// `--inputs`' files, or the bundled guest's variants.
fn testcases(args: &Args) -> Result<Vec<Vec<u8>>, BoxError> {
    if let Some(dir) = &args.inputs {
        let mut paths: Vec<_> = fs::read_dir(dir)?
            .map(|entry| entry.map(|e| e.path()))
            .collect::<Result<_, _>>()?;
        paths.retain(|p| p.is_file());
        paths.sort();
        if paths.is_empty() {
            return Err(format!("no testcases in {}", dir.display()).into());
        }
        return Ok(paths.iter().map(fs::read).collect::<Result<_, _>>()?);
    }
    Ok((0..args.variants)
        .map(|variant| {
            let every = |n: u64| n != 0 && variant % n == n - 1;
            let mut flags = 0;
            for (n, flag) in [
                (args.fail_every, FLAG_FAIL),
                (args.spin_every, FLAG_SPIN),
                (args.shutdown_every, FLAG_SHUTDOWN),
            ] {
                if every(n) {
                    flags |= flag;
                }
            }
            let seed = (variant + 1).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut input = seed.to_le_bytes().to_vec();
            for field in [args.dirty_pages, flags] {
                input.extend_from_slice(&field.to_le_bytes());
            }
            input
        })
        .collect())
}

/// Input indices: each input equally often, shuffled.
fn order(args: &Args, inputs: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..args.execs).map(|i| i % inputs).collect();
    let mut state = args.seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    for i in (1..order.len()).rev() {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        order.swap(i, (state % (i as u64 + 1)) as usize);
    }
    order
}

/// Boots the guest and runs it to its first `HYPERCALL_FUZZ_NEXT_INPUT`.
fn boot(args: &Args) -> Result<Target, BoxError> {
    let kernel = fs::read(&args.vmlinux)?;
    let initramfs = fs::read(&args.initramfs)?;
    let mut cmdline = args.cmdline.clone();
    if args.inputs.is_none() {
        cmdline.push_str(&format!(" FORK_BENCH_PAGES={}", args.working_set_pages));
    }

    let mut vm = VmBuilder::new().memory_mb(args.memory_mb).build()?;
    let (entry, end) = load_kernel(vm.memory_mut()?, &kernel)?;
    vm.setup_linux_boot(
        &LinuxBootConfig::new(entry, end)
            .cmdline(&cmdline)
            .initramfs(&initramfs),
    )?;

    let frequency = bedrock_vm::DEFAULT_TSC_FREQUENCY;
    let budget = VirtDuration::from_secs(args.setup_timeout_secs, frequency);
    let ready = Checkpoint::initial_when_ready_with(
        vm,
        VirtTime::from_secs(0, frequency) + budget,
        LabOpts {
            sink: Arc::new(Console(args.console)),
            rng: RngMode::Seeded(BOOT_RNG_SEED),
            ..Default::default()
        },
    )?;
    let mut setup = ready.branch()?;
    let (_, outcome) = setup.run_until(ready.time() + budget)?;
    if !matches!(
        outcome,
        RunOutcome::Yielded {
            kind: ExitKind::FuzzNextInput
        }
    ) {
        return Err(format!("guest never asked for a testcase: {outcome:?}").into());
    }
    let feedback_ids = setup
        .feedback_buffer_ids()?
        .into_iter()
        .filter(|id| id != FUZZ_INPUT_BUFFER_ID)
        .collect();
    Ok(Target {
        checkpoint: setup.checkpoint()?,
        feedback_ids,
    })
}

/// Runs the testcases `order` names, returning each one's sample and the wall
/// time of those after the warm-up.
fn run(
    target: &Target,
    strategy: Strategy,
    order: &[usize],
    inputs: &[Vec<u8>],
    args: &Args,
) -> Result<(Vec<Sample>, Duration), BoxError> {
    let checkpoint = &target.checkpoint;
    let timeout_ms = args
        .timeout_ms
        .unwrap_or(if args.inputs.is_some() { 1000 } else { 100 });
    let deadline =
        checkpoint.time() + VirtDuration::from_millis(timeout_ms, checkpoint.tsc_frequency());
    let mut samples = Vec::with_capacity(order.len());
    let mut previous: Option<Branch> = None;
    let mut steady_start = Instant::now();
    for (position, &input) in order.iter().enumerate() {
        if position == args.warmup {
            steady_start = Instant::now();
        }
        let t0 = Instant::now();
        let mut branch = match (strategy, previous.take()) {
            (Strategy::Rebranch, Some(branch)) => checkpoint.rebranch(branch)?,
            _ => checkpoint.branch()?,
        };

        let t1 = Instant::now();
        branch.serve_fuzz_input(&inputs[input])?;
        let (end, outcome) = branch.run_until(deadline)?;
        let outcome = match outcome {
            RunOutcome::Yielded {
                kind: ExitKind::FuzzNextInput,
            } => format!("{:?}", branch.fuzz_outcome()?),
            other => format!("{other:?}"),
        };

        let t2 = Instant::now();
        let mut hasher = DefaultHasher::new();
        for id in &target.feedback_ids {
            for buffer in branch.feedback_buffers(id)? {
                buffer.hash(&mut hasher);
            }
        }

        let t3 = Instant::now();
        let exits = branch.exit_stats()?;
        let t4 = Instant::now();
        match strategy {
            Strategy::Fork => drop(branch),
            Strategy::Rebranch => previous = Some(branch),
        }
        let t5 = Instant::now();

        samples.push(Sample {
            input,
            observed: Observed {
                outcome,
                end: end.instructions(),
                feedback_hash: hasher.finish(),
            },
            branch: t1 - t0,
            run: t2 - t1,
            feedback: t3 - t2,
            teardown: t5 - t4,
            exits,
        });
    }
    // Includes the exit-stat reads the phases leave out.
    Ok((samples, steady_start.elapsed()))
}

/// Prints one strategy's results and returns its execs/s after the warm-up.
fn report(
    strategy: Strategy,
    samples: &[Sample],
    steady_wall: Duration,
    warmup: usize,
    host_hz: f64,
) -> f64 {
    let (warm, steady) = samples.split_at(warmup);
    let execs_per_sec = steady.len() as f64 / steady_wall.as_secs_f64();
    let n = steady.len() as f64;
    let ms = |d: Duration| d.as_secs_f64() * 1e3;
    let mean = |pick: fn(&Sample) -> Duration| ms(steady.iter().map(pick).sum::<Duration>()) / n;
    let mean_cycles_ms =
        |pick: fn(&Sample) -> u64| steady.iter().map(pick).sum::<u64>() as f64 / host_hz * 1e3 / n;
    let mean_count = |pick: fn(&Sample) -> u64| steady.iter().map(pick).sum::<u64>() as f64 / n;

    let mut totals: Vec<Duration> = steady.iter().map(|s| s.total()).collect();
    totals.sort();
    let percentile = |p: f64| ms(totals[((totals.len() - 1) as f64 * p) as usize]);
    let warm_mean = ms(warm.iter().map(|s| s.total()).sum::<Duration>()) / warm.len().max(1) as f64;
    println!(
        "{:<9} {:8.2} execs/s; testcase median {:.3} ms, p99 {:.3} ms, warm-up mean {:.3} ms",
        strategy.name(),
        execs_per_sec,
        percentile(0.5),
        percentile(0.99),
        warm_mean
    );
    println!(
        "          mean branch {:.3} ms, run {:.3} ms ({:.3} in guest), feedback {:.3} ms, \
         teardown {:.3} ms",
        mean(|s| s.branch),
        mean(|s| s.run),
        mean_cycles_ms(|s| s.exits.guest_cycles),
        mean(|s| s.feedback),
        mean(|s| s.teardown),
    );
    println!(
        "          {:.1} EPT violations at {:.0} cycles, {:.1} exits",
        mean_count(|s| s.exits.ept_violation.count),
        steady
            .iter()
            .map(|s| s.exits.ept_violation.cycles)
            .sum::<u64>() as f64
            / steady
                .iter()
                .map(|s| s.exits.ept_violation.count)
                .sum::<u64>()
                .max(1) as f64,
        mean_count(|s| s.exits.total_exit_count()),
    );

    let mut outcomes: BTreeMap<&str, usize> = BTreeMap::new();
    for sample in samples {
        *outcomes.entry(&sample.observed.outcome).or_default() += 1;
    }
    let outcomes: Vec<String> = outcomes
        .iter()
        .map(|(outcome, count)| format!("{count} {outcome}"))
        .collect();
    println!("          outcomes: {}", outcomes.join(", "));
    execs_per_sec
}

/// Host TSC rate, to turn exit-stat cycles into time.
fn host_tsc_hz() -> f64 {
    let start = Instant::now();
    // SAFETY: RDTSC has no preconditions on x86-64, bedrock's only target.
    let c0 = unsafe { core::arch::x86_64::_rdtsc() };
    std::thread::sleep(Duration::from_millis(100));
    // SAFETY: as above.
    let c1 = unsafe { core::arch::x86_64::_rdtsc() };
    (c1 - c0) as f64 / start.elapsed().as_secs_f64()
}
