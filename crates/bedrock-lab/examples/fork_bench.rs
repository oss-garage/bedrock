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
//! working set, and the testcases cycle through `--variants` page sets. To
//! measure a real harness that uses `HYPERCALL_FUZZ_NEXT_INPUT`, pass its
//! initramfs, `--cmdline` and `--inputs <dir>` instead.
//!
//! Both strategies run the same testcases from the same checkpoint. The report
//! gives execs/s, where each testcase's wall time went, and the VM exits a
//! reused fork is meant to avoid. Outcomes, instruction counts and feedback
//! buffers must match across strategies, or the run fails.

use std::collections::hash_map::DefaultHasher;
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

const BOOT_RNG_SEED: u64 = 0xbed0_0001;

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
    #[arg(long, default_value_t = 1024)]
    memory_mb: usize,
    /// Testcase files to cycle through instead of generating them for the
    /// bundled guest.
    #[arg(long)]
    inputs: Option<PathBuf>,
    /// Bundled guest: pages the checkpoint holds that testcases may write.
    #[arg(long, default_value_t = 16384)]
    working_set_pages: u32,
    /// Bundled guest: pages each testcase writes.
    #[arg(long, default_value_t = 2048)]
    dirty_pages: u32,
    /// Bundled guest: distinct page sets the testcases cycle through. With 1,
    /// every testcase writes the same pages.
    #[arg(long, default_value_t = 64)]
    variants: u64,
    /// Testcases each strategy runs.
    #[arg(long, default_value_t = 1000)]
    execs: usize,
    /// Virtual-time budget per testcase.
    #[arg(long, default_value_t = 1000)]
    timeout_ms: u64,
    /// Virtual-time budget for boot and setup up to the first testcase.
    #[arg(long, default_value_t = 600)]
    setup_timeout_secs: u64,
    #[arg(long, value_enum, default_value_t = Strategies::Both)]
    strategies: Strategies,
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

#[derive(Clone, Copy, PartialEq)]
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

/// The guest checkpointed at its first `HYPERCALL_FUZZ_NEXT_INPUT`.
struct Target {
    checkpoint: Checkpoint,
    /// Feedback buffers registered by then, other than the input buffer.
    feedback_ids: Vec<Vec<u8>>,
}

/// What a testcase did; equal across strategies when reuse is exact.
#[derive(PartialEq, Debug)]
struct Observed {
    outcome: String,
    end: u64,
    feedback_hash: u64,
}

/// Wall time per phase and exit stats, summed over a strategy's testcases.
#[derive(Default)]
struct Totals {
    branch: Duration,
    run: Duration,
    feedback: Duration,
    teardown: Duration,
    wall: Duration,
    exits: ExitStats,
}

fn main() -> Result<(), Box<dyn Error>> {
    let args = Args::parse();
    let inputs = testcases(&args)?;
    let target = boot(&args)?;
    println!(
        "checkpoint at {:.3}s virtual, {} testcases per strategy over {} inputs",
        target.checkpoint.time().as_secs_f64(),
        args.execs,
        inputs.len()
    );

    let strategies: &[Strategy] = match args.strategies {
        Strategies::Both => &[Strategy::Fork, Strategy::Rebranch],
        Strategies::Fork => &[Strategy::Fork],
        Strategies::Rebranch => &[Strategy::Rebranch],
    };
    let host_hz = host_tsc_hz();
    let mut runs = Vec::new();
    for &strategy in strategies {
        let (totals, results) = run(&target, strategy, &inputs, &args)?;
        report(strategy, &totals, args.execs, host_hz);
        runs.push((strategy, totals, results));
    }

    if let [(_, fork, fork_results), (_, rebranch, rebranch_results)] = runs.as_slice() {
        // Checked first: a diverged testcase may end early, which would
        // inflate the speedup.
        let mismatches: Vec<usize> = (0..fork_results.len())
            .filter(|&i| fork_results[i] != rebranch_results[i])
            .collect();
        if let Some(&first) = mismatches.first() {
            return Err(format!(
                "{} of {} testcases differ between strategies; first, #{first}: fork {:?}, rebranch {:?}",
                mismatches.len(),
                fork_results.len(),
                fork_results[first],
                rebranch_results[first]
            )
            .into());
        }
        println!(
            "all {} testcases matched in outcome, instruction count and feedback",
            fork_results.len()
        );
        println!(
            "rebranch runs {:.2}x as many testcases per second as fork",
            fork.wall.as_secs_f64() / rebranch.wall.as_secs_f64()
        );
    }
    Ok(())
}

/// `--inputs`' files, or one testcase per variant for the bundled guest: a
/// u64 seed choosing the pages and a u32 page count.
fn testcases(args: &Args) -> Result<Vec<Vec<u8>>, Box<dyn Error>> {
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
    Ok((1..=args.variants)
        .map(|variant| {
            let seed = variant.wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let mut input = seed.to_le_bytes().to_vec();
            input.extend_from_slice(&args.dirty_pages.to_le_bytes());
            input
        })
        .collect())
}

/// Boots the guest and runs it to its first `HYPERCALL_FUZZ_NEXT_INPUT`.
fn boot(args: &Args) -> Result<Target, Box<dyn Error>> {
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

/// Runs `args.execs` testcases, cycling through `inputs`.
fn run(
    target: &Target,
    strategy: Strategy,
    inputs: &[Vec<u8>],
    args: &Args,
) -> Result<(Totals, Vec<Observed>), Box<dyn Error>> {
    let checkpoint = &target.checkpoint;
    let deadline =
        checkpoint.time() + VirtDuration::from_millis(args.timeout_ms, checkpoint.tsc_frequency());
    let mut totals = Totals::default();
    let mut results = Vec::with_capacity(args.execs);
    let mut previous: Option<Branch> = None;
    let start = Instant::now();
    for input in inputs.iter().cycle().take(args.execs) {
        let t0 = Instant::now();
        let mut branch = match (strategy, previous.take()) {
            (Strategy::Rebranch, Some(branch)) => checkpoint.rebranch(branch)?,
            _ => checkpoint.branch()?,
        };

        let t1 = Instant::now();
        branch.serve_fuzz_input(input)?;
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

        totals.branch += t1 - t0;
        totals.run += t2 - t1;
        totals.feedback += t3 - t2;
        totals.teardown += t5 - t4;
        add_exits(&mut totals.exits, &exits);
        results.push(Observed {
            outcome,
            end: end.instructions(),
            feedback_hash: hasher.finish(),
        });
    }
    // Exit-stat reads are excluded from the phases but not from the wall time.
    totals.wall = start.elapsed();
    Ok((totals, results))
}

fn add_exits(sum: &mut ExitStats, exits: &ExitStats) {
    macro_rules! add {
        ($($field:ident),*) => {$(
            sum.$field.count += exits.$field.count;
            sum.$field.cycles += exits.$field.cycles;
        )*};
    }
    add!(
        cpuid,
        msr_read,
        msr_write,
        cr_access,
        io_instruction,
        ept_violation,
        external_interrupt,
        rdtsc,
        rdtscp,
        rdpmc,
        mwait,
        vmcall,
        apic_access,
        mtf,
        xsetbv,
        rdrand,
        rdseed,
        exception_nmi,
        other
    );
    sum.total_run_cycles += exits.total_run_cycles;
    sum.guest_cycles += exits.guest_cycles;
}

fn report(strategy: Strategy, totals: &Totals, execs: usize, host_hz: f64) {
    let per = |d: Duration| d.as_secs_f64() * 1e3 / execs as f64;
    let cycles = |c: u64| c as f64 / host_hz * 1e3 / execs as f64;
    let exits = &totals.exits;
    println!(
        "{:<9} {:7.2} execs/s  per testcase: branch {:.3} ms, run {:.3} ms ({:.3} in guest), \
         feedback {:.3} ms, teardown {:.3} ms; {:.0} EPT violations at {} cycles, {:.0} exits in all",
        strategy.name(),
        execs as f64 / totals.wall.as_secs_f64(),
        per(totals.branch),
        per(totals.run),
        cycles(exits.guest_cycles),
        per(totals.feedback),
        per(totals.teardown),
        exits.ept_violation.count as f64 / execs as f64,
        exits.ept_violation.avg_cycles(),
        exits.total_exit_count() as f64 / execs as f64,
    );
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
