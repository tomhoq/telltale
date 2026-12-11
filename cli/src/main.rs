//! Wires the pipeline together: source -> assembler -> dispatcher -> store -> output.
//!
//! Deliberately thin. Anything worth a unit test belongs in a library crate.

mod config;
mod pick;

use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use clap::{CommandFactory, Parser, Subcommand, ValueEnum};
use pf_capture::sources::{HoneypotLogSource, LiveSource, PcapFileSource, TcpdumpSource};
use pf_capture::{Read, Source};
use pf_core::{attribute_key, Endpoint, Evidence, Observation, Session};
use pf_dispatch::{Assembler, Dispatcher, Emitted, Job, SourceTracker};
use pf_methods::{MethodTiming, Registry};
use pf_output::{
    render_json, render_line, render_pretty, render_pretty_block, render_text, BatchConsumer, InferenceConsumer,
};

use crate::config::{OutputMode, PipelineConfig};

#[derive(Parser)]
#[command(
    name = "telltale-pf",
    version,
    about = "Passive fingerprinting of intruder characteristics (OS, client stack, etc.)"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,

    /// Pipeline configuration. Defaults are used if omitted.
    #[arg(long, global = true)]
    config: Option<std::path::PathBuf>,

    #[arg(long, value_enum, default_value_t = Format::Text, global = true)]
    format: Format,

    /// Easier-to-read text output. The end-of-capture summary groups each
    /// endpoint's attributes by kind (answers first, then flags, scores and
    /// signatures); in inference mode each live update is the endpoint's
    /// profile, one attribute per line, wrapped in braces. Text only.
    #[arg(long, global = true)]
    pretty: bool,

    /// Analyse both directions of a session instead of just the traffic
    /// incoming from its initiator. Overrides `both-directions` in the config
    /// file, if set there.
    #[arg(long, global = true)]
    both_directions: bool,

    /// Directory of method manifests. Overrides `manifest-dir` in the config
    /// file, if set there.
    #[arg(long, global = true)]
    manifest_dir: Option<String>,

    /// Inactivity timeout for session assembly, in seconds. Overrides
    /// `session-timeout-secs` in the config file, if set there.
    #[arg(long, global = true)]
    session_timeout_secs: Option<u64>,

    /// Worker threads. Overrides `workers` in the config file, if set there.
    #[arg(long, global = true)]
    workers: Option<usize>,

    /// Overrides `output` in the config file, if set there.
    #[arg(long, value_enum, global = true)]
    output: Option<OutputMode>,

    /// Log every observation as it comes off the source — endpoints,
    /// transport, payload size, and the raw TCP/IP signature fields `f0p`
    /// matches on, when the source can see them. Shorthand for `RUST_LOG=debug`
    /// that doesn't require knowing the env var; logs go to stderr, so they
    /// never mix with `--format json` on stdout.
    #[arg(long, global = true)]
    debug: bool,

    /// After the run, print how long each method spent processing: per run
    /// of the method and averaged over every packet read. Build with
    /// `--release` for numbers that mean anything.
    #[arg(long, global = true)]
    timings: bool,
}

#[derive(Subcommand)]
enum Command {
    /// Read from a live interface.
    Live {
        /// Interface to capture on. Omit to choose from a numbered list.
        #[arg(short, long)]
        interface: Option<String>,
        /// BPF filter applied in the kernel.
        #[arg(long)]
        filter: Option<String>,
    },
    /// Replay a capture file.
    Replay {
        #[arg(short, long)]
        path: std::path::PathBuf,
    },
    /// Read tcpdump output.
    Tcpdump {
        #[arg(long, default_value = "tcpdump -i any -w -")]
        command: String,
    },
    /// Ingest a honeypot log.
    Honeypot {
        #[arg(short, long)]
        path: std::path::PathBuf,
        /// Which honeypot wrote it.
        #[arg(long)]
        format: String,
    },
    /// List the methods the current configuration would run.
    Methods,
}

#[derive(Clone, Copy, ValueEnum)]
enum Format {
    Text,
    Json,
}

fn main() -> pf_core::Result<()> {
    let cli = Cli::parse();
    if cli.pretty && matches!(cli.format, Format::Json) {
        Cli::command()
            .error(
                clap::error::ErrorKind::ArgumentConflict,
                "--pretty is for text output; --format json is already indented",
            )
            .exit();
    }

    // `--debug` is a shorthand for `RUST_LOG=debug`; either way logs go to
    // stderr so they never land in `--format json`'s stdout output.
    let filter = if cli.debug {
        tracing_subscriber::EnvFilter::new("debug")
    } else {
        tracing_subscriber::EnvFilter::from_default_env()
    };
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .init();

    let mut config = match &cli.config {
        Some(path) => PipelineConfig::load(path)?,
        None => PipelineConfig::default(),
    };
    if cli.both_directions {
        config.both_directions = true;
    }
    if let Some(manifest_dir) = cli.manifest_dir {
        config.manifest_dir = manifest_dir;
    }
    if let Some(session_timeout_secs) = cli.session_timeout_secs {
        config.session_timeout_secs = session_timeout_secs;
    }
    if let Some(workers) = cli.workers {
        config.workers = workers;
    }
    if let Some(output) = cli.output {
        config.output = output;
    }
    let registry = Registry::load_dir(&config.manifest_dir)?;

    if let Command::Methods = cli.command {
        for name in registry.names() {
            println!("{name}");
        }
        return Ok(());
    }

    let mut source: Box<dyn Source> = match cli.command {
        Command::Live { interface, filter } => {
            let interface = match interface {
                Some(interface) => interface,
                None => pick::interface()?,
            };
            let source = LiveSource::open(interface, filter)?;
            // Methods only look at what a session's initiator sent unless both
            // directions were asked for — but this host's own outbound
            // connections would make it an initiator too, so drop its traffic.
            let source = if config.both_directions {
                source
            } else {
                let source = source.incoming_only()?;
                tracing::info!(
                    dropping = ?source.dropped_sources(),
                    "incoming only: ignoring traffic sent from this host"
                );
                source
            };
            Box::new(source)
        }
        Command::Replay { path } => Box::new(PcapFileSource::open(path)?),
        Command::Tcpdump { command } => Box::new(TcpdumpSource::spawn(command)?),
        Command::Honeypot { path, format } => Box::new(HoneypotLogSource::open(path, format)?),
        Command::Methods => unreachable!("handled above"),
    };

    tracing::info!(source = %source.describe(), mode = ?config.output, "starting");
    run(source.as_mut(), registry, &config, cli.format, cli.pretty, cli.timings)
}

fn run(
    source: &mut dyn Source,
    registry: Registry,
    config: &PipelineConfig,
    format: Format,
    pretty: bool,
    timings: bool,
) -> pf_core::Result<()> {
    // pf-dispatch is generic over "a thing that turns a session into
    // evidence" — the registry, and the direction policy it needs to apply
    // that, are pf-methods' concern, so they are closed over here rather than
    // threaded through the dispatcher's own API.
    let registry = Arc::new(registry);
    let both_directions = config.both_directions;
    // Each method's evidence is sent on the moment that method returns, not
    // once the whole pass is done, so a fast method is never held back by a
    // slower one after it.
    let analyze = {
        let registry = Arc::clone(&registry);
        move |session: &Session, is_final: bool, emit: &mut dyn FnMut(Vec<Evidence>)| {
            registry.analyze_each(session, is_final, both_directions, |produced| {
                emit(produced.to_vec())
            })
        }
    };
    let (dispatcher, results) = Dispatcher::spawn(config.workers, analyze);
    let mut assembler = Assembler::new(config.session_timeout());
    // Cross-session counts per source address, attached to every snapshot
    // handed to the methods (scanner detection reads them).
    let mut tracker = SourceTracker::new(config.source_window(), config.source_cap);

    // Results are consumed off a dedicated thread as they arrive. `live` and
    // `tcpdump` never end on their own, so in inference mode anything that
    // waited for the capture loop below to exit would never print at all.
    // Per-session mode (and JSON, which is one document) reports once, at the
    // end, from the finished store.
    let print_on_the_spot = config.output == OutputMode::InferenceTime && matches!(format, Format::Text);
    let consumer = thread::spawn(move || {
        if !print_on_the_spot {
            return BatchConsumer::consume_timed(results);
        }
        // `f0p`'s `every-observation` trigger re-confirms the same value on
        // every packet once it's found one (see learning-records/0002) —
        // storage stays append-only (that's the point of `evidence`), but a
        // live tail printing the identical line dozens of times isn't
        // "classification at packet rate," it's noise. A method's result
        // prints as one line, and only when it changes one of its keys for
        // that endpoint — per method, the same way the store keys it.
        let mut last_printed: HashMap<(Endpoint, String), String> = HashMap::new();
        InferenceConsumer::consume_streaming_timed(results, |update, store| {
            let mut changed_subjects: Vec<Endpoint> = Vec::new();
            for evidence in update {
                let seen_key = (evidence.subject, attribute_key(&evidence.method, &evidence.key));
                if last_printed.get(&seen_key) != Some(&evidence.value) {
                    last_printed.insert(seen_key, evidence.value.clone());
                    if !changed_subjects.contains(&evidence.subject) {
                        changed_subjects.push(evidence.subject);
                    }
                }
            }
            for subject in changed_subjects {
                if let Some(profile) = store.get(&subject) {
                    if pretty {
                        println!("{}", render_pretty_block(&subject, profile));
                    } else {
                        println!("{}", render_line(&subject, profile));
                    }
                }
            }
        })
    });

    // Time in each of the tool's own stages, for `--timings`. A few clock
    // reads per packet: cheap enough to take always.
    let started = Instant::now();
    let mut stages = StageTimes::default();
    let mut packets: u64 = 0;
    // Ctrl+C stops reading and finishes every open session, so each still
    // gets its final pass and the summary prints. A second one quits at once.
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = Arc::clone(&stop);
        let installed = ctrlc::set_handler(move || {
            if stop.swap(true, Ordering::SeqCst) {
                std::process::exit(130);
            }
            eprintln!("\nstopping: finishing open sessions (Ctrl+C again to quit at once)");
        });
        if let Err(error) = installed {
            tracing::warn!(%error, "Ctrl+C will stop the run without finishing open sessions");
        }
    }
    loop {
        if stop.load(Ordering::SeqCst) {
            break;
        }
        let reading = Instant::now();
        let next = source.next()?;
        stages.capture += reading.elapsed();
        // A live source idles when nothing arrives for a moment, so that
        // sessions still time out, and Ctrl+C is noticed, on a quiet interface.
        let (now, observation) = match next {
            Read::Observation(observation) => (observation.at, Some(observation)),
            Read::Idle(now) => (now, None),
            Read::End => break,
        };
        if let Some(observation) = observation {
            packets += 1;
            log_observation(&observation);

            let assembling = Instant::now();
            let emitted = assembler.ingest(observation);
            stages.assembly += assembling.elapsed();
            let dispatching = Instant::now();
            match emitted {
                Emitted::Opened(key) | Emitted::Updated(key) => {
                    if let Some(session) = assembler.get(&key) {
                        if matches!(emitted, Emitted::Opened(_)) {
                            let tracking = Instant::now();
                            tracker.opened(session);
                            stages.sources += tracking.elapsed();
                        }
                        // In streaming mode every new observation is a chance to
                        // refine the verdict; in batch mode we wait for the
                        // session to finish.
                        if config.output == OutputMode::InferenceTime {
                            let mut snapshot = session.clone();
                            tracker.stamp(&mut snapshot);
                            submit(&dispatcher, snapshot, false);
                        }
                    }
                }
                Emitted::Finished(session) => finish(&dispatcher, &mut tracker, vec![session], &mut stages),
            }
            stages.dispatch += dispatching.elapsed();
        }

        // The timeout is what stops a method that is waiting on a stage from
        // pinning a session open forever.
        let assembling = Instant::now();
        let expired = assembler.expire(now);
        stages.assembly += assembling.elapsed();
        let dispatching = Instant::now();
        finish(&dispatcher, &mut tracker, expired, &mut stages);
        let tracking = Instant::now();
        tracker.expire(now);
        stages.sources += tracking.elapsed();
        stages.dispatch += dispatching.elapsed();
    }

    let assembling = Instant::now();
    let remaining = assembler.drain();
    stages.assembly += assembling.elapsed();
    let dispatching = Instant::now();
    finish(&dispatcher, &mut tracker, remaining, &mut stages);
    stages.dispatch += dispatching.elapsed();

    // Closing the queue lets the workers finish and the result channel close,
    // which is what lets the consumer thread's `for batch in results` loop
    // end and hand back the final store.
    let finishing = Instant::now();
    dispatcher.shutdown();
    let (store, output) = consumer.join().expect("result consumer thread should not panic");
    stages.finish = finishing.elapsed();
    stages.output = output;
    let summarising = Instant::now();

    match format {
        // In inference mode this follows the lines already printed as results
        // came in; in per-session mode it is the only report. Either way it is
        // the final tally, grouped and sorted, once the run is actually over.
        Format::Text => {
            // Marks where the live per-update lines stop and the final table
            // starts. JSON stays bare so it can be piped.
            println!("\n=== end of capture: summary of {} endpoints ===", store.iter().count());
            print!("{}", if pretty { render_pretty(&store) } else { render_text(&store) });
        }
        Format::Json => print!("{}", render_json(&store)),
    }
    stages.summary = summarising.elapsed();
    if timings {
        let table = render_timings(&registry.timings(), &stages, packets, config.workers, started.elapsed());
        // Never inside JSON on stdout.
        match format {
            Format::Text => print!("{table}"),
            Format::Json => eprint!("{table}"),
        }
    }
    Ok(())
}

/// Time spent in each of the tool's own stages over a run, for `--timings`.
#[derive(Default)]
struct StageTimes {
    /// Reading and decoding packets (`Source::next`).
    capture: Duration,
    /// Assigning packets to sessions, and timeouts (`Assembler`).
    assembly: Duration,
    /// Counting sessions per source address (`SourceTracker`).
    sources: Duration,
    /// Handing sessions to the workers: in inference mode, a snapshot of the
    /// session on every packet.
    dispatch: Duration,
    /// The result consumer recording evidence into the profile store, and in
    /// inference mode rendering the live lines: its work, not its waiting.
    output: Duration,
    /// Rendering and printing the end-of-capture summary.
    summary: Duration,
    /// After the last packet: waiting for the workers and the consumer to
    /// finish what is queued. Wall time, not work.
    finish: Duration,
}

/// One table for the whole run, per packet read: the tool's own stages
/// (main thread, result consumer) and each method (worker threads). Stages
/// and methods are work; the threads run in parallel, so the work can add up
/// to more than the wall time.
fn render_timings(
    timings: &[MethodTiming],
    stages: &StageTimes,
    packets: u64,
    workers: usize,
    wall: Duration,
) -> String {
    let micros = |d: Duration| d.as_secs_f64() * 1e6;
    let per_packet = |d: Duration| if packets == 0 { 0.0 } else { micros(d) / packets as f64 };
    let row = |name: &str, thread: &str, runs: String, d: Duration, per_run: String| {
        format!(
            "{name:<16} {thread:<9} {runs:>9} {:>12.3} {per_run:>11} {:>12.3}\n",
            d.as_secs_f64() * 1e3,
            per_packet(d)
        )
    };
    let mut out = format!(
        "\n=== timings over {packets} packets: wall {:.0} ms ({:.3} µs/packet), {workers} workers ===\n",
        wall.as_secs_f64() * 1e3,
        per_packet(wall)
    );
    out.push_str(&format!(
        "{:<16} {:<9} {:>9} {:>12} {:>11} {:>12}\n",
        "stage", "thread", "runs", "total ms", "µs/run", "µs/packet"
    ));
    let tool = [
        ("capture", "main", stages.capture),
        ("assembly", "main", stages.assembly),
        ("sources", "main", stages.sources),
        // Every `sources` timing is taken inside a `dispatch` one; taken out
        // here so the two do not count it twice.
        ("dispatch", "main", stages.dispatch.saturating_sub(stages.sources)),
        ("output", "consumer", stages.output),
        ("summary", "main", stages.summary),
    ];
    let mut infrastructure = Duration::ZERO;
    for (name, thread, d) in tool {
        infrastructure += d;
        out.push_str(&row(name, thread, String::new(), d, String::new()));
    }
    let mut methods = Duration::ZERO;
    for timing in timings {
        methods += timing.total;
        let per_run = if timing.runs == 0 { 0.0 } else { micros(timing.total) / timing.runs as f64 };
        out.push_str(&row(&timing.name, "worker", timing.runs.to_string(), timing.total, format!("{per_run:.3}")));
    }
    out.push_str(&row("= infrastructure", "", String::new(), infrastructure, String::new()));
    out.push_str(&row("= methods", "", String::new(), methods, String::new()));
    out.push_str(&row("= all work", "", String::new(), infrastructure + methods, String::new()));
    out.push_str(&row("wait at end", "main", String::new(), stages.finish, String::new()));
    out.push_str(&row("wall", "", String::new(), wall, String::new()));
    out
}

fn submit(dispatcher: &Dispatcher, session: Session, is_final: bool) {
    dispatcher.submit(Job { session, is_final });
}

/// Hand finished sessions over for their last pass. All of them are counted
/// as ended before any is stamped, so sessions that end together (a scan's
/// probes timing out at once) each see the others' outcome.
fn finish(dispatcher: &Dispatcher, tracker: &mut SourceTracker, sessions: Vec<Session>, stages: &mut StageTimes) {
    let tracking = Instant::now();
    for session in &sessions {
        tracker.finished(session);
    }
    stages.sources += tracking.elapsed();
    for mut session in sessions {
        tracker.stamp(&mut session);
        submit(dispatcher, session, true);
    }
}

/// One line per observation as it comes off the source, at `--debug`/
/// `RUST_LOG=debug`. The TCP fields are the exact signal `f0p` matches
/// against, which is what makes this useful for "why didn't that session
/// fingerprint the way I expected" rather than just "traffic is flowing".
fn log_observation(observation: &Observation) {
    match &observation.tcp {
        Some(tcp) => tracing::debug!(
            source = %observation.source.addr,
            source_port = observation.source.port,
            destination = %observation.destination.addr,
            destination_port = observation.destination.port,
            transport = ?observation.transport,
            stage_hint = ?observation.stage_hint,
            payload_len = observation.payload.len(),
            ttl = tcp.ttl,
            ip_option_len = tcp.ip_option_len,
            quirks = ?tcp.quirks,
            window = tcp.window,
            mss = ?tcp.mss,
            window_scale = ?tcp.window_scale,
            sack_permitted = tcp.sack_permitted,
            timestamp = tcp.timestamp,
            options = ?tcp.option_order,
            "packet received"
        ),
        None => tracing::debug!(
            source = %observation.source.addr,
            source_port = observation.source.port,
            destination = %observation.destination.addr,
            destination_port = observation.destination.port,
            transport = ?observation.transport,
            stage_hint = ?observation.stage_hint,
            payload_len = observation.payload.len(),
            "packet received"
        ),
    }
}
