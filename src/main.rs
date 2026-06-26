// ptraff - per-process outbound connection monitor with bandwidth history.

mod collect;
mod dns;
mod model;
mod ui;

use anyhow::Context;
use ratatui::crossterm::event::{self, Event, KeyEventKind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

const USAGE: &str = "\
ptraff - show which processes talk to which hosts, with rates and totals

usage: ptraff [options]

options:
  -i, --interval SECS      sampling interval (default 1.0, min 0.2)
      --ascii              ASCII sparklines instead of unicode blocks
      --border-color HEX   frame color as RRGGBB (default b1b9f9, the
                           Claude Code dark theme accent)
      --no-dns             do not reverse-resolve remote addresses
      --include-preexisting  credit bytes transferred before startup
                           (socket lifetime counters) to the totals
  -h, --help               show this help
  -V, --version            show version

run as root (sudo ptraff) to attribute other users' and system
processes; unprivileged runs see their own processes only.";

struct Args {
    interval: Duration,
    ascii: bool,
    border_rgb: (u8, u8, u8),
    no_dns: bool,
    include_preexisting: bool,
}

/// Accepts RRGGBB with or without a leading '#'.
fn parse_hex_color(s: &str) -> Option<(u8, u8, u8)> {
    let s = s.strip_prefix('#').unwrap_or(s);
    if s.len() != 6 || !s.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    let v = u32::from_str_radix(s, 16).ok()?;
    Some(((v >> 16) as u8, (v >> 8) as u8, v as u8))
}

fn parse_args() -> Result<Args, String> {
    let mut args = Args {
        interval: Duration::from_secs(1),
        ascii: false,
        border_rgb: (0xb1, 0xb9, 0xf9), // Claude Code dark theme accent
        no_dns: false,
        include_preexisting: false,
    };
    let mut it = std::env::args().skip(1);
    while let Some(a) = it.next() {
        match a.as_str() {
            "-i" | "--interval" => {
                let v = it.next().ok_or("missing value for --interval")?;
                let secs: f64 = v.parse().map_err(|_| format!("bad interval: {v}"))?;
                if !(0.2..=3600.0).contains(&secs) {
                    return Err("interval must be between 0.2 and 3600 seconds".into());
                }
                args.interval = Duration::from_secs_f64(secs);
            }
            "--ascii" => args.ascii = true,
            "--border-color" => {
                let v = it.next().ok_or("missing value for --border-color")?;
                args.border_rgb = parse_hex_color(&v)
                    .ok_or_else(|| format!("bad color (want RRGGBB): {v}"))?;
            }
            "--no-dns" => args.no_dns = true,
            "--include-preexisting" => args.include_preexisting = true,
            "-h" | "--help" => {
                println!("{USAGE}");
                std::process::exit(0);
            }
            "-V" | "--version" => {
                println!("ptraff {}", env!("CARGO_PKG_VERSION"));
                std::process::exit(0);
            }
            other => return Err(format!("unknown option: {other}")),
        }
    }
    Ok(args)
}

fn main() -> anyhow::Result<()> {
    let args = match parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("ptraff: {e}\n\n{USAGE}");
            std::process::exit(2);
        }
    };

    let euid = unsafe { libc::geteuid() };
    let mut collector = collect::Collector::new()
        .context("cannot open NETLINK_SOCK_DIAG socket (kernel too old or seccomp?)")?;
    let resolver = dns::Resolver::new(!args.no_dns);
    let mut model = model::Model::new(args.include_preexisting);

    // Seed baselines before the UI starts so the first visible rates are
    // real deltas. Infinite elapsed time turns the seed rates into zero.
    model.update(
        collector.sample().context("initial socket sample failed")?,
        f64::INFINITY,
    );

    // External termination (kill, SIGINT from outside the terminal) must
    // also restore the terminal; Ctrl+C itself arrives as a key event in
    // raw mode and is handled in the loop.
    let stop = Arc::new(AtomicBool::new(false));
    signal_hook::flag::register(signal_hook::consts::SIGTERM, Arc::clone(&stop))?;
    signal_hook::flag::register(signal_hook::consts::SIGINT, Arc::clone(&stop))?;

    let (r, g, b) = args.border_rgb;
    let mut app = ui::App::new(
        args.ascii,
        ratatui::style::Color::Rgb(r, g, b),
        euid,
        collector.users(),
    );

    // ratatui::init installs a panic hook that restores the terminal.
    let mut terminal = ratatui::init();
    let result = run(
        &mut terminal,
        &mut app,
        &mut model,
        &mut collector,
        &resolver,
        &args,
        &stop,
    );
    ratatui::restore();
    result
}

fn run(
    terminal: &mut ratatui::DefaultTerminal,
    app: &mut ui::App,
    model: &mut model::Model,
    collector: &mut collect::Collector,
    resolver: &dns::Resolver,
    args: &Args,
    stop: &AtomicBool,
) -> anyhow::Result<()> {
    let mut last_sample = Instant::now();
    let mut next_sample = last_sample + args.interval;
    let mut needs_draw = true;
    let mut last_draw = Instant::now() - Duration::from_secs(1);

    loop {
        if stop.load(Ordering::Relaxed) {
            return Ok(());
        }

        let now = Instant::now();
        if now >= next_sample {
            let elapsed = now.duration_since(last_sample).as_secs_f64().max(1e-3);
            last_sample = now;
            while next_sample <= now {
                next_sample += args.interval;
            }
            // Sampling continues while paused so totals stay truthful; only
            // the display refresh is frozen.
            let samples = collector.sample().context("socket sampling failed")?;
            model.update(samples, elapsed);
            if !app.paused {
                needs_draw = true;
            }
        }

        if needs_draw && last_draw.elapsed() >= Duration::from_millis(100) {
            terminal.draw(|f| ui::draw(f, app, model, resolver))?;
            last_draw = Instant::now();
            needs_draw = false;
        }

        let wait = next_sample
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(100));
        if event::poll(wait)? {
            match event::read()? {
                Event::Key(k) if k.kind == KeyEventKind::Press => {
                    match ui::handle_key(app, k) {
                        ui::Action::Quit => return Ok(()),
                        ui::Action::ClearDead => model.clear_dead(),
                        ui::Action::None => {}
                    }
                    needs_draw = true;
                }
                Event::Resize(_, _) => needs_draw = true,
                _ => {}
            }
        }
    }
}
