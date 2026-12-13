//! cryptop: a terminal table of TLS key exchanges from a Zeek JSON ssl.log.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use clap::Parser;
use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use cryptop::app::{App, Key};
use cryptop::cli::Cli;
use cryptop::tui;

/// Set by the SIGTERM/SIGINT handler. The embedded Zeek runtime installs
/// its own handlers during setup, whose run-loop flag nothing consumes
/// here, so cryptop must re-arm its own after the sensor starts.
static TERMINATED: AtomicBool = AtomicBool::new(false);

extern "C" fn on_termination_signal(_: i32) {
    TERMINATED.store(true, Ordering::SeqCst);
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    // The bench harness drives report mode through the environment so
    // the container build needs no CLI change (see tools/smoke).
    let report = cli.report || std::env::var_os("CRYPTOPI_REPORT").is_some();

    let mut app = match &cli.log {
        None => {
            // Capture mode: needs the embedded Zeek sensor.
            match build_sensor_app(&cli) {
                Ok(app) => app,
                Err(e) => {
                    eprintln!("error: {e}");
                    return ExitCode::from(1);
                }
            }
        }
        Some(log) => {
            // Fail before the terminal is changed.
            if let Err(e) = std::fs::File::open(log) {
                eprintln!("error: cannot read {}: {}", log.display(), e);
                return ExitCode::from(1);
            }
            App::new(log.clone(), cli.interval)
        }
    };

    if report {
        let dir = cli
            .dir
            .clone()
            .or_else(|| std::env::var_os("CRYPTOPI_REPORT_DIR").map(PathBuf::from))
            .unwrap_or_else(default_report_dir);
        app.enable_report(dir);
    }

    // Log mode reads the existing content once, after report mode has
    // been enabled so the store sees it.
    if cli.log.is_some() {
        app.poll();
    }

    // ratatui::init enters the alternate screen and raw mode and
    // installs a panic hook that restores the terminal. Mouse capture
    // is enabled on top; the panic hook below disables it first, so a
    // panic never leaves the terminal capturing the mouse.
    let mut term = ratatui::init();
    crossterm::execute!(std::io::stdout(), crossterm::event::EnableMouseCapture)
        .expect("enable mouse capture");
    let previous_hook = std::panic::take_hook();
    std::panic::set_hook(Box::new(move |info| {
        let _ = crossterm::execute!(std::io::stdout(), crossterm::event::DisableMouseCapture);
        previous_hook(info);
    }));
    let interval = Duration::from_secs(cli.interval);
    // Re-arm after Zeek's setup, which installs its own handlers.
    unsafe {
        let handler = on_termination_signal as extern "C" fn(i32);
        libc::signal(libc::SIGTERM, handler as libc::sighandler_t);
        libc::signal(libc::SIGINT, handler as libc::sighandler_t);
    }
    #[cfg(feature = "stats")]
    let stats_enabled = std::env::var_os("CRYPTOPI_STATS").is_some();
    #[cfg(feature = "stats")]
    let stats_started = Instant::now();
    #[cfg(feature = "stats")]
    let (mut prev_total, mut prev_dropped) = (
        cryptop::sensor::zeek::ffi::records_total(),
        cryptop::sensor::zeek::ffi::dropped(),
    );
    let mut deadline = Instant::now() + interval;
    // For double-click detection: last left click's position and time.
    let mut last_click: Option<((u16, u16), Instant)> = None;
    let mut height = 24usize;
    // The number of visible table rows; PgUp/PgDn move one page of it.
    let mut page = 1usize;
    let mut dirty = true;

    loop {
        if dirty {
            if let Ok(size) = term.size() {
                height = size.height as usize;
            }
            let vm = app.view_model(width_of(&term), height);
            page = vm.visible.max(1);
            let _ = term.draw(|frame| tui::draw(frame, &vm));
            dirty = false;
        }

        // Wait for a key or for the next poll, whichever comes first.
        // The short cap bounds the latency of a termination signal:
        // with SA_RESTART an interrupted poll restarts with its full
        // timeout again.
        let timeout = deadline
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(250));
        if TERMINATED.load(Ordering::SeqCst) {
            break;
        }

        if crossterm::event::poll(timeout).unwrap_or(false) {
            if let Ok(event) = crossterm::event::read() {
                match event {
                    Event::Key(key) if key.kind == KeyEventKind::Press => {
                        let key = map_key(&key, app.filter_editing());
                        if key == Key::Quit {
                            break;
                        }
                        dirty |= app.on_key(key, page);
                    }
                    // The wheel moves the selection three rows per
                    // notch (or scrolls the modal body); the table
                    // scrolls with it. A left click selects the row
                    // clicked; a second click at the same cell within
                    // half a second toggles the detail modal.
                    Event::Mouse(mouse) => match mouse.kind {
                        crossterm::event::MouseEventKind::ScrollUp => {
                            for _ in 0..3 {
                                dirty |= app.on_key(Key::Up, page);
                            }
                        }
                        crossterm::event::MouseEventKind::ScrollDown => {
                            for _ in 0..3 {
                                dirty |= app.on_key(Key::Down, page);
                            }
                        }
                        crossterm::event::MouseEventKind::Down(
                            crossterm::event::MouseButton::Left,
                        ) => {
                            let pos = (mouse.column, mouse.row);
                            let double = last_click.take().is_some_and(|(p, t)| {
                                p == pos && t.elapsed() < Duration::from_millis(500)
                            });
                            last_click = Some((pos, Instant::now()));
                            dirty |= app.on_key(
                                if double {
                                    Key::Space
                                } else {
                                    Key::Click(mouse.row)
                                },
                                page,
                            );
                        }
                        _ => {}
                    },
                    Event::Resize(..) => dirty = true,
                    _ => {}
                }
            }
        }

        // Drain and ingest run on every loop iteration (the event poll
        // below caps the iteration at 250 ms): the shim queue is bounded
        // and would overflow with one zeek log burst between render
        // ticks.
        dirty |= app.poll();
        if Instant::now() >= deadline {
            deadline = Instant::now() + interval;
            #[cfg(feature = "stats")]
            if stats_enabled {
                let total = cryptop::sensor::zeek::ffi::records_total();
                let dropped = cryptop::sensor::zeek::ffi::dropped();
                eprintln!(
                    "stats up={:.0} records={} dropped={}",
                    stats_started.elapsed().as_secs_f64(),
                    total - prev_total,
                    dropped - prev_dropped
                );
                prev_total = total;
                prev_dropped = dropped;
            }
        }
    }

    // Persist pending first sights before the run ends: every run
    // shorter than the flush interval otherwise loses its domains
    // from the all-time count.
    app.flush_on_exit();

    // Mouse capture must be disabled explicitly before the terminal
    // is restored.
    let _ = crossterm::execute!(std::io::stdout(), crossterm::event::DisableMouseCapture);
    ratatui::restore();
    ExitCode::SUCCESS
}

fn width_of(term: &ratatui::DefaultTerminal) -> usize {
    term.size().map(|s| s.width as usize).unwrap_or(80)
}

/// Report-mode storage default: under the XDG state home, a directory
/// of its own so `--dir` overrides stay clean.
fn default_report_dir() -> PathBuf {
    let base = match std::env::var_os("XDG_STATE_HOME") {
        Some(p) if !p.is_empty() && Path::new(&p).is_absolute() => PathBuf::from(p),
        _ => dirs_home().join(".local/state"),
    };
    base.join("cryptop/pq-audit")
}

fn dirs_home() -> PathBuf {
    std::env::var_os("HOME")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("/"))
}

/// Capture mode: validates interface + privileges, starts the embedded
/// Zeek sensor, waits for it to reach a definite state, and hands it to
/// the app. Without the `embedded-zeek` feature this is a clean error.
#[cfg(feature = "embedded-zeek")]
fn build_sensor_app(cli: &Cli) -> Result<App, String> {
    use cryptop::sensor::zeek::{self, Sensor};

    let interface = match &cli.capture_if {
        Some(name) => name.clone(),
        None => zeek::first_interface().ok_or("no non-loopback interface available for capture")?,
    };
    let scripts = zeek::scripts_dir();
    let sensor = Sensor::start(&interface, None, &scripts)
        .map_err(|e| format!("capture on {interface}: {e}"))?;
    // Zeek's scriptland init takes a few seconds; a setup failure has
    // surfaced by then.
    if zeek::wait_started(&sensor, std::time::Duration::from_secs(30)) == zeek::STATUS_FAILED {
        let message = cryptop::sensor::zeek::ffi::error();
        return Err(format!("capture on {interface} failed: {message}"));
    }
    Ok(App::with_sensor(Box::new(sensor), cli.interval))
}

#[cfg(not(feature = "embedded-zeek"))]
fn build_sensor_app(_cli: &Cli) -> Result<App, String> {
    Err(
        "live capture requires building with --features embedded-zeek; \
         use -l <ssl.log> instead"
            .to_string(),
    )
}

fn map_key(key: &KeyEvent, editing: bool) -> Key {
    match key.code {
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => Key::Quit,
        // While the filter prompt is open, printable characters go
        // into the filter instead of the shortcuts.
        KeyCode::Enter if editing => Key::Enter,
        KeyCode::Backspace if editing => Key::Backspace,
        KeyCode::Char(c) if editing => Key::Char(c),
        KeyCode::Char('q') | KeyCode::Char('Q') => Key::Quit,
        KeyCode::Char('b') | KeyCode::Char('B') => Key::Mask,
        KeyCode::Char('f') | KeyCode::Char('F') => Key::Filter,
        KeyCode::Up => Key::Up,
        KeyCode::Down => Key::Down,
        KeyCode::PageUp => Key::PgUp,
        KeyCode::PageDown => Key::PgDn,
        KeyCode::Home => Key::Home,
        KeyCode::End => Key::End,
        KeyCode::Char(' ') => Key::Space,
        KeyCode::Esc => Key::Esc,
        _ => Key::Other,
    }
}
