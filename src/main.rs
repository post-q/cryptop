//! cryptop: a terminal table of TLS key exchanges from a Zeek JSON ssl.log.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use clap::Parser;
use crossterm::event::{Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};

use cryptop::app::{App, Key};
use cryptop::cli::Cli;
use cryptop::tui;

fn main() -> ExitCode {
    let cli = Cli::parse();

    // Fail before the terminal is changed.
    if let Err(e) = std::fs::File::open(&cli.log) {
        eprintln!("error: cannot read {}: {}", cli.log.display(), e);
        return ExitCode::from(1);
    }

    let mut app = App::new(cli.log.clone(), cli.interval);
    app.poll();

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
    let mut deadline = Instant::now() + interval;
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
        let timeout = deadline.saturating_duration_since(Instant::now());
        if crossterm::event::poll(timeout).unwrap_or(false) {
            if let Ok(event) = crossterm::event::read() {
                match event {
                    Event::Key(key) if key.kind == KeyEventKind::Press => {
                        let key = map_key(&key);
                        if key == Key::Quit {
                            break;
                        }
                        dirty |= app.on_key(key, page);
                    }
                    // The wheel moves the selection three rows per
                    // notch; the table scrolls with it.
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
                        _ => {}
                    },
                    Event::Resize(..) => dirty = true,
                    _ => {}
                }
            }
        }

        if Instant::now() >= deadline {
            deadline = Instant::now() + interval;
            dirty |= app.poll();
        }
    }

    // Mouse capture must be disabled explicitly before the terminal
    // is restored.
    let _ = crossterm::execute!(std::io::stdout(), crossterm::event::DisableMouseCapture);
    ratatui::restore();
    ExitCode::SUCCESS
}

fn width_of(term: &ratatui::DefaultTerminal) -> usize {
    term.size().map(|s| s.width as usize).unwrap_or(80)
}

fn map_key(key: &KeyEvent) -> Key {
    match key.code {
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => Key::Quit,
        KeyCode::Char('q') | KeyCode::Char('Q') => Key::Quit,
        KeyCode::Char('b') | KeyCode::Char('B') => Key::Mask,
        KeyCode::Char('f') | KeyCode::Char('F') => Key::Filter,
        KeyCode::Up => Key::Up,
        KeyCode::Down => Key::Down,
        KeyCode::PageUp => Key::PgUp,
        KeyCode::PageDown => Key::PgDn,
        KeyCode::Home => Key::Home,
        KeyCode::End => Key::End,
        KeyCode::Enter => Key::Enter,
        KeyCode::Esc => Key::Esc,
        _ => Key::Other,
    }
}
