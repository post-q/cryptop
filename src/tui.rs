//! Drawing the view model with ratatui: header, table, footer.

use ratatui::layout::{Alignment, Constraint, Layout, Rect};
use ratatui::style::{Color, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Paragraph, Scrollbar, ScrollbarOrientation, ScrollbarState};

use crate::view::{
    ACCENT, AMBER, BG, BORDER, Cell, Distribution, MINT, MUTED, ModalContent, RED, ReportPanel,
    Rgb, SELECT, TEXT, ViewModel, Widths,
};

pub fn draw(f: &mut ratatui::Frame, vm: &ViewModel) {
    let area = f.area();
    // Deep charcoal background over the whole screen.
    f.render_widget(Block::default().style(Style::new().bg(color(BG))), area);

    let x = area.x.saturating_add(1);
    let width = area.width.saturating_sub(2);
    let mut y = area.y;

    // Header: application identity and runtime statistics, with a
    // blank line of breathing room under it.
    f.render_widget(Paragraph::new(line(&vm.header)), rect(x, y, width, 1));
    if vm.report.is_some() {
        // The audit body starts directly under the header: compact by
        // design, no breathing line.
        y += 1;
    } else {
        y += 2;
        f.render_widget(
            Paragraph::new(distribution_line(
                &vm.distribution,
                &vm.distribution_label,
                usize::from(width.saturating_sub(2 * x)),
            )),
            rect(x, y, width, 1),
        );
        y += 1;
    }
    f.render_widget(rule(width), rect(x, y, width, 1));
    y += 1;

    // Footer separator and footer leave the last two lines.
    let sep_y = area.y.saturating_add(area.height.saturating_sub(2));
    let body = rect(x, y, width, sep_y.saturating_sub(y));

    if let Some(panel) = &vm.report {
        draw_report_panel(f, panel, body);
    } else if let Some(needed) = vm.too_narrow {
        let message = Span::styled(
            format!("terminal too narrow: needs {needed} columns"),
            muted_on_bg(),
        );
        f.render_widget(Paragraph::new(Line::from(message)), body);
    } else {
        // Keep the last column for the scrollbar rail.
        let cols = body.width.saturating_sub(1);

        // The column header and every data row share the same column
        // constraints, so they always line up.
        let header_rect = rect(x, y, cols, 1);
        let rects = cells_area(header_rect, &vm.widths);
        for (i, cell) in vm.col_header.iter().enumerate() {
            f.render_widget(
                Paragraph::new(Span::styled(cell.text.as_str(), style(cell))),
                rects[i],
            );
        }

        let rows_y = y + 1;
        let end = (vm.top + vm.visible).min(vm.rows.len());
        for (i, row) in vm.rows[vm.top..end].iter().enumerate() {
            let row_rect = rect(x, rows_y + i as u16, cols, 1);
            if row.selected {
                // One continuous strip across the whole row.
                f.render_widget(
                    Block::default().style(Style::new().bg(color(SELECT))),
                    row_rect,
                );
            }
            let cells = row_cells(row);
            let rects = cells_area(row_rect, &vm.widths);
            // SRC is drawn last and may overflow into DEST: the
            // selected row shows the full address over the columns to
            // its right (see `view::SRC_MAX`). Everything else draws
            // into its own rect first, so the overlap covers it.
            for (i, (text, fg, right)) in cells.iter().enumerate() {
                if i == 1 {
                    continue;
                }
                let mut paragraph = Paragraph::new(Span::styled(
                    text.as_str(),
                    Style::new().fg(color(*fg)).bg(color(row_bg(row))),
                ));
                if *right {
                    paragraph = paragraph.alignment(Alignment::Right);
                }
                f.render_widget(paragraph, rects[i]);
            }
            let (src_text, src_fg, _) = &cells[1];
            let max_width = usize::from(cols).saturating_sub(usize::from(rects[1].x - row_rect.x));
            let src_width = src_text
                .chars()
                .count()
                .clamp(vm.widths.src, max_width.max(vm.widths.src))
                as u16;
            f.render_widget(
                Paragraph::new(Span::styled(
                    src_text.as_str(),
                    Style::new().fg(color(*src_fg)).bg(color(row_bg(row))),
                )),
                rect(rects[1].x, row_rect.y, src_width, 1),
            );
        }

        if vm.total > vm.visible {
            let mut state = ScrollbarState::new(vm.total)
                .position(vm.top)
                .viewport_content_length(vm.visible);
            let scrollbar = Scrollbar::new(ScrollbarOrientation::VerticalRight)
                .thumb_symbol("│")
                .style(Style::new().fg(color(MUTED)).bg(color(BG)))
                .thumb_style(Style::new().fg(color(ACCENT)).bg(color(BG)));
            f.render_stateful_widget(
                scrollbar,
                rect(
                    area.x + area.width - 1,
                    rows_y,
                    1,
                    vm.visible.min(vm.rows.len()) as u16,
                ),
                &mut state,
            );
        }
    }

    f.render_widget(rule(width), rect(x, sep_y, width, 1));
    f.render_widget(
        Paragraph::new(line(&vm.footer)),
        rect(x, sep_y + 1, width, 1),
    );
    // The modal goes last: it cleanly covers anything it overlaps.
    if let Some(content) = &vm.modal_view {
        draw_modal(f, content);
    }
}

/// The modal: dark panel with a rounded border, centred in the whole
/// viewport by ratatui's `centered`. The geometry was computed from
/// the current frame in the view model; nothing here is cached.
fn draw_modal(f: &mut ratatui::Frame, content: &ModalContent) {
    let viewport = f.area();
    let modal = if content.full {
        viewport
    } else {
        viewport.centered(
            ratatui::layout::Constraint::Length(content.w),
            ratatui::layout::Constraint::Length(content.h),
        )
    };

    // Erase the screen under the modal, then the panel on top. The
    // title stays at the top; the keyboard hint sits on the bottom
    // border and shows the scroll controls when they apply.
    f.render_widget(ratatui::widgets::Clear, modal);
    let hint = if content.scrollable {
        " ↑↓ scroll · Esc close "
    } else {
        " Esc close "
    };
    f.render_widget(
        Block::default()
            .borders(ratatui::widgets::Borders::ALL)
            .border_type(ratatui::widgets::BorderType::Rounded)
            .style(Style::new().bg(color(BG)))
            .border_style(Style::new().fg(color(BORDER)).bg(color(BG)))
            .title_top(Line::from(Span::styled(
                " detail ",
                Style::new().fg(color(MUTED)).bg(color(BG)),
            )))
            .title_bottom(
                Line::from(Span::styled(
                    hint,
                    Style::new().fg(color(MUTED)).bg(color(BG)),
                ))
                .right_aligned(),
            ),
        modal,
    );

    // The wrapped lines, windowed by the scroll offset.
    let inner_h = modal.height.saturating_sub(2) as usize;
    let start = content.scroll.min(content.lines.len());
    let end = (start + inner_h).min(content.lines.len());
    let lines: Vec<Line<'static>> = content.lines[start..end]
        .iter()
        .map(|l| {
            Line::from(
                l.spans
                    .iter()
                    .map(|s| {
                        let mut st = Style::new().fg(color(s.fg)).bg(color(BG));
                        if s.bold {
                            st = st.bold();
                        }
                        Span::styled(s.text.clone(), st)
                    })
                    .collect::<Vec<_>>(),
            )
        })
        .collect();
    f.render_widget(
        Paragraph::new(lines).style(Style::new().bg(color(BG))),
        ratatui::layout::Rect {
            x: modal.x + 1,
            y: modal.y + 1,
            width: modal.width.saturating_sub(2),
            height: modal.height.saturating_sub(2),
        },
    );
}

/// One row's cells as (text, fg, right-aligned): the selection
/// indicator first, then SRC, DEST, TLS, KX, CIPHER, LAST SEEN.
/// While the modal is open everything is muted and unemphasized.
fn row_cells(row: &crate::view::RowView) -> Vec<(String, Rgb, bool)> {
    let mut cells = Vec::with_capacity(row.cells.len() + 1);
    cells.push((
        if row.selected && !row.dim {
            "▌".to_string()
        } else {
            " ".to_string()
        },
        if row.selected && !row.dim { ACCENT } else { BG },
        false,
    ));
    for (i, cell) in row.cells.iter().enumerate() {
        let fg = if row.dim { MUTED } else { cell.fg };
        cells.push((cell.text.clone(), fg, i == 5));
    }
    cells
}

fn row_bg(row: &crate::view::RowView) -> Rgb {
    if row.selected && !row.dim { SELECT } else { BG }
}

/// The seven column rects, identical for the header and every row.
fn cells_area(row: Rect, widths: &Widths) -> Vec<Rect> {
    let constraints = [
        Constraint::Length(widths.indicator as u16),
        Constraint::Length(widths.src as u16),
        Constraint::Length(widths.dest as u16),
        Constraint::Length(widths.tls as u16),
        Constraint::Length(widths.kx as u16),
        Constraint::Length(widths.cipher as u16),
        Constraint::Length(widths.last_seen as u16),
    ];
    Layout::horizontal(constraints)
        .spacing(2)
        .split(row)
        .to_vec()
}

fn rect(x: u16, y: u16, width: u16, height: u16) -> Rect {
    Rect {
        x,
        y,
        width,
        height,
    }
}

fn line(cells: &[Cell]) -> Line<'_> {
    Line::from(cells.iter().map(span).collect::<Vec<_>>())
}

fn span(cell: &Cell) -> Span<'_> {
    Span::styled(cell.text.as_str(), style(cell))
}

fn style(cell: &Cell) -> Style {
    let mut style = Style::new().fg(color(cell.fg)).bg(color(BG));
    if cell.bold {
        style = style.bold();
    }
    if cell.italic {
        style = style.italic();
    }
    if cell.underline {
        style = style.underlined();
    }
    style
}

fn muted_on_bg() -> Style {
    Style::new().fg(color(MUTED)).bg(color(BG))
}

fn color(c: Rgb) -> Color {
    Color::Rgb(c.0, c.1, c.2)
}

fn rule(width: u16) -> Line<'static> {
    Line::from(Span::styled(
        "─".repeat(width as usize),
        Style::new().fg(color(BORDER)).bg(color(BG)),
    ))
}

/// Compact distribution of key-exchange types over aggregated rows,
/// labelled with its measurement basis. The bar is a fixed 24 cells
/// (only shrinking when the label needs the room, so the text is
/// never clipped); its segments always span that full width and show
/// the current shares, even when little data has arrived.
///
/// The report-mode body: a deliberately compact audit panel. Summary
/// counters with their observation windows, a per-key-exchange table
/// on a fixed 0–100% bar scale, the class legend, and storage pinned
/// to the bottom of the terminal as operational metadata. No rows, no
/// selection, no scrollbar at any domain count.
fn draw_report_panel(f: &mut ratatui::Frame, panel: &ReportPanel, area: Rect) {
    use crate::view::{fmt_bytes, fmt_thousands};
    let muted = |s: &str| Span::styled(s.to_string(), muted_on_bg());
    let styled =
        |s: &str, fg: Rgb| Span::styled(s.to_string(), Style::new().fg(color(fg)).bg(color(BG)));
    let pad = |s: &str, w: usize| {
        let n = s.chars().count();
        format!("{s}{}", " ".repeat(w.saturating_sub(n)))
    };
    let ralign = |s: &str, w: usize| {
        let n = s.chars().count();
        format!("{}{}", " ".repeat(w.saturating_sub(n)), s)
    };
    let width = area.width as usize;
    let mut lines: Vec<Line<'static>> = Vec::new();

    // Summary. The windows differ and say so: connections count this
    // session, domains accumulate across runs (chunks are replayed).
    let rate = panel
        .rate
        .filter(|r| *r > 0)
        .map(|r| format!(" (+{}/min)", fmt_thousands(r)))
        .unwrap_or_default();
    lines.push(Line::from(vec![
        muted(" "),
        muted("Connections"),
        styled(&format!("{:>9}", fmt_thousands(panel.records)), TEXT),
        muted(" (session)"),
        muted(&rate),
        muted("      "),
        muted("Known domains"),
        styled(&format!("{:>7}", fmt_thousands(panel.domains)), TEXT),
        muted(" (all time)"),
    ]));
    lines.push(Line::from(""));

    // Column widths: the name column fits the longest group in full
    // whenever the terminal allows it; the bar scales with the width
    // but keeps one consistent 0–100% scale for every row.
    let count_w = panel
        .kx_rows
        .iter()
        .map(|r| fmt_thousands(r.conns).len())
        .max()
        .unwrap_or(5)
        .max(5);
    let name_max = panel
        .kx_rows
        .iter()
        .map(|r| r.kx.chars().count())
        .max()
        .unwrap_or(11)
        .max(11);
    // Line shape: " " name " " bar "  " count "  " share(6).
    const FIXED: usize = 1 + 1 + 2 + 2 + 6;
    let bar_w = width
        .saturating_sub(FIXED + name_max + count_w)
        .clamp(8, 40);
    let name_w = name_max.min(width.saturating_sub(FIXED + bar_w + count_w));
    lines.push(Line::from(vec![
        muted(" "),
        muted(&pad("Key exchange", name_w)),
        muted(" "),
        muted(&pad("Distribution", bar_w)),
        muted("  "),
        muted(&ralign("Count", count_w)),
        muted("  "),
        muted(&ralign("Share", 6)),
    ]));
    let total = panel.records.max(1);
    for row in &panel.kx_rows {
        let permille = row.conns * 1000 / total;
        let share = format!("{}.{:01}%", permille / 10, permille % 10);
        // 0–100% scale: share × bar width, rounded; at least one
        // block for any group present.
        let blocks = (row.conns * bar_w as u64 / total) as usize;
        let blocks = blocks.max(1).min(bar_w);
        let bar = "█".repeat(blocks);
        lines.push(Line::from(vec![
            muted(" "),
            styled(&pad(&crate::view::cut(&row.kx, name_w), name_w), row.fg),
            muted(" "),
            styled(&pad(&bar, bar_w), row.fg),
            muted("  "),
            styled(&ralign(&fmt_thousands(row.conns), count_w), TEXT),
            muted("  "),
            styled(&ralign(&share, 6), TEXT),
        ]));
    }
    if panel.more_groups > 0 {
        lines.push(Line::from(vec![
            muted(" "),
            muted(&format!("+ {} more key-exchange groups", panel.more_groups)),
        ]));
    }
    lines.push(Line::from(""));
    lines.push(Line::from(vec![
        muted(" "),
        styled("■", AMBER),
        muted(" Classical   "),
        styled("■", MINT),
        muted(" Hybrid"),
    ]));

    // Storage is operational metadata: pinned to the bottom two rows,
    // under whatever the body shows, just above the footer rule.
    let mut storage = vec![
        muted(" "),
        muted("Storage"),
        styled(&format!("{:>10}", fmt_bytes(panel.storage_bytes)), TEXT),
        muted(" · Pending "),
        styled(&fmt_thousands(panel.dirty as u64), TEXT),
        muted(" · Next save "),
        styled(panel.next_save.as_deref().unwrap_or("—"), TEXT),
    ];
    if let Some(error) = &panel.error {
        storage.push(muted(" · "));
        storage.push(styled(error, RED));
    }
    let storage_y = area.y + area.height.saturating_sub(2);
    let main_h = storage_y.saturating_sub(area.y);
    if main_h > 0 {
        f.render_widget(
            Paragraph::new(lines),
            rect(area.x, area.y, area.width, main_h),
        );
    }
    f.render_widget(
        Paragraph::new(Line::from(storage)),
        rect(area.x, storage_y, area.width, 1),
    );
    f.render_widget(
        Paragraph::new(Line::from(vec![
            muted(" "),
            muted(&crate::view::cut(&panel.dir, width.saturating_sub(2))),
        ])),
        rect(area.x, storage_y + 1, area.width, 1),
    );
}

fn distribution_line(d: &Distribution, label: &str, width: usize) -> Line<'static> {
    let total = d.total();
    let muted = muted_on_bg();
    if total == 0 {
        let empty = if label.contains("domains") {
            "no domains observed yet"
        } else {
            "no key-exchange groups observed"
        };
        return Line::from(Span::styled(empty, muted));
    }
    let text = format!(
        "{} · Post-quantum {} ({}) · Classical {} ({}) · Other {} ({})",
        label,
        d.hybrid,
        share(d.hybrid, total),
        d.classical,
        share(d.classical, total),
        d.other,
        share(d.other, total),
    );
    // " ", bar, two spaces, then the text.
    let bar = width.saturating_sub(text.chars().count() + 3).min(24);
    let hybrid = d.hybrid * bar / total;
    let classical = d.classical * bar / total;
    let other = bar - hybrid - classical;
    let mut spans = vec![Span::raw(" ")];
    if hybrid > 0 {
        spans.push(Span::styled(
            "█".repeat(hybrid),
            Style::new().fg(color(MINT)).bg(color(BG)),
        ));
    }
    if classical > 0 {
        spans.push(Span::styled(
            "█".repeat(classical),
            Style::new().fg(color(AMBER)).bg(color(BG)),
        ));
    }
    if other > 0 {
        spans.push(Span::styled(
            "█".repeat(other),
            Style::new().fg(color(BORDER)).bg(color(BG)),
        ));
    }
    spans.push(Span::raw("  "));
    spans.push(Span::styled(text, muted));
    Line::from(spans)
}

/// Share of `part` of `total` as a percentage string, one decimal.
fn share(part: usize, total: usize) -> String {
    let tenths = (part * 1000 + total / 2) / total;
    format!("{}.{:01}%", tenths / 10, tenths % 10)
}
