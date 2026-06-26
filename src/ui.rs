// TUI rendering and key handling.

use crate::collect::{proc_detail, ProcDetail, PROTO_UDP};
use crate::dns::Resolver;
use crate::model::{
    humanize, humanize_rate, DestKey, GroupId, Model, Sort, SparkSrc, ViewOpts,
};
use ratatui::crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::symbols::border;
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Row, Table, TableState};
use ratatui::Frame;

// Used for the help overlay in --ascii mode so every cell stays ASCII.
const ASCII_BORDER: border::Set = border::Set {
    top_left: "+",
    top_right: "+",
    bottom_left: "+",
    bottom_right: "+",
    vertical_left: "|",
    vertical_right: "|",
    horizontal_top: "-",
    horizontal_bottom: "-",
};
use std::collections::{HashMap, HashSet};
use std::time::Instant;

// Sparkline cells, lowest to highest. Unicode block elements are the one
// place non-ASCII output is used (explicitly requested); --ascii swaps in
// the plain ramp.
const SPARK_BLOCKS: [&str; 8] = [
    "\u{2581}", "\u{2582}", "\u{2583}", "\u{2584}", "\u{2585}", "\u{2586}", "\u{2587}", "\u{2588}",
];
const SPARK_ASCII: [&str; 8] = [".", ":", "-", "=", "+", "*", "#", "@"];

// Gradient thresholds in bytes/sec: green below, yellow in between, red above.
const GRADIENT_GREEN_MAX: f32 = 100_000.0;
const GRADIENT_YELLOW_MAX: f32 = 2_000_000.0;

const NAME_MIN: u16 = 26;
const NAME_MAX: u16 = 64;
const CONNS_W: u16 = 5;
const NUM_W: u16 = 8;
const COL_SPACING: u16 = 1;
const MIN_SPARK_W: u16 = 10;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RowRef {
    Group(GroupId),
    Dest(GroupId, DestKey),
}

pub enum Action {
    None,
    Quit,
    ClearDead,
}

pub struct App {
    pub ascii: bool,
    pub border_color: Color,
    pub euid: u32,
    pub users: HashMap<u32, String>,
    pub start: Instant,
    pub selected: usize,
    pub selected_ref: Option<RowRef>,
    pub expanded: HashSet<GroupId>,
    pub split_pids: bool,
    pub include_inbound: bool,
    pub hide_loopback: bool,
    pub sort: Sort,
    pub spark: SparkSrc,
    pub filter: String,
    pub filter_editing: bool,
    pub paused: bool,
    pub show_help: bool,
    pub show_detail: bool,
    pub detail_scroll: u16,
    pub flat: Vec<RowRef>,
    pub table_state: TableState,
}

impl App {
    pub fn new(ascii: bool, border_color: Color, euid: u32, users: HashMap<u32, String>) -> Self {
        Self {
            ascii,
            border_color,
            euid,
            users,
            start: Instant::now(),
            selected: 0,
            selected_ref: None,
            expanded: HashSet::new(),
            split_pids: false,
            include_inbound: false,
            hide_loopback: false,
            sort: Sort::Total,
            spark: SparkSrc::Sum,
            filter: String::new(),
            filter_editing: false,
            paused: false,
            show_help: false,
            show_detail: false,
            detail_scroll: 0,
            flat: Vec::new(),
            table_state: TableState::default(),
        }
    }

    fn username(&self, uid: u32) -> String {
        self.users
            .get(&uid)
            .cloned()
            .unwrap_or_else(|| format!("uid{uid}"))
    }
}

struct Columns {
    name_w: u16,
    show_totals: bool,
    spark_w: u16, // 0 = hidden
}

/// `want_name` is the widest full label currently on screen; the name
/// column grows to fit it (within NAME_MIN..NAME_MAX) before the sparkline
/// gets the remainder. Readable hostnames take priority over history depth.
fn plan_columns(width: u16, want_name: u16) -> Columns {
    // conns + 2 rate columns are always shown
    let fixed = CONNS_W + 2 * NUM_W + 3 * COL_SPACING;
    let with_totals = fixed + 2 * (NUM_W + COL_SPACING);
    let show_totals = width >= NAME_MIN + with_totals;
    let fixed_used = if show_totals { with_totals } else { fixed };
    let avail_for_name = width.saturating_sub(fixed_used).max(NAME_MIN);
    let name_w = want_name.clamp(NAME_MIN, NAME_MAX).min(avail_for_name);
    let used = fixed_used + name_w;
    let spark_w = if width >= used + COL_SPACING + MIN_SPARK_W {
        width - used - COL_SPACING
    } else {
        0
    };
    Columns {
        name_w,
        show_totals,
        spark_w,
    }
}

/// Compose a row label so that suffix markers (port, /udp, pid count,
/// "(x)") survive column truncation: the middle (host or process name) is
/// shortened around ".." instead, keeping both the start and the end so the
/// registrable domain stays visible ("ec2-44-..amazonaws.com:443").
fn fit_label(prefix: &str, middle: &str, suffix: &str, width: usize) -> String {
    let fixed = prefix.chars().count() + suffix.chars().count();
    let avail = width.saturating_sub(fixed);
    let mlen = middle.chars().count();
    if mlen <= avail {
        return format!("{prefix}{middle}{suffix}");
    }
    let keep = avail.saturating_sub(2);
    let head = keep * 2 / 5;
    let tail = keep - head;
    let h: String = middle.chars().take(head).collect();
    let t: String = middle.chars().skip(mlen - tail).collect();
    format!("{prefix}{h}..{t}{suffix}")
}

fn spark_line(values: &[f32], ascii: bool) -> Line<'static> {
    let cells = if ascii { &SPARK_ASCII } else { &SPARK_BLOCKS };
    let max = values.iter().cloned().fold(0.0f32, f32::max);
    if max <= 0.0 {
        return Line::raw("");
    }
    let green = Style::new().fg(Color::Green);
    let yellow = Style::new().fg(Color::Yellow);
    let red = Style::new().fg(Color::Red);
    let spans: Vec<Span<'static>> = values
        .iter()
        .map(|&v| {
            if v <= 0.0 {
                Span::raw(" ")
            } else {
                let lvl = (((v / max) * 8.0).ceil() as usize).clamp(1, 8) - 1;
                let style = if v < GRADIENT_GREEN_MAX {
                    green
                } else if v < GRADIENT_YELLOW_MAX {
                    yellow
                } else {
                    red
                };
                Span::styled(cells[lvl], style)
            }
        })
        .collect();
    Line::from(spans)
}

fn fmt_secs(total: u64) -> String {
    format!(
        "{:02}:{:02}:{:02}",
        total / 3600,
        (total % 3600) / 60,
        total % 60
    )
}

struct RowSpec<'a> {
    prefix: &'static str,
    middle: &'a str,
    suffix: String,
    style: Style,
    conns: u32,
    has_counters: bool,
    tx_rate: f64,
    rx_rate: f64,
    tx_total: u64,
    rx_total: u64,
    spark: &'a [f32],
}

pub fn draw(f: &mut Frame, app: &mut App, model: &Model, resolver: &Resolver) {
    let border_style = Style::new().fg(app.border_color);
    let mut frame_block = Block::new()
        .borders(Borders::ALL)
        .title(" ptraff ")
        .title_style(border_style.add_modifier(Modifier::BOLD))
        .border_style(border_style);
    if app.ascii {
        frame_block = frame_block.border_set(ASCII_BORDER);
    }
    let inner = frame_block.inner(f.area());
    f.render_widget(frame_block, f.area());

    let [header_area, table_area, footer_area] = Layout::vertical([
        Constraint::Length(2),
        Constraint::Min(3),
        Constraint::Length(1),
    ])
    .areas(inner);

    // The view is built with the widest sparkline this terminal could show
    // (minimum name column); after the real name width is known from the
    // labels, each row's spark window is trimmed from the front (oldest).
    let spark_seed = plan_columns(table_area.width, NAME_MIN).spark_w;
    let view = model.build_view(
        &ViewOpts {
            split_pids: app.split_pids,
            include_inbound: app.include_inbound,
            hide_loopback: app.hide_loopback,
            filter: app.filter.clone(),
            sort: app.sort,
            spark: app.spark,
            spark_w: spark_seed as usize,
        },
        |ip| resolver.lookup(ip),
    );

    // Pass 1: flatten groups (and dests of expanded groups) into row specs,
    // tracking the widest full label so the name column can fit it.
    let mut flat: Vec<RowRef> = Vec::new();
    let mut specs: Vec<RowSpec> = Vec::new();
    let mut want_name: u16 = 0;
    let group_style = Style::new().add_modifier(Modifier::BOLD);
    let dead_style = Style::new().fg(Color::DarkGray);
    let dead_group_style = dead_style.add_modifier(Modifier::BOLD);

    for g in &view {
        let expanded = app.expanded.contains(&g.id);
        let mut suffix = String::new();
        if let Some(pid) = g.pid {
            suffix.push_str(&format!(" [{pid}]"));
        } else if g.pids > 1 {
            suffix.push_str(&format!(" x{}", g.pids));
        }
        if g.unattributed || g.uid != app.euid {
            suffix.push_str(&format!(" ({})", app.username(g.uid)));
        }
        if g.dead {
            suffix.push_str(" (x)"); // all connections closed; distinct from the xN pid count
        }
        specs.push(RowSpec {
            prefix: if expanded { "v " } else { "> " },
            middle: &g.label,
            suffix,
            style: if g.dead { dead_group_style } else { group_style },
            conns: g.conns,
            has_counters: true,
            tx_rate: g.tx_rate,
            rx_rate: g.rx_rate,
            tx_total: g.tx_total,
            rx_total: g.rx_total,
            spark: &g.spark,
        });
        flat.push(RowRef::Group(g.id.clone()));
        if !expanded {
            continue;
        }
        for d in &g.dests {
            specs.push(RowSpec {
                prefix: if d.inbound { "    <- " } else { "    " },
                middle: &d.label,
                suffix: if d.dead { " (x)".to_string() } else { String::new() },
                style: if d.dead { dead_style } else { Style::new() },
                conns: d.conns,
                has_counters: d.has_counters,
                tx_rate: d.tx_rate,
                rx_rate: d.rx_rate,
                tx_total: d.tx_total,
                rx_total: d.rx_total,
                spark: &d.spark,
            });
            flat.push(RowRef::Dest(g.id.clone(), d.key));
        }
    }
    for s in &specs {
        let len = s.prefix.chars().count() + s.middle.chars().count() + s.suffix.chars().count();
        want_name = want_name.max(len.min(u16::MAX as usize) as u16);
    }

    // Pass 2: final column plan, then render the rows at the final widths.
    let cols = plan_columns(table_area.width, want_name);
    let rows: Vec<Row> = specs
        .iter()
        .map(|s| {
            let label = fit_label(s.prefix, s.middle, &s.suffix, cols.name_w as usize);
            let spark = &s.spark[s.spark.len().saturating_sub(cols.spark_w as usize)..];
            make_row(
                label,
                s.style,
                s.conns,
                s.has_counters,
                s.tx_rate,
                s.rx_rate,
                s.tx_total,
                s.rx_total,
                spark,
                app.ascii,
                &cols,
            )
        })
        .collect();

    // Keep the same logical row selected across re-sorts and refreshes.
    let idx = app
        .selected_ref
        .as_ref()
        .and_then(|r| flat.iter().position(|x| x == r))
        .unwrap_or_else(|| app.selected.min(flat.len().saturating_sub(1)));
    app.selected = idx;
    app.selected_ref = flat.get(idx).cloned();
    app.flat = flat;
    app.table_state
        .select((!app.flat.is_empty()).then_some(idx));

    let mut constraints = vec![
        Constraint::Length(cols.name_w),
        Constraint::Length(CONNS_W),
        Constraint::Length(NUM_W),
        Constraint::Length(NUM_W),
    ];
    let mut header = vec![
        "NAME / DEST".to_string(),
        format!("{:>w$}", "CONNS", w = CONNS_W as usize),
        format!("{:>w$}", "TX/s", w = NUM_W as usize),
        format!("{:>w$}", "RX/s", w = NUM_W as usize),
    ];
    if cols.show_totals {
        constraints.push(Constraint::Length(NUM_W));
        constraints.push(Constraint::Length(NUM_W));
        header.push(format!("{:>w$}", "TX TOT", w = NUM_W as usize));
        header.push(format!("{:>w$}", "RX TOT", w = NUM_W as usize));
    }
    if cols.spark_w > 0 {
        constraints.push(Constraint::Length(cols.spark_w));
        header.push("HISTORY".to_string());
    }

    if app.flat.is_empty() {
        f.render_widget(
            Paragraph::new("no connections observed (yet) - try / to clear the filter")
                .style(dead_style),
            table_area,
        );
    } else {
        let table = Table::new(rows, constraints)
            .header(Row::new(header).style(Style::new().add_modifier(Modifier::UNDERLINED)))
            .row_highlight_style(Style::new().add_modifier(Modifier::REVERSED))
            .column_spacing(COL_SPACING);
        f.render_stateful_widget(table, table_area, &mut app.table_state);
    }

    f.render_widget(header_lines(app, model), header_area);
    f.render_widget(footer_line(), footer_area);

    if app.show_detail {
        draw_detail(f, app, model, resolver, border_style);
    }
    if app.show_help {
        draw_help(f, app.ascii, border_style);
    }
}

/// Popup with the long-format process details of the selected row. A group
/// row shows every pid in the group; a destination row only the pid(s) that
/// own a connection to that destination.
fn draw_detail(f: &mut Frame, app: &mut App, model: &Model, resolver: &Resolver, border_style: Style) {
    let Some(row) = app.selected_ref.clone() else {
        app.show_detail = false;
        return;
    };
    let (gid, dest) = match row {
        RowRef::Group(g) => (g, None),
        RowRef::Dest(g, d) => (g, Some(d)),
    };
    let comm = gid.1.clone().unwrap_or_else(|| "?".to_string());
    let title = match &dest {
        Some(d) => {
            let host = resolver.lookup(d.ip).unwrap_or_else(|| d.ip.to_string());
            format!(
                " {comm} -> {host}:{}{} ",
                d.port,
                if d.proto == PROTO_UDP { "/udp" } else { "" }
            )
        }
        None => format!(" {comm} "),
    };

    let area = f.area();
    let w = area.width.saturating_sub(6).clamp(30, 100);
    let inner_w = w.saturating_sub(2) as usize;
    let dim = Style::new().fg(Color::DarkGray);

    let mut lines: Vec<Line<'static>> = Vec::new();
    if gid.1.is_none() {
        lines.push(Line::raw(" not attributed to a process".to_string()));
        lines.push(Line::styled(
            " (another user's sockets; run with sudo for full attribution)".to_string(),
            dim,
        ));
    } else {
        let pids = model.pids_for(&gid, dest.as_ref());
        if pids.is_empty() {
            lines.push(Line::styled(
                " no live process (all connections closed)".to_string(),
                dim,
            ));
        }
        for (i, pid) in pids.iter().enumerate() {
            if i > 0 {
                lines.push(Line::raw(String::new()));
            }
            match proc_detail(*pid) {
                Some(d) => push_proc_lines(&mut lines, &d, app, inner_w),
                None => lines.push(Line::styled(format!(" pid {pid}  (exited)"), dim)),
            }
        }
    }
    lines.push(Line::raw(String::new()));
    lines.push(Line::styled(
        " j/k scroll  any other key closes".to_string(),
        dim,
    ));

    let h = (lines.len() as u16 + 2).min(area.height.saturating_sub(2)).max(5);
    let visible = h.saturating_sub(2) as usize;
    app.detail_scroll = app
        .detail_scroll
        .min(lines.len().saturating_sub(visible) as u16);

    let mut block = Block::new()
        .borders(Borders::ALL)
        .title(title)
        .title_style(border_style.add_modifier(Modifier::BOLD))
        .border_style(border_style);
    if app.ascii {
        block = block.border_set(ASCII_BORDER);
    }
    let rect = centered_rect(w, h, area);
    f.render_widget(Clear, rect);
    f.render_widget(
        Paragraph::new(lines)
            .scroll((app.detail_scroll, 0))
            .block(block),
        rect,
    );
}

fn push_proc_lines(lines: &mut Vec<Line<'static>>, d: &ProcDetail, app: &App, width: usize) {
    let bold = Style::new().add_modifier(Modifier::BOLD);
    let dim = Style::new().fg(Color::DarkGray);
    let user = d
        .uid
        .map(|u| app.username(u))
        .unwrap_or_else(|| "?".to_string());
    let mut head = format!(" pid {}  user {user}", d.pid);
    if let Some(p) = d.ppid {
        head.push_str(&format!("  ppid {p}"));
    }
    if let Some(s) = &d.state {
        head.push_str(&format!("  state {s}"));
    }
    lines.push(Line::styled(head, bold));

    let mut info = String::new();
    if let Some(e) = d.elapsed_secs {
        info.push_str(&format!(" up {}", fmt_secs(e)));
    }
    if let Some(t) = d.threads {
        info.push_str(&format!("  threads {t}"));
    }
    if let Some(r) = d.rss_kb {
        info.push_str(&format!("  rss {}", humanize(r * 1024)));
    }
    if !info.is_empty() {
        lines.push(Line::styled(info, dim));
    }

    if let Some(e) = &d.exe {
        push_field(lines, "exe", e, width);
    }
    if let Some(c) = &d.cwd {
        push_field(lines, "cwd", c, width);
    }
    match &d.cmdline {
        Some(c) => push_field(lines, "cmd", c, width),
        None => lines.push(Line::styled(
            " cmd  (unavailable: kernel thread or permission denied)".to_string(),
            dim,
        )),
    }
}

/// " <label>  <value>" with the value hard-wrapped onto indented
/// continuation lines, so arbitrarily long command lines stay fully visible
/// and the scroll offset maps 1:1 to rendered rows.
fn push_field(lines: &mut Vec<Line<'static>>, label: &str, value: &str, width: usize) {
    let label_style = Style::new().fg(Color::DarkGray);
    let prefix = format!(" {label}  ");
    let cont = " ".repeat(prefix.chars().count());
    let avail = width.saturating_sub(prefix.chars().count()).max(8);
    let chars: Vec<char> = value.chars().collect();
    let mut start = 0;
    let mut first = true;
    loop {
        let end = (start + avail).min(chars.len());
        let chunk: String = chars[start..end].iter().collect();
        let lead = if first {
            Span::styled(prefix.clone(), label_style)
        } else {
            Span::raw(cont.clone())
        };
        lines.push(Line::from(vec![lead, Span::raw(chunk)]));
        first = false;
        start = end;
        if start >= chars.len() {
            break;
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn make_row<'a>(
    label: String,
    style: Style,
    conns: u32,
    has_counters: bool,
    tx_rate: f64,
    rx_rate: f64,
    tx_total: u64,
    rx_total: u64,
    spark: &[f32],
    ascii: bool,
    cols: &Columns,
) -> Row<'a> {
    let nw = NUM_W as usize;
    let num = |s: String| format!("{s:>nw$}");
    let dash = || format!("{:>nw$}", "-");
    let mut cells: Vec<Line> = vec![
        Line::styled(label, style),
        Line::styled(format!("{conns:>w$}", w = CONNS_W as usize), style),
    ];
    if has_counters {
        cells.push(Line::styled(num(humanize_rate(tx_rate)), style));
        cells.push(Line::styled(num(humanize_rate(rx_rate)), style));
        if cols.show_totals {
            cells.push(Line::styled(num(humanize(tx_total)), style));
            cells.push(Line::styled(num(humanize(rx_total)), style));
        }
    } else {
        // UDP: the kernel keeps no per-socket byte counters
        cells.push(Line::styled(dash(), style));
        cells.push(Line::styled(dash(), style));
        if cols.show_totals {
            cells.push(Line::styled(dash(), style));
            cells.push(Line::styled(dash(), style));
        }
    }
    if cols.spark_w > 0 {
        cells.push(spark_line(spark, ascii));
    }
    Row::new(cells)
}

fn header_lines<'a>(app: &App, model: &Model) -> Paragraph<'a> {
    let (tx_rate, rx_rate, tx_total, rx_total) = model.totals();
    let mode = if app.euid == 0 {
        "root: full attribution".to_string()
    } else {
        let mut m = format!("user {}: own processes", app.username(app.euid));
        if model.has_unattributed() {
            m.push_str(" (run with sudo for full attribution)");
        }
        m
    };
    let up = fmt_secs(app.start.elapsed().as_secs());
    let mut line1 = format!(" up {up}  {mode}");
    if app.paused {
        line1.push_str("  [PAUSED]");
    }

    let spark = match app.spark {
        SparkSrc::Sum => "sum",
        SparkSrc::Tx => "tx",
        SparkSrc::Rx => "rx",
    };
    let sort = match app.sort {
        Sort::Total => "total",
        Sort::Rate => "rate",
        Sort::Name => "name",
    };
    let mut line2 = format!(
        " tx {}/s rx {}/s  total tx {} rx {}  sort:{sort} spark:{spark} view:{}{}{}",
        humanize_rate(tx_rate),
        humanize_rate(rx_rate),
        humanize(tx_total),
        humanize(rx_total),
        if app.include_inbound { "out+in" } else { "out" },
        if app.hide_loopback { " noloop" } else { "" },
        if app.split_pids { " pids" } else { "" },
    );
    if app.filter_editing {
        line2.push_str(&format!("  filter:{}_", app.filter));
    } else if !app.filter.is_empty() {
        line2.push_str(&format!("  filter:{}", app.filter));
    }

    Paragraph::new(vec![
        Line::styled(line1, Style::new().add_modifier(Modifier::BOLD)),
        Line::styled(line2, Style::new().fg(Color::DarkGray)),
    ])
}

fn footer_line<'a>() -> Paragraph<'a> {
    Paragraph::new(Line::styled(
        " q quit  ? help  enter expand  d detail  / filter  t/r/n sort  u pids  i inbound  v spark  p pause  C clear dead",
        Style::new().fg(Color::DarkGray),
    ))
}

fn draw_help(f: &mut Frame, ascii: bool, border_style: Style) {
    let text = " up/down j/k   move          pgup/pgdn   page
 enter/space   toggle group  right/left  expand/collapse
 e / c         expand/collapse all
 d             process details popup (full command line)
 u             split groups by PID
 i             show inbound connections too
 L             hide loopback destinations
 v             sparkline source: sum / tx / rx
 t / r / n     sort by total / rate / name
 /             filter by process or destination
 p             pause display refresh
 C             clear closed (dead) rows
 ?             toggle this help
 q / esc       quit

 rates and totals are TCP only; UDP rows show '-'
 because the kernel keeps no per-UDP byte counters.";
    let area = centered_rect(58, 20, f.area());
    let mut block = Block::new()
        .borders(Borders::ALL)
        .title(" ptraff help ")
        .title_style(border_style.add_modifier(Modifier::BOLD))
        .border_style(border_style);
    if ascii {
        block = block.border_set(ASCII_BORDER);
    }
    f.render_widget(Clear, area);
    f.render_widget(Paragraph::new(text).block(block), area);
}

fn centered_rect(w: u16, h: u16, area: Rect) -> Rect {
    let w = w.min(area.width);
    let h = h.min(area.height);
    Rect {
        x: area.x + (area.width - w) / 2,
        y: area.y + (area.height - h) / 2,
        width: w,
        height: h,
    }
}

pub fn handle_key(app: &mut App, key: KeyEvent) -> Action {
    if key.code == KeyCode::Char('c') && key.modifiers.contains(KeyModifiers::CONTROL) {
        return Action::Quit;
    }

    if app.show_help {
        app.show_help = false;
        return Action::None;
    }

    if app.show_detail {
        match key.code {
            KeyCode::Up | KeyCode::Char('k') => {
                app.detail_scroll = app.detail_scroll.saturating_sub(1)
            }
            KeyCode::Down | KeyCode::Char('j') => {
                app.detail_scroll = app.detail_scroll.saturating_add(1)
            }
            KeyCode::PageUp => app.detail_scroll = app.detail_scroll.saturating_sub(10),
            KeyCode::PageDown => app.detail_scroll = app.detail_scroll.saturating_add(10),
            _ => {
                app.show_detail = false;
                app.detail_scroll = 0;
            }
        }
        return Action::None;
    }

    if app.filter_editing {
        match key.code {
            KeyCode::Esc => {
                app.filter.clear();
                app.filter_editing = false;
            }
            KeyCode::Enter => app.filter_editing = false,
            KeyCode::Backspace => {
                app.filter.pop();
            }
            KeyCode::Char(c) if !key.modifiers.contains(KeyModifiers::CONTROL) => {
                app.filter.push(c);
            }
            _ => {}
        }
        return Action::None;
    }

    let last = app.flat.len().saturating_sub(1);
    match key.code {
        KeyCode::Char('q') => return Action::Quit,
        KeyCode::Esc => {
            if !app.filter.is_empty() {
                app.filter.clear();
            } else {
                return Action::Quit;
            }
        }
        KeyCode::Up | KeyCode::Char('k') => select(app, app.selected.saturating_sub(1)),
        KeyCode::Down | KeyCode::Char('j') => select(app, (app.selected + 1).min(last)),
        KeyCode::PageUp => select(app, app.selected.saturating_sub(10)),
        KeyCode::PageDown => select(app, (app.selected + 10).min(last)),
        KeyCode::Home => select(app, 0),
        KeyCode::End => select(app, last),
        KeyCode::Enter | KeyCode::Char(' ') => match app.flat.get(app.selected).cloned() {
            Some(RowRef::Group(gid)) => {
                if !app.expanded.remove(&gid) {
                    app.expanded.insert(gid);
                }
            }
            Some(RowRef::Dest(gid, _)) => collapse_to_parent(app, gid),
            None => {}
        },
        KeyCode::Right => {
            if let Some(RowRef::Group(gid)) = app.flat.get(app.selected).cloned() {
                app.expanded.insert(gid);
            }
        }
        KeyCode::Left => match app.flat.get(app.selected).cloned() {
            Some(RowRef::Group(gid)) => {
                app.expanded.remove(&gid);
            }
            Some(RowRef::Dest(gid, _)) => collapse_to_parent(app, gid),
            None => {}
        },
        KeyCode::Char('e') => {
            let gids: Vec<GroupId> = app
                .flat
                .iter()
                .filter_map(|r| match r {
                    RowRef::Group(g) => Some(g.clone()),
                    RowRef::Dest(..) => None,
                })
                .collect();
            app.expanded.extend(gids);
        }
        KeyCode::Char('c') => app.expanded.clear(),
        KeyCode::Char('u') => {
            app.split_pids = !app.split_pids;
            app.expanded.clear();
            app.selected_ref = None;
        }
        KeyCode::Char('i') => app.include_inbound = !app.include_inbound,
        KeyCode::Char('L') => app.hide_loopback = !app.hide_loopback,
        KeyCode::Char('v') => {
            app.spark = match app.spark {
                SparkSrc::Sum => SparkSrc::Tx,
                SparkSrc::Tx => SparkSrc::Rx,
                SparkSrc::Rx => SparkSrc::Sum,
            }
        }
        KeyCode::Char('d') => {
            if app.flat.get(app.selected).is_some() {
                app.show_detail = true;
                app.detail_scroll = 0;
            }
        }
        KeyCode::Char('t') => app.sort = Sort::Total,
        KeyCode::Char('r') => app.sort = Sort::Rate,
        KeyCode::Char('n') => app.sort = Sort::Name,
        KeyCode::Char('/') => app.filter_editing = true,
        KeyCode::Char('p') => app.paused = !app.paused,
        KeyCode::Char('C') => return Action::ClearDead,
        KeyCode::Char('?') => app.show_help = true,
        _ => {}
    }
    Action::None
}

fn select(app: &mut App, idx: usize) {
    app.selected = idx;
    app.selected_ref = app.flat.get(idx).cloned();
}

fn collapse_to_parent(app: &mut App, gid: GroupId) {
    app.expanded.remove(&gid);
    app.selected_ref = Some(RowRef::Group(gid));
}
