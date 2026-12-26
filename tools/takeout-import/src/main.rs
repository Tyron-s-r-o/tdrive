// SPDX-License-Identifier: Apache-2.0
//! `takeout-import scan <paths...>`: print statistics, write the plan as JSON.
//! Inputs are opened read-only; only `--out` and `--state` are written.

use std::path::{Path, PathBuf};
use std::process::ExitCode;
use takeout_import::hooks::{Progress, ScanHooks};
use takeout_import::plan::AttentionCategory;
use takeout_import::state::{HashRecord, State};
use takeout_import::{Scanner, add_unsupported_inputs, source};

const USAGE: &str = "\
takeout-import scan <paths...> [options]

  <paths>    Takeout .zip parts and/or extracted directories (read-only).
             A directory that holds .zip files and no Takeout folder is
             treated as a set of parts.

options:
  --out <file>        write the plan here (default: takeout-plan.json, '-' = stdout)
  --state <file>      read the previous state from here if it exists and write
                      the new one back (hash cache + items already planned);
                      with it, a re-run plans only what is new
  --reuse-hashes-across-archives
                      trust a cached hash when path, size and CRC-32 match even
                      if the archive name changed (newer export)
  --pretty            indent the JSON (default: compact; plans can be large)
  --quiet             no progress on stderr
  -h, --help
";

struct Cli {
    paths: Vec<PathBuf>,
    out: String,
    state: Option<PathBuf>,
    reuse: bool,
    quiet: bool,
    pretty: bool,
}

fn parse_args() -> Result<Cli, String> {
    let mut args = std::env::args().skip(1);
    match args.next().as_deref() {
        Some("scan") => {}
        Some("-h" | "--help") | None => return Err(String::new()),
        Some(other) => return Err(format!("unknown command '{other}'")),
    }
    let mut cli = Cli {
        paths: Vec::new(),
        out: "takeout-plan.json".into(),
        state: None,
        reuse: false,
        quiet: false,
        pretty: false,
    };
    while let Some(a) = args.next() {
        match a.as_str() {
            "--out" => cli.out = args.next().ok_or("--out needs a value")?,
            "--state" => cli.state = Some(args.next().ok_or("--state needs a value")?.into()),
            "--reuse-hashes-across-archives" => cli.reuse = true,
            "--quiet" => cli.quiet = true,
            "--pretty" => cli.pretty = true,
            "-h" | "--help" => return Err(String::new()),
            s if s.starts_with("--") => return Err(format!("unknown option '{s}'")),
            _ => cli.paths.push(a.into()),
        }
    }
    if cli.paths.is_empty() {
        return Err("no input paths".into());
    }
    Ok(cli)
}

/// Checkpoints are appended to `<state>.journal`, one JSON hash record per
/// line, so a crash or a kill loses at most one batch and checkpointing stays
/// cheap however large the state is. A finished run folds the journal into the
/// state file and deletes it.
struct CliHooks {
    quiet: bool,
    journal: Option<std::fs::File>,
}

impl ScanHooks for CliHooks {
    fn progress(&mut self, p: Progress) {
        if self.quiet {
            return;
        }
        match p {
            Progress::Listing { n, total } => eprintln!("listing source {n}/{total}"),
            Progress::Reading { done, total } if total > 0 => {
                if done % 20_000 == 0 {
                    eprintln!("reading {done}/{total} files");
                }
            }
            Progress::Reading { .. } => eprintln!("reading files"),
            Progress::Resolving => eprintln!("matching and merging"),
        }
    }

    fn checkpoint(&mut self, new_hashes: &[HashRecord]) {
        use std::io::Write;
        if let Some(j) = &mut self.journal {
            let mut buf = Vec::new();
            for r in new_hashes {
                if serde_json::to_writer(&mut buf, r).is_ok() {
                    buf.push(b'\n');
                }
            }
            if let Err(e) = j.write_all(&buf).and_then(|()| j.flush()) {
                eprintln!("warning: could not write checkpoint: {e}");
            }
        }
    }
}

fn journal_path(state: &Path) -> PathBuf {
    let mut s = state.as_os_str().to_owned();
    s.push(".journal");
    s.into()
}

/// Read journal lines; a torn last line is ignored.
fn read_journal(p: &Path) -> Vec<HashRecord> {
    let Ok(text) = std::fs::read_to_string(p) else { return Vec::new() };
    text.lines().filter_map(|l| serde_json::from_str(l).ok()).collect()
}

fn write_atomic(
    path: &Path,
    write: impl FnOnce(&mut std::io::BufWriter<std::fs::File>) -> std::io::Result<()>,
) -> std::io::Result<()> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let mut w = std::io::BufWriter::with_capacity(1 << 20, std::fs::File::create(&tmp)?);
    write(&mut w)?;
    w.flush()?;
    drop(w);
    std::fs::rename(&tmp, path)
}

/// Refuse to write inside an input.
fn check_output_outside_inputs(out: &Path, inputs: &[PathBuf]) -> Result<(), String> {
    let parent = out.parent().filter(|p| !p.as_os_str().is_empty()).unwrap_or(Path::new("."));
    let out_abs = std::fs::canonicalize(parent)
        .map_err(|e| format!("{}: {e}", parent.display()))?
        .join(out.file_name().unwrap_or_default());
    for i in inputs {
        let ia = std::fs::canonicalize(i).map_err(|e| format!("{}: {e}", i.display()))?;
        if out_abs == ia || (ia.is_dir() && out_abs.starts_with(&ia)) {
            return Err(format!(
                "refusing to write {} inside input {}",
                out.display(),
                i.display()
            ));
        }
    }
    Ok(())
}

fn run() -> Result<(), String> {
    let cli = match parse_args() {
        Ok(c) => c,
        Err(m) => {
            if m.is_empty() {
                print!("{USAGE}");
                return Ok(());
            }
            return Err(format!("{m}\n\n{USAGE}"));
        }
    };
    if cli.out != "-" {
        check_output_outside_inputs(Path::new(&cli.out), &cli.paths)?;
    }
    if let Some(s) = &cli.state {
        check_output_outside_inputs(s, &cli.paths)?;
        check_output_outside_inputs(&journal_path(s), &cli.paths)?;
    }
    let mut previous = match &cli.state {
        Some(p) if p.exists() => {
            let text = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            Some(State::from_json(&text).map_err(|e| e.to_string())?)
        }
        _ => None,
    };
    // Hashes of an interrupted earlier run.
    if let Some(sp) = &cli.state {
        let jp = journal_path(sp);
        let recovered = read_journal(&jp);
        if !recovered.is_empty() {
            if !cli.quiet {
                eprintln!("resuming: {} hashes recovered from {}", recovered.len(), jp.display());
            }
            previous.get_or_insert_with(State::default).hashes.extend(recovered);
        }
    }
    let found = source::discover(&cli.paths).map_err(|e| e.to_string())?;
    if found.archives.is_empty() {
        return Err("no readable archives or directories in the given paths".into());
    }
    let mut scanner = Scanner::default();
    scanner.options.reuse_hashes_across_archives = cli.reuse;
    let journal = match &cli.state {
        Some(sp) => Some(
            std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(journal_path(sp))
                .map_err(|e| e.to_string())?,
        ),
        None => None,
    };
    let mut hooks = CliHooks { quiet: cli.quiet, journal };
    let mut out =
        scanner.scan(found.archives, previous.as_ref(), &mut hooks).map_err(|e| e.to_string())?;
    add_unsupported_inputs(&mut out.plan, &found.unsupported);

    if cli.out == "-" {
        let mut so = std::io::BufWriter::new(std::io::stdout().lock());
        out.plan.write_json(&mut so, cli.pretty).map_err(|e| e.to_string())?;
        std::io::Write::write_all(&mut so, b"\n").map_err(|e| e.to_string())?;
        std::io::Write::flush(&mut so).map_err(|e| e.to_string())?;
    } else {
        write_atomic(Path::new(&cli.out), |w| out.plan.write_json(w, cli.pretty))
            .map_err(|e| format!("{}: {e}", cli.out))?;
    }
    if let Some(p) = &cli.state {
        write_atomic(p, |w| out.state.write_json(w, cli.pretty))
            .map_err(|e| format!("{}: {e}", p.display()))?;
        let _ = std::fs::remove_file(journal_path(p));
    }
    print_summary(&out.plan, if cli.out == "-" { None } else { Some(&cli.out) });
    Ok(())
}

fn print_summary(plan: &takeout_import::Plan, out: Option<&str>) {
    let s = &plan.stats;
    let line = |label: &str, v: u64, note: &str| {
        let text = format!("{label:<28}{v:>9}  {note}");
        if out.is_some() {
            println!("{}", text.trim_end())
        } else {
            eprintln!("{}", text.trim_end())
        }
    };
    line("Items found", s.items_found, "");
    line("Live Photo pairs merged", s.live_photo_pairs_merged, "");
    line("Duplicates skipped", s.duplicates_skipped, "(matched by content)");
    line(
        "Items needing attention",
        s.items_needing_attention,
        &format!("({} entries in the attention list)", s.attention_entries),
    );
    line("Albums", s.albums, "");
    line("Edited copies merged", s.edited_copies_merged, "");
    line("Album copies folded", s.album_copies_merged, "(same bytes in album folders)");
    if s.items_new != s.items_found || s.items_unchanged > 0 || s.items_updated > 0 {
        line(
            "New since previous run",
            s.items_new,
            &format!("({} unchanged, {} updated)", s.items_unchanged, s.items_updated),
        );
    }
    line(
        "Files hashed / reused",
        s.hashes_computed,
        &format!("(+{} reused from state)", s.hashes_reused),
    );
    let mut by_cat: std::collections::BTreeMap<AttentionCategory, u64> = Default::default();
    for a in &plan.attention {
        *by_cat.entry(a.category).or_default() += 1;
    }
    for (c, n) in by_cat {
        line(
            &format!(
                "  attention: {}",
                serde_json::to_string(&c).unwrap_or_default().trim_matches('"')
            ),
            n,
            "",
        );
    }
    if let Some(o) = out {
        println!("Plan written to {o}");
    }
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(m) => {
            eprintln!("error: {m}");
            ExitCode::from(1)
        }
    }
}
