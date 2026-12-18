//! Thin CLI wrapper around the `vn_wordcount` library.

use clap::{Parser, Subcommand};
use std::collections::BTreeMap;
use std::path::PathBuf;
use vn_wordcount::{
    batch_scan_path, inspect_game_dir, scan_game_dir_with_options, tool_info, vfs_scan_game_dir,
    ScanOptions, ScanSource, ScanStatus, VfsScanOptions,
};

#[derive(Parser)]
#[command(
    name = "vn-wordcount",
    version,
    about = "Read-only in-memory visual novel script scanner and character counter"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Print version, schema metadata, and supported engine list
    Info {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Scan a single visual novel directory and print metrics + dialogue samples
    Scan {
        /// Path to the game directory
        game_dir: PathBuf,
        /// Number of evenly-spaced dialogue sample lines to print
        #[arg(long, default_value_t = 15)]
        sample: usize,
        /// Optional VNDB ID (e.g. v16044 or 16044) for known_wordcounts.json fallback
        #[arg(long)]
        vndb_id: Option<String>,
        /// Optional path to an external known_wordcounts.json database override
        #[arg(long)]
        known_db: Option<PathBuf>,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Batch-scan a library root directory (e.g. C:\Games\Library) or a Hygger Presence games.json
    Batch {
        /// Root library directory or path to games.json
        path: PathBuf,
        /// Number of sample dialogue lines per supported game (0 to omit)
        #[arg(long, default_value_t = 5)]
        sample: usize,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Inspect extensions, largest files, and magic bytes in a game directory
    Inspect {
        /// Path to the game directory
        game_dir: PathBuf,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Stream decrypted scripts directly from a live Kirikiri2 / KirikiriZ VFS over a Named Pipe
    VfsScan {
        /// Path to the Kirikiri game directory (strictly read-only)
        game_dir: PathBuf,
        /// Attach to an already-running game PID instead of auto-launching in a Job Object
        #[arg(long)]
        pid: Option<u32>,
        /// Overall timeout in milliseconds
        #[arg(long, default_value_t = 30_000)]
        timeout_ms: u64,
        /// Number of evenly-spaced dialogue sample lines to print
        #[arg(long, default_value_t = 15)]
        sample: usize,
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
        /// Optional override for target executable path in auto-launch mode
        #[arg(long)]
        exe: Option<PathBuf>,
        /// Optional override for krkr_vfs_probe.dll path
        #[arg(long)]
        probe_dll: Option<PathBuf>,
        /// Optional Locale Emulator profile (`none`, `jp`, `chs`, `cht`, or `auto`)
        #[arg(long, default_value = "auto")]
        locale: String,
        /// Optional VNDB ID (e.g. v16044 or 16044) for known_wordcounts.json fallback
        #[arg(long)]
        vndb_id: Option<String>,
        /// Optional path to an external known_wordcounts.json database override
        #[arg(long)]
        known_db: Option<PathBuf>,
    },
}

fn main() {
    let cli = Cli::parse();

    let exit_code = match cli.command {
        Commands::Info { json } => run_info(json),
        Commands::Scan {
            game_dir,
            sample,
            vndb_id,
            known_db,
            json,
        } => run_scan(game_dir, sample, vndb_id, known_db, json),
        Commands::Batch { path, sample, json } => run_batch(path, sample, json),
        Commands::Inspect { game_dir, json } => run_inspect(game_dir, json),
        Commands::VfsScan {
            game_dir,
            pid,
            timeout_ms,
            sample,
            json,
            exe,
            probe_dll,
            locale,
            vndb_id,
            known_db,
        } => run_vfs_scan(
            game_dir, pid, timeout_ms, sample, json, exe, probe_dll, locale, vndb_id, known_db,
        ),
    };

    if exit_code != 0 {
        std::process::exit(exit_code);
    }
}

fn run_info(json: bool) -> i32 {
    let info = tool_info();
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(&info).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!("Tool Version     : {}", info.tool_version);
        println!("Schema Version   : {}", info.schema_version);
        println!("Supported Engines: {}", info.supported_engines_count);
        for eng in &info.supported_engines {
            println!("  - {eng}");
        }
    }
    0
}

fn run_scan(
    game_dir: PathBuf,
    sample: usize,
    vndb_id: Option<String>,
    known_db: Option<PathBuf>,
    json: bool,
) -> i32 {
    let opts = ScanOptions {
        sample_count: sample,
        vndb_id,
        known_db,
    };
    match scan_game_dir_with_options(&game_dir, &opts) {
        Ok(res) => {
            print_scan_result(&res, json);
            0
        }
        Err(e) => {
            eprintln!("Error: {e}");
            1
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_vfs_scan(
    game_dir: PathBuf,
    pid: Option<u32>,
    timeout_ms: u64,
    sample: usize,
    json: bool,
    exe: Option<PathBuf>,
    probe_dll: Option<PathBuf>,
    locale: String,
    vndb_id: Option<String>,
    known_db: Option<PathBuf>,
) -> i32 {
    let opts = VfsScanOptions {
        pid,
        timeout_ms,
        sample_count: sample,
        exe_override: exe,
        probe_dll_override: probe_dll,
        locale: vn_wordcount::vfs::VfsLocale::parse(&locale),
        vndb_id,
        known_db,
    };
    match vfs_scan_game_dir(&game_dir, &opts) {
        Ok(res) => {
            print_scan_result(&res, json);
            0
        }
        Err(e) => {
            eprintln!("Error: {e}");
            1
        }
    }
}

fn print_scan_result(res: &vn_wordcount::ScanResult, json: bool) {
    if json {
        println!(
            "{}",
            serde_json::to_string_pretty(res).unwrap_or_else(|_| "{}".into())
        );
    } else {
        println!("Game Dir         : {}", res.game_dir);
        println!("Engine           : {} ({})", res.engine_name, res.engine_id);
        println!("Status           : {}", res.status);
        if res.source != ScanSource::LocalScan {
            println!("Source           : {}", res.source);
        }
        println!("Language         : {}", res.detected_language);
        if res.has_runtime_cn_patch {
            println!("Runtime CN Patch : true");
        }
        println!("Files Scanned    : {}", res.files_scanned);
        println!("Encrypted Skipped: {}", res.files_encrypted_skipped);
        println!("Total Chars (All): {}", fmt_num(res.total_chars_all));
        println!("Chars (No-Punct) : {}", fmt_num(res.total_chars_no_punct));
        println!("Unique Chars     : {}", fmt_num(res.unique_chars_no_punct));
        if res.jp_chars_no_punct > 0 || res.cn_chars_no_punct > 0 {
            println!(
                "JP Chars / Unique: {} / {}",
                fmt_num(res.jp_chars_no_punct),
                fmt_num(res.unique_jp_chars_no_punct)
            );
            println!(
                "CN Chars / Unique: {} / {}",
                fmt_num(res.cn_chars_no_punct),
                fmt_num(res.unique_cn_chars_no_punct)
            );
        }
        println!(
            "Lines / Unique   : {} / {}",
            fmt_num(res.line_count),
            fmt_num(res.unique_line_count)
        );
        println!("Elapsed          : {} ms", res.elapsed_ms);
        if !res.notes.is_empty() {
            println!("Notes:");
            for n in &res.notes {
                println!("  - {n}");
            }
        }
        if !res.samples.is_empty() {
            println!("\nSample Dialogue Lines ({}):", res.samples.len());
            for (i, line) in res.samples.iter().enumerate() {
                println!("  {:>2}. {}", i + 1, line);
            }
        }
    }
}

fn run_batch(path: PathBuf, sample: usize, json: bool) -> i32 {
    let opts = ScanOptions {
        sample_count: sample,
        ..ScanOptions::default()
    };
    match batch_scan_path(&path, &opts) {
        Ok(entries) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&entries).unwrap_or_else(|_| "[]".into())
                );
                return 0;
            }

            println!(
                "| {:<40} | {:<10} | {:<24} | {:<20} | {:<8} | {:>14} | {:>14} | {:>11} | {:>11} | {:>10} |",
                "Game",
                "Category",
                "Engine",
                "Status",
                "Lang",
                "Chars No-Punct",
                "Unique Chars",
                "JP Chars",
                "CN Chars",
                "Elapsed ms"
            );
            println!(
                "|{:-<42}|{:-<12}|{:-<26}|{:-<22}|{:-<10}|{:-<16}|{:-<16}|{:-<13}|{:-<13}|{:-<12}|",
                "", "", "", "", "", "", "", "", "", ""
            );

            let mut status_counts: BTreeMap<String, usize> = BTreeMap::new();
            let mut engine_counts: BTreeMap<String, (usize, usize)> = BTreeMap::new();

            for entry in &entries {
                let r = &entry.result;
                *status_counts.entry(r.status.to_string()).or_insert(0) += 1;
                let ec = engine_counts.entry(r.engine_name.clone()).or_insert((0, 0));
                ec.0 += 1;
                if matches!(r.status, ScanStatus::Supported | ScanStatus::PartialEncrypted) {
                    ec.1 += 1;
                }

                println!(
                    "| {:<40} | {:<10} | {:<24} | {:<20} | {:<8} | {:>14} | {:>14} | {:>11} | {:>11} | {:>10} |",
                    truncate_display(&entry.game_name, 40),
                    truncate_display(&entry.category, 10),
                    truncate_display(&r.engine_name, 24),
                    r.status.to_string(),
                    r.detected_language.to_string(),
                    fmt_num(r.total_chars_no_punct),
                    fmt_num(r.unique_chars_no_punct),
                    fmt_num(r.jp_chars_no_punct),
                    fmt_num(r.cn_chars_no_punct),
                    r.elapsed_ms
                );
            }

            println!("\n=== Summary ({} folders scanned) ===", entries.len());
            for (st, cnt) in &status_counts {
                println!("  {st:<22}: {cnt}");
            }
            println!("\n=== Engine Breakdown ===");
            for (eng, (total, supported)) in &engine_counts {
                println!("  {eng:<32}: {total} total ({supported} counted)");
            }

            if sample > 0 {
                println!("\n=== Sample Dialogue Lines (Supported / Partial Games) ===");
                for entry in &entries {
                    let r = &entry.result;
                    if !r.samples.is_empty() {
                        println!(
                            "\n[{} / {}] {} ({}, {} chars no-punct)",
                            entry.category,
                            entry.game_name,
                            r.engine_name,
                            r.detected_language,
                            fmt_num(r.total_chars_no_punct)
                        );
                        for (i, line) in r.samples.iter().enumerate() {
                            println!("  {}. {}", i + 1, line);
                        }
                    }
                }
            }

            0
        }
        Err(e) => {
            eprintln!("Error: {e}");
            1
        }
    }
}

fn run_inspect(game_dir: PathBuf, json: bool) -> i32 {
    match inspect_game_dir(&game_dir) {
        Ok(rep) => {
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rep).unwrap_or_else(|_| "{}".into())
                );
                return 0;
            }
            println!("Game Dir    : {}", rep.game_dir);
            println!("Resolved Dir: {}", rep.resolved_dir);
            println!("\nExtensions (depth <= 2):");
            let mut exts: Vec<(&String, &usize)> = rep.extension_counts.iter().collect();
            exts.sort_by(|a, b| b.1.cmp(a.1).then_with(|| a.0.cmp(b.0)));
            for (ext, cnt) in exts.into_iter().take(20) {
                println!("  {ext:<12}: {cnt}");
            }
            println!("\nLargest Files:");
            for f in &rep.largest_files {
                println!(
                    "  {:>12} B  {:<42}  {}  |{}|",
                    fmt_num(f.size_bytes),
                    f.rel_path,
                    f.magic_hex,
                    f.magic_ascii
                );
            }
            if !rep.magic_samples.is_empty() {
                println!("\nRepresentative Magic Bytes by Extension:");
                for f in &rep.magic_samples {
                    println!(
                        "  {:<42}  {}  |{}|",
                        f.rel_path, f.magic_hex, f.magic_ascii
                    );
                }
            }
            0
        }
        Err(e) => {
            eprintln!("Error: {e}");
            1
        }
    }
}

fn fmt_num(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::with_capacity(s.len() + s.len() / 3);
    for (i, ch) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

fn truncate_display(s: &str, max_chars: usize) -> String {
    let chars: Vec<char> = s.chars().collect();
    if chars.len() <= max_chars {
        s.to_owned()
    } else if max_chars > 3 {
        let mut out: String = chars[..max_chars - 3].iter().collect();
        out.push_str("...");
        out
    } else {
        chars[..max_chars].iter().collect()
    }
}
