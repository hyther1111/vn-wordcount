//! Live Kirikiri2 / KirikiriZ VFS stream scanner (`vfs-scan`).
//!
//! Spawns (inside a kill-on-close Windows Job Object) or attaches to a Kirikiri2 / KirikiriZ
//! process, injects the architecture-matched `krkr_vfs_probe.dll` directly from our build output
//! directory (never touching the game directory), streams decrypted script buffers strictly in RAM
//! over a Windows Named Pipe, and feeds them directly into `kirikiri.rs`'s `.ks` / M2 `.scn`
//! extractors and bilingual `TextCounter`.

use crate::count::{decode_bytes, EncodingHint, TextCounter};
use crate::engines::kirikiri::{
    enumerate_xp3_script_candidates, extract_krkr_crawl_refs, is_system_script_name,
    parse_krkr_script_bytes,
};
use crate::{
    apply_runtime_cn_patch_flag, resolve_nested_game_dir, ScanError, ScanOptions, ScanResult,
    ScanStatus,
};
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

/// Locale Emulator profile preference for auto-launching locale-sensitive Kirikiri games.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsLocale {
    /// Try direct launch first; if the game exits early or fails to load decryption plugins,
    /// automatically retry via Locale Emulator (`ja-JP`, then `zh-Hans` if installed).
    Auto,
    /// Launch directly without Locale Emulator.
    None,
    /// Launch via Locale Emulator `ja-JP` profile.
    Jp,
    /// Launch via Locale Emulator `zh-Hans` profile.
    Chs,
    /// Launch via Locale Emulator `zh-Hant` profile.
    Cht,
}

impl VfsLocale {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "none" | "off" | "direct" => Self::None,
            "jp" | "ja" | "ja-jp" | "japanese" => Self::Jp,
            "chs" | "zh" | "zh-cn" | "zh-hans" | "cn" => Self::Chs,
            "cht" | "zh-tw" | "zh-hant" | "tc" => Self::Cht,
            _ => Self::Auto,
        }
    }

    pub fn location_tag(self) -> Option<&'static str> {
        match self {
            Self::Jp => Some("ja-JP"),
            Self::Chs => Some("zh-Hans"),
            Self::Cht => Some("zh-Hant"),
            Self::Auto | Self::None => None,
        }
    }
}

/// Options for [`vfs_scan_game_dir`].
#[derive(Debug, Clone)]
pub struct VfsScanOptions {
    /// Attach to an already-running process ID instead of auto-launching the game.
    pub pid: Option<u32>,
    /// Overall timeout for engine init + pipe I/O in milliseconds.
    pub timeout_ms: u64,
    /// Number of evenly-spaced dialogue sample lines to include.
    pub sample_count: usize,
    /// Optional explicit override for the target `.exe` path (auto-launch mode).
    pub exe_override: Option<PathBuf>,
    /// Optional explicit override for the `krkr_vfs_probe.dll` path.
    pub probe_dll_override: Option<PathBuf>,
    /// Locale Emulator launch mode (`Auto` by default).
    pub locale: VfsLocale,
    /// Optional VNDB ID for `known_wordcounts.json` fallback when VFS scanning yields no dialogue.
    pub vndb_id: Option<String>,
    /// Optional path to an external `known_wordcounts.json` override file.
    pub known_db: Option<PathBuf>,
}

impl Default for VfsScanOptions {
    fn default() -> Self {
        Self {
            pid: None,
            timeout_ms: 30_000,
            sample_count: 15,
            exe_override: None,
            probe_dll_override: None,
            locale: VfsLocale::Auto,
            vndb_id: None,
            known_db: None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeArch {
    X86,
    X64,
}

impl PeArch {
    pub fn label(self) -> &'static str {
        match self {
            PeArch::X86 => "PE32 (32-bit)",
            PeArch::X64 => "PE32+ (64-bit)",
        }
    }
}

/// Ordered probe DLL search paths relative to the running `vn-wordcount.exe` directory.
/// Checks `<exe_dir>\probes\` first, then `<exe_dir>\`, before any Cargo `target/` fallbacks.
pub fn probe_dll_candidates_for_exe_dir(exe_dir: &Path, arch: PeArch) -> Vec<PathBuf> {
    let sidecar_name = match arch {
        PeArch::X86 => "krkr_vfs_probe_x86.dll",
        PeArch::X64 => "krkr_vfs_probe_x64.dll",
    };
    let mut out = vec![exe_dir.join("probes").join(sidecar_name)];
    if arch == PeArch::X64 {
        out.push(exe_dir.join("probes").join("krkr_vfs_probe.dll"));
    }
    out.push(exe_dir.join(sidecar_name));
    if arch == PeArch::X64 {
        out.push(exe_dir.join("krkr_vfs_probe.dll"));
    }
    out
}

/// Minimal read-only PE header & export table summary.
#[derive(Debug, Clone)]
pub struct PeInfo {
    pub arch: PeArch,
    pub has_tvp_exporter: bool,
}

/// Inspect a PE executable/DLL strictly read-only to determine architecture and whether it exports
/// `TVPGetFunctionExporter`.
pub fn inspect_pe_file(path: &Path) -> Result<PeInfo, ScanError> {
    let data = std::fs::read(path)?;
    parse_pe_info(&data)
}

pub fn parse_pe_info(data: &[u8]) -> Result<PeInfo, ScanError> {
    let (arch, exp_rva, sections) = parse_pe_headers(data)?;
    let has_tvp_exporter = if exp_rva != 0 {
        find_pe_export_rva_in_parsed(data, exp_rva, &sections, "TVPGetFunctionExporter").is_some()
    } else {
        false
    };
    Ok(PeInfo {
        arch,
        has_tvp_exporter,
    })
}

/// Look up an export's RVA inside a PE file (strictly read-only). Used to resolve 32-bit WOW64
/// `kernel32.dll!LoadLibraryW` from a 64-bit host without hardcoding addresses.
pub fn find_pe_export_rva(path: &Path, export_name: &str) -> Result<u32, ScanError> {
    let data = std::fs::read(path)?;
    let (_arch, exp_rva, sections) = parse_pe_headers(&data)?;
    if exp_rva == 0 {
        return Err(ScanError::Parse(format!(
            "{} has no export table",
            path.display()
        )));
    }
    find_pe_export_rva_in_parsed(&data, exp_rva, &sections, export_name).ok_or_else(|| {
        ScanError::Parse(format!(
            "export `{export_name}` not found in {}",
            path.display()
        ))
    })
}

#[derive(Debug, Clone, Copy)]
struct PeSection {
    va: u32,
    vsize: u32,
    rptr: u32,
    rsize: u32,
}

fn parse_pe_headers(data: &[u8]) -> Result<(PeArch, u32, Vec<PeSection>), ScanError> {
    if data.len() < 0x40 || &data[0..2] != b"MZ" {
        return Err(ScanError::Parse("not a valid MZ/PE executable".into()));
    }
    let pe_off = u32::from_le_bytes(data[0x3C..0x40].try_into().unwrap()) as usize;
    if pe_off + 24 > data.len() || &data[pe_off..pe_off + 4] != b"PE\0\0" {
        return Err(ScanError::Parse("invalid PE signature".into()));
    }
    let num_sec = u16::from_le_bytes(data[pe_off + 6..pe_off + 8].try_into().unwrap()) as usize;
    let opt_size = u16::from_le_bytes(data[pe_off + 20..pe_off + 22].try_into().unwrap()) as usize;
    let opt_start = pe_off + 24;
    if opt_start + opt_size > data.len() || opt_size < 96 {
        return Err(ScanError::Parse("truncated PE optional header".into()));
    }
    let magic = u16::from_le_bytes(data[opt_start..opt_start + 2].try_into().unwrap());
    let (arch, dd_off) = match magic {
        0x010B => (PeArch::X86, opt_start + 96),
        0x020B => (PeArch::X64, opt_start + 112),
        other => {
            return Err(ScanError::Parse(format!(
                "unsupported PE optional header magic 0x{other:04X}"
            )))
        }
    };
    let exp_rva = if dd_off + 8 <= opt_start + opt_size {
        u32::from_le_bytes(data[dd_off..dd_off + 4].try_into().unwrap())
    } else {
        0
    };

    let sec_start = opt_start + opt_size;
    let mut sections = Vec::with_capacity(num_sec);
    for i in 0..num_sec {
        let off = sec_start + i * 40;
        if off + 40 > data.len() {
            break;
        }
        let vsize = u32::from_le_bytes(data[off + 8..off + 12].try_into().unwrap());
        let va = u32::from_le_bytes(data[off + 12..off + 16].try_into().unwrap());
        let rsize = u32::from_le_bytes(data[off + 16..off + 20].try_into().unwrap());
        let rptr = u32::from_le_bytes(data[off + 20..off + 24].try_into().unwrap());
        sections.push(PeSection {
            va,
            vsize,
            rptr,
            rsize,
        });
    }

    Ok((arch, exp_rva, sections))
}

fn rva_to_offset(rva: u32, sections: &[PeSection]) -> Option<usize> {
    for s in sections {
        let span = s.vsize.max(s.rsize);
        if rva >= s.va && rva < s.va.saturating_add(span) {
            return Some(s.rptr.saturating_add(rva - s.va) as usize);
        }
    }
    None
}

fn find_pe_export_rva_in_parsed(
    data: &[u8],
    exp_rva: u32,
    sections: &[PeSection],
    target_name: &str,
) -> Option<u32> {
    let exp_off = rva_to_offset(exp_rva, sections)?;
    if exp_off + 40 > data.len() {
        return None;
    }
    let num_names = u32::from_le_bytes(data[exp_off + 24..exp_off + 28].try_into().unwrap()) as usize;
    let addr_funcs_rva = u32::from_le_bytes(data[exp_off + 28..exp_off + 32].try_into().unwrap());
    let addr_names_rva = u32::from_le_bytes(data[exp_off + 32..exp_off + 36].try_into().unwrap());
    let addr_ords_rva = u32::from_le_bytes(data[exp_off + 36..exp_off + 40].try_into().unwrap());

    let funcs_off = rva_to_offset(addr_funcs_rva, sections)?;
    let names_off = rva_to_offset(addr_names_rva, sections)?;
    let ords_off = rva_to_offset(addr_ords_rva, sections)?;

    for i in 0..num_names.min(100_000) {
        let n_entry = names_off + i * 4;
        if n_entry + 4 > data.len() {
            break;
        }
        let n_rva = u32::from_le_bytes(data[n_entry..n_entry + 4].try_into().unwrap());
        let Some(n_off) = rva_to_offset(n_rva, sections) else {
            continue;
        };
        if n_off >= data.len() {
            continue;
        }
        let end = memchr::memchr(0, &data[n_off..])
            .map(|k| n_off + k)
            .unwrap_or(data.len());
        if &data[n_off..end] == target_name.as_bytes() {
            let o_entry = ords_off + i * 2;
            if o_entry + 2 > data.len() {
                return None;
            }
            let ord = u16::from_le_bytes(data[o_entry..o_entry + 2].try_into().unwrap()) as usize;
            let f_entry = funcs_off + ord * 4;
            if f_entry + 4 > data.len() {
                return None;
            }
            return Some(u32::from_le_bytes(
                data[f_entry..f_entry + 4].try_into().unwrap(),
            ));
        }
    }
    None
}

/// Automatically select the primary Kirikiri2 / KirikiriZ game executable inside `resolved_dir`.
pub fn select_kirikiri_exe(resolved_dir: &Path) -> Result<(PathBuf, PeInfo), ScanError> {
    let mut best: Option<(i32, u64, PathBuf, PeInfo)> = None;

    let rd = std::fs::read_dir(resolved_dir)?;
    for entry in rd.flatten() {
        let p = entry.path();
        if !p.is_file() {
            continue;
        }
        let Some(ext) = p.extension().and_then(|s| s.to_str()) else {
            continue;
        };
        if !ext.eq_ignore_ascii_case("exe") {
            continue;
        }
        let Ok(pe) = inspect_pe_file(&p) else {
            continue;
        };
        let fname = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_owned();
        let lower = fname.to_ascii_lowercase();
        let size = std::fs::metadata(&p).map(|m| m.len()).unwrap_or(0);

        let mut score = 0i32;
        if pe.has_tvp_exporter {
            score += 100;
        }
        if let Some(stem) = p.file_stem() {
            let mut cf_name = stem.to_os_string();
            cf_name.push(".cf");
            if resolved_dir.join(cf_name).is_file() {
                score += 60;
            }
        }
        if size >= 1_500_000 {
            score += 20;
        }
        if lower.contains("install")
            || lower.contains("uninstall")
            || lower.contains("setup")
            || lower.contains("patch")
            || lower.contains("updater")
            || lower.contains("support")
            || lower.contains("config")
            || lower.contains("bootstrap")
            || lower.contains("redist")
            || fname.contains("破損チェック")
            || fname.contains("チェックツール")
        {
            score -= 200;
        }

        let replace = match &best {
            None => true,
            Some((b_score, b_size, _, _)) => (score, size) > (*b_score, *b_size),
        };
        if replace {
            best = Some((score, size, p, pe));
        }
    }

    best.map(|(_, _, p, pe)| (p, pe)).ok_or_else(|| {
        ScanError::Parse(format!(
            "no Kirikiri executable (.exe) found in {}",
            resolved_dir.display()
        ))
    })
}

/// Format a Windows path as a Kirikiri native `file://./<drive>/<path>` URL prefix.
pub fn to_krkr_file_url(path: &Path) -> Option<String> {
    let s = strip_unc_prefix(&path.to_string_lossy()).replace('\\', "/");
    let bytes = s.as_bytes();
    if bytes.len() >= 3 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' && bytes[2] == b'/' {
        let drive = (bytes[0] as char).to_ascii_lowercase();
        Some(format!("file://./{drive}/{}", &s[3..]))
    } else {
        None
    }
}

/// Build the ordered candidate Kirikiri VFS paths to try for an XP3 entry.
///
/// Bare / auto-path virtual paths (`<basename>`, `<relative_vpath>`) are ALWAYS tried BEFORE
/// explicit archive-qualified fallbacks (`archive://...`, `file://...>...`) so that active
/// localized patches mounted via `Storages.addAutoPath` or hook DLLs (e.g. `xmoe_sabbat_chs.dll`)
/// take priority over raw base `.xp3` archives.
pub fn build_vfs_candidate_paths(
    archive_name: &str,
    archive_path: &Path,
    internal_path: &str,
) -> Vec<String> {
    build_vfs_candidate_paths_ordered(archive_name, archive_path, internal_path, false)
}

fn build_vfs_candidate_paths_ordered(
    archive_name: &str,
    archive_path: &Path,
    internal_path: &str,
    prefer_relative_over_basename: bool,
) -> Vec<String> {
    let internal_fwd = internal_path.replace('\\', "/");
    let internal_trimmed = internal_fwd.trim_start_matches("./");
    let basename = internal_trimmed.rsplit('/').next().unwrap_or(internal_trimmed);

    let mut out = Vec::with_capacity(5);
    let mut push_unique = |s: String| {
        if !s.is_empty() && !out.contains(&s) {
            out.push(s);
        }
    };

    // 1–2. Bare / auto-path virtual paths FIRST so active game VFS priority & patch hooks win
    if prefer_relative_over_basename {
        push_unique(internal_trimmed.to_owned());
        push_unique(basename.to_owned());
    } else {
        push_unique(basename.to_owned());
        push_unique(internal_trimmed.to_owned());
    }

    // 3–5. Explicit archive-qualified fallbacks ONLY if bare auto-path lookup fails
    push_unique(format!("archive://{archive_name}/{internal_trimmed}"));
    if let Some(url) = to_krkr_file_url(archive_path) {
        push_unique(format!("{url}>{internal_trimmed}"));
    }
    push_unique(format!("{archive_name}>{internal_trimmed}"));

    out
}

fn strip_unc_prefix(s: &str) -> &str {
    s.strip_prefix(r"\\?\").unwrap_or(s)
}

#[cfg(not(windows))]
pub fn vfs_scan_game_dir(
    _game_dir: impl AsRef<Path>,
    _opts: &VfsScanOptions,
) -> Result<ScanResult, ScanError> {
    Err(ScanError::Parse(
        "vfs-scan is only supported on Windows".into(),
    ))
}

#[cfg(windows)]
pub fn vfs_scan_game_dir(
    game_dir: impl AsRef<Path>,
    opts: &VfsScanOptions,
) -> Result<ScanResult, ScanError> {
    let input = game_dir.as_ref();
    if !input.exists() {
        return Err(ScanError::PathNotFound(
            input.to_string_lossy().into_owned(),
        ));
    }
    let start = Instant::now();
    match win_impl::vfs_scan_game_dir_win(input, opts) {
        Ok(mut res) => {
            if crate::known_db::apply_known_db_fallback(
                &mut res,
                opts.vndb_id.as_deref(),
                opts.known_db.as_deref(),
            )? {
                let resolved = resolve_nested_game_dir(input);
                apply_runtime_cn_patch_flag(&mut res, input, &resolved);
                res.elapsed_ms = start.elapsed().as_millis() as u64;
            }
            Ok(res)
        }
        Err(e) => {
            if opts.vndb_id.is_some() {
                let mut fallback = ScanResult::empty(
                    input,
                    "kirikiri",
                    "Kirikiri / KAG (VFS)",
                    ScanStatus::EncryptedUnsupported,
                );
                fallback.notes.push(format!("VFS scan failed: {e}"));
                if crate::known_db::apply_known_db_fallback(
                    &mut fallback,
                    opts.vndb_id.as_deref(),
                    opts.known_db.as_deref(),
                )? {
                    let resolved = resolve_nested_game_dir(input);
                    apply_runtime_cn_patch_flag(&mut fallback, input, &resolved);
                    fallback.elapsed_ms = start.elapsed().as_millis() as u64;
                    return Ok(fallback);
                }
            }
            Err(e)
        }
    }
}

#[cfg(windows)]
mod win_impl {
    use super::*;
    use core::ffi::c_void;
    use core::mem::size_of;
    use core::ptr;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, ERROR_IO_PENDING, ERROR_PIPE_CONNECTED, HANDLE, HMODULE,
        INVALID_HANDLE_VALUE, MAX_PATH, WAIT_OBJECT_0,
    };
    use windows_sys::Win32::Storage::FileSystem::{
        ReadFile, WriteFile, FILE_FLAG_OVERLAPPED, PIPE_ACCESS_DUPLEX,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::WriteProcessMemory;
    use windows_sys::Win32::System::IO::{CancelIo, GetOverlappedResult, OVERLAPPED};
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicProcessIdList,
        JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject,
        JOBOBJECT_BASIC_PROCESS_ID_LIST, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
        JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    };
    use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
    use windows_sys::Win32::System::Memory::{
        VirtualAllocEx, VirtualFreeEx, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_READWRITE,
    };
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_TYPE_BYTE, PIPE_WAIT,
    };
    use windows_sys::Win32::System::ProcessStatus::{
        EnumProcessModulesEx, GetModuleFileNameExW, LIST_MODULES_32BIT, LIST_MODULES_64BIT,
    };
    use windows_sys::Win32::System::Registry::{
        RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY, HKEY_LOCAL_MACHINE, KEY_READ, REG_SZ,
    };
    use windows_sys::Win32::System::Threading::{
        CreateEventW, CreateProcessW, CreateRemoteThread, GetExitCodeProcess, IsWow64Process,
        OpenProcess, ResumeThread, WaitForInputIdle, WaitForSingleObject, CREATE_SUSPENDED,
        PROCESS_CREATE_THREAD, PROCESS_INFORMATION, PROCESS_QUERY_INFORMATION,
        PROCESS_VM_OPERATION, PROCESS_VM_READ, PROCESS_VM_WRITE, STARTF_USESHOWWINDOW,
        STARTUPINFOW,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::SW_HIDE;

    const STILL_ACTIVE: u32 = 259;

    // Wire protocol tags (must match `crates/krkr-vfs-probe/src/lib.rs`)
    const MSG_HELLO: u8 = 0x01;
    const MSG_FILE_DATA: u8 = 0x02;
    const MSG_FILE_NOT_FOUND: u8 = 0x03;
    const MSG_ERROR: u8 = 0x04;
    const MSG_BYE: u8 = 0x05;

    const CMD_FETCH: u8 = 0x10;
    const CMD_DONE: u8 = 0x11;

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
                unsafe {
                    CloseHandle(self.0);
                }
            }
        }
    }

    struct TempDirGuard(PathBuf);
    impl Drop for TempDirGuard {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn to_wide_nul(s: &str) -> Vec<u16> {
        let mut v: Vec<u16> = s.encode_utf16().collect();
        v.push(0);
        v
    }

    fn locate_probe_dll(arch: PeArch, override_path: Option<&Path>) -> Result<PathBuf, ScanError> {
        if let Some(p) = override_path {
            if p.is_file() {
                return Ok(canonical_win_path(p));
            }
            return Err(ScanError::PathNotFound(p.to_string_lossy().into_owned()));
        }

        let target_triple = match arch {
            PeArch::X86 => "i686-pc-windows-msvc",
            PeArch::X64 => "x86_64-pc-windows-msvc",
        };

        let mut candidates = Vec::new();
        if let Ok(exe) = std::env::current_exe() {
            if let Some(exe_dir) = exe.parent() {
                // Prefer same build profile as the running host binary
                let is_release = exe_dir
                    .file_name()
                    .and_then(|s| s.to_str())
                    .is_some_and(|s| s.eq_ignore_ascii_case("release"));
                let (p1, p2) = if is_release {
                    ("release", "debug")
                } else {
                    ("debug", "release")
                };

                candidates.extend(super::probe_dll_candidates_for_exe_dir(exe_dir, arch));

                // Walk up looking for Cargo `target/` directory
                let mut cur = Some(exe_dir);
                for _ in 0..4 {
                    let Some(d) = cur else { break };
                    if d.file_name()
                        .and_then(|s| s.to_str())
                        .is_some_and(|s| s.eq_ignore_ascii_case("target"))
                    {
                        candidates.push(d.join(target_triple).join(p1).join("krkr_vfs_probe.dll"));
                        candidates.push(d.join(target_triple).join(p2).join("krkr_vfs_probe.dll"));
                        if arch == PeArch::X64 {
                            candidates.push(d.join(p1).join("krkr_vfs_probe.dll"));
                            candidates.push(d.join(p2).join("krkr_vfs_probe.dll"));
                        }
                        break;
                    }
                    candidates.push(
                        d.join("target")
                            .join(target_triple)
                            .join(p1)
                            .join("krkr_vfs_probe.dll"),
                    );
                    candidates.push(
                        d.join("target")
                            .join(target_triple)
                            .join(p2)
                            .join("krkr_vfs_probe.dll"),
                    );
                    cur = d.parent();
                }
            }
        }

        if let Ok(cwd) = std::env::current_dir() {
            candidates.push(
                cwd.join("target")
                    .join(target_triple)
                    .join("release")
                    .join("krkr_vfs_probe.dll"),
            );
            candidates.push(
                cwd.join("target")
                    .join(target_triple)
                    .join("debug")
                    .join("krkr_vfs_probe.dll"),
            );
        }

        for c in &candidates {
            if c.is_file() {
                return Ok(canonical_win_path(c));
            }
        }

        Err(ScanError::Parse(format!(
            "could not find {} probe DLL (`krkr_vfs_probe.dll` for `{target_triple}`). Build it with: cargo build -p krkr-vfs-probe --release --target {target_triple}",
            arch.label()
        )))
    }

    fn canonical_win_path(p: &Path) -> PathBuf {
        let abs = std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
        let s = abs.to_string_lossy();
        PathBuf::from(strip_unc_prefix(&s))
    }

    pub fn vfs_scan_game_dir_win(
        input_path: &Path,
        opts: &VfsScanOptions,
    ) -> Result<ScanResult, ScanError> {
        if opts.pid.is_some() || opts.locale != VfsLocale::Auto {
            let forced = match opts.locale {
                VfsLocale::Auto | VfsLocale::None => None,
                other => Some(other),
            };
            return vfs_scan_single_attempt(input_path, opts, forced);
        }

        // Auto mode: try direct launch first; if it fails or extracts 0 characters and Locale
        // Emulator is installed, retry cleanly under Japanese (`ja-JP`), then Simplified Chinese (`zh-Hans`).
        let first = vfs_scan_single_attempt(input_path, opts, None);
        if let Ok(ref res) = first {
            if res.total_chars_no_punct > 0 {
                return first;
            }
        }

        let mut last = first;
        for fallback_loc in [VfsLocale::Jp, VfsLocale::Chs] {
            if find_locale_emulator_profile(fallback_loc).is_none() {
                continue;
            }
            let attempt = vfs_scan_single_attempt(input_path, opts, Some(fallback_loc));
            if let Ok(ref res) = attempt {
                if res.total_chars_no_punct > 0 {
                    return attempt;
                }
            }
            // Prefer returning an Ok(ScanResult) over an Err if we got one
            if attempt.is_ok() || last.is_err() {
                last = attempt;
            }
        }
        last
    }

    fn vfs_scan_single_attempt(
        input_path: &Path,
        opts: &VfsScanOptions,
        le_locale: Option<VfsLocale>,
    ) -> Result<ScanResult, ScanError> {
        if !input_path.exists() {
            return Err(ScanError::PathNotFound(
                input_path.to_string_lossy().into_owned(),
            ));
        }

        let start = Instant::now();
        let deadline = start + Duration::from_millis(opts.timeout_ms.max(5_000));
        let resolved = resolve_nested_game_dir(input_path);

        // Step 1: Enumerate XP3 candidate scripts statically (strictly read-only)
        let plan = enumerate_xp3_script_candidates(&resolved);
        let mut notes = plan.notes.clone();

        // Step 2: Acquire target process (attach vs auto-launch in kill-on-close Job Object)
        let _job_guard: Option<HandleGuard>;
        let _temp_dp_guard: Option<TempDirGuard>;
        let proc_guard: HandleGuard;
        let target_pid: u32;
        let target_arch: PeArch;

        if let Some(pid) = opts.pid {
            let access = PROCESS_CREATE_THREAD
                | PROCESS_QUERY_INFORMATION
                | PROCESS_VM_OPERATION
                | PROCESS_VM_WRITE
                | PROCESS_VM_READ;
            let h_proc = unsafe { OpenProcess(access, 0, pid) };
            if h_proc.is_null() {
                return Err(ScanError::Io(std::io::Error::last_os_error()));
            }
            proc_guard = HandleGuard(h_proc);
            target_pid = pid;
            target_arch = detect_process_arch(h_proc)?;
            _job_guard = None;
            _temp_dp_guard = None;
            notes.push(format!(
                "VFS attach mode: PID {pid} ({})",
                target_arch.label()
            ));
        } else {
            let (exe_path, pe_info) = if let Some(ref ov) = opts.exe_override {
                (ov.clone(), inspect_pe_file(ov)?)
            } else {
                select_kirikiri_exe(&resolved)?
            };
            target_arch = pe_info.arch;

            // Create kill-on-close Job Object BEFORE resuming the process
            let job = create_kill_on_close_job()?;
            // Redirect Kirikiri -datapath to an ephemeral temp dir so the game directory stays 100% read-only
            let temp_dp = std::env::temp_dir().join(format!(
                "vn-wordcount-krkr-dp-{}-{}",
                std::process::id(),
                start.elapsed().as_nanos()
            ));
            let _ = std::fs::create_dir_all(&temp_dp);
            let temp_dp_guard = TempDirGuard(temp_dp.clone());

            let exe_name = exe_path
                .file_name()
                .and_then(|s| s.to_str())
                .unwrap_or("game.exe")
                .to_owned();

            let (proc_g, pid) = if let Some(loc) = le_locale {
                let (le_proc, guid) = find_locale_emulator_profile(loc).ok_or_else(|| {
                    ScanError::Parse(format!(
                        "Locale Emulator profile `{}` not found in registry/LEConfig.xml",
                        loc.location_tag().unwrap_or("unknown")
                    ))
                })?;
                let (h_le, h_thread, le_pid) =
                    spawn_suspended_via_le(&le_proc, &guid, &exe_path, &resolved, &temp_dp)?;
                let le_g = HandleGuard(h_le);
                let thread_g = HandleGuard(h_thread);
                if unsafe { AssignProcessToJobObject(job.0, le_g.0) } == 0 {
                    return Err(ScanError::Io(std::io::Error::last_os_error()));
                }
                unsafe {
                    ResumeThread(thread_g.0);
                }
                drop(thread_g);

                let (child_g, child_pid) =
                    wait_for_job_child_process(job.0, le_pid, &exe_name, deadline)?;
                drop(le_g);
                notes.push(format!(
                    "VFS auto-launch (Locale Emulator {}): {exe_name} (PID {child_pid}, {}, TVPGetFunctionExporter={})",
                    loc.location_tag().unwrap_or(""),
                    target_arch.label(),
                    pe_info.has_tvp_exporter
                ));
                (child_g, child_pid)
            } else {
                let (h_proc, h_thread, pid) =
                    spawn_suspended_kirikiri(&exe_path, &resolved, &temp_dp)?;
                let proc_g = HandleGuard(h_proc);
                let thread_g = HandleGuard(h_thread);
                if unsafe { AssignProcessToJobObject(job.0, proc_g.0) } == 0 {
                    return Err(ScanError::Io(std::io::Error::last_os_error()));
                }
                notes.push(format!(
                    "VFS auto-launch: {exe_name} (PID {pid}, {}, TVPGetFunctionExporter={})",
                    target_arch.label(),
                    pe_info.has_tvp_exporter
                ));
                unsafe {
                    ResumeThread(thread_g.0);
                }
                drop(thread_g);

                // If the launched executable is a small launcher (e.g. a Chinese patch loader)
                // that spawns the actual Kirikiri engine process as a child, pivot to that child
                // inside the same Job Object.
                let is_small_launcher = !pe_info.has_tvp_exporter
                    && std::fs::metadata(&exe_path).map(|m| m.len()).unwrap_or(0) < 1_000_000;
                if is_small_launcher {
                    if let Ok((child_g, child_pid)) =
                        wait_for_job_child_process(job.0, pid, ".exe", deadline)
                    {
                        notes.push(format!(
                            "VFS pivoted from launcher PID {pid} to child Kirikiri PID {child_pid}"
                        ));
                        drop(proc_g);
                        (child_g, child_pid)
                    } else {
                        (proc_g, pid)
                    }
                } else {
                    (proc_g, pid)
                }
            };

            let expect_plugins = resolved.join("plugin").is_dir()
                || std::fs::read_dir(&resolved).ok().is_some_and(|rd| {
                    rd.flatten().any(|e| {
                        e.path()
                            .extension()
                            .and_then(|s| s.to_str())
                            .is_some_and(|s| s.eq_ignore_ascii_case("tpm"))
                    })
                });
            let loaded_plugins = wait_for_kirikiri_ready(
                proc_g.0,
                target_arch,
                pe_info.has_tvp_exporter,
                expect_plugins,
                deadline,
            )?;
            if !loaded_plugins.is_empty() {
                notes.push(format!(
                    "VFS loaded plugins ({}): {}",
                    loaded_plugins.len(),
                    loaded_plugins
                        .iter()
                        .take(5)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }

            _job_guard = Some(job);
            _temp_dp_guard = Some(temp_dp_guard);
            proc_guard = proc_g;
            target_pid = pid;
        }

        // Step 3: Locate architecture-matched probe DLL from our build output directory
        let probe_dll = locate_probe_dll(target_arch, opts.probe_dll_override.as_deref())?;

        // Step 4: Create Named Pipe server BEFORE injecting
        let pipe_name = format!("\\\\.\\pipe\\vn-wordcount-krkr-{target_pid}");
        let pipe_guard = create_pipe_server(&pipe_name)?;
        let ov_event = create_manual_event()?;

        // Step 5: Inject `krkr_vfs_probe.dll` into target process via LoadLibraryW
        inject_dll(proc_guard.0, target_arch, &probe_dll)?;

        // Step 6: Wait for probe to connect to the Named Pipe
        connect_pipe_with_timeout(pipe_guard.0, ov_event.0, deadline)?;

        // Step 7: Receive MSG_HELLO (or MSG_ERROR) from probe
        let (hello_tag, hello_payload) = read_frame(pipe_guard.0, ov_event.0, deadline)?;
        if hello_tag == MSG_ERROR {
            let err_text = String::from_utf8_lossy(&hello_payload);
            return Err(ScanError::Parse(format!("probe error: {err_text}")));
        }
        if hello_tag != MSG_HELLO || hello_payload.len() < 6 {
            return Err(ScanError::Parse(format!(
                "unexpected initial probe message tag 0x{hello_tag:02X}"
            )));
        }
        let probe_bits = hello_payload[0];
        let exp_src = hello_payload[1];
        let tjs_len_off = u32::from_le_bytes(hello_payload[2..6].try_into().unwrap());
        let probe_info = String::from_utf8_lossy(&hello_payload[6..]).into_owned();
        notes.push(format!(
            "VFS probe connected ({probe_bits}-bit, source={exp_src}:{probe_info}, tjs_len_off=0x{tjs_len_off:X})"
        ));

        // Step 8: Stream decrypted scripts over Named Pipe strictly in RAM
        let mut counter = TextCounter::new();
        let mut files_scanned = 0usize;
        let mut files_not_found = 0usize;
        let mut files_invalid = 0usize;
        let mut resolved_via_bare = 0usize;
        let mut resolved_via_archive = 0usize;
        let mut invalid_samples: Vec<String> = Vec::new();
        let mut req_id = 1u32;

        if !plan.candidates.is_empty() {
            // Detect whether any distinct candidates within the same archive share a basename
            // (e.g. `route_a/01.ks` vs `route_b/01.ks`). If so, try `<relative_vpath>` before
            // `<basename>` so bare lookup does not collapse two distinct scripts.
            let mut basename_counts: std::collections::HashMap<&str, usize> =
                std::collections::HashMap::new();
            for cand in &plan.candidates {
                *basename_counts.entry(cand.basename.as_str()).or_insert(0) += 1;
            }
            let mut seen_resolved_paths: HashSet<String> = HashSet::new();

            for cand in &plan.candidates {
                if Instant::now() >= deadline {
                    notes.push("VFS scan reached timeout before all candidates completed".into());
                    break;
                }
                let has_collision = basename_counts
                    .get(cand.basename.as_str())
                    .copied()
                    .unwrap_or(0)
                    > 1;
                let vfs_paths = build_vfs_candidate_paths_ordered(
                    &cand.archive_name,
                    &cand.archive_path,
                    &cand.internal_path,
                    has_collision,
                );
                let res = fetch_over_pipe(
                    pipe_guard.0,
                    ov_event.0,
                    req_id,
                    &cand.norm_path,
                    &vfs_paths,
                    deadline,
                )?;
                req_id = req_id.wrapping_add(1);

                match res {
                    FetchResult::Data {
                        resolved_path,
                        data,
                    } => {
                        let resolved_norm = resolved_path.replace('\\', "/").to_ascii_lowercase();
                        if !seen_resolved_paths.insert(resolved_norm.clone()) {
                            continue;
                        }
                        if resolved_norm.starts_with("archive://")
                            || resolved_norm.starts_with("file://")
                            || resolved_norm.contains('>')
                        {
                            resolved_via_archive += 1;
                        } else {
                            resolved_via_bare += 1;
                        }
                        if parse_krkr_script_bytes(&cand.norm_path, &data, &mut counter) {
                            files_scanned += 1;
                        } else {
                            files_invalid += 1;
                            if invalid_samples.len() < 4 {
                                let hex: String = data
                                    .iter()
                                    .take(16)
                                    .map(|b| format!("{b:02X}"))
                                    .collect::<Vec<_>>()
                                    .join(" ");
                                invalid_samples.push(format!(
                                    "{} ({} B via {}): {}",
                                    cand.norm_path,
                                    data.len(),
                                    resolved_path,
                                    hex
                                ));
                            }
                        }
                    }
                    FetchResult::NotFound => {
                        files_not_found += 1;
                    }
                }
            }
        } else {
            // Encrypted-index BFS crawl fallback
            notes.push(
                "XP3 index yielded no script list; crawling entry points via Kirikiri VFS".into(),
            );
            let mut queue: VecDeque<String> = VecDeque::new();
            let mut visited: HashSet<String> = HashSet::new();
            for seed in [
                "startup.tjs",
                "first.ks",
                "sysscn/first.ks",
                "scenario/first.ks",
                "system/Initialize.tjs",
                "Initialize.tjs",
                "system/Config.tjs",
                "scenario/start.ks",
                "start.ks",
            ] {
                let norm = seed.to_ascii_lowercase();
                if visited.insert(norm) {
                    queue.push_back(seed.to_owned());
                }
            }

            let mut crawled = 0usize;
            while let Some(path) = queue.pop_front() {
                if crawled >= 5_000 || Instant::now() >= deadline {
                    break;
                }
                crawled += 1;
                let mut vfs_paths = vec![path.clone()];
                for xp3 in &plan.xp3_files {
                    if let Some(aname) = xp3.file_name().and_then(|s| s.to_str()) {
                        vfs_paths.push(format!("archive://{aname}/{path}"));
                        if let Some(url) = to_krkr_file_url(xp3) {
                            vfs_paths.push(format!("{url}>{path}"));
                        }
                    }
                }

                let res = fetch_over_pipe(
                    pipe_guard.0,
                    ov_event.0,
                    req_id,
                    &path,
                    &vfs_paths,
                    deadline,
                )?;
                req_id = req_id.wrapping_add(1);

                if let FetchResult::Data { data, .. } = res {
                    let norm = path.replace('\\', "/").to_ascii_lowercase();
                    // Crawl references from `.tjs` and `.ks` text buffers
                    if norm.ends_with(".tjs") || norm.ends_with(".ks") {
                        let text = decode_bytes(&data, EncodingHint::Auto);
                        for next_ref in extract_krkr_crawl_refs(&text) {
                            let next_norm = next_ref.to_ascii_lowercase();
                            if visited.insert(next_norm) {
                                queue.push_back(next_ref);
                            }
                        }
                    }
                    if (norm.ends_with(".ks") || norm.ends_with(".scn"))
                        && !is_system_script_name(&norm)
                    {
                        if parse_krkr_script_bytes(&norm, &data, &mut counter) {
                            files_scanned += 1;
                        } else {
                            files_invalid += 1;
                        }
                    }
                }
            }
        }

        // Step 9: Cleanly ask probe thread to exit
        let bye_deadline = Instant::now() + Duration::from_secs(2);
        let _ = write_frame(pipe_guard.0, ov_event.0, CMD_DONE, &[], bye_deadline);
        let _ = read_frame(pipe_guard.0, ov_event.0, bye_deadline);

        if resolved_via_bare > 0 || resolved_via_archive > 0 {
            notes.push(format!(
                "VFS resolution: {resolved_via_bare} via bare auto-path, {resolved_via_archive} via archive fallback"
            ));
        }
        if files_not_found > 0 {
            notes.push(format!(
                "VFS: {files_not_found} candidate paths not found via TVPCreateIStream"
            ));
        }
        if files_invalid > 0 {
            notes.push(format!(
                "VFS: {files_invalid} streams returned non-script or unrecognized payload"
            ));
            for sample in invalid_samples {
                notes.push(format!("  unrecognized stream: {sample}"));
            }
        }

        let files_encrypted_skipped = files_invalid;
        let status = if counter.total_chars_no_punct > 0 {
            if files_invalid > 0 {
                ScanStatus::PartialEncrypted
            } else {
                ScanStatus::Supported
            }
        } else {
            ScanStatus::EncryptedUnsupported
        };

        let scan_opts = ScanOptions {
            sample_count: opts.sample_count,
            ..ScanOptions::default()
        };
        let mut result = ScanResult::from_counter(
            input_path,
            "kirikiri",
            "Kirikiri / KAG (VFS)",
            status,
            files_scanned,
            files_encrypted_skipped,
            &counter,
            &scan_opts,
            notes,
        );
        apply_runtime_cn_patch_flag(&mut result, input_path, &resolved);
        result.elapsed_ms = start.elapsed().as_millis() as u64;

        // Dropping `_job_guard` here terminates the auto-launched game cleanly with zero orphans.
        Ok(result)
    }

    fn create_kill_on_close_job() -> Result<HandleGuard, ScanError> {
        let h_job = unsafe { CreateJobObjectW(ptr::null(), ptr::null()) };
        if h_job.is_null() {
            return Err(ScanError::Io(std::io::Error::last_os_error()));
        }
        let guard = HandleGuard(h_job);
        let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { core::mem::zeroed() };
        info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
        let ok = unsafe {
            SetInformationJobObject(
                guard.0,
                JobObjectExtendedLimitInformation,
                &info as *const _ as *const c_void,
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
            )
        };
        if ok == 0 {
            return Err(ScanError::Io(std::io::Error::last_os_error()));
        }
        Ok(guard)
    }

    fn spawn_suspended_kirikiri(
        exe_path: &Path,
        work_dir: &Path,
        temp_datapath: &Path,
    ) -> Result<(HANDLE, HANDLE, u32), ScanError> {
        let exe_str = strip_unc_prefix(&exe_path.to_string_lossy()).to_owned();
        let dp_str = strip_unc_prefix(&temp_datapath.to_string_lossy()).replace('\\', "/");
        // Kirikiri2 & KirikiriZ honor command-line options with highest priority over `.cf` files:
        // `"-datapath=..."` keeps savedata / krkr.console.log strictly outside the game directory.
        let cmdline = format!("\"{exe_str}\" \"-datapath={dp_str}\" -logerror=no -debugwin=no");

        let app_w = to_wide_nul(&exe_str);
        let mut cmd_w = to_wide_nul(&cmdline);
        let dir_w = to_wide_nul(strip_unc_prefix(&work_dir.to_string_lossy()));

        let mut si: STARTUPINFOW = unsafe { core::mem::zeroed() };
        si.cb = size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE as u16;

        let mut pi: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
        let ok = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                CREATE_SUSPENDED,
                ptr::null(),
                dir_w.as_ptr(),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(ScanError::Io(std::io::Error::last_os_error()));
        }

        Ok((pi.hProcess, pi.hThread, pi.dwProcessId))
    }

    fn spawn_suspended_via_le(
        le_proc: &Path,
        guid: &str,
        exe_path: &Path,
        work_dir: &Path,
        temp_datapath: &Path,
    ) -> Result<(HANDLE, HANDLE, u32), ScanError> {
        let le_str = strip_unc_prefix(&le_proc.to_string_lossy()).to_owned();
        let exe_str = strip_unc_prefix(&exe_path.to_string_lossy()).to_owned();
        let dp_str = strip_unc_prefix(&temp_datapath.to_string_lossy()).replace('\\', "/");
        let cmdline = format!(
            "\"{le_str}\" -runas {guid} \"{exe_str}\" \"-datapath={dp_str}\" -logerror=no -debugwin=no"
        );

        let app_w = to_wide_nul(&le_str);
        let mut cmd_w = to_wide_nul(&cmdline);
        let dir_w = to_wide_nul(strip_unc_prefix(&work_dir.to_string_lossy()));

        let mut si: STARTUPINFOW = unsafe { core::mem::zeroed() };
        si.cb = size_of::<STARTUPINFOW>() as u32;
        si.dwFlags = STARTF_USESHOWWINDOW;
        si.wShowWindow = SW_HIDE as u16;

        let mut pi: PROCESS_INFORMATION = unsafe { core::mem::zeroed() };
        let ok = unsafe {
            CreateProcessW(
                app_w.as_ptr(),
                cmd_w.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                0,
                CREATE_SUSPENDED,
                ptr::null(),
                dir_w.as_ptr(),
                &si,
                &mut pi,
            )
        };
        if ok == 0 {
            return Err(ScanError::Io(std::io::Error::last_os_error()));
        }

        Ok((pi.hProcess, pi.hThread, pi.dwProcessId))
    }

    fn wait_for_job_child_process(
        h_job: HANDLE,
        launcher_pid: u32,
        expected_exe_name: &str,
        deadline: Instant,
    ) -> Result<(HandleGuard, u32), ScanError> {
        let access = PROCESS_CREATE_THREAD
            | PROCESS_QUERY_INFORMATION
            | PROCESS_VM_OPERATION
            | PROCESS_VM_WRITE
            | PROCESS_VM_READ;
        let expected_lower = expected_exe_name.to_ascii_lowercase();

        #[repr(C)]
        struct JobPidBuf {
            hdr: JOBOBJECT_BASIC_PROCESS_ID_LIST,
            extra: [usize; 31],
        }

        while Instant::now() < deadline {
            let mut buf: JobPidBuf = unsafe { core::mem::zeroed() };
            let mut ret_len = 0u32;
            let ok = unsafe {
                QueryInformationJobObject(
                    h_job,
                    JobObjectBasicProcessIdList,
                    &mut buf as *mut _ as *mut c_void,
                    size_of::<JobPidBuf>() as u32,
                    &mut ret_len,
                )
            };
            if ok != 0 {
                let count = (buf.hdr.NumberOfProcessIdsInList as usize).min(32);
                let pids_ptr = buf.hdr.ProcessIdList.as_ptr();
                for i in 0..count {
                    let pid = unsafe { *pids_ptr.add(i) } as u32;
                    if pid == 0 || pid == launcher_pid {
                        continue;
                    }
                    let h = unsafe { OpenProcess(access, 0, pid) };
                    if h.is_null() {
                        continue;
                    }
                    let guard = HandleGuard(h);
                    let mut path_buf = [0u16; MAX_PATH as usize];
                    let n = unsafe {
                        GetModuleFileNameExW(
                            guard.0,
                            ptr::null_mut(),
                            path_buf.as_mut_ptr(),
                            path_buf.len() as u32,
                        )
                    } as usize;
                    let img = String::from_utf16_lossy(&path_buf[..n.min(path_buf.len())]);
                    let img_lower = img.to_ascii_lowercase();
                    if img_lower.ends_with(&expected_lower)
                        || (!img_lower.is_empty() && !img_lower.ends_with("leproc.exe"))
                    {
                        return Ok((guard, pid));
                    }
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        }

        Err(ScanError::Parse(format!(
            "timed out waiting for Locale Emulator to spawn `{expected_exe_name}`"
        )))
    }

    fn find_locale_emulator_profile(locale: VfsLocale) -> Option<(PathBuf, String)> {
        let loc_tag = locale.location_tag()?;
        let le_dir = find_locale_emulator_dir()?;
        let le_proc = le_dir.join("LEProc.exe");
        let le_cfg = le_dir.join("LEConfig.xml");
        if !le_proc.is_file() || !le_cfg.is_file() {
            return None;
        }
        let xml = std::fs::read_to_string(&le_cfg).ok()?;
        let guid = parse_le_config_guid(&xml, loc_tag)?;
        Some((le_proc, guid))
    }

    fn find_locale_emulator_dir() -> Option<PathBuf> {
        let subkey = to_wide_nul(
            r"SOFTWARE\Classes\CLSID\{C52B9871-E5E9-41FD-B84D-C5ACADBEC7AE}\InprocServer32",
        );
        let value = to_wide_nul("CodeBase");
        let mut hkey: HKEY = ptr::null_mut();
        let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, subkey.as_ptr(), 0, KEY_READ, &mut hkey) };
        if rc != 0 {
            return None;
        }
        let mut data_type = 0u32;
        let mut buf = [0u16; 1024];
        let mut byte_len = (buf.len() * size_of::<u16>()) as u32;
        let rc2 = unsafe {
            RegQueryValueExW(
                hkey,
                value.as_ptr(),
                ptr::null(),
                &mut data_type,
                buf.as_mut_ptr() as *mut u8,
                &mut byte_len,
            )
        };
        unsafe {
            RegCloseKey(hkey);
        }
        if rc2 != 0 || data_type != REG_SZ {
            return None;
        }
        let u16_len = ((byte_len as usize) / 2).min(buf.len());
        let raw = String::from_utf16_lossy(&buf[..u16_len]);
        let trimmed = raw.trim_end_matches('\0');
        let path_str = trimmed
            .strip_prefix("file:///")
            .or_else(|| trimmed.strip_prefix("file://"))
            .unwrap_or(trimmed);
        PathBuf::from(path_str).parent().map(Path::to_path_buf)
    }

    fn parse_le_config_guid(xml: &str, location_tag: &str) -> Option<String> {
        let loc_needle = format!("<Location>{location_tag}</Location>");
        let mut fallback_guid: Option<String> = None;

        for block in xml.split("<Profile ").skip(1) {
            let Some(end_idx) = block.find("</Profile>") else {
                continue;
            };
            let body = &block[..end_idx];
            if !body.contains(&loc_needle) {
                continue;
            }
            let Some(gpos) = body.find("Guid=\"") else {
                continue;
            };
            let rest = &body[gpos + 6..];
            let Some(gend) = rest.find('"') else {
                continue;
            };
            let guid = rest[..gend].to_owned();
            if body.contains("<RunAsAdmin>false</RunAsAdmin>") {
                return Some(guid);
            }
            if fallback_guid.is_none() {
                fallback_guid = Some(guid);
            }
        }
        fallback_guid
    }

    fn wait_for_kirikiri_ready(
        h_proc: HANDLE,
        arch: PeArch,
        has_direct_exporter: bool,
        expect_plugins: bool,
        deadline: Instant,
    ) -> Result<Vec<String>, ScanError> {
        // Wait briefly for message loop / window initialization
        unsafe {
            WaitForInputIdle(h_proc, 4_000);
        }

        let start = Instant::now();
        let min_wait = Duration::from_millis(1_200);
        let max_wait = Duration::from_millis(7_000);

        loop {
            let mut exit_code = 0u32;
            if unsafe { GetExitCodeProcess(h_proc, &mut exit_code) } != 0
                && exit_code != STILL_ACTIVE
            {
                return Err(ScanError::Parse(format!(
                    "target Kirikiri process exited prematurely with code 0x{exit_code:X}"
                )));
            }

            let elapsed = start.elapsed();
            let k32_ready = find_remote_kernel32_base(h_proc, arch).is_some();
            if k32_ready && elapsed >= min_wait {
                let plugins = list_loaded_plugin_dlls(h_proc, arch);
                if (!expect_plugins && has_direct_exporter)
                    || !plugins.is_empty()
                    || elapsed >= max_wait
                {
                    if !plugins.is_empty() {
                        // Brief settle so plugin V2Link / TVPSetXP3ArchiveExtractionFilter completes
                        std::thread::sleep(Duration::from_millis(250));
                    }
                    return Ok(plugins);
                }
            }

            if Instant::now() >= deadline {
                return Err(ScanError::Parse(
                    "timed out waiting for Kirikiri process initialization".into(),
                ));
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    fn detect_process_arch(h_proc: HANDLE) -> Result<PeArch, ScanError> {
        let mut is_wow64 = 0i32;
        if unsafe { IsWow64Process(h_proc, &mut is_wow64) } == 0 {
            return Err(ScanError::Io(std::io::Error::last_os_error()));
        }
        if is_wow64 != 0 {
            Ok(PeArch::X86)
        } else if cfg!(target_pointer_width = "64") {
            Ok(PeArch::X64)
        } else {
            Ok(PeArch::X86)
        }
    }

    fn enum_remote_modules(h_proc: HANDLE, arch: PeArch) -> Vec<(HMODULE, String)> {
        let flag = match arch {
            PeArch::X86 => LIST_MODULES_32BIT,
            PeArch::X64 => LIST_MODULES_64BIT,
        };
        let mut mods = vec![ptr::null_mut() as HMODULE; 512];
        let mut needed = 0u32;
        let ok = unsafe {
            EnumProcessModulesEx(
                h_proc,
                mods.as_mut_ptr(),
                (mods.len() * size_of::<HMODULE>()) as u32,
                &mut needed,
                flag,
            )
        };
        if ok == 0 {
            return Vec::new();
        }
        let count = ((needed as usize) / size_of::<HMODULE>()).min(mods.len());
        let mut out = Vec::with_capacity(count);
        for &hmod in &mods[..count] {
            if hmod.is_null() {
                continue;
            }
            let mut buf = [0u16; MAX_PATH as usize];
            let n = unsafe {
                GetModuleFileNameExW(h_proc, hmod, buf.as_mut_ptr(), buf.len() as u32)
            } as usize;
            let path = String::from_utf16_lossy(&buf[..n.min(buf.len())]);
            out.push((hmod, path));
        }
        out
    }

    fn find_remote_kernel32_base(h_proc: HANDLE, arch: PeArch) -> Option<(usize, PathBuf)> {
        for (hmod, path) in enum_remote_modules(h_proc, arch) {
            let lower = path.to_ascii_lowercase();
            if lower.ends_with("\\kernel32.dll") {
                return Some((hmod as usize, PathBuf::from(path)));
            }
        }
        None
    }

    fn list_loaded_plugin_dlls(h_proc: HANDLE, arch: PeArch) -> Vec<String> {
        let mut out = Vec::new();
        for (_hmod, path) in enum_remote_modules(h_proc, arch) {
            let lower = path.to_ascii_lowercase();
            if lower.contains("\\plugin\\") || lower.ends_with(".tpm") {
                if let Some(name) = path.rsplit(['\\', '/']).next() {
                    out.push(name.to_owned());
                }
            }
        }
        out
    }

    fn resolve_remote_loadlibrary_w(h_proc: HANDLE, arch: PeArch) -> Result<usize, ScanError> {
        let host_is_64 = cfg!(target_pointer_width = "64");
        if (host_is_64 && arch == PeArch::X64) || (!host_is_64 && arch == PeArch::X86) {
            let k32 = unsafe { GetModuleHandleW(to_wide_nul("kernel32.dll").as_ptr()) };
            if k32.is_null() {
                return Err(ScanError::Io(std::io::Error::last_os_error()));
            }
            let proc = unsafe { GetProcAddress(k32, b"LoadLibraryW\0".as_ptr()) }
                .ok_or_else(|| ScanError::Parse("GetProcAddress(LoadLibraryW) failed".into()))?;
            return Ok(proc as usize);
        }

        // Cross-arch (64-bit host -> 32-bit WOW64 target):
        // Locate 32-bit kernel32.dll in target and add its PE export RVA for LoadLibraryW.
        let (k32_base, mut k32_path) = find_remote_kernel32_base(h_proc, arch).ok_or_else(|| {
            ScanError::Parse("32-bit WOW64 kernel32.dll not yet loaded in target process".into())
        })?;
        // GetModuleFileNameExW on WOW64 may report System32; ensure we parse the 32-bit SysWOW64 DLL
        if arch == PeArch::X86 {
            let syswow = PathBuf::from(r"C:\Windows\SysWOW64\kernel32.dll");
            if syswow.is_file() {
                k32_path = syswow;
            }
        }
        let rva = find_pe_export_rva(&k32_path, "LoadLibraryW")?;
        Ok(k32_base + rva as usize)
    }

    fn inject_dll(h_proc: HANDLE, arch: PeArch, dll_path: &Path) -> Result<(), ScanError> {
        let loadlib_addr = resolve_remote_loadlibrary_w(h_proc, arch)?;
        let dll_wide = to_wide_nul(strip_unc_prefix(&dll_path.to_string_lossy()));
        let byte_len = dll_wide.len() * size_of::<u16>();

        let remote_mem = unsafe {
            VirtualAllocEx(
                h_proc,
                ptr::null(),
                byte_len,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_READWRITE,
            )
        };
        if remote_mem.is_null() {
            return Err(ScanError::Io(std::io::Error::last_os_error()));
        }

        let mut written = 0usize;
        let write_ok = unsafe {
            WriteProcessMemory(
                h_proc,
                remote_mem,
                dll_wide.as_ptr() as *const c_void,
                byte_len,
                &mut written,
            )
        };
        if write_ok == 0 || written != byte_len {
            let err = std::io::Error::last_os_error();
            unsafe {
                VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
            }
            return Err(ScanError::Io(err));
        }

        let start_routine: unsafe extern "system" fn(*mut c_void) -> u32 =
            unsafe { core::mem::transmute(loadlib_addr) };
        let h_thread = unsafe {
            CreateRemoteThread(
                h_proc,
                ptr::null(),
                0,
                Some(start_routine),
                remote_mem,
                0,
                ptr::null_mut(),
            )
        };
        if h_thread.is_null() {
            let err = std::io::Error::last_os_error();
            unsafe {
                VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
            }
            return Err(ScanError::Io(err));
        }
        let _thread_guard = HandleGuard(h_thread);

        let wait_res = unsafe { WaitForSingleObject(h_thread, 10_000) };
        unsafe {
            VirtualFreeEx(h_proc, remote_mem, 0, MEM_RELEASE);
        }
        if wait_res != WAIT_OBJECT_0 {
            return Err(ScanError::Parse(
                "LoadLibraryW remote injection thread timed out".into(),
            ));
        }

        Ok(())
    }

    // -----------------------------------------------------------------------
    // Overlapped Named Pipe Server & Wire Framing
    // -----------------------------------------------------------------------

    fn create_pipe_server(pipe_name: &str) -> Result<HandleGuard, ScanError> {
        let wide = to_wide_nul(pipe_name);
        let h = unsafe {
            CreateNamedPipeW(
                wide.as_ptr(),
                PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                1,
                1024 * 1024,
                1024 * 1024,
                0,
                ptr::null(),
            )
        };
        if h == INVALID_HANDLE_VALUE || h.is_null() {
            return Err(ScanError::Io(std::io::Error::last_os_error()));
        }
        Ok(HandleGuard(h))
    }

    fn create_manual_event() -> Result<HandleGuard, ScanError> {
        let h = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if h.is_null() {
            return Err(ScanError::Io(std::io::Error::last_os_error()));
        }
        Ok(HandleGuard(h))
    }

    fn remaining_ms(deadline: Instant) -> Result<u32, ScanError> {
        let now = Instant::now();
        if now >= deadline {
            return Err(ScanError::Parse("VFS pipe operation timed out".into()));
        }
        Ok((deadline - now).as_millis().min(u32::MAX as u128) as u32)
    }

    fn connect_pipe_with_timeout(
        pipe: HANDLE,
        event: HANDLE,
        deadline: Instant,
    ) -> Result<(), ScanError> {
        let mut ov: OVERLAPPED = unsafe { core::mem::zeroed() };
        ov.hEvent = event;
        let ok = unsafe { ConnectNamedPipe(pipe, &mut ov) };
        if ok != 0 {
            return Ok(());
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_CONNECTED {
            return Ok(());
        }
        if err != ERROR_IO_PENDING {
            return Err(ScanError::Io(std::io::Error::from_raw_os_error(err as i32)));
        }

        let wait_ms = remaining_ms(deadline)?;
        let w = unsafe { WaitForSingleObject(event, wait_ms) };
        if w != WAIT_OBJECT_0 {
            unsafe {
                CancelIo(pipe);
            }
            return Err(ScanError::Parse(
                "timed out waiting for krkr_vfs_probe.dll to connect to Named Pipe".into(),
            ));
        }
        let mut dummy = 0u32;
        if unsafe { GetOverlappedResult(pipe, &ov, &mut dummy, 0) } == 0 {
            return Err(ScanError::Io(std::io::Error::last_os_error()));
        }
        Ok(())
    }

    fn write_all_overlapped(
        pipe: HANDLE,
        event: HANDLE,
        mut buf: &[u8],
        deadline: Instant,
    ) -> Result<(), ScanError> {
        while !buf.is_empty() {
            let mut ov: OVERLAPPED = unsafe { core::mem::zeroed() };
            ov.hEvent = event;
            let mut written = 0u32;
            let to_write = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe { WriteFile(pipe, buf.as_ptr(), to_write, &mut written, &mut ov) };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_IO_PENDING {
                    return Err(ScanError::Io(std::io::Error::from_raw_os_error(err as i32)));
                }
                let wait_ms = remaining_ms(deadline)?;
                let w = unsafe { WaitForSingleObject(event, wait_ms) };
                if w != WAIT_OBJECT_0 {
                    unsafe {
                        CancelIo(pipe);
                    }
                    return Err(ScanError::Parse("pipe write timed out".into()));
                }
                if unsafe { GetOverlappedResult(pipe, &ov, &mut written, 0) } == 0 {
                    return Err(ScanError::Io(std::io::Error::last_os_error()));
                }
            }
            if written == 0 {
                return Err(ScanError::Parse("pipe write returned 0 bytes".into()));
            }
            buf = &buf[written as usize..];
        }
        Ok(())
    }

    fn read_exact_overlapped(
        pipe: HANDLE,
        event: HANDLE,
        mut buf: &mut [u8],
        deadline: Instant,
    ) -> Result<(), ScanError> {
        while !buf.is_empty() {
            let mut ov: OVERLAPPED = unsafe { core::mem::zeroed() };
            ov.hEvent = event;
            let mut got = 0u32;
            let to_read = buf.len().min(u32::MAX as usize) as u32;
            let ok = unsafe { ReadFile(pipe, buf.as_mut_ptr(), to_read, &mut got, &mut ov) };
            if ok == 0 {
                let err = unsafe { GetLastError() };
                if err != ERROR_IO_PENDING {
                    return Err(ScanError::Io(std::io::Error::from_raw_os_error(err as i32)));
                }
                let wait_ms = remaining_ms(deadline)?;
                let w = unsafe { WaitForSingleObject(event, wait_ms) };
                if w != WAIT_OBJECT_0 {
                    unsafe {
                        CancelIo(pipe);
                    }
                    return Err(ScanError::Parse("pipe read timed out".into()));
                }
                if unsafe { GetOverlappedResult(pipe, &ov, &mut got, 0) } == 0 {
                    return Err(ScanError::Io(std::io::Error::last_os_error()));
                }
            }
            if got == 0 {
                return Err(ScanError::Parse("unexpected EOF on VFS pipe".into()));
            }
            buf = &mut buf[got as usize..];
        }
        Ok(())
    }

    fn write_frame(
        pipe: HANDLE,
        event: HANDLE,
        tag: u8,
        payload: &[u8],
        deadline: Instant,
    ) -> Result<(), ScanError> {
        let mut hdr = [0u8; 5];
        hdr[0] = tag;
        hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
        write_all_overlapped(pipe, event, &hdr, deadline)?;
        if !payload.is_empty() {
            write_all_overlapped(pipe, event, payload, deadline)?;
        }
        Ok(())
    }

    fn read_frame(
        pipe: HANDLE,
        event: HANDLE,
        deadline: Instant,
    ) -> Result<(u8, Vec<u8>), ScanError> {
        let mut hdr = [0u8; 5];
        read_exact_overlapped(pipe, event, &mut hdr, deadline)?;
        let tag = hdr[0];
        let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
        if len > 72 * 1024 * 1024 {
            return Err(ScanError::Parse(format!(
                "VFS pipe frame too large: {len} bytes"
            )));
        }
        let mut payload = vec![0u8; len];
        if len > 0 {
            read_exact_overlapped(pipe, event, &mut payload, deadline)?;
        }
        Ok((tag, payload))
    }

    enum FetchResult {
        Data {
            #[allow(dead_code)]
            resolved_path: String,
            data: Vec<u8>,
        },
        NotFound,
    }

    fn push_lp(out: &mut Vec<u8>, bytes: &[u8]) {
        out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        out.extend_from_slice(bytes);
    }

    fn read_u32(buf: &[u8], pos: &mut usize) -> Result<u32, ScanError> {
        if *pos + 4 > buf.len() {
            return Err(ScanError::Parse("truncated u32 in probe reply".into()));
        }
        let v = u32::from_le_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
        *pos += 4;
        Ok(v)
    }

    fn read_lp<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], ScanError> {
        let len = read_u32(buf, pos)? as usize;
        if *pos + len > buf.len() {
            return Err(ScanError::Parse("truncated slice in probe reply".into()));
        }
        let s = &buf[*pos..*pos + len];
        *pos += len;
        Ok(s)
    }

    fn fetch_over_pipe(
        pipe: HANDLE,
        event: HANDLE,
        req_id: u32,
        logical_path: &str,
        candidates: &[String],
        deadline: Instant,
    ) -> Result<FetchResult, ScanError> {
        let mut payload = Vec::with_capacity(64 + logical_path.len() + candidates.len() * 32);
        payload.extend_from_slice(&req_id.to_le_bytes());
        push_lp(&mut payload, logical_path.as_bytes());
        payload.extend_from_slice(&(candidates.len() as u32).to_le_bytes());
        for c in candidates {
            push_lp(&mut payload, c.as_bytes());
        }

        write_frame(pipe, event, CMD_FETCH, &payload, deadline)?;

        let (tag, reply) = read_frame(pipe, event, deadline)?;
        match tag {
            MSG_FILE_DATA => {
                let mut pos = 0usize;
                let _reply_id = read_u32(&reply, &mut pos)?;
                let _logical = read_lp(&reply, &mut pos)?;
                let resolved_bytes = read_lp(&reply, &mut pos)?;
                let data_bytes = read_lp(&reply, &mut pos)?;
                Ok(FetchResult::Data {
                    resolved_path: String::from_utf8_lossy(resolved_bytes).into_owned(),
                    data: data_bytes.to_vec(),
                })
            }
            MSG_FILE_NOT_FOUND => Ok(FetchResult::NotFound),
            MSG_ERROR => {
                let msg = String::from_utf8_lossy(&reply);
                Err(ScanError::Parse(format!("probe error: {msg}")))
            }
            MSG_BYE => Err(ScanError::Parse("probe disconnected unexpectedly".into())),
            other => Err(ScanError::Parse(format!(
                "unexpected probe reply tag 0x{other:02X}"
            ))),
        }
    }
}
