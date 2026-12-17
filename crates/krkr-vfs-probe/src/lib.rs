//! Pure-Rust Kirikiri2 / KirikiriZ VFS Stream Extractor Probe (`krkr_vfs_probe.dll`).
//!
//! Injected read-only into a Kirikiri2 / KirikiriZ process by `vn-wordcount vfs-scan`.
//! Communicates strictly in RAM over `\\.\pipe\vn-wordcount-krkr-<pid>` — never writes to disk.

#![cfg(windows)]

use core::ffi::c_void;
use core::mem::{size_of, transmute};
use core::ptr;
use core::sync::atomic::{AtomicUsize, Ordering};
use std::slice;

use windows_sys::Win32::Foundation::{
    CloseHandle, GetLastError, ERROR_PIPE_BUSY, GENERIC_READ, GENERIC_WRITE, HANDLE, HMODULE,
    INVALID_HANDLE_VALUE, MAX_PATH,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FlushFileBuffers, ReadFile, WriteFile, FILE_ATTRIBUTE_NORMAL, OPEN_EXISTING,
};
use windows_sys::Win32::System::LibraryLoader::{
    DisableThreadLibraryCalls, GetModuleFileNameW, GetModuleHandleW, GetProcAddress,
};
use windows_sys::Win32::System::Memory::{
    VirtualQuery, MEMORY_BASIC_INFORMATION, MEM_COMMIT, PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE, PAGE_EXECUTE_WRITECOPY, PAGE_GUARD, PAGE_NOACCESS, PAGE_READONLY,
    PAGE_READWRITE, PAGE_WRITECOPY,
};
use windows_sys::Win32::System::Pipes::WaitNamedPipeW;
use windows_sys::Win32::System::ProcessStatus::{
    EnumProcessModules, GetModuleInformation, MODULEINFO,
};
use windows_sys::Win32::System::SystemServices::DLL_PROCESS_ATTACH;
use windows_sys::Win32::System::Threading::{
    CreateThread, GetCurrentProcess, GetCurrentProcessId, Sleep,
};

// ---------------------------------------------------------------------------
// Wire protocol tags (must match host `src/vfs.rs`)
// ---------------------------------------------------------------------------

const MSG_HELLO: u8 = 0x01;
const MSG_FILE_DATA: u8 = 0x02;
const MSG_FILE_NOT_FOUND: u8 = 0x03;
const MSG_ERROR: u8 = 0x04;
const MSG_BYE: u8 = 0x05;

const CMD_FETCH: u8 = 0x10;
const CMD_DONE: u8 = 0x11;

const TJS_BS_READ: u32 = 0;
const MAX_STREAM_BYTES: usize = 64 * 1024 * 1024;
const READ_CHUNK_SIZE: usize = 64 * 1024;

static SELF_MODULE: AtomicUsize = AtomicUsize::new(0);

// ---------------------------------------------------------------------------
// Kirikiri Plugin ABI (`tp_stub.h`)
// ---------------------------------------------------------------------------

/// `iTVPFunctionExporter` vtable.
///
/// Verified against both Kirikiri2 (`AQUA.tpm`) and KirikiriZ (`psbfile.dll`, `PackinOne.dll`):
/// `TJS_INTF_METHOD` is `__cdecl` (`extern "C"`) on x86 and standard Win64 ABI on x64.
#[repr(C)]
struct ITvpFunctionExporterVtbl {
    query_functions: unsafe extern "C" fn(
        this: *mut ITvpFunctionExporter,
        names: *const *const u16,
        functions: *mut *mut c_void,
        count: u32,
    ) -> u8,
    query_functions_by_narrow_string: unsafe extern "C" fn(
        this: *mut ITvpFunctionExporter,
        names: *const *const u8,
        functions: *mut *mut c_void,
        count: u32,
    ) -> u8,
}

#[repr(C)]
struct ITvpFunctionExporter {
    vtbl: *const ITvpFunctionExporterVtbl,
}

/// `ttstr` / `tTJSString` layout: single pointer to `tTJSVariantString`.
#[repr(C)]
struct Ttstr {
    ptr: *mut c_void,
}

/// Fallback stack-allocated non-heap `tTJSVariantString` backing `ttstr`,
/// used ONLY if `TJSAllocVariantString` could not be resolved from `iTVPFunctionExporter`.
#[repr(C, align(8))]
struct TjsVariantStringBuf {
    raw: [u8; 96],
}

impl TjsVariantStringBuf {
    fn from_utf16(utf16_nul: &[u16], length_offset: usize) -> Self {
        let mut raw = [0u8; 96];
        let char_len = utf16_nul.len().saturating_sub(1) as i32;

        // ref_count = 0x7FFF_FFFF at offset 0
        raw[0..4].copy_from_slice(&0x7FFF_FFFF_i32.to_le_bytes());

        // long_string pointer at offset size_of::<usize>() (4 on x86, 8 on x64 with 4-byte align pad)
        let ptr_off = size_of::<usize>();
        let ptr_val = utf16_nul.as_ptr() as usize;
        raw[ptr_off..ptr_off + size_of::<usize>()].copy_from_slice(&ptr_val.to_ne_bytes());

        // length at length_offset (heap_flag at length_offset + 4 remains 0)
        if length_offset + 8 <= raw.len() {
            raw[length_offset..length_offset + 4].copy_from_slice(&char_len.to_le_bytes());
        }

        Self { raw }
    }
}

/// COM `IStream` / `ISequentialStream` / `IUnknown` vtable prefix (indices 0..=3).
#[repr(C)]
struct IStreamVtbl {
    query_interface: unsafe extern "system" fn(
        this: *mut IStream,
        riid: *const u8,
        ppv: *mut *mut c_void,
    ) -> i32,
    add_ref: unsafe extern "system" fn(this: *mut IStream) -> u32,
    release: unsafe extern "system" fn(this: *mut IStream) -> u32,
    read: unsafe extern "system" fn(
        this: *mut IStream,
        pv: *mut c_void,
        cb: u32,
        pcb_read: *mut u32,
    ) -> i32,
}

#[repr(C)]
struct IStream {
    vtbl: *const IStreamVtbl,
}

type TvpGetFunctionExporterFn = unsafe extern "system" fn() -> *mut ITvpFunctionExporter;
type TvpCreateIStreamFn =
    unsafe extern "system" fn(name: *const Ttstr, flags: u32) -> *mut IStream;
type TjsAllocVariantStringFn = unsafe extern "system" fn(s: *const u16) -> *mut c_void;
type TjsReleaseVariantStringFn = unsafe extern "system" fn(this: *mut c_void);

// ---------------------------------------------------------------------------
// DLL entry point
// ---------------------------------------------------------------------------

#[no_mangle]
pub unsafe extern "system" fn DllMain(
    hinst_dll: HMODULE,
    fdw_reason: u32,
    _lpv_reserved: *mut c_void,
) -> i32 {
    if fdw_reason == DLL_PROCESS_ATTACH {
        SELF_MODULE.store(hinst_dll as usize, Ordering::Relaxed);
        DisableThreadLibraryCalls(hinst_dll);
        let thread = CreateThread(
            ptr::null(),
            0,
            Some(probe_thread_entry),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
        );
        if !thread.is_null() {
            CloseHandle(thread);
        }
    }
    1
}

unsafe extern "system" fn probe_thread_entry(_param: *mut c_void) -> u32 {
    let _ = std::panic::catch_unwind(|| {
        run_probe();
    });
    0
}

// ---------------------------------------------------------------------------
// Core probe loop
// ---------------------------------------------------------------------------

fn run_probe() {
    let pipe = match connect_pipe(15_000) {
        Some(h) => h,
        None => return,
    };

    let res = run_probe_session(pipe);
    match res {
        Ok(()) => unsafe {
            FlushFileBuffers(pipe);
        },
        Err(err_msg) => {
            if write_frame(pipe, MSG_ERROR, err_msg.as_bytes()).is_ok() {
                unsafe {
                    FlushFileBuffers(pipe);
                }
            }
        }
    }

    unsafe {
        CloseHandle(pipe);
    }
}

struct ResolvedEngine {
    create_istream: TvpCreateIStreamFn,
    alloc_variant_string: Option<TjsAllocVariantStringFn>,
    release_variant_string: Option<TjsReleaseVariantStringFn>,
    exporter_source: u8,
    length_offset: usize,
    info: String,
}

fn run_probe_session(pipe: HANDLE) -> Result<(), String> {
    let engine = poll_for_engine(25_000)?;

    // Send MSG_HELLO: arch_bits(u8) + exporter_source(u8) + length_offset(u32) + info_utf8
    let mut hello = Vec::with_capacity(6 + engine.info.len());
    hello.push((size_of::<usize>() * 8) as u8);
    hello.push(engine.exporter_source);
    hello.extend_from_slice(&(engine.length_offset as u32).to_le_bytes());
    hello.extend_from_slice(engine.info.as_bytes());
    write_frame(pipe, MSG_HELLO, &hello)?;

    // Reusable 64 KiB read buffer
    let mut chunk_buf = vec![0u8; READ_CHUNK_SIZE];

    loop {
        let (tag, payload) = match read_frame(pipe)? {
            Some(frame) => frame,
            None => break,
        };

        match tag {
            CMD_FETCH => {
                let (req_id, logical_path, candidates) = decode_fetch_cmd(&payload)?;
                let mut found: Option<(String, Vec<u8>)> = None;

                for cand in &candidates {
                    if let Some(bytes) = read_vfs_stream(&engine, cand, &mut chunk_buf) {
                        if !bytes.is_empty() {
                            found = Some((cand.clone(), bytes));
                            break;
                        }
                    }
                }

                if let Some((resolved_path, data)) = found {
                    let mut out = Vec::with_capacity(
                        16 + logical_path.len() + resolved_path.len() + data.len(),
                    );
                    out.extend_from_slice(&req_id.to_le_bytes());
                    push_len_prefixed(&mut out, logical_path.as_bytes());
                    push_len_prefixed(&mut out, resolved_path.as_bytes());
                    push_len_prefixed(&mut out, &data);
                    write_frame(pipe, MSG_FILE_DATA, &out)?;
                } else {
                    let mut out = Vec::with_capacity(8 + logical_path.len());
                    out.extend_from_slice(&req_id.to_le_bytes());
                    push_len_prefixed(&mut out, logical_path.as_bytes());
                    write_frame(pipe, MSG_FILE_NOT_FOUND, &out)?;
                }
            }
            CMD_DONE => {
                let _ = write_frame(pipe, MSG_BYE, &[]);
                break;
            }
            _ => {
                return Err(format!("unknown host command tag 0x{tag:02X}"));
            }
        }
    }

    Ok(())
}

// ---------------------------------------------------------------------------
// Engine discovery (`TVPGetFunctionExporter` + KirikiriZ `V2Link` fallback)
// ---------------------------------------------------------------------------

fn poll_for_engine(timeout_ms: u32) -> Result<ResolvedEngine, String> {
    let main_mod = unsafe { GetModuleHandleW(ptr::null()) };
    if main_mod.is_null() {
        return Err("GetModuleHandleW(NULL) returned null".into());
    }
    let (exe_base, exe_end) = module_range(main_mod).unwrap_or((0, 0));

    let mut waited = 0u32;
    let step = 50u32;

    while waited <= timeout_ms {
        // Strategy 1: Direct export `TVPGetFunctionExporter` (Kirikiri2 & standard KirikiriZ)
        if let Some(exp) = try_direct_exporter(main_mod) {
            if let Some(engine) =
                resolve_from_exporter(exp, 1, "TVPGetFunctionExporter".to_owned(), exe_base, exe_end)
            {
                return Ok(engine);
            }
        }

        // Strategy 2: Scan loaded KirikiriZ plugins exporting `V2Link` / `_V2Link@4`
        if exe_base != 0 && exe_end > exe_base {
            if let Some((exp, mod_name)) = try_v2link_plugin_scan(main_mod, exe_base, exe_end) {
                if let Some(engine) =
                    resolve_from_exporter(exp, 2, format!("V2Link:{mod_name}"), exe_base, exe_end)
                {
                    return Ok(engine);
                }
            }
        }

        unsafe {
            Sleep(step);
        }
        waited = waited.saturating_add(step);
    }

    Err("timed out waiting for Kirikiri iTVPFunctionExporter / TVPCreateIStream".into())
}

fn try_direct_exporter(main_mod: HMODULE) -> Option<*mut ITvpFunctionExporter> {
    unsafe {
        let proc = GetProcAddress(main_mod, b"TVPGetFunctionExporter\0".as_ptr())?;
        let get_exp: TvpGetFunctionExporterFn = transmute(proc);
        let exp = get_exp();
        if exp.is_null() {
            None
        } else {
            Some(exp)
        }
    }
}

fn resolve_from_exporter(
    exp: *mut ITvpFunctionExporter,
    exporter_source: u8,
    info: String,
    exe_base: usize,
    exe_end: usize,
) -> Option<ResolvedEngine> {
    if !is_valid_exporter_ptr(exp, exe_base, exe_end) {
        return None;
    }

    let create_ptr =
        query_narrow(exp, b"IStream * ::TVPCreateIStream(const ttstr &,tjs_uint32)\0")?;
    let create_addr = create_ptr as usize;
    // Allow `TVPCreateIStream` to live inside the main `.exe` OR inside an injected translation
    // hook DLL (e.g. `xmoe_sabbat_chs.dll`) as long as it points to readable committed memory.
    if !is_readable(create_addr, 4) {
        return None;
    }

    let create_istream: TvpCreateIStreamFn = unsafe { transmute(create_ptr) };

    // Default official Kirikiri2 / KirikiriZ `tTJSVariantString_S::Length` offset:
    // x86: ref_count(4) + long_string(4) + short_string[22](44) = 52 (0x34)
    // x64: ref_count(4) + pad(4) + long_string(8) + short_string[22](44) = 60 (0x3C)
    let length_offset: usize = if cfg!(target_pointer_width = "64") {
        60
    } else {
        52
    };

    // Resolve genuine engine `tTJSVariantString` allocator & releaser so `TVPCreateIStream`
    // always receives a real engine-owned `tTJSVariantString*` (never a stack-allocated fake
    // pointer that a VFS/storage cache could retain past `read_vfs_stream` and crash on exit).
    let alloc_variant_string: Option<TjsAllocVariantStringFn> =
        query_narrow(exp, b"tTJSVariantString * ::TJSAllocVariantString(const tjs_char *)\0")
            .filter(|&p| is_readable(p as usize, 4))
            .map(|p| unsafe { transmute(p) });

    let release_variant_string: Option<TjsReleaseVariantStringFn> =
        query_narrow(exp, b"void tTJSVariantString::Release()\0")
            .filter(|&p| is_readable(p as usize, 4))
            .map(|p| unsafe { transmute(p) });

    let mut info = info;
    if alloc_variant_string.is_some() {
        info.push_str("+tjs_alloc");
        if release_variant_string.is_some() {
            info.push_str("+tjs_release");
        }
    }

    Some(ResolvedEngine {
        create_istream,
        alloc_variant_string,
        release_variant_string,
        exporter_source,
        length_offset,
        info,
    })
}

fn query_narrow(exp: *mut ITvpFunctionExporter, name_nul: &[u8]) -> Option<*mut c_void> {
    unsafe {
        let vtbl = (*exp).vtbl;
        if vtbl.is_null() {
            return None;
        }
        let mut name_ptr = name_nul.as_ptr();
        let mut func_ptr: *mut c_void = ptr::null_mut();
        let ok = ((*vtbl).query_functions_by_narrow_string)(
            exp,
            &mut name_ptr,
            &mut func_ptr,
            1,
        );
        if ok != 0 && !func_ptr.is_null() {
            Some(func_ptr)
        } else {
            None
        }
    }
}

fn is_valid_exporter_ptr(exp: *mut ITvpFunctionExporter, exe_base: usize, exe_end: usize) -> bool {
    let addr = exp as usize;
    if addr == 0 || !is_readable(addr, size_of::<usize>()) {
        return false;
    }
    let vtbl_addr = unsafe { *(addr as *const usize) };
    if vtbl_addr == 0 || !is_readable(vtbl_addr, 2 * size_of::<usize>()) {
        return false;
    }
    if exe_base != 0 && exe_end > exe_base {
        if !(exe_base..exe_end).contains(&vtbl_addr) {
            return false;
        }
        let fn0 = unsafe { *(vtbl_addr as *const usize) };
        let fn1 = unsafe { *((vtbl_addr + size_of::<usize>()) as *const usize) };
        if !(exe_base..exe_end).contains(&fn0) || !(exe_base..exe_end).contains(&fn1) {
            return false;
        }
    }
    true
}

fn try_v2link_plugin_scan(
    main_mod: HMODULE,
    exe_base: usize,
    exe_end: usize,
) -> Option<(*mut ITvpFunctionExporter, String)> {
    let self_mod = SELF_MODULE.load(Ordering::Relaxed);
    let mut mods = vec![ptr::null_mut() as HMODULE; 512];
    let mut needed = 0u32;

    let ok = unsafe {
        EnumProcessModules(
            GetCurrentProcess(),
            mods.as_mut_ptr(),
            (mods.len() * size_of::<HMODULE>()) as u32,
            &mut needed,
        )
    };
    if ok == 0 {
        return None;
    }
    let count = ((needed as usize) / size_of::<HMODULE>()).min(mods.len());

    for &hmod in &mods[..count] {
        if hmod.is_null() || hmod == main_mod || (hmod as usize) == self_mod {
            continue;
        }
        let mod_path = module_file_name(hmod);
        let lower = mod_path.to_ascii_lowercase();
        if lower.contains("\\windows\\") || lower.contains("\\system32\\") || lower.contains("\\syswow64\\") {
            continue;
        }

        let v2link_fn = unsafe {
            GetProcAddress(hmod, b"V2Link\0".as_ptr())
                .or_else(|| GetProcAddress(hmod, b"_V2Link@4\0".as_ptr()))
        };
        let Some(v2link_proc) = v2link_fn else {
            continue;
        };

        let Some((mod_base, mod_end)) = module_range(hmod) else {
            continue;
        };

        let entry_addr = v2link_proc as usize;
        let mut slots = Vec::new();
        collect_global_store_slots(entry_addr, 96, mod_base, mod_end, true, &mut slots);

        for slot_addr in slots {
            if !is_readable(slot_addr, size_of::<usize>()) {
                continue;
            }
            let cand_exp = unsafe { *(slot_addr as *const usize) } as *mut ITvpFunctionExporter;
            if is_valid_exporter_ptr(cand_exp, exe_base, exe_end) {
                let short_name = mod_path
                    .rsplit(['\\', '/'])
                    .next()
                    .unwrap_or(&mod_path)
                    .to_owned();
                return Some((cand_exp, short_name));
            }
        }
    }

    None
}

/// Inspect `V2Link` (and its immediate `TVPInitImportStub` callee) for global pointer stores
/// into `[mod_base, mod_end)`, recovering `TVPFunctionExporter` stored by `tp_stub.cpp`.
fn collect_global_store_slots(
    code_addr: usize,
    max_len: usize,
    mod_base: usize,
    mod_end: usize,
    follow_calls: bool,
    out: &mut Vec<usize>,
) {
    if !(mod_base..mod_end).contains(&code_addr) {
        return;
    }
    let avail = (mod_end - code_addr).min(max_len);
    if avail < 6 || !is_readable(code_addr, avail) {
        return;
    }
    let bytes = unsafe { slice::from_raw_parts(code_addr as *const u8, avail) };

    let mut calls_followed = 0usize;

    #[cfg(target_arch = "x86")]
    {
        for i in 0..bytes.len() {
            // `A3 <u32>`: mov [imm32], eax
            if bytes[i] == 0xA3 && i + 5 <= bytes.len() {
                let addr = u32::from_le_bytes([
                    bytes[i + 1],
                    bytes[i + 2],
                    bytes[i + 3],
                    bytes[i + 4],
                ]) as usize;
                if (mod_base..mod_end).contains(&addr) && !out.contains(&addr) {
                    out.push(addr);
                }
            }
            // `89 <modrm> <u32>` where (modrm & 0xC7) == 0x05: mov [imm32], reg32
            if bytes[i] == 0x89 && i + 6 <= bytes.len() && (bytes[i + 1] & 0xC7) == 0x05 {
                let addr = u32::from_le_bytes([
                    bytes[i + 2],
                    bytes[i + 3],
                    bytes[i + 4],
                    bytes[i + 5],
                ]) as usize;
                if (mod_base..mod_end).contains(&addr) && !out.contains(&addr) {
                    out.push(addr);
                }
            }
            // `E8 <i32>`: call rel32 (follow TVPInitImportStub)
            if follow_calls && calls_followed < 2 && bytes[i] == 0xE8 && i + 5 <= bytes.len() && i < 48 {
                let rel = i32::from_le_bytes([
                    bytes[i + 1],
                    bytes[i + 2],
                    bytes[i + 3],
                    bytes[i + 4],
                ]) as isize;
                let target = (code_addr as isize).wrapping_add(i as isize + 5).wrapping_add(rel) as usize;
                if (mod_base..mod_end).contains(&target) {
                    calls_followed += 1;
                    collect_global_store_slots(target, 48, mod_base, mod_end, false, out);
                }
            }
        }
    }

    #[cfg(target_arch = "x86_64")]
    {
        for i in 0..bytes.len() {
            // `48 89 <modrm> <i32>` where (modrm & 0xC7) == 0x05: mov [rip + rel32], reg64
            if (bytes[i] == 0x48 || bytes[i] == 0x4C)
                && i + 7 <= bytes.len()
                && bytes[i + 1] == 0x89
                && (bytes[i + 2] & 0xC7) == 0x05
            {
                let rel = i32::from_le_bytes([
                    bytes[i + 3],
                    bytes[i + 4],
                    bytes[i + 5],
                    bytes[i + 6],
                ]) as isize;
                let addr = (code_addr as isize).wrapping_add(i as isize + 7).wrapping_add(rel) as usize;
                if (mod_base..mod_end).contains(&addr) && !out.contains(&addr) {
                    out.push(addr);
                }
            }
            // `E8 <i32>`: call rel32
            if follow_calls && calls_followed < 2 && bytes[i] == 0xE8 && i + 5 <= bytes.len() && i < 48 {
                let rel = i32::from_le_bytes([
                    bytes[i + 1],
                    bytes[i + 2],
                    bytes[i + 3],
                    bytes[i + 4],
                ]) as isize;
                let target = (code_addr as isize).wrapping_add(i as isize + 5).wrapping_add(rel) as usize;
                if (mod_base..mod_end).contains(&target) {
                    calls_followed += 1;
                    collect_global_store_slots(target, 48, mod_base, mod_end, false, out);
                }
            }
        }
    }
}

fn module_range(hmod: HMODULE) -> Option<(usize, usize)> {
    unsafe {
        let mut info: MODULEINFO = core::mem::zeroed();
        let ok = GetModuleInformation(
            GetCurrentProcess(),
            hmod,
            &mut info,
            size_of::<MODULEINFO>() as u32,
        );
        if ok == 0 || info.lpBaseOfDll.is_null() || info.SizeOfImage == 0 {
            return None;
        }
        let base = info.lpBaseOfDll as usize;
        Some((base, base.saturating_add(info.SizeOfImage as usize)))
    }
}

fn module_file_name(hmod: HMODULE) -> String {
    let mut buf = [0u16; MAX_PATH as usize];
    let n = unsafe { GetModuleFileNameW(hmod, buf.as_mut_ptr(), buf.len() as u32) } as usize;
    String::from_utf16_lossy(&buf[..n.min(buf.len())])
}

fn is_readable(addr: usize, len: usize) -> bool {
    if addr == 0 || len == 0 {
        return false;
    }
    unsafe {
        let mut mbi: MEMORY_BASIC_INFORMATION = core::mem::zeroed();
        let ret = VirtualQuery(
            addr as *const c_void,
            &mut mbi,
            size_of::<MEMORY_BASIC_INFORMATION>(),
        );
        if ret == 0 || mbi.State != MEM_COMMIT {
            return false;
        }
        let prot = mbi.Protect;
        if (prot & (PAGE_GUARD | PAGE_NOACCESS)) != 0 {
            return false;
        }
        let readable_mask = PAGE_READONLY
            | PAGE_READWRITE
            | PAGE_WRITECOPY
            | PAGE_EXECUTE_READ
            | PAGE_EXECUTE_READWRITE
            | PAGE_EXECUTE_WRITECOPY;
        if (prot & readable_mask) == 0 {
            return false;
        }
        let region_end = (mbi.BaseAddress as usize).saturating_add(mbi.RegionSize);
        addr.saturating_add(len) <= region_end
    }
}

// ---------------------------------------------------------------------------
// In-memory IStream reading
// ---------------------------------------------------------------------------

fn read_vfs_stream(
    engine: &ResolvedEngine,
    vfs_path: &str,
    chunk_buf: &mut [u8],
) -> Option<Vec<u8>> {
    let mut utf16: Vec<u16> = vfs_path.encode_utf16().collect();
    utf16.push(0);

    // Prefer genuine engine-allocated `tTJSVariantString*` via `TJSAllocVariantString`.
    // If Kirikiri or an injected translation hook caches the `ttstr` internally, its refcount
    // is incremented on a real engine-heap object, so our `Release()` afterwards decrements
    // cleanly without ever leaving a dangling stack pointer on game shutdown.
    let mut fallback_buf: Option<TjsVariantStringBuf> = None;
    let mut engine_owned_vs: *mut c_void = ptr::null_mut();

    let ttstr = if let Some(alloc_fn) = engine.alloc_variant_string {
        let vs_ptr = unsafe { alloc_fn(utf16.as_ptr()) };
        engine_owned_vs = vs_ptr;
        Ttstr { ptr: vs_ptr }
    } else {
        let buf = TjsVariantStringBuf::from_utf16(&utf16, engine.length_offset);
        fallback_buf = Some(buf);
        Ttstr {
            ptr: fallback_buf.as_mut().unwrap() as *mut TjsVariantStringBuf as *mut c_void,
        }
    };

    let stream = unsafe { (engine.create_istream)(&ttstr, TJS_BS_READ) };

    let mut out = Vec::new();
    if !stream.is_null() {
        unsafe {
            let vtbl = (*stream).vtbl;
            if !vtbl.is_null() {
                loop {
                    let mut bytes_read = 0u32;
                    let hr = ((*vtbl).read)(
                        stream,
                        chunk_buf.as_mut_ptr() as *mut c_void,
                        chunk_buf.len() as u32,
                        &mut bytes_read,
                    );
                    if hr < 0 {
                        out.clear();
                        break;
                    }
                    if bytes_read == 0 {
                        break;
                    }
                    let n = (bytes_read as usize).min(chunk_buf.len());
                    if out.len().saturating_add(n) > MAX_STREAM_BYTES {
                        out.clear();
                        break;
                    }
                    out.extend_from_slice(&chunk_buf[..n]);
                }
                let _ = ((*vtbl).release)(stream);
            }
        }
    }

    // Release our reference to the engine-allocated `tTJSVariantString` after `stream` is closed.
    if !engine_owned_vs.is_null() {
        if let Some(release_fn) = engine.release_variant_string {
            unsafe {
                release_fn(engine_owned_vs);
            }
        }
    }
    let _ = fallback_buf;

    if out.is_empty() {
        None
    } else {
        Some(out)
    }
}

// ---------------------------------------------------------------------------
// Named Pipe client & binary framing helpers
// ---------------------------------------------------------------------------

fn connect_pipe(timeout_ms: u32) -> Option<HANDLE> {
    let pid = unsafe { GetCurrentProcessId() };
    let pipe_name = format!("\\\\.\\pipe\\vn-wordcount-krkr-{pid}");
    let mut wide: Vec<u16> = pipe_name.encode_utf16().collect();
    wide.push(0);

    let mut waited = 0u32;
    let step = 50u32;

    while waited <= timeout_ms {
        let h = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL,
                ptr::null_mut(),
            )
        };
        if h != INVALID_HANDLE_VALUE && !h.is_null() {
            return Some(h);
        }
        let err = unsafe { GetLastError() };
        if err == ERROR_PIPE_BUSY {
            unsafe {
                WaitNamedPipeW(wide.as_ptr(), 500);
            }
            waited = waited.saturating_add(500);
        } else {
            unsafe {
                Sleep(step);
            }
            waited = waited.saturating_add(step);
        }
    }

    None
}

fn write_all(pipe: HANDLE, mut buf: &[u8]) -> Result<(), String> {
    while !buf.is_empty() {
        let mut written = 0u32;
        let to_write = buf.len().min(u32::MAX as usize) as u32;
        let ok = unsafe {
            WriteFile(
                pipe,
                buf.as_ptr(),
                to_write,
                &mut written,
                ptr::null_mut(),
            )
        };
        if ok == 0 || written == 0 {
            return Err("WriteFile to pipe failed".into());
        }
        buf = &buf[written as usize..];
    }
    Ok(())
}

fn read_exact_or_eof(pipe: HANDLE, mut buf: &mut [u8]) -> Result<bool, String> {
    let mut total = 0usize;
    while !buf.is_empty() {
        let mut got = 0u32;
        let to_read = buf.len().min(u32::MAX as usize) as u32;
        let ok = unsafe {
            ReadFile(
                pipe,
                buf.as_mut_ptr(),
                to_read,
                &mut got,
                ptr::null_mut(),
            )
        };
        if ok == 0 || got == 0 {
            if total == 0 {
                return Ok(false);
            }
            return Err("unexpected EOF while reading pipe frame".into());
        }
        total += got as usize;
        buf = &mut buf[got as usize..];
    }
    Ok(true)
}

fn write_frame(pipe: HANDLE, tag: u8, payload: &[u8]) -> Result<(), String> {
    let mut hdr = [0u8; 5];
    hdr[0] = tag;
    hdr[1..5].copy_from_slice(&(payload.len() as u32).to_le_bytes());
    write_all(pipe, &hdr)?;
    if !payload.is_empty() {
        write_all(pipe, payload)?;
    }
    Ok(())
}

fn read_frame(pipe: HANDLE) -> Result<Option<(u8, Vec<u8>)>, String> {
    let mut hdr = [0u8; 5];
    if !read_exact_or_eof(pipe, &mut hdr)? {
        return Ok(None);
    }
    let tag = hdr[0];
    let len = u32::from_le_bytes([hdr[1], hdr[2], hdr[3], hdr[4]]) as usize;
    if len > MAX_STREAM_BYTES + 1024 * 1024 {
        return Err(format!("pipe frame too large: {len}"));
    }
    let mut payload = vec![0u8; len];
    if len > 0 && !read_exact_or_eof(pipe, &mut payload)? {
        return Err("truncated pipe frame payload".into());
    }
    Ok(Some((tag, payload)))
}

fn push_len_prefixed(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn read_u32_le(buf: &[u8], pos: &mut usize) -> Result<u32, String> {
    if *pos + 4 > buf.len() {
        return Err("truncated u32 in pipe payload".into());
    }
    let val = u32::from_le_bytes([buf[*pos], buf[*pos + 1], buf[*pos + 2], buf[*pos + 3]]);
    *pos += 4;
    Ok(val)
}

fn read_str(buf: &[u8], pos: &mut usize) -> Result<String, String> {
    let len = read_u32_le(buf, pos)? as usize;
    if *pos + len > buf.len() {
        return Err("truncated string in pipe payload".into());
    }
    let s = String::from_utf8_lossy(&buf[*pos..*pos + len]).into_owned();
    *pos += len;
    Ok(s)
}

fn decode_fetch_cmd(payload: &[u8]) -> Result<(u32, String, Vec<String>), String> {
    let mut pos = 0usize;
    let req_id = read_u32_le(payload, &mut pos)?;
    let logical_path = read_str(payload, &mut pos)?;
    let count = read_u32_le(payload, &mut pos)? as usize;
    let mut candidates = Vec::with_capacity(count.min(32));
    for _ in 0..count {
        candidates.push(read_str(payload, &mut pos)?);
    }
    Ok((req_id, logical_path, candidates))
}
