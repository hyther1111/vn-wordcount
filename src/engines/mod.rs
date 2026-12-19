//! Modular plugin-style visual novel engine scanners.

pub mod advhd;
pub mod alicesoft;
pub mod artemis;
pub mod asar;
pub mod bgi;
pub mod catsystem2;
pub mod circus;
pub mod debonosu;
pub mod entis;
pub mod escude;
pub mod eushully;
pub mod evb;
pub mod fingerprint;
pub mod fvp;
pub mod kirikiri;
pub mod lightvn;
pub mod majiro;
pub mod mtale;
pub mod nexas;
pub mod nintendo3ds;
pub mod nscripter;
pub mod nwjs;
pub mod plain_patch;
pub mod psvita;
pub mod qlie;
pub mod reallive;
pub mod renpy;
pub mod rpa;
pub mod rpgmaker;
pub mod shiinario;
pub mod siglus;
pub mod silkys;
pub mod systemsoft;
pub mod unity;
pub mod yuris;

use crate::{EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::path::Path;

/// Trait implemented by every modular visual novel engine scanner.
pub trait EngineScanner: Send + Sync {
    /// Short machine-readable identifier (e.g., `"kirikiri"`, `"circus"`, `"bgi"`).
    fn id(&self) -> &'static str;

    /// Human-readable engine name (e.g., `"Kirikiri / KAG"`).
    fn display_name(&self) -> &'static str;

    /// Lightweight read-only probe to determine whether `game_dir` uses this engine.
    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence>;

    /// Perform a read-only in-memory scan of `game_dir`.
    fn scan(&self, game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError>;
}

/// Return all registered primary engine scanners.
pub fn primary_scanners() -> Vec<Box<dyn EngineScanner>> {
    vec![
        Box::new(kirikiri::KirikiriScanner),
        Box::new(circus::CircusScanner),
        Box::new(bgi::BgiScanner),
        Box::new(fvp::FvpScanner),
        Box::new(artemis::ArtemisScanner),
        Box::new(asar::AsarScanner),
        Box::new(nwjs::NwjsScanner),
        Box::new(advhd::AdvhdScanner),
        Box::new(majiro::MajiroScanner),
        Box::new(escude::EscudeScanner),
        Box::new(silkys::SilkysScanner),
        Box::new(nscripter::NscripterScanner),
        Box::new(rpa::RenpyScanner),
        Box::new(yuris::YurisScanner),
        Box::new(catsystem2::CatSystem2Scanner),
        Box::new(unity::UnityScanner),
        Box::new(nexas::NexasScanner),
        Box::new(siglus::SiglusScanner),
        Box::new(qlie::QlieScanner),
        Box::new(eushully::EushullyScanner),
        Box::new(mtale::MtaleScanner),
        Box::new(alicesoft::AliceSoftScanner),
        Box::new(rpgmaker::RpgMakerScanner),
        Box::new(reallive::RealLiveScanner),
        Box::new(shiinario::ShiinaRioScanner),
        Box::new(entis::EntisScanner),
        Box::new(debonosu::DebonosuScanner),
        Box::new(lightvn::LightVnScanner),
        Box::new(systemsoft::SystemSoftScanner),
        Box::new(nintendo3ds::Nintendo3dsScanner),
        Box::new(psvita::PsVitaScanner),
    ]
}

/// Detect and scan a resolved game directory using registered scanners,
/// falling back across lower-priority matching primary engines if the highest-confidence
/// engine finds no readable dialogue, then to external plaintext patches and deferred fingerprints.
pub fn scan_resolved_dir(game_dir: &Path, opts: &ScanOptions) -> Result<ScanResult, ScanError> {
    let scanners = primary_scanners();

    // Collect all matching primary scanners ordered by confidence descending
    // (preserving registration order on equal confidence).
    let mut matches: Vec<(EngineConfidence, usize, &dyn EngineScanner)> = Vec::new();
    for (idx, s) in scanners.iter().enumerate() {
        if let Some(conf) = s.detect(game_dir) {
            matches.push((conf, idx, s.as_ref()));
        }
    }
    matches.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    if let Some((_, _, first_scanner)) = matches.first().copied() {
        let res = first_scanner.scan(game_dir, opts)?;
        if res.total_chars_no_punct > 0 {
            return Ok(res);
        }

        // If the highest-confidence scanner found no readable dialogue (e.g. a non-Kirikiri game
        // carrying `.xp3` fan-translation sidecars), try any other matching primary scanners.
        for &(_, _, alt_scanner) in matches.iter().skip(1) {
            if let Ok(alt_res) = alt_scanner.scan(game_dir, opts) {
                if alt_res.total_chars_no_punct > 0 {
                    return Ok(alt_res);
                }
            }
        }

        // If the primary engine's archives are fully encrypted/unreadable, check if an
        // external plaintext Chinese patch exists outside the encrypted archives.
        let patch = plain_patch::PlainPatchScanner;
        if patch.detect(game_dir).is_some() {
            if let Ok(mut patch_res) = patch.scan(game_dir, opts) {
                if patch_res.total_chars_no_punct >= 500 {
                    patch_res.notes.push(format!(
                        "Primary engine '{}' scripts were unavailable; counted external plaintext patch",
                        res.engine_name
                    ));
                    patch_res.engine_name =
                        format!("{} (Plaintext Patch)", res.engine_name);
                    return Ok(patch_res);
                }
            }
        }
        return Ok(res);
    }

    // No Batch 1 primary scanner matched: check deferred engine fingerprints first
    let fp = fingerprint::FingerprintScanner;
    if fp.detect(game_dir).is_some() {
        let fp_res = fp.scan(game_dir, opts)?;
        // Check for an external plaintext Chinese patch on top of a deferred/encrypted engine
        let patch = plain_patch::PlainPatchScanner;
        if patch.detect(game_dir).is_some() {
            if let Ok(mut patch_res) = patch.scan(game_dir, opts) {
                if patch_res.total_chars_no_punct >= 500 {
                    patch_res.notes.push(format!(
                        "Detected underlying engine '{}' (deferred); counted external plaintext patch",
                        fp_res.engine_name
                    ));
                    patch_res.engine_name =
                        format!("{} (Plaintext Patch)", fp_res.engine_name);
                    return Ok(patch_res);
                }
            }
        }
        return Ok(fp_res);
    }

    // Finally try standalone plaintext patch / script tables
    let patch = plain_patch::PlainPatchScanner;
    if patch.detect(game_dir).is_some() {
        let patch_res = patch.scan(game_dir, opts)?;
        if patch_res.total_chars_no_punct > 0 {
            return Ok(patch_res);
        }
    }

    Ok(ScanResult::empty(
        game_dir,
        "unknown",
        "Unknown",
        ScanStatus::Unknown,
    ))
}
