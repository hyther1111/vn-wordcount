//! Fingerprint-only detection for deferred / encrypted engines so batch reports show the
//! real engine name (`EncryptedUnsupported`) instead of `Unknown`.

use crate::engines::EngineScanner;
use crate::{is_ignored_dir_name, EngineConfidence, ScanError, ScanOptions, ScanResult, ScanStatus};
use std::fs::File;
use std::io::Read;
use std::path::Path;
use walkdir::WalkDir;

pub struct FingerprintScanner;

struct FingerprintMatch {
    id: &'static str,
    name: &'static str,
    reason: String,
}

impl EngineScanner for FingerprintScanner {
    fn id(&self) -> &'static str {
        "fingerprint"
    }

    fn display_name(&self) -> &'static str {
        "Deferred Engine Fingerprint"
    }

    fn detect(&self, game_dir: &Path) -> Option<EngineConfidence> {
        identify_deferred_engine(game_dir).map(|_| EngineConfidence::Medium)
    }

    fn scan(&self, game_dir: &Path, _opts: &ScanOptions) -> Result<ScanResult, ScanError> {
        if let Some(m) = identify_deferred_engine(game_dir) {
            let mut res = ScanResult::empty(
                game_dir,
                m.id,
                m.name,
                ScanStatus::EncryptedUnsupported,
            );
            res.notes.push(format!("Deferred engine detected ({})", m.reason));
            return Ok(res);
        }

        Ok(ScanResult::empty(
            game_dir,
            "unknown",
            "Unknown",
            ScanStatus::Unknown,
        ))
    }
}

fn identify_deferred_engine(game_dir: &Path) -> Option<FingerprintMatch> {
    let mut has_siglus_exe = false;
    let mut has_scene_pck = false;
    let mut has_g00 = false;
    let mut has_ypf = false;
    let mut has_sd = false;
    let mut has_esc_arc2 = false;
    let mut has_majiro_arc = false;
    let mut has_kif_int = false;
    let mut has_war = false;
    let mut has_silkys_dir = false;
    let mut has_silkys_arc = false;
    let mut has_alf = false;
    let mut has_unity = false;
    let mut has_advhd_arc = false;
    let mut has_nexas_mai = false;
    let mut has_lump_pack = false;
    let mut has_nw_pak = false;
    let mut has_systemsoft = false;
    let mut has_mcdat = false;
    let mut has_iso_only = false;

    for entry in WalkDir::new(game_dir)
        .max_depth(3)
        .into_iter()
        .filter_entry(|e| e.depth() == 0 || !is_ignored_dir_name(e.path()))
        .flatten()
    {
        let p = entry.path();
        let name = p
            .file_name()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if entry.file_type().is_dir() {
            if name == "silkysplus" {
                has_silkys_dir = true;
            }
            if name.ends_with("_data") && p.join("globalgamemanagers").exists()
                || p.join("level0").exists()
                || p.join("resources.assets").exists()
            {
                has_unity = true;
            }
            continue;
        }

        let ext = p
            .extension()
            .and_then(|s| s.to_str())
            .unwrap_or("")
            .to_ascii_lowercase();

        if name.starts_with("siglusengine") && ext == "exe" {
            has_siglus_exe = true;
        }
        if name == "scene.pck" {
            has_scene_pck = true;
        }
        if name == "nw.pak" {
            has_nw_pak = true;
        }
        if name.starts_with("unitycrashhandler") || ext == "unity3d" || ext == "assets" {
            has_unity = true;
        }

        match ext.as_str() {
            "g00" | "ovk" | "nwa" => has_g00 = true,
            "ypf" => has_ypf = true,
            "sd" => has_sd = true,
            "war" => has_war = true,
            "alf" => has_alf = true,
            "mai" => has_nexas_mai = true,
            "mcdat" => has_mcdat = true,
            "spl" | "spd" | "tig" => has_systemsoft = true,
            "pack" => {
                if name.starts_with("data") {
                    has_lump_pack = true;
                }
            }
            "iso" => has_iso_only = true,
            "bin" if !has_esc_arc2 => {
                if starts_with_magic(p, b"ESC-ARC2") {
                    has_esc_arc2 = true;
                }
            }
            "arc" => {
                if !has_majiro_arc
                    && (starts_with_magic(p, b"MajiroArcV2")
                        || starts_with_magic(p, b"MajiroArcV3"))
                {
                    has_majiro_arc = true;
                } else if !has_advhd_arc && name.starts_with("chip") {
                    has_advhd_arc = true;
                } else if !has_silkys_arc
                    && (name == "script.arc" || name == "res_cn.arc" || name == "layer.arc")
                {
                    has_silkys_arc = true;
                }
            }
            "int" if !has_kif_int => {
                if starts_with_magic(p, b"KIF\0") {
                    has_kif_int = true;
                }
            }
            _ => {}
        }
    }

    if has_siglus_exe || has_scene_pck || has_g00 {
        return Some(FingerprintMatch {
            id: "siglus",
            name: "SiglusEngine",
            reason: "Scene.pck / SiglusEngine.exe / .g00 assets".into(),
        });
    }
    if has_ypf {
        return Some(FingerprintMatch {
            id: "yuris",
            name: "YU-RIS",
            reason: if has_sd {
                ".ypf archives + .sd scripts"
            } else {
                ".ypf archives"
            }
            .into(),
        });
    }
    if has_esc_arc2 {
        return Some(FingerprintMatch {
            id: "escude",
            name: "Escude (ESC-ARC2)",
            reason: "ESC-ARC2 .bin archives".into(),
        });
    }
    if has_majiro_arc {
        return Some(FingerprintMatch {
            id: "majiro",
            name: "Majiro",
            reason: "MajiroArcV2/V3 .arc archives".into(),
        });
    }
    if has_kif_int {
        return Some(FingerprintMatch {
            id: "catsystem2",
            name: "CatSystem2",
            reason: "KIF .int archives".into(),
        });
    }
    if has_war {
        return Some(FingerprintMatch {
            id: "shiinario",
            name: "ShiinaRio",
            reason: ".war archives".into(),
        });
    }
    if has_advhd_arc {
        return Some(FingerprintMatch {
            id: "advhd",
            name: "WillPlus / AdvHD",
            reason: "Chip*.arc archives".into(),
        });
    }
    if has_silkys_dir || has_silkys_arc {
        return Some(FingerprintMatch {
            id: "silkysplus",
            name: "Silky's Plus",
            reason: "SilkysPlus / .arc layout".into(),
        });
    }
    if has_alf {
        return Some(FingerprintMatch {
            id: "eushully",
            name: "Eushully (AGE)",
            reason: ".alf archives".into(),
        });
    }
    if has_unity {
        return Some(FingerprintMatch {
            id: "unity",
            name: "Unity",
            reason: "*_Data / .unity3d / .assets".into(),
        });
    }
    if has_nexas_mai {
        return Some(FingerprintMatch {
            id: "nexas",
            name: "NeXAS / Mai",
            reason: ".pac + .mai archives".into(),
        });
    }
    if has_lump_pack {
        return Some(FingerprintMatch {
            id: "lump_of_sugar",
            name: "ExHIBIT / Qlie (.pack)",
            reason: "GameData/*.pack archives".into(),
        });
    }
    if has_nw_pak {
        return Some(FingerprintMatch {
            id: "tyrano_nwjs",
            name: "TyranoScript / NW.js",
            reason: "nw.pak NW.js bundle".into(),
        });
    }
    if has_systemsoft {
        return Some(FingerprintMatch {
            id: "systemsoft",
            name: "SystemSoft Alpha",
            reason: ".spl/.spd/.tig archives".into(),
        });
    }
    if has_mcdat {
        return Some(FingerprintMatch {
            id: "light_mcdat",
            name: "Light / Custom (.mcdat)",
            reason: ".mcdat asset files".into(),
        });
    }
    if has_iso_only {
        return Some(FingerprintMatch {
            id: "iso_image",
            name: "Disc Image (.iso)",
            reason: "Unmounted .iso disc image".into(),
        });
    }

    None
}

fn starts_with_magic(path: &Path, magic: &[u8]) -> bool {
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut buf = vec![0u8; magic.len()];
    f.read_exact(&mut buf).is_ok() && buf == magic
}
