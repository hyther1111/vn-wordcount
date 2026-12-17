# vn-wordcount

Read-only, in-memory visual novel script scanner and character counter written in Rust (`GPL-3.0-or-later`).

## Highlights

- **Strictly Read-Only & In-Memory:** Scans game archives and script files directly in RAM without modifying, deleting, or extracting files into game directories (including Enigma Virtual Box `EVB` localized patch overlays, Electron unpacked `resources/app/` overrides, FVP dotfile `.hcb` patches, and PS Vita `font0.gxt` bitmap-font-remapped patches).
- **Broad Engine Coverage:** Pure-Rust scanners covering 31 visual novel, ADV, and handheld console engines (including Kirikiri / KAG / KrkrZ, AliceSoft System 4, Artemis, BGI / Ethornell, CatSystem2, CIRCUS, Debonosu Works, Entis GLS, Escude, Eushully, FAVORITE / FVP, Light.vn, Majiro, M-Tale, NeXAS, Nintendo 3DS (RomFS), NScripter, NW.js / TyranoScript, Electron ASAR, PS Vita (CRIWARE CPK / Script), QLIE, RealLive, Ren'Py, RPG Maker MV/MZ, ShiinaRio, SiglusEngine, Silky's Plus, SystemSoft Alpha, Unity (PC & PS Vita PSARC), WillPlus / AdvHD, and YU-RIS), plus external plaintext patch detection and live Kirikiri VFS streaming (`vfs-scan`).
- **Script & Language Metrics:** Counts total characters, characters excluding punctuation, unique characters, Japanese/Chinese script breakdown, line counts, and evenly-spaced dialogue samples, plus runtime CN hook patch detection (`has_runtime_cn_patch`).
- **Stable JSON Contract:** Versioned JSON output (`schema_version: 1`) designed for standalone CLI use and desktop host integration.

## Ren'Py scripts

The scanner reads loose and archived `.rpy` and `.rpyc` files. For each script path, plaintext takes precedence. Compiled scripts can use legacy zlib or RPC2. The scanner reads the first usable AST slot and interprets pickle data in Rust without running Python or game code.

Dialogue and menu captions count once in the base language. When only translations contain dialogue, the translation with the most counted lines supplies the primary totals and samples. The JSON notes list separate counts for each language. The JP and CN fields each represent one script variant, with the primary language taking precedence and `zh_cn` before `zh_tw`. String tables contribute translated choices only when the original menu references them.

## CLI Usage

```bash
# Print tool version, JSON schema version, and supported engines
vn-wordcount info --json

# Scan a single game directory
vn-wordcount scan "C:\Games\SampleVN" --sample 15
vn-wordcount scan "C:\Games\SampleVN" --sample 5 --json

# Batch-scan a library directory or games.json manifest
vn-wordcount batch "C:\Games\Library" --sample 5

# Inspect extensions, file sizes, and magic bytes in a game directory
vn-wordcount inspect "C:\Games\SampleVN"

# Stream decrypted Kirikiri2 / KirikiriZ scripts over a Named Pipe (read-only)
vn-wordcount vfs-scan "C:\Games\SampleKirikiriVN" --json
```

## Standalone Release Layout

Release archives (`vn-wordcount-win64.zip`) are self-contained and resolve architecture-matched Kirikiri VFS probes relative to the running executable (`probes\` first, then the executable directory):

```text
vn-wordcount.exe
probes/
  krkr_vfs_probe_x86.dll
  krkr_vfs_probe_x64.dll
```

## Building from Source

Requires Rust (`stable-x86_64-pc-windows-msvc`) plus the `i686-pc-windows-msvc` target for the 32-bit Kirikiri VFS probe DLL:

```powershell
# Run workspace tests
cargo test --workspace

# Build release binaries, package dist/vn-wordcount-win64.zip, and generate dist/manifest.json
.\pack-release.ps1
```

## License

GNU General Public License v3.0 or later (`GPL-3.0-or-later`). See [LICENSE](LICENSE).
