---
name: symbol_finder
description: Build and run symbol_finder, a Rust CLI/library that resolves Windows PDB symbols with pure-Rust PDB parsing (no DbgHelp session; DbgHelp is used only for C++ name undecoration on Windows). Use it to resolve a symbol, map an RVA to module!name+0xdisp, find a struct field offset, download a PDB from the Microsoft symbol server, find a PE file's PDB name/GUID/age (`--pe --identity`), or compare a symbol across several versions of a DLL.
---

# symbol_finder

## What it is
A Rust library + CLI (`symbol_finder`, `symbol_finder.exe` on Windows) that reads PDB files directly (the `pdb` crate), with no DbgHelp session and no debugger. It can:
- download a PDB from the Microsoft public symbol server into a local cache,
- global symbol -> RVA (plus best-effort type),
- struct field -> offset,
- RVA -> `module!name+0xdisp` (reverse lookup).

Use it for offline analysis, kernel or other-process addresses (e.g. from ETW data), or when DbgHelp fails on a PDB.
Do NOT use it for: non-Microsoft symbol servers (`_NT_SYMBOL_PATH` is not read), compressed `.pd_` downloads, or live debugging. Windows x64 and Linux x86_64 hosts are supported (Linux needs no OpenSSL or other system libraries; macOS is untested); Windows PE/PDB files can be analyzed on Linux.

## Linux / CI notes
Build on Linux with only rustup and a C compiler (no apt packages): `cargo build --release` -> `target/release/symbol_finder`. TLS is rustls (bundled Mozilla roots + OS roots; `SSL_CERT_FILE`/`SSL_CERT_DIR` honored). For CI set `SYMBOL_FINDER_CACHE` to a cacheable directory; PDB cache names are lower-cased so case differences in PE-supplied names never create duplicate entries. `--pe` directory scans match `.dll/.exe/.sys` case-insensitively. Exit status is non-zero if any PE fails to parse or download.

## Preflight
Run and report failures before building:
```powershell
$env:OS                 # Windows_NT on Windows; on Linux/macOS use: uname -sm
rustc --version         # need >= 1.85 (rust-version in Cargo.toml)
cargo --version
git --version
Test-NetConnection msdl.microsoft.com -Port 443   # only needed if a PDB must be downloaded (Linux: curl -sI https://msdl.microsoft.com)
```
Administrator rights are NOT required. If Rust is missing or too old, ask the user before installing/updating it (`rustup update stable`).

## Get and build
```powershell
git clone https://github.com/ofir286/symbol_finder
cd symbol_finder
cargo build --release
```
Binary: `target\release\symbol_finder.exe` (Linux: `target/release/symbol_finder`). The first build downloads crates from crates.io.

## Recipes

### 1. Find a PE file's PDB identity (name, GUID, age)
```powershell
symbol_finder --pe C:\Windows\System32\lsasrv.dll --identity
symbol_finder --pe C:\Windows\System32 --identity        # directory: *.dll, *.exe, *.sys, non-recursive (add --recursive)
```
One line per PE, tab-separated: `<file>\t<pdbname>\t{GUID}\t<age decimal>\t<signature>`. The signature is the symbol-server key (GUID as 32 upper-case hex digits + age in hex) and can be passed to `--pdbname/--sig`. `--age` on the CLI is DECIMAL (tools such as pefile scripts often print the age in hex). `--identity` needs no query and downloads nothing. A PE without a CodeView entry reports `no CodeView debug entry` on stderr and the exit status is non-zero.

### 1b. Go from a PE file straight to symbols
```powershell
symbol_finder --pe C:\Windows\System32\ntdll.dll --symbol EtwEventWrite
symbol_finder --pe C:\Windows\System32\ntdll.dll --rva 0x17cf90        # --module defaults to the file stem ("ntdll")
symbol_finder --pe .\ntdll_versions --symbol EtwEventWrite --format csv  # compare versions, one CSV row per PE
```
`--pe` is repeatable and accepts directories; it cannot be combined with `--file/--pdbname/--guid/--age/--sig`. The PDB is downloaded into the cache if missing (`Saved ...` goes to stderr). With several PEs or a directory, text output is one tab-separated row per PE `<file>\t<pdbname>\t{GUID}\t<age>\t<query>\t<result>`; `--format csv` prints the header `file,pdbname,guid,age,query,result` and quoted rows (also for one file). A failing PE yields an `error: ...` result in its row and the batch continues (for a single file the error goes to stderr as `error: <file>: <msg>`); the exit status is 1 if any PE failed to open/parse/download, a directory was unreadable or no PE files were found, and 2 for an invalid `--rva` (`not found` still exits 0). Getting many historical versions of a binary (e.g. from Winbindex) is a separate step: put them in a folder first. ASK before pointing `--pe` at a large folder, since each distinct PDB is downloaded.

### 2. Fetch a PDB and look up a symbol RVA
```powershell
symbol_finder --pdbname ntkrnlmp.pdb --guid {CE884F70-F5A9-025D-53DB-35D8BE8BFF79} --age 1 --symbol EtwpDebuggerData
# or with the symbol-server signature
symbol_finder --pdbname ntkrnlmp.pdb --sig CE884F70F5A9025D53DB35D8BE8BFF791 --symbol EtwpDebuggerData
```
Output: `name: 0x<rva>` or `name: 0x<rva> (<type>)`, or `name: not found`. `module!name` is accepted; C++ names match by undecorated base name. (The GUID above is a real `ntkrnlmp.pdb` identity from one Windows build; use the user's real identity from `--pe <file> --identity`.) The RVA is the PDB symbol's, which can differ from the export-table RVA; forwarded exports (e.g. `Sleep`) are not PDB symbols and print `not found`.

### 3. Reverse lookup RVA -> symbol
```powershell
symbol_finder --pdbname lsasrv.pdb --guid {534F6156-2FA0-8033-CCEC-DBBD9E1D73C7} --age 1 --rva 0x17cf90 --module lsasrv
```
Output `lsasrv!name+0x<disp>` (displacement omitted when 0) or `<module>:+0x<rva>: not found` (`0x<rva>: not found` without `--module`). `--rva` takes hex with or without `0x`; it cannot be combined with `--symbol`/`--struct`.

### 4. Struct field offset
```powershell
symbol_finder --file .\ntkrnlmp.pdb --struct _WMI_LOGGER_CONTEXT --field GetCpuClock
```
Output `Struct.field: 0x<offset>` or `Struct.field: not found`. Matches the first class/struct with that exact name; base classes are not followed.

### 5. Use a local PDB
`-f/--file <PDB>`. If none of `--file/--sig/--guid/--pe` is given, `./ntkrnlmp.pdb` in the current directory is used. It cannot be combined with `--guid/--age/--pdbname/--sig/--pe`. With `--pdbname`, resolution order is: cache, then `./<pdbname>`, then the default `./ntkrnlmp.pdb`.

### 6. Cache location and cleanup
- Root: `SYMBOL_FINDER_CACHE` if set, otherwise `cache` relative to the CURRENT WORKING DIRECTORY (running from different folders creates different caches). Set it once to keep one cache:
  `$env:SYMBOL_FINDER_CACHE = "C:\symcache"` (Linux: `export SYMBOL_FINDER_CACHE=$HOME/symcache`).
- PDBs: `<cache>/<pdbname lower-cased>/<SIGNATURE>/<pdbname lower-cased>`; query results: `<cache>/results.json` (pdb name keys matched case-insensitively; only `--symbol` and `--struct/--field` with `--pdbname` + GUID/sig, or with `--pe`, are cached; `--rva` is not).
- Nothing is evicted. To reset: delete the cache directory (confirm the path with the user first). To force a re-download delete just that PDB folder; 0-byte files are treated as missing.
- Offline use: place PDBs at the layout above.
- `results.json` is rewritten without locking; do not run parallel CLI invocations against one cache.
- A hard-killed download can leave `<pdb>.<pid>.<n>.tmp` next to the PDB; the next download of that PDB deletes such temp files older than 10 minutes. It never leaves a truncated PDB at the final path.
- Debug aid: `$env:SYMBOL_FINDER_DEBUG = "1"` prints which record matched to stderr.

### 7. Use as a Rust dependency
```toml
[dependencies]
symbol_finder = { git = "https://github.com/ofir286/symbol_finder" }
```
Entry points (crate root): `pdb_identity_from_pe`, `pe_size_of_image(&Path) -> Result<u32, PeError>` (PE `SizeOfImage`, also `pe_size_of_image_from_bytes`), `collect_pe_files`, `ensure_cached_pdb(&PdbIdentity, &Path) -> Result<PathBuf, DownloadError>`, `resolve_rva(&Path, rva, Some(prefix))`, `find_symbol_info`, `get_field_offset`, `find_symbol_by_rva` (re-reads the PDB per call), `SymbolTable` (`SymbolTable::load(&Path)` once, then `lookup(rva) -> Option<SymbolAtRva>` by binary search, same selection rules as `find_symbol_by_rva`; use for many addresses in one module), `module_prefix_from_path`, `set_cache_root` (first call wins), `prefetch_pdbs` / `prefetch_identities` / `prefetch_pdbs_with_timeout` (parallel, max `min(available_parallelism, 8)` threads, return `PrefetchReport { downloaded, already_cached, failed, failures: Vec<PrefetchFailure { pdb, error: DownloadError }>, timed_out }`; the timeout variant returns what completed so far with `timed_out = true`). Download errors are typed: `DownloadError::{Http { status }, Network(String), Empty, Io(String)}` with the same `Display` text the CLI prints, and `error.kind()` returns `DownloadErrorKind::{NotFound (404), Refused (401/403/410), Transient (network, empty body, 408/429/5xx), Other}` for deciding whether to ask again (callers that cache failures should remember `NotFound`/`Refused` for a long time and back off on `Transient`). Pattern:
```rust
let identity = pdb_identity_from_pe(Path::new(r"C:\Windows\System32\lsasrv.dll"))?;
let pdb = ensure_cached_pdb(&identity, &PathBuf::from("cache"))?;
let name = resolve_rva(&pdb, 0x17cf90, Some(&module_prefix_from_path("lsasrv.dll")))?;
```
Many addresses in one module (load once, then in-memory lookups):
```rust
let size = pe_size_of_image(Path::new(r"C:\Windows\System32\lsasrv.dll"))?; // module = base..base + size
let table = SymbolTable::load(&pdb)?;
let hit = table.lookup(0x17cf90); // Option<SymbolAtRva { name, rva, displacement, kind }>
```

## Troubleshooting
| Symptom | Cause / fix |
|---|---|
| stderr `Download failed: HTTP 404 ...; HTTP 404 ...` | PDB not on the public server for that name/GUID/age. Recheck identity (GUID, decimal age; for `--sig` the age is hex). |
| `Download failed: ...` with a connection/TLS error | No access to `https://msdl.microsoft.com`. Set `HTTPS_PROXY` / `HTTP_PROXY` / `NO_PROXY` (reqwest defaults), or pre-seed the cache. `NO_PROXY` must also list the blob host msdl redirects to, e.g. `NO_PROXY=msdl.microsoft.com,.blob.core.windows.net`. No retry is performed. |
| `Download failed: ...empty download` | Server returned 0 bytes; retry later. |
| Non-zero exit with a PDB open/parse error after a failed download | The tool falls back to `--file` default `ntkrnlmp.pdb` in the CWD, which does not exist. Fix the download or pass a real PDB. |
| `name: not found` / `Struct.field: not found` | Exit code is still 0. Check spelling, the correct PDB, or whether the type is only reachable via a base class. |
| `error: invalid --rva value: ...` | Exit code 2. Use hex digits, optional `0x`. |
| clap usage error | Conflicting flags: `--guid` needs `--age` and `--pdbname`; `--sig` needs `--pdbname`; `--struct` and `--field` need each other; `--file` conflicts with identity flags; `--pe` conflicts with `--file/--pdbname/--guid/--age/--sig`; `--identity`, `--recursive`, `--format` need `--pe`; one query (`--symbol`, `--struct`, `--rva`) is required unless `--pe --identity`. |
| Stale or missing results | Delete `<cache>/results.json` or the PDB folder. |

## Safety rules
- Downloads go to Microsoft's public symbol server (fixed URL, no auth, no rate limiting). Fetch only the PDBs needed; ASK the user before any bulk prefetch (`prefetch_*`) or loops over many modules.
- Ask before installing/updating Rust, and before deleting a cache directory.
- Never commit downloaded PDBs to a repository (Microsoft's files).
- Only analyze binaries and systems the user owns or administers.
