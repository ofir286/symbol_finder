# symbol_finder

A small Rust library and CLI that resolves Windows symbols from PDB files with **pure-Rust PDB parsing (no DbgHelp session) and without a debugger attached to the target**. DbgHelp (`dbghelp.dll`) is used only on Windows, for C++ name undecoration. It can:

- read the PDB identity (name, GUID, age) from a PE file's CodeView debug directory,
- download the matching PDB from the Microsoft public symbol server into a local cache,
- look up a global symbol's RVA (and a best-effort type name), the offset of a struct field, or the symbol that covers a given RVA (reverse lookup, `module!name+0xdisp`),
- cache lookup results so repeated queries do not re-parse multi-hundred-MB PDBs.

It exists because DbgHelp's symbol APIs need a process handle or a loaded image, and fail on some private PDBs (export ordinals, error 1168). Working from the PE + PDB files alone makes it usable for offline analysis and for resolving addresses of *other* processes and of the kernel from ETW data. It is used by [sealighter-rs](https://github.com/ofir286/sealighter-rs) for its remote symbol resolution mode.

## Requirements

- Rust 1.85 or newer (`rust-version` in `Cargo.toml`; several dependencies, e.g. `hyper-rustls`, use edition 2024 and need 1.85; older toolchains fail to build).
- **Supported platforms: Windows x64 and Linux x86_64.** Reading PEs and PDBs is pure Rust parsing and needs no Windows API, so Windows binaries can be analyzed on a Linux machine (for example a GitHub Actions runner). On Windows, C++ names are undecorated through `dbghelp.dll` (`UnDecorateSymbolName`, linked at build time); on every other OS the pure-Rust `msvc-demangler` crate is used instead (a renderer in `src/undecorate.rs` reproduces dbghelp's conventions; about 98% of a 106k-name corpus matches dbghelp's name-only text, see Limitations for the remaining differences). macOS is not tested.
- Network access to `msdl.microsoft.com` on first use of each PDB (or a pre-seeded cache, see below).
- **No system libraries are required.** TLS is provided by `rustls` (no OpenSSL, no `pkg-config`, no `libssl-dev`). Certificate trust is the bundled Mozilla root set plus the operating system's roots (on Linux also `SSL_CERT_FILE` / `SSL_CERT_DIR`). The only native tool needed to build is a C compiler/linker (`cc`), which every Rust toolchain on Linux already needs and which `ring` (rustls' crypto) uses.
- **Windows runtime:** the default Windows (MSVC) build links the C runtime dynamically, so the binary needs the Visual C++ runtime (`VCRUNTIME140.dll`, the "Microsoft Visual C++ Redistributable") on machines that do not have it. To avoid that dependency, build with the static CRT: `$env:RUSTFLAGS = "-C target-feature=+crt-static"; cargo build --release` (PowerShell; on cmd use `set RUSTFLAGS=-C target-feature=+crt-static`).

## Build

```powershell
cargo build --release
```

Produces `target\release\symbol_finder.exe` on Windows and `target/release/symbol_finder` elsewhere. On Linux:

```bash
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh -s -- -y   # only if Rust is missing
. "$HOME/.cargo/env"
cargo build --release            # no apt packages needed beyond a C compiler
cargo test                       # unit tests; tests that need a real Windows file skip themselves
```

## CLI

```text
symbol_finder [SOURCE] [QUERY] [--module <MODULE>]
symbol_finder --pe <FILE|DIR>... --identity
```

One **source** and one **query** are required (`--identity` replaces the query and is only valid with `--pe`).

### Source (which PDB)

| Flags | Meaning |
|-------|---------|
| `-f, --file <PDB>` | Use a local PDB file. When none of `--file`, `--sig`, `--guid`, `--pe` is given, `./ntkrnlmp.pdb` is used. Cannot be combined with `--guid`, `--age`, `--pdbname`, `--sig`, `--pe`. |
| `--pdbname <NAME> --guid <GUID> --age <AGE>` | Identify the PDB by name, GUID (with or without braces, e.g. `{534F6156-2FA0-8033-CCEC-DBBD9E1D73C7}`) and age (**decimal**). Downloaded to the cache if missing. `--guid` requires both other flags. |
| `--pdbname <NAME> --sig <SIG>` | Identify the PDB by name and the symbol-server signature (`GUID` as 32 hex digits followed by the age in hex, upper-cased, e.g. `534F61562FA08033CCECDBBD9E1D73C71`). Downloaded to the cache if missing. |
| `--pe <FILE\|DIR>` | Read the PDB name, GUID and age from a PE file's CodeView debug entry, download the PDB into the cache if missing, then run the query. Repeatable. A directory is scanned (non-recursively, or with `--recursive`) for `*.dll`, `*.exe`, `*.sys` (extensions matched case-insensitively; symlinked directories are not followed). Cannot be combined with `--file`, `--pdbname`, `--guid`, `--age`, `--sig`. `--module` defaults to the PE file name without extension. |

When `--pdbname` is given, the PDB is taken from the cache if present; otherwise, if a file named `<pdbname>` exists in the current directory it is used; otherwise the `--file` default applies.

### PE options

| Flag | Meaning |
|------|---------|
| `--identity` | Print the identity of each PE and exit: no query, no download. |
| `--recursive` | Scan directories given to `--pe` recursively. |
| `--format <text\|csv>` | Output format for `--pe` queries (default `text`). |

### Query (what to look up)

| Flags | Meaning |
|-------|---------|
| `-s, --symbol <SYMBOL>` | Find a global symbol. `module!name` prefixes are accepted; C++ decorated names are matched by their undecorated base name. |
| `--struct <STRUCT> --field <FIELD>` | Find the offset of a member in a struct/class (`--struct` and `--field` require each other). |
| `--rva <RVA>` | Reverse lookup: hex RVA with or without `0x`. Cannot be combined with the other queries. |
| `--module <MODULE>` | Module name used as the prefix in `--rva` output. With `--pe` it defaults to the PE file name without extension, so a miss prints `<module>:+0x<rva>: not found`. |

### Output

Plain text on stdout, one line:

| Query | Output |
|-------|--------|
| `--symbol` | `name: 0x<rva>` or `name: 0x<rva> (<type>)`; `name: not found` |
| `--struct/--field` | `Struct.field: 0x<offset>`; `Struct.field: not found` |
| `--rva` | `module!name+0x<displacement>` (displacement omitted when 0); when no module name is available (e.g. `--file` without `--module`) the module prefix is omitted: `name+0x<displacement>`; `0x<rva>: not found` (`<module>:+0x<rva>: not found` with `--module`). On 32-bit (x86) PDBs the printed name keeps its C decoration (`_EtwEventWrite@20`). |

`--symbol` on a 32-bit (x86) PE/PDB: public names are C-decorated (`_name`, `_name@N` stdcall, `@name@N` fastcall). If the exact name is not found, an undecorated query such as `EtwEventWrite` also matches `_EtwEventWrite@20`; an exact match always wins, and x64 PDBs are unaffected.

A symbol that is not found still exits 0. Failures to open or parse the PDB exit non-zero; invalid command-line flags exit with clap's usage error; an unparsable `--rva` value prints an error to stderr and exits with status 2. When the PDB is fetched into the cache, `Saved <path> (cached)` is printed to stdout (`Saved <path> (<n> bytes)` if a second download attempt was needed); download errors go to stderr. With `--pe`, the `Saved <path> (cached)` message goes to stderr instead so stdout carries only results.

`--pe` output:

| Mode | Output |
|------|--------|
| `--identity` | One line per PE: `<file>\t<pdbname>\t{GUID}\t<age decimal>\t<signature>`. The signature is the symbol-server key (GUID as 32 upper-case hex digits + age in hex), usable with `--pdbname/--sig`. Note that `--age` is **decimal** while tools that print the CodeView age in hex (for example a Python `pefile` script) will differ for ages above 9. |
| one PE file, text | Same single line as the non-`--pe` query output. A failure prints `error: <file>: <message>` to stderr. |
| several PEs or a directory, text | One tab-separated row per PE: `<file>\t<pdbname>\t{GUID}\t<age>\t<query>\t<result>`. `<query>` is the symbol name, `Struct.field`, or `0x<rva>`; `<result>` is `0x<rva>` / `0x<rva> (<type>)` for `--symbol`, `0x<offset>` for `--struct/--field`, `module!name+0x<disp>` for `--rva`, or `not found`. |
| `--format csv` | Header `file,pdbname,guid,age,query,result`, then one row per PE (also for a single file). Fields containing `,`, `"` or line breaks are double-quoted with `""` escaping. |

A failing row prints `error: <message>` as its result (empty identity columns if the PE could not be parsed) and processing continues with the next file. The exit status is non-zero if any PE failed to open, parse or download (or if a directory could not be read, or contained no PE files); `not found` rows keep exit status 0. An unparsable `--rva` exits with status 2 before any file is processed.

Set `SYMBOL_FINDER_DEBUG=1` to print which symbol record matched to stderr (`--symbol` and `--rva`).

### Examples

```powershell
# Reverse lookup, PDB fetched from the symbol server on first use
symbol_finder --pdbname lsasrv.pdb --guid {534F6156-2FA0-8033-CCEC-DBBD9E1D73C7} --age 1 --rva 0x17cf90 --module lsasrv

# Global symbol RVA
symbol_finder --pdbname ntkrnlmp.pdb --sig CE884F70F5A9025D53DB35D8BE8BFF791 --symbol EtwpDebuggerData

# Struct member offset from a local PDB
symbol_finder --file .\ntkrnlmp.pdb --struct _WMI_LOGGER_CONTEXT --field GetCpuClock
```

To feed an identity from a PE file into the explicit flags, run `--pe <file> --identity` and pass the printed pdbname/GUID/age (decimal) or pdbname/signature to `--pdbname --guid --age` or `--pdbname --sig`.

`--symbol` returns the RVA of the PDB symbol record, which can differ from the RVA in the DLL's export table, and some exports are forwarders or are not PDB symbols at all (for example `Sleep` in `kernel32.dll` forwards to another DLL), so `--symbol Sleep` prints `not found`.

## From a PE file to symbols

```powershell
# Identity of a DLL (no download)
symbol_finder --pe C:\Windows\System32\ntdll.dll --identity
# C:\Windows\System32\ntdll.dll  ntdll.pdb  {<GUID>}  <age>  <signature>

# Symbol RVA straight from a DLL (PDB downloaded to the cache on first use)
symbol_finder --pe C:\Windows\System32\ntdll.dll --symbol EtwEventWrite

# Reverse lookup (module prefix defaults to "ntdll")
symbol_finder --pe C:\Windows\System32\ntdll.dll --rva 0x17cf90

# Compare one symbol across several versions of a DLL collected in a folder, as CSV
symbol_finder --pe .\ntdll_versions --symbol EtwEventWrite --format csv > ntdll.csv
symbol_finder --pe .\ntdll_versions --struct _SOME_STRUCT --field SomeField --format csv
```

Each PE gets its own PDB (downloaded once, then served from the cache), so a folder of N versions can trigger N downloads on first use. Collecting many historical versions of a binary (for example from Winbindex) is a separate step that this tool does not perform; put the files in a folder and point `--pe` at it.

## Linux and GitHub Actions

`--pe` only parses bytes, so Windows DLL/EXE/SYS files can be processed on Linux. A scheduled workflow that builds the tool, resolves a symbol in every PE under `pe/` and keeps the PDB cache between runs:

```yaml
name: resolve-symbols
on:
  schedule:
    - cron: "17 3 * * 1"
  workflow_dispatch:
jobs:
  resolve:
    runs-on: ubuntu-latest
    env:
      SYMBOL_FINDER_CACHE: ${{ github.workspace }}/symcache
    steps:
      - uses: actions/checkout@v4
      - uses: actions/cache@v4
        with:
          path: symcache
          key: symcache-${{ github.run_id }}
          restore-keys: symcache-
      - run: cargo install --git https://github.com/ofir286/symbol_finder --locked
      - run: symbol_finder --pe pe --recursive --symbol EtwEventWrite --format csv > symbols.csv
      - uses: actions/upload-artifact@v4
        with:
          name: symbols
          path: symbols.csv
```

The runner needs outbound HTTPS to `msdl.microsoft.com`; `HTTPS_PROXY` is honored if set. The step fails (non-zero exit) if any PE cannot be parsed or its PDB cannot be downloaded; `not found` rows do not fail it. Directory scans match `*.dll`, `*.exe`, `*.sys` case-insensitively, and `file` paths in the output use the host's separators. Run `symbol_finder --pe pe --identity` first to get identity lines without any network access.

## Cache

- Root directory: `SYMBOL_FINDER_CACHE` if set, otherwise `cache` relative to the **current working directory**. Library users can override it with `set_cache_root` (first call wins, process-wide).
- PDBs: `<cache>/<pdbname>/<SIGNATURE>/<pdbname>`, where `SIGNATURE` is the same string the symbol server uses (`{GUID:N upper-case}{age in hex}`) and `<pdbname>` is the PDB file name **lower-cased** (path separators stripped), so `KERNEL32.pdb` and `kernel32.pdb` share one entry on case-sensitive filesystems (the symbol server itself is case-insensitive). To use the tool offline, place PDBs at those paths with lower-case names. Existing Windows caches keep working because NTFS ignores case.
- Query results: `<cache>/results.json`, a pretty-printed JSON map `pdbname -> [ { signature -> [ {symbol_name, offset, struct_field, type_name, is_pointer} ] } ]`. Keys are matched case-insensitively and new keys are written lower-case. The CLI writes to it after a `--symbol` or `--struct/--field` lookup when `--pdbname` and a GUID/signature were given (or with `--pe`, using the PE's identity), and answers from it before touching the PDB. `--rva` lookups are not cached. The file is read and rewritten whole, without locking, so concurrent CLI invocations can lose entries. Output uses `\n` line endings on every OS.
- Nothing is ever evicted; delete the directory to reset.

## Symbol server access

- PDBs are fetched with a blocking HTTP GET from `https://msdl.microsoft.com/download/symbols/<pdbname>/<SIGNATURE>/<pdbname>` (redirects are followed; the request uses `Accept-Encoding: identity`, HTTP/1.1, user agent `symbol_finder/<crate version>`).
- The server URL is fixed in code. `_NT_SYMBOL_PATH` is **not** read, and there is no support for other symbol servers or for compressed (`.pd_`) downloads.
- Proxies follow `reqwest`'s defaults (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`, `NO_PROXY`; the OS proxy settings are not read). `msdl.microsoft.com` redirects to an Azure blob host, so `NO_PROXY` must list it too, e.g. `NO_PROXY=msdl.microsoft.com,.blob.core.windows.net`.
- There is no retry, rate limiting or authentication, and `reqwest`'s default 30 s request timeout applies to each download (a very large PDB on a slow link can time out). `prefetch_*` downloads distinct PDBs concurrently with at most `min(available_parallelism, 8)` worker threads.
- Downloads are written to a unique `<pdbname>.<pid>.<n>.tmp` next to the final path and renamed on success; the temp file is removed on failure, so an interrupted or failed download never leaves a truncated file at the cache path. A hard-killed process can leave its temp file behind; the next download of the same PDB deletes `<pdbname>.*.tmp` files in that directory that are older than 10 minutes (younger ones may belong to a download in progress). Zero-length files at the cache path are treated as missing and re-downloaded.
- Only public symbols that Microsoft serves anonymously are reachable. Do not commit downloaded PDBs to a repository; they are Microsoft's files and are excluded by `.gitignore` here.

## Library

Add as a git dependency:

```toml
[dependencies]
symbol_finder = { git = "https://github.com/ofir286/symbol_finder" }
```

Main entry points (all re-exported from the crate root):

| Item | Purpose |
|------|---------|
| `pdb_identity_from_pe(&Path) -> Result<PdbIdentity, PeError>` | Parse a PE32/PE32+ file's CodeView (`RSDS`) record into PDB name, GUID, age and signature. Returns `PeError::NoCodeView` (`no CodeView debug entry`) when there is no debug directory or no RSDS entry; truncated or malformed files return `PeError::Invalid`, unreadable files `PeError::Io`. |
| `PdbIdentity`, `Guid`, `ModuleRecord`, `PrefetchReport`, `PrefetchFailure`, `SymbolInfo`, `ResultCache` | Data types. `ModuleRecord` = image path, base, size, module prefix, `PdbIdentity`. |
| `module_prefix_from_path(&str) -> String` | File stem of an image path, used as the `module!` prefix. Both `\` and `/` separate components on every OS (so `\Device\HarddiskVolume3\Windows\System32\ntdll.dll` gives `ntdll` on Linux too). |
| `set_cache_root`, `cache_root`, `default_cache_root`, `cached_pdb_path`, `canonical_pdb_name` | Cache location and layout. `canonical_pdb_name` is the lower-cased file name used for cache paths and `results.json` keys. |
| `ensure_cached_pdb`, `download_to_file`, `build_msdl_url`, `build_msdl_url_from_sig`, `msdl_signature` | Download a PDB / compute its URL and signature. `ensure_cached_pdb(&PdbIdentity, &Path) -> Result<PathBuf, DownloadError>` and `download_to_file(&str, &Path) -> Result<u64, DownloadError>` return the typed error below (it implements `std::error::Error`, so `?` into `Box<dyn Error>` still works). |
| `DownloadError`, `DownloadErrorKind` | Why a download failed. `DownloadError` is `Http { status: u16 }`, `Network(String)` (connect, TLS, timeout or body read error), `Empty` (zero-length body) or `Io(String)` (local cache or temp-file error). `Display` is the text the CLI prints: `HTTP 404 Not Found`, the HTTP client's message, `empty download`, the OS error text. `DownloadError::kind() -> DownloadErrorKind` says whether asking again can help: `NotFound` (HTTP 404), `Refused` (401, 403, 410), `Transient` (`Network`, `Empty`, HTTP 408, 429 and 5xx) or `Other` (all other statuses and `Io`). |
| `prefetch_pdbs`, `prefetch_identities`, `prefetch_pdbs_with_timeout` | Download the distinct PDBs of many modules in parallel (at most `min(available_parallelism, 8)` worker threads) and return a `PrefetchReport` (`downloaded`, `already_cached`, `failed`, `failures: Vec<PrefetchFailure>`, `timed_out`). Each `PrefetchFailure` has the `pdb: PdbIdentity` and the typed `error: DownloadError` (its `Display` is `<pdb name> (<signature>): <error>`). The timeout variant stops waiting after the deadline and returns the outcomes completed so far with `timed_out = true`; the worker threads are not cancelled and keep downloading in the background. |
| `resolve_rva(&Path, rva, module_prefix) -> Result<Option<String>, _>` | Reverse lookup returning `module!name+0xdisp`. |
| `find_symbol_by_rva`, `format_symbol_at_rva` | Same as above in two steps (`SymbolAtRva` is in `types`). |
| `SymbolTable` (`symbols` module) | Every public, procedure and data symbol of one PDB, read once and answered with a binary search. `SymbolTable::load(&Path) -> pdb::Result<SymbolTable>` parses the PDB; `lookup(&self, rva: u32) -> Option<SymbolAtRva>` is O(log n) and applies exactly the selection rules of `find_symbol_by_rva` (both share one implementation); `len()`, `is_empty()` and `image_end()` (exclusive end of the mapped image, 1 GiB when the PDB has no section headers) describe the table. Use it instead of `find_symbol_by_rva` / `resolve_rva` when resolving many addresses of the same module, since those reopen and walk the PDB on every call. The table is immutable, so it can be shared between threads behind an `Arc`. |
| `pe_size_of_image(&Path) -> Result<u32, PeError>`, `pe_size_of_image_from_bytes(&[u8]) -> Result<u32, PeError>` | `SizeOfImage` (the mapped size, not the file length) of a PE32/PE32+ file, bounds-checked. Only the first 64 KiB of the file are read; truncated or malformed headers and a zero size return `PeError::Invalid`, unreadable files `PeError::Io`. |
| `SymbolAtRva`, `SymbolKindRank` | Result of a reverse lookup (`name`, `rva`, `displacement`, `kind`) and the record kind used for tie-breaking (`Public < Procedure < Data`). |
| `find_symbol_info`, `get_field_offset` | Symbol RVA/type and struct field offset from a PDB file. |
| `load_result_cache`, `save_result_cache`, `find_cached_symbol`, `find_cached_field_offset`, `upsert_cached_symbol` | The `results.json` cache. |
| `print_symbol`, `print_field`, `print_symbol_at_rva`, `parse_rva_arg`, `format_symbol`, `format_field`, `format_symbol_at_rva` | CLI output/argument helpers (`format_*` return the line instead of printing it). |
| `collect_pe_files(&[PathBuf], recursive) -> (Vec<PathBuf>, Vec<(PathBuf, io::Error)>)` | Expand files/directories into PE paths (files are kept as given; directories yield `*.dll`, `*.exe`, `*.sys`, case-insensitive, sorted by path). The second element lists unreadable directories. |

Typical use for resolving addresses of a module seen in an ETW trace:

```rust
use std::path::{Path, PathBuf};
use symbol_finder::{ensure_cached_pdb, module_prefix_from_path, pdb_identity_from_pe, resolve_rva};

let identity = pdb_identity_from_pe(Path::new(r"C:\Windows\System32\lsasrv.dll"))?;
let cache = PathBuf::from("cache");
let pdb = ensure_cached_pdb(&identity, &cache)?;
let name = resolve_rva(&pdb, 0x17cf90, Some(&module_prefix_from_path("lsasrv.dll")))?;
```

Resolving many addresses of one module (a tracer symbolizing stacks): load the PDB once and look addresses up in memory.

```rust
use std::path::Path;
use symbol_finder::{pe_size_of_image, SymbolTable};

let size = pe_size_of_image(Path::new(r"C:\Windows\System32\lsasrv.dll"))?; // module range = base..base + size
let table = SymbolTable::load(&pdb)?; // `pdb` from ensure_cached_pdb above
if let Some(hit) = table.lookup(0x17cf90) {
    println!("{}+0x{:x}", hit.name, hit.displacement);
}
```

## How lookups work

Symbols are read with the [`pdb`](https://crates.io/crates/pdb) crate. Name lookup scans the global symbol stream (public, procedure and data records) and then per-module symbols until a record with a type is found. A name matches if it is equal, equal after stripping a `module!` prefix, or if the undecorated base name of a C++ symbol equals the requested one.

The undecorated base name is the `UnDecorateSymbolName(UNDNAME_NAME_ONLY)` spelling on every OS, so the same `--symbol` string matches on Windows and Linux: `std::basic_ios<char,std::char_traits<char> >::basic_ios<char,std::char_traits<char> >` (no `struct`/`class`/`union` inside template arguments, `enum` kept, `__ptr64` after 64-bit pointers, `__int64`, a space before a closing `>` and after a trailing `const`). On Windows this text comes from `dbghelp.dll`; elsewhere an equivalent renderer (`src/undecorate.rs`) walks the parse tree of the pure-Rust `msvc-demangler` crate. The renderer's expectations were captured from dbghelp, and the unit tests run the same table on both.

Reverse lookup (`find_symbol_by_rva`, `resolve_rva`, the `--rva` CLI mode and `SymbolTable::lookup`) uses one selection implementation: it reads the public, procedure and data records and picks the nearest symbol at or below the RVA, preferring data over procedure over public records at the same address (aliases at one address resolve to the first record). A procedure's recorded length bounds it: an RVA at or past `start + length` is no longer a match for that procedure or for a public alias at its address, and the search falls back to the next symbol below. An RVA at or beyond the end of the image - the end of the last PDB section rounded up to a 4 KiB page, i.e. the PE `SizeOfImage`; 1 GiB if the PDB has no section headers - prints the `not found` form instead of a symbol with a huge displacement. Public and data records carry no length, so an RVA inside the image but past such a symbol still reports it with a displacement. `find_symbol_by_rva` re-reads the PDB each time; `SymbolTable` reads it once.

Type names are reconstructed from the PDB type stream (pointers, modifiers, primitives, classes, unions, enums); when a symbol has no type record, the undecorated C++ signature (`UNDNAME_COMPLETE` spelling) is used instead.

## Limitations

- Each lookup opens and parses the PDB from scratch; only `--symbol` and `--struct/--field` results are cached.
- `--pe` does not download or locate PE files; it needs the binaries on disk. Only the CodeView `RSDS` record is read (no `NB10`).
- Reconstructed type names are approximate: arrays print as `T[]` without dimensions, function types as `function`, anything else as `unknown_type`; `is_pointer` for undecorated-only symbols is a text heuristic.
- Struct lookup matches the first class/struct with an exact name that has a field list; it does not follow base classes.
- Only the Microsoft public symbol server is supported.
- Concurrent processes may download the same PDB at the same time (each writes its own `<pdb>.<pid>.<n>.tmp` and renames it into place, so both succeed and no partial file is ever visible), but the download itself is not shared.
- C++ undecoration on non-Windows hosts uses the `msvc-demangler` parser, which does not accept every decoration. Measured on 106,050 distinct decorated public names from 41 Windows PDBs (kernel32, ntdll, kernelbase, msvcp_win, lsasrv and 36 others), the name-only text equals dbghelp's for 97.9 % (all 300 sampled `msvcp_win.dll` export RVAs and the 5 sampled `--symbol` names are identical on both OSes). The rest, about 1.9 % of names, fall back to the leading identifier (the same fallback Windows uses when dbghelp fails): names with an `extern` address as template argument (`$1?name@@...`, e.g. `AsyncOperationBase<&GenericMakeAsyncName,...>`), some back-references inside lambda/function-type template arguments, and template conversion operators. 64-bit non-type template arguments print truncated (`<5,35184372088832>` as `<5,0>`) because the parser stores them in 32 bits, and a few names with a `A0x<hash>` anonymous-namespace scope differ.
- The complete (signature) text on non-Windows hosts equals dbghelp's for 95.4 % of the same names; thunk adjustors (`[thunk]:... adjustor{N}`) and the cases above fall back to `msvc-demangler`'s own, slightly different text (no `__ptr64`, `__cdecl (`). Type names that reach `--symbol` output through this path are best-effort.
- On Windows, dbghelp is called with a 1 KiB buffer, so name-only text of a decorated name longer than 1023 characters is cut off there (non-Windows is not truncated); such names occur only for deeply nested templates.


## Using with an AI coding agent

Copy `skills/symbol_finder/` into your agent's skills directory (for Claude Code, `.claude/skills/`), then ask it, for example: "Use symbol_finder to resolve RVA 0x17cf90 in lsasrv.dll", or "Build symbol_finder and find the offset of `_WMI_LOGGER_CONTEXT.GetCpuClock`".

## License

MIT. See LICENSE.

## Credits

Built on the [`pdb`](https://github.com/willglynn/pdb) crate by Will Glynn, [`reqwest`](https://github.com/seanmonstar/reqwest), [`clap`](https://github.com/clap-rs/clap) and [`msvc-demangler`](https://github.com/mstange/msvc-demangler-rust).
