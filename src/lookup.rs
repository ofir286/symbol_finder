use crate::type_utils::{is_pointer_type, reconstruct_type_name};
use crate::types::{SymbolAtRva, SymbolInfo, SymbolKindRank};
use pdb::FallibleIterator;
#[cfg(windows)]
use std::ffi::{CStr, CString};
use std::fs::File;
use std::path::Path;

#[cfg(windows)]
#[link(name = "Dbghelp")]
unsafe extern "system" {
    fn UnDecorateSymbolName(
        name: *const i8,
        outputString: *mut i8,
        maxStringLength: u32,
        flags: u32,
    ) -> u32;
}

#[cfg(windows)]
const UNDNAME_NAME_ONLY: u32 = 0x1000;

// dbghelp's UnDecorateSymbolName is single-threaded; serialize all calls (and buffer reads).
#[cfg(windows)]
static DBGHELP_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

pub fn split_module_prefix(s: &str) -> (&str, &str) {
    match s.rfind('!') {
        Some(idx) => (&s[..idx], &s[idx + 1..]),
        None => ("", s),
    }
}

#[cfg(windows)]
fn demangle_name_only(decorated: &str) -> Option<String> {
    if !decorated.starts_with('?') {
        return None;
    }
    let c_name = CString::new(decorated).ok()?;
    let mut buf = vec![0i8; 1024];
    let _guard = DBGHELP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let len = unsafe {
        UnDecorateSymbolName(
            c_name.as_ptr(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            UNDNAME_NAME_ONLY,
        )
    };
    if len == 0 {
        return demangle_name_only_heuristic(decorated);
    }
    let c_str = unsafe { CStr::from_ptr(buf.as_ptr()) };
    c_str
        .to_str()
        .ok()
        .map(|s| s.to_string())
        .filter(|s| !s.is_empty())
}

/// Non-Windows counterpart of `UnDecorateSymbolName(UNDNAME_NAME_ONLY)`: returns
/// `[scope::]name`, falling back to the leading identifier if the name cannot be parsed
/// (the same fallback the Windows path uses when dbghelp fails).
#[cfg(not(windows))]
fn demangle_name_only(decorated: &str) -> Option<String> {
    if !decorated.starts_with('?') {
        return None;
    }
    match crate::undecorate::name_only(decorated) {
        Some(name) => Some(name),
        None => demangle_name_only_heuristic(decorated),
    }
}

#[cfg(windows)]
fn demangle_full(decorated: &str) -> Option<String> {
    if !decorated.starts_with('?') {
        return None;
    }
    const UNDNAME_COMPLETE: u32 = 0x0000;
    let c_name = CString::new(decorated).ok()?;
    let mut buf = vec![0i8; 4096];
    let _guard = DBGHELP_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let len = unsafe {
        UnDecorateSymbolName(
            c_name.as_ptr(),
            buf.as_mut_ptr(),
            buf.len() as u32,
            UNDNAME_COMPLETE,
        )
    };
    if len == 0 {
        return None;
    }
    let c_str = unsafe { CStr::from_ptr(buf.as_ptr()) };
    c_str.to_str().ok().map(|s| s.to_string())
}

/// Non-Windows counterpart of `UnDecorateSymbolName(UNDNAME_COMPLETE)`: rendered by
/// `undecorate` with dbghelp's conventions; kinds it does not cover (thunks, dynamic
/// initializers) fall back to `msvc_demangler`'s own text, which is close but not identical.
/// This string is only used as a best-effort type name.
#[cfg(not(windows))]
fn demangle_full(decorated: &str) -> Option<String> {
    if !decorated.starts_with('?') {
        return None;
    }
    crate::undecorate::complete(decorated)
        .or_else(|| {
            let flags = msvc_demangler::DemangleFlags::COMPLETE
                | msvc_demangler::DemangleFlags::MS_TYPENAMES
                | msvc_demangler::DemangleFlags::WITH_PTR64;
            demangle_guarded(decorated, flags)
        })
        .filter(|s| !s.is_empty())
}

/// `msvc_demangler::demangle` that reports a parser panic as "not demangled" instead of
/// aborting the whole run on a pathological symbol.
#[cfg(not(windows))]
fn demangle_guarded(decorated: &str, flags: msvc_demangler::DemangleFlags) -> Option<String> {
    std::panic::catch_unwind(|| msvc_demangler::demangle(decorated, flags))
        .ok()
        .and_then(Result::ok)
}

fn demangle_name_only_heuristic(decorated: &str) -> Option<String> {
    if let Some(rest) = decorated.strip_prefix('?') {
        if let Some(end) = rest.find('@') {
            let ident = &rest[..end];
            if !ident.is_empty() {
                return Some(ident.to_string());
            }
        }
    }
    None
}

pub fn friendly_symbol_base_name(raw: &str) -> String {
    demangle_name_only(raw).unwrap_or_else(|| raw.to_string())
}

fn debug_matched(kind: &str, matched_name: &str) {
    if std::env::var("SYMBOL_FINDER_DEBUG").ok().as_deref() == Some("1") {
        eprintln!("debug: matched {} -> {}", kind, matched_name);
    }
}

fn symbol_names_match(wanted: &str, candidate: &str) -> bool {
    if wanted == candidate {
        return true;
    }
    let (_wanted_mod, wanted_base) = split_module_prefix(wanted);
    let (_cand_mod, cand_base) = split_module_prefix(candidate);

    if wanted_base == candidate || wanted == cand_base {
        return true;
    }
    if wanted_base == cand_base {
        return true;
    }
    if let Some(demangled) = demangle_name_only(cand_base) {
        return demangled == wanted_base;
    }

    false
}

/// Strips x86 C decoration from a public name: `_name` (cdecl), `_name@N` (stdcall) and
/// `@name@N` (fastcall). C++ (`?`) and undecorated names yield `None`.
fn x86_undecorate(name: &str) -> Option<&str> {
    if name.starts_with('?') {
        return None;
    }
    let (stem, has_arg_bytes) = match name.rfind('@') {
        Some(i)
            if i > 0
                && !name[i + 1..].is_empty()
                && name[i + 1..].bytes().all(|b| b.is_ascii_digit()) =>
        {
            (&name[..i], true)
        }
        _ => (name, false),
    };
    let bare = if has_arg_bytes {
        stem.strip_prefix('@').or_else(|| stem.strip_prefix('_'))
    } else {
        stem.strip_prefix('_')
    }?;
    (!bare.is_empty()).then_some(bare)
}

/// Fallback matcher for 32-bit PDBs: an undecorated query matches an x86 C decorated name.
fn x86_decorated_match(wanted: &str, candidate: &str) -> bool {
    let (_, wanted_base) = split_module_prefix(wanted);
    let (_, cand_base) = split_module_prefix(candidate);
    x86_undecorate(cand_base) == Some(wanted_base)
}

/// Exact matching first; on a 32-bit PDB where that finds nothing, retry accepting x86 C
/// decorations (`_name`, `_name@N`, `@name@N`) of the undecorated query.
pub fn find_symbol_info(pdb_path: &Path, symbol_name: &str) -> pdb::Result<SymbolInfo> {
    let exact = find_symbol_info_with(pdb_path, symbol_name, symbol_names_match)?;
    if exact.offset.is_some() || !pdb_is_x86(pdb_path)? {
        return Ok(exact);
    }
    find_symbol_info_with(pdb_path, symbol_name, x86_decorated_match)
}

fn pdb_is_x86(pdb_path: &Path) -> pdb::Result<bool> {
    let mut pdb = pdb::PDB::open(File::open(pdb_path)?)?;
    Ok(pdb.debug_information()?.machine_type()? == pdb::MachineType::X86)
}

fn find_symbol_info_with(
    pdb_path: &Path,
    symbol_name: &str,
    matches: fn(&str, &str) -> bool,
) -> pdb::Result<SymbolInfo> {
    let file = File::open(pdb_path)?;
    let mut pdb = pdb::PDB::open(file)?;

    let address_map = pdb.address_map()?;

    let mut result = SymbolInfo {
        symbol_name: symbol_name.to_string(),
        offset: None,
        struct_field: Some(false),
        type_name: None,
        is_pointer: None,
    };

    let mut found = false;
    let mut found_type_index = pdb::TypeIndex(0);
    let mut found_raw_name = String::new();

    {
        let symbol_table = pdb.global_symbols()?;
        let mut symbols = symbol_table.iter();
        while let Some(symbol) = symbols.next()? {
            match symbol.parse() {
                Ok(pdb::SymbolData::Public(data)) => {
                    let name = data.name.to_string();
                    if matches(symbol_name, &name) {
                        if let Some(rva) = data.offset.to_rva(&address_map) {
                            debug_matched("global-public", &name);
                            if found_type_index == pdb::TypeIndex(0) {
                                result.offset = Some(rva.0);
                                found_raw_name = name.into_owned();
                                found = true;
                            }
                        }
                    }
                }
                Ok(pdb::SymbolData::Procedure(proc_sym)) => {
                    let name = proc_sym.name.to_string();
                    if matches(symbol_name, &name) {
                        if let Some(rva) = proc_sym.offset.to_rva(&address_map) {
                            debug_matched("global-proc", &name);
                            result.offset = Some(rva.0);
                            found_type_index = proc_sym.type_index;
                            found_raw_name = name.into_owned();
                            found = true;
                            break;
                        }
                    }
                }
                Ok(pdb::SymbolData::Data(data_sym)) => {
                    let name = data_sym.name.to_string();
                    if matches(symbol_name, &name) {
                        if let Some(rva) = data_sym.offset.to_rva(&address_map) {
                            debug_matched("global-data", &name);
                            result.offset = Some(rva.0);
                            found_type_index = data_sym.type_index;
                            found_raw_name = name.into_owned();
                            found = true;
                            break;
                        }
                    }
                }
                _ => {}
            }
        }
    }

    if found_type_index == pdb::TypeIndex(0) {
        if let Ok(dbi) = pdb.debug_information() {
            let mut modules = dbi.modules()?;
            while let Some(module) = modules.next()? {
                if let Some(info) = pdb.module_info(&module)? {
                    let mut syms = info.symbols()?;
                    while let Some(sym) = syms.next()? {
                        match sym.parse() {
                            Ok(pdb::SymbolData::Public(pub_sym)) => {
                                let name = pub_sym.name.to_string();
                                if matches(symbol_name, &name) {
                                    if let Some(rva) = pub_sym.offset.to_rva(&address_map) {
                                        debug_matched("module-public", &name);
                                        if found_type_index == pdb::TypeIndex(0) {
                                            result.offset = Some(rva.0);
                                            found_raw_name = name.into_owned();
                                            found = true;
                                        }
                                    }
                                }
                            }
                            Ok(pdb::SymbolData::Procedure(proc_sym)) => {
                                let name = proc_sym.name.to_string();
                                if matches(symbol_name, &name) {
                                    if let Some(rva) = proc_sym.offset.to_rva(&address_map) {
                                        debug_matched("module-proc", &name);
                                        result.offset = Some(rva.0);
                                        found_type_index = proc_sym.type_index;
                                        found_raw_name = name.into_owned();
                                        found = true;
                                        break;
                                    }
                                }
                            }
                            Ok(pdb::SymbolData::Data(data_sym)) => {
                                let name = data_sym.name.to_string();
                                if matches(symbol_name, &name) {
                                    if let Some(rva) = data_sym.offset.to_rva(&address_map) {
                                        debug_matched("module-data", &name);
                                        result.offset = Some(rva.0);
                                        found_type_index = data_sym.type_index;
                                        found_raw_name = name.into_owned();
                                        found = true;
                                        break;
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                if found_type_index != pdb::TypeIndex(0) {
                    break;
                }
            }
        }
    }

    if found && found_type_index != pdb::TypeIndex(0) {
        if let Ok(type_info) = pdb.type_information() {
            let mut type_finder = type_info.finder();
            let mut type_iter = type_info.iter();
            while type_iter.next()?.is_some() {
                type_finder.update(&type_iter);
            }
            if let Ok(name) = reconstruct_type_name(&type_finder, found_type_index, 0) {
                result.type_name = Some(name);
                result.is_pointer = is_pointer_type(&type_finder, found_type_index).ok();
            }
        }
    } else if found && !found_raw_name.is_empty() {
        if let Some(full) = demangle_full(&found_raw_name) {
            if full != found_raw_name {
                result.type_name = Some(full.clone());
                result.is_pointer = Some(full.contains('*') || full.contains("ptr"));
            }
        }
    }

    Ok(result)
}

/// Page granularity the loader maps images with; the tail of the last page after the last
/// section's virtual size is still inside the mapped image.
const IMAGE_PAGE_SIZE: u64 = 0x1000;

/// Upper bound for an image RVA when the PDB carries no section headers (stripped or
/// minimal PDBs). 1 GiB is far above any real PE image, yet far below the 4 GiB RVA space,
/// so the "nearest symbol below" fallback cannot fabricate +0xfffxxxxx displacements.
const FALLBACK_MAX_IMAGE_RVA: u64 = 0x4000_0000;

/// One symbol that could name an RVA. `len` is the symbol's extent when the PDB records it
/// (procedures); publics and data carry no length.
#[derive(Debug, Clone)]
struct RvaCandidate {
    name: String,
    rva: u32,
    kind: SymbolKindRank,
    len: Option<u32>,
}

/// End of the mapped image (exclusive), from `(virtual_address, size)` of every section:
/// the highest section end rounded up to the page size.
fn image_end_from_sections(sections: impl IntoIterator<Item = (u32, u32)>) -> Option<u64> {
    sections
        .into_iter()
        .map(|(va, size)| u64::from(va) + u64::from(size))
        .max()
        .map(|end| end.div_ceil(IMAGE_PAGE_SIZE) * IMAGE_PAGE_SIZE)
}

/// Picks the symbol that covers `target_rva`: the candidate with the highest start address
/// at or below the target, ties broken by `SymbolKindRank`. A candidate whose extent is known
/// (a procedure of length `len`, and every other candidate starting at the same address)
/// stops matching at `start + len`; the search then falls back to the next symbol below.
/// A target at or beyond `image_end` matches nothing.
fn select_symbol_at_rva(
    candidates: Vec<RvaCandidate>,
    target_rva: u32,
    image_end: u64,
) -> Option<SymbolAtRva> {
    if u64::from(target_rva) >= image_end {
        return None;
    }

    let mut extent_end: std::collections::HashMap<u32, u64> = std::collections::HashMap::new();
    for c in &candidates {
        if let Some(len) = c.len.filter(|&l| l > 0) {
            let end = u64::from(c.rva) + u64::from(len);
            let slot = extent_end.entry(c.rva).or_insert(end);
            *slot = (*slot).max(end);
        }
    }

    candidates
        .into_iter()
        .filter(|c| c.rva <= target_rva)
        .filter(|c| {
            extent_end
                .get(&c.rva)
                .is_none_or(|&end| u64::from(target_rva) < end)
        })
        // `Iterator::max_by_key` would keep the *last* of equal candidates; aliases folded to
        // one address must keep resolving to the first record in stream order.
        .reduce(|best, c| {
            if (c.rva, c.kind) > (best.rva, best.kind) {
                c
            } else {
                best
            }
        })
        .map(|c| SymbolAtRva {
            displacement: target_rva - c.rva,
            name: c.name,
            rva: c.rva,
            kind: c.kind,
        })
}

/// Appends `symbol` to `out` if it is a public, procedure or data symbol that starts at or
/// below `target_rva`.
fn collect_rva_candidate(
    symbol: &pdb::Symbol<'_>,
    address_map: &pdb::AddressMap<'_>,
    target_rva: u32,
    out: &mut Vec<RvaCandidate>,
) {
    let (name, offset, kind, len) = match symbol.parse() {
        Ok(pdb::SymbolData::Public(d)) => (d.name, d.offset, SymbolKindRank::Public, None),
        Ok(pdb::SymbolData::Procedure(d)) => {
            (d.name, d.offset, SymbolKindRank::Procedure, Some(d.len))
        }
        Ok(pdb::SymbolData::Data(d)) => (d.name, d.offset, SymbolKindRank::Data, None),
        _ => return,
    };
    if let Some(rva) = offset.to_rva(address_map) {
        if rva.0 <= target_rva {
            out.push(RvaCandidate {
                name: name.to_string().into_owned(),
                rva: rva.0,
                kind,
                len,
            });
        }
    }
}

pub fn find_symbol_by_rva(pdb_path: &Path, target_rva: u32) -> pdb::Result<Option<SymbolAtRva>> {
    let file = File::open(pdb_path)?;
    let mut pdb = pdb::PDB::open(file)?;
    let address_map = pdb.address_map()?;

    let image_end = pdb
        .sections()
        .ok()
        .flatten()
        .and_then(|sections| {
            image_end_from_sections(
                sections
                    .iter()
                    .map(|s| (s.virtual_address, s.virtual_size.max(s.size_of_raw_data))),
            )
        })
        .unwrap_or(FALLBACK_MAX_IMAGE_RVA);
    if u64::from(target_rva) >= image_end {
        return Ok(None);
    }

    let mut candidates: Vec<RvaCandidate> = Vec::new();

    {
        let symbol_table = pdb.global_symbols()?;
        let mut symbols = symbol_table.iter();
        while let Some(symbol) = symbols.next()? {
            collect_rva_candidate(&symbol, &address_map, target_rva, &mut candidates);
        }
    }

    if let Ok(dbi) = pdb.debug_information() {
        let mut modules = dbi.modules()?;
        while let Some(module) = modules.next()? {
            if let Some(info) = pdb.module_info(&module)? {
                let mut syms = info.symbols()?;
                while let Some(sym) = syms.next()? {
                    collect_rva_candidate(&sym, &address_map, target_rva, &mut candidates);
                }
            }
        }
    }

    Ok(select_symbol_at_rva(candidates, target_rva, image_end))
}

pub fn format_symbol_at_rva(hit: &SymbolAtRva, module_prefix: Option<&str>) -> String {
    let (mod_part, base_name) = split_module_prefix(&hit.name);
    let friendly_base = friendly_symbol_base_name(base_name);

    let display_name = if let Some(prefix) = module_prefix {
        format!("{}!{}", prefix, friendly_base)
    } else if !mod_part.is_empty() {
        format!("{}!{}", mod_part, friendly_base)
    } else {
        friendly_base
    };

    if hit.displacement == 0 {
        display_name
    } else {
        format!("{}+0x{:x}", display_name, hit.displacement)
    }
}

pub fn resolve_rva(
    pdb_path: &Path,
    rva: u32,
    module_prefix: Option<&str>,
) -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>> {
    let hit = find_symbol_by_rva(pdb_path, rva)?;
    Ok(hit.map(|symbol| format_symbol_at_rva(&symbol, module_prefix)))
}

pub fn parse_rva_arg(value: &str) -> Result<u32, String> {
    let trimmed = value.trim();
    let trimmed = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    u32::from_str_radix(trimmed, 16).map_err(|e| format!("invalid RVA '{value}': {e}"))
}

pub fn get_field_offset(
    pdb_path: &Path,
    struct_name: &str,
    field_name: &str,
) -> pdb::Result<Option<u64>> {
    let file = File::open(pdb_path)?;
    let mut pdb = pdb::PDB::open(file)?;

    let type_information = pdb.type_information()?;
    let mut finder = type_information.finder();
    let mut types = type_information.iter();
    while let Some(ty) = types.next()? {
        finder.update(&types);
        if let Ok(pdb::TypeData::Class(class)) = ty.parse() {
            if class.name.to_string() == struct_name {
                if let Some(fields_idx) = class.fields {
                    let mut next_idx = Some(fields_idx);
                    while let Some(idx) = next_idx {
                        let field_list_type = finder.find(idx)?;
                        match field_list_type.parse()? {
                            pdb::TypeData::FieldList(field_list) => {
                                for field in field_list.fields {
                                    if let pdb::TypeData::Member(member) = field {
                                        if member.name.to_string() == field_name {
                                            return Ok(Some(member.offset));
                                        }
                                    }
                                }
                                next_idx = field_list.continuation;
                            }
                            _ => {
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    Ok(None)
}

pub fn format_symbol(info: &SymbolInfo) -> String {
    let (_mod_part, base_name) = split_module_prefix(&info.symbol_name);
    let friendly = friendly_symbol_base_name(base_name);
    match info.offset {
        Some(v) => {
            if let Some(t) = &info.type_name {
                format!("{}: 0x{:x} ({})", friendly, v, t)
            } else {
                format!("{}: 0x{:x}", friendly, v)
            }
        }
        None => format!("{}: not found", friendly),
    }
}

pub fn print_symbol(info: &SymbolInfo) {
    println!("{}", format_symbol(info));
}

pub fn format_field(struct_name: &str, field_name: &str, off: Option<u64>) -> String {
    match off {
        Some(v) => format!("{}.{}: 0x{:x}", struct_name, field_name, v),
        None => format!("{}.{}: not found", struct_name, field_name),
    }
}

pub fn print_field(struct_name: &str, field_name: &str, off: Option<u64>) {
    println!("{}", format_field(struct_name, field_name, off));
}

pub fn print_symbol_at_rva(hit: &SymbolAtRva, module_prefix: Option<&str>) {
    println!("{}", format_symbol_at_rva(hit, module_prefix));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn name_only_undecoration_keeps_scope_and_name() {
        assert_eq!(friendly_symbol_base_name("?Foo@Bar@@YAXH@Z"), "Bar::Foo");
        assert_eq!(friendly_symbol_base_name("?gData@@3HA"), "gData");
    }

    #[test]
    fn undecorated_names_pass_through() {
        assert_eq!(friendly_symbol_base_name("NtCreateFile"), "NtCreateFile");
        assert_eq!(demangle_full("NtCreateFile"), None);
    }

    #[test]
    fn full_undecoration_contains_signature() {
        let full = demangle_full("?Foo@Bar@@YAXH@Z").expect("demangles");
        assert!(full.contains("Bar::Foo(int)"), "{full}");
    }

    #[test]
    fn decorated_candidates_match_by_scoped_name() {
        assert!(symbol_names_match("Bar::Foo", "?Foo@Bar@@YAXH@Z"));
        assert!(symbol_names_match("Bar::Foo", "mod!?Foo@Bar@@YAXH@Z"));
        assert!(!symbol_names_match("Bar::Baz", "?Foo@Bar@@YAXH@Z"));
    }

    #[test]
    fn x86_decorations_match_undecorated_queries() {
        assert!(x86_decorated_match("EtwEventWrite", "_EtwEventWrite@20"));
        assert!(x86_decorated_match(
            "mod!EtwEventWrite",
            "_EtwEventWrite@20"
        ));
        assert!(x86_decorated_match("Foo", "@Foo@8"));
        assert!(x86_decorated_match("cdecl_func", "_cdecl_func"));
        assert!(!x86_decorated_match("EtwEventWrite", "_EtwEventWriteEx@20"));
        assert!(!x86_decorated_match("Foo", "Foo"));
        assert!(!x86_decorated_match("Foo", "?Foo@@YAXXZ"));
        assert!(!x86_decorated_match("Foo", "@Foo"));
        assert_eq!(x86_undecorate("_f@4"), Some("f"));
        assert_eq!(x86_undecorate("_@4"), None);
    }

    /// Decorated names with the text `UnDecorateSymbolName` prints for them (name-only, then
    /// the complete form where this crate covers it). The expectations were captured from
    /// dbghelp on Windows; the same table runs on every OS, so the Windows run proves the
    /// expectations and the non-Windows run proves the renderer reproduces them.
    #[rustfmt::skip]
    const DBGHELP_NAMES: &[(&str, &str, Option<&str>)] = &[
        (
            "??0?$codecvt@DDU_Mbstatet@@@std@@QEAA@_K@Z",
            "std::codecvt<char,char,_Mbstatet>::codecvt<char,char,_Mbstatet>",
            Some("public: __cdecl std::codecvt<char,char,struct _Mbstatet>::codecvt<char,char,struct _Mbstatet>(unsigned __int64) __ptr64"),
        ),
        (
            "??0?$_Yarn@_W@std@@QEAA@PEB_W@Z",
            "std::_Yarn<wchar_t>::_Yarn<wchar_t>",
            Some("public: __cdecl std::_Yarn<wchar_t>::_Yarn<wchar_t>(wchar_t const * __ptr64) __ptr64"),
        ),
        (
            "??$_Construct@$00PEBD@?$basic_string@DU?$char_traits@D@std@@V?$allocator@D@2@@std@@AEAAXQEBD_K@Z",
            "std::basic_string<char,std::char_traits<char>,std::allocator<char> >::_Construct<1,char const * __ptr64>",
            Some("private: void __cdecl std::basic_string<char,struct std::char_traits<char>,class std::allocator<char> >::_Construct<1,char const * __ptr64>(char const * __ptr64 const,unsigned __int64) __ptr64"),
        ),
        (
            "??$_Common_extract_with_num_get@_J@?$basic_istream@DU?$char_traits@D@std@@@std@@AEAAAEAV01@AEA_J@Z",
            "std::basic_istream<char,std::char_traits<char> >::_Common_extract_with_num_get<__int64>",
            Some("private: class std::basic_istream<char,struct std::char_traits<char> > & __ptr64 __cdecl std::basic_istream<char,struct std::char_traits<char> >::_Common_extract_with_num_get<__int64>(__int64 & __ptr64) __ptr64"),
        ),
        (
            "?get_new_handler@std@@YAP6AXXZXZ",
            "std::get_new_handler",
            Some("void (__cdecl*__cdecl std::get_new_handler(void))(void)"),
        ),
        (
            "??_7?$basic_ios@DU?$char_traits@D@std@@@std@@6B@",
            "std::basic_ios<char,std::char_traits<char> >::`vftable'",
            Some("const std::basic_ios<char,struct std::char_traits<char> >::`vftable'"),
        ),
        (
            "?_Psave@?$_Facetptr@V?$codecvt@DDU_Mbstatet@@@std@@@std@@2PEBVfacet@locale@2@EB",
            "std::_Facetptr<std::codecvt<char,char,_Mbstatet> >::_Psave",
            Some("public: static class std::locale::facet const * __ptr64 const __ptr64 std::_Facetptr<class std::codecvt<char,char,struct _Mbstatet> >::_Psave"),
        ),
        (
            "??1?$unique_ptr@$$BY0A@GU?$default_delete@$$BY0A@G@utl@@@utl@@QEAA@XZ",
            "utl::unique_ptr<unsigned short [0],utl::default_delete<unsigned short [0]> >::~unique_ptr<unsigned short [0],utl::default_delete<unsigned short [0]> >",
            Some("public: __cdecl utl::unique_ptr<unsigned short [0],struct utl::default_delete<unsigned short [0]> >::~unique_ptr<unsigned short [0],struct utl::default_delete<unsigned short [0]> >(void) __ptr64"),
        ),
        (
            "??1?$function2@_NW4SettingSource@Uev@@AEAJ@boost@@QEAA@XZ",
            "boost::function2<bool,enum Uev::SettingSource,long & __ptr64>::~function2<bool,enum Uev::SettingSource,long & __ptr64>",
            Some("public: __cdecl boost::function2<bool,enum Uev::SettingSource,long & __ptr64>::~function2<bool,enum Uev::SettingSource,long & __ptr64>(void) __ptr64"),
        ),
        (
            "??0?$span@$$CBE$0?0@utl@@QEAA@PEBE_K@Z",
            "utl::span<unsigned char const ,-1>::span<unsigned char const ,-1>",
            Some("public: __cdecl utl::span<unsigned char const ,-1>::span<unsigned char const ,-1>(unsigned char const * __ptr64,unsigned __int64) __ptr64"),
        ),
        (
            "??1?$shared_ptr@$$CBD@std@@QEAA@XZ",
            "std::shared_ptr<char const >::~shared_ptr<char const >",
            Some("public: __cdecl std::shared_ptr<char const >::~shared_ptr<char const >(void) __ptr64"),
        ),
        (
            "??1?$map@PEBGPEBUISupportedOn@@U?$less@PEBG@std@@V?$allocator@U?$pair@QEBGPEBUISupportedOn@@@std@@@3@@std@@QEAA@XZ",
            "std::map<unsigned short const * __ptr64,ISupportedOn const * __ptr64,std::less<unsigned short const * __ptr64>,std::allocator<std::pair<unsigned short const * __ptr64 const,ISupportedOn const * __ptr64> > >::~map<unsigned short const * __ptr64,ISupportedOn const * __ptr64,std::less<unsigned short const * __ptr64>,std::allocator<std::pair<unsigned short const * __ptr64 const,ISupportedOn const * __ptr64> > >",
            Some("public: __cdecl std::map<unsigned short const * __ptr64,struct ISupportedOn const * __ptr64,struct std::less<unsigned short const * __ptr64>,class std::allocator<struct std::pair<unsigned short const * __ptr64 const,struct ISupportedOn const * __ptr64> > >::~map<unsigned short const * __ptr64,struct ISupportedOn const * __ptr64,struct std::less<unsigned short const * __ptr64>,class std::allocator<struct std::pair<unsigned short const * __ptr64 const,struct ISupportedOn const * __ptr64> > >(void) __ptr64"),
        ),
        (
            "??1?$unique_ptr@GP6AXPEAX@Z@std@@QEAA@XZ",
            "std::unique_ptr<unsigned short,void (__cdecl*)(void * __ptr64)>::~unique_ptr<unsigned short,void (__cdecl*)(void * __ptr64)>",
            Some("public: __cdecl std::unique_ptr<unsigned short,void (__cdecl*)(void * __ptr64)>::~unique_ptr<unsigned short,void (__cdecl*)(void * __ptr64)>(void) __ptr64"),
        ),
        (
            "??$Status@AEAIAEAY0M@D@FeatureTuningClientTelemetryCore@details@fc@@SAXAEAIAEAY0M@D@Z",
            "fc::details::FeatureTuningClientTelemetryCore::Status<unsigned int & __ptr64,char (& __ptr64)[12]>",
            Some("public: static void __cdecl fc::details::FeatureTuningClientTelemetryCore::Status<unsigned int & __ptr64,char (& __ptr64)[12]>(unsigned int & __ptr64,char (& __ptr64)[12])"),
        ),
        (
            "??4Value@Json@@QEAAAEAV01@$$QEAV01@@Z",
            "Json::Value::operator=",
            Some("public: class Json::Value & __ptr64 __cdecl Json::Value::operator=(class Json::Value && __ptr64) __ptr64"),
        ),
        (
            "??_R0?AU_GUID@@@8",
            "_GUID `RTTI Type Descriptor'",
            Some("struct _GUID `RTTI Type Descriptor'"),
        ),
        (
            "??_9ConfigUtil@Uev@@$BFA@AA",
            "Uev::ConfigUtil::`vcall'{80}'",
            Some("[thunk]: __cdecl Uev::ConfigUtil::`vcall'{80,{flat}}' }'"),
        ),
        ("?g_hLsa@@3PEAXEA", "g_hLsa", Some("void * __ptr64 __ptr64 g_hLsa")),
        (
            "?archArm@Const@uus@@2PEB_WEB",
            "uus::Const::archArm",
            Some("public: static wchar_t const * __ptr64 const __ptr64 uus::Const::archArm"),
        ),
        ("??_C@_02JDPG@rb@", "`string'", Some("`string'")),
        (
            "??_C@_00CNPNBAHC@@NNGAKEGL@",
            " ?? ::NNGAKEGL::`string'",
            Some(" ?? ?? ::NNGAKEGL::`string'"),
        ),
        (
            "?dazSupported@?1??_control87@@9@9",
            "`_control87'::`2'::dazSupported",
            Some("`_control87'::`2'::dazSupported"),
        ),
        ("??3@YAXPEAX@Z", "operator delete", Some("void __cdecl operator delete(void * __ptr64)")),
        (
            "??1?$pair@$$CBKV?$shared_ptr@VIppJobJobCache@PrintCore@@@std@@@std@@QEAA@XZ",
            "std::pair<unsigned long const ,std::shared_ptr<PrintCore::IppJobJobCache> >::~pair<unsigned long const ,std::shared_ptr<PrintCore::IppJobJobCache> >",
            Some("public: __cdecl std::pair<unsigned long const ,class std::shared_ptr<class PrintCore::IppJobJobCache> >::~pair<unsigned long const ,class std::shared_ptr<class PrintCore::IppJobJobCache> >(void) __ptr64"),
        ),
        (
            "??_E?$basic_iostream@DU?$char_traits@D@std@@@std@@$4PPPPPPPM@A@EAAPEAXI@Z",
            "std::basic_iostream<char,std::char_traits<char> >::`vector deleting destructor'",
            None,
        ),
        (
            "?$TSS0@?1???$get_static_exception_object@Ubad_alloc_@exception_detail@boost@@@exception_detail@boost@@YA?AVexception_ptr@2@XZ@4HA",
            "`boost::exception_detail::get_static_exception_object<boost::exception_detail::bad_alloc_>'::`2'::$TSS0",
            None,
        ),
        // 32-bit names carry no `__ptr64`.
        ("?f@@YAXPAH@Z", "f", Some("void __cdecl f(int *)")),
        ("?g@@3PAHA", "g", Some("int * g")),
        ("?x@N@@3QBDB", "N::x", Some("char const * const N::x")),
        ("??0C@@QAE@XZ", "C::C", Some("public: __thiscall C::C(void)")),
        ("?h@@YAXAAY0M@D@Z", "h", Some("void __cdecl h(char (&)[12])")),
        (
            "??_C@_07IPICGNAN@ZwClose@GHGBBCHJ@",
            " ?? ::GHGBBCHJ::`string'",
            Some(" ?? ?? ::GHGBBCHJ::`string'"),
        ),
    ];

    #[test]
    fn name_only_undecoration_matches_dbghelp() {
        for (decorated, expected, _) in DBGHELP_NAMES {
            assert_eq!(
                demangle_name_only(decorated).as_deref(),
                Some(*expected),
                "{decorated}"
            );
        }
    }

    #[test]
    fn complete_undecoration_matches_dbghelp() {
        for (decorated, _, expected) in DBGHELP_NAMES {
            if let Some(expected) = expected {
                assert_eq!(
                    demangle_full(decorated).as_deref(),
                    Some(*expected),
                    "{decorated}"
                );
            }
        }
    }

    #[test]
    fn symbol_queries_use_dbghelp_template_spelling() {
        // No `struct`/`class` keyword inside template arguments, `enum` kept.
        assert!(symbol_names_match(
            "std::codecvt<char,char,_Mbstatet>::codecvt<char,char,_Mbstatet>",
            "??0?$codecvt@DDU_Mbstatet@@@std@@QEAA@_K@Z",
        ));
        assert!(symbol_names_match(
            "std::basic_ios<char,std::char_traits<char> >::`vftable'",
            "??_7?$basic_ios@DU?$char_traits@D@std@@@std@@6B@",
        ));
        assert!(symbol_names_match(
            "boost::function2<bool,enum Uev::SettingSource,long & __ptr64>::~function2<bool,enum Uev::SettingSource,long & __ptr64>",
            "mod!??1?$function2@_NW4SettingSource@Uev@@AEAJ@boost@@QEAA@XZ",
        ));
        assert!(!symbol_names_match(
            "std::codecvt<char,struct char,_Mbstatet>::codecvt<char,char,_Mbstatet>",
            "??0?$codecvt@DDU_Mbstatet@@@std@@QEAA@_K@Z",
        ));
    }

    fn candidate(name: &str, rva: u32, kind: SymbolKindRank, len: Option<u32>) -> RvaCandidate {
        RvaCandidate {
            name: name.to_string(),
            rva,
            kind,
            len,
        }
    }

    fn pick(candidates: Vec<RvaCandidate>, target: u32, image_end: u64) -> Option<(String, u32)> {
        select_symbol_at_rva(candidates, target, image_end).map(|h| (h.name, h.displacement))
    }

    #[test]
    fn rva_picks_nearest_symbol_below_with_kind_tiebreak() {
        let symbols = vec![
            candidate("pub_low", 0x100, SymbolKindRank::Public, None),
            candidate("pub_high", 0x200, SymbolKindRank::Public, None),
            candidate("proc_high", 0x200, SymbolKindRank::Procedure, Some(0x80)),
        ];
        assert_eq!(
            pick(symbols.clone(), 0x210, 0x1000),
            Some(("proc_high".into(), 0x10))
        );
        assert_eq!(
            pick(symbols.clone(), 0x1ff, 0x1000),
            Some(("pub_low".into(), 0xff))
        );
        assert_eq!(pick(symbols, 0x50, 0x1000), None);
    }

    #[test]
    fn aliases_at_one_address_resolve_to_the_first_record() {
        let symbols = vec![
            candidate("first_alias", 0x300, SymbolKindRank::Public, None),
            candidate("second_alias", 0x300, SymbolKindRank::Public, None),
            candidate("third_alias", 0x300, SymbolKindRank::Public, None),
        ];
        assert_eq!(
            pick(symbols, 0x304, 0x1000),
            Some(("first_alias".into(), 4))
        );
    }

    #[test]
    fn rva_beyond_a_procedure_falls_back_to_the_containing_symbol() {
        let symbols = vec![
            candidate("section_start", 0x1000, SymbolKindRank::Public, None),
            candidate("tiny_public", 0x1100, SymbolKindRank::Public, None),
            candidate("tiny", 0x1100, SymbolKindRank::Procedure, Some(0x10)),
        ];
        // Inside the procedure: the procedure.
        assert_eq!(
            pick(symbols.clone(), 0x110f, 0x4000),
            Some(("tiny".into(), 0xf))
        );
        // Past its end the procedure and the public alias at the same address stop matching.
        assert_eq!(
            pick(symbols.clone(), 0x1110, 0x4000),
            Some(("section_start".into(), 0x110))
        );
        assert_eq!(pick(symbols[1..].to_vec(), 0x1110, 0x4000), None);
    }

    #[test]
    fn rva_past_the_end_of_the_image_is_not_found() {
        let symbols = vec![candidate("thunk", 0x40, SymbolKindRank::Public, None)];
        assert_eq!(pick(symbols.clone(), 0xFFFF_FFF0, 0x5000), None);
        assert_eq!(pick(symbols.clone(), 0x7FFF_FFFF, 0x5000), None);
        assert_eq!(pick(symbols.clone(), 0x5000, 0x5000), None);
        assert_eq!(
            pick(symbols, 0x4fff, 0x5000),
            Some(("thunk".into(), 0x4fbf))
        );
    }

    #[test]
    fn image_end_is_the_last_section_end_rounded_to_a_page() {
        assert_eq!(image_end_from_sections([]), None);
        assert_eq!(
            image_end_from_sections([(0x1000, 0x234), (0x3000, 0x1a00), (0x2000, 0x10)]),
            Some(0x5000)
        );
        assert_eq!(image_end_from_sections([(0x1000, 0x1000)]), Some(0x2000));
    }
}
