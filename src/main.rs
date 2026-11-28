use clap::error::ErrorKind;
use clap::{ArgGroup, CommandFactory, Parser, ValueEnum};
use std::path::{Path, PathBuf};
use symbol_finder::{
    build_msdl_url, build_msdl_url_from_sig, cache_root, cached_pdb_path, collect_pe_files,
    download_to_file, ensure_cached_pdb, find_cached_field_offset, find_cached_symbol,
    find_symbol_by_rva, find_symbol_info, format_field, format_symbol, format_symbol_at_rva,
    get_field_offset, load_result_cache, module_prefix_from_path, parse_rva_arg,
    pdb_identity_from_pe, print_field, print_symbol, print_symbol_at_rva, save_result_cache,
    set_cache_root, upsert_cached_symbol, Guid, PdbIdentity, SymbolInfo,
};

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
enum OutputFormat {
    Text,
    Csv,
}

#[derive(Parser, Debug)]
#[command(
    name = "symbol_finder",
    version,
    about = "PDB utilities: download PDBs, find symbol RVAs, and field offsets",
    group(ArgGroup::new("query").args(["symbol", "struct", "rva"])),
    group(ArgGroup::new("source").args(["file", "sig", "guid", "pe"]))
)]
struct Args {
    /// PDB file to read (default: ./ntkrnlmp.pdb when no other source is given)
    #[arg(short, long, value_name = "PDB", conflicts_with_all = ["sig", "guid", "age", "pdbname", "pe"])]
    file: Option<String>,

    #[arg(short, long, value_name = "SYMBOL")]
    symbol: Option<String>,

    #[arg(long, value_name = "GUID", requires_all = ["age", "pdbname"], conflicts_with_all = ["file", "sig"])]
    guid: Option<String>,

    #[arg(long, value_name = "AGE", conflicts_with = "file")]
    age: Option<u32>,

    #[arg(long, value_name = "PDBNAME", conflicts_with = "file")]
    pdbname: Option<String>,

    #[arg(long, value_name = "SIG", requires = "pdbname", conflicts_with_all = ["file", "guid", "age"])]
    sig: Option<String>,

    #[arg(long, value_name = "STRUCT", requires = "field")]
    r#struct: Option<String>,

    #[arg(long, value_name = "FIELD", requires = "struct")]
    field: Option<String>,

    #[arg(long, value_name = "RVA", conflicts_with_all = ["symbol", "struct", "field"])]
    rva: Option<String>,

    #[arg(long, value_name = "MODULE")]
    module: Option<String>,

    /// PE file or directory to take the PDB identity from (repeatable)
    #[arg(long, value_name = "FILE", conflicts_with_all = ["age", "pdbname"])]
    pe: Vec<PathBuf>,

    /// With --pe: print "file<TAB>pdbname<TAB>{GUID}<TAB>age<TAB>signature" and exit (no query, no download)
    #[arg(long, requires = "pe", conflicts_with_all = ["symbol", "struct", "field", "rva", "format"])]
    identity: bool,

    /// With --pe: scan directories recursively
    #[arg(long, requires = "pe")]
    recursive: bool,

    /// With --pe: output format (default text)
    #[arg(long, value_enum, requires = "pe")]
    format: Option<OutputFormat>,
}

const DEFAULT_PDB_FILE: &str = "ntkrnlmp.pdb";

/// Parse and validate. The `--pe`-only flags are checked here explicitly instead of relying
/// on clap `requires`, and a malformed `--guid` is reported as a usage error.
fn parse_args_from<I, T>(iter: I) -> Result<Args, clap::Error>
where
    I: IntoIterator<Item = T>,
    T: Into<std::ffi::OsString> + Clone,
{
    let args = Args::try_parse_from(iter)?;
    if args.pe.is_empty() {
        for (given, name) in [
            (args.identity, "--identity"),
            (args.recursive, "--recursive"),
            (args.format.is_some(), "--format"),
        ] {
            if given {
                return Err(Args::command().error(
                    ErrorKind::MissingRequiredArgument,
                    format!("{name} requires --pe"),
                ));
            }
        }
    }
    if let Some(guid) = args.guid.as_deref() {
        if let Err(message) = Guid::parse_any(guid) {
            return Err(Args::command().error(ErrorKind::ValueValidation, message));
        }
    }
    Ok(args)
}

fn fn_guid(args: &Args) -> Option<Guid> {
    Guid::parse_any(args.guid.as_deref()?).ok()
}

fn compute_signature(args: &Args) -> Option<String> {
    if let Some(sig) = args.sig.as_deref() {
        return Some(sig.to_uppercase());
    }
    if let (Some(_), Some(age)) = (args.guid.as_deref(), args.age) {
        let guid = fn_guid(args)?;
        return Some(symbol_finder::msdl_signature(&guid, age));
    }
    None
}

fn pdb_identity_from_args(args: &Args, signature: &str) -> Option<PdbIdentity> {
    let pdbname = args.pdbname.as_deref()?;
    if let (Some(_), Some(age)) = (args.guid.as_deref(), args.age) {
        let guid = fn_guid(args)?;
        return Some(PdbIdentity {
            pdb_name: pdbname.to_string(),
            guid,
            age,
            signature: signature.to_string(),
        });
    }
    if args.sig.is_some() {
        return Some(PdbIdentity {
            pdb_name: pdbname.to_string(),
            guid: Guid {
                data1: 0,
                data2: 0,
                data3: 0,
                data4: [0; 8],
            },
            age: 0,
            signature: signature.to_string(),
        });
    }
    None
}

fn main() -> pdb::Result<()> {
    let args = match parse_args_from(std::env::args_os()) {
        Ok(a) => a,
        Err(e) => e.exit(),
    };
    if let Ok(cache) = std::env::var("SYMBOL_FINDER_CACHE") {
        set_cache_root(PathBuf::from(cache));
    }

    if !args.identity && args.symbol.is_none() && args.r#struct.is_none() && args.rva.is_none() {
        Args::command()
            .error(
                ErrorKind::MissingRequiredArgument,
                "one query is required: --symbol, --struct with --field, or --rva (or --identity with --pe)",
            )
            .exit();
    }

    if !args.pe.is_empty() {
        std::process::exit(run_pe_mode(&args));
    }

    let signature = compute_signature(&args);

    if let (Some(_pdbname), Some(sig)) = (args.pdbname.as_deref(), signature.as_deref()) {
        if let Some(identity) = pdb_identity_from_args(&args, sig) {
            let cached = cached_pdb_path(&identity, &cache_root());
            if !symbol_finder::cache::is_cached_file(&cached) {
                let url = if let Some(sig_cli) = args.sig.as_deref() {
                    build_msdl_url_from_sig(&identity.pdb_name, sig_cli)
                } else {
                    build_msdl_url(&identity)
                };

                match ensure_cached_pdb(&identity, &cache_root()) {
                    Ok(path) => println!("Saved {} (cached)", path.display()),
                    Err(error) => match download_to_file(&url, &cached) {
                        Ok(n) => println!("Saved {} ({} bytes)", cached.display(), n),
                        Err(e) => eprintln!("Download failed: {error}; {e}"),
                    },
                }
            }
        }
    }

    let file_path = resolve_pdb_path(&args, signature.as_deref());

    if let (Some(struct_name), Some(field_name)) = (args.r#struct.as_deref(), args.field.as_deref())
    {
        if let (Some(pdbn), Some(sig)) = (args.pdbname.as_ref(), signature.as_ref()) {
            if let Ok(cache) = load_result_cache(&cache_root()) {
                if let Some(cached_off) =
                    find_cached_field_offset(&cache, pdbn, sig, struct_name, field_name)
                {
                    print_field(struct_name, field_name, Some(cached_off));
                    return Ok(());
                }
            }
        }

        let off = get_field_offset(&file_path, struct_name, field_name)?;
        if let (Some(pdbn), Some(sig)) = (args.pdbname.as_ref(), signature.as_ref()) {
            let mut cache = load_result_cache(&cache_root()).unwrap_or_default();
            let info = SymbolInfo {
                symbol_name: format!("{}.{}", struct_name, field_name),
                offset: off.map(|v| v as u32),
                struct_field: Some(true),
                type_name: None,
                is_pointer: None,
            };
            upsert_cached_symbol(&mut cache, pdbn, sig, info);
            let _ = save_result_cache(&cache, &cache_root());
        }
        print_field(struct_name, field_name, off);
        return Ok(());
    }

    if let Some(ref wanted) = args.symbol {
        if let (Some(pdbn), Some(sig)) = (args.pdbname.as_ref(), signature.as_ref()) {
            if let Ok(cache) = load_result_cache(&cache_root()) {
                if let Some(si) = find_cached_symbol(&cache, pdbn, sig, wanted) {
                    print_symbol(&si);
                    return Ok(());
                }
            }
        }

        let info = find_symbol_info(&file_path, wanted)?;
        if let (Some(pdbn), Some(sig)) = (args.pdbname.as_ref(), signature.as_ref()) {
            let mut cache = load_result_cache(&cache_root()).unwrap_or_default();
            upsert_cached_symbol(&mut cache, pdbn, sig, info.clone());
            let _ = save_result_cache(&cache, &cache_root());
        }
        print_symbol(&info);
        return Ok(());
    }

    if let Some(ref rva_text) = args.rva {
        let target_rva = match parse_rva_arg(rva_text) {
            Ok(v) => v,
            Err(e) => {
                eprintln!("error: invalid --rva value: {e}");
                std::process::exit(2);
            }
        };

        let hit = find_symbol_by_rva(&file_path, target_rva)?;
        debug_rva_hit(hit.as_ref());
        match hit {
            Some(symbol) => print_symbol_at_rva(&symbol, args.module.as_deref()),
            None => {
                if let Some(prefix) = args.module.as_deref() {
                    println!("{}:+0x{target_rva:x}: not found", prefix);
                } else {
                    println!("0x{target_rva:x}: not found");
                }
            }
        }
    }

    Ok(())
}

fn resolve_pdb_path(args: &Args, signature: Option<&str>) -> PathBuf {
    if let (Some(pdbname), Some(sig)) = (args.pdbname.as_deref(), signature) {
        if let Some(identity) = pdb_identity_from_args(args, sig) {
            let cached = cached_pdb_path(&identity, &cache_root());
            if symbol_finder::cache::is_cached_file(&cached) {
                return cached;
            }
        }
        if Path::new(pdbname).exists() {
            return PathBuf::from(pdbname);
        }
    } else if let Some(pdbname) = args.pdbname.as_deref() {
        if Path::new(pdbname).exists() {
            return PathBuf::from(pdbname);
        }
    }
    PathBuf::from(args.file.as_deref().unwrap_or(DEFAULT_PDB_FILE))
}

fn debug_rva_hit(hit: Option<&symbol_finder::types::SymbolAtRva>) {
    if std::env::var("SYMBOL_FINDER_DEBUG").ok().as_deref() == Some("1") {
        match hit {
            Some(s) => eprintln!(
                "debug: matched rva -> {} (rva 0x{:x}, displacement 0x{:x})",
                s.name, s.rva, s.displacement
            ),
            None => eprintln!("debug: matched rva -> (none)"),
        }
    }
}

#[derive(Debug)]
enum Query {
    Symbol(String),
    Field(String, String),
    Rva(u32),
}

impl Query {
    fn label(&self) -> String {
        match self {
            Query::Symbol(name) => name.clone(),
            Query::Field(struct_name, field) => format!("{struct_name}.{field}"),
            Query::Rva(rva) => format!("0x{rva:x}"),
        }
    }
}

/// One output row: the file, its identity (if the PE could be parsed), the
/// query label and either the result value or an error message.
struct Row {
    file: String,
    identity: Option<PdbIdentity>,
    query: String,
    outcome: Result<String, String>,
}

impl Row {
    fn fields(&self) -> [String; 6] {
        let (pdbname, guid, age) = match &self.identity {
            Some(id) => (
                id.pdb_name.clone(),
                id.guid.to_braced_string(),
                id.age.to_string(),
            ),
            None => (String::new(), String::new(), String::new()),
        };
        let result = match &self.outcome {
            Ok(value) => value.clone(),
            Err(message) => format!("error: {message}"),
        };
        [
            self.file.clone(),
            pdbname,
            guid,
            age,
            self.query.clone(),
            result,
        ]
    }

    fn to_csv(&self) -> String {
        self.fields()
            .iter()
            .map(|f| csv_field(f))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn to_tsv(&self) -> String {
        self.fields()
            .iter()
            .map(|f| f.replace(['\t', '\r', '\n'], " "))
            .collect::<Vec<_>>()
            .join("\t")
    }
}

const CSV_HEADER: &str = "file,pdbname,guid,age,query,result";

fn csv_field(value: &str) -> String {
    if value.contains([',', '"', '\r', '\n']) {
        format!("\"{}\"", value.replace('"', "\"\""))
    } else {
        value.to_string()
    }
}

fn format_identity_line(file: &str, id: &PdbIdentity) -> String {
    format!(
        "{}\t{}\t{}\t{}\t{}",
        file,
        id.pdb_name,
        id.guid.to_braced_string(),
        id.age,
        id.signature
    )
}

fn build_query(args: &Args, rva: Option<u32>) -> Query {
    if let (Some(struct_name), Some(field)) = (args.r#struct.as_deref(), args.field.as_deref()) {
        Query::Field(struct_name.to_string(), field.to_string())
    } else if let Some(symbol) = args.symbol.as_deref() {
        Query::Symbol(symbol.to_string())
    } else {
        Query::Rva(rva.expect("--rva is parsed before the query is built"))
    }
}

/// Returns (single-PE text line, result value used in rows).
fn execute_query(
    query: &Query,
    id: &PdbIdentity,
    pdb_path: &Path,
    module: &str,
) -> Result<(String, String), String> {
    match query {
        Query::Symbol(wanted) => {
            let root = cache_root();
            let cached = load_result_cache(&root)
                .ok()
                .and_then(|c| find_cached_symbol(&c, &id.pdb_name, &id.signature, wanted));
            let info = match cached {
                Some(info) => info,
                None => {
                    let info = find_symbol_info(pdb_path, wanted).map_err(|e| e.to_string())?;
                    let mut cache = load_result_cache(&root).unwrap_or_default();
                    upsert_cached_symbol(&mut cache, &id.pdb_name, &id.signature, info.clone());
                    let _ = save_result_cache(&cache, &root);
                    info
                }
            };
            let value = match (info.offset, &info.type_name) {
                (Some(v), Some(t)) => format!("0x{v:x} ({t})"),
                (Some(v), None) => format!("0x{v:x}"),
                (None, _) => "not found".to_string(),
            };
            Ok((format_symbol(&info), value))
        }
        Query::Field(struct_name, field) => {
            let root = cache_root();
            let cached = load_result_cache(&root).ok().and_then(|c| {
                find_cached_field_offset(&c, &id.pdb_name, &id.signature, struct_name, field)
            });
            let off = match cached {
                Some(off) => Some(off),
                None => {
                    let off = get_field_offset(pdb_path, struct_name, field)
                        .map_err(|e| e.to_string())?;
                    let mut cache = load_result_cache(&root).unwrap_or_default();
                    let info = SymbolInfo {
                        symbol_name: format!("{struct_name}.{field}"),
                        offset: off.map(|v| v as u32),
                        struct_field: Some(true),
                        type_name: None,
                        is_pointer: None,
                    };
                    upsert_cached_symbol(&mut cache, &id.pdb_name, &id.signature, info);
                    let _ = save_result_cache(&cache, &root);
                    off
                }
            };
            let value = off
                .map(|v| format!("0x{v:x}"))
                .unwrap_or_else(|| "not found".to_string());
            Ok((format_field(struct_name, field, off), value))
        }
        Query::Rva(rva) => {
            let hit = find_symbol_by_rva(pdb_path, *rva).map_err(|e| e.to_string())?;
            debug_rva_hit(hit.as_ref());
            Ok(match hit {
                Some(symbol) => {
                    let text = format_symbol_at_rva(&symbol, Some(module));
                    (text.clone(), text)
                }
                None => (
                    format!("{module}:+0x{rva:x}: not found"),
                    "not found".to_string(),
                ),
            })
        }
    }
}

/// Make sure the PDB for `id` is in the cache (same download path as `--pdbname --guid --age`).
fn prepare_pdb(id: &PdbIdentity) -> Result<PathBuf, String> {
    let root = cache_root();
    let cached = cached_pdb_path(id, &root);
    if symbol_finder::cache::is_cached_file(&cached) {
        return Ok(cached);
    }
    match ensure_cached_pdb(id, &root) {
        Ok(path) => {
            eprintln!("Saved {} (cached)", path.display());
            Ok(path)
        }
        Err(e) => Err(format!("download failed: {e}")),
    }
}

fn process_pe(
    file: &Path,
    query: &Query,
    module_override: Option<&str>,
) -> (Option<PdbIdentity>, Result<(String, String), String>) {
    let identity = match pdb_identity_from_pe(file) {
        Ok(id) => id,
        Err(e) => return (None, Err(e.to_string())),
    };
    let module = module_override
        .map(str::to_string)
        .unwrap_or_else(|| module_prefix_from_path(&file.to_string_lossy()));
    let outcome = prepare_pdb(&identity)
        .and_then(|pdb_path| execute_query(query, &identity, &pdb_path, &module));
    (Some(identity), outcome)
}

/// Handles `--pe`; returns the process exit status.
fn run_pe_mode(args: &Args) -> i32 {
    let (files, dir_errors) = collect_pe_files(&args.pe, args.recursive);
    let mut failed = false;
    for (path, error) in &dir_errors {
        eprintln!("error: {}: {error}", path.display());
        failed = true;
    }
    if files.is_empty() {
        if dir_errors.is_empty() {
            eprintln!("error: no .dll/.exe/.sys files found");
        }
        return 1;
    }

    if args.identity {
        for file in &files {
            match pdb_identity_from_pe(file) {
                Ok(id) => println!("{}", format_identity_line(&file.display().to_string(), &id)),
                Err(e) => {
                    eprintln!("error: {}: {e}", file.display());
                    failed = true;
                }
            }
        }
        return i32::from(failed);
    }

    let rva = match args.rva.as_deref().map(parse_rva_arg) {
        Some(Ok(v)) => Some(v),
        Some(Err(e)) => {
            eprintln!("error: invalid --rva value: {e}");
            return 2;
        }
        None => None,
    };
    let query = build_query(args, rva);
    let label = query.label();
    let csv = args.format == Some(OutputFormat::Csv);
    let multi = files.len() > 1 || args.pe.iter().any(|p| p.is_dir());

    if csv {
        println!("{CSV_HEADER}");
    }
    for file in &files {
        let (identity, outcome) = process_pe(file, &query, args.module.as_deref());
        let row_outcome = match &outcome {
            Ok((_, value)) => Ok(value.clone()),
            Err(e) => Err(e.clone()),
        };
        if outcome.is_err() {
            failed = true;
        }
        let row = Row {
            file: file.display().to_string(),
            identity,
            query: label.clone(),
            outcome: row_outcome,
        };
        if csv {
            println!("{}", row.to_csv());
        } else if multi {
            println!("{}", row.to_tsv());
        } else {
            match outcome {
                Ok((line, _)) => println!("{line}"),
                Err(e) => eprintln!("error: {}: {e}", file.display()),
            }
        }
    }
    i32::from(failed)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_identity() -> PdbIdentity {
        let guid = Guid::parse_braced("{534F6156-2FA0-8033-CCEC-DBBD9E1D73C7}").unwrap();
        PdbIdentity {
            pdb_name: "ntkrnlmp.pdb".to_string(),
            signature: symbol_finder::msdl_signature(&guid, 26),
            guid,
            age: 26,
        }
    }

    fn parse(args: &[&str]) -> Result<Args, clap::Error> {
        let mut full = vec!["symbol_finder"];
        full.extend_from_slice(args);
        parse_args_from(full)
    }

    #[test]
    fn csv_quotes_only_when_needed() {
        assert_eq!(csv_field("plain"), "plain");
        assert_eq!(csv_field("a,b"), "\"a,b\"");
        assert_eq!(csv_field("say \"hi\""), "\"say \"\"hi\"\"\"");
        assert_eq!(csv_field("line1\nline2"), "\"line1\nline2\"");
    }

    #[test]
    fn identity_line_has_five_tab_separated_fields() {
        let line = format_identity_line("C:\\dir\\x.dll", &sample_identity());
        assert_eq!(
            line,
            "C:\\dir\\x.dll\tntkrnlmp.pdb\t{534F6156-2FA0-8033-CCEC-DBBD9E1D73C7}\t26\t534F61562FA08033CCECDBBD9E1D73C71A"
        );
    }

    #[test]
    fn rows_format_as_csv_and_tsv() {
        let ok = Row {
            file: "a,b.dll".to_string(),
            identity: Some(sample_identity()),
            query: "Sym".to_string(),
            outcome: Ok("0x10 (int)".to_string()),
        };
        assert_eq!(
            ok.to_csv(),
            "\"a,b.dll\",ntkrnlmp.pdb,{534F6156-2FA0-8033-CCEC-DBBD9E1D73C7},26,Sym,0x10 (int)"
        );
        let failed = Row {
            file: "x.dll".to_string(),
            identity: None,
            query: "Sym".to_string(),
            outcome: Err("no CodeView debug entry".to_string()),
        };
        assert_eq!(
            failed.to_csv(),
            "x.dll,,,,Sym,error: no CodeView debug entry"
        );
        assert_eq!(
            failed.to_tsv(),
            "x.dll\t\t\t\tSym\terror: no CodeView debug entry"
        );
    }

    #[test]
    fn query_labels() {
        assert_eq!(Query::Symbol("Foo".into()).label(), "Foo");
        assert_eq!(Query::Field("_S".into(), "f".into()).label(), "_S.f");
        assert_eq!(Query::Rva(0x17cf90).label(), "0x17cf90");
    }

    #[test]
    fn pe_flag_parses_and_is_repeatable() {
        let args = parse(&["--pe", "a.dll", "--pe", "b.dll", "--symbol", "X"]).unwrap();
        assert_eq!(args.pe.len(), 2);
        assert!(parse(&["--pe", "a.dll", "--identity"]).is_ok());
        assert!(parse(&[
            "--pe",
            "dir",
            "--recursive",
            "--format",
            "csv",
            "--rva",
            "0x10"
        ])
        .is_ok());
    }

    #[test]
    fn pe_conflicts_with_other_sources() {
        assert!(parse(&["--pe", "a.dll", "--file", "x.pdb", "--symbol", "X"]).is_err());
        assert!(parse(&["--pe", "a.dll", "--pdbname", "n.pdb", "--symbol", "X"]).is_err());
        assert!(parse(&["--pe", "a.dll", "--age", "1", "--symbol", "X"]).is_err());
        assert!(parse(&[
            "--pe",
            "a.dll",
            "--sig",
            "AB",
            "--pdbname",
            "n.pdb",
            "--symbol",
            "X"
        ])
        .is_err());
        assert!(parse(&[
            "--pe",
            "a.dll",
            "--guid",
            "{534F6156-2FA0-8033-CCEC-DBBD9E1D73C7}",
            "--age",
            "1",
            "--pdbname",
            "n.pdb",
            "--symbol",
            "X"
        ])
        .is_err());
    }

    #[test]
    fn pe_only_flags_require_pe() {
        assert!(parse(&["--identity"]).is_err());
        assert!(parse(&["--recursive", "--symbol", "X"]).is_err());
        assert!(parse(&["--format", "csv", "--symbol", "X"]).is_err());
        assert!(parse(&["--pe", "a.dll", "--identity", "--symbol", "X"]).is_err());
    }

    #[test]
    fn existing_invocations_still_parse() {
        assert!(parse(&["--file", "x.pdb", "--symbol", "X"]).is_ok());
        assert!(parse(&[
            "--pdbname",
            "n.pdb",
            "--guid",
            "{534F6156-2FA0-8033-CCEC-DBBD9E1D73C7}",
            "--age",
            "1",
            "--rva",
            "0x10"
        ])
        .is_ok());
        assert!(parse(&[
            "--pdbname",
            "n.pdb",
            "--sig",
            "AB",
            "--struct",
            "_S",
            "--field",
            "f"
        ])
        .is_ok());
    }

    #[test]
    fn flags_requiring_pe_error_without_it() {
        assert!(parse(&["--file", "x.pdb", "--recursive", "--symbol", "X"]).is_err());
        assert!(parse(&["--file", "x.pdb", "--format", "csv", "--symbol", "X"]).is_err());
        assert!(parse(&["--file", "x.pdb", "--identity"]).is_err());
        assert!(parse(&["--symbol", "X", "--recursive"]).is_err());
    }

    #[test]
    fn default_file_used_when_no_source_given() {
        let args = parse(&["--symbol", "X"]).unwrap();
        assert!(args.file.is_none());
        assert_eq!(resolve_pdb_path(&args, None), PathBuf::from("ntkrnlmp.pdb"));
        let args = parse(&["--rva", "0x10"]).unwrap();
        assert_eq!(resolve_pdb_path(&args, None), PathBuf::from("ntkrnlmp.pdb"));
        let args = parse(&["--file", "x.pdb", "--symbol", "X"]).unwrap();
        assert_eq!(resolve_pdb_path(&args, None), PathBuf::from("x.pdb"));
    }

    #[test]
    fn source_conflicts_still_rejected() {
        assert!(parse(&[
            "--file",
            "x.pdb",
            "--sig",
            "AB",
            "--pdbname",
            "n.pdb",
            "--symbol",
            "X"
        ])
        .is_err());
        assert!(parse(&[
            "--file",
            "x.pdb",
            "--guid",
            "{534F6156-2FA0-8033-CCEC-DBBD9E1D73C7}",
            "--age",
            "1",
            "--pdbname",
            "n.pdb",
            "--symbol",
            "X"
        ])
        .is_err());
        assert!(parse(&["--file", "x.pdb", "--pe", "a.dll", "--symbol", "X"]).is_err());
    }

    #[test]
    fn malformed_guid_is_a_usage_error() {
        for bad in [
            "{1-2-3-4-5}",
            "{534F6156-2FA0-8033-CC-DBBD9E1D73C7}",
            "{ÄÄÄÄÄÄÄÄ-2FA0-8033-CCEC-DBBD9E1D73C7}",
            "x",
        ] {
            let err = parse(&[
                "--guid",
                bad,
                "--age",
                "1",
                "--pdbname",
                "n.pdb",
                "--symbol",
                "X",
            ])
            .unwrap_err();
            assert!(err.to_string().contains("invalid GUID"), "{bad}");
            assert_eq!(err.exit_code(), 2);
        }
    }
}
