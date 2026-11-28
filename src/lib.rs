pub mod cache;
pub mod error;
pub mod lookup;
pub mod pe;
pub mod prefetch;
pub mod symbols;
mod type_utils;
pub mod types;
#[cfg(not(windows))]
mod undecorate;

pub use cache::{
    build_msdl_url, build_msdl_url_from_sig, cache_root, cached_pdb_path, canonical_pdb_name,
    download_to_file, ensure_cached_pdb, find_cached_field_offset, find_cached_symbol,
    load_result_cache, msdl_signature, save_result_cache, set_cache_root, upsert_cached_symbol,
};
pub use error::{DownloadError, DownloadErrorKind};
pub use lookup::{
    find_symbol_by_rva, find_symbol_info, format_field, format_symbol, format_symbol_at_rva,
    get_field_offset, parse_rva_arg, print_field, print_symbol, print_symbol_at_rva, resolve_rva,
};
pub use pe::{
    collect_pe_files, pdb_identity_from_pe, pe_size_of_image, pe_size_of_image_from_bytes, PeError,
};
pub use prefetch::{prefetch_identities, prefetch_pdbs, prefetch_pdbs_with_timeout};
pub use symbols::SymbolTable;
pub use types::{
    default_cache_root, module_prefix_from_path, Guid, ModuleRecord, PdbIdentity, PrefetchFailure,
    PrefetchReport, ResultCache, SymbolAtRva, SymbolInfo, SymbolKindRank,
};
