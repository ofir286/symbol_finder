use crate::error::DownloadError;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Guid {
    pub data1: u32,
    pub data2: u16,
    pub data3: u16,
    pub data4: [u8; 8],
}

fn invalid_guid(s: &str) -> String {
    format!("invalid GUID {s:?}; expected XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX")
}

impl Guid {
    /// Parses `{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}` (braces required).
    pub fn parse_braced(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        match trimmed.strip_prefix('{').and_then(|t| t.strip_suffix('}')) {
            Some(inner) => Self::parse(inner).map_err(|_| invalid_guid(s)),
            None => Err(invalid_guid(s)),
        }
    }

    /// Parses a GUID with or without braces; never panics.
    pub fn parse_any(s: &str) -> Result<Self, String> {
        let trimmed = s.trim();
        let inner = match (trimmed.strip_prefix('{'), trimmed.ends_with('}')) {
            (Some(rest), true) => &rest[..rest.len() - 1],
            (None, false) => trimmed,
            _ => return Err(invalid_guid(s)),
        };
        Self::parse(inner).map_err(|_| invalid_guid(s))
    }

    /// Parses `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX` (no braces).
    pub fn parse(s: &str) -> Result<Self, String> {
        let parts: Vec<&str> = s.split('-').collect();
        let lens = [8usize, 4, 4, 4, 12];
        let well_formed = parts.len() == 5
            && parts
                .iter()
                .zip(lens)
                .all(|(p, n)| p.len() == n && p.bytes().all(|b| b.is_ascii_hexdigit()));
        if !well_formed {
            return Err(invalid_guid(s));
        }
        // All parts are ASCII hex digits of known length, so these cannot fail.
        let bad = |_| invalid_guid(s);
        let data1 = u32::from_str_radix(parts[0], 16).map_err(bad)?;
        let data2 = u16::from_str_radix(parts[1], 16).map_err(bad)?;
        let data3 = u16::from_str_radix(parts[2], 16).map_err(bad)?;
        let mut data4 = [0u8; 8];
        data4[0] = u8::from_str_radix(&parts[3][0..2], 16).map_err(bad)?;
        data4[1] = u8::from_str_radix(&parts[3][2..4], 16).map_err(bad)?;
        for i in 0..6 {
            data4[2 + i] = u8::from_str_radix(&parts[4][i * 2..i * 2 + 2], 16).map_err(bad)?;
        }
        Ok(Self {
            data1,
            data2,
            data3,
            data4,
        })
    }

    pub fn to_braced_string(self) -> String {
        format!(
            "{{{:08X}-{:04X}-{:04X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}}}",
            self.data1,
            self.data2,
            self.data3,
            self.data4[0],
            self.data4[1],
            self.data4[2],
            self.data4[3],
            self.data4[4],
            self.data4[5],
            self.data4[6],
            self.data4[7],
        )
    }
}

#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct PdbIdentity {
    pub pdb_name: String,
    pub guid: Guid,
    pub age: u32,
    pub signature: String,
}

#[derive(Debug, Clone)]
pub struct ModuleRecord {
    pub image_path: String,
    pub base: u64,
    pub size: u32,
    pub module_prefix: String,
    pub pdb: PdbIdentity,
}

/// One PDB that could not be downloaded. `Display` is `<pdb name> (<signature>): <error>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrefetchFailure {
    pub pdb: PdbIdentity,
    pub error: DownloadError,
}

impl std::fmt::Display for PrefetchFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{} ({}): {}",
            self.pdb.pdb_name, self.pdb.signature, self.error
        )
    }
}

#[derive(Debug, Clone, Default)]
pub struct PrefetchReport {
    pub downloaded: usize,
    pub already_cached: usize,
    /// Number of entries in `failures`.
    pub failed: usize,
    /// One entry per PDB whose download failed, with the typed error.
    pub failures: Vec<PrefetchFailure>,
    /// Set by `prefetch_pdbs_with_timeout` when the deadline passed before every PDB was
    /// processed; the other fields then hold what had completed by that time.
    pub timed_out: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SymbolKindRank {
    Public = 0,
    Procedure = 1,
    Data = 2,
}

#[derive(Debug, Clone)]
pub struct SymbolAtRva {
    pub name: String,
    pub rva: u32,
    pub displacement: u32,
    pub kind: SymbolKindRank,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SymbolInfo {
    pub symbol_name: String,
    #[serde(rename = "offset", alias = "rva")]
    pub offset: Option<u32>,
    #[serde(
        rename = "struct_field",
        alias = "strcut_field",
        alias = "is_strcut_fields"
    )]
    pub struct_field: Option<bool>,
    pub type_name: Option<String>,
    pub is_pointer: Option<bool>,
}

pub type SignatureEntry = std::collections::BTreeMap<String, Vec<SymbolInfo>>;
pub type ResultCache = std::collections::BTreeMap<String, Vec<SignatureEntry>>;

/// File stem of an image path, used as the `module!` prefix. Both `\` and `/` separate
/// path components regardless of the host OS, so Windows image paths from ETW data
/// (`\Device\HarddiskVolume3\Windows\System32\ntdll.dll`) work on Linux too.
pub fn module_prefix_from_path(path: &str) -> String {
    let file_name = path.rsplit(['/', '\\']).next().unwrap_or(path);
    std::path::Path::new(file_name)
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("unknown")
        .to_string()
}

pub fn default_cache_root() -> PathBuf {
    std::env::var("SYMBOL_FINDER_CACHE")
        .map(PathBuf::from)
        .unwrap_or_else(|_| PathBuf::from("cache"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn module_prefix_handles_both_separators() {
        assert_eq!(
            module_prefix_from_path(r"C:\Windows\System32\NTDLL.DLL"),
            "NTDLL"
        );
        assert_eq!(
            module_prefix_from_path(r"\Device\HarddiskVolume3\Windows\System32\lsasrv.dll"),
            "lsasrv"
        );
        assert_eq!(
            module_prefix_from_path("/mnt/c/Windows/System32/kernel32.dll"),
            "kernel32"
        );
        assert_eq!(module_prefix_from_path("ntoskrnl.exe"), "ntoskrnl");
        assert_eq!(module_prefix_from_path("a.b.sys"), "a.b");
        assert_eq!(module_prefix_from_path(""), "unknown");
    }

    #[test]
    fn guid_parse_accepts_valid_and_rejects_malformed_without_panic() {
        let ok = "534F6156-2FA0-8033-CCEC-DBBD9E1D73C7";
        assert!(Guid::parse(ok).is_ok());
        assert!(Guid::parse_braced(&format!("{{{ok}}}")).is_ok());
        assert!(Guid::parse_any(ok).is_ok());
        assert!(Guid::parse_any(&format!("{{{}}}", ok.to_lowercase())).is_ok());
        for bad in [
            "{1-2-3-4-5}",
            "{534F6156-2FA0-8033-CC-DBBD9E1D73C7}",
            "{534F6156-2FA0-8033-CCEC-DBBD9E1D73C}",
            "{534F6156-2FA0-8033-CCEC-DBBD9E1D73C7A}",
            "{ÄÄÄÄÄÄÄÄ-2FA0-8033-CCEC-DBBD9E1D73C7}",
            "{534F6156-2FA0-8033-ÄÄ-DBBD9E1D73C7}",
            "{+34F6156-2FA0-8033-CCEC-DBBD9E1D73C7}",
            "{534F6156-2FA0-8033-CCEC-DBBD9E1D73C7",
            "notaguid",
            "{}",
            "",
        ] {
            let err = Guid::parse_any(bad).unwrap_err();
            assert!(err.contains("invalid GUID"), "{bad}: {err}");
        }
        assert!(Guid::parse_braced(ok).is_err());
    }
}
