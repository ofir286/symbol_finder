use crate::error::DownloadError;
use crate::types::{default_cache_root, PdbIdentity, ResultCache, SignatureEntry, SymbolInfo};
use std::fs;
use std::io::{self, Write as _};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::OnceLock;
use std::time::Duration;

static CACHE_ROOT_OVERRIDE: OnceLock<PathBuf> = OnceLock::new();

const RESULTS_JSON: &str = "results.json";

pub fn set_cache_root(path: PathBuf) {
    let _ = CACHE_ROOT_OVERRIDE.set(path);
}

pub fn cache_root() -> PathBuf {
    CACHE_ROOT_OVERRIDE
        .get()
        .cloned()
        .unwrap_or_else(default_cache_root)
}

pub fn msdl_signature(guid: &crate::types::Guid, age: u32) -> String {
    let d4 = u64::from_be_bytes(guid.data4);
    format!(
        "{:08X}{:04X}{:04X}{:016X}{:X}",
        guid.data1, guid.data2, guid.data3, d4, age
    )
}

/// Canonical form of a PDB file name for local paths and `results.json` keys: the final
/// path component (split on both `/` and `\`), ASCII-lowercased. The symbol server is
/// case-insensitive, but case-sensitive filesystems (Linux) would otherwise keep
/// `KERNEL32.pdb` and `kernel32.pdb` as separate cache entries.
pub fn canonical_pdb_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or(name);
    match base {
        "" | "." | ".." => "_".to_string(),
        _ => base.to_ascii_lowercase(),
    }
}

pub fn cached_pdb_path(pdb: &PdbIdentity, cache_root: &Path) -> PathBuf {
    let name = canonical_pdb_name(&pdb.pdb_name);
    cache_root.join(&name).join(&pdb.signature).join(&name)
}

/// True if `path` is a non-empty regular file (zero-length files count as missing).
pub fn is_cached_file(path: &Path) -> bool {
    fs::metadata(path)
        .map(|m| m.is_file() && m.len() > 0)
        .unwrap_or(false)
}

pub fn ensure_cached_pdb(pdb: &PdbIdentity, cache_root: &Path) -> Result<PathBuf, DownloadError> {
    let path = cached_pdb_path(pdb, cache_root);
    if is_cached_file(&path) {
        return Ok(path);
    }

    let dir = path
        .parent()
        .ok_or_else(|| DownloadError::Io("invalid cache path".to_string()))?;
    fs::create_dir_all(dir)?;

    let url = build_msdl_url(pdb);
    download_to_file(&url, &path)?;
    Ok(path)
}

pub fn build_msdl_url(pdb: &PdbIdentity) -> String {
    format!(
        "https://msdl.microsoft.com/download/symbols/{}/{}/{}",
        pdb.pdb_name, pdb.signature, pdb.pdb_name
    )
}

pub fn build_msdl_url_from_sig(pdbname: &str, sig: &str) -> String {
    format!(
        "https://msdl.microsoft.com/download/symbols/{}/{}/{}",
        pdbname, sig, pdbname
    )
}

fn http_client() -> reqwest::blocking::Client {
    reqwest::blocking::Client::builder()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .http1_only()
        .user_agent(concat!("symbol_finder/", env!("CARGO_PKG_VERSION")))
        .build()
        .expect("http client")
}

/// Reader that remembers whether the wrapped reader (the HTTP body) failed, so a failed
/// copy can be told apart from a failed write to the temp file.
struct TrackedReader<R> {
    inner: R,
    failed: bool,
}

impl<R: io::Read> io::Read for TrackedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        let result = self.inner.read(buf);
        if result.is_err() {
            self.failed = true;
        }
        result
    }
}

pub fn download_to_file(url: &str, out_path: &Path) -> Result<u64, DownloadError> {
    let client = http_client();
    let resp = client
        .get(url)
        .header("Accept-Encoding", "identity")
        .send()?;
    if !resp.status().is_success() {
        return Err(DownloadError::from_status(resp.status()));
    }
    let mut body = TrackedReader {
        inner: resp,
        failed: false,
    };
    write_atomically(&mut body, out_path).map_err(|error| match error {
        // A failed body read is a network error, not a local one.
        DownloadError::Io(message) if body.failed => DownloadError::Network(message),
        other => other,
    })
}

/// Per-process counter that keeps temp names unique between threads of one process.
static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

/// Unique sibling of `out_path` (same directory, so the final rename stays on one
/// filesystem): `<name>.<pid>.<counter>.tmp`. Two downloads of the same PDB, in this
/// process or another, never share a temp file.
fn unique_tmp_path(out_path: &Path) -> Result<PathBuf, DownloadError> {
    let mut tmp_name = out_path
        .file_name()
        .ok_or_else(|| DownloadError::Io("invalid output path".to_string()))?
        .to_os_string();
    tmp_name.push(format!(
        ".{}.{}.tmp",
        std::process::id(),
        TMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    Ok(out_path.with_file_name(tmp_name))
}

/// Temp files older than this are considered abandoned by a killed process.
const STALE_TMP_AGE: Duration = Duration::from_secs(10 * 60);

/// Best-effort removal of `<name>.*.tmp` siblings of `out_path` last modified more than
/// `STALE_TMP_AGE` ago (left behind by a hard-killed download). Younger files may belong
/// to a download in progress in another process and are never touched.
fn remove_stale_tmp_files(out_path: &Path) {
    let (Some(dir), Some(name)) = (out_path.parent(), out_path.file_name()) else {
        return;
    };
    let prefix = format!("{}.", name.to_string_lossy());
    let Ok(entries) = fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let file_name = entry.file_name().to_string_lossy().into_owned();
        if !(file_name.starts_with(&prefix) && file_name.ends_with(".tmp")) {
            continue;
        }
        let stale = entry
            .metadata()
            .ok()
            .filter(|m| m.is_file())
            .and_then(|m| m.modified().ok())
            .and_then(|t| t.elapsed().ok())
            .is_some_and(|age| age > STALE_TMP_AGE);
        if stale {
            let _ = fs::remove_file(entry.path());
        }
    }
}

/// Streams `reader` into a unique temp file next to `out_path`, then renames it into
/// place. If the rename fails because a concurrent download already published a non-empty
/// `out_path`, that counts as success (the content is identical by construction: same
/// symbol-server URL). The temp file never outlives the call.
fn write_atomically(reader: &mut impl io::Read, out_path: &Path) -> Result<u64, DownloadError> {
    remove_stale_tmp_files(out_path);
    let tmp_path = unique_tmp_path(out_path)?;

    let result = (|| -> Result<u64, DownloadError> {
        let mut file = fs::File::create(&tmp_path)?;
        let bytes = io::copy(reader, &mut file)?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        if bytes == 0 {
            return Err(DownloadError::Empty);
        }
        if let Err(e) = fs::rename(&tmp_path, out_path) {
            if !is_cached_file(out_path) {
                return Err(e.into());
            }
        }
        Ok(bytes)
    })();
    // After a successful rename the temp path no longer exists; this is a no-op then.
    let _ = fs::remove_file(&tmp_path);
    result
}

fn results_cache_path(cache_root: &Path) -> PathBuf {
    cache_root.join(RESULTS_JSON)
}

pub fn load_result_cache(
    cache_root: &Path,
) -> Result<ResultCache, Box<dyn std::error::Error + Send + Sync>> {
    let path = results_cache_path(cache_root);
    if path.exists() {
        let data = fs::read(&path)?;
        Ok(serde_json::from_slice(&data)?)
    } else {
        Ok(Default::default())
    }
}

pub fn save_result_cache(
    cache: &ResultCache,
    cache_root: &Path,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    fs::create_dir_all(cache_root)?;
    let data = serde_json::to_vec_pretty(cache)?;
    fs::write(results_cache_path(cache_root), data)?;
    Ok(())
}

/// All signature entries stored under any key that names the same PDB (case-insensitive).
fn entries_for<'a>(
    cache: &'a ResultCache,
    pdbname: &str,
) -> impl Iterator<Item = &'a SignatureEntry> {
    let wanted = canonical_pdb_name(pdbname);
    cache
        .iter()
        .filter(move |(key, _)| canonical_pdb_name(key) == wanted)
        .flat_map(|(_, entries)| entries.iter())
}

pub fn find_cached_symbol(
    cache: &ResultCache,
    pdbname: &str,
    signature: &str,
    symbol: &str,
) -> Option<SymbolInfo> {
    entries_for(cache, pdbname)
        .filter_map(|entry| entry.get(signature))
        .flatten()
        .find(|si| si.symbol_name == symbol && si.offset.is_some())
        .cloned()
}

pub fn upsert_cached_symbol(
    cache: &mut ResultCache,
    pdbname: &str,
    signature: &str,
    info: SymbolInfo,
) {
    let wanted = canonical_pdb_name(pdbname);
    // Reuse an existing key that differs only in case; new keys are stored canonical.
    let key = cache
        .keys()
        .find(|key| canonical_pdb_name(key) == wanted)
        .cloned()
        .unwrap_or(wanted);
    let entries = cache.entry(key).or_default();
    for entry in entries.iter_mut() {
        if let Some(list) = entry.get_mut(signature) {
            if let Some(pos) = list.iter().position(|s| s.symbol_name == info.symbol_name) {
                list[pos] = info;
            } else {
                list.push(info);
            }
            return;
        }
    }
    let mut new_entry = SignatureEntry::new();
    new_entry.insert(signature.to_string(), vec![info]);
    entries.push(new_entry);
}

pub fn find_cached_field_offset(
    cache: &ResultCache,
    pdbname: &str,
    signature: &str,
    struct_name: &str,
    field_name: &str,
) -> Option<u64> {
    let key = format!("{}.{}", struct_name, field_name);
    entries_for(cache, pdbname)
        .filter_map(|entry| entry.get(signature))
        .flatten()
        .find(|si| si.symbol_name == key && si.struct_field == Some(true) && si.offset.is_some())
        .and_then(|si| si.offset.map(u64::from))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Guid;

    fn identity(name: &str) -> PdbIdentity {
        PdbIdentity {
            pdb_name: name.to_string(),
            guid: Guid {
                data1: 1,
                data2: 2,
                data3: 3,
                data4: [0; 8],
            },
            age: 1,
            signature: "0123ABCD1".to_string(),
        }
    }

    fn info(name: &str, offset: u32, field: bool) -> SymbolInfo {
        SymbolInfo {
            symbol_name: name.to_string(),
            offset: Some(offset),
            struct_field: Some(field),
            type_name: None,
            is_pointer: None,
        }
    }

    #[test]
    fn canonical_name_is_lowercase_final_component() {
        assert_eq!(canonical_pdb_name("KERNEL32.pdb"), "kernel32.pdb");
        assert_eq!(canonical_pdb_name(r"C:\build\Foo.PDB"), "foo.pdb");
        assert_eq!(canonical_pdb_name("a/b/Foo.pdb"), "foo.pdb");
        assert_eq!(canonical_pdb_name(".."), "_");
        assert_eq!(canonical_pdb_name(r"..\.."), "_");
    }

    #[test]
    fn cache_path_ignores_name_case_and_separators() {
        let root = Path::new("cache");
        let upper = cached_pdb_path(&identity("KERNEL32.pdb"), root);
        let lower = cached_pdb_path(&identity("kernel32.pdb"), root);
        assert_eq!(upper, lower);
        assert_eq!(
            lower,
            Path::new("cache")
                .join("kernel32.pdb")
                .join("0123ABCD1")
                .join("kernel32.pdb")
        );
        assert_eq!(
            cached_pdb_path(&identity(r"..\evil.pdb"), root),
            cached_pdb_path(&identity("evil.pdb"), root)
        );
    }

    #[test]
    fn results_cache_lookup_is_case_insensitive_on_pdb_name() {
        let mut cache = ResultCache::new();
        upsert_cached_symbol(&mut cache, "KERNEL32.pdb", "SIG1", info("Sym", 0x10, false));
        upsert_cached_symbol(&mut cache, "kernel32.pdb", "SIG1", info("_S.f", 0x8, true));
        assert_eq!(
            cache.len(),
            1,
            "one key regardless of case: {:?}",
            cache.keys()
        );
        assert_eq!(
            find_cached_symbol(&cache, "kernel32.PDB", "SIG1", "Sym")
                .unwrap()
                .offset,
            Some(0x10)
        );
        assert_eq!(
            find_cached_field_offset(&cache, "Kernel32.pdb", "SIG1", "_S", "f"),
            Some(0x8)
        );
        assert!(find_cached_symbol(&cache, "kernel32.pdb", "SIG2", "Sym").is_none());
    }

    #[test]
    fn new_results_keys_are_stored_canonical() {
        let mut cache = ResultCache::new();
        upsert_cached_symbol(&mut cache, "NTDLL.pdb", "SIG1", info("Sym", 1, false));
        assert_eq!(cache.keys().collect::<Vec<_>>(), ["ntdll.pdb"]);
    }

    fn scratch_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!(
            "symbol_finder_cache_{}_{}",
            tag,
            std::process::id()
        ));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn leftover_tmp_files(dir: &Path) -> Vec<String> {
        fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .filter(|n| n.ends_with(".tmp"))
            .collect()
    }

    #[test]
    fn tmp_paths_are_unique_and_sit_next_to_destination() {
        let dest = Path::new("cache").join("ntdll.pdb");
        let a = unique_tmp_path(&dest).unwrap();
        let b = unique_tmp_path(&dest).unwrap();
        assert_ne!(a, b);
        assert_eq!(a.parent(), dest.parent());
        assert!(a.file_name().unwrap().to_string_lossy().ends_with(".tmp"));
    }

    #[test]
    fn concurrent_downloads_to_same_destination_both_succeed() {
        use std::sync::{Arc, Barrier};
        let dir = scratch_dir("race");
        let dest = dir.join("ntdll.pdb");
        let content: Vec<u8> = (0..512 * 1024).map(|i| (i % 251) as u8).collect();
        for _round in 0..20 {
            let _ = fs::remove_file(&dest);
            let barrier = Arc::new(Barrier::new(2));
            let handles: Vec<_> = (0..2)
                .map(|_| {
                    let (barrier, dest, content) = (barrier.clone(), dest.clone(), content.clone());
                    std::thread::spawn(move || {
                        barrier.wait();
                        write_atomically(&mut io::Cursor::new(content), &dest)
                            .map_err(|e| e.to_string())
                    })
                })
                .collect();
            for h in handles {
                assert_eq!(h.join().unwrap(), Ok(content.len() as u64));
            }
            assert_eq!(fs::read(&dest).unwrap(), content);
            assert!(
                leftover_tmp_files(&dir).is_empty(),
                "{:?}",
                leftover_tmp_files(&dir)
            );
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn lost_rename_race_is_success_when_destination_is_populated() {
        let dir = scratch_dir("lost");
        let dest = dir.join("a.pdb");
        // A directory at the destination makes the rename fail but is not a cached file.
        fs::create_dir(&dest).unwrap();
        assert!(write_atomically(&mut io::Cursor::new(b"abc".to_vec()), &dest).is_err());
        assert!(leftover_tmp_files(&dir).is_empty());
        fs::remove_dir(&dest).unwrap();

        fs::write(&dest, b"abc").unwrap();
        assert_eq!(
            write_atomically(&mut io::Cursor::new(b"abc".to_vec()), &dest).unwrap(),
            3
        );
        assert_eq!(fs::read(&dest).unwrap(), b"abc");
        assert!(leftover_tmp_files(&dir).is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn empty_download_is_an_error_and_leaves_nothing_behind() {
        let dir = scratch_dir("empty");
        let dest = dir.join("a.pdb");
        let err = write_atomically(&mut io::Cursor::new(Vec::new()), &dest).unwrap_err();
        assert_eq!(err.to_string(), "empty download");
        assert!(!dest.exists());
        assert!(leftover_tmp_files(&dir).is_empty());
        assert!(!is_cached_file(&dest));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn stale_tmp_files_of_the_same_pdb_are_removed_young_ones_kept() {
        use std::time::{Duration, SystemTime};
        let dir = scratch_dir("stale");
        let dest = dir.join("ntdll.pdb");
        let old = dir.join("ntdll.pdb.111.0.tmp");
        let young = dir.join("ntdll.pdb.222.0.tmp");
        let other = dir.join("kernel32.pdb.111.0.tmp");
        for p in [&old, &young, &other] {
            fs::write(p, b"partial").unwrap();
        }
        let long_ago = SystemTime::now() - STALE_TMP_AGE - Duration::from_secs(60);
        for p in [&old, &other] {
            fs::OpenOptions::new()
                .write(true)
                .open(p)
                .unwrap()
                .set_modified(long_ago)
                .unwrap();
        }
        remove_stale_tmp_files(&dest);
        assert!(!old.exists());
        assert!(young.exists());
        assert!(other.exists(), "other PDBs' temp files are not touched");
        let _ = fs::remove_dir_all(&dir);
    }
}
