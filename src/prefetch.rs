use crate::cache::{cached_pdb_path, canonical_pdb_name, ensure_cached_pdb, is_cached_file};
use crate::types::{ModuleRecord, PdbIdentity, PrefetchFailure, PrefetchReport};
use std::collections::HashSet;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

const MAX_PREFETCH_WORKERS: usize = 8;

pub fn prefetch_pdbs(modules: &[ModuleRecord], cache_root: &Path) -> PrefetchReport {
    let unique: Vec<PdbIdentity> = modules
        .iter()
        .map(|module| module.pdb.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();

    prefetch_identities(&unique, cache_root)
}

pub fn prefetch_identities(identities: &[PdbIdentity], cache_root: &Path) -> PrefetchReport {
    let report = Mutex::new(PrefetchReport::default());
    run_prefetch(identities, cache_root, &report);
    report.into_inner().expect("prefetch report lock")
}

/// Downloads `identities` with a small worker pool, recording every outcome in `report` as
/// soon as it is known (so a caller that stops waiting can still read the partial result).
fn run_prefetch(identities: &[PdbIdentity], cache_root: &Path, report: &Mutex<PrefetchReport>) {
    // Identities that map to the same cache file (same signature, PDB name differing only in
    // case) are fetched once; otherwise workers would race on the same temp file.
    let mut seen = HashSet::new();
    let identities: Vec<&PdbIdentity> = identities
        .iter()
        .filter(|pdb| seen.insert((canonical_pdb_name(&pdb.pdb_name), pdb.signature.clone())))
        .collect();
    let identities = identities.as_slice();

    let workers = thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4)
        .min(MAX_PREFETCH_WORKERS)
        .min(identities.len());
    let next = AtomicUsize::new(0);

    thread::scope(|scope| {
        for _ in 0..workers {
            scope.spawn(|| loop {
                let index = next.fetch_add(1, Ordering::Relaxed);
                let Some(pdb) = identities.get(index) else {
                    break;
                };
                let path = cached_pdb_path(pdb, cache_root);
                if is_cached_file(&path) {
                    let mut guard = report.lock().expect("prefetch report lock");
                    guard.already_cached += 1;
                    continue;
                }

                match ensure_cached_pdb(pdb, cache_root) {
                    Ok(_) => {
                        let mut guard = report.lock().expect("prefetch report lock");
                        guard.downloaded += 1;
                    }
                    Err(error) => {
                        let mut guard = report.lock().expect("prefetch report lock");
                        guard.failed += 1;
                        guard.failures.push(PrefetchFailure {
                            pdb: (*pdb).clone(),
                            error,
                        });
                    }
                }
            });
        }
    });
}

/// Like [`prefetch_pdbs`], but stops waiting after `timeout`. On timeout the returned report
/// has `timed_out` set and holds the outcomes that had completed by then; the worker threads
/// are not cancelled and keep downloading in the background.
pub fn prefetch_pdbs_with_timeout(
    modules: &[ModuleRecord],
    cache_root: &Path,
    timeout: std::time::Duration,
) -> PrefetchReport {
    let (sender, receiver) = std::sync::mpsc::sync_channel(1);
    let report = Arc::new(Mutex::new(PrefetchReport::default()));
    let unique: Vec<PdbIdentity> = modules
        .iter()
        .map(|module| module.pdb.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let cache_root = cache_root.to_path_buf();

    let worker_report = Arc::clone(&report);
    thread::spawn(move || {
        run_prefetch(&unique, &cache_root, &worker_report);
        let _ = sender.send(());
    });

    let finished = receiver.recv_timeout(timeout).is_ok();
    let mut snapshot = report.lock().expect("prefetch report lock").clone();
    snapshot.timed_out = !finished;
    snapshot
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Guid;

    #[test]
    fn prefetch_skips_existing_cache_entry() {
        let temp =
            std::env::temp_dir().join(format!("symbol_finder_prefetch_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).expect("temp dir");

        let pdb = PdbIdentity {
            pdb_name: "test.pdb".to_string(),
            guid: Guid {
                data1: 1,
                data2: 2,
                data3: 3,
                data4: [4, 5, 6, 7, 8, 9, 10, 11],
            },
            age: 1,
            signature: "TESTSIG".to_string(),
        };

        let cached = cached_pdb_path(&pdb, &temp);
        std::fs::create_dir_all(cached.parent().expect("parent")).expect("mkdir");
        std::fs::write(&cached, b"fake pdb").expect("write");

        let module = ModuleRecord {
            image_path: "test.dll".to_string(),
            base: 0x1000,
            size: 0x1000,
            module_prefix: "test".to_string(),
            pdb: pdb.clone(),
        };

        let report = prefetch_pdbs(&[module], &temp);
        assert_eq!(report.already_cached, 1);
        assert_eq!(report.downloaded, 0);
        assert_eq!(report.failed, 0);

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn prefetch_treats_pdb_names_differing_in_case_as_one() {
        let temp = std::env::temp_dir().join(format!(
            "symbol_finder_prefetch_case_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp);

        let make = |name: &str| PdbIdentity {
            pdb_name: name.to_string(),
            guid: Guid {
                data1: 1,
                data2: 2,
                data3: 3,
                data4: [0; 8],
            },
            age: 1,
            signature: "TESTSIG".to_string(),
        };
        let lower = make("test.pdb");
        let upper = make("TEST.pdb");
        let cached = cached_pdb_path(&lower, &temp);
        assert_eq!(cached, cached_pdb_path(&upper, &temp));
        std::fs::create_dir_all(cached.parent().expect("parent")).expect("mkdir");
        std::fs::write(&cached, b"fake pdb").expect("write");

        let report = prefetch_identities(&[lower, upper], &temp);
        assert_eq!(report.already_cached, 1);
        assert_eq!(report.failed, 0);

        let _ = std::fs::remove_dir_all(&temp);
    }

    #[test]
    fn prefetch_reports_typed_failure_per_pdb() {
        use crate::error::{DownloadError, DownloadErrorKind};

        let temp = std::env::temp_dir().join(format!(
            "symbol_finder_prefetch_fail_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&temp);
        std::fs::create_dir_all(&temp).expect("temp dir");
        // A cache root that is a regular file: creating the PDB directory fails locally,
        // before any network request.
        let bad_root = temp.join("not_a_dir");
        std::fs::write(&bad_root, b"x").expect("write");

        let pdb = PdbIdentity {
            pdb_name: "test.pdb".to_string(),
            guid: Guid {
                data1: 1,
                data2: 2,
                data3: 3,
                data4: [0; 8],
            },
            age: 1,
            signature: "TESTSIG".to_string(),
        };
        let report = prefetch_identities(&[pdb.clone()], &bad_root);
        assert_eq!(report.downloaded, 0);
        assert_eq!(report.failed, 1);
        assert!(!report.timed_out);
        let failure = &report.failures[0];
        assert_eq!(failure.pdb, pdb);
        assert!(matches!(failure.error, DownloadError::Io(_)));
        assert_eq!(failure.error.kind(), DownloadErrorKind::Other);
        assert_eq!(
            failure.to_string(),
            format!("test.pdb (TESTSIG): {}", failure.error)
        );

        let _ = std::fs::remove_dir_all(&temp);
    }
}
