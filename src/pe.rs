use crate::cache::msdl_signature;
use crate::types::{Guid, PdbIdentity};
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};

const IMAGE_DEBUG_TYPE_CODEVIEW: u32 = 2;
const RSDS_SIGNATURE: u32 = 0x5344_5352; // 'RSDS'
const DEBUG_DIRECTORY_INDEX: usize = 6;
const DEBUG_ENTRY_SIZE: usize = 28;
const SECTION_HEADER_SIZE: usize = 40;
/// Number of leading bytes read to locate the PE optional header.
const HEADER_PROBE_BYTES: u64 = 64 * 1024;
const FILE_HEADER_SIZE: usize = 20;
const OPTIONAL_MAGIC_PE32: u16 = 0x10B;
const OPTIONAL_MAGIC_PE32_PLUS: u16 = 0x20B;
/// `SizeOfImage` sits at the same offset in the PE32 and PE32+ optional headers.
const SIZE_OF_IMAGE_OFFSET: usize = 56;

#[derive(Debug, thiserror::Error)]
pub enum PeError {
    #[error("failed to read PE file: {0}")]
    Io(#[from] std::io::Error),
    #[error("invalid PE file: {0}")]
    Invalid(&'static str),
    #[error("no CodeView debug entry")]
    NoCodeView,
}

/// Read the PDB identity (name, GUID, age, symbol-server signature) from the
/// CodeView (`RSDS`) debug directory entry of a PE32 or PE32+ file.
pub fn pdb_identity_from_pe(path: &Path) -> Result<PdbIdentity, PeError> {
    let data = fs::read(path).map_err(PeError::Io)?;
    parse_pdb_identity(&data)
}

/// `SizeOfImage` (the size the loader maps the image at) of a PE32 or PE32+ file.
///
/// The on-disk file length is not the mapped size (sections are aligned and `.bss`-style
/// sections have no file data), so it must not be used as a module size for address
/// containment. Only the first 64 KiB of the file are read; a header that does not fit in
/// them (an `e_lfanew` beyond that) is reported as invalid. A zero `SizeOfImage` is invalid.
pub fn pe_size_of_image(path: &Path) -> Result<u32, PeError> {
    let mut header = Vec::new();
    fs::File::open(path)?
        .take(HEADER_PROBE_BYTES)
        .read_to_end(&mut header)?;
    pe_size_of_image_from_bytes(&header)
}

/// [`pe_size_of_image`] on bytes already in memory (the start of a PE file; the DOS header,
/// NT headers and optional header must be included). Every read is bounds-checked.
pub fn pe_size_of_image_from_bytes(data: &[u8]) -> Result<u32, PeError> {
    if data.len() < 0x40 {
        return Err(PeError::Invalid("file too small"));
    }
    if data[0] != b'M' || data[1] != b'Z' {
        return Err(PeError::Invalid("missing DOS header"));
    }

    let e_lfanew = read_u32(data, 0x3C)? as usize;
    let nt_end = e_lfanew
        .checked_add(4)
        .ok_or(PeError::Invalid("invalid e_lfanew"))?;
    match data.get(e_lfanew..nt_end) {
        Some(signature) if signature == b"PE\0\0" => {}
        Some(_) => return Err(PeError::Invalid("missing PE signature")),
        None => return Err(PeError::Invalid("invalid e_lfanew")),
    }

    let optional_offset = nt_end
        .checked_add(FILE_HEADER_SIZE)
        .ok_or(PeError::Invalid("invalid e_lfanew"))?;
    match read_u16(data, optional_offset)? {
        OPTIONAL_MAGIC_PE32 | OPTIONAL_MAGIC_PE32_PLUS => {}
        _ => return Err(PeError::Invalid("unsupported PE magic")),
    }

    let size_offset = optional_offset
        .checked_add(SIZE_OF_IMAGE_OFFSET)
        .ok_or(PeError::Invalid("invalid e_lfanew"))?;
    match read_u32(data, size_offset)? {
        0 => Err(PeError::Invalid("zero SizeOfImage")),
        size => Ok(size),
    }
}

/// Expand PE inputs: files are kept as given (any extension); directories are
/// scanned for `*.dll`, `*.exe` and `*.sys` (case-insensitive), optionally
/// recursively. Results from a directory are sorted by path. Directories that
/// cannot be read are returned in the second element.
pub fn collect_pe_files(
    inputs: &[PathBuf],
    recursive: bool,
) -> (Vec<PathBuf>, Vec<(PathBuf, std::io::Error)>) {
    let mut files = Vec::new();
    let mut errors = Vec::new();
    for input in inputs {
        if input.is_dir() {
            let mut found = Vec::new();
            scan_dir(input, recursive, &mut found, &mut errors);
            found.sort();
            files.extend(found);
        } else {
            files.push(input.clone());
        }
    }
    (files, errors)
}

fn scan_dir(
    dir: &Path,
    recursive: bool,
    files: &mut Vec<PathBuf>,
    errors: &mut Vec<(PathBuf, std::io::Error)>,
) {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(e) => {
            errors.push((dir.to_path_buf(), e));
            return;
        }
    };
    for entry in entries {
        let entry = match entry {
            Ok(entry) => entry,
            Err(e) => {
                errors.push((dir.to_path_buf(), e));
                continue;
            }
        };
        let path = entry.path();
        let file_type = match entry.file_type() {
            Ok(t) => t,
            Err(e) => {
                errors.push((path, e));
                continue;
            }
        };
        if file_type.is_dir() {
            if recursive {
                scan_dir(&path, recursive, files, errors);
            }
        } else if has_pe_extension(&path) {
            files.push(path);
        }
    }
}

fn has_pe_extension(path: &Path) -> bool {
    path.extension()
        .and_then(|e| e.to_str())
        .map(|e| {
            e.eq_ignore_ascii_case("dll")
                || e.eq_ignore_ascii_case("exe")
                || e.eq_ignore_ascii_case("sys")
        })
        .unwrap_or(false)
}

fn parse_pdb_identity(data: &[u8]) -> Result<PdbIdentity, PeError> {
    if data.len() < 0x40 {
        return Err(PeError::Invalid("file too small"));
    }

    if data[0] != b'M' || data[1] != b'Z' {
        return Err(PeError::Invalid("missing DOS header"));
    }

    let e_lfanew = read_u32(data, 0x3C)? as usize;
    if e_lfanew
        .checked_add(0x18)
        .map_or(true, |end| end > data.len())
    {
        return Err(PeError::Invalid("invalid e_lfanew"));
    }

    if &data[e_lfanew..e_lfanew + 4] != b"PE\0\0" {
        return Err(PeError::Invalid("missing PE signature"));
    }

    let coff_offset = e_lfanew + 4;
    let section_count = read_u16(data, coff_offset + 2)? as usize;
    let optional_header_size = read_u16(data, coff_offset + 16)? as usize;
    let optional_offset = coff_offset + 20;
    let optional_end = optional_offset + optional_header_size;
    if optional_end > data.len() {
        return Err(PeError::Invalid("optional header out of range"));
    }

    let magic = read_u16(data, optional_offset)?;
    let (data_directory_offset, rva_count_offset) = match magic {
        0x010B => (optional_offset + 96, optional_offset + 92),
        0x020B => (optional_offset + 112, optional_offset + 108),
        _ => return Err(PeError::Invalid("unsupported PE magic")),
    };

    let debug_entry_offset = data_directory_offset + DEBUG_DIRECTORY_INDEX * 8;
    if debug_entry_offset + 8 > optional_end {
        return Err(PeError::NoCodeView);
    }
    let directory_count = read_u32(data, rva_count_offset)? as usize;
    if directory_count <= DEBUG_DIRECTORY_INDEX {
        return Err(PeError::NoCodeView);
    }

    let debug_dir_rva = read_u32(data, debug_entry_offset)?;
    let debug_dir_size = read_u32(data, debug_entry_offset + 4)? as usize;
    if debug_dir_rva == 0 || debug_dir_size < DEBUG_ENTRY_SIZE {
        return Err(PeError::NoCodeView);
    }

    let section_table_offset = optional_end;
    let debug_dir_offset = rva_to_offset(data, section_table_offset, section_count, debug_dir_rva)?;

    for index in 0..debug_dir_size / DEBUG_ENTRY_SIZE {
        let entry_offset = debug_dir_offset + index * DEBUG_ENTRY_SIZE;
        if entry_offset + DEBUG_ENTRY_SIZE > data.len() {
            break;
        }

        if read_u32(data, entry_offset + 12)? != IMAGE_DEBUG_TYPE_CODEVIEW {
            continue;
        }

        let size_of_data = read_u32(data, entry_offset + 16)?;
        let address_of_raw_data = read_u32(data, entry_offset + 20)?;
        let pointer_to_raw_data = read_u32(data, entry_offset + 24)?;
        if size_of_data < 24 {
            continue;
        }

        // PointerToRawData is a file offset; fall back to the RVA when it is absent.
        let cv_offset = if pointer_to_raw_data != 0 {
            pointer_to_raw_data as usize
        } else if address_of_raw_data != 0 {
            match rva_to_offset(
                data,
                section_table_offset,
                section_count,
                address_of_raw_data,
            ) {
                Ok(offset) => offset,
                Err(_) => continue,
            }
        } else {
            continue;
        };
        if cv_offset + 24 > data.len() {
            continue;
        }

        if read_u32(data, cv_offset)? != RSDS_SIGNATURE {
            continue;
        }

        let mut data4 = [0u8; 8];
        data4.copy_from_slice(&data[cv_offset + 12..cv_offset + 20]);
        let guid = Guid {
            data1: read_u32(data, cv_offset + 4)?,
            data2: read_u16(data, cv_offset + 8)?,
            data3: read_u16(data, cv_offset + 10)?,
            data4,
        };
        let age = read_u32(data, cv_offset + 20)?;

        let name_start = cv_offset + 24;
        let name_limit = data.len().min(cv_offset + size_of_data as usize);
        if name_start >= name_limit {
            continue;
        }
        let Some(name_len) = data[name_start..name_limit].iter().position(|&b| b == 0) else {
            continue;
        };
        let pdb_name =
            String::from_utf8_lossy(&data[name_start..name_start + name_len]).into_owned();
        if pdb_name.is_empty() {
            continue;
        }

        let pdb_name = normalize_pdb_name(&pdb_name);
        let signature = msdl_signature(&guid, age);
        return Ok(PdbIdentity {
            pdb_name,
            guid,
            age,
            signature,
        });
    }

    Err(PeError::NoCodeView)
}

/// Reduce the PDB path stored in CodeView (`kernel32.pdb`, or a build-machine path such as
/// `C:\build\out\foo.pdb`) to its file name and make sure it ends in `.pdb`. Both `\` and
/// `/` are separators on every host OS; the case of the name is preserved.
fn normalize_pdb_name(name: &str) -> String {
    let file_name = name
        .trim_end_matches(['/', '\\'])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(name);
    let bytes = file_name.as_bytes();
    if bytes.len() >= 4 && bytes[bytes.len() - 4..].eq_ignore_ascii_case(b".pdb") {
        file_name.to_string()
    } else {
        format!("{file_name}.pdb")
    }
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, PeError> {
    offset
        .checked_add(2)
        .and_then(|end| data.get(offset..end))
        .ok_or(PeError::Invalid("read past end"))
        .map(|slice| u16::from_le_bytes(slice.try_into().unwrap()))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, PeError> {
    offset
        .checked_add(4)
        .and_then(|end| data.get(offset..end))
        .ok_or(PeError::Invalid("read past end"))
        .map(|slice| u32::from_le_bytes(slice.try_into().unwrap()))
}

fn rva_to_offset(
    data: &[u8],
    section_table_offset: usize,
    section_count: usize,
    rva: u32,
) -> Result<usize, PeError> {
    for index in 0..section_count {
        let section_offset = section_table_offset + index * SECTION_HEADER_SIZE;
        if section_offset + SECTION_HEADER_SIZE > data.len() {
            break;
        }

        let virtual_size = read_u32(data, section_offset + 8)?;
        let virtual_address = read_u32(data, section_offset + 12)?;
        let size_of_raw_data = read_u32(data, section_offset + 16)?;
        let pointer_to_raw_data = read_u32(data, section_offset + 20)?;

        let span = virtual_size.max(size_of_raw_data);
        if rva >= virtual_address && rva < virtual_address.saturating_add(span) {
            let delta = rva - virtual_address;
            return Ok(pointer_to_raw_data as usize + delta as usize);
        }
    }

    if (rva as usize) < data.len() {
        return Ok(rva as usize);
    }

    Err(PeError::Invalid("RVA not mapped"))
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECTION_RVA: u32 = 0x1000;
    const SECTION_FILE_OFFSET: u32 = 0x400;
    const SECTION_SIZE: usize = 0x200;

    fn rsds_blob(age: u32, name: &str) -> Vec<u8> {
        let mut blob = b"RSDS".to_vec();
        blob.extend_from_slice(&0x534F_6156u32.to_le_bytes());
        blob.extend_from_slice(&0x2FA0u16.to_le_bytes());
        blob.extend_from_slice(&0x8033u16.to_le_bytes());
        blob.extend_from_slice(&[0xCC, 0xEC, 0xDB, 0xBD, 0x9E, 0x1D, 0x73, 0xC7]);
        blob.extend_from_slice(&age.to_le_bytes());
        blob.extend_from_slice(name.as_bytes());
        blob.push(0);
        blob
    }

    /// Minimal PE image: DOS header, NT headers, one section holding a debug
    /// directory with the given `(type, blob)` entries followed by the blobs.
    fn build_pe(pe32_plus: bool, entries: &[(u32, Vec<u8>)]) -> Vec<u8> {
        let opt_size: usize = if pe32_plus { 112 + 16 * 8 } else { 96 + 16 * 8 };
        let optional_offset = 0x40 + 4 + 20;
        let section_table = optional_offset + opt_size;
        let mut img = vec![0u8; SECTION_FILE_OFFSET as usize + SECTION_SIZE];

        img[0] = b'M';
        img[1] = b'Z';
        img[0x3C..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        img[0x40..0x44].copy_from_slice(b"PE\0\0");
        img[0x46..0x48].copy_from_slice(&1u16.to_le_bytes());
        img[0x54..0x56].copy_from_slice(&(opt_size as u16).to_le_bytes());

        let (magic, dd_off, count_off) = if pe32_plus {
            (0x020Bu16, optional_offset + 112, optional_offset + 108)
        } else {
            (0x010Bu16, optional_offset + 96, optional_offset + 92)
        };
        img[optional_offset..optional_offset + 2].copy_from_slice(&magic.to_le_bytes());
        img[count_off..count_off + 4].copy_from_slice(&16u32.to_le_bytes());
        if !entries.is_empty() {
            let dir = dd_off + 6 * 8;
            img[dir..dir + 4].copy_from_slice(&SECTION_RVA.to_le_bytes());
            let size = (entries.len() * DEBUG_ENTRY_SIZE) as u32;
            img[dir + 4..dir + 8].copy_from_slice(&size.to_le_bytes());
        }

        img[section_table + 8..section_table + 12]
            .copy_from_slice(&(SECTION_SIZE as u32).to_le_bytes());
        img[section_table + 12..section_table + 16].copy_from_slice(&SECTION_RVA.to_le_bytes());
        img[section_table + 16..section_table + 20]
            .copy_from_slice(&(SECTION_SIZE as u32).to_le_bytes());
        img[section_table + 20..section_table + 24]
            .copy_from_slice(&SECTION_FILE_OFFSET.to_le_bytes());

        let mut blob_off = entries.len() * DEBUG_ENTRY_SIZE;
        for (index, (typ, blob)) in entries.iter().enumerate() {
            let entry = SECTION_FILE_OFFSET as usize + index * DEBUG_ENTRY_SIZE;
            img[entry + 12..entry + 16].copy_from_slice(&typ.to_le_bytes());
            img[entry + 16..entry + 20].copy_from_slice(&(blob.len() as u32).to_le_bytes());
            img[entry + 20..entry + 24]
                .copy_from_slice(&(SECTION_RVA + blob_off as u32).to_le_bytes());
            img[entry + 24..entry + 28]
                .copy_from_slice(&(SECTION_FILE_OFFSET + blob_off as u32).to_le_bytes());
            let dst = SECTION_FILE_OFFSET as usize + blob_off;
            img[dst..dst + blob.len()].copy_from_slice(blob);
            blob_off += blob.len();
        }
        img
    }

    fn assert_identity(id: &PdbIdentity, age_hex: &str) {
        assert_eq!(id.pdb_name, "ntkrnlmp.pdb");
        assert_eq!(
            id.guid.to_braced_string(),
            "{534F6156-2FA0-8033-CCEC-DBBD9E1D73C7}"
        );
        assert_eq!(
            id.signature,
            format!("534F61562FA08033CCECDBBD9E1D73C7{age_hex}")
        );
    }

    #[test]
    fn parses_pe32_plus() {
        let img = build_pe(true, &[(2, rsds_blob(0x1A, "ntkrnlmp.pdb"))]);
        let id = parse_pdb_identity(&img).unwrap();
        assert_identity(&id, "1A");
        assert_eq!(id.age, 26);
    }

    #[test]
    fn parses_pe32() {
        let img = build_pe(false, &[(2, rsds_blob(1, "ntkrnlmp.pdb"))]);
        let id = parse_pdb_identity(&img).unwrap();
        assert_identity(&id, "1");
    }

    #[test]
    fn picks_codeview_among_multiple_entries() {
        let img = build_pe(
            true,
            &[
                (12, vec![0u8; 32]),
                (2, b"NB10aaaaaaaaaaaaaaaaaaaaaaaaaaaa\0".to_vec()),
                (13, vec![1u8; 16]),
                (2, rsds_blob(3, "ntkrnlmp.pdb")),
            ],
        );
        let id = parse_pdb_identity(&img).unwrap();
        assert_identity(&id, "3");
    }

    #[test]
    fn appends_pdb_extension_when_missing() {
        let img = build_pe(true, &[(2, rsds_blob(1, "foo"))]);
        assert_eq!(parse_pdb_identity(&img).unwrap().pdb_name, "foo.pdb");
    }

    #[test]
    fn missing_debug_directory_is_no_codeview() {
        for plus in [true, false] {
            let img = build_pe(plus, &[]);
            let err = parse_pdb_identity(&img).unwrap_err();
            assert!(matches!(err, PeError::NoCodeView));
            assert_eq!(err.to_string(), "no CodeView debug entry");
        }
    }

    #[test]
    fn debug_entries_without_codeview_are_rejected() {
        let img = build_pe(true, &[(12, vec![0u8; 32])]);
        assert!(matches!(parse_pdb_identity(&img), Err(PeError::NoCodeView)));
    }

    #[test]
    fn rejects_non_pe_data() {
        assert!(matches!(
            parse_pdb_identity(b"MZ"),
            Err(PeError::Invalid(_))
        ));
        let mut img = build_pe(true, &[(2, rsds_blob(1, "a.pdb"))]);
        img[0] = b'X';
        assert!(matches!(parse_pdb_identity(&img), Err(PeError::Invalid(_))));
        let mut img = build_pe(true, &[(2, rsds_blob(1, "a.pdb"))]);
        img[0x40] = b'X';
        assert!(matches!(parse_pdb_identity(&img), Err(PeError::Invalid(_))));
    }

    #[test]
    fn truncated_images_never_panic() {
        for plus in [true, false] {
            let img = build_pe(plus, &[(2, rsds_blob(1, "ntkrnlmp.pdb"))]);
            for len in 0..=img.len() {
                let _ = parse_pdb_identity(&img[..len]);
            }
        }
    }

    #[test]
    fn huge_e_lfanew_is_rejected() {
        let mut img = build_pe(true, &[(2, rsds_blob(1, "a.pdb"))]);
        img[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(parse_pdb_identity(&img), Err(PeError::Invalid(_))));
    }

    #[test]
    fn pdb_name_is_reduced_to_file_name_on_any_host() {
        for (raw, want) in [
            ("kernel32.pdb", "kernel32.pdb"),
            (r"C:\build\out\Foo.pdb", "Foo.pdb"),
            ("/home/ci/build/foo.pdb", "foo.pdb"),
            (r"..\..\evil", "evil.pdb"),
            ("UPPER.PDB", "UPPER.PDB"),
            ("noext", "noext.pdb"),
        ] {
            let img = build_pe(true, &[(2, rsds_blob(1, raw))]);
            assert_eq!(
                parse_pdb_identity(&img).unwrap().pdb_name,
                want,
                "raw name {raw:?}"
            );
        }
    }

    /// Reads the real kernel32.dll. Windows-only: skipped (with a note) when the file does
    /// not exist, e.g. on Linux or macOS.
    #[test]
    fn parses_system32_kernel32_when_present() {
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let path = Path::new(&system_root)
            .join("System32")
            .join("kernel32.dll");
        if !cfg!(windows) || !path.exists() {
            eprintln!("skipped: {} not available on this host", path.display());
            return;
        }

        let identity = pdb_identity_from_pe(&path).expect("kernel32 should have CodeView info");
        assert!(identity.pdb_name.to_ascii_lowercase().ends_with(".pdb"));
        assert!(identity.signature.len() >= 33);
        assert!(identity.signature.chars().all(|c| c.is_ascii_hexdigit()));
        assert!(identity.signature[..32]
            .chars()
            .all(|c| !c.is_ascii_lowercase()));
    }

    #[test]
    fn collects_pe_files_from_directory() {
        let root =
            std::env::temp_dir().join(format!("symbol_finder_pe_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let sub = root.join("sub");
        fs::create_dir_all(&sub).unwrap();
        for name in [
            "b.dll",
            "a.EXE",
            "c.sys",
            "notes.txt",
            "E.DLL",
            "f.Sys",
            "readme.dll.txt",
        ] {
            fs::write(root.join(name), b"x").unwrap();
        }
        fs::write(sub.join("d.dll"), b"x").unwrap();

        let (flat, errors) = collect_pe_files(&[root.clone()], false);
        assert!(errors.is_empty());
        let names: Vec<_> = flat
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap().to_string())
            .collect();
        assert_eq!(names, ["E.DLL", "a.EXE", "b.dll", "c.sys", "f.Sys"]);

        let (deep, _) = collect_pe_files(&[root.clone()], true);
        assert_eq!(deep.len(), 6);

        let explicit = root.join("notes.txt");
        let (single, _) = collect_pe_files(&[explicit.clone()], false);
        assert_eq!(single, vec![explicit]);

        let (_, errors) = collect_pe_files(&[root.join("missing")], false);
        assert!(errors.is_empty());

        let _ = fs::remove_dir_all(&root);
    }

    fn with_size_of_image(mut img: Vec<u8>, size: u32) -> Vec<u8> {
        let at = 0x40 + 4 + 20 + SIZE_OF_IMAGE_OFFSET;
        img[at..at + 4].copy_from_slice(&size.to_le_bytes());
        img
    }

    #[test]
    fn size_of_image_reads_pe32_and_pe32_plus() {
        for (plus, size) in [(true, 0x1A_2000u32), (false, 0x4000)] {
            let img = with_size_of_image(build_pe(plus, &[]), size);
            assert_eq!(pe_size_of_image_from_bytes(&img).unwrap(), size);
        }
    }

    #[test]
    fn size_of_image_rejects_malformed_headers() {
        for data in [&b""[..], &b"MZ"[..]] {
            assert!(matches!(
                pe_size_of_image_from_bytes(data),
                Err(PeError::Invalid(_))
            ));
        }

        let good = with_size_of_image(build_pe(true, &[]), 0x1000);

        let mut bad_dos = good.clone();
        bad_dos[0] = b'X';
        assert!(matches!(
            pe_size_of_image_from_bytes(&bad_dos),
            Err(PeError::Invalid("missing DOS header"))
        ));

        let mut bad_sig = good.clone();
        bad_sig[0x40] = b'X';
        assert!(matches!(
            pe_size_of_image_from_bytes(&bad_sig),
            Err(PeError::Invalid("missing PE signature"))
        ));

        // ROM images have no PE32/PE32+ optional header.
        let mut rom = good.clone();
        rom[0x58..0x5A].copy_from_slice(&0x107u16.to_le_bytes());
        assert!(matches!(
            pe_size_of_image_from_bytes(&rom),
            Err(PeError::Invalid("unsupported PE magic"))
        ));

        assert!(matches!(
            pe_size_of_image_from_bytes(&with_size_of_image(good, 0)),
            Err(PeError::Invalid("zero SizeOfImage"))
        ));
    }

    #[test]
    fn size_of_image_rejects_truncated_and_out_of_range_headers() {
        let img = with_size_of_image(build_pe(false, &[]), 0x1000);
        let size_end = 0x40 + 4 + 20 + SIZE_OF_IMAGE_OFFSET + 4;
        for len in 0..size_end {
            assert!(
                pe_size_of_image_from_bytes(&img[..len]).is_err(),
                "truncated to {len} bytes"
            );
        }
        assert_eq!(
            pe_size_of_image_from_bytes(&img[..size_end]).unwrap(),
            0x1000
        );

        let mut far = img;
        far[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(
            pe_size_of_image_from_bytes(&far),
            Err(PeError::Invalid(_))
        ));
    }

    #[test]
    fn size_of_image_reads_a_file_and_reports_missing_ones() {
        let dir =
            std::env::temp_dir().join(format!("symbol_finder_pe_size_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();

        let path = dir.join("image.dll");
        fs::write(&path, with_size_of_image(build_pe(true, &[]), 0x7000)).unwrap();
        assert_eq!(pe_size_of_image(&path).unwrap(), 0x7000);

        fs::write(dir.join("junk.dll"), b"not a pe").unwrap();
        assert!(matches!(
            pe_size_of_image(&dir.join("junk.dll")),
            Err(PeError::Invalid(_))
        ));
        assert!(matches!(
            pe_size_of_image(&dir.join("missing.dll")),
            Err(PeError::Io(_))
        ));

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn size_of_image_of_system32_kernel32_when_present() {
        let system_root = std::env::var("SystemRoot").unwrap_or_else(|_| "C:\\Windows".to_string());
        let path = Path::new(&system_root)
            .join("System32")
            .join("kernel32.dll");
        if !cfg!(windows) || !path.exists() {
            eprintln!("skipped: {} not available on this host", path.display());
            return;
        }
        assert!(pe_size_of_image(&path).expect("kernel32 has a PE header") > 0x1000);
    }
}
