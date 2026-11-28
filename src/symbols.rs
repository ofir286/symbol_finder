//! Per-image symbol table: every public, procedure and data symbol of a PDB read once and
//! answered with a binary search.
//!
//! [`find_symbol_by_rva`](crate::find_symbol_by_rva) reopens and walks the PDB on every call,
//! which is the right trade for a one-shot CLI query. A caller that resolves many addresses in
//! the same module (a tracer, a stack symbolizer) builds a [`SymbolTable`] once and calls
//! [`SymbolTable::lookup`] per address. Both paths share this one implementation, so they
//! always agree on the selection rules: the nearest symbol at or below the RVA, procedure
//! extents, public/procedure/data tie-break (data over procedure over public), first PDB
//! record wins among aliases at one address, and the end of the mapped image.

use crate::types::{SymbolAtRva, SymbolKindRank};
use pdb::FallibleIterator;
use std::fs::File;
use std::path::Path;

/// Page granularity the loader maps images with; the tail of the last page after the last
/// section's virtual size is still inside the mapped image.
const IMAGE_PAGE_SIZE: u64 = 0x1000;

/// Upper bound for an image RVA when the PDB carries no section headers (stripped or
/// minimal PDBs). 1 GiB is far above any real PE image, yet far below the 4 GiB RVA space,
/// so the "nearest symbol below" fallback cannot fabricate +0xfffxxxxx displacements.
const FALLBACK_MAX_IMAGE_RVA: u64 = 0x4000_0000;

#[derive(Clone, Copy)]
struct Entry {
    rva: u32,
    /// Extent of a procedure; 0 when the PDB records none.
    len: u32,
    kind: SymbolKindRank,
    name_start: u32,
    name_len: u32,
}

/// Symbols of one PDB, sorted by RVA (stable, so PDB stream order is kept among aliases).
///
/// Build it with [`SymbolTable::load`]; it is immutable afterwards and can be shared between
/// threads behind an `Arc`.
pub struct SymbolTable {
    entries: Vec<Entry>,
    /// All symbol names back to back; `Entry` stores offsets into it.
    names: String,
    /// Exclusive end of the mapped image.
    image_end: u64,
}

#[derive(Default)]
struct TableBuilder {
    entries: Vec<Entry>,
    names: String,
}

impl TableBuilder {
    fn push(&mut self, name: &str, rva: u32, kind: SymbolKindRank, len: Option<u32>) {
        let (Ok(name_start), Ok(name_len)) =
            (u32::try_from(self.names.len()), u32::try_from(name.len()))
        else {
            return;
        };
        if name_start.checked_add(name_len).is_none() {
            return;
        }
        self.names.push_str(name);
        self.entries.push(Entry {
            rva,
            len: len.unwrap_or(0),
            kind,
            name_start,
            name_len,
        });
    }

    fn finish(mut self, image_end: u64) -> SymbolTable {
        // Stable: aliases at one address keep their stream order.
        self.entries.sort_by_key(|entry| entry.rva);
        self.entries.shrink_to_fit();
        self.names.shrink_to_fit();
        SymbolTable {
            entries: self.entries,
            names: self.names,
            image_end,
        }
    }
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

/// Adds `symbol` to `builder` if it is a public, procedure or data symbol that starts at or
/// below `max_rva` (no bound when `None`).
fn collect_symbol(
    symbol: &pdb::Symbol<'_>,
    address_map: &pdb::AddressMap<'_>,
    max_rva: Option<u32>,
    builder: &mut TableBuilder,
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
        if max_rva.is_none_or(|max| rva.0 <= max) {
            builder.push(&name.to_string(), rva.0, kind, len);
        }
    }
}

impl SymbolTable {
    /// Read every public, procedure and data symbol of the PDB at `pdb_path`.
    pub fn load(pdb_path: &Path) -> pdb::Result<Self> {
        Self::load_bounded(pdb_path, None)
    }

    /// Like [`load`](Self::load), but keeps only symbols starting at or below `max_rva` and
    /// reads nothing beyond the section headers when `max_rva` is past the end of the image.
    /// The table answers [`lookup`](Self::lookup) identically for every target `<= max_rva`;
    /// used by the one-shot [`find_symbol_by_rva`](crate::find_symbol_by_rva) to avoid
    /// copying the names of symbols that cannot be selected.
    pub(crate) fn load_bounded(pdb_path: &Path, max_rva: Option<u32>) -> pdb::Result<Self> {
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

        let mut builder = TableBuilder::default();
        if max_rva.is_some_and(|max| u64::from(max) >= image_end) {
            return Ok(builder.finish(image_end));
        }

        {
            let symbol_table = pdb.global_symbols()?;
            let mut symbols = symbol_table.iter();
            while let Some(symbol) = symbols.next()? {
                collect_symbol(&symbol, &address_map, max_rva, &mut builder);
            }
        }

        if let Ok(dbi) = pdb.debug_information() {
            let mut modules = dbi.modules()?;
            while let Some(module) = modules.next()? {
                if let Some(info) = pdb.module_info(&module)? {
                    let mut symbols = info.symbols()?;
                    while let Some(symbol) = symbols.next()? {
                        collect_symbol(&symbol, &address_map, max_rva, &mut builder);
                    }
                }
            }
        }

        Ok(builder.finish(image_end))
    }

    /// Number of symbols in the table.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when the PDB held no usable symbol.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Exclusive end of the mapped image: the highest section end rounded up to a page
    /// (1 GiB when the PDB carries no section headers). RVAs at or beyond it never resolve.
    pub fn image_end(&self) -> u64 {
        self.image_end
    }

    /// Symbol covering `target_rva`: the one with the highest start at or below the target,
    /// ties broken by kind (data over procedure over public) and then PDB stream order. A
    /// procedure (and every symbol starting at the same address) stops matching at
    /// `start + len`; the search then falls back to the next symbol below. A target at or
    /// beyond [`image_end`](Self::image_end) matches nothing. O(log n) plus the size of the
    /// alias group at the chosen address.
    pub fn lookup(&self, target_rva: u32) -> Option<SymbolAtRva> {
        if u64::from(target_rva) >= self.image_end {
            return None;
        }

        let mut upper = self.entries.partition_point(|e| e.rva <= target_rva);
        while upper > 0 {
            let rva = self.entries[upper - 1].rva;
            let lower = self.entries[..upper].partition_point(|e| e.rva < rva);
            let group = &self.entries[lower..upper];

            let extent_end = group
                .iter()
                .filter(|e| e.len > 0)
                .map(|e| u64::from(e.rva) + u64::from(e.len))
                .max();
            if extent_end.is_none_or(|end| u64::from(target_rva) < end) {
                // Highest kind wins; the first record wins among equals.
                let best = group
                    .iter()
                    .reduce(|best, e| if e.kind > best.kind { e } else { best })?;
                let start = best.name_start as usize;
                let name = self.names[start..start + best.name_len as usize].to_string();
                return Some(SymbolAtRva {
                    displacement: target_rva - best.rva,
                    name,
                    rva: best.rva,
                    kind: best.kind,
                });
            }
            upper = lower;
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;
    use std::path::PathBuf;

    type Sym = (String, u32, SymbolKindRank, Option<u32>);

    fn sym(name: &str, rva: u32, kind: SymbolKindRank, len: Option<u32>) -> Sym {
        (name.to_string(), rva, kind, len)
    }

    fn table(symbols: &[Sym], image_end: u64) -> SymbolTable {
        let mut builder = TableBuilder::default();
        for (name, rva, kind, len) in symbols {
            builder.push(name, *rva, *kind, *len);
        }
        builder.finish(image_end)
    }

    fn pick(symbols: &[Sym], target: u32, image_end: u64) -> Option<(String, u32)> {
        table(symbols, image_end)
            .lookup(target)
            .map(|hit| (hit.name, hit.displacement))
    }

    /// Straightforward restatement of the selection rules (linear scan over every symbol),
    /// kept as the reference the binary search must agree with.
    fn reference(symbols: &[Sym], target: u32, image_end: u64) -> Option<(String, u32)> {
        if u64::from(target) >= image_end {
            return None;
        }
        let candidates: Vec<&Sym> = symbols.iter().filter(|s| s.1 <= target).collect();
        let mut extent_end: HashMap<u32, u64> = HashMap::new();
        for c in &candidates {
            if let Some(len) = c.3.filter(|&l| l > 0) {
                let end = u64::from(c.1) + u64::from(len);
                let slot = extent_end.entry(c.1).or_insert(end);
                *slot = (*slot).max(end);
            }
        }
        candidates
            .into_iter()
            .filter(|c| {
                extent_end
                    .get(&c.1)
                    .is_none_or(|&end| u64::from(target) < end)
            })
            .reduce(|best, c| {
                if (c.1, c.2) > (best.1, best.2) {
                    c
                } else {
                    best
                }
            })
            .map(|c| (c.0.clone(), target - c.1))
    }

    #[test]
    fn nearest_symbol_below_with_kind_tiebreak() {
        let symbols = [
            sym("pub_low", 0x100, SymbolKindRank::Public, None),
            sym("pub_high", 0x200, SymbolKindRank::Public, None),
            sym("proc_high", 0x200, SymbolKindRank::Procedure, Some(0x80)),
        ];
        assert_eq!(
            pick(&symbols, 0x210, 0x1000),
            Some(("proc_high".into(), 0x10))
        );
        assert_eq!(
            pick(&symbols, 0x1ff, 0x1000),
            Some(("pub_low".into(), 0xff))
        );
        assert_eq!(pick(&symbols, 0x50, 0x1000), None);
    }

    #[test]
    fn lookup_reports_rva_and_kind_of_the_chosen_symbol() {
        let symbols = [
            sym("p", 0x100, SymbolKindRank::Public, None),
            sym("d", 0x100, SymbolKindRank::Data, None),
        ];
        let hit = table(&symbols, 0x1000).lookup(0x108).unwrap();
        assert_eq!(hit.name, "d");
        assert_eq!(hit.rva, 0x100);
        assert_eq!(hit.displacement, 8);
        assert_eq!(hit.kind, SymbolKindRank::Data);
    }

    #[test]
    fn aliases_at_one_address_resolve_to_the_first_record() {
        let symbols = [
            sym("first_alias", 0x300, SymbolKindRank::Public, None),
            sym("second_alias", 0x300, SymbolKindRank::Public, None),
            sym("third_alias", 0x300, SymbolKindRank::Public, None),
        ];
        assert_eq!(
            pick(&symbols, 0x304, 0x1000),
            Some(("first_alias".into(), 4))
        );
    }

    #[test]
    fn address_beyond_a_procedure_falls_back_to_the_containing_symbol() {
        let symbols = [
            sym("section_start", 0x1000, SymbolKindRank::Public, None),
            sym("tiny_public", 0x1100, SymbolKindRank::Public, None),
            sym("tiny", 0x1100, SymbolKindRank::Procedure, Some(0x10)),
        ];
        // Inside the procedure: the procedure.
        assert_eq!(pick(&symbols, 0x110f, 0x4000), Some(("tiny".into(), 0xf)));
        // Past its end the procedure and the public alias at the same address stop matching.
        assert_eq!(
            pick(&symbols, 0x1110, 0x4000),
            Some(("section_start".into(), 0x110))
        );
        assert_eq!(pick(&symbols[1..], 0x1110, 0x4000), None);
    }

    #[test]
    fn address_past_the_end_of_the_image_is_not_found() {
        let symbols = [sym("thunk", 0x40, SymbolKindRank::Public, None)];
        assert_eq!(pick(&symbols, 0xFFFF_FFF0, 0x5000), None);
        assert_eq!(pick(&symbols, 0x7FFF_FFFF, 0x5000), None);
        assert_eq!(pick(&symbols, 0x5000, 0x5000), None);
        assert_eq!(
            pick(&symbols, 0x4fff, 0x5000),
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

    #[test]
    fn empty_table_resolves_nothing() {
        let empty = table(&[], 0x1000);
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);
        assert_eq!(empty.image_end(), 0x1000);
        assert!(empty.lookup(0x10).is_none());
    }

    #[test]
    fn lookup_matches_the_reference_selection_on_generated_symbols() {
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        let mut next = move |bound: u32| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            (state % u64::from(bound)) as u32
        };

        for _ in 0..200 {
            let count = 1 + next(40) as usize;
            let symbols: Vec<Sym> = (0..count)
                .map(|index| {
                    let kind = match next(3) {
                        0 => SymbolKindRank::Public,
                        1 => SymbolKindRank::Procedure,
                        _ => SymbolKindRank::Data,
                    };
                    let len =
                        (kind == SymbolKindRank::Procedure && next(4) != 0).then(|| next(0x40));
                    (format!("sym{index}"), next(0x40) * 0x10, kind, len)
                })
                .collect();
            for _ in 0..60 {
                let target = next(0x500);
                let image_end = if next(5) == 0 { 0x300 } else { 0x1000 };
                assert_eq!(
                    pick(&symbols, target, image_end),
                    reference(&symbols, target, image_end),
                    "symbols {symbols:?} target {target:#x} image_end {image_end:#x}",
                );
            }
        }
    }

    /// A PDB to compare against: `SYMBOL_FINDER_TEST_PDB`, else the first `*.pdb` in the
    /// symbol cache (`<root>/<name>/<signature>/<name>`). `None` skips the test; nothing is
    /// downloaded.
    fn available_pdb() -> Option<PathBuf> {
        if let Some(path) = std::env::var_os("SYMBOL_FINDER_TEST_PDB") {
            let path = PathBuf::from(path);
            return path.is_file().then_some(path);
        }
        let children = |dir: &Path| -> Vec<PathBuf> {
            std::fs::read_dir(dir)
                .map(|entries| entries.flatten().map(|entry| entry.path()).collect())
                .unwrap_or_default()
        };
        for name_dir in children(&crate::types::default_cache_root()) {
            for sig_dir in children(&name_dir) {
                for path in children(&sig_dir) {
                    let is_pdb = path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("pdb"));
                    if is_pdb && path.is_file() {
                        return Some(path);
                    }
                }
            }
        }
        None
    }

    #[test]
    fn table_reproduces_find_symbol_by_rva_on_a_real_pdb() {
        let Some(pdb_path) = available_pdb() else {
            eprintln!("skipped: no PDB available (set SYMBOL_FINDER_TEST_PDB)");
            return;
        };
        let table = SymbolTable::load(&pdb_path).expect("PDB loads");
        assert!(!table.is_empty());

        let end = u32::try_from(table.image_end().min(u64::from(u32::MAX))).unwrap();
        // Every one-shot lookup re-reads the whole PDB, so sample sparsely.
        let step = (end / 12).max(1);
        let mut targets: Vec<u32> = (0..end).step_by(step as usize).collect();
        let entry_step = (table.entries.len() / 8).max(1);
        for entry in table.entries.iter().step_by(entry_step) {
            targets.extend([
                entry.rva.saturating_sub(1),
                entry.rva,
                entry.rva.saturating_add(entry.len),
            ]);
        }
        targets.extend([0, 1, end.saturating_sub(1), end, end.saturating_add(0x1000)]);
        for target in targets {
            let one_shot = crate::find_symbol_by_rva(&pdb_path, target).expect("one-shot lookup");
            let cached = table.lookup(target);
            assert_eq!(
                cached.map(|h| (h.name, h.rva, h.displacement, h.kind)),
                one_shot.map(|h| (h.name, h.rva, h.displacement, h.kind)),
                "{} rva {target:#x}",
                pdb_path.display()
            );
        }
    }
}
