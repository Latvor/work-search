use crate::{model::*, path_spelling};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use tantivy::{
    collector::DocSetCollector,
    doc,
    query::{AllQuery, BooleanQuery, Occur, Query, TermQuery},
    schema::{Field, IndexRecordOption, STORED, STRING},
    Index, IndexReader, IndexWriter, ReloadPolicy, Term,
};

const MAX_GRAMS: usize = 65536;
const MAX_TOTAL_GRAMS: usize = 150_000_000;
pub struct Engine {
    _index: Index,
    reader: IndexReader,
    writer: IndexWriter,
    id: Field,
    grams: Field,
    root: Field,
    kind: Field,
    view: Field,
    pub records: HashMap<String, Record>,
    published_records: HashMap<String, Record>,
    grams_by_id: HashMap<String, usize>,
    fallback: HashSet<String>,
    published_fallback: HashSet<String>,
    pub text_bytes: u64,
    total_grams: usize,
    cap: u64,
    metadata_bytes: usize,
    metadata_by_id: HashMap<String, usize>,
}
pub fn key(r: &Record) -> String {
    format!("{}\u{0}{}", r.view, r.source_id)
}
fn trigrams(text: &str) -> HashSet<String> {
    let mut set = HashSet::new();
    let mut prev = Vec::with_capacity(3);
    for ch in text.chars() {
        prev.push(ch);
        if prev.len() == 3 {
            set.insert(prev.iter().collect());
            prev.remove(0);
            if set.len() > MAX_GRAMS {
                break;
            }
        }
    }
    set
}
fn filename(r: &Record) -> String {
    match &r.locator {
        Locator::Document { path, .. } => std::path::Path::new(path)
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into(),
        _ => String::new(),
    }
}
impl Engine {
    pub fn new(cap: u64) -> Result<Self> {
        let mut b = tantivy::schema::Schema::builder();
        let id = b.add_text_field("id", STRING | STORED);
        let grams = b.add_text_field("grams", STRING);
        let root = b.add_text_field("root", STRING);
        let kind = b.add_text_field("kind", STRING);
        let view = b.add_text_field("view", STRING);
        let index = Index::create_in_ram(b.build());
        let reader = index
            .reader_builder()
            .reload_policy(ReloadPolicy::Manual)
            .try_into()?;
        let writer = index.writer_with_num_threads(1, 15_000_000)?;
        Ok(Self {
            _index: index,
            reader,
            writer,
            id,
            grams,
            root,
            kind,
            view,
            records: HashMap::new(),
            published_records: HashMap::new(),
            grams_by_id: HashMap::new(),
            fallback: HashSet::new(),
            published_fallback: HashSet::new(),
            text_bytes: 0,
            total_grams: 0,
            cap,
            metadata_bytes: 0,
            metadata_by_id: HashMap::new(),
        })
    }
    pub fn upsert(&mut self, mut r: Record) -> Result<()> {
        if r.view != "index"
            || r.source_id.is_empty()
            || r.source_id.len() > 4096
            || r.revision.len() > 4096
            || r.text.len() as u64 > MAX_FILE
            || r.source.len() > 4096
            || r.instance.len() > 4096
            || r.supersedes.len() > 1024
            || r.supersedes.iter().any(|s| s.len() > 4096)
        {
            return Err("invalid neutral record bounds/view".into());
        }
        match (&r.kind[..], &r.locator) {
            ("document", Locator::Document { path, aliases, .. })
                if !path_spelling::secret(std::path::Path::new(path))
                    && !path_spelling::excluded(std::path::Path::new(path))
                    && aliases.iter().all(|a| {
                        let ap = std::path::Path::new(a);
                        !path_spelling::secret(ap) && !path_spelling::excluded(ap)
                    }) => {}
            ("ledger", Locator::Ledger { ledger: path, .. })
                if !path_spelling::secret(std::path::Path::new(path))
                    && !path_spelling::excluded(std::path::Path::new(path)) => {}
            (
                "session",
                Locator::Session {
                    session_id,
                    copy_id,
                    turn_id,
                },
            ) if r.source_id == "fixture-session"
                && copy_id == "fixture"
                && [session_id, copy_id, turn_id]
                    .iter()
                    .all(|s| !s.is_empty() && s.len() <= 512 && !s.contains(['/', '\\', ':'])) => {}
            _ => return Err("kind/locator policy mismatch".into()),
        }
        match &mut r.locator {
            Locator::Document { path, aliases, .. } => {
                *path = crate::path_spelling::cli_path(std::path::Path::new(path));
                for a in aliases {
                    *a = crate::path_spelling::cli_path(std::path::Path::new(a));
                }
            }
            Locator::Ledger { ledger, .. } => {
                *ledger = crate::path_spelling::cli_path(std::path::Path::new(ledger));
            }
            _ => {}
        }
        let k = key(&r);
        let metadata = r.source_id.len()
            + r.revision.len()
            + r.source.len()
            + r.instance.len()
            + r.kind.len()
            + r.root.len()
            + r.supersedes.iter().map(String::len).sum::<usize>()
            + serde_json::to_vec(&r.locator)?.len();
        let previous_metadata = self.metadata_by_id.get(&k).copied().unwrap_or(0);
        if metadata > 8192
            || self.metadata_bytes - previous_metadata + metadata > 128 * MIB as usize
        {
            return Err("record metadata admission cap".into());
        }
        if let Some(old) = self.records.get(&k) {
            if let (Locator::Ledger { seq: old_seq, .. }, Locator::Ledger { seq: new_seq, .. }) =
                (&old.locator, &r.locator)
            {
                if new_seq < old_seq {
                    return Ok(());
                }
            }
        }
        let mut grams = trigrams(&r.text);
        grams.extend(trigrams(&filename(&r)));
        let old_bytes = self
            .records
            .get(&k)
            .map(|v| v.text.len() as u64)
            .unwrap_or(0);
        let old_grams = self.grams_by_id.get(&k).copied().unwrap_or(0);
        let fallback = grams.len() > MAX_GRAMS;
        if fallback {
            grams = grams.into_iter().take(MAX_GRAMS).collect();
        }
        if self.text_bytes - old_bytes + r.text.len() as u64 > self.cap
            || self.total_grams - old_grams + grams.len() > MAX_TOTAL_GRAMS
            || (!self.records.contains_key(&k) && self.records.len() >= MAX_RECORDS)
        {
            return Err("RAM/admission bound: record not indexed".into());
        }
        self.writer.delete_term(Term::from_field_text(self.id, &k));
        let mut d = doc!(self.id=>k.clone(),self.root=>r.root.clone(),self.kind=>r.kind.clone(),self.view=>r.view.clone());
        for g in &grams {
            d.add_text(self.grams, g);
        }
        self.writer.add_document(d)?;
        self.text_bytes = self.text_bytes - old_bytes + r.text.len() as u64;
        self.total_grams = self.total_grams - old_grams + grams.len();
        self.grams_by_id.insert(k.clone(), grams.len());
        if fallback {
            self.fallback.insert(k.clone());
        } else {
            self.fallback.remove(&k);
        }
        self.metadata_by_id.insert(k.clone(), metadata);
        self.records.insert(k, r);
        self.metadata_bytes = self.metadata_bytes - previous_metadata + metadata;
        Ok(())
    }
    fn remove_working(&mut self, k: &str) {
        self.writer.delete_term(Term::from_field_text(self.id, k));
        self.fallback.remove(k);
        if let Some(r) = self.records.remove(k) {
            self.text_bytes -= r.text.len() as u64;
        }
        if let Some(g) = self.grams_by_id.remove(k) {
            self.total_grams -= g;
        }
        if let Some(m) = self.metadata_by_id.remove(k) {
            self.metadata_bytes -= m;
        }
    }
    pub fn delete(&mut self, id: &str, view: &str) {
        let k = format!("{view}\u{0}{id}");
        self.published_fallback.remove(&k);
        self.published_records.remove(&k);
        self.remove_working(&k);
    }
    fn publish_with<F>(&mut self, reload: F) -> Result<()>
    where
        F: FnOnce(&IndexReader) -> Result<()>,
    {
        self.writer.commit()?;
        reload(&self.reader)?;
        self.published_records = self.records.clone();
        self.published_fallback = self.fallback.clone();
        Ok(())
    }
    pub fn publish(&mut self) -> Result<()> {
        self.publish_with(|r| Ok(r.reload()?))
    }
    fn upsert_and_publish_with<F>(&mut self, r: Record, reload: F) -> Result<()>
    where
        F: FnOnce(&IndexReader) -> Result<()>,
    {
        let k = key(&r);
        let previous = self.records.get(&k).cloned();
        self.upsert(r)?;
        if let Err(err) = self.publish_with(reload) {
            self.remove_working(&k);
            if let Some(old) = previous {
                let _ = self.upsert(old);
            }
            return Err(err);
        }
        Ok(())
    }
    pub fn upsert_and_publish(&mut self, r: Record) -> Result<()> {
        self.upsert_and_publish_with(r, |reader| Ok(reader.reload()?))
    }
    fn delete_and_publish_with<F>(&mut self, id: &str, view: &str, reload: F) -> Result<()>
    where
        F: FnOnce(&IndexReader) -> Result<()>,
    {
        let k = format!("{view}\u{0}{id}");
        let prev_working = self.records.get(&k).cloned();
        let prev_published = self.published_records.get(&k).cloned();
        let prev_published_fallback = self.published_fallback.contains(&k);
        self.delete(id, view);
        if let Err(err) = self.publish_with(reload) {
            if let Some(old) = prev_working {
                let _ = self.upsert(old);
            }
            if let Some(old_pub) = prev_published {
                self.published_records.insert(k.clone(), old_pub);
                if prev_published_fallback {
                    self.published_fallback.insert(k);
                }
            }
            return Err(err);
        }
        Ok(())
    }
    pub fn delete_and_publish(&mut self, id: &str, view: &str) -> Result<()> {
        self.delete_and_publish_with(id, view, |reader| Ok(reader.reload()?))
    }
    pub fn query(
        &self,
        text: &str,
        kind: Option<&str>,
        root: Option<&str>,
        view: &str,
        limit: usize,
        status: &HashMap<String, RootStatus>,
    ) -> Result<Value> {
        if view != "index" || text.is_empty() || text.len() > 4096 || limit == 0 || limit > 1000 {
            return Err("query requires nonempty <=4096 bytes, view index, limit 1..1000".into());
        }
        if kind.is_some_and(|k| !matches!(k, "document" | "ledger" | "session")) {
            return Err("invalid kind".into());
        }
        let mut clauses: Vec<(Occur, Box<dyn Query>)> = vec![(
            Occur::Must,
            Box::new(TermQuery::new(
                Term::from_field_text(self.view, view),
                IndexRecordOption::Basic,
            )),
        )];
        for (v, f) in [(kind, self.kind), (root, self.root)] {
            if let Some(v) = v {
                clauses.push((
                    Occur::Must,
                    Box::new(TermQuery::new(
                        Term::from_field_text(f, v),
                        IndexRecordOption::Basic,
                    )),
                ));
            }
        }
        let mut query_grams: Vec<_> = trigrams(text).into_iter().collect();
        query_grams.sort();
        // A bounded subset of necessary terms narrows candidates safely; every
        // final hit still requires proof by the full literal substring.
        if query_grams.is_empty() {
            clauses.push((Occur::Must, Box::new(AllQuery)));
        }
        for gram in query_grams.into_iter().take(64) {
            clauses.push((
                Occur::Must,
                Box::new(TermQuery::new(
                    Term::from_field_text(self.grams, &gram),
                    IndexRecordOption::Basic,
                )),
            ));
        }
        let searcher = self.reader.searcher();
        let addresses = searcher.search(&BooleanQuery::new(clauses), &DocSetCollector)?;
        // Stored source bodies are deliberately absent from Tantivy; maps are bounded RAM-only.
        let mut hits = Vec::new();
        let mut seen = HashSet::new();
        let mut total = 0;
        let mut candidate_set = self.published_fallback.clone();
        for addr in addresses {
            let d: tantivy::TantivyDocument = searcher.doc(addr)?;
            use tantivy::schema::Value as _;
            if let Some(k) = d.get_first(self.id).and_then(|v| v.as_str()) {
                candidate_set.insert(k.to_owned());
            }
        }
        let mut candidates: Vec<String> = candidate_set.into_iter().collect();
        candidates.sort();
        // A prefix ending at the first LF cannot overlap itself. Check the suffix
        // without consuming potential starts on later lines.
        let (prefix, suffix) = text.split_at(text.find('\n').map_or(text.len(), |i| i + 1));
        for k in candidates {
            if !seen.insert(k.clone()) {
                continue;
            }
            let Some(r) = self.published_records.get(&k) else {
                continue;
            };
            if r.view != view
                || kind.is_some_and(|k| k != r.kind)
                || root.is_some_and(|s| s != r.root)
            {
                continue;
            }
            let stale = status.get(&r.root).map(|s| s.stale).unwrap_or(false);
            // The filename belongs at the base line, after any content hit on that line.
            let mut filename_slot = hits.len();
            let mut previous_offset = 0;
            let mut current_line = 0;
            let mut previous_line = None;
            for (offset, _) in r.text.match_indices(prefix) {
                if !suffix.is_empty() && !r.text[offset + prefix.len()..].starts_with(suffix) {
                    continue;
                }
                current_line += r.text[previous_offset..offset]
                    .bytes()
                    .filter(|c| *c == b'\n')
                    .count();
                previous_offset = offset;
                if previous_line == Some(current_line) {
                    continue;
                }
                previous_line = Some(current_line);
                if current_line == 0 {
                    filename_slot += 1;
                }
                let mut locator = r.locator.clone();
                if let Locator::Document { line, .. } = &mut locator {
                    *line += current_line;
                }
                total += 1;
                if hits.len() < limit {
                    hits.push(json!({"source_id":r.source_id,"kind":r.kind,"root":r.root,"locator":locator,"revision":r.revision,"view":r.view,"source":r.source,"supersedes":r.supersedes,"stale":stale,"match_type":"content"}));
                }
                if r.kind != "document" {
                    break;
                }
            }
            if filename(r).contains(text) {
                total += 1;
                if filename_slot < limit {
                    // A later content line may already occupy the last available slot.
                    if hits.len() == limit {
                        hits.pop();
                    }
                    hits.insert(filename_slot, json!({"source_id":r.source_id,"kind":r.kind,"root":r.root,"locator":r.locator,"revision":r.revision,"view":r.view,"stale":stale,"match_type":"filename"}));
                }
            }
        }
        Ok(
            json!({"hits":hits,"total":total,"truncated":total>limit,"roots":status.iter().map(|(id,s)|(id,json!({"stale":s.stale,"queued":s.queued,"watching":s.watching,"generation":s.generation,"gap_count":s.gaps.len()}))).collect::<HashMap<_,_>>(),"semantics":"case-sensitive literal substring; filename hits separately labelled"}),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rec(id: &str, text: &str) -> Record {
        Record {
            source_id: id.into(),
            kind: "document".into(),
            root: "r".into(),
            locator: Locator::Document {
                path: format!(concat!("D", ":/docs/{id}.md"), id = id),
                line: 1,
                aliases: vec![],
            },
            revision: "1".into(),
            view: "index".into(),
            text: text.into(),
            source: String::new(),
            instance: String::new(),
            supersedes: vec![],
        }
    }
    #[test]
    fn diverse_document_fallback_finds_tail_unicode_and_filename_with_filters() {
        let mut text = String::new();
        for n in 0..70_000 {
            text.push('a');
            text.push(char::from_u32(0x1000 + n / 300).unwrap());
            text.push(char::from_u32(0x2000 + n % 300).unwrap());
        }
        text.push_str("\nTAIL literal αβγ --consumer index\n");
        let mut e = Engine::new(8 * MIB).unwrap();
        e.upsert(rec("large-unicode-αβγ", &text)).unwrap();
        assert_eq!(e.fallback.len(), 1);
        e.publish().unwrap();
        for q in [
            "TAIL literal αβγ",
            "--consumer index",
            "large-unicode-αβγ.md",
        ] {
            assert_eq!(
                e.query(q, None, None, "index", 10, &HashMap::new())
                    .unwrap()["total"],
                1
            );
        }
        assert_eq!(
            e.query(
                "TAIL literal",
                None,
                Some("other"),
                "index",
                10,
                &HashMap::new()
            )
            .unwrap()["total"],
            0
        );
        e.upsert(rec("large-unicode-αβγ", "replacement")).unwrap();
        assert!(e.fallback.is_empty());
        e.publish().unwrap();
        assert_eq!(
            e.query("TAIL literal", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );
        e.delete("large-unicode-αβγ", "index");
        assert!(e.fallback.is_empty());
    }
    #[test]
    fn overlapping_multiline_hits_count_each_start_line_before_truncation() {
        let mut engine = Engine::new(MIB).unwrap();
        for (body, query, expected) in [
            ("a\na\na", "a\na", &[1, 2][..]),
            ("a\na\nab", "a\nab", &[2]),
            ("α\r\nα\r\nα\r\nα", "α\r\nα\r\nα", &[1, 2]),
            ("\n\n\n", "\n\n", &[1, 2]),
            ("aaa\naaa", "aa", &[1, 2]),
        ] {
            engine.upsert(rec("doc", body)).unwrap();
            engine.publish().unwrap();
            for limit in 1..=expected.len() {
                let result = engine
                    .query(query, None, None, "index", limit, &HashMap::new())
                    .unwrap();
                let lines: Vec<_> = result["hits"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .map(|hit| hit["locator"]["line"].as_u64().unwrap())
                    .collect();
                assert_eq!(lines, &expected[..limit], "{query:?} at limit {limit}");
                assert_eq!(result["total"], expected.len(), "{query:?}");
                assert_eq!(result["truncated"], limit < expected.len(), "{query:?}");
            }
        }
    }
    #[test]
    fn filename_hits_respect_line_order_before_truncation() {
        let mut engine = Engine::new(MIB).unwrap();
        engine
            .upsert(rec("a-needle", "first\nsecond\nneedle"))
            .unwrap();
        engine
            .upsert(rec("b-needle", "needle needle\nneedle"))
            .unwrap();
        engine.upsert(rec("c-needle", "unrelated")).unwrap();
        engine.publish().unwrap();

        let expected = [
            ("a-needle", 1, "filename"),
            ("a-needle", 3, "content"),
            ("b-needle", 1, "content"),
            ("b-needle", 1, "filename"),
            ("b-needle", 2, "content"),
            ("c-needle", 1, "filename"),
        ];
        for limit in 1..=expected.len() {
            let result = engine
                .query("needle", None, None, "index", limit, &HashMap::new())
                .unwrap();
            let hits: Vec<_> = result["hits"]
                .as_array()
                .unwrap()
                .iter()
                .map(|hit| {
                    (
                        hit["source_id"].as_str().unwrap(),
                        hit["locator"]["line"].as_u64().unwrap(),
                        hit["match_type"].as_str().unwrap(),
                    )
                })
                .collect();
            assert_eq!(hits, &expected[..limit], "limit={limit}");
            assert_eq!(result["total"], expected.len());
            assert_eq!(result["truncated"], limit < expected.len());
        }
    }
    #[test]
    fn two_engines_produce_identical_deterministic_prefix_on_truncation() {
        let mut e1 = Engine::new(8 * MIB).unwrap();
        let mut e2 = Engine::new(8 * MIB).unwrap();
        let mut corpus = vec![
            rec("doc-a", "needle line1\nother\nneedle line3"),
            rec("doc-b", "needle once"),
            rec("doc-needle-c", "needle content and filename"),
            rec("doc-d", "no match here"),
        ];
        // Give doc-a a lexicographically larger path than doc-b to prove prefix stability
        // holds even when locator paths sort differently from source_id.
        corpus[0].locator = Locator::Document {
            path: concat!("X", ":/docs/zzz-doc-a.md").into(),
            line: 1,
            aliases: vec![],
        };
        corpus[1].locator = Locator::Document {
            path: concat!("X", ":/docs/aaa-doc-b.md").into(),
            line: 1,
            aliases: vec![],
        };
        // Add a diverse-trigram fallback record to verify fallback + Tantivy union determinism.
        let mut fb = String::new();
        for n in 0..70_000 {
            fb.push('q');
            fb.push(char::from_u32(0x1000 + n / 300).unwrap());
            fb.push(char::from_u32(0x2000 + n % 300).unwrap());
        }
        fb.push_str("\nneedle fallback\n");
        corpus.push(rec("doc-fallback", &fb));

        for r in &corpus {
            e1.upsert(r.clone()).unwrap();
        }
        for r in corpus.iter().rev() {
            e2.upsert(r.clone()).unwrap();
        }
        assert_eq!(e1.fallback.len(), 1);
        assert_eq!(e2.fallback.len(), 1);
        e1.publish().unwrap();
        e2.publish().unwrap();

        let full1 = e1.query("needle", None, None, "index", 50, &HashMap::new()).unwrap();
        let full2 = e2.query("needle", None, None, "index", 50, &HashMap::new()).unwrap();
        assert_eq!(full1, full2, "two independent engines must produce identical full results");
        let full_hits = full1["hits"].as_array().unwrap();
        assert_eq!(full_hits.len(), 6);
        assert_eq!(full1["total"], 6);
        assert_eq!(full1["truncated"], false);

        for cap in 1..=6 {
            let b1 = e1.query("needle", None, None, "index", cap, &HashMap::new()).unwrap();
            let b2 = e2.query("needle", None, None, "index", cap, &HashMap::new()).unwrap();
            assert_eq!(b1, b2, "bounded results at limit={cap} must match across engines");
            assert_eq!(b1["total"], 6);
            assert_eq!(b1["truncated"], cap < 6);
            assert_eq!(
                b1["hits"].as_array().unwrap().as_slice(),
                &full_hits[..cap],
                "limit={cap} must be an exact prefix of full ordered hits"
            );
        }
    }
    #[test]
    fn common_prefix_terms_keep_exact_proof_and_normalize_neutral_paths() {
        let mut e = Engine::new(MIB).unwrap();
        let mut r = rec("a", "common prefix unique suffix");
        r.locator = Locator::Document {
            path: concat!(r"\\?\", "D", r":\docs\a.md").into(),
            line: 1,
            aliases: vec![],
        };
        e.upsert(r).unwrap();
        e.upsert(rec("b", "common prefix unrelated suffix"))
            .unwrap();
        e.publish().unwrap();
        let q = e
            .query(
                "common prefix unique suffix",
                None,
                None,
                "index",
                10,
                &HashMap::new(),
            )
            .unwrap();
        assert_eq!(q["total"], 1);
        assert_eq!(q["hits"][0]["locator"]["path"], concat!("D", ":/docs/a.md"));
        assert_eq!(
            e.query("common suffix", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );
    }
    #[test]
    fn literal_phrase_deletes_renames_and_view() {
        let mut e = Engine::new(MIB).unwrap();
        e.upsert(rec(
            "a",
            "first\nExact phrase and exact Phrase\nunicode αβγ",
        ))
        .unwrap();
        e.publish().unwrap();
        let q = e
            .query("Exact phrase", None, None, "index", 10, &HashMap::new())
            .unwrap();
        assert_eq!(q["total"], 1);
        assert_eq!(q["hits"][0]["locator"]["line"], 2);
        assert_eq!(
            e.query("αβγ", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            1
        );
        assert_eq!(
            e.query("x", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            1
        );
        assert!(e
            .upsert(Record {
                view: "decide".into(),
                ..rec("hidden", "hidden")
            })
            .is_err());
        assert!(e
            .query("hidden", None, None, "decide", 10, &HashMap::new())
            .is_err());
        e.delete("a", "index");
        e.upsert(rec("renamed", "replacement")).unwrap();
        e.publish().unwrap();
        assert_eq!(
            e.query("Exact phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );
        assert_eq!(
            e.query("renamed.md", None, None, "index", 10, &HashMap::new())
                .unwrap()["hits"][0]["match_type"],
            "filename"
        );
    }
    #[test]
    fn bounded_admission_preserves_old_revision() {
        let mut e = Engine::new(4).unwrap();
        e.upsert(rec("a", "old")).unwrap();
        assert!(e.upsert(rec("a", "too big")).is_err());
        assert_eq!(e.records["index\0a"].text, "old");
    }
    #[test]
    fn filters_sessions_and_secret_locator_rejection() {
        let mut e = Engine::new(MIB).unwrap();
        e.upsert(rec("a", "phrase")).unwrap();
        let mut r = rec("fixture-session", "phrase");
        r.kind = "session".into();
        r.locator = Locator::Session {
            session_id: "s".into(),
            copy_id: "fixture".into(),
            turn_id: "t".into(),
        };
        e.upsert(r.clone()).unwrap();
        let mut native = r.clone();
        native.source_id = "native-session".into();
        assert!(e.upsert(native).is_err());
        e.publish().unwrap();
        assert_eq!(
            e.query(
                "phrase",
                Some("session"),
                Some("r"),
                "index",
                10,
                &HashMap::new()
            )
            .unwrap()["total"],
            1
        );
        assert_eq!(
            e.query("phrase", None, Some("other"), "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );
        r.locator = Locator::Session {
            session_id: concat!("C", ":/native/session").into(),
            copy_id: "fixture".into(),
            turn_id: "t".into(),
        };
        assert!(e.upsert(r).is_err());
        let mut secret = rec("excluded", "excluded phrase");
        secret.locator = Locator::Document {
            path: concat!("D", ":/docs/parent-token/ordinary.md").into(),
            line: 1,
            aliases: vec![],
        };
        assert!(e.upsert(secret).is_err());
        assert_eq!(
            e.query("excluded phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );
    }

    #[test]
    fn aliases_failing_secret_or_excluded_policy_are_rejected() {
        let mut e = Engine::new(MIB).unwrap();
        for bad_alias in [
            concat!("X", ":/docs/.env.local"),
            concat!("X", ":/docs/secret-dir/a.md"),
            concat!("X", ":/docs/node_modules/a.md"),
            concat!("X", ":/docs/.git/a.md"),
        ] {
            let mut r = rec("aliased", "hello world");
            r.locator = Locator::Document {
                path: concat!("X", ":/docs/clean.md").into(),
                line: 1,
                aliases: vec![bad_alias.into()],
            };
            assert!(
                e.upsert(r).is_err(),
                "expected alias {bad_alias} to be rejected"
            );
        }
        let mut ok = rec("aliased-ok", "hello world");
        ok.locator = Locator::Document {
            path: concat!("X", ":/docs/clean.md").into(),
            line: 1,
            aliases: vec![concat!("X", ":/docs/link.md").into()],
        };
        e.upsert(ok).unwrap();
    }

    #[test]
    fn publication_boundary_isolates_uncommitted_upserts_fallbacks_and_deletes() {
        let mut e = Engine::new(8 * MIB).unwrap();
        // Uncommitted upsert is invisible until publish().
        e.upsert(rec("a", "alpha phrase")).unwrap();
        assert_eq!(
            e.query("alpha phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );
        e.publish().unwrap();
        assert_eq!(
            e.query("alpha phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            1
        );

        // Uncommitted fallback doc is also invisible until publish().
        let mut text = String::new();
        for n in 0..70_000 {
            text.push('a');
            text.push(char::from_u32(0x1000 + n / 300).unwrap());
            text.push(char::from_u32(0x2000 + n % 300).unwrap());
        }
        text.push_str("
FALLBACK_MARKER_PRE_PUBLISH
");
        e.upsert(rec("fb", &text)).unwrap();
        assert_eq!(e.fallback.len(), 1);
        assert_eq!(
            e.query("FALLBACK_MARKER_PRE_PUBLISH", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );
        e.publish().unwrap();
        assert_eq!(
            e.query("FALLBACK_MARKER_PRE_PUBLISH", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            1
        );

        // Delete is fail-closed immediate revocation (prevents stale/revoked ledger leaks before commit).
        e.delete("a", "index");
        assert_eq!(
            e.query("alpha phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );
        e.publish().unwrap();
        assert_eq!(
            e.query("alpha phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );
    }

    #[test]
    fn query_truncation_at_limit_is_deterministic_across_engines() {
        let mut first_hits = None;
        for _ in 0..5 {
            let mut e = Engine::new(MIB).unwrap();
            for id in ["doc-04", "doc-01", "doc-05", "doc-02", "doc-03"] {
                e.upsert(rec(id, "shared needle token")).unwrap();
            }
            e.publish().unwrap();
            let q = e
                .query("shared needle token", None, None, "index", 2, &HashMap::new())
                .unwrap();
            assert_eq!(q["total"], 5);
            let ids: Vec<String> = q["hits"]
                .as_array()
                .unwrap()
                .iter()
                .map(|h| h["source_id"].as_str().unwrap().to_owned())
                .collect();
            assert_eq!(ids, vec!["doc-01", "doc-02"]);
            if let Some(prev) = &first_hits {
                assert_eq!(*prev, ids);
            } else {
                first_hits = Some(ids);
            }
        }
    }

    #[test]
    fn failed_publish_rolls_back_new_upsert_before_subsequent_publish() {
        let mut e = Engine::new(8 * MIB).unwrap();
        let err = e
            .upsert_and_publish_with(rec("rejected", "rejected neutral phrase"), |_| {
                Err("simulated reload failure".into())
            })
            .unwrap_err();
        assert!(err.to_string().contains("simulated reload failure"));
        assert!(!e.records.contains_key("index\0rejected"));
        assert_eq!(e.text_bytes, 0);
        assert_eq!(e.total_grams, 0);
        assert_eq!(e.metadata_bytes, 0);
        assert_eq!(
            e.query("rejected neutral phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );

        // A later permitted delete of an unrelated absent key publishes cleanly
        // without promoting the previously rejected upsert.
        e.delete_and_publish("unrelated-absent", "index").unwrap();
        assert!(!e.records.contains_key("index\0rejected"));
        assert_eq!(
            e.query("rejected neutral phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );

        // Fallback-sized documents are also rolled back from working and fallback sets.
        let mut large = String::new();
        for n in 0..70_000 {
            large.push('z');
            large.push(char::from_u32(0x1000 + n / 300).unwrap());
            large.push(char::from_u32(0x2000 + n % 300).unwrap());
        }
        large.push_str("\nREJECTED_FALLBACK_TOKEN\n");
        assert!(e
            .upsert_and_publish_with(rec("rejected-fb", &large), |_| {
                Err("simulated reload failure".into())
            })
            .is_err());
        assert!(e.fallback.is_empty());
        assert!(!e.records.contains_key("index\0rejected-fb"));
        e.delete_and_publish("unrelated-absent", "index").unwrap();
        assert!(e.published_fallback.is_empty());
        assert_eq!(
            e.query("REJECTED_FALLBACK_TOKEN", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );
    }

    #[test]
    fn failed_publish_restores_previous_record_on_replacement_and_delete() {
        let mut e = Engine::new(MIB).unwrap();
        e.upsert_and_publish(rec("doc-1", "original committed phrase"))
            .unwrap();
        let bytes_before = e.text_bytes;
        let grams_before = e.total_grams;
        let meta_before = e.metadata_bytes;

        assert!(e
            .upsert_and_publish_with(rec("doc-1", "rejected replacement phrase"), |_| {
                Err("simulated reload failure".into())
            })
            .is_err());
        assert_eq!(e.records["index\0doc-1"].text, "original committed phrase");
        assert_eq!(e.text_bytes, bytes_before);
        assert_eq!(e.total_grams, grams_before);
        assert_eq!(e.metadata_bytes, meta_before);
        assert_eq!(
            e.query("original committed phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            1
        );
        assert_eq!(
            e.query("rejected replacement phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );

        // Subsequent unrelated publish keeps the original record and hides the rejected replacement.
        e.delete_and_publish("absent-other", "index").unwrap();
        assert_eq!(
            e.query("original committed phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            1
        );
        assert_eq!(
            e.query("rejected replacement phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );

        // A rejected neutral delete restores both published and working state.
        assert!(e
            .delete_and_publish_with("doc-1", "index", |_| {
                Err("simulated reload failure".into())
            })
            .is_err());
        assert_eq!(
            e.query("original committed phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            1
        );
        e.publish().unwrap();
        assert_eq!(
            e.query("original committed phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            1
        );

        // A succeeding delete removes the record cleanly.
        e.delete_and_publish("doc-1", "index").unwrap();
        assert_eq!(
            e.query("original committed phrase", None, None, "index", 10, &HashMap::new())
                .unwrap()["total"],
            0
        );
    }
}
