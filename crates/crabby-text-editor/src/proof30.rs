//! Proof round 30 seeded tests: hostile / false-ready depth.
//! Each test demonstrates a real pre-fix failure (verified by
//! running this module against the proof29 tree), except
//! assertions explicitly labelled as guards inside a test
//! that otherwise fails pre-fix. No wall-clock timing asserts.

#[cfg(test)]
mod tests {
    #[test]
    fn proof30_crdt_merge_state_gc_tombstone_anchor() {
        use crate::crdt::Crdt;
        // x inserted by 1, y anchored on x by 2, x deleted
        // by 1. Replica c syncs x+delete only and GCs the
        // tombstone; merging from a replica that still
        // holds the tombstone plus live y must not lose y:
        // pre-fix the x insert read as Duplicate (frontier)
        // and y was refused as anchored on a seen-but-absent
        // element, silently, on every re-merge.
        let mut a = Crdt::new(1);
        let x = a.insert_local(0, "x").unwrap();
        let mut b = Crdt::new(2);
        b.integrate(x[0]);
        let y = b.insert_local(1, "y").unwrap();
        let del = a.delete_local(0).unwrap();
        let mut c = Crdt::new(3);
        c.integrate(x[0]);
        c.integrate(del);
        let vv = c.version_vector();
        assert_eq!(c.collect_garbage(&[vv]), 1);
        let mut s = Crdt::new(4);
        s.integrate(x[0]);
        s.integrate(y[0]);
        s.integrate(del);
        assert_eq!(s.text(), "y");
        c.merge_state(&s);
        assert_eq!(c.text(), "y");
        // Re-merge is a stable no-op, not a second loss.
        c.merge_state(&s);
        assert_eq!(c.text(), "y");
    }

    #[test]
    fn proof30_crdt_merge_state_gc_chain_anchors() {
        use crate::crdt::Crdt;
        // Two GC'd tombstones in a chain, live grandchild
        // anchored on the inner one.
        let mut a = Crdt::new(1);
        let xy = a.insert_local(0, "xy").unwrap();
        let mut b = Crdt::new(2);
        for op in &xy {
            b.integrate(*op);
        }
        let z = b.insert_local(2, "z").unwrap();
        let d1 = a.delete_local(0).unwrap();
        let d2 = a.delete_local(0).unwrap();
        let mut c = Crdt::new(3);
        for op in xy.iter().chain([&d1, &d2]) {
            c.integrate(*op);
        }
        let vv = c.version_vector();
        assert_eq!(c.collect_garbage(&[vv.clone()]), 1);
        assert_eq!(c.collect_garbage(&[vv]), 1);
        assert_eq!(c.stats().elements, 0);
        let mut s = Crdt::new(4);
        for op in xy.iter().chain([&z[0], &d1, &d2]) {
            s.integrate(*op);
        }
        assert_eq!(s.text(), "z");
        c.merge_state(&s);
        assert_eq!(c.text(), "z");
    }

    #[test]
    fn proof30_crdt_merge_state_live_anchor_not_resurrected() {
        use crate::crdt::Crdt;
        // Source has not seen the delete: its x is live.
        // Restoring x as live would resurrect deleted text,
        // so y stays refused (fail-closed) until the source
        // learns the delete; then a re-merge must recover y
        // instead of losing it permanently.
        let mut a = Crdt::new(1);
        let x = a.insert_local(0, "x").unwrap();
        let mut b = Crdt::new(2);
        b.integrate(x[0]);
        let y = b.insert_local(1, "y").unwrap();
        let del = a.delete_local(0).unwrap();
        let mut c = Crdt::new(3);
        c.integrate(x[0]);
        c.integrate(del);
        let vv = c.version_vector();
        assert_eq!(c.collect_garbage(&[vv]), 1);
        let mut s = Crdt::new(4);
        s.integrate(x[0]);
        s.integrate(y[0]);
        c.merge_state(&s);
        assert_eq!(c.text(), "", "deleted x resurrected");
        s.integrate(del);
        c.merge_state(&s);
        assert_eq!(c.text(), "y");
    }

    #[test]
    fn proof30_merge3_ending_only_change_preserved() {
        use crate::merge3::{merge3, MergeOptions};
        // Ours changes only b's ending LF -> CRLF; theirs
        // edits c. The line diff saw no ours hunk, so the
        // ending change was silently dropped, clean.
        let out = merge3(
            "a\nb\nc\n",
            "a\nb\r\nc\n",
            "a\nb\nC\n",
            &MergeOptions::default(),
        )
        .unwrap();
        assert!(out.is_clean(), "{out:?}");
        assert_eq!(out.text, "a\nb\r\nC\n");
    }

    #[test]
    fn proof30_merge3_ending_only_same_line_content() {
        use crate::merge3::{merge3, MergeOptions};
        // Ours changes only b's ending; theirs rewrites b's
        // content keeping LF. Both changes apply.
        let out = merge3(
            "a\nb\nc\n",
            "a\nb\r\nc\n",
            "a\nB\nc\n",
            &MergeOptions::default(),
        )
        .unwrap();
        assert!(out.is_clean(), "{out:?}");
        assert_eq!(out.text, "a\nB\r\nc\n");
        // Mirror: theirs ending-only, ours content.
        let out = merge3(
            "a\nb\nc\n",
            "a\nB\nc\n",
            "a\nb\r\nc\n",
            &MergeOptions::default(),
        )
        .unwrap();
        assert!(out.is_clean(), "{out:?}");
        assert_eq!(out.text, "a\nB\r\nc\n");
    }

    #[test]
    fn proof30_merge3_ending_only_both_sides() {
        use crate::merge3::{merge3, MergeOptions};
        // Both sides make the same ending-only change to b;
        // theirs also edits c. The shared change survives.
        let out = merge3(
            "a\nb\nc\n",
            "a\nb\r\nc\n",
            "a\nb\r\nC\n",
            &MergeOptions::default(),
        )
        .unwrap();
        assert!(out.is_clean(), "{out:?}");
        assert_eq!(out.text, "a\nb\r\nC\n");
        // Opposite ending-only changes on different lines
        // of a mixed base both apply.
        let out = merge3(
            "a\r\nb\nc\r\n",
            "a\nb\nc\r\n",
            "a\r\nb\r\nc\r\n",
            &MergeOptions::default(),
        )
        .unwrap();
        assert!(out.is_clean(), "{out:?}");
        assert_eq!(out.text, "a\nb\r\nc\r\n");
    }

    #[test]
    fn proof30_merge3_partial_conversion_not_overreaching() {
        use crate::merge3::{merge3, MergeOptions};
        // Ours converted a and b to CRLF but deliberately
        // left c LF; majority conversion rewrote c too.
        let out = merge3(
            "a\nb\nc\n",
            "a\r\nb\r\nc\n",
            "a\nb\nC\n",
            &MergeOptions::default(),
        )
        .unwrap();
        assert!(out.is_clean(), "{out:?}");
        assert_eq!(out.text, "a\r\nb\r\nC\n");
        // Conflict hoisting must not swallow an ending
        // change on the shared hoisted line.
        let out = merge3(
            "p\r\na\r\nq\r\n",
            "P\r\nX\r\nq\r\n",
            "P\nY\r\nq\r\n",
            &MergeOptions::default(),
        )
        .unwrap();
        assert!(!out.is_clean(), "{out:?}");
        assert!(out.text.contains("P\n"), "{out:?}");
    }

    #[test]
    fn proof30_xml_external_dtd_entities() {
        use crate::structured::check_xml;
        // Entity Declared WFC does not apply with an
        // external subset (and no standalone="yes"): the
        // entity may be declared in the external DTD.
        assert!(check_xml("<!DOCTYPE r SYSTEM \"r.dtd\"><r>&ext;</r>").valid);
        assert!(check_xml(
            "<!DOCTYPE r PUBLIC \"-//X//DTD//EN\" \"r.dtd\"><r a=\"&ext;\"/>"
        )
        .valid);
        assert!(
            check_xml("<!DOCTYPE r [<!ENTITY % pe SYSTEM \"pe.dtd\"> %pe;]><r>&ext;</r>")
                .valid
        );
        // Guards: standalone="yes" and internal-only subsets
        // still require declaration.
        assert!(!check_xml(
            "<?xml version=\"1.0\" standalone=\"yes\"?><!DOCTYPE r SYSTEM \"r.dtd\"><r>&ext;</r>"
        )
        .valid);
        assert!(!check_xml("<!DOCTYPE r [<!ENTITY a \"x\">]><r>&ext;</r>").valid);
        assert!(!check_xml("<r>&ext;</r>").valid);
    }

    #[test]
    fn proof30_xml_subset_not_substring_scanned() {
        use crate::structured::check_xml;
        // A declaration inside a comment is not a
        // declaration; subset garbage is not valid.
        assert!(
            !check_xml("<!DOCTYPE r [<!-- <!ENTITY fake \"x\"> -->]><r>&fake;</r>").valid
        );
        assert!(!check_xml("<!DOCTYPE r [<!ENTITY fake>]><r>&fake;</r>").valid);
        assert!(!check_xml("<!DOCTYPE r [ $$$ ]><r/>").valid);
        assert!(!check_xml("<!DOCTYPE r [<!ELEMENT>]><r/>").valid);
        // Brackets and '>' inside quoted literals are data.
        assert!(check_xml("<!DOCTYPE r [<!ENTITY x \"[\">]><r>&x;</r>").valid);
        assert!(check_xml("<!DOCTYPE r [<!ENTITY x \"]\">]><r>&x;</r>").valid);
        assert!(check_xml("<!DOCTYPE r SYSTEM \"a>b\"><r/>").valid);
        // Guard: a real declaration still works.
        assert!(check_xml("<!DOCTYPE r [<!ENTITY x \"y\">]><r>&x;</r>").valid);
    }

    #[test]
    fn proof30_xml_entity_kind_rules() {
        use crate::structured::check_xml;
        // No Recursion (direct and indirect).
        assert!(!check_xml("<!DOCTYPE r [<!ENTITY x \"&x;\">]><r>&x;</r>").valid);
        assert!(
            !check_xml("<!DOCTYPE r [<!ENTITY x \"&y;\"><!ENTITY y \"&x;\">]><r>&x;</r>")
                .valid
        );
        // Unparsed entity may not be referenced in content.
        assert!(!check_xml(
            "<!DOCTYPE r [<!ENTITY img SYSTEM \"x.gif\" NDATA gif>]><r>&img;</r>"
        )
        .valid);
        // External entity may not be referenced in an
        // attribute value; internal '<' neither.
        assert!(!check_xml("<!DOCTYPE r [<!ENTITY x SYSTEM \"x.txt\">]><r a=\"&x;\"/>").valid);
        assert!(!check_xml("<!DOCTYPE r [<!ENTITY x \"<\">]><r a=\"&x;\"/>").valid);
        // Guards: external in content, internal in attribute.
        assert!(check_xml("<!DOCTYPE r [<!ENTITY x SYSTEM \"x.txt\">]><r>&x;</r>").valid);
        assert!(check_xml("<!DOCTYPE r [<!ENTITY x \"y\">]><r a=\"&x;\"/>").valid);
    }

    #[test]
    fn proof30_xml_long_declared_entity_name() {
        use crate::structured::check_xml;
        // A declared name longer than the old 64-byte
        // reference window must still resolve.
        let name = "a".repeat(64);
        let doc = format!("<!DOCTYPE r [<!ENTITY {name} \"y\">]><r>&{name};</r>");
        assert!(check_xml(&doc).valid);
        // Long leading-zero character reference likewise.
        let doc = format!("<r>&#{}65;</r>", "0".repeat(100));
        assert!(check_xml(&doc).valid);
    }

    #[test]
    fn proof30_rope_delete_suffix_at_seam() {
        use crate::rope::Rope;
        // Deleting from a chunk seam to EOF left an empty
        // chunk among others, which validate() rejects.
        let mut r = Rope::from_str(&"a".repeat(12_000)).unwrap();
        r.delete(4096, 12_000);
        assert_eq!(r.len_bytes(), 4096);
        assert!(r.validate().is_ok(), "{:?}", r.validate());
        assert!(r.stats().smallest_chunk > 0);
        let mut r = Rope::from_str(&"a".repeat(12_000)).unwrap();
        r.replace(4096, 12_000, "").unwrap();
        assert!(r.validate().is_ok(), "{:?}", r.validate());
    }

    #[test]
    fn proof30_ot_insert_after_delete_at_cap() {
        use crate::ot::{OpBuilder, MAX_COMPONENTS};
        // Insert after a trailing Delete only reorders
        // (canonical Insert-before-Delete); at the
        // component cap it needs no new slot.
        let mut b = OpBuilder::new();
        for _ in 0..MAX_COMPONENTS / 2 {
            b.retain(1);
            b.delete(1);
        }
        b.insert("x");
        let op = b.build("a", 1).unwrap();
        assert_eq!(op.components().len(), MAX_COMPONENTS);
        assert!(op.validate().is_ok());
    }

    #[test]
    fn proof30_piecetable_original_bloat_reclaimed() {
        use crate::piecetable::PieceTable;
        // Dead original-buffer bytes were never reclaimed:
        // a 2-byte document pinned the whole 8 MiB buffer.
        let mut t = PieceTable::from_text(&"x".repeat(8 * 1024 * 1024)).unwrap();
        t.delete(0, 8 * 1024 * 1024 - 1);
        t.insert(1, "y").unwrap();
        assert_eq!(t.len_bytes(), 2);
        assert!(
            t.stats().retained_bytes < 4 * 1024 * 1024,
            "retained {}",
            t.stats().retained_bytes
        );
        assert!(t.validate().is_ok());
    }

    #[test]
    fn proof30_textrank_pagerank_work_bounded() {
        use crate::leap21::{summarize_textrank, SummaryOptions};
        // Path-graph sentences, damping at the cap: dense
        // PageRank ran the full 200 iterations over an
        // n x n matrix with no aggregate work budget.
        let mut text = String::new();
        for i in 0..500 {
            text.push_str(&format!("alpha{i} beta{i} alpha{}. ", i + 1));
        }
        let options = SummaryOptions {
            damping: 0.999,
            ..SummaryOptions::default()
        };
        let out = summarize_textrank(&text, &options).unwrap();
        assert_eq!(out.total_sentences, 500);
        assert!(out.iterations <= 80, "iterations {}", out.iterations);
    }

    #[test]
    fn proof30_snippet_placeholder_chain() {
        use crate::snippets::{expand, SnippetContext};
        // Forward-reference chain: one link propagated per
        // fixpoint pass, capped at 64 passes, so placeholders
        // 1..=35 silently expanded empty with no warning.
        let mut body = String::new();
        for i in 1..100 {
            body.push_str(&format!("${{{i}:${}}}", i + 1));
        }
        body.push_str("${100:foo}");
        let out = expand(&body, &SnippetContext::new());
        assert_eq!(out.text, "foo".repeat(100));
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    }

    #[test]
    fn proof30_snippet_transform_budget_not_double_charged() {
        use crate::snippets::{expand, SnippetContext};
        // One visible transform was charged three times
        // (collection, fixpoint confirm, final expansion)
        // and kept literal past the aggregate budget.
        let mut ctx = SnippetContext::new();
        ctx.set("V", "x".repeat(60_000));
        let out = expand("${1:${V/(.*)/$1/}}", &ctx);
        assert_eq!(out.text, "x".repeat(60_000));
        assert!(out.warnings.is_empty(), "{:?}", out.warnings);
    }

    #[test]
    fn proof30_snippet_regex_class_canonical_fold() {
        use crate::snippet_regex::apply_transform;
        // µ (U+00B5) and μ (U+03BC) share canonical Μ;
        // class matching missed it while literals matched.
        assert_eq!(
            apply_transform("[\u{03bc}]", "X", "i", "\u{00b5}").unwrap(),
            "X"
        );
        assert_eq!(
            apply_transform("[\u{03b8}]", "X", "i", "\u{03d1}").unwrap(),
            "X"
        );
        assert_eq!(
            apply_transform("[^\u{03bc}]", "X", "i", "\u{00b5}").unwrap(),
            "\u{00b5}"
        );
    }

    #[test]
    fn proof30_spell_stored_contractions_recognised() {
        use crate::spell::{check_text, Dictionary};
        // can't/won't stored whole were rewritten to
        // can/will before lookup and never recognised.
        let dict = Dictionary::from_words(["can't", "won't"]);
        assert!(dict.contains("can't"));
        assert!(dict.contains("won't"));
        assert!(check_text("can't won't", &dict).misspellings.is_empty());
    }

    #[test]
    fn proof30_spell_long_repeated_word() {
        use crate::spell::find_repeated_words;
        // Words over the lowercase-key cap compared as
        // empty keys: long repeats reported all-clear.
        let word = "a".repeat(300);
        let report = find_repeated_words(&format!("{word} {word}"));
        assert_eq!(report.repeats.len(), 1);
        assert!(!report.truncated);
    }

    #[test]
    fn proof30_spell_personal_word_at_base_cap() {
        use crate::spell::{Dictionary, UserDictionary, MAX_DICTIONARY_WORDS};
        // Personal words merged into a base already at cap
        // were silently dropped, then flagged.
        let words: Vec<String> = (0..MAX_DICTIONARY_WORDS)
            .map(|i| {
                let mut w = String::from("w");
                let mut n = i;
                for _ in 0..4 {
                    w.push(char::from(b'a' + (n % 26) as u8));
                    n /= 26;
                }
                w
            })
            .collect();
        let base = Dictionary::from_words(words.iter().map(String::as_str));
        let mut user = UserDictionary::new();
        assert!(user.add_personal("crabbyfiles"));
        assert!(user.check("crabbyfiles", &base).misspellings.is_empty());
    }

    #[test]
    fn proof30_undo_prune_preferred_child_fallback() {
        use crate::undo_tree::{UndoTree, ROOT};
        // Pruning the preferred child left preferred=None
        // despite a surviving sibling: redo falsely
        // reported nothing to redo.
        let mut t = UndoTree::new("hello", 0).unwrap();
        t.commit(5, "", " X", "x", 1).unwrap();
        let a = t.commit(7, "", " A", "a", 2).unwrap();
        t.undo().unwrap();
        t.commit(7, "", " B", "b", 3).unwrap();
        t.undo().unwrap();
        t.redo_to(a).unwrap();
        t.goto(ROOT).unwrap();
        t.commit(5, "", " M", "m", 4).unwrap();
        t.prune(4).unwrap();
        let x = t.search_labels("x", 1)[0];
        t.goto(x).unwrap();
        assert_eq!(t.redo().unwrap(), true);
        assert_eq!(t.text(), "hello X B");
    }

    #[test]
    fn proof30_undo_squash_preferred_child_kept() {
        use crate::undo_tree::{UndoTree, ROOT};
        // Squash rebuilt preferred_child as first child
        // off the current branch: redo took the wrong fork.
        let mut t = UndoTree::new("hello", 0).unwrap();
        t.commit(5, "", " X", "x", 1).unwrap();
        t.commit(7, "", " A", "a", 2).unwrap();
        t.undo().unwrap();
        let b = t.commit(7, "", " B", "b", 3).unwrap();
        t.undo().unwrap();
        t.redo_to(b).unwrap();
        t.goto(ROOT).unwrap();
        t.commit(5, "", " 1", "c1", 4).unwrap();
        t.commit(7, "", " 2", "c2", 5).unwrap();
        t.commit(9, "", " 3", "c3", 6).unwrap();
        t.squash().unwrap();
        let x = t.search_labels("x", 1)[0];
        t.goto(x).unwrap();
        assert_eq!(t.redo().unwrap(), true);
        assert_eq!(t.text(), "hello X B");
    }

    #[test]
    fn proof30_analysis_regex_preview_scan_charge() {
        // Replacement tokens expanding to nothing were
        // rescanned per match at zero charge against the
        // preview budget.
        let doc = crate::Document::from_path(
            std::path::PathBuf::from("notes.txt"),
            "a".repeat(20_000),
        );
        assert!(doc
            .preview_replace_all_regex("(a)|(b)", &"$2".repeat(500), true)
            .is_err());
        // Guard: same shape, few matches, still previews.
        let doc = crate::Document::from_path(std::path::PathBuf::from("notes.txt"), "a".into());
        assert!(doc
            .preview_replace_all_regex("(a)|(b)", &"$2".repeat(500), true)
            .is_ok());
    }

    #[test]
    fn proof30_regex_replace_scan_charge() {
        use crate::regex_nfa::Regex;
        // $9 with no groups expands to nothing; the
        // replacement was rescanned per match uncharged
        // (matches x replacement length unbounded).
        let re = Regex::new("a").unwrap();
        let text = "a".repeat(100_000);
        assert_eq!(re.replace_all(&text, &"$9".repeat(500)), text);
        // Guard: ordinary replace still works.
        assert_eq!(re.replace_all("banana", "o"), "bonono");
    }

    #[test]
    fn proof30_patience_over_cap_not_cloned() {
        use crate::patience::{patience_diff, MAX_DIFF_LINES};
        // Over-cap diffs cloned and stored every line:
        // the line cap bounded the algorithm, not memory.
        let old = "x\n".repeat(200_000);
        let new = "y\n".repeat(200_000);
        let d = patience_diff(&old, &new);
        assert!(d.coarse);
        assert!(d.old_lines.len() <= MAX_DIFF_LINES, "{}", d.old_lines.len());
        assert!(d.new_lines.len() <= MAX_DIFF_LINES, "{}", d.new_lines.len());
        assert!(d.ops.len() <= 2 * MAX_DIFF_LINES, "{}", d.ops.len());
    }
}
