//! Notes seventh-pass pinning tests: semantics of the
//! hash-counted tags, cached title sort, indexed ENEX/dedup
//! lookups and streamed normalisation must match the
//! previous linear/allocating implementations exactly.
use crabby_notes::dedup::{find_duplicates, normalize_tokens};
use crabby_notes::editing::EditorBuffer;
use crabby_notes::markdown::excerpt;
use crabby_notes::model::{normalize_tag, SortOrder, Store, View};
use crabby_notes::persist::slugify;
use crabby_notes::search::normalize_notebook_name;

#[test]
fn tag_counts_and_title_sort_unchanged() {
    let mut store = Store::new();
    let a = store.create_note("banana", "x", None, 100);
    let b = store.create_note("Apple", "x", None, 200);
    let c = store.create_note("cherry", "x", None, 300);
    store.add_tag(a, "work", 100);
    store.add_tag(b, "work", 200);
    store.add_tag(b, "home", 200);
    store.add_tag(c, "home", 300);
    assert_eq!(
        store.tag_counts(),
        vec![("home".to_string(), 2), ("work".to_string(), 2)]
    );
    let titles: Vec<&str> = store
        .list_sorted(&View::All, SortOrder::TitleAsc)
        .iter()
        .map(|n| n.title.as_str())
        .collect();
    assert_eq!(titles, ["Apple", "banana", "cherry"]);
    // Pinned still wins over title order.
    store.set_pinned(c, true);
    let titles: Vec<&str> = store
        .list_sorted(&View::All, SortOrder::TitleAsc)
        .iter()
        .map(|n| n.title.as_str())
        .collect();
    assert_eq!(titles, ["cherry", "Apple", "banana"]);
}

#[test]
fn normalisation_unchanged() {
    assert_eq!(normalize_tag("  #Work  Stuff "), "work-stuff");
    assert_eq!(normalize_tag("#ΟΣ"), "ος", "final sigma preserved");
    assert_eq!(normalize_tag("   "), "");
    assert_eq!(
        normalize_notebook_name("  My  Café Notes "),
        "my-café-notes"
    );
    assert_eq!(normalize_notebook_name("STRASSE"), "strasse");
    assert_eq!(slugify("Hello, World!"), "hello-world");
    assert_eq!(slugify("!!!"), "untitled-note");
    let long = slugify(&"word ".repeat(50));
    assert!(long.chars().count() <= 60, "{long}");
}

#[test]
fn excerpt_unchanged() {
    assert_eq!(
        excerpt("Hello   brave\nnew world", 100),
        "Hello brave new world"
    );
    assert_eq!(excerpt("Hello brave new world", 8), "Hello b…");
    assert_eq!(
        excerpt("# Heading\n\nBody text here", 100),
        "Body text here"
    );
}

#[test]
fn move_vertical_clamps_and_keeps_column() {
    // Reference: collect lines, clamp target, keep char column.
    fn reference(text: &str, cursor: usize, delta: i32) -> usize {
        let lines: Vec<&str> = text.split('\n').collect();
        let cur = text[..cursor].matches('\n').count();
        let line_start = text[..cursor].rfind('\n').map(|i| i + 1).unwrap_or(0);
        let col = text[line_start..cursor].chars().count();
        let target = (cur as i64 + i64::from(delta)).clamp(0, lines.len() as i64 - 1) as usize;
        if target == cur {
            return cursor;
        }
        let byte: usize = lines[..target].iter().map(|l| l.len() + 1).sum();
        byte + lines[target]
            .chars()
            .take(col)
            .map(|c| c.len_utf8())
            .sum::<usize>()
    }
    for text in [
        "one\ntwo three\nfour\n",
        "a\n\nlonger line here\nx",
        "single",
        "éé\nab\nççç",
        "\n\n\n",
    ] {
        for cursor in 0..=text.len() {
            if !text.is_char_boundary(cursor) {
                continue;
            }
            for delta in [-100, -2, -1, 0, 1, 2, 100] {
                let mut buffer = EditorBuffer::new(text);
                buffer.set_cursor(cursor);
                buffer.move_vertical(delta);
                assert_eq!(
                    buffer.cursor(),
                    reference(text, cursor, delta),
                    "{text:?} cursor {cursor} delta {delta}"
                );
            }
        }
    }
}

#[test]
fn dedup_exact_groups_unchanged() {
    let mut store = Store::new();
    let a = store.create_note("A", "the quick brown fox jumps", None, 100);
    let b = store.create_note("B", "The quick brown fox jumps!", None, 200);
    let _c = store.create_note("C", "entirely different content here now", None, 300);
    let d = store.create_note("D", "the quick brown fox jumps", None, 400);
    let report = find_duplicates(&store, 800).unwrap();
    assert_eq!(report.exact_groups.len(), 1, "{report:?}");
    let mut group = report.exact_groups[0].clone();
    group.sort_unstable();
    let mut want = vec![a, b, d];
    want.sort_unstable();
    assert_eq!(group, want);
    let (tokens, truncated) = normalize_tokens(&"x".repeat(500));
    assert!(!truncated);
    assert_eq!(tokens.len(), 1);
    assert_eq!(tokens[0].chars().count(), 64);
}
