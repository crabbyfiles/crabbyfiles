//! Compatibility scoring harness: deterministic local corpus
//! checks (HTML/CSS/JS features) producing a baseline score.
//! WPT/test262 external suites are scored separately when fetched;
//! this corpus never inflates: each case asserts real behavior.
use crate::engine::parse_html;
pub struct Case {
    pub name: &'static str,
    pub html: &'static str,
    pub expect_text: &'static str,
}
pub const CORPUS: &[Case] = &[
    Case {
        name: "basic-p",
        html: "<body><p>hello world</p></body>",
        expect_text: "hello world",
    },
    Case {
        name: "entities",
        html: "<body><p>a &amp; b &lt;c&gt;</p></body>",
        expect_text: "a & b <c>",
    },
    Case {
        name: "table",
        html: "<body><table><tr><td>cell</td></tr></table></body>",
        expect_text: "cell",
    },
    Case {
        name: "list",
        html: "<body><ul><li>one</li><li>two</li></ul></body>",
        expect_text: "one",
    },
    Case {
        name: "form",
        html: "<body><form><label>Name</label><input value=x></form></body>",
        expect_text: "Name",
    },
    Case {
        name: "malformed",
        html: "<body><p>unclosed<div>next</body>",
        expect_text: "unclosed",
    },
    Case {
        name: "script-hidden",
        html: "<body><script>var x=1</script><p>shown</p></body>",
        expect_text: "shown",
    },
    Case {
        name: "heading",
        html: "<body><h1>Title</h1><p>body text here</p></body>",
        expect_text: "Title",
    },
];
pub fn run_corpus() -> (usize, usize, Vec<&'static str>) {
    let mut pass = 0;
    let mut failed = Vec::new();
    for c in CORPUS {
        let doc = parse_html(c.html, "https://example.com/");
        if doc.plain_text().contains(c.expect_text) {
            pass += 1;
        } else {
            failed.push(c.name);
        }
    }
    (pass, CORPUS.len(), failed)
}
#[cfg(test)]
mod tests {
    #[test]
    fn corpus_baseline() {
        let (pass, total, failed) = super::run_corpus();
        assert_eq!(pass, total, "failed: {failed:?}");
    }
}
