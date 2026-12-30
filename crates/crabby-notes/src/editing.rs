//! Cursor text editing for the Notes GUI: a small, dependency-free
//! buffer with char-boundary-safe cursor movement, line motions and
//! undo/redo. The GUI keeps one buffer per field (title, body) and
//! writes the result back into the [`crate::Store`] on every edit,
//! so the rendered markdown preview, search index and persistence
//! always see the same text the cursor is editing.
//!
//! Undo snapshots are whole-buffer (notes are small) and coalesce
//! consecutive single-character inserts/deletes into one step, so
//! Ctrl+Z undoes a typed word/run rather than one keystroke.

/// Maximum undo snapshots kept per buffer.
pub const MAX_UNDO: usize = 100;

/// Maximum total bytes of undo+redo snapshots per buffer.
/// Snapshots are whole-buffer, so the count cap alone lets a
/// near-cap (16 MiB) note body pin ~1.6 GiB across 100
/// snapshots; the byte budget drops the oldest steps first.
/// One snapshot is always kept, however large the buffer.
pub const MAX_UNDO_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EditorBuffer {
    text: String,
    /// Cursor as a byte index, always on a char boundary.
    cursor: usize,
    undo: Vec<(String, usize)>,
    redo: Vec<(String, usize)>,
    /// True while a run of single-char inserts (or deletes) is in
    /// progress and may share the previous undo snapshot.
    coalescing: bool,
}

impl EditorBuffer {
    pub fn new(text: impl Into<String>) -> Self {
        let text = text.into();
        let cursor = text.len();
        Self {
            text,
            cursor,
            undo: Vec::new(),
            redo: Vec::new(),
            coalescing: false,
        }
    }

    pub fn text(&self) -> &str {
        &self.text
    }

    pub fn cursor(&self) -> usize {
        self.cursor
    }

    pub fn is_empty(&self) -> bool {
        self.text.is_empty()
    }

    /// Replace the whole buffer (note switch / external change).
    /// Resets history; `cursor_at_end` picks the initial cursor.
    pub fn reset(&mut self, text: impl Into<String>, cursor_at_end: bool) {
        self.text = text.into();
        self.cursor = if cursor_at_end { self.text.len() } else { 0 };
        self.undo.clear();
        self.redo.clear();
        self.coalescing = false;
    }

    /// Move the cursor to a byte index, clamped to a char boundary.
    pub fn set_cursor(&mut self, byte: usize) {
        self.cursor = clamp_boundary(&self.text, byte);
        self.coalescing = false;
    }

    fn snapshot(&mut self, coalesce: bool) {
        if !(coalesce && self.coalescing) {
            self.undo.push((self.text.clone(), self.cursor));
            trim_history(&mut self.undo);
        }
        self.redo.clear();
        self.coalescing = coalesce;
    }

    /// Insert text at the cursor. Single characters (and newlines
    /// typed one at a time are *not* coalesced, so Ctrl+Z stops at
    /// line breaks) advance the cursor past the inserted text.
    pub fn insert(&mut self, s: &str) {
        if s.is_empty() {
            return;
        }
        // Bounded: a huge paste must not be counted whole to
        // learn it is not a single character.
        let single = s.chars().take(2).count() == 1 && s != "\n";
        self.snapshot(single);
        self.text.insert_str(self.cursor, s);
        self.cursor += s.len();
    }

    /// Delete the char before the cursor. Returns false at start.
    pub fn backspace(&mut self) -> bool {
        if self.cursor == 0 {
            return false;
        }
        let prev = prev_boundary(&self.text, self.cursor);
        // Do not coalesce across a newline deletion.
        let coalesce = &self.text[prev..self.cursor] != "\n";
        self.snapshot(coalesce);
        self.text.replace_range(prev..self.cursor, "");
        self.cursor = prev;
        true
    }

    /// Delete the char after the cursor. Returns false at end.
    pub fn delete_forward(&mut self) -> bool {
        if self.cursor >= self.text.len() {
            return false;
        }
        let next = next_boundary(&self.text, self.cursor);
        self.snapshot(false);
        self.text.replace_range(self.cursor..next, "");
        true
    }

    /// Delete the word (and trailing spaces) before the cursor.
    pub fn delete_word_back(&mut self) -> bool {
        if self.cursor == 0 {
            return false;
        }
        let mut at = self.cursor;
        // Skip spaces/tabs, then the word itself; stop at newlines.
        while at > 0 {
            let prev = prev_boundary(&self.text, at);
            let ch = self.text[prev..at].chars().next().unwrap_or(' ');
            if ch == ' ' || ch == '\t' {
                at = prev;
            } else {
                break;
            }
        }
        while at > 0 {
            let prev = prev_boundary(&self.text, at);
            let ch = self.text[prev..at].chars().next().unwrap_or(' ');
            if ch.is_alphanumeric() || ch == '_' {
                at = prev;
            } else {
                break;
            }
        }
        if at == self.cursor {
            return self.backspace();
        }
        self.snapshot(false);
        self.text.replace_range(at..self.cursor, "");
        self.cursor = at;
        true
    }

    pub fn move_left(&mut self) {
        if self.cursor > 0 {
            self.cursor = prev_boundary(&self.text, self.cursor);
        }
        self.coalescing = false;
    }

    pub fn move_right(&mut self) {
        if self.cursor < self.text.len() {
            self.cursor = next_boundary(&self.text, self.cursor);
        }
        self.coalescing = false;
    }

    /// Start of the cursor's line.
    pub fn line_start(&self) -> usize {
        self.text[..self.cursor]
            .rfind('\n')
            .map(|i| i + 1)
            .unwrap_or(0)
    }

    /// End of the cursor's line (index of its `\n`, or text end).
    pub fn line_end(&self) -> usize {
        self.text[self.cursor..]
            .find('\n')
            .map(|i| self.cursor + i)
            .unwrap_or(self.text.len())
    }

    pub fn move_home(&mut self) {
        self.cursor = self.line_start();
        self.coalescing = false;
    }

    pub fn move_end(&mut self) {
        self.cursor = self.line_end();
        self.coalescing = false;
    }

    /// 0-based line index of the cursor.
    pub fn cursor_line(&self) -> usize {
        self.text[..self.cursor].matches('\n').count()
    }

    /// Char column of the cursor within its line.
    pub fn cursor_column(&self) -> usize {
        self.text[self.line_start()..self.cursor].chars().count()
    }

    /// Move up/down one line, keeping the char column where the
    /// target line is long enough.
    pub fn move_vertical(&mut self, delta: i32) {
        // Walk newline-to-newline from the cursor's line
        // instead of collecting every line of the buffer
        // (and recounting lines/column from the top) on each
        // arrow-key press. Extreme deltas clamp at the
        // first/last line exactly as before; the walk stops
        // there, so i32::MAX costs no more than the buffer.
        if delta == 0 {
            return;
        }
        let line_start = self.line_start();
        let col = self.text[line_start..self.cursor].chars().count();
        let mut target_start = line_start;
        if delta > 0 {
            for _ in 0..delta {
                match self.text[target_start..].find('\n') {
                    Some(offset) => target_start += offset + 1,
                    None => break, // clamp on the last line
                }
            }
        } else {
            for _ in 0..delta.unsigned_abs() {
                if target_start == 0 {
                    break; // clamp on the first line
                }
                // Start of the previous line: the newline
                // before this line's start, then the one
                // before that.
                let prev_end = target_start - 1;
                target_start = self.text[..prev_end]
                    .rfind('\n')
                    .map(|i| i + 1)
                    .unwrap_or(0);
            }
        }
        if target_start == line_start {
            return;
        }
        let target_end = self.text[target_start..]
            .find('\n')
            .map(|offset| target_start + offset)
            .unwrap_or(self.text.len());
        let take: usize = self.text[target_start..target_end]
            .chars()
            .take(col)
            .map(|c| c.len_utf8())
            .sum();
        self.cursor = target_start + take;
        self.coalescing = false;
    }

    pub fn undo(&mut self) -> bool {
        let Some((text, cursor)) = self.undo.pop() else {
            return false;
        };
        self.redo
            .push((std::mem::replace(&mut self.text, text), self.cursor));
        trim_history(&mut self.redo);
        self.cursor = clamp_boundary(&self.text, cursor);
        self.coalescing = false;
        true
    }

    pub fn redo(&mut self) -> bool {
        let Some((text, cursor)) = self.redo.pop() else {
            return false;
        };
        self.undo
            .push((std::mem::replace(&mut self.text, text), self.cursor));
        trim_history(&mut self.undo);
        self.cursor = clamp_boundary(&self.text, cursor);
        self.coalescing = false;
        true
    }

    pub fn can_undo(&self) -> bool {
        !self.undo.is_empty()
    }

    pub fn can_redo(&self) -> bool {
        !self.redo.is_empty()
    }
}

/// Drop oldest snapshots until the count and byte budgets
/// hold; always keep the newest snapshot.
fn trim_history(history: &mut Vec<(String, usize)>) {
    let mut bytes: usize = history
        .iter()
        .map(|(t, _)| t.len())
        .fold(0usize, usize::saturating_add);
    // Count how many oldest snapshots the budgets drop, then
    // drain once: remove(0) in a loop shifted the whole Vec
    // per dropped snapshot. The drop count is exactly the
    // old loop's iteration count (always keep the newest).
    let mut drop = 0;
    while history.len() - drop > 1 && (history.len() - drop > MAX_UNDO || bytes > MAX_UNDO_BYTES) {
        bytes -= history[drop].0.len();
        drop += 1;
    }
    history.drain(..drop);
}

/// Byte index clamped into `text` on a char boundary
/// (the same walk `set_cursor` always did).
fn clamp_boundary(text: &str, byte: usize) -> usize {
    let mut at = byte.min(text.len());
    while at > 0 && !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

fn prev_boundary(text: &str, at: usize) -> usize {
    let mut i = at.saturating_sub(1);
    while i > 0 && !text.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn next_boundary(text: &str, at: usize) -> usize {
    let mut i = (at + 1).min(text.len());
    while i < text.len() && !text.is_char_boundary(i) {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_at_cursor_and_move() {
        let mut b = EditorBuffer::new("hello world");
        b.set_cursor(5);
        b.insert(",");
        assert_eq!(b.text(), "hello, world");
        assert_eq!(b.cursor(), 6);
        b.move_left();
        b.backspace();
        assert_eq!(b.text(), "hell, world");
        b.delete_forward();
        assert_eq!(b.text(), "hell world");
    }

    #[test]
    fn unicode_boundaries() {
        let mut b = EditorBuffer::new("aé🦀b");
        b.set_cursor(3); // inside the crab: clamps to its start
        assert_eq!(b.cursor(), 3.min(b.text().len()));
        assert!(b.text().is_char_boundary(b.cursor()));
        b.move_right();
        assert!(b.text().is_char_boundary(b.cursor()));
        b.backspace();
        assert_eq!(b.text(), "aéb");
    }

    #[test]
    fn undo_coalesces_typed_run_but_not_newlines() {
        let mut b = EditorBuffer::new("");
        for ch in "abc".chars() {
            b.insert(&ch.to_string());
        }
        assert!(b.undo());
        assert_eq!(b.text(), "");
        assert!(b.redo());
        assert_eq!(b.text(), "abc");
        b.insert("\n");
        b.insert("d");
        assert!(b.undo()); // undoes "d" only
        assert_eq!(b.text(), "abc\n");
        assert!(b.undo()); // undoes the newline
        assert_eq!(b.text(), "abc");
    }

    #[test]
    fn line_motions() {
        let mut b = EditorBuffer::new("one\nlonger line\nx");
        b.set_cursor(5); // line 2, column 1
        assert_eq!(b.cursor_line(), 1);
        assert_eq!(b.cursor_column(), 1);
        b.move_home();
        assert_eq!(b.cursor(), 4);
        b.move_end();
        assert_eq!(b.cursor(), 15);
        b.move_vertical(1); // column 11 clamps to "x" end
        assert_eq!(b.cursor(), b.text().len());
        b.move_vertical(-1);
        assert_eq!(b.cursor_line(), 1);
        b.move_vertical(-5); // clamps to first line
        assert_eq!(b.cursor_line(), 0);
    }

    #[test]
    fn delete_word_back() {
        let mut b = EditorBuffer::new("hello brave  ");
        assert!(b.delete_word_back());
        assert_eq!(b.text(), "hello ");
        assert!(b.delete_word_back());
        assert_eq!(b.text(), "");
        assert!(!b.delete_word_back());
    }

    #[test]
    fn move_vertical_extreme_delta_clamps() {
        let mut b = EditorBuffer::new("one\ntwo\nthree");
        b.set_cursor(5); // line 1: 1 + i32::MAX overflows i32
        b.move_vertical(i32::MAX);
        assert_eq!(b.cursor_line(), 2);
        b.move_vertical(i32::MIN);
        assert_eq!(b.cursor_line(), 0);
    }

    #[test]
    fn reset_clears_history() {
        let mut b = EditorBuffer::new("old");
        b.insert("!");
        b.reset("new note", false);
        assert_eq!(b.cursor(), 0);
        assert!(!b.can_undo());
        assert!(!b.undo());
    }

    #[test]
    fn undo_history_is_byte_budgeted_for_large_buffers() {
        // 1 MiB buffer, many non-coalescing edits: retained
        // snapshots must stay within the byte budget instead
        // of 100 whole-buffer copies.
        let mut buf = EditorBuffer::new("x".repeat(1024 * 1024));
        for _ in 0..40 {
            buf.insert("\n");
        }
        let retained: usize = buf.undo.iter().map(|(t, _)| t.len()).sum();
        assert!(retained <= MAX_UNDO_BYTES, "retained {retained}");
        assert!(buf.can_undo());
        assert!(buf.undo());
        assert!(buf.redo());
        // A single snapshot larger than the budget is kept.
        let mut big = EditorBuffer::new("y".repeat(MAX_UNDO_BYTES + 1));
        big.insert("\n");
        assert!(big.can_undo());
        assert!(big.undo());
    }

    #[test]
    fn trim_history_drops_oldest_keeps_newest_pinned() {
        // Count budget: MAX_UNDO + 5 snapshots drop to the
        // newest MAX_UNDO, in order.
        let mut history: Vec<(String, usize)> =
            (0..MAX_UNDO + 5).map(|i| (format!("snap{i}"), i)).collect();
        trim_history(&mut history);
        assert_eq!(history.len(), MAX_UNDO);
        assert_eq!(history[0].0, "snap5");
        assert_eq!(history[MAX_UNDO - 1].0, format!("snap{}", MAX_UNDO + 4));
        // Byte budget: oldest drop until under budget, but
        // the newest snapshot is always kept however large.
        let big = "x".repeat(MAX_UNDO_BYTES);
        let mut history = vec![
            ("old".to_string(), 0),
            (big.clone(), 1),
            ("newest".to_string(), 2),
        ];
        trim_history(&mut history);
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].0, "newest");
        let mut history = vec![(big, 0)];
        trim_history(&mut history);
        assert_eq!(history.len(), 1, "single snapshot always kept");
        let mut history: Vec<(String, usize)> = Vec::new();
        trim_history(&mut history);
        assert!(history.is_empty());
    }

    #[test]
    fn clamp_boundary_and_undo_cursor_stay_on_boundaries() {
        assert_eq!(clamp_boundary("a\u{e9}b", 2), 1);
        assert_eq!(clamp_boundary("a\u{e9}b", usize::MAX), 4);
        let mut buf = EditorBuffer::new("a\u{e9}b");
        buf.set_cursor(2);
        assert_eq!(buf.cursor(), 1);
        buf.insert("x");
        assert!(buf.undo());
        assert!(buf.text().is_char_boundary(buf.cursor()));
        assert!(buf.redo());
        assert!(buf.text().is_char_boundary(buf.cursor()));
    }
}
