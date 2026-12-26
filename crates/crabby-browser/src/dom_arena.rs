//! Arena/index DOM (Browser flagship, 2026-12-26).
//!
//! The render tree ([`crate::engine::Element`]) is a nested owned
//! tree — good for layout, wrong for script: JS needs stable node
//! identity, parent pointers, and mutation while wrappers live in
//! a GC heap. This arena is the script-facing DOM: every node is
//! an index ([`NodeId`]) into one `Vec`, parents/children are
//! indices, and JS wrappers hold only the integer id. That makes
//! Boa GC tracing trivial (no Rust pointers inside JS objects, no
//! cycles for the collector to chase) and keeps all DOM state in
//! one place the host owns.
//!
//! Round-trip: [`ArenaDom::from_element`] builds from the parsed
//! render tree, scripts mutate the arena, [`ArenaDom::to_element`]
//! writes back for layout/paint. Detached nodes stay in the arena
//! (ids never reused within a page) so stale JS wrappers fail
//! soft instead of aliasing a different node.

use crate::engine::{escape_html, Element, Node};

/// Stable index of a node in an [`ArenaDom`]. Never reused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NodeId(pub u32);

#[derive(Clone, Debug, PartialEq)]
pub enum ArenaKind {
    Element { tag: String },
    Text(String),
    Comment(String),
}

#[derive(Clone, Debug)]
pub struct ArenaNode {
    pub kind: ArenaKind,
    pub attrs: Vec<(String, String)>,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
    /// False once removed from its parent; node stays addressable.
    pub attached: bool,
}

#[derive(Clone, Debug)]
pub struct ArenaDom {
    pub nodes: Vec<ArenaNode>,
    pub root: NodeId,
}

const MAX_NODES: usize = 2_000_000;

impl ArenaDom {
    pub fn new(root_tag: &str) -> Self {
        ArenaDom {
            nodes: vec![ArenaNode {
                kind: ArenaKind::Element {
                    tag: root_tag.to_ascii_lowercase(),
                },
                attrs: Vec::new(),
                parent: None,
                children: Vec::new(),
                attached: true,
            }],
            root: NodeId(0),
        }
    }

    pub fn from_element(root: &Element) -> Self {
        let mut dom = ArenaDom::new(&root.tag);
        dom.nodes[0].attrs = root.attrs.clone();
        // Iterative build: hostile tree depth must not recurse.
        let mut stack: Vec<(NodeId, &Element)> = vec![(NodeId(0), root)];
        while let Some((parent, el)) = stack.pop() {
            for child in &el.children {
                match child {
                    Node::Text(t) => {
                        let id = dom.alloc(ArenaKind::Text(t.clone()), Vec::new());
                        dom.link(parent, id);
                    }
                    Node::Element(c) => {
                        let id =
                            dom.alloc(ArenaKind::Element { tag: c.tag.clone() }, c.attrs.clone());
                        dom.link(parent, id);
                        stack.push((id, c));
                    }
                }
            }
        }
        dom
    }

    fn alloc(&mut self, kind: ArenaKind, attrs: Vec<(String, String)>) -> NodeId {
        let id = NodeId(self.nodes.len() as u32);
        self.nodes.push(ArenaNode {
            kind,
            attrs,
            parent: None,
            children: Vec::new(),
            attached: false,
        });
        id
    }

    fn link(&mut self, parent: NodeId, child: NodeId) {
        if let Some(n) = self.nodes.get_mut(child.0 as usize) {
            n.parent = Some(parent);
            n.attached = true;
        }
        if let Some(p) = self.nodes.get_mut(parent.0 as usize) {
            if !p.children.contains(&child) {
                p.children.push(child);
            }
        }
    }

    pub fn get(&self, id: NodeId) -> Option<&ArenaNode> {
        self.nodes.get(id.0 as usize)
    }
    pub fn tag(&self, id: NodeId) -> Option<&str> {
        match &self.get(id)?.kind {
            ArenaKind::Element { tag } => Some(tag),
            _ => None,
        }
    }
    pub fn is_element(&self, id: NodeId) -> bool {
        self.tag(id).is_some()
    }
    pub fn parent(&self, id: NodeId) -> Option<NodeId> {
        self.get(id).and_then(|n| n.parent)
    }
    pub fn children(&self, id: NodeId) -> Vec<NodeId> {
        self.get(id).map(|n| n.children.clone()).unwrap_or_default()
    }
    pub fn element_children(&self, id: NodeId) -> Vec<NodeId> {
        self.children(id)
            .into_iter()
            .filter(|c| self.is_element(*c))
            .collect()
    }

    pub fn create_element(&mut self, tag: &str) -> Option<NodeId> {
        if self.nodes.len() >= MAX_NODES {
            return None;
        }
        let tag: String = tag
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-')
            .collect::<String>()
            .to_ascii_lowercase();
        if tag.is_empty() {
            return None;
        }
        Some(self.alloc(ArenaKind::Element { tag }, Vec::new()))
    }
    pub fn create_text(&mut self, text: &str) -> Option<NodeId> {
        if self.nodes.len() >= MAX_NODES {
            return None;
        }
        Some(self.alloc(ArenaKind::Text(text.to_string()), Vec::new()))
    }

    /// Append `child` under `parent`, detaching from any old
    /// parent first (DOM move semantics). Refuses cycles.
    pub fn append_child(&mut self, parent: NodeId, child: NodeId) -> bool {
        if parent == child || !self.is_element(parent) || self.get(child).is_none() {
            return false;
        }
        // Cycle check: child must not be an ancestor of parent.
        let mut cur = Some(parent);
        while let Some(id) = cur {
            if id == child {
                return false;
            }
            cur = self.parent(id);
        }
        self.detach(child);
        self.link(parent, child);
        true
    }

    pub fn insert_before(&mut self, parent: NodeId, child: NodeId, before: Option<NodeId>) -> bool {
        let Some(before) = before else {
            return self.append_child(parent, child);
        };
        if !self.append_child(parent, child) {
            return false;
        }
        if let Some(p) = self.nodes.get_mut(parent.0 as usize) {
            p.children.retain(|c| *c != child);
            let pos = p
                .children
                .iter()
                .position(|c| *c == before)
                .unwrap_or(p.children.len());
            p.children.insert(pos, child);
        }
        true
    }

    pub fn detach(&mut self, id: NodeId) {
        if let Some(parent) = self.parent(id) {
            if let Some(p) = self.nodes.get_mut(parent.0 as usize) {
                p.children.retain(|c| *c != id);
            }
        }
        if let Some(n) = self.nodes.get_mut(id.0 as usize) {
            n.parent = None;
            n.attached = false;
        }
    }
    pub fn remove(&mut self, id: NodeId) {
        self.detach(id);
    }

    pub fn attr(&self, id: NodeId, name: &str) -> Option<&str> {
        self.get(id)?
            .attrs
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
    pub fn set_attr(&mut self, id: NodeId, name: &str, value: &str) {
        if let Some(n) = self.nodes.get_mut(id.0 as usize) {
            if let Some(slot) = n
                .attrs
                .iter_mut()
                .find(|(k, _)| k.eq_ignore_ascii_case(name))
            {
                slot.1 = value.to_string();
            } else {
                n.attrs.push((name.to_ascii_lowercase(), value.to_string()));
            }
        }
    }
    pub fn remove_attr(&mut self, id: NodeId, name: &str) {
        if let Some(n) = self.nodes.get_mut(id.0 as usize) {
            n.attrs.retain(|(k, _)| !k.eq_ignore_ascii_case(name));
        }
    }
    pub fn has_attr(&self, id: NodeId, name: &str) -> bool {
        self.attr(id, name).is_some()
    }

    pub fn text_content(&self, id: NodeId) -> String {
        let mut out = String::new();
        let mut stack: Vec<NodeId> = vec![id];
        while let Some(cur) = stack.pop() {
            if let Some(n) = self.get(cur) {
                match &n.kind {
                    ArenaKind::Text(t) => out.push_str(t),
                    ArenaKind::Element { tag } if tag == "script" || tag == "style" => {}
                    _ => {
                        for c in n.children.iter().rev() {
                            stack.push(*c);
                        }
                    }
                }
            }
        }
        out
    }

    pub fn set_text_content(&mut self, id: NodeId, text: &str) {
        let kids = self.children(id);
        for k in kids {
            self.detach(k);
        }
        if !text.is_empty() {
            if let Some(t) = self.create_text(text) {
                self.link(id, t);
            }
        }
    }

    pub fn find_first_tag(&self, from: NodeId, tag: &str) -> Option<NodeId> {
        self.descendants(from)
            .into_iter()
            .find(|id| self.tag(*id) == Some(tag))
    }
    pub fn body(&self) -> NodeId {
        self.find_first_tag(self.root, "body").unwrap_or(self.root)
    }
    pub fn head(&self) -> Option<NodeId> {
        self.find_first_tag(self.root, "head")
    }
    pub fn document_element(&self) -> NodeId {
        if self.tag(self.root) == Some("html") {
            self.root
        } else {
            self.find_first_tag(self.root, "html").unwrap_or(self.root)
        }
    }
    pub fn title(&self) -> String {
        self.find_first_tag(self.root, "title")
            .map(|id| crate::engine::collapse_ws(&self.text_content(id)))
            .unwrap_or_default()
    }
    pub fn set_title(&mut self, title: &str) {
        if let Some(id) = self.find_first_tag(self.root, "title") {
            self.set_text_content(id, title);
        }
    }

    /// All descendants of `from` (excluding `from`), document order.
    pub fn descendants(&self, from: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        let mut stack: Vec<NodeId> = self.children(from).into_iter().rev().collect();
        while let Some(id) = stack.pop() {
            out.push(id);
            for c in self.children(id).into_iter().rev() {
                stack.push(c);
            }
            if out.len() >= MAX_NODES {
                break;
            }
        }
        out
    }

    pub fn get_element_by_id(&self, want: &str) -> Option<NodeId> {
        self.descendants(self.root)
            .into_iter()
            .find(|id| self.attr(*id, "id") == Some(want))
    }
    pub fn get_elements_by_tag(&self, from: NodeId, tag: &str) -> Vec<NodeId> {
        let tag = tag.to_ascii_lowercase();
        self.descendants(from)
            .into_iter()
            .filter(|id| tag == "*" || self.tag(*id) == Some(tag.as_str()))
            .collect()
    }
    pub fn get_elements_by_class(&self, from: NodeId, class: &str) -> Vec<NodeId> {
        self.descendants(from)
            .into_iter()
            .filter(|id| {
                self.attr(*id, "class")
                    .map(|c| c.split_whitespace().any(|x| x == class))
                    .unwrap_or(false)
            })
            .collect()
    }

    /// Simple selector support: comma groups, descendant chains of
    /// `tag`, `#id`, `.class`, `tag.class`, `tag#id`, `[attr]`,
    /// `[attr=value]`, `*`. Full selector engine stays in
    /// engine.rs for style; this covers script queries honestly.
    pub fn query_selector_all(&self, from: NodeId, selector: &str) -> Vec<NodeId> {
        let mut out: Vec<NodeId> = Vec::new();
        for group in selector.split(',') {
            let parts: Vec<&str> = group.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }
            let mut current = vec![from];
            for part in &parts {
                let mut next = Vec::new();
                for base in &current {
                    for cand in self.descendants(*base) {
                        if self.matches_simple(cand, part) && !next.contains(&cand) {
                            next.push(cand);
                        }
                    }
                }
                current = next;
            }
            for id in current {
                if !out.contains(&id) {
                    out.push(id);
                }
            }
        }
        out
    }
    pub fn query_selector(&self, from: NodeId, selector: &str) -> Option<NodeId> {
        self.query_selector_all(from, selector).into_iter().next()
    }
    pub fn matches_simple(&self, id: NodeId, sel: &str) -> bool {
        let Some(tag) = self.tag(id) else {
            return false;
        };
        let mut rest = sel.trim();
        if rest.is_empty() {
            return false;
        }
        // Leading tag or *
        let lead_end = rest
            .find(|c| c == '#' || c == '.' || c == '[' || c == ':')
            .unwrap_or(rest.len());
        let lead = &rest[..lead_end];
        if !lead.is_empty() && lead != "*" && !lead.eq_ignore_ascii_case(tag) {
            return false;
        }
        rest = &rest[lead_end..];
        while !rest.is_empty() {
            let kind = rest.chars().next().unwrap();
            match kind {
                '#' | '.' => {
                    let end = rest[1..]
                        .find(|c| c == '#' || c == '.' || c == '[' || c == ':')
                        .map(|i| i + 1)
                        .unwrap_or(rest.len());
                    let name = &rest[1..end];
                    let ok = if kind == '#' {
                        self.attr(id, "id") == Some(name)
                    } else {
                        self.attr(id, "class")
                            .map(|c| c.split_whitespace().any(|x| x == name))
                            .unwrap_or(false)
                    };
                    if !ok {
                        return false;
                    }
                    rest = &rest[end..];
                }
                '[' => {
                    let Some(end) = rest.find(']') else {
                        return false;
                    };
                    let inner = &rest[1..end];
                    let ok = match inner.split_once('=') {
                        Some((k, v)) => {
                            self.attr(id, k.trim()) == Some(v.trim().trim_matches(['"', '\'']))
                        }
                        None => self.has_attr(id, inner.trim()),
                    };
                    if !ok {
                        return false;
                    }
                    rest = &rest[end + 1..];
                }
                ':' => {
                    // Pseudo-classes: accept :first-child/:last-child,
                    // ignore others (script query still returns node).
                    let end = rest[1..]
                        .find(|c| c == '#' || c == '.' || c == '[' || c == ':')
                        .map(|i| i + 1)
                        .unwrap_or(rest.len());
                    let name = &rest[1..end];
                    let ok = match name {
                        "first-child" => self
                            .parent(id)
                            .map(|p| self.element_children(p).first() == Some(&id))
                            .unwrap_or(false),
                        "last-child" => self
                            .parent(id)
                            .map(|p| self.element_children(p).last() == Some(&id))
                            .unwrap_or(false),
                        _ => true,
                    };
                    if !ok {
                        return false;
                    }
                    rest = &rest[end..];
                }
                _ => return false,
            }
        }
        true
    }

    pub fn inner_html(&self, id: NodeId) -> String {
        let mut out = String::new();
        for c in self.children(id) {
            self.serialize(c, &mut out);
        }
        out
    }
    pub fn outer_html(&self, id: NodeId) -> String {
        let mut out = String::new();
        self.serialize(id, &mut out);
        out
    }
    fn serialize(&self, id: NodeId, out: &mut String) {
        // Iterative with explicit close markers.
        enum Work {
            Node(NodeId),
            Close(String),
        }
        let mut stack = vec![Work::Node(id)];
        while let Some(w) = stack.pop() {
            match w {
                Work::Close(tag) => {
                    out.push_str("</");
                    out.push_str(&tag);
                    out.push('>');
                }
                Work::Node(cur) => {
                    let Some(n) = self.get(cur) else { continue };
                    match &n.kind {
                        ArenaKind::Text(t) => out.push_str(&escape_html(t)),
                        ArenaKind::Comment(t) => {
                            out.push_str("<!--");
                            out.push_str(t);
                            out.push_str("-->");
                        }
                        ArenaKind::Element { tag } => {
                            out.push('<');
                            out.push_str(tag);
                            for (k, v) in &n.attrs {
                                out.push(' ');
                                out.push_str(k);
                                out.push_str("=\"");
                                out.push_str(&escape_html(v));
                                out.push('"');
                            }
                            out.push('>');
                            stack.push(Work::Close(tag.clone()));
                            for c in n.children.iter().rev() {
                                stack.push(Work::Node(*c));
                            }
                        }
                    }
                }
            }
            if out.len() > 4_000_000 {
                break;
            }
        }
    }

    /// Replace children with parsed HTML fragment (own parser).
    pub fn set_inner_html(&mut self, id: NodeId, html: &str) {
        let kids = self.children(id);
        for k in kids {
            self.detach(k);
        }
        let doc = crate::engine::parse_html(
            &format!("<html><body>{html}</body></html>"),
            "about:innerhtml",
        );
        let frag = ArenaDom::from_element(doc.body());
        // Copy fragment body children into self (fresh ids).
        let mut map: std::collections::HashMap<NodeId, NodeId> = Default::default();
        for old in frag.descendants(frag.root) {
            let Some(n) = frag.get(old) else { continue };
            let new = self.alloc(n.kind.clone(), n.attrs.clone());
            map.insert(old, new);
        }
        for old in frag.descendants(frag.root) {
            let (Some(&new), Some(n)) = (map.get(&old), frag.get(old)) else {
                continue;
            };
            match n.parent {
                Some(p) if p != frag.root => {
                    if let Some(&np) = map.get(&p) {
                        self.link(np, new);
                    }
                }
                _ => self.link(id, new),
            }
        }
    }

    /// Write back to the render tree.
    pub fn to_element(&self) -> Element {
        fn build(dom: &ArenaDom, id: NodeId, depth: usize) -> Element {
            let n = dom.get(id);
            let (tag, attrs) = match n {
                Some(n) => match &n.kind {
                    ArenaKind::Element { tag } => (tag.clone(), n.attrs.clone()),
                    _ => ("div".to_string(), Vec::new()),
                },
                None => ("div".to_string(), Vec::new()),
            };
            let mut children = Vec::new();
            if depth < 512 {
                for c in dom.children(id) {
                    match dom.get(c).map(|n| &n.kind) {
                        Some(ArenaKind::Text(t)) => children.push(Node::Text(t.clone())),
                        Some(ArenaKind::Element { .. }) => {
                            children.push(Node::Element(build(dom, c, depth + 1)))
                        }
                        _ => {}
                    }
                }
            }
            Element {
                tag,
                attrs,
                children,
            }
        }
        build(self, self.root, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn dom() -> ArenaDom {
        let doc = crate::engine::parse_html(
            "<html><head><title>T</title></head><body><div id=a class='x y'><p>hi</p><p class=x>yo</p></div></body></html>",
            "https://example.com/",
        );
        ArenaDom::from_element(&doc.root)
    }
    #[test]
    fn arena_query_and_mutate() {
        let mut d = dom();
        assert_eq!(d.title(), "T");
        let a = d.get_element_by_id("a").unwrap();
        assert_eq!(d.query_selector_all(d.root, "div.x p").len(), 2);
        assert_eq!(d.query_selector_all(d.root, "p.x").len(), 1);
        assert_eq!(d.get_elements_by_class(d.root, "x").len(), 2);
        let el = d.create_element("span").unwrap();
        d.set_attr(el, "id", "new");
        d.set_text_content(el, "added");
        assert!(d.append_child(a, el));
        assert_eq!(d.text_content(a), "hiyoadded");
        assert!(d.inner_html(a).contains("<span id=\"new\">added</span>"));
        // Move semantics + cycle refusal
        assert!(!d.append_child(el, a));
        d.remove(el);
        assert!(d.get(el).is_some()); // detached but addressable by id
        assert_eq!(d.query_selector_all(d.root, "#new").len(), 0);
        let back = d.to_element();
        assert!(back.tag == "html" || back.tag == "#document");
    }
    #[test]
    fn arena_inner_html_roundtrip() {
        let mut d = dom();
        let body = d.body();
        d.set_inner_html(body, "<h1>Hello</h1><p data-k='v'>World</p>");
        assert_eq!(d.query_selector_all(d.root, "h1").len(), 1);
        assert_eq!(d.text_content(body), "HelloWorld");
        assert_eq!(
            d.attr(d.query_selector(d.root, "[data-k=v]").unwrap(), "data-k"),
            Some("v")
        );
    }
}
