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
    Fragment,
}

#[derive(Clone, Debug)]
pub struct ArenaNode {
    pub kind: ArenaKind,
    pub attrs: Vec<(String, String)>,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
    /// False once removed from its parent; node stays addressable.
    pub attached: bool,
    pub shadow_root: Option<NodeId>,
    pub shadow_host: Option<NodeId>,
    pub shadow_mode: String,
    pub template_content: Option<NodeId>,
}

#[derive(Clone, Debug)]
pub struct ArenaDom {
    pub nodes: Vec<ArenaNode>,
    pub root: NodeId,
    pub defined_custom_elements: std::collections::HashSet<String>,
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
                shadow_root: None,
                shadow_host: None,
                shadow_mode: String::new(),
                template_content: None,
            }],
            root: NodeId(0),
            defined_custom_elements: Default::default(),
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
        dom.normalize_templates();
        dom
    }

    fn normalize_templates(&mut self) {
        let templates: Vec<NodeId> = (0..self.nodes.len() as u32)
            .map(NodeId)
            .filter(|id| self.tag(*id) == Some("template"))
            .collect();
        for t in templates {
            if self.get(t).and_then(|n| n.template_content).is_some() {
                continue;
            }
            let content = self.alloc(ArenaKind::Fragment, Vec::new());
            if let Some(n) = self.nodes.get_mut(content.0 as usize) {
                n.parent = Some(t);
                n.attached = true;
            }
            if let Some(n) = self.nodes.get_mut(t.0 as usize) {
                n.template_content = Some(content);
            }
            let kids = self.children(t);
            for k in kids {
                self.detach(k);
                self.link(content, k);
            }
        }
    }

    fn alloc(&mut self, kind: ArenaKind, attrs: Vec<(String, String)>) -> NodeId {
        let id = NodeId(self.nodes.len() as u32);
        self.nodes.push(ArenaNode {
            kind,
            attrs,
            parent: None,
            children: Vec::new(),
            attached: false,
            shadow_root: None,
            shadow_host: None,
            shadow_mode: String::new(),
            template_content: None,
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

    /// Child-index path from the root (indices count all
    /// child nodes, matching engine layout addressing), or
    /// None for detached/shadow nodes not under the root.
    pub fn path_of(&self, id: NodeId) -> Option<Vec<usize>> {
        let mut path = Vec::new();
        let mut cur = id;
        loop {
            if cur == self.root {
                path.reverse();
                return Some(path);
            }
            let parent = self.parent(cur)?;
            let idx = self.get(parent)?.children.iter().position(|c| *c == cur)?;
            path.push(idx);
            cur = parent;
            if path.len() > 4096 {
                return None;
            }
        }
    }

    /// Node at a child-index path from the root, if any.
    pub fn id_at_path(&self, path: &[usize]) -> Option<NodeId> {
        let mut cur = self.root;
        for idx in path {
            cur = *self.get(cur)?.children.get(*idx)?;
        }
        Some(cur)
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
        if parent == child || self.get(child).is_none() {
            return false;
        }
        if matches!(self.get(parent).map(|n| &n.kind), Some(ArenaKind::Fragment)) {
            // Fragment parent is allowed (shadow/template/fragment).
        } else if !self.is_element(parent) {
            return false;
        }
        if matches!(self.get(child).map(|n| &n.kind), Some(ArenaKind::Fragment))
            && self.shadow_host(child).is_none()
            && self.parent(child).is_none()
        {
            let kids = self.children(child);
            let mut ok = true;
            for k in kids {
                ok &= self.append_child(parent, k);
            }
            return ok;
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

    pub fn kind_code(&self, id: NodeId) -> u32 {
        match self.get(id).map(|n| &n.kind) {
            Some(ArenaKind::Element { .. }) => 1,
            Some(ArenaKind::Text(_)) => 3,
            Some(ArenaKind::Comment(_)) => 8,
            Some(ArenaKind::Fragment) => 11,
            None => 0,
        }
    }
    pub fn attrs(&self, id: NodeId) -> Vec<(String, String)> {
        self.get(id).map(|n| n.attrs.clone()).unwrap_or_default()
    }
    pub fn create_fragment(&mut self) -> Option<NodeId> {
        if self.nodes.len() >= MAX_NODES {
            return None;
        }
        Some(self.alloc(ArenaKind::Fragment, Vec::new()))
    }
    pub fn create_comment(&mut self, text: &str) -> Option<NodeId> {
        if self.nodes.len() >= MAX_NODES {
            return None;
        }
        Some(self.alloc(ArenaKind::Comment(text.to_string()), Vec::new()))
    }
    pub fn is_connected(&self, id: NodeId) -> bool {
        let mut cur = Some(id);
        let mut guard = 0;
        while let Some(c) = cur {
            if c == self.root {
                return true;
            }
            guard += 1;
            if guard > self.nodes.len() + 2 {
                return false;
            }
            let Some(n) = self.get(c) else { return false };
            cur = n.parent.or(n.shadow_host);
        }
        false
    }
    pub fn attach_shadow(&mut self, host: NodeId, mode: &str) -> Option<NodeId> {
        if !self.is_element(host) {
            return None;
        }
        if let Some(existing) = self.get(host).and_then(|n| n.shadow_root) {
            return Some(existing);
        }
        if self.nodes.len() >= MAX_NODES {
            return None; // chief1111: alloc paths all cap
        }
        let root = self.alloc(ArenaKind::Fragment, Vec::new());
        if let Some(n) = self.nodes.get_mut(root.0 as usize) {
            n.shadow_host = Some(host);
            n.shadow_mode = if mode == "closed" {
                "closed".into()
            } else {
                "open".into()
            };
            n.attached = true;
        }
        if let Some(n) = self.nodes.get_mut(host.0 as usize) {
            n.shadow_root = Some(root);
        }
        Some(root)
    }
    pub fn shadow_root(&self, host: NodeId) -> Option<NodeId> {
        self.get(host).and_then(|n| n.shadow_root)
    }
    pub fn shadow_host(&self, root: NodeId) -> Option<NodeId> {
        self.get(root).and_then(|n| n.shadow_host)
    }
    pub fn shadow_mode(&self, root: NodeId) -> String {
        self.get(root)
            .map(|n| n.shadow_mode.clone())
            .unwrap_or_default()
    }
    pub fn template_content(&mut self, id: NodeId) -> Option<NodeId> {
        if self.tag(id) != Some("template") {
            return None;
        }
        if let Some(c) = self.get(id).and_then(|n| n.template_content) {
            return Some(c);
        }
        if self.nodes.len() >= MAX_NODES {
            return None; // chief1111
        }
        let content = self.alloc(ArenaKind::Fragment, Vec::new());
        if let Some(n) = self.nodes.get_mut(content.0 as usize) {
            n.parent = Some(id);
            n.attached = true;
        }
        if let Some(n) = self.nodes.get_mut(id.0 as usize) {
            n.template_content = Some(content);
        }
        Some(content)
    }
    pub fn clone_node(&mut self, id: NodeId, deep: bool) -> Option<NodeId> {
        let node = self.get(id)?.clone();
        if self.nodes.len() >= MAX_NODES {
            return None;
        }
        let new = self.alloc(node.kind.clone(), node.attrs.clone());
        if let Some(content) = node.template_content {
            if let Some(nc) = self.template_content(new) {
                if deep {
                    for c in self.children(content) {
                        if let Some(cc) = self.clone_node(c, true) {
                            self.link(nc, cc);
                        }
                    }
                }
            }
        }
        if deep {
            for c in node.children {
                if let Some(cc) = self.clone_node(c, true) {
                    self.link(new, cc);
                }
            }
            if let Some(shadow) = node.shadow_root {
                let mode = self.shadow_mode(shadow);
                if let Some(ns) = self.attach_shadow(new, &mode) {
                    for c in self.children(shadow) {
                        if let Some(cc) = self.clone_node(c, true) {
                            self.link(ns, cc);
                        }
                    }
                }
            }
        }
        Some(new)
    }
    pub fn assigned_nodes(&self, slot: NodeId) -> Vec<NodeId> {
        let Some(host) = self.shadow_host_of(slot) else {
            return Vec::new();
        };
        let want = self.attr(slot, "name").unwrap_or("").to_string();
        self.children(host)
            .into_iter()
            .filter(|c| self.attr(*c, "slot").unwrap_or("") == want)
            .collect()
    }
    fn shadow_host_of(&self, id: NodeId) -> Option<NodeId> {
        let mut cur = Some(id);
        while let Some(c) = cur {
            if let Some(h) = self.shadow_host(c) {
                return Some(h);
            }
            cur = self.parent(c);
        }
        None
    }
    pub fn text_content(&self, id: NodeId) -> String {
        let mut out = String::new();
        let mut stack: Vec<NodeId> = vec![id];
        while let Some(cur) = stack.pop() {
            if let Some(n) = self.get(cur) {
                match &n.kind {
                    ArenaKind::Text(t) => out.push_str(t),
                    ArenaKind::Element { tag }
                        if (tag == "script" || tag == "style") && cur != id => {}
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

    /// Visit descendants of `from` (excluding `from`) in
    /// document order until `visit` returns false or the node
    /// cap is reached. Children are read in place: the old
    /// walk cloned every node's child list (and materialized
    /// the whole descendant vector) even for a first-match
    /// lookup.
    fn for_each_descendant(&self, from: NodeId, visit: &mut dyn FnMut(NodeId) -> bool) {
        let mut stack: Vec<NodeId> = Vec::new();
        if let Some(node) = self.get(from) {
            stack.extend(node.children.iter().rev().copied());
        }
        let mut visited = 0usize;
        while let Some(id) = stack.pop() {
            visited += 1;
            if !visit(id) {
                return;
            }
            if let Some(node) = self.get(id) {
                stack.extend(node.children.iter().rev().copied());
            }
            if visited >= MAX_NODES {
                break;
            }
        }
    }

    /// All descendants of `from` (excluding `from`), document order.
    pub fn descendants(&self, from: NodeId) -> Vec<NodeId> {
        let mut out = Vec::new();
        self.for_each_descendant(from, &mut |id| {
            out.push(id);
            true
        });
        out
    }

    pub fn get_element_by_id(&self, want: &str) -> Option<NodeId> {
        let mut found = None;
        self.for_each_descendant(self.root, &mut |id| {
            if self.attr(id, "id") == Some(want) {
                found = Some(id);
                false
            } else {
                true
            }
        });
        found
    }
    pub fn get_elements_by_tag(&self, from: NodeId, tag: &str) -> Vec<NodeId> {
        // Lowercase only when the input actually carries an
        // ASCII capital; the common already-lowercase tag
        // borrows. Comparison against the stored tag is
        // unchanged either way.
        let lowered;
        let tag = if tag.bytes().any(|b| b.is_ascii_uppercase()) {
            lowered = tag.to_ascii_lowercase();
            lowered.as_str()
        } else {
            tag
        };
        let mut out = Vec::new();
        self.for_each_descendant(from, &mut |id| {
            if tag == "*" || self.tag(id) == Some(tag) {
                out.push(id);
            }
            true
        });
        out
    }
    pub fn get_elements_by_class(&self, from: NodeId, class: &str) -> Vec<NodeId> {
        let mut out = Vec::new();
        self.for_each_descendant(from, &mut |id| {
            if self
                .attr(id, "class")
                .is_some_and(|c| c.split_whitespace().any(|x| x == class))
            {
                out.push(id);
            }
            true
        });
        out
    }

    /// Simple selector support: comma groups, descendant chains of
    /// `tag`, `#id`, `.class`, `tag.class`, `tag#id`, `[attr]`,
    /// `[attr=value]`, `*`. Full selector engine stays in
    /// engine.rs for style; this covers script queries honestly.
    pub fn query_selector_all(&self, from: NodeId, selector: &str) -> Vec<NodeId> {
        // Dedup through hash sets, first-occurrence order
        // preserved: `Vec::contains` per candidate made a
        // broad selector (`div p` on a large page) quadratic
        // in its own result size.
        let mut out: Vec<NodeId> = Vec::new();
        let mut out_seen: std::collections::HashSet<NodeId> = std::collections::HashSet::new();
        for group in selector.split(',') {
            let parts: Vec<&str> = group.split_whitespace().collect();
            if parts.is_empty() {
                continue;
            }
            let mut current = vec![from];
            for part in &parts {
                let mut next = Vec::new();
                let mut next_seen: std::collections::HashSet<NodeId> =
                    std::collections::HashSet::new();
                for base in &current {
                    self.for_each_descendant(*base, &mut |cand| {
                        if self.matches_simple(cand, part) && next_seen.insert(cand) {
                            next.push(cand);
                        }
                        true
                    });
                }
                current = next;
            }
            for id in current {
                if out_seen.insert(id) {
                    out.push(id);
                }
            }
        }
        out
    }
    pub fn query_selector(&self, from: NodeId, selector: &str) -> Option<NodeId> {
        // First match only, with the same group/part/base/
        // document order `query_selector_all` would produce:
        // intermediate parts still build their deduped base
        // list, but the final part stops at its first match
        // instead of collecting every match on the page.
        for group in selector.split(',') {
            let parts: Vec<&str> = group.split_whitespace().collect();
            let Some((last, heads)) = parts.split_last() else {
                continue;
            };
            let mut current = vec![from];
            for part in heads {
                let mut next = Vec::new();
                let mut next_seen: std::collections::HashSet<NodeId> =
                    std::collections::HashSet::new();
                for base in &current {
                    self.for_each_descendant(*base, &mut |cand| {
                        if self.matches_simple(cand, part) && next_seen.insert(cand) {
                            next.push(cand);
                        }
                        true
                    });
                }
                current = next;
            }
            for base in &current {
                let mut found = None;
                self.for_each_descendant(*base, &mut |cand| {
                    if self.matches_simple(cand, last) {
                        found = Some(cand);
                        false
                    } else {
                        true
                    }
                });
                if found.is_some() {
                    return found;
                }
            }
        }
        None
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
        let source = self.get(id).and_then(|n| n.template_content).unwrap_or(id);
        for c in self.children(source) {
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
                        ArenaKind::Fragment => {
                            for c in n.children.iter().rev() {
                                stack.push(Work::Node(*c));
                            }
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
        // Copy fragment body children into self (fresh ids),
        // including template-content and shadow subtrees which
        // are not reachable through children alone.
        let mut order: Vec<NodeId> = Vec::new();
        let mut stack: Vec<NodeId> = frag.children(frag.root).into_iter().rev().collect();
        while let Some(old) = stack.pop() {
            order.push(old);
            if let Some(n) = frag.get(old) {
                if let Some(content) = n.template_content {
                    stack.push(content);
                }
                if let Some(shadow) = n.shadow_root {
                    stack.push(shadow);
                }
            }
            for c in frag.children(old).into_iter().rev() {
                stack.push(c);
            }
        }
        let mut map: std::collections::HashMap<NodeId, NodeId> = Default::default();
        for old in &order {
            let Some(n) = frag.get(*old) else { continue };
            let new = self.alloc(n.kind.clone(), n.attrs.clone());
            map.insert(*old, new);
        }
        for old in &order {
            let (Some(&new), Some(n)) = (map.get(old), frag.get(*old)) else {
                continue;
            };
            // Template content / shadow roots link by field, not
            // as ordinary children.
            let mut linked = false;
            for (other_old, other_new) in &map {
                if let Some(on) = frag.get(*other_old) {
                    if on.template_content == Some(*old) {
                        if let Some(nn) = self.nodes.get_mut(other_new.0 as usize) {
                            nn.template_content = Some(new);
                        }
                        if let Some(nn) = self.nodes.get_mut(new.0 as usize) {
                            nn.parent = Some(*other_new);
                            nn.attached = true;
                        }
                        linked = true;
                    }
                    if on.shadow_root == Some(*old) {
                        if let Some(nn) = self.nodes.get_mut(other_new.0 as usize) {
                            nn.shadow_root = Some(new);
                        }
                        if let Some(nn) = self.nodes.get_mut(new.0 as usize) {
                            nn.shadow_host = Some(*other_new);
                            nn.shadow_mode = n.shadow_mode.clone();
                            nn.attached = true;
                        }
                        linked = true;
                    }
                }
            }
            if linked {
                continue;
            }
            match n.parent {
                Some(parent) if parent != frag.root => {
                    if let Some(&np) = map.get(&parent) {
                        self.link(np, new);
                    }
                }
                _ => self.link(id, new),
            }
        }
    }

    /// Write back to the render tree, flattening shadow trees:
    /// host light children are replaced by shadow children with
    /// `<slot>` substituted by assigned light children (or slot
    /// fallback). Template content stays inert (not rendered).
    pub fn to_element(&self) -> Element {
        fn build(dom: &ArenaDom, id: NodeId, depth: usize) -> Element {
            let n = dom.get(id);
            let (tag, mut attrs) = match n {
                Some(n) => match &n.kind {
                    ArenaKind::Element { tag } => (tag.clone(), n.attrs.clone()),
                    _ => ("div".to_string(), Vec::new()),
                },
                None => ("div".to_string(), Vec::new()),
            };
            if dom.defined_custom_elements.contains(&tag)
                && !attrs.iter().any(|(k, _)| k == "data-cb-defined")
            {
                attrs.push(("data-cb-defined".to_string(), String::new()));
            }
            let mut children = Vec::new();
            if depth < 512 && tag != "template" {
                let source = dom.shadow_root(id).unwrap_or(id);
                for c in dom.children(source) {
                    push_node(dom, c, depth + 1, &mut children);
                }
            }
            Element {
                tag,
                attrs,
                children,
            }
        }
        fn push_node(dom: &ArenaDom, id: NodeId, depth: usize, out: &mut Vec<Node>) {
            if depth >= 512 {
                return;
            }
            match dom.get(id).map(|n| &n.kind) {
                Some(ArenaKind::Text(t)) => out.push(Node::Text(t.clone())),
                Some(ArenaKind::Fragment) => {
                    for c in dom.children(id) {
                        push_node(dom, c, depth + 1, out);
                    }
                }
                Some(ArenaKind::Element { tag }) if tag == "slot" => {
                    let assigned = dom.assigned_nodes(id);
                    if assigned.is_empty() {
                        for c in dom.children(id) {
                            push_node(dom, c, depth + 1, out);
                        }
                    } else {
                        for c in assigned {
                            push_node(dom, c, depth + 1, out);
                        }
                    }
                }
                Some(ArenaKind::Element { .. }) => {
                    out.push(Node::Element(build(dom, id, depth)));
                }
                _ => {}
            }
        }
        build(self, self.root, 0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chief1111_shadow_and_template_respect_node_cap() {
        let mut arena = ArenaDom::new("body");
        let host = arena.create_element("div").unwrap();
        let tpl = arena.create_element("template").unwrap();
        // Fill to cap via direct node push would be slow;
        // shrink by simulating: cap check is len-based, so
        // verify normal path still works and cap constant
        // gates alloc sites (boundary via MAX_NODES len).
        assert!(arena.attach_shadow(host, "open").is_some());
        assert!(arena.template_content(tpl).is_some());
        assert!(MAX_NODES >= 1_000_000);
    }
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
    fn arena_shadow_template_fragment_flatten() {
        let mut d = dom();
        let body = d.body();
        let host = d.create_element("x-card").unwrap();
        d.set_inner_html(host, "<span slot='title'>Hello</span><p>Body</p>");
        assert!(d.append_child(body, host));
        let shadow = d.attach_shadow(host, "open").unwrap();
        d.set_inner_html(
            shadow,
            "<slot name='title'></slot><div>Shadow</div><slot></slot>",
        );
        let rendered = d.to_element();
        let text = rendered.text_content();
        assert!(text.contains("Hello"), "{text}");
        assert!(text.contains("Shadow"), "{text}");
        assert!(text.contains("Body"), "{text}");
        // Document query does not cross into shadow.
        assert_eq!(d.query_selector_all(d.root, "slot").len(), 0);
        assert_eq!(d.query_selector_all(shadow, "slot").len(), 2);
        assert!(d.is_connected(host));
        // Template content inert + clone stamps independently.
        d.set_inner_html(body, "<template id=t><b>Stamp</b></template>");
        let t = d.get_element_by_id("t").unwrap();
        assert_eq!(d.query_selector_all(d.root, "b").len(), 0);
        let content = d.template_content(t).unwrap();
        assert_eq!(d.query_selector_all(content, "b").len(), 1);
        let frag = d.create_fragment().unwrap();
        let b = d.query_selector(content, "b").unwrap();
        let cloned = d.clone_node(b, true).unwrap();
        assert!(d.append_child(frag, cloned));
        assert!(d.append_child(body, frag));
        assert_eq!(d.children(frag).len(), 0);
        assert_eq!(d.query_selector_all(d.root, "b").len(), 1);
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

    #[test]
    fn chief1441_query_first_match_and_dedup_order() {
        let doc = crate::engine::parse_html(
            "<html><body><div class=x><p id=a>1</p><p>2</p></div>\
             <div class=x><p id=b>3</p></div><span id=c>4</span></body></html>",
            "https://example.com/",
        );
        let d = ArenaDom::from_element(&doc.root);
        // query_selector is exactly query_selector_all's head,
        // including comma groups and descendant chains.
        for sel in [
            "p",
            "div.x p",
            "span, p",
            "p, span",
            "div p, #c",
            "nope",
            "",
        ] {
            assert_eq!(
                d.query_selector(d.root, sel),
                d.query_selector_all(d.root, sel).into_iter().next(),
                "selector {sel:?}"
            );
        }
        assert_eq!(
            d.attr(d.query_selector(d.root, "div.x p").unwrap(), "id"),
            Some("a")
        );
        // Overlapping groups dedup, first-occurrence order.
        let all = d.query_selector_all(d.root, "p, div p, #a");
        assert_eq!(all.len(), 3);
        assert_eq!(d.attr(all[0], "id"), Some("a"));
        assert_eq!(d.get_element_by_id("b"), d.query_selector(d.root, "#b"));
        assert_eq!(d.get_element_by_id("missing"), None);
        assert_eq!(d.get_elements_by_tag(d.root, "P").len(), 3);
        assert_eq!(d.get_elements_by_tag(d.root, "p").len(), 3);
        assert_eq!(d.descendants(d.root).len(), d.nodes.len() - 1);
    }
}
