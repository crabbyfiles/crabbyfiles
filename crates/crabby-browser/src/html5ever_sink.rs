//! html5ever adoption (feature `html5ever-parser`, off by
//! default): WHATWG tree construction straight into the arena
//! DOM. Audit: DEPS_AUDIT.md (MIT/Apache, pure Rust, Servo).
//! Own parser remains default until corpus diffing promotes it.

use crate::dom_arena::{ArenaDom, ArenaKind, NodeId};
use html5ever::tendril::TendrilSink;
use html5ever::tree_builder::{ElementFlags, NodeOrText, QuirksMode, TreeSink};
use html5ever::{Attribute, ParseOpts, QualName};
use std::borrow::Cow;
use std::cell::RefCell;
use std::collections::HashMap;

#[derive(Debug)]
pub struct OwnedName {
    ns: html5ever::Namespace,
    local: html5ever::LocalName,
}
impl html5ever::tree_builder::ElemName for OwnedName {
    fn ns(&self) -> &html5ever::Namespace {
        &self.ns
    }
    fn local_name(&self) -> &html5ever::LocalName {
        &self.local
    }
}

pub struct ArenaSink {
    dom: RefCell<ArenaDom>,
    names: RefCell<HashMap<NodeId, QualName>>,
    pub quirks: RefCell<QuirksMode>,
}

impl ArenaSink {
    fn new() -> Self {
        ArenaSink {
            dom: RefCell::new(ArenaDom::new("document")),
            names: RefCell::new(HashMap::new()),
            quirks: RefCell::new(QuirksMode::NoQuirks),
        }
    }
    fn append_node(&self, parent: NodeId, child: NodeOrText<NodeId>) {
        let mut dom = self.dom.borrow_mut();
        match child {
            NodeOrText::AppendNode(id) => {
                dom.append_child(parent, id);
            }
            NodeOrText::AppendText(text) => {
                // Merge with trailing text sibling.
                if let Some(&last) = dom.children(parent).last() {
                    if let Some(node) = dom.nodes.get_mut(last.0 as usize) {
                        if let ArenaKind::Text(t) = &mut node.kind {
                            t.push_str(&text);
                            return;
                        }
                    }
                }
                if let Some(id) = dom.create_text(&text) {
                    dom.append_child(parent, id);
                }
            }
        }
    }
}

impl TreeSink for ArenaSink {
    type Handle = NodeId;
    type Output = ArenaDom;
    type ElemName<'a> = OwnedName;

    fn finish(self) -> ArenaDom {
        let mut dom = self.dom.into_inner();
        // Root is the synthetic document node; promote <html>.
        if let Some(html) = dom.find_first_tag(dom.root, "html") {
            dom.root = html;
        }
        dom
    }
    fn parse_error(&self, _msg: Cow<'static, str>) {}
    fn get_document(&self) -> NodeId {
        self.dom.borrow().root
    }
    fn elem_name<'a>(&'a self, target: &'a NodeId) -> OwnedName {
        if let Some(q) = self.names.borrow().get(target) {
            return OwnedName {
                ns: q.ns.clone(),
                local: q.local.clone(),
            };
        }
        let tag = self.dom.borrow().tag(*target).unwrap_or("div").to_string();
        OwnedName {
            ns: html5ever::ns!(html),
            local: html5ever::LocalName::from(tag.as_str()),
        }
    }
    fn create_element(
        &self,
        name: QualName,
        attrs: Vec<Attribute>,
        _flags: ElementFlags,
    ) -> NodeId {
        let mut dom = self.dom.borrow_mut();
        let id = dom
            .create_element(&name.local)
            .unwrap_or_else(|| dom.create_element("div").unwrap());
        for attr in attrs {
            dom.set_attr(id, &attr.name.local, &attr.value);
        }
        drop(dom);
        self.names.borrow_mut().insert(id, name);
        id
    }
    fn create_comment(&self, text: html5ever::tendril::StrTendril) -> NodeId {
        let mut dom = self.dom.borrow_mut();
        let id = dom.create_text("").unwrap_or(dom.root);
        if let Some(n) = dom.nodes.get_mut(id.0 as usize) {
            n.kind = ArenaKind::Comment(text.to_string());
        }
        id
    }
    fn create_pi(
        &self,
        _target: html5ever::tendril::StrTendril,
        _data: html5ever::tendril::StrTendril,
    ) -> NodeId {
        self.create_comment(html5ever::tendril::StrTendril::new())
    }
    fn append(&self, parent: &NodeId, child: NodeOrText<NodeId>) {
        self.append_node(*parent, child);
    }
    fn append_based_on_parent_node(
        &self,
        element: &NodeId,
        prev_element: &NodeId,
        child: NodeOrText<NodeId>,
    ) {
        let parent = self.dom.borrow().parent(*element).unwrap_or(*prev_element);
        self.append_node(parent, child);
    }
    fn append_doctype_to_document(
        &self,
        _name: html5ever::tendril::StrTendril,
        _public_id: html5ever::tendril::StrTendril,
        _system_id: html5ever::tendril::StrTendril,
    ) {
    }
    fn get_template_contents(&self, target: &NodeId) -> NodeId {
        *target
    }
    fn same_node(&self, x: &NodeId, y: &NodeId) -> bool {
        x == y
    }
    fn set_quirks_mode(&self, mode: QuirksMode) {
        *self.quirks.borrow_mut() = mode;
    }
    fn append_before_sibling(&self, sibling: &NodeId, new_node: NodeOrText<NodeId>) {
        let parent = self.dom.borrow().parent(*sibling);
        if let Some(parent) = parent {
            match new_node {
                NodeOrText::AppendNode(id) => {
                    self.dom
                        .borrow_mut()
                        .insert_before(parent, id, Some(*sibling));
                }
                NodeOrText::AppendText(text) => {
                    let mut dom = self.dom.borrow_mut();
                    if let Some(id) = dom.create_text(&text) {
                        dom.insert_before(parent, id, Some(*sibling));
                    }
                }
            }
        }
    }
    fn add_attrs_if_missing(&self, target: &NodeId, attrs: Vec<Attribute>) {
        let mut dom = self.dom.borrow_mut();
        for attr in attrs {
            if !dom.has_attr(*target, &attr.name.local) {
                dom.set_attr(*target, &attr.name.local, &attr.value);
            }
        }
    }
    fn remove_from_parent(&self, target: &NodeId) {
        self.dom.borrow_mut().remove(*target);
    }
    fn reparent_children(&self, node: &NodeId, new_parent: &NodeId) {
        let kids = self.dom.borrow().children(*node);
        let mut dom = self.dom.borrow_mut();
        for kid in kids {
            dom.append_child(*new_parent, kid);
        }
    }
}

/// Parse HTML with html5ever into the arena DOM.
pub fn parse_html5ever(html: &str) -> ArenaDom {
    let sink = ArenaSink::new();
    html5ever::parse_document(sink, ParseOpts::default()).one(html.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn html5ever_tree_construction() {
        // Foster parenting / implied tags: table + stray text,
        // unclosed p/li — WHATWG rules own parser approximates.
        let dom = super::parse_html5ever(
            "<!DOCTYPE html><title>T</title><p>one<p>two<ul><li>a<li>b</ul><table><tr><td>cell</td></tr>stray</table>",
        );
        assert_eq!(dom.title(), "T");
        assert_eq!(dom.query_selector_all(dom.root, "p").len(), 2);
        assert_eq!(dom.query_selector_all(dom.root, "li").len(), 2);
        assert_eq!(dom.query_selector_all(dom.root, "td").len(), 1);
        assert!(dom.text_content(dom.body()).contains("cell"));
    }
}
