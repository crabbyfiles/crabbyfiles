//! Proof/depth round 32: hostile / false-ready depth.
//!
//! Still-decoder structural parity, continued from proof31
//! (GIF/BMP joined PNM under the full audit): SVG is the
//! remaining render-decoder format carrying no EXIF/XMP
//! payload to spare, and the audit errors on its active /
//! external content (script, foreignObject, event
//! handlers, non-local references, entities, external
//! DTD, SMIL href animation) while the rasterizer renders
//! it inertly as a clean still. The audit also missed
//! reference attributes it never scanned (object/@data,
//! srcset, poster, form/@action, ping, cite, meta
//! refresh), and needle-scanned inert mentions (comments,
//! CDATA/text/title content, other attributes' values)
//! as active content -- which a decode gate must not
//! refuse.

#[cfg(test)]
mod tests {
    fn assert_audit_error(name: &str, data: &[u8]) {
        assert!(
            crate::hostile::audit_image(data).has_errors(),
            "{name}: audit must error (fixture sanity): {}",
            crate::hostile::audit_image(data).summary()
        );
    }
    fn assert_refused(name: &str, data: &[u8]) {
        assert_audit_error(name, data);
        assert!(
            crate::decode_still(data).is_err(),
            "{name}: decode_still must refuse, got {:?}",
            crate::decode_still(data).map(|img| (img.width, img.height))
        );
    }
    fn assert_decodes(name: &str, data: &[u8]) {
        assert!(
            crate::decode_still(data).is_ok(),
            "{name}: clean control must decode: {:?}",
            crate::decode_still(data).err()
        );
    }
    fn assert_clean(name: &str, data: &[u8]) {
        assert!(
            !crate::hostile::audit_image(data).has_errors(),
            "{name}: must audit clean: {}",
            crate::hostile::audit_image(data).summary()
        );
        assert_decodes(name, data);
    }

    fn svg(inner: &str) -> Vec<u8> {
        format!("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"2\" height=\"2\">{inner}</svg>")
            .into_bytes()
    }
    const RECT: &str = "<rect width=\"2\" height=\"2\" fill=\"red\"/>";

    #[test]
    fn svg_script_foreign_object_refused() {
        assert_clean("svg clean", &svg(RECT));
        assert_refused(
            "svg script",
            &svg(&format!("<script>alert(1)</script>{RECT}")),
        );
        assert_refused(
            "svg prefixed script",
            &svg(&format!("<s:script>alert(1)</s:script>{RECT}")),
        );
        assert_refused(
            "svg foreignObject",
            &svg("<foreignObject width=\"2\" height=\"2\"><body>hi</body></foreignObject>"),
        );
        assert_refused(
            "svg prefixed foreignObject",
            &svg(&format!(
                "<s:foreignObject><body>x</body></s:foreignObject>{RECT}"
            )),
        );
    }

    #[test]
    fn svg_event_handlers_refused() {
        assert_refused(
            "svg rect onload",
            &svg("<rect width=\"2\" height=\"2\" onload=\"alert(1)\"/>"),
        );
        assert_refused(
            "svg root onload",
            b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"2\" height=\"2\" onload=\"alert(1)\"><rect width=\"2\" height=\"2\"/></svg>",
        );
        assert_refused(
            "svg onclick spaced",
            &svg("<rect width=\"2\" height=\"2\" onclick = 'alert(1)'/>"),
        );
    }

    #[test]
    fn svg_external_references_refused() {
        // Local fragments and raster data URIs stay clean.
        assert_clean(
            "svg local use",
            &svg("<defs><rect id=\"r\" width=\"2\" height=\"2\"/></defs><use href=\"#r\"/>"),
        );
        assert_clean(
            "svg data raster image",
            &svg("<image href=\"data:image/png;base64,iVBORw0KGgo=\" width=\"2\" height=\"2\"/>"),
        );
        assert_refused(
            "svg external image href",
            &svg("<image href=\"https://example.invalid/x.png\" width=\"2\" height=\"2\"/>"),
        );
        assert_refused(
            "svg external use href",
            &svg(&format!("<use href=\"other.svg#x\"/>{RECT}")),
        );
        assert_refused(
            "svg external a href",
            &svg(&format!("<a href=\"https://example.invalid/\">{RECT}</a>")),
        );
        assert_refused(
            "svg xlink href",
            &svg("<image xlink:href=\"https://example.invalid/x.png\" width=\"2\" height=\"2\"/>"),
        );
        assert_refused(
            "svg nested svg data uri",
            &svg("<image href=\"data:image/svg+xml;base64,PHN2Zz48L3N2Zz4=\" width=\"2\" height=\"2\"/>"),
        );
        assert_refused(
            "svg iframe src",
            &svg(&format!("<iframe src=\"https://example.invalid/\"/>{RECT}")),
        );
        assert_refused(
            "svg link href",
            &svg(&format!(
                "<link href=\"https://example.invalid/x.css\"/>{RECT}"
            )),
        );
        assert_refused(
            "svg base href",
            &svg(&format!("<base href=\"https://example.invalid/\"/>{RECT}")),
        );
        assert_refused(
            "svg feImage href",
            &svg(&format!(
                "<filter><feImage href=\"https://example.invalid/x.png\"/></filter>{RECT}"
            )),
        );
    }

    #[test]
    fn svg_css_external_refused() {
        assert_clean(
            "svg local css url",
            &svg(&format!("<style>.a{{fill:url(#g)}}</style>{RECT}")),
        );
        assert_refused(
            "svg css import",
            &svg(&format!(
                "<style>@import 'https://example.invalid/x.css';</style>{RECT}"
            )),
        );
        assert_refused(
            "svg css url external",
            &svg(&format!(
                "<style>.a{{fill:url(https://example.invalid/x)}}</style>{RECT}"
            )),
        );
        assert_refused(
            "svg style cdata import",
            &svg(&format!(
                "<style><![CDATA[@import 'https://example.invalid/x.css';]]></style>{RECT}"
            )),
        );
        assert_refused(
            "svg style cdata url",
            &svg(&format!(
                "<style><![CDATA[.a{{fill:url(https://example.invalid/x)}}]]></style>{RECT}"
            )),
        );
        assert_refused(
            "svg style attr url",
            &svg("<rect width=\"2\" height=\"2\" style=\"fill:url(https://example.invalid/x)\"/>"),
        );
    }

    #[test]
    fn svg_entity_dtd_smil_refused() {
        assert_clean(
            "svg local animate",
            &svg("<rect width=\"2\" height=\"2\"><animate attributeName=\"opacity\" values=\"0;1\" dur=\"1s\"/></rect>"),
        );
        assert_refused(
            "svg entity",
            b"<!DOCTYPE svg [<!ENTITY x \"y\">]><svg xmlns=\"http://www.w3.org/2000/svg\" width=\"2\" height=\"2\"><rect width=\"2\" height=\"2\"/></svg>",
        );
        assert_refused(
            "svg external dtd",
            b"<!DOCTYPE svg SYSTEM \"https://example.invalid/x.dtd\"><svg xmlns=\"http://www.w3.org/2000/svg\" width=\"2\" height=\"2\"><rect width=\"2\" height=\"2\"/></svg>",
        );
        assert_refused(
            "svg smil animate href",
            &svg("<image width=\"2\" height=\"2\"><animate attributeName=\"href\" values=\"https://example.invalid/x.png\"/></image>"),
        );
        assert_refused(
            "svg smil set xlink href",
            &svg(&format!(
                "<set attributeName=\"xlink:href\" to=\"https://example.invalid/\"/>{RECT}"
            )),
        );
    }

    #[test]
    fn svg_missed_reference_attributes_refused() {
        // Reference attributes the audit never scanned:
        // each audited clean and rendered as a clean still.
        assert_clean(
            "svg local srcset",
            &svg("<image srcset=\"data:image/png;base64,iVBORw0KGgo= 1x\" width=\"2\" height=\"2\"/>"),
        );
        assert_refused(
            "svg object data",
            &svg(&format!(
                "<object data=\"https://example.invalid/x.svg\" width=\"2\" height=\"2\"/>{RECT}"
            )),
        );
        assert_refused(
            "svg image srcset",
            &svg("<image srcset=\"https://example.invalid/x.png 1x\" width=\"2\" height=\"2\"/>"),
        );
        assert_refused(
            "svg video poster",
            &svg(&format!(
                "<video poster=\"https://example.invalid/x.png\"/>{RECT}"
            )),
        );
        assert_refused(
            "svg form action",
            &svg(&format!(
                "<form action=\"https://example.invalid/\">{RECT}</form>"
            )),
        );
        assert_refused(
            "svg a ping",
            &svg(&format!(
                "<a href=\"#x\" ping=\"https://example.invalid/track\">{RECT}</a>"
            )),
        );
        assert_refused(
            "svg meta refresh",
            &svg(&format!(
                "<meta http-equiv=\"refresh\" content=\"0; url=https://example.invalid/\"/>{RECT}"
            )),
        );
    }

    #[test]
    fn svg_inert_mentions_stay_clean() {
        // Mentions of active content in comments, CDATA /
        // text / title / desc content, and other
        // attributes' values are not active content: they
        // must audit clean and keep decoding, or the new
        // decode gate would refuse inert files.
        assert_clean(
            "svg comment mentions",
            &svg(&format!(
                "<!-- <script>alert(1)</script> onload= @import url(https://example.invalid) -->{RECT}"
            )),
        );
        assert_clean(
            "svg cdata text mentions",
            &svg(&format!(
                "<text><![CDATA[onload= href=\"https://example.invalid\"]]></text>{RECT}"
            )),
        );
        assert_clean(
            "svg title desc mentions",
            &svg(&format!(
                "<title>onload= script</title><desc>href=\"https://example.invalid\"</desc>{RECT}"
            )),
        );
        assert_clean(
            "svg attr value mention",
            &svg("<rect width=\"2\" height=\"2\" data-note=\" onload=alert href=https://example.invalid\"/>"),
        );
        assert_clean(
            "svg nested svg",
            &svg("<svg width=\"1\" height=\"1\"><rect width=\"1\" height=\"1\"/></svg>"),
        );
        // A huge declared canvas is a vector claim the
        // rasterizer scales to its cap, not a pixel
        // allocation: it keeps decoding (the audit still
        // names the over-cap claim).
        let huge = b"<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"100000\" height=\"100000\"><rect width=\"2\" height=\"2\"/></svg>";
        assert_audit_error("svg huge canvas audit", huge);
        assert_decodes("svg huge canvas decodes scaled", huge);
    }
}
