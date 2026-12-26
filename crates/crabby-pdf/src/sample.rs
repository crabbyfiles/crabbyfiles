//! Generated sample PDFs used for first-run, tests and
//! screenshot QA when no file is given: a plain PDF 1.4
//! document (3 pages, outline tree, Info metadata, standard
//! Helvetica), a PDF 1.5 document whose catalog/pages/
//! outline/form live in an object stream behind an xref
//! stream. Both go through exactly the same open/render/
//! search path as a user file, so the screenshots are honest.

fn escape(s: &str) -> String {
    s.replace('\\', "\\\\")
        .replace('(', "\\(")
        .replace(')', "\\)")
}

fn text_block(lines: &[(f32, f32, f32, &str)]) -> String {
    // (x, y, size, text) — navy headings are drawn by caller ops.
    let mut out = String::new();
    for (x, y, size, text) in lines {
        out.push_str(&format!(
            "BT /F1 {size} Tf 0.07 0.13 0.24 rg {x} {y} Td ({}) Tj ET\n",
            escape(text)
        ));
    }
    out
}

/// Build the sample document bytes.
pub fn sample_pdf() -> Vec<u8> {
    sample_pdf_impl(false)
}

/// Sample variant with a nested outline tree (Welcome has two
/// children), for outline collapse/keyboard QA. The plain
/// sample's flat outline is unchanged.
pub fn outline_sample_pdf() -> Vec<u8> {
    sample_pdf_impl(true)
}

fn sample_pdf_impl(nested_outline: bool) -> Vec<u8> {
    // Page content streams. US Letter 612x792 pt.
    let page1 = format!(
        "0.07 0.13 0.24 rg 0 700 612 92 re f\n\
         0.94 0.39 0.14 rg 0 692 612 8 re f\n\
         BT /F1 30 Tf 1 1 1 rg 56 738 Td (Crabby PDF) Tj ET\n\
         BT /F1 14 Tf 0.85 0.90 0.97 rg 56 714 Td (Reader and editor-lite for the Crabby suite) Tj ET\n\
         {}\
         0.98 0.85 0.55 rg 56 470 500 64 re f\n\
         {}\
         0.07 0.13 0.24 RG 2 w 56 330 500 96 re S\n\
         {}",
        text_block(&[
            (56.0, 640.0, 19.0, "Welcome"),
            (
                56.0,
                608.0,
                13.0,
                "This page was rendered by the CrabbyFiles PDF engine:",
            ),
            (
                56.0,
                588.0,
                13.0,
                "pure Rust, own UI engine, no C and no webview."
            ),
            (
                56.0,
                556.0,
                13.0,
                "Use the outline on the left, search with Ctrl+F,"
            ),
            (
                56.0,
                536.0,
                13.0,
                "zoom with Ctrl+plus, and add highlights and notes."
            ),
        ]),
        text_block(&[
            (76.0, 505.0, 14.0, "Highlighted passage"),
            (
                76.0,
                484.0,
                12.0,
                "Annotations live in a sidecar file next to the PDF."
            ),
        ]),
        text_block(&[
            (76.0, 398.0, 14.0, "Reading checklist"),
            (76.0, 374.0, 12.0, "Page navigation, fit page and fit width"),
            (76.0, 354.0, 12.0, "Bookmarks, text search, recent files, print setup"),
        ]),
    );
    let page2 = format!(
        "0.07 0.13 0.24 rg 0 700 612 92 re f\n\
         0.94 0.39 0.14 rg 0 692 612 8 re f\n\
         BT /F1 24 Tf 1 1 1 rg 56 736 Td (Search and annotations) Tj ET\n\
         {}",
        text_block(&[
            (
                56.0,
                640.0,
                13.0,
                "Search finds text across every page and jumps"
            ),
            (
                56.0,
                620.0,
                13.0,
                "straight to the match. Try searching for the"
            ),
            (
                56.0,
                600.0,
                13.0,
                "word crabby: it appears on all three pages."
            ),
            (
                56.0,
                560.0,
                13.0,
                "Highlights keep their page and rectangle in"
            ),
            (
                56.0,
                540.0,
                13.0,
                "points, so they survive zoom and rotation."
            ),
            (
                56.0,
                500.0,
                13.0,
                "Notes pin a short comment to a spot on the"
            ),
            (56.0, 480.0, 13.0, "page. Both are saved as readable JSON."),
        ])
    );
    let page3 = format!(
        "0.07 0.13 0.24 rg 0 700 612 92 re f\n\
         0.94 0.39 0.14 rg 0 692 612 8 re f\n\
         BT /F1 24 Tf 1 1 1 rg 56 736 Td (Print and recent files) Tj ET\n\
         {}",
        text_block(&[
            (
                56.0,
                640.0,
                13.0,
                "Print setup covers paper, orientation, copies,"
            ),
            (
                56.0,
                620.0,
                13.0,
                "page ranges like 1-3,5 and fit-to-page scaling."
            ),
            (
                56.0,
                580.0,
                13.0,
                "Recent files remember where you left off,"
            ),
            (
                56.0,
                560.0,
                13.0,
                "including the last page you were reading."
            ),
            (
                56.0,
                520.0,
                13.0,
                "Crabby PDF is part of the Crabby suite, next to"
            ),
            (56.0, 500.0, 13.0, "CrabbyFiles, Terminal and Task Manager."),
            (
                56.0,
                460.0,
                13.0,
                "This sample also carries a small form: open"
            ),
            (
                56.0,
                440.0,
                13.0,
                "Document tools, then Forms, to fill it in and"
            ),
            (56.0, 420.0, 13.0, "export the values as XFDF."),
        ])
    );

    // Objects: 1 catalog, 2 pages, 3-5 page dicts, 6-8 contents,
    // 9 font, 10 info, 11 outlines root, 12-14 outline items,
    // 15 AcroForm, 16-18 form fields, 19-20 widget annotations.
    let mut objects: Vec<String> = vec![
        "<< /Type /Catalog /Pages 2 0 R /Outlines 11 0 R /PageMode /UseOutlines /AcroForm 15 0 R >>".into(),
        "<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R] /Count 3 >>".into(),
        page_dict_with_widgets(6),
        page_dict(7),
        page_dict(8),
        stream(&page1),
        stream(&page2),
        stream(&page3),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
            .into(),
        "<< /Title (Crabby PDF Sample) /Author (Crabby suite) /Creator (crabby-pdf) >>".into(),
        "<< /Type /Outlines /First 12 0 R /Last 14 0 R /Count 3 >>".into(),
        "<< /Title (Welcome) /Parent 11 0 R /Next 13 0 R /Dest [3 0 R /XYZ 0 792 0] >>".into(),
        "<< /Title (Search and annotations) /Parent 11 0 R /Prev 12 0 R /Next 14 0 R /Dest [4 0 R /XYZ 0 792 0] >>".into(),
        "<< /Title (Print and recent files) /Parent 11 0 R /Prev 13 0 R /Dest [5 0 R /XYZ 0 792 0] >>".into(),
        // AcroForm: a required text field, a checkbox and a
        // choice, so the Forms dialog has real fields to fill
        // on first run (values export as XFDF/FDF).
        "<< /Fields [16 0 R 17 0 R 18 0 R] /NeedAppearances true >>".into(),
        "<< /FT /Tx /T (full_name) /TU (Your full name) /Ff 2 /MaxLen 60 /Kids [19 0 R] >>".into(),
        "<< /FT /Btn /T (agree) /TU (I agree) /V /Off /Kids [20 0 R] >>".into(),
        "<< /FT /Ch /T (color) /TU (Favourite colour) /Opt [(red) (green) (blue)] /V (green) >>".into(),
        "<< /Type /Annot /Subtype /Widget /Rect [56 300 320 324] /Parent 16 0 R >>".into(),
        "<< /Type /Annot /Subtype /Widget /Rect [56 264 74 282] /Parent 17 0 R >>".into(),
    ];
    if nested_outline {
        // 21-22: children of Welcome (12); root count grows.
        objects[10] = "<< /Type /Outlines /First 12 0 R /Last 14 0 R /Count 5 >>".into();
        objects[11] = "<< /Title (Welcome) /Parent 11 0 R /Next 13 0 R             /First 21 0 R /Last 22 0 R /Count 2 /Dest [3 0 R /XYZ 0 792 0] >>"
            .into();
        objects.push(
            "<< /Title (Getting started) /Parent 12 0 R /Next 22 0 R /Dest [3 0 R /XYZ 0 640 0] >>"
                .into(),
        );
        objects.push(
            "<< /Title (Reading checklist) /Parent 12 0 R /Prev 21 0 R /Dest [3 0 R /XYZ 0 426 0] >>"
                .into(),
        );
    }

    let mut pdf = String::from("%PDF-1.4\n");
    let mut offsets = Vec::new();
    for (i, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.push_str(&format!("{} 0 obj\n{body}\nendobj\n", i + 1));
    }
    let xref = pdf.len();
    pdf.push_str(&format!("xref\n0 {}\n", objects.len() + 1));
    pdf.push_str("0000000000 65535 f \n");
    for off in &offsets {
        pdf.push_str(&format!("{off:010} 00000 n \n"));
    }
    pdf.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R /Info 10 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    ));
    pdf.into_bytes()
}

/// zlib stream of stored (uncompressed) DEFLATE blocks — a
/// valid FlateDecode payload without a compressor dependency.
fn zlib_stored(data: &[u8]) -> Vec<u8> {
    let mut out = vec![0x78, 0x01];
    if data.is_empty() {
        out.extend_from_slice(&[1, 0, 0, 0xff, 0xff]);
    }
    for (idx, chunk) in data.chunks(65535).enumerate() {
        let last = (idx + 1) * 65535 >= data.len();
        out.push(u8::from(last));
        let len = chunk.len() as u16;
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&(!len).to_le_bytes());
        out.extend_from_slice(chunk);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &byte in data {
        a = (a + byte as u32) % 65521;
        b = (b + a) % 65521;
    }
    out.extend_from_slice(&((b << 16) | a).to_be_bytes());
    out
}

/// A PDF 1.5 document the way real producers write one: the
/// catalog, page tree, pages, font, outline, AcroForm, field,
/// widget and Info objects live inside a FlateDecode object
/// stream, and the cross-reference is a FlateDecode xref
/// stream (`/W [1 4 2]`, PNG predictor 10) with type-0/1/2
/// entries. Only the two content streams, the object stream
/// and the xref stream are plain indirect objects. Used by
/// tests and screenshot QA (`CRABBY_PDF_SAMPLE=objstm`) so the
/// compressed path is exercised exactly like a user file.
pub fn compressed_sample_pdf() -> Vec<u8> {
    let page1 = format!(
        "0.07 0.13 0.24 rg 0 700 612 92 re f\n\
         0.94 0.39 0.14 rg 0 692 612 8 re f\n\
         BT /F1 30 Tf 1 1 1 rg 56 738 Td (Compressed PDF) Tj ET\n\
         BT /F1 14 Tf 0.85 0.90 0.97 rg 56 714 Td (Catalog, pages, outline and form in an object stream) Tj ET\n\
         {}\
         0.98 0.85 0.55 rg 56 470 500 64 re f\n\
         {}\
         0.07 0.13 0.24 RG 2 w 56 330 500 96 re S\n\
         1 1 1 rg 56 268 264 24 re f\n\
         0.07 0.13 0.24 RG 1 w 56 268 264 24 re S\n\
         {}",
        text_block(&[
            (56.0, 640.0, 19.0, "Object streams, found"),
            (
                56.0,
                608.0,
                13.0,
                "This crabby page dictionary lives inside an object stream,",
            ),
            (
                56.0,
                588.0,
                13.0,
                "behind a cross-reference stream. Search still finds it.",
            ),
            (
                56.0,
                556.0,
                13.0,
                "The outline on the left and the form field below",
            ),
            (56.0, 536.0, 13.0, "were compressed objects too."),
        ]),
        text_block(&[
            (76.0, 505.0, 14.0, "Searchable quokka"),
            (
                76.0,
                484.0,
                12.0,
                "Try Ctrl+F for quokka: only this page mentions it.",
            ),
        ]),
        text_block(&[
            (76.0, 398.0, 14.0, "What to check"),
            (76.0, 374.0, 12.0, "Bookmarks jump, search hits, the form fills"),
            (76.0, 354.0, 12.0, "Full name field (from the object stream):"),
        ]),
    );
    let page2 = format!(
        "0.07 0.13 0.24 rg 0 700 612 92 re f\n\
         0.94 0.39 0.14 rg 0 692 612 8 re f\n\
         BT /F1 24 Tf 1 1 1 rg 56 736 Td (Second compressed page) Tj ET\n\
         {}",
        text_block(&[
            (
                56.0,
                640.0,
                13.0,
                "A second crabby page, also reached through the",
            ),
            (56.0, 620.0, 13.0, "object stream and the xref stream."),
            (
                56.0,
                580.0,
                13.0,
                "Incremental updates can still append plain objects",
            ),
            (56.0, 560.0, 13.0, "on top of this file."),
        ]),
    );

    // Objects hidden in the object stream (15): catalog, pages,
    // both page dicts, font, outlines root + items, AcroForm,
    // field, widget, Info.
    let contained: Vec<(u32, String)> = vec![
        (1, "<< /Type /Catalog /Pages 2 0 R /Outlines 8 0 R /PageMode /UseOutlines /AcroForm 11 0 R >>".into()),
        (2, "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>".into()),
        (3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 7 0 R >> >> /Contents 5 0 R /Annots [13 0 R] >>".into()),
        (4, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 7 0 R >> >> /Contents 6 0 R >>".into()),
        (7, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".into()),
        (8, "<< /Type /Outlines /First 9 0 R /Last 10 0 R /Count 2 >>".into()),
        (9, "<< /Title (Compressed chapter) /Parent 8 0 R /Next 10 0 R /Dest [3 0 R /XYZ 0 792 0] >>".into()),
        (10, "<< /Title (Form chapter) /Parent 8 0 R /Prev 9 0 R /Dest [4 0 R /XYZ 0 792 0] >>".into()),
        (11, "<< /Fields [12 0 R] /NeedAppearances true >>".into()),
        (12, "<< /FT /Tx /T (full_name) /TU (Your full name) /Ff 2 /MaxLen 60 /V (Ada Lovelace) /Kids [13 0 R] >>".into()),
        (13, "<< /Type /Annot /Subtype /Widget /Rect [56 268 320 292] /Parent 12 0 R /P 3 0 R /DA (0 0 0 rg /Helv 11 Tf) /F 4 >>".into()),
        (14, "<< /Title (Compressed Crabby PDF) /Author (Crabby suite) /Creator (crabby-pdf) >>".into()),
    ];
    let mut header = String::new();
    let mut bodies = String::new();
    for (num, body) in &contained {
        header.push_str(&format!("{num} {} ", bodies.len()));
        bodies.push_str(body);
        bodies.push('\n');
    }
    let objstm_plain = format!("{header}{bodies}");
    let objstm_data = zlib_stored(objstm_plain.as_bytes());
    let objstm = format!(
        "<< /Type /ObjStm /N {} /First {} /Length {} /Filter /FlateDecode >>\nstream\n",
        contained.len(),
        header.len(),
        objstm_data.len()
    );

    let mut pdf: Vec<u8> = b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets: std::collections::BTreeMap<u32, usize> = Default::default();
    let mut write_plain = |pdf: &mut Vec<u8>, num: u32, dict: &str, stream: &[u8]| {
        offsets.insert(num, pdf.len());
        pdf.extend_from_slice(format!("{num} 0 obj\n{dict}").as_bytes());
        pdf.extend_from_slice(stream);
        pdf.extend_from_slice(b"\nendstream\nendobj\n");
    };
    // Content streams (5, 6) cannot live in an object stream.
    write_plain(
        &mut pdf,
        5,
        &format!("<< /Length {} >>\nstream\n", page1.len()),
        page1.as_bytes(),
    );
    write_plain(
        &mut pdf,
        6,
        &format!("<< /Length {} >>\nstream\n", page2.len()),
        page2.as_bytes(),
    );
    write_plain(&mut pdf, 15, &objstm, &objstm_data);

    // Xref stream (16): /W [1 4 2], /Index [0 17], predictor
    // 12 with one filter byte (0 = None) per 7-byte entry.
    let contained_index: std::collections::BTreeMap<u32, u32> = contained
        .iter()
        .enumerate()
        .map(|(i, (num, _))| (*num, i as u32))
        .collect();
    let xref_offset = pdf.len();
    let mut rows: Vec<u8> = Vec::new();
    for num in 0..17u32 {
        rows.push(0); // PNG filter: None
        if num == 0 {
            rows.extend_from_slice(&[0, 0, 0, 0, 0, 0xff, 0xff]);
        } else if let Some(index) = contained_index.get(&num) {
            rows.push(2);
            rows.extend_from_slice(&15u32.to_be_bytes());
            rows.extend_from_slice(&(*index as u16).to_be_bytes());
        } else {
            let offset = if num == 16 {
                xref_offset
            } else {
                offsets[&num]
            };
            rows.push(1);
            rows.extend_from_slice(&(offset as u32).to_be_bytes());
            rows.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    let xref_data = zlib_stored(&rows);
    pdf.extend_from_slice(
        format!(
            "16 0 obj\n<< /Type /XRef /Size 17 /Root 1 0 R /Info 14 0 R \
             /W [1 4 2] /Index [0 17] /Length {} /Filter /FlateDecode \
             /DecodeParms << /Predictor 10 /Columns 7 >> >>\nstream\n",
            xref_data.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&xref_data);
    pdf.extend_from_slice(
        format!("\nendstream\nendobj\nstartxref\n{xref_offset}\n%%EOF\n").as_bytes(),
    );
    pdf
}

/// A hybrid-reference PDF the way Word/Excel write one
/// (ISO 32000 §7.5.8.4): `startxref` points at a classic
/// cross-reference *table* whose subsections cover only the
/// uncompressed objects (so a pre-1.5 reader can open the
/// file), and the trailer's `/XRefStm` points at a
/// cross-reference *stream* whose `/Index` subsections cover
/// only the compressed objects' type-2 entries. Coverage is
/// disjoint; a 1.5-aware reader merges both. Validated
/// against poppler (`pdfinfo`/`pdftotext`) on the VM. Used by
/// tests and screenshot QA (`CRABBY_PDF_SAMPLE=hybrid`).
pub fn hybrid_sample_pdf() -> Vec<u8> {
    build_hybrid(false)
}

/// The hybrid sample with deliberately conflicting table vs
/// stream entries (non-canonical coverage: the table covers
/// every number, as some producers write), to pin the merge
/// rule this reader applies on conflict — stream wins within
/// the revision:
/// - object 5: table `n` -> a stale decoy content stream,
///   stream type 1 -> the real content stream;
/// - object 6: table `f`, stream type 1 -> the real content;
/// - object 10: table `n` -> a stale decoy Info dictionary,
///   stream type 2 -> the real Info in the object stream;
/// - object 13: table `n` -> a plain dictionary, stream
///   type 0 -> free (deleted by the stream entry).
pub fn hybrid_conflicting_sample_pdf() -> Vec<u8> {
    build_hybrid(true)
}

fn build_hybrid(conflicting: bool) -> Vec<u8> {
    let page1 = format!(
        "0.07 0.13 0.24 rg 0 700 612 92 re f\n\
         BT /F1 30 Tf 1 1 1 rg 56 738 Td (Hybrid PDF) Tj ET\n\
         {}",
        text_block(&[
            (56.0, 640.0, 19.0, "Table plus stream"),
            (
                56.0,
                608.0,
                13.0,
                "The catalog lives in an object stream, absent",
            ),
            (
                56.0,
                588.0,
                13.0,
                "from the classic table. The quokka is in the stream.",
            ),
        ]),
    );
    let page2 = format!(
        "0.07 0.13 0.24 rg 0 700 612 92 re f\n\
         BT /F1 24 Tf 1 1 1 rg 56 736 Td (Second hybrid page) Tj ET\n\
         {}",
        text_block(&[
            (56.0, 640.0, 13.0, "This page dictionary is compressed too.",),
            (56.0, 620.0, 13.0, "Search still finds the word rendezvous."),
        ]),
    );
    // Contained in the object stream (11): catalog, pages,
    // both page dicts, font, outlines root + item, Info.
    let contained: Vec<(u32, String)> = vec![
        (1, "<< /Type /Catalog /Pages 2 0 R /Outlines 8 0 R /PageMode /UseOutlines >>".into()),
        (2, "<< /Type /Pages /Kids [3 0 R 4 0 R] /Count 2 >>".into()),
        (3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 7 0 R >> >> /Contents 5 0 R >>".into()),
        (4, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 7 0 R >> >> /Contents 6 0 R >>".into()),
        (7, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".into()),
        (8, "<< /Type /Outlines /First 9 0 R /Last 9 0 R /Count 1 >>".into()),
        (9, "<< /Title (Hybrid chapter) /Parent 8 0 R /Dest [3 0 R /XYZ 0 792 0] >>".into()),
        (10, "<< /Title (Hybrid Crabby PDF) /Author (Crabby suite) /Creator (crabby-pdf) >>".into()),
    ];
    let mut header = String::new();
    let mut bodies = String::new();
    for (num, body) in &contained {
        header.push_str(&format!("{num} {} ", bodies.len()));
        bodies.push_str(body);
        bodies.push('\n');
    }
    let objstm_data = zlib_stored(format!("{header}{bodies}").as_bytes());

    let mut pdf: Vec<u8> = b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets: std::collections::BTreeMap<u32, usize> = Default::default();
    let write_plain = |pdf: &mut Vec<u8>, num: u32, body: &[u8]| {
        let at = pdf.len();
        pdf.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
        at
    };
    // Conflicting variant: decoys the table points at. They sit
    // before the real objects so a plain scan-for-objects
    // fallback (later revision wins) cannot mask a wrong
    // table-over-stream merge for object 10, and object 5's
    // decoy text is what a table-first reader would extract.
    let mut decoy5 = 0usize;
    let mut decoy10 = 0usize;
    if conflicting {
        let stale = "BT /F1 24 Tf 56 700 Td (Stale table content) Tj ET\n";
        decoy5 = write_plain(
            &mut pdf,
            5,
            format!("<< /Length {} >>\nstream\n{stale}endstream", stale.len()).as_bytes(),
        );
        decoy10 = write_plain(
            &mut pdf,
            10,
            b"<< /Title (Stale table title) /Author (Decoy) >>",
        );
    }
    for (num, content) in [(5u32, &page1), (6, &page2)] {
        let at = write_plain(
            &mut pdf,
            num,
            format!(
                "<< /Length {} >>\nstream\n{content}endstream",
                content.len()
            )
            .as_bytes(),
        );
        offsets.insert(num, at);
    }
    let objstm_dict = format!(
        "<< /Type /ObjStm /N {} /First {} /Length {} /Filter /FlateDecode >>\nstream\n",
        contained.len(),
        header.len(),
        objstm_data.len()
    );
    let mut objstm_body = objstm_dict.into_bytes();
    objstm_body.extend_from_slice(&objstm_data);
    objstm_body.extend_from_slice(b"\nendstream");
    offsets.insert(11, write_plain(&mut pdf, 11, &objstm_body));
    let mut extra13 = 0usize;
    if conflicting {
        extra13 = write_plain(&mut pdf, 13, b"<< /Title (Deleted by stream) >>");
    }

    let size: u32 = if conflicting { 14 } else { 13 };
    let contained_index: std::collections::BTreeMap<u32, u32> = contained
        .iter()
        .enumerate()
        .map(|(i, (num, _))| (*num, i as u32))
        .collect();
    // Cross-reference stream (12). Canonical form: /Index
    // subsections cover only the compressed objects (1-4,
    // 7-10). Conflicting form: every number, with the
    // authoritative entry for each conflict.
    let xref_stm_at = pdf.len();
    offsets.insert(12, xref_stm_at);
    let stream_nums: Vec<u32> = if conflicting {
        (0..size).collect()
    } else {
        contained.iter().map(|(num, _)| *num).collect()
    };
    let index = if conflicting {
        format!("0 {size}")
    } else {
        "1 4 7 4".to_string()
    };
    let mut rows: Vec<u8> = Vec::new();
    for num in stream_nums {
        if num == 0 || (conflicting && num == 13) {
            rows.extend_from_slice(&[0, 0, 0, 0, 0, 0xff, 0xff]);
        } else if let Some(index) = contained_index.get(&num) {
            rows.push(2);
            rows.extend_from_slice(&11u32.to_be_bytes());
            rows.extend_from_slice(&(*index as u16).to_be_bytes());
        } else {
            rows.push(1);
            rows.extend_from_slice(&(offsets[&num] as u32).to_be_bytes());
            rows.extend_from_slice(&0u16.to_be_bytes());
        }
    }
    let xref_data = zlib_stored(&rows);
    pdf.extend_from_slice(
        format!(
            "12 0 obj\n<< /Type /XRef /Size {size} /Root 1 0 R /Info 10 0 R \
             /W [1 4 2] /Index [{index}] /Length {} /Filter /FlateDecode >>\nstream\n",
            xref_data.len()
        )
        .as_bytes(),
    );
    pdf.extend_from_slice(&xref_data);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");

    // Classic table (`startxref` points here). Canonical
    // form: subsections cover only object 0 and the plain
    // objects. Conflicting form: every number, compressed
    // objects free, decoys in use.
    let table_at = pdf.len();
    pdf.extend_from_slice(b"xref\n");
    let table_nums: Vec<u32> = if conflicting {
        (0..size).collect()
    } else {
        vec![0, 5, 6, 11, 12]
    };
    let mut i = 0;
    while i < table_nums.len() {
        let start = table_nums[i];
        let mut j = i;
        while j + 1 < table_nums.len() && table_nums[j + 1] == table_nums[j] + 1 {
            j += 1;
        }
        pdf.extend_from_slice(format!("{start} {}\n", j - i + 1).as_bytes());
        for num in &table_nums[i..=j] {
            let num = *num;
            let entry = if num == 0 {
                "0000000000 65535 f \n".to_string()
            } else if conflicting && num == 5 {
                format!("{decoy5:010} 00000 n \n")
            } else if conflicting && num == 10 {
                format!("{decoy10:010} 00000 n \n")
            } else if conflicting && num == 13 {
                format!("{extra13:010} 00000 n \n")
            } else if contained_index.contains_key(&num) || (conflicting && num == 6) {
                "0000000000 65535 f \n".to_string()
            } else {
                format!("{:010} 00000 n \n", offsets[&num])
            };
            pdf.extend_from_slice(entry.as_bytes());
        }
        i = j + 1;
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {size} /Root 1 0 R /Info 10 0 R /XRefStm {xref_stm_at} >>\n\
             startxref\n{table_at}\n%%EOF\n"
        )
        .as_bytes(),
    );
    pdf
}

fn page_dict_with_widgets(contents: u32) -> String {
    format!(
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
         /Resources << /Font << /F1 9 0 R >> >> /Contents {contents} 0 R \
         /Annots [19 0 R 20 0 R] >>"
    )
}

fn page_dict(contents: u32) -> String {
    format!(
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
         /Resources << /Font << /F1 9 0 R >> >> /Contents {contents} 0 R >>"
    )
}

fn stream(content: &str) -> String {
    format!(
        "<< /Length {} >>\nstream\n{content}endstream",
        content.len()
    )
}

/// A one-page PDF 1.5 document with optional content
/// (layers), the way CAD/Illustrator exports carry them:
/// five registered groups -- Base artwork and Annotations
/// ON, Draft watermark OFF in the default configuration,
/// Locked frame ON and `/Locked` (the panel must refuse to
/// toggle it), Print marks OFF with a `/Design` intent
/// (visible on screen, not toggleable in the View context).
/// The default configuration's `/Order` nests Base artwork
/// and a Review subgroup (Annotations, Draft watermark)
/// under an Artwork heading, lists Locked frame at the top
/// level, and omits Print marks entirely -- the panel must
/// append it after the ordered rows. Two alternate
/// `/Configs` configurations exercise the selector:
/// "Print proof" (`/BaseState /OFF`, Base/Locked/Print
/// marks ON, `/Intent [/View /Design]` so Print marks
/// becomes toggleable, its own `/Order`) and "Review only"
/// (`/BaseState /Unchanged`, Draft ON, a View `/AS`
/// application turning Base artwork OFF through its
/// `/Usage` recommendation, no `/Locked`). The default
/// configuration also carries Print/Export `/AS`
/// applications: Annotations neither print nor export,
/// Print marks print, and the Draft watermark exports
/// even though it is hidden on screen. A second
/// "Print proof" configuration from another `/Creator`
/// exercises duplicate-name disambiguation in the
/// selector.
/// Each layer draws its own labelled text through
/// `/OC /name BDC ... EMC` marked content, so extraction,
/// rendering and the Layers panel toggles can be checked
/// against each other. Used by tests and screenshot QA
/// (`CRABBY_PDF_SAMPLE=layers`); committed byte-for-byte as
/// `tests/fixtures/crabby-layers.pdf` for the Poppler
/// cross-check (see that directory's README).
pub fn layered_sample_pdf() -> Vec<u8> {
    let content = concat!(
        "0.07 0.13 0.24 rg 0 700 612 92 re f\n",
        "0.94 0.39 0.14 rg 0 692 612 8 re f\n",
        "BT /F1 28 Tf 1 1 1 rg 56 738 Td (Layered document) Tj ET\n",
        "BT /F1 14 Tf 0.85 0.90 0.97 rg 56 714 Td (Optional content groups, toggled from the Layers panel) Tj ET\n",
        // Base artwork (ON).
        "/OC /OCBase BDC\n",
        "BT /F1 18 Tf 0.07 0.13 0.24 rg 56 640 Td (Base layer) Tj ET\n",
        "BT /F1 13 Tf 0.07 0.13 0.24 rg 56 612 Td (The base artwork is visible by default.) Tj ET\n",
        "0.85 0.90 0.97 rg 56 470 500 110 re f\n",
        "BT /F1 13 Tf 0.07 0.13 0.24 rg 76 540 Td (Base artwork panel) Tj ET\n",
        "EMC\n",
        // Annotations (ON).
        "/OC /OCNotes BDC\n",
        "0.98 0.85 0.55 rg 56 380 500 64 re f\n",
        "BT /F1 14 Tf 0.07 0.13 0.24 rg 76 418 Td (Annotation layer) Tj ET\n",
        "BT /F1 12 Tf 0.07 0.13 0.24 rg 76 396 Td (Review notes live on their own layer.) Tj ET\n",
        "EMC\n",
        // Draft watermark (OFF by default).
        "/OC /OCDraft BDC\n",
        "BT /F1 54 Tf 0.94 0.39 0.14 rg 196 250 Td (DRAFT) Tj ET\n",
        "BT /F1 13 Tf 0.94 0.39 0.14 rg 56 330 Td (Draft layer secret: hidden until toggled on.) Tj ET\n",
        "EMC\n",
        // Locked frame (ON, /Locked).
        "/OC /OCFrame BDC\n",
        "0.07 0.13 0.24 RG 2 w 36 120 540 540 re S\n",
        "BT /F1 12 Tf 0.07 0.13 0.24 rg 48 140 Td (Locked frame) Tj ET\n",
        "EMC\n",
        // Print marks (OFF, /Design intent: still on screen).
        "/OC /OCMarks BDC\n",
        "0 0 0 RG 1 w 24 24 m 60 24 l S 24 24 m 24 60 l S ",
        "552 24 m 588 24 l S 588 24 m 588 60 l S ",
        "24 768 m 60 768 l S 24 768 m 24 732 l S ",
        "552 768 m 588 768 l S 588 768 m 588 732 l S\n",
        "BT /F1 12 Tf 0 0 0 rg 56 84 Td (Print marks (Design intent)) Tj ET\n",
        "EMC\n",
    );
    let objects: Vec<String> = vec![
        "<< /Type /Catalog /Pages 2 0 R /OCProperties <<          /OCGs [6 0 R 7 0 R 8 0 R 9 0 R 10 0 R]          /D << /Name (Working view) /Creator (Crabby suite) /BaseState /ON /OFF [8 0 R 10 0 R]          /Locked [9 0 R]          /AS [<< /Event /Print /Category [/Print] /OCGs [7 0 R 10 0 R] >>          << /Event /Export /Category [/Export] /OCGs [8 0 R 7 0 R] >>]          /Order [[(Artwork) 6 0 R [(Review) 7 0 R 8 0 R]] 9 0 R] >>          /Configs [<< /Name (Print proof) /Creator (Crabby suite) /BaseState /OFF          /ON [6 0 R 9 0 R 10 0 R] /Locked [9 0 R]          /Intent [/View /Design]          /Order [[(Proof) 10 0 R 6 0 R] 9 0 R 7 0 R 8 0 R] >>          << /Name (Review only) /Creator (Crabby suite) /BaseState /Unchanged /ON [6 0 R 8 0 R]          /AS [<< /Event /View /Category [/View] /OCGs [6 0 R] >>]          /Order [7 0 R 8 0 R 6 0 R 9 0 R] >>          << /Name (Print proof) /Creator (Acme CAD) /BaseState /ON          /OFF [7 0 R] /Locked [9 0 R] >>] >> >>"
            .into(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]          /Resources << /Font << /F1 5 0 R >> /Properties <<          /OCBase 6 0 R /OCNotes 7 0 R /OCDraft 8 0 R          /OCFrame 9 0 R /OCMarks 10 0 R >> >> /Contents 4 0 R >>"
            .into(),
        stream(content),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".into(),
        "<< /Type /OCG /Name (Base artwork)          /Usage << /View << /ViewState /OFF >> >> >>".into(),
        "<< /Type /OCG /Name (Annotations)          /Usage << /Print << /PrintState /OFF >>          /Export << /ExportState /OFF >> >> >>".into(),
        "<< /Type /OCG /Name (Draft watermark)          /Usage << /Export << /ExportState /ON >> >> >>".into(),
        "<< /Type /OCG /Name (Locked frame) >>".into(),
        "<< /Type /OCG /Name (Print marks) /Intent /Design          /Usage << /Print << /PrintState /ON >> >> >>".into(),
        "<< /Title (Layered Crabby PDF) /Author (Crabby suite) >>".into(),
    ];
    let mut pdf = String::from("%PDF-1.5\n");
    let mut offsets = Vec::new();
    for (i, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.push_str(&format!("{} 0 obj\n{body}\nendobj\n", i + 1));
    }
    let xref = pdf.len();
    pdf.push_str(&format!("xref\n0 {}\n", objects.len() + 1));
    pdf.push_str("0000000000 65535 f \n");
    for off in &offsets {
        pdf.push_str(&format!("{off:010} 00000 n \n"));
    }
    pdf.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R /Info 11 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    ));
    pdf.into_bytes()
}

/// A layered document whose groups are managed by `/AS`
/// usage applications against the reader context: "Zoom
/// detail" shows only between 150% and 400% zoom
/// (`/Usage /Zoom << /min 1.5 /max 4 >>`, View event,
/// `/Category [/Zoom]`), and "French text" shows when the
/// reader locale is French (`/Usage /Language << /Lang
/// (fr) /Preferred false >>`, `/Category [/Language]`),
/// and "Reviewer notes" show for a named individual
/// (`/Usage /User << /Type /Ind /Name [(Ada Lovelace)
/// (Grace Hopper)] >>`, `/Category [/User]`). Used by
/// tests and screenshot QA
/// (`CRABBY_PDF_SAMPLE=context`); committed byte-for-byte
/// as `tests/fixtures/crabby-layers-context.pdf` for the
/// Poppler cross-check (see that directory's README).
pub fn context_sample_pdf() -> Vec<u8> {
    let content = concat!(
        "0.07 0.13 0.24 rg 0 700 612 92 re f\n",
        "0.94 0.39 0.14 rg 0 692 612 8 re f\n",
        "BT /F1 28 Tf 1 1 1 rg 56 738 Td (Context layers) Tj ET\n",
        "BT /F1 14 Tf 0.85 0.90 0.97 rg 56 714 Td (Layers managed by zoom, language and user) Tj ET\n",
        "/OC /OCBase BDC\n",
        "BT /F1 18 Tf 0.07 0.13 0.24 rg 56 640 Td (Base layer) Tj ET\n",
        "BT /F1 13 Tf 0.07 0.13 0.24 rg 56 612 Td (Always visible base artwork.) Tj ET\n",
        "EMC\n",
        "/OC /OCZoom BDC\n",
        "0.85 0.90 0.97 rg 56 470 500 64 re f\n",
        "BT /F1 14 Tf 0.07 0.13 0.24 rg 76 508 Td (Zoom detail layer) Tj ET\n",
        "BT /F1 12 Tf 0.07 0.13 0.24 rg 76 486 Td (Fine detail shown from 150% to 400% zoom.) Tj ET\n",
        "EMC\n",
        "/OC /OCFr BDC\n",
        "0.98 0.85 0.55 rg 56 380 500 64 re f\n",
        "BT /F1 14 Tf 0.07 0.13 0.24 rg 76 418 Td (French layer) Tj ET\n",
        "BT /F1 12 Tf 0.07 0.13 0.24 rg 76 396 Td (Texte en francais, visible en locale fr.) Tj ET\n",
        "EMC\n",
        "/OC /OCUser BDC\n",
        "0.85 0.90 0.97 rg 56 290 500 64 re f\n",
        "BT /F1 14 Tf 0.07 0.13 0.24 rg 76 328 Td (Reviewer layer) Tj ET\n",
        "BT /F1 12 Tf 0.07 0.13 0.24 rg 76 306 Td (Notes for the named reviewer identity.) Tj ET\n",
        "EMC\n",
    );
    let objects: Vec<String> = vec![
        "<< /Type /Catalog /Pages 2 0 R /OCProperties <<          /OCGs [6 0 R 7 0 R 8 0 R 9 0 R]          /D << /Name (Context view) /Creator (Crabby suite) /BaseState /ON          /AS [<< /Event /View /Category [/Zoom] /OCGs [7 0 R] >>          << /Event /View /Category [/Language] /OCGs [8 0 R] >>          << /Event /View /Category [/User] /OCGs [9 0 R] >>]          /Order [[(Context) 6 0 R 7 0 R 8 0 R 9 0 R]] >> >> >>"
            .into(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792]          /Resources << /Font << /F1 5 0 R >> /Properties <<          /OCBase 6 0 R /OCZoom 7 0 R /OCFr 8 0 R /OCUser 9 0 R >> >> /Contents 4 0 R >>"
            .into(),
        stream(content),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".into(),
        "<< /Type /OCG /Name (Base artwork) >>".into(),
        "<< /Type /OCG /Name (Zoom detail)          /Usage << /Zoom << /min 1.5 /max 4 >> >> >>".into(),
        "<< /Type /OCG /Name (French text)          /Usage << /Language << /Lang (fr) /Preferred false >> >> >>".into(),
        "<< /Type /OCG /Name (Reviewer notes)          /Usage << /User << /Type /Ind /Name [(Ada Lovelace) (Grace Hopper)] >> >> >>".into(),
        "<< /Title (Context Crabby PDF) /Author (Crabby suite) >>".into(),
    ];
    let mut pdf = String::from("%PDF-1.5\n");
    let mut offsets = Vec::new();
    for (i, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.push_str(&format!("{} 0 obj\n{body}\nendobj\n", i + 1));
    }
    let xref = pdf.len();
    pdf.push_str(&format!("xref\n0 {}\n", objects.len() + 1));
    pdf.push_str("0000000000 65535 f \n");
    for off in &offsets {
        pdf.push_str(&format!("{off:010} 00000 n \n"));
    }
    pdf.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R /Info 10 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    ));
    pdf.into_bytes()
}

/// An owner-restricted encrypted PDF the way Acrobat/Ghostscript
/// write one: `/V 2 /R 3`, RC4-128, empty user password (opens
/// without a prompt), owner password set, permissions locked
/// down (`/P -3904`). Every string and the content stream are
/// RC4-encrypted under their per-object keys; the encryption
/// dictionary (20) and file ID are not. Used by tests and
/// screenshot QA (`CRABBY_PDF_SAMPLE=encrypted`) so the
/// decryption path is exercised exactly like a user file.
pub fn encrypted_sample_pdf() -> Vec<u8> {
    encrypted_sample(
        b"",
        "Encrypted PDF",
        "Owner-restricted, no open password",
        "Decrypted in memory",
        [
            "This page, its outline, search text and form field were",
            "RC4-128 encrypted. The secret rendezvous word is quokka.",
            "The original file is untouched; decryption is read-only.",
        ],
        "Encrypted Crabby PDF",
        "Decrypted chapter",
    )
}

/// The same encrypted document with a non-empty user password
/// (`crabby-user`; owner `crabby-owner`), so opening it needs
/// the password prompt. Used by tests and screenshot QA
/// (`CRABBY_PDF_SAMPLE=locked`, `CRABBY_PDF_DIALOG=password` /
/// `password-error`) so the prompt path is exercised exactly
/// like a user file. The password is a published sample
/// credential, not a secret.
pub fn password_sample_pdf() -> Vec<u8> {
    encrypted_sample(
        b"crabby-user",
        "Password-protected PDF",
        "User password required to open",
        "Unlocked with the prompt",
        [
            "This page only decrypted after the password prompt",
            "authenticated. The secret rendezvous word is quokka.",
            "The password was used once and never stored.",
        ],
        "Password-protected Crabby PDF",
        "Unlocked chapter",
    )
}

#[allow(clippy::too_many_arguments)]
fn encrypted_sample(
    user_password: &[u8],
    heading: &str,
    subtitle: &str,
    section: &str,
    lines: [&str; 3],
    title: &str,
    outline_title: &str,
) -> Vec<u8> {
    use crate::decrypt::{entries_r234, map_strings_in_body, md5, rc4};
    let content = format!(
        "0.07 0.13 0.24 rg 0 700 612 92 re f\n\
         0.94 0.39 0.14 rg 0 692 612 8 re f\n\
         BT /F1 30 Tf 1 1 1 rg 56 738 Td ({heading}) Tj ET\n\
         BT /F1 14 Tf 0.85 0.90 0.97 rg 56 714 Td ({subtitle}) Tj ET\n\
         {}\
         0.98 0.85 0.55 rg 56 470 500 64 re f\n\
         {}",
        text_block(&[
            (56.0, 640.0, 19.0, section),
            (56.0, 608.0, 13.0, lines[0]),
            (56.0, 588.0, 13.0, lines[1]),
            (56.0, 556.0, 13.0, lines[2]),
        ]),
        text_block(&[
            (76.0, 505.0, 14.0, "Standard security handler"),
            (
                76.0,
                484.0,
                12.0,
                "R3 file key, per-object RC4 keys, Standard handler.",
            ),
        ]),
    );
    let id: [u8; 16] = *b"crabby-encrypted";
    let permissions = -3904;
    let (o, u, file_key) = entries_r234(
        user_password,
        b"crabby-owner",
        permissions,
        &id,
        3,
        16,
        true,
    );
    let object_key = |num: u32| -> Vec<u8> {
        let mut input = file_key.clone();
        input.extend_from_slice(&num.to_le_bytes()[..3]);
        input.extend_from_slice(&0u16.to_le_bytes());
        md5(&input)[..16].to_vec()
    };
    // (number, body, stream) — strings in bodies and the
    // content stream get encrypted; object 20 is the
    // encryption dictionary itself and stays plain.
    let hex = |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02X}")).collect() };
    let objects: Vec<(u32, String, Option<Vec<u8>>)> = vec![
        (1, "<< /Type /Catalog /Pages 2 0 R /Outlines 7 0 R /PageMode /UseOutlines /AcroForm 11 0 R >>".into(), None),
        (2, "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".into(), None),
        (3, "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 9 0 R >> >> /Contents 4 0 R /Annots [13 0 R] >>".into(), None),
        (4, format!("<< /Length {} >>", content.len()), Some(content.into_bytes())),
        (6, format!("<< /Title ({title}) /Author (Crabby suite) /Creator (crabby-pdf) >>"), None),
        (7, "<< /Type /Outlines /First 8 0 R /Last 8 0 R /Count 1 >>".into(), None),
        (8, format!("<< /Title ({outline_title}) /Parent 7 0 R /Dest [3 0 R /XYZ 0 792 0] >>"), None),
        (9, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".into(), None),
        (11, "<< /Fields [12 0 R] /NeedAppearances true >>".into(), None),
        (12, "<< /FT /Tx /T (full_name) /TU (Your full name) /V (Ada Lovelace) /Kids [13 0 R] >>".into(), None),
        (13, "<< /Type /Annot /Subtype /Widget /Rect [56 300 320 324] /Parent 12 0 R /P 3 0 R /F 4 >>".into(), None),
        (20, format!(
            "<< /Filter /Standard /V 2 /Length 128 /R 3 /P {permissions} /O <{}> /U <{}> >>",
            hex(&o),
            hex(&u)
        ), None),
    ];
    let mut pdf: Vec<u8> = b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let mut offsets: std::collections::BTreeMap<u32, usize> = Default::default();
    for (num, body, stream) in &objects {
        offsets.insert(*num, pdf.len());
        pdf.extend_from_slice(format!("{num} 0 obj\n").as_bytes());
        if *num == 20 {
            pdf.extend_from_slice(body.as_bytes());
        } else {
            let key = object_key(*num);
            let encrypted = map_strings_in_body(body.as_bytes(), &mut |s| rc4(&key, s))
                .expect("sample object body parses");
            pdf.extend_from_slice(&encrypted);
        }
        if let Some(stream) = stream {
            pdf.extend_from_slice(b"\nstream\n");
            pdf.extend_from_slice(&rc4(&object_key(*num), stream));
            pdf.extend_from_slice(b"\nendstream");
        }
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    pdf.extend_from_slice(b"xref\n0 21\n0000000000 65535 f \n");
    for num in 1..21u32 {
        match offsets.get(&num) {
            Some(off) => pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes()),
            None => pdf.extend_from_slice(b"0000000000 65535 f \n"),
        }
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size 21 /Root 1 0 R /Info 6 0 R /Encrypt 20 0 R \
             /ID [<{}><{}>] >>\nstartxref\n{xref}\n%%EOF\n",
            hex(&id),
            hex(&id)
        )
        .as_bytes(),
    );
    pdf
}

/// A linearized ("Fast Web View") PDF in Annex F layout:
/// linearization dictionary as the first object (6), then the
/// first-page cross-reference table — a single subsection
/// (6-12, no free entries) covering the dictionary, catalog,
/// page tree, first page, its content, the font and the hint
/// stream — whose trailer `/Prev` points at the main table.
/// Remaining objects (1-5: second page, its content, outline,
/// Info) follow the first-page section (`/E`), then the main
/// cross-reference table (single subsection from object 0,
/// entries for the remaining objects only, no `/Prev` in its
/// trailer). `startxref` points at the *first-page* table and
/// `/T` at the first entry of the main table, per Annex F.
/// A reader must merge both sections to see every object.
///
/// The hint stream carries real Annex F tables: a page
/// offset table (both pages; the second references the
/// shared font group) and a shared object table (the first
/// page's non-shared group plus the font group, no
/// shared-section groups), with `/S` naming the shared
/// table's offset in the stream and `/H` the hint stream
/// object's extent, so byte-range readers that parse hints
/// (poppler) accept them. Stored locations are logical
/// offsets as if the hint stream object were absent.
pub fn linearized_sample_pdf() -> Vec<u8> {
    let page1 = format!(
        "0.07 0.13 0.24 rg 0 700 612 92 re f\n\
         BT /F1 30 Tf 1 1 1 rg 56 738 Td (Linearized PDF) Tj ET\n\
         {}",
        text_block(&[
            (56.0, 640.0, 19.0, "First page first"),
            (
                56.0,
                608.0,
                13.0,
                "The first-page xref and hint stream precede this page;",
            ),
            (
                56.0,
                588.0,
                13.0,
                "the main xref at the end completes the object map.",
            ),
        ]),
    );
    let page2 = format!(
        "0.07 0.13 0.24 rg 0 700 612 92 re f\n\
         BT /F1 24 Tf 1 1 1 rg 56 736 Td (Second linearized page) Tj ET\n\
         {}",
        text_block(&[
            (
                56.0,
                640.0,
                13.0,
                "This page object lives in the main xref section only.",
            ),
            (56.0, 620.0, 13.0, "Search still finds the word rendezvous."),
        ]),
    );
    // Remaining objects 1-5 (main table), first-page objects
    // 7-11 plus dictionary 6 and hint stream 12 (first-page
    // table). Contiguous ranges are what Annex F requires of
    // the two single-subsection tables.
    let bodies: std::collections::BTreeMap<u32, String> = [
        (1, "<< /Type /Page /Parent 8 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 11 0 R >> >> /Contents 2 0 R >>".into()),
        (2, stream(&page2)),
        (3, "<< /Type /Outlines /First 4 0 R /Last 4 0 R /Count 1 >>".into()),
        (4, "<< /Title (Linearized chapter) /Parent 3 0 R /Dest [9 0 R /XYZ 0 792 0] >>".into()),
        (5, "<< /Title (Linearized Crabby PDF) /Author (Crabby suite) >>".into()),
        (7, "<< /Type /Catalog /Pages 8 0 R /Outlines 3 0 R /PageMode /UseOutlines >>".into()),
        (8, "<< /Type /Pages /Kids [9 0 R 1 0 R] /Count 2 >>".into()),
        (9, "<< /Type /Page /Parent 8 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 11 0 R >> >> /Contents 10 0 R >>".into()),
        (10, stream(&page1)),
        (11, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".into()),
    ]
    .into_iter()
    .collect();
    build_linearized(&bodies)
}

fn build_linearized(bodies: &std::collections::BTreeMap<u32, String>) -> Vec<u8> {
    // Fixed-width numeric fields in the linearization dict so
    // patching offsets cannot shift the layout. /T is the
    // offset of the first entry of the main table (Annex F
    // Table F.1), not of its `xref` keyword. /H's length is
    // the hint stream object's whole extent. (No overflow
    // pair: byte-range readers reject a zeroed one.)
    let lin = |total: usize,
               hint_at: usize,
               hint_len: usize,
               first_end: usize,
               main_entry: usize|
     -> String {
        format!(
            "6 0 obj\n<< /Linearized 1.0 /L {total:010} /H [{hint_at:010} {hint_len:010}] /O 9 \
             /E {first_end:010} /N 2 /T {main_entry:010} >>\nendobj\n"
        )
    };
    let mut pdf: Vec<u8> = b"%PDF-1.5\n%\xe2\xe3\xcf\xd3\n".to_vec();
    let lin_at = pdf.len();
    pdf.extend_from_slice(lin(0, 0, 0, 0, 0).as_bytes());
    // First-page xref: single subsection 6-12, no free
    // entries. Entries are fixed-width, so reserve the exact
    // space and patch offsets in afterwards.
    let first_xref = pdf.len();
    let first_section =
        |offsets: &std::collections::BTreeMap<u32, usize>, main_xref: usize| -> Vec<u8> {
            let mut out = b"xref\n6 7\n".to_vec();
            for num in 6..=12u32 {
                let off = offsets.get(&num).copied().unwrap_or(0);
                out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
            }
            out.extend_from_slice(
                format!("trailer\n<< /Size 13 /Root 7 0 R /Info 5 0 R /Prev {main_xref:010} >>\n")
                    .as_bytes(),
            );
            out
        };
    let empty = std::collections::BTreeMap::new();
    let first_xref_len = first_section(&empty, 0).len();
    pdf.resize(pdf.len() + first_xref_len, b' ');
    let mut offsets: std::collections::BTreeMap<u32, usize> = Default::default();
    offsets.insert(6, lin_at);
    // Catalog, page tree, first page, content, font, then the
    // hint stream closing the first-page section.
    for num in [7u32, 8, 9, 10, 11] {
        offsets.insert(num, pdf.len());
        pdf.extend_from_slice(format!("{num} 0 obj\n{}\nendobj\n", bodies[&num]).as_bytes());
    }
    offsets.insert(12, pdf.len());
    let hint_at = pdf.len();
    // Real Annex F hint tables for this layout. Object
    // lengths are the serialized `N 0 obj ... endobj` extents.
    let object_len = |num: u32| format!("{num} 0 obj\n{}\nendobj\n", bodies[&num]).len();
    let (hint, shared_at) = encode_sample_hints(
        offsets[&9],
        offsets[&10],
        offsets[&11],
        hint_at,
        object_len(1),
        object_len(2),
        object_len(10),
        object_len(11),
    );
    // Fixed-width /Length and /S so the object extent is
    // known before the payload is placed.
    let hint_header = format!(
        "12 0 obj\n<< /Length {:010} /S {shared_at:010} >>\nstream\n",
        hint.len()
    );
    pdf.extend_from_slice(hint_header.as_bytes());
    pdf.extend_from_slice(&hint);
    pdf.extend_from_slice(b"\nendstream\nendobj\n");
    let hint_len = pdf.len() - hint_at;
    let first_end = pdf.len();
    // Remaining objects, then the main table: single
    // subsection from object 0, entries for 1-5 only, trailer
    // without /Prev. startxref points at the first-page table.
    for num in 1..=5u32 {
        offsets.insert(num, pdf.len());
        pdf.extend_from_slice(format!("{num} 0 obj\n{}\nendobj\n", bodies[&num]).as_bytes());
    }
    let main_xref = pdf.len();
    pdf.extend_from_slice(b"xref\n0 6\n0000000000 65535 f \n");
    let main_entry = pdf.len() - "0000000000 65535 f \n".len();
    for num in 1..=5u32 {
        pdf.extend_from_slice(format!("{:010} 00000 n \n", offsets[&num]).as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size 13 /Root 7 0 R /Info 5 0 R >>\n\
             startxref\n{first_xref}\n%%EOF\n"
        )
        .as_bytes(),
    );
    let total = pdf.len();
    // Patch the first xref and linearization dictionary in
    // place (identical widths by construction).
    let first = first_section(&offsets, main_xref);
    assert_eq!(first.len(), first_xref_len);
    pdf[first_xref..first_xref + first.len()].copy_from_slice(&first);
    let lin_text = lin(total, hint_at, hint_len, first_end, main_entry);
    pdf[lin_at..lin_at + lin_text.len()].copy_from_slice(lin_text.as_bytes());
    pdf
}

/// Bit writer for hint tables: fields packed
/// most-significant-bit first, each column byte-aligned.
struct HintBits {
    bytes: Vec<u8>,
    used: usize, // bits used in the last byte
}

impl HintBits {
    fn new() -> Self {
        HintBits {
            bytes: Vec::new(),
            used: 0,
        }
    }

    fn put(&mut self, value: usize, bits: usize) {
        for shift in (0..bits).rev() {
            if self.used == 0 {
                self.bytes.push(0);
            }
            if (value >> shift) & 1 == 1 {
                let last = self.bytes.len() - 1;
                self.bytes[last] |= 1 << (7 - self.used);
            }
            self.used = (self.used + 1) % 8;
        }
    }

    fn align(&mut self) {
        self.used = 0;
    }

    fn column(&mut self, values: &[usize], bits: usize) {
        for &value in values {
            self.put(value, bits);
        }
        self.align();
    }
}

/// Bits needed to represent `value` (0 needs none).
fn hint_width(value: usize) -> usize {
    (usize::BITS - value.leading_zeros()) as usize
}

/// Encode the sample's page offset + shared object hint
/// tables, returning the payload and the `/S` offset of the
/// shared table. Page 1 (objects 9-10, font 11 shared with
/// page 2) sits before the hint stream, so its stored
/// offset needs no adjustment; the shared section's first
/// object (3, after page 2's objects 1-2) is stored as its
/// logical offset with the hint stream object removed,
/// which is `hint_at + len(1) + len(2)` regardless of the
/// hint object's own size.
#[allow(clippy::too_many_arguments)]
fn encode_sample_hints(
    page1_at: usize,
    content1_at: usize,
    font_at: usize,
    hint_at: usize,
    len1: usize,
    len2: usize,
    len10: usize,
    len11: usize,
) -> (Vec<u8>, usize) {
    // Per-page: (objects, section length, Contents offset
    // within the section, Contents object length, shared
    // group references). Page 1's section length spans the
    // shared font too, so page 2's offset accumulates to
    // its logical position right after the hint object.
    type PageRow = (usize, usize, usize, usize, &'static [(usize, usize)]);
    let pages: [PageRow; 2] = [
        (2, hint_at - page1_at, content1_at - page1_at, len10, &[]),
        (2, len1 + len2, len1, len2, &[(1, 0)]),
    ];
    let least = |pick: fn(&PageRow) -> usize| pages.iter().map(pick).min().unwrap();
    let width = |pick: fn(&PageRow) -> usize| {
        let base = least(pick);
        hint_width(pages.iter().map(|page| pick(page) - base).max().unwrap())
    };
    let mut bits = HintBits::new();
    // Page offset header (Table F.3).
    bits.put(least(|p| p.0), 32);
    bits.put(page1_at, 32);
    bits.put(width(|p| p.0), 16);
    bits.put(least(|p| p.1), 32);
    bits.put(width(|p| p.1), 16);
    bits.put(least(|p| p.2), 32);
    bits.put(width(|p| p.2), 16);
    bits.put(least(|p| p.3), 32);
    bits.put(width(|p| p.3), 16);
    bits.put(hint_width(1), 16); // greatest shared-reference count
    bits.put(hint_width(1), 16); // greatest shared group id
    bits.put(1, 16); // numerator width
    bits.put(1, 16); // denominator
    bits.align();
    // Per-page columns (Table F.4).
    let deltas = |pick: fn(&PageRow) -> usize| {
        let base = least(pick);
        pages
            .iter()
            .map(|page| pick(page) - base)
            .collect::<Vec<_>>()
    };
    bits.column(&deltas(|p| p.0), width(|p| p.0));
    bits.column(&deltas(|p| p.1), width(|p| p.1));
    bits.column(&deltas(|p| p.2), width(|p| p.2));
    bits.column(&deltas(|p| p.3), width(|p| p.3));
    bits.column(&[0, 1], hint_width(1));
    bits.column(&[1], hint_width(1)); // shared group ids
    bits.column(&[0], 1); // numerators
    let shared_at = bits.bytes.len();

    // Shared object groups: page 1's non-shared objects
    // (9-10), then the font (11). No shared-section groups.
    let groups: [(usize, usize); 2] = [(2, font_at - page1_at), (1, len11)];
    let least_group = groups.iter().map(|g| g.1).min().unwrap();
    let group_width = hint_width(groups.iter().map(|g| g.1 - least_group).max().unwrap());
    // Shared object header (Table F.5).
    bits.put(3, 32); // first shared-section object
    bits.put(hint_at + len1 + len2, 32); // its logical offset
    bits.put(groups.len(), 32); // first-page entries
    bits.put(groups.len(), 32); // total entries (no section groups)
    bits.put(1, 16); // width of objects-minus-one (max 1)
    bits.put(least_group, 32);
    bits.put(group_width, 16);
    bits.align();
    // Group columns (Table F.6): length deltas, signature
    // flags (none present), objects minus one.
    bits.column(
        &groups.iter().map(|g| g.1 - least_group).collect::<Vec<_>>(),
        group_width,
    );
    bits.column(&[0, 0], 1);
    bits.column(&[1, 0], 1);
    (bits.bytes, shared_at)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sample_is_a_pdf_with_xref() {
        let bytes = sample_pdf();
        assert!(bytes.starts_with(b"%PDF-1.4"));
        let text = String::from_utf8_lossy(&bytes);
        assert!(text.contains("%%EOF"));
        assert!(text.contains("/Outlines 11 0 R"));
    }
}

/// Navigation sample (Leap-2): page labels (roman front
/// matter, then decimal), named destinations (name tree +
/// legacy `/Dests`), link annotations of every target kind
/// Crabby distinguishes (internal named, URI, remote,
/// script action, unresolved named), an outline item whose
/// destination is a name, full Info metadata and an XMP
/// packet. Synthetic and labelled as such; used by tests
/// and `CRABBY_PDF_SAMPLE=links` screenshot QA.
pub fn links_sample_pdf() -> Vec<u8> {
    let mk_page = |heading: &str, lines: &[&str]| {
        let mut blocks: Vec<(f32, f32, f32, &str)> = vec![(56.0, 640.0, 19.0, heading)];
        for (i, line) in lines.iter().enumerate() {
            blocks.push((56.0, 600.0 - 24.0 * i as f32, 13.0, line));
        }
        format!(
            "0.07 0.13 0.24 rg 0 700 612 92 re f\n\
             0.94 0.39 0.14 rg 0 692 612 8 re f\n\
             BT /F1 24 Tf 1 1 1 rg 56 736 Td (Crabby PDF navigation) Tj ET\n\
             {}",
            text_block(&blocks)
        )
    };
    let page1 = mk_page(
        "Front matter (page i)",
        &[
            "Jump to the chapter (internal link below)",
            "Visit crabbyfiles.com (web link)",
            "Open the companion file (remote link)",
            "Run a script (never executed)",
            "Missing destination (unresolved)",
        ],
    );
    let page2 = mk_page("Preface (page ii)", &["Roman labels for front matter."]);
    let page3 = mk_page(
        "Chapter one (page 1)",
        &[
            "Decimal numbering restarts here.",
            "The internal link lands on this page.",
        ],
    );
    let page4 = mk_page("Chapter two (page 2)", &["Last page."]);
    let xmp = concat!(
        "<?xpacket begin=\"\u{feff}\" id=\"W5M0MpCehiHzreSzNTczkc9d\"?>\n",
        "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\">\n",
        "<rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\n",
        "<rdf:Description rdf:about=\"\" xmlns:dc=\"http://purl.org/dc/elements/1.1/\" ",
        "xmlns:pdf=\"http://ns.adobe.com/pdf/1.3/\" xmlns:xmp=\"http://ns.adobe.com/xap/1.0/\">\n",
        "<dc:title><rdf:Alt><rdf:li xml:lang=\"x-default\">Crabby Navigation Sample</rdf:li></rdf:Alt></dc:title>\n",
        "<dc:creator><rdf:Seq><rdf:li>Crabby suite</rdf:li><rdf:li>Leap-2 QA</rdf:li></rdf:Seq></dc:creator>\n",
        "<dc:description><rdf:Alt><rdf:li xml:lang=\"x-default\">Page labels, links and properties sample.</rdf:li></rdf:Alt></dc:description>\n",
        "<pdf:Keywords>navigation; links; page labels</pdf:Keywords>\n",
        "<pdf:Producer>crabby-pdf sample generator</pdf:Producer>\n",
        "<xmp:CreateDate>2026-12-17T21:00:00-05:00</xmp:CreateDate>\n",
        "<xmp:ModifyDate>2026-12-17T21:30:00-05:00</xmp:ModifyDate>\n",
        "</rdf:Description></rdf:RDF></x:xmpmeta>\n",
        "<?xpacket end=\"w\"?>"
    );
    // 1 catalog, 2 pages, 3-6 pages, 7-10 contents, 11 font,
    // 12 info, 13 outlines, 14-15 outline items, 16-20 links,
    // 21 XMP metadata stream.
    let objects: Vec<String> = vec![
        "<< /Type /Catalog /Pages 2 0 R /Outlines 13 0 R /PageMode /UseOutlines \
         /Lang (en) /Metadata 21 0 R \
         /PageLabels << /Nums [0 << /S /r >> 2 << /S /D /St 1 >>] >> \
         /Names << /Dests << /Names [(chapter-one) [5 0 R /XYZ 0 792 0] \
         (chapter-two) << /D [6 0 R /Fit] >>] >> >> \
         /Dests << /preface [4 0 R /Fit] >> >>"
            .into(),
        "<< /Type /Pages /Kids [3 0 R 4 0 R 5 0 R 6 0 R] /Count 4 >>".into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
         /Resources << /Font << /F1 11 0 R >> >> /Contents 7 0 R \
         /Annots [16 0 R 17 0 R 18 0 R 19 0 R 20 0 R] >>"
            .into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
         /Resources << /Font << /F1 11 0 R >> >> /Contents 8 0 R >>"
            .into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
         /Resources << /Font << /F1 11 0 R >> >> /Contents 9 0 R >>"
            .into(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] \
         /Resources << /Font << /F1 11 0 R >> >> /Contents 10 0 R >>"
            .into(),
        stream(&page1),
        stream(&page2),
        stream(&page3),
        stream(&page4),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".into(),
        "<< /Title (Crabby Navigation Sample) /Author (Crabby suite) \
         /Subject (Page labels, links and properties) \
         /Keywords (navigation, links, page labels) /Creator (crabby-pdf) \
         /Producer (crabby-pdf sample generator) \
         /CreationDate (D:20261217210000-05'00') \
         /ModDate (D:20261217213000-05'00') /Trapped /False >>"
            .into(),
        "<< /Type /Outlines /First 14 0 R /Last 15 0 R /Count 2 >>".into(),
        "<< /Title (Preface) /Parent 13 0 R /Next 15 0 R /Dest /preface >>".into(),
        "<< /Title (Chapter one) /Parent 13 0 R /Prev 14 0 R /Dest (chapter-one) >>".into(),
        // Link rects sit over the five lines on page 1
        // (baseline 600 down by 24; PDF y = baseline).
        "<< /Type /Annot /Subtype /Link /Rect [56 592 420 612] \
         /Contents (Jump to chapter one) /Dest (chapter-one) >>"
            .into(),
        "<< /Type /Annot /Subtype /Link /Rect [56 568 420 588] \
         /A << /S /URI /URI (https://crabbyfiles.com) >> >>"
            .into(),
        "<< /Type /Annot /Subtype /Link /Rect [56 544 420 564] \
         /A << /S /GoToR /F (companion.pdf) /D [0 /Fit] >> >>"
            .into(),
        "<< /Type /Annot /Subtype /Link /Rect [56 520 420 540] \
         /A << /S /JavaScript /JS (app.alert\\('hi'\\)) >> >>"
            .into(),
        "<< /Type /Annot /Subtype /Link /Rect [56 496 420 516] \
         /Dest (no-such-place) >>"
            .into(),
        format!(
            "<< /Type /Metadata /Subtype /XML /Length {} >>\nstream\n{xmp}\nendstream",
            xmp.len()
        ),
    ];
    let mut pdf = String::from("%PDF-1.4\n");
    let mut offsets = Vec::new();
    for (i, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.push_str(&format!("{} 0 obj\n{body}\nendobj\n", i + 1));
    }
    let xref = pdf.len();
    pdf.push_str(&format!("xref\n0 {}\n", objects.len() + 1));
    pdf.push_str("0000000000 65535 f \n");
    for off in &offsets {
        pdf.push_str(&format!("{off:010} 00000 n \n"));
    }
    pdf.push_str(&format!(
        "trailer\n<< /Size {} /Root 1 0 R /Info 12 0 R >>\nstartxref\n{xref}\n%%EOF\n",
        objects.len() + 1
    ));
    pdf.into_bytes()
}

/// One-page PDF with embedded-file attachments: a
/// FlateDecode text file and a raw CSV in the catalog
/// `/Names /EmbeddedFiles` name tree (one entry nested in a
/// `/Kids` subtree), with filespec descriptions and EF
/// `/Params`. Screenshot QA: `CRABBY_PDF_SAMPLE=attachments`.
pub fn attachments_sample_pdf() -> Vec<u8> {
    let page = format!(
        "0.07 0.13 0.24 rg 0 700 612 92 re f\n\
         BT /F1 30 Tf 1 1 1 rg 56 738 Td (Attachments) Tj ET\n\
         {}",
        text_block(&[
            (56.0, 640.0, 19.0, "Embedded files ride along"),
            (
                56.0,
                608.0,
                13.0,
                "Document tools, then Files, lists the attachments",
            ),
            (
                56.0,
                588.0,
                13.0,
                "carried inside this PDF and saves a copy out.",
            ),
        ]),
    );
    let notes: &[u8] = b"Crabby PDF attachment notes\nSaved from inside the PDF.\n";
    let notes_z = zlib_stored(notes);
    let csv: &[u8] = b"item,count\ncrabs,3\n";
    let mut objects: Vec<Vec<u8>> = vec![
        b"<< /Type /Catalog /Pages 2 0 R /Names << /EmbeddedFiles 8 0 R >> >>".to_vec(),
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_vec(),
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 5 0 R >> >> /Contents 4 0 R >>".to_vec(),
        stream(&page).into_bytes(),
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>".to_vec(),
        b"<< /Title (Crabby PDF Attachments) /Author (Crabby suite) >>".to_vec(),
        // 7: nested name-tree kid holding the CSV entry.
        b"<< /Names [(data.csv) 11 0 R] /Limits [(data.csv) (data.csv)] >>".to_vec(),
        // 8: EmbeddedFiles name tree root.
        b"<< /Kids [7 0 R] /Names [(notes.txt) 9 0 R (inline.txt) << /Type /Filespec /F (inline.txt) /Desc (Inline filespec) /EF << /F 13 0 R >> >>] >>".to_vec(),
        // 9: notes.txt filespec.
        b"<< /Type /Filespec /F (notes.txt) /UF (notes.txt) /Desc (Release notes) /EF << /F 10 0 R /UF 10 0 R >> >>".to_vec(),
    ];
    // 10: notes EF stream (FlateDecode).
    let mut ef = format!(
        "<< /Type /EmbeddedFile /Subtype /text#2Fplain /Filter /FlateDecode /Length {} /Params << /Size {} /ModDate (D:20261217090000Z) >> >>\nstream\n",
        notes_z.len(),
        notes.len()
    )
    .into_bytes();
    ef.extend_from_slice(&notes_z);
    ef.extend_from_slice(b"\nendstream");
    objects.push(ef);
    // 11: data.csv filespec, 12: raw EF stream.
    objects
        .push(b"<< /Type /Filespec /F (data.csv) /Desc (Counts) /EF << /F 12 0 R >> >>".to_vec());
    let mut ef2 = format!(
        "<< /Type /EmbeddedFile /Subtype /text#2Fcsv /Length {} /Params << /Size {} >> >>\nstream\n",
        csv.len(),
        csv.len()
    )
    .into_bytes();
    ef2.extend_from_slice(csv);
    ef2.extend_from_slice(b"\nendstream");
    objects.push(ef2);
    // 13: inline filespec EF stream (raw).
    let inline: &[u8] = b"inline attachment\n";
    let mut ef3 = format!("<< /Type /EmbeddedFile /Subtype /text#2Fplain /Length {} /Params << /Size {} >> >>\nstream\n", inline.len(), inline.len()).into_bytes();
    ef3.extend_from_slice(inline);
    ef3.extend_from_slice(b"\nendstream");
    objects.push(ef3);

    let mut pdf = b"%PDF-1.4\n".to_vec();
    let mut offsets = Vec::new();
    for (i, body) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend_from_slice(format!("{} 0 obj\n", i + 1).as_bytes());
        pdf.extend_from_slice(body);
        pdf.extend_from_slice(b"\nendobj\n");
    }
    let xref = pdf.len();
    pdf.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    pdf.extend_from_slice(b"0000000000 65535 f \n");
    for off in &offsets {
        pdf.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    pdf.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    pdf
}
