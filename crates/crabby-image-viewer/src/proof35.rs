//! Proof/depth round 35: hostile / false-ready depth.
//!
//! Still-decoder structural parity, continued from
//! proof34 (JPEG joined PNG/PNM/GIF/BMP/SVG under the
//! audit): WebP is the next metadata-payload format
//! to join. Its container audit errors all rendered
//! as clean stills -- VP8X reserved flags/bytes, a
//! VP8X that is not first or is duplicated, an alpha
//! flag with no alpha, a second image chunk, an
//! unknown first chunk, nonzero pad bytes, a
//! non-printable FourCC, extended chunks in a simple
//! file, VP8X flag/chunk disagreement in either
//! direction, and animation structure lies (a second
//! ANIM, a still beside frames, ANMF reserved flags,
//! unknown/duplicate frame sub-chunks). The metadata
//! payload itself stays exempt, as it must: bad,
//! duplicated, empty or misplaced EXIF/XMP, EXIF
//! between frames, and the whole ICC family (bad,
//! duplicated, empty or late ICCP -- shapes real
//! encoders produce), keep decoding while the audit
//! names them, so ICC handling is not regressed.
//! RIFF size 0 stays the streaming placeholder
//! (proof27), but the gate still judges the chunks.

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
            "{name}: control must decode: {:?}",
            crate::decode_still(data).err()
        );
    }
    /// Audit errors, but the payload is metadata the
    /// still decoder must not refuse over.
    fn assert_exempt(name: &str, data: &[u8]) {
        assert_audit_error(name, data);
        assert_decodes(name, data);
    }
    fn assert_clean(name: &str, data: &[u8]) {
        assert!(
            !crate::hostile::audit_image(data).has_errors(),
            "{name}: must audit clean: {}",
            crate::hostile::audit_image(data).summary()
        );
        assert_decodes(name, data);
    }

    fn chunk(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut v = kind.to_vec();
        v.extend((body.len() as u32).to_le_bytes());
        v.extend_from_slice(body);
        if body.len() % 2 == 1 {
            v.push(0);
        }
        v
    }
    fn riff(chunks: &[Vec<u8>]) -> Vec<u8> {
        let mut body = b"WEBP".to_vec();
        for c in chunks {
            body.extend_from_slice(c);
        }
        let mut out = b"RIFF".to_vec();
        out.extend((body.len() as u32).to_le_bytes());
        out.extend_from_slice(&body);
        out
    }
    fn vp8x(flags: u8, w: u32, h: u32) -> Vec<u8> {
        let (w, h) = (w - 1, h - 1);
        chunk(
            b"VP8X",
            &[
                flags,
                0,
                0,
                0,
                w as u8,
                (w >> 8) as u8,
                (w >> 16) as u8,
                h as u8,
                (h >> 8) as u8,
                (h >> 16) as u8,
            ],
        )
    }
    /// The seed container's VP8 body: a 16x12 keyframe
    /// header the render decoder accepts.
    fn vp8() -> Vec<u8> {
        chunk(
            b"VP8 ",
            &[
                0x90, 0x00, 0x00, 0x9D, 0x01, 0x2A, 16, 0, 12, 0, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
        )
    }
    fn base() -> Vec<u8> {
        riff(&[vp8x(0, 16, 12), vp8()])
    }
    fn riff0(mut data: Vec<u8>) -> Vec<u8> {
        data[4..8].copy_from_slice(&0u32.to_le_bytes());
        data
    }
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
    fn chunks_of(data: &[u8]) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        let mut pos = 12usize;
        while pos + 8 <= data.len() {
            let len = u32::from_le_bytes(data[pos + 4..pos + 8].try_into().unwrap()) as usize;
            let end = pos + 8 + len + (len & 1);
            out.push(data[pos..end].to_vec());
            pos = end;
        }
        out
    }
    /// A real 64x48 three-frame animated WebP (the
    /// anim.rs fixture), for animation-structure lies
    /// the still decoder renders as a clean first
    /// frame.
    fn anim_chunks() -> Vec<Vec<u8>> {
        const HEX: &str = concat!(
        "524946462c02000057454250565038580a000000020000003f00002f0000414e494d06000000000000000000414e4d46",
        "060100000000000000003f00002f00006400000256503820ee000000f008009d012a400030003e6d309447242322212a",
        "a800800d89401947420fc03f2035c2c403f8061007f6bfecdbe81c001e53bec53fb45fa93ece44c801f9fc025b86c2c0",
        "f3e00e9eb2615b42d437040000fef90ad5d169c9a3909308df712fa9ffd2b1f1affe0d528c73e38244dd38826255dab7",
        "c0fe79bd51ff2e14d5de5eb8bf63963eede411c4306540cc78b3d4f39fdb7139f9beef0868f8f4be66bc223e3565325b",
        "f44cfd88eb49b1372dbfbce7bd7b9ba3ebcfad2fb8aa309dab7c5aa0318ca0aa4847f24bf9e6477ade004e968d47de73",
        "8448ba4f7f882f48209a21fd185e9b5d8478c22f369140000000414e4d4668000000020000050000230000130000c800",
        "00005650382050000000f403009d012a240014003e6d2c91458300800000d894018d5500fc40fc00e402e0000497c970",
        "960000fef5b87fffb2b0223c93007f41eb02af218d5f0518b0e79d08a5ee0b5041e220654976f7800000414e4d468200",
        "00000a00000500002200001300002c010000565038206a0000001405009d012a230014003e6d2e934582aac00000d896",
        "200ce67b17907e12fe006f80fc007600648000ef2fe782faf2694000fef90f9d52769daa54efffd94cd3dbd24ee0d0ce",
        "e2f06593b837ff9ea517f28ec1404caf87a45bb792f00fc555356bf84dc631f06c000000",
        );
        chunks_of(&unhex(HEX))
    }

    #[test]
    fn webp_vp8x_header_lies_refused() {
        assert_clean("webp extended clean", &base());
        assert_clean("webp simple clean", &riff(&[vp8()]));
        assert_clean("webp seed clean", &crate::hostile::seed_webp_container());
        // Unknown chunks after the image are legal.
        assert_clean(
            "webp unknown chunk",
            &riff(&[vp8x(0, 16, 12), vp8(), chunk(b"JUNK", b"xy")]),
        );
        // RIFF size 0 is the streaming placeholder.
        assert_clean("webp riff size zero", &riff0(base()));

        assert_refused(
            "webp vp8x reserved flag",
            &riff(&[vp8x(0x01, 16, 12), vp8()]),
        );
        let mut reserved_byte = vp8x(0, 16, 12);
        reserved_byte[9] = 1; // first reserved body byte
        assert_refused("webp vp8x reserved byte", &riff(&[reserved_byte, vp8()]));
        // VP8X defines the canvas/flags: not first, or
        // twice, readers disagree on which governs.
        assert_refused("webp vp8x not first", &riff(&[vp8(), vp8x(0, 16, 12)]));
        assert_refused(
            "webp vp8x duplicate",
            &riff(&[vp8x(0, 16, 12), vp8x(0, 16, 12), vp8()]),
        );
        // Alpha claimed, none present.
        assert_refused(
            "webp alpha flag without alpha",
            &riff(&[vp8x(0x10, 16, 12), vp8()]),
        );
        // The placeholder RIFF size does not exempt the
        // chunk walk from the gate.
        assert_refused(
            "webp riff0 reserved flag",
            &riff0(riff(&[vp8x(0x01, 16, 12), vp8()])),
        );
    }

    #[test]
    fn webp_chunk_discipline_refused() {
        // A second image chunk: first-wins vs last-wins
        // readers show different pictures.
        assert_refused(
            "webp duplicate image",
            &riff(&[vp8x(0, 16, 12), vp8(), vp8()]),
        );
        // The first chunk must be VP8/VP8L/VP8X.
        assert_refused(
            "webp unknown first chunk",
            &riff(&[chunk(b"JUNK", b"xy"), vp8()]),
        );
        // Pad bytes are zero by spec; a nonzero pad is
        // unaccounted payload.
        let mut pad = chunk(b"JUNK", b"x");
        let n = pad.len();
        pad[n - 1] = 0xFF;
        assert_refused(
            "webp nonzero padding",
            &riff(&[vp8x(0, 16, 12), vp8(), pad]),
        );
        assert_refused(
            "webp bad fourcc",
            &riff(&[vp8x(0, 16, 12), vp8(), chunk(b"\x01\x02\x03\x04", b"xy")]),
        );
        // Extended chunks exist only under a VP8X
        // header: an EXIF chunk in a simple file is a
        // container lie, not metadata placement.
        assert_refused(
            "webp exif without vp8x",
            &riff(&[vp8(), chunk(b"EXIF", b"not tiff......")]),
        );
    }

    #[test]
    fn webp_flag_chunk_mismatch_refused() {
        // VP8X flags are a header claim about the chunk
        // stream (the false-ready shape a privacy UI
        // must not trust): claimed-but-absent and
        // present-but-unclaimed both refuse, for the
        // metadata flags as for animation. The payload
        // content itself stays exempt (next tests).
        assert_refused(
            "webp exif flag no chunk",
            &riff(&[vp8x(0x08, 16, 12), vp8()]),
        );
        assert_refused(
            "webp xmp flag no chunk",
            &riff(&[vp8x(0x04, 16, 12), vp8()]),
        );
        assert_refused(
            "webp icc flag no chunk",
            &riff(&[vp8x(0x20, 16, 12), vp8()]),
        );
        assert_refused(
            "webp exif chunk no flag",
            &riff(&[vp8x(0, 16, 12), vp8(), chunk(b"EXIF", b"not tiff......")]),
        );
        assert_refused(
            "webp xmp chunk no flag",
            &riff(&[vp8x(0, 16, 12), vp8(), chunk(b"XMP ", b"not xml")]),
        );
        assert_refused(
            "webp iccp chunk no flag",
            &riff(&[vp8x(0, 16, 12), chunk(b"ICCP", b"garbagegarbage"), vp8()]),
        );
        let mut noflag = anim_chunks();
        noflag[0][8] &= !0x02; // clear the animation flag
        assert_refused("webp anim chunk no flag", &riff(&noflag));
    }

    #[test]
    fn webp_animation_structure_refused() {
        let cs = anim_chunks();
        assert_clean("webp anim clean", &riff(&cs));
        // A second ANIM redefines loop/background.
        let mut dup = cs.clone();
        dup.insert(2, cs[1].clone());
        assert_refused("webp duplicate anim", &riff(&dup));
        // A top-level still beside the frames: which
        // picture is the image?
        let mut still = cs.clone();
        let mut img = vp8();
        img[8 + 6] = 64; // match the 64x48 canvas
        img[8 + 8] = 48;
        still.push(img);
        assert_refused("webp still beside anim", &riff(&still));
        // ANMF reserved flag bits.
        let mut reserved = cs.clone();
        reserved[2][8 + 15] |= 0x80;
        assert_refused("webp anmf reserved flags", &riff(&reserved));
        // Unknown and duplicate sub-chunks inside a
        // frame are unaccounted payload.
        let frame = &cs[2];
        let flen = u32::from_le_bytes(frame[4..8].try_into().unwrap()) as usize;
        let mut body = frame[8..8 + flen].to_vec();
        body.extend(chunk(b"JUNK", b"xy"));
        let mut unknown = cs.clone();
        unknown[2] = chunk(b"ANMF", &body);
        assert_refused("webp anmf unknown subchunk", &riff(&unknown));
        let mut body = frame[8..8 + flen].to_vec();
        body.extend_from_slice(&frame[8 + 16..8 + flen]);
        let mut dupimg = cs.clone();
        dupimg[2] = chunk(b"ANMF", &body);
        assert_refused("webp anmf duplicate image", &riff(&dupimg));
    }

    #[test]
    fn webp_metadata_payload_exempt() {
        // Metadata payload errors keep decoding; the
        // audit (and the metadata readers) name them.
        // The refused fixture at the end is what makes
        // this test fail pre-fix.
        assert_exempt(
            "webp exif bad",
            &riff(&[vp8x(0x08, 16, 12), vp8(), chunk(b"EXIF", b"not tiff......")]),
        );
        assert_exempt(
            "webp exif duplicate",
            &riff(&[
                vp8x(0x08, 16, 12),
                vp8(),
                chunk(b"EXIF", b"not tiff......"),
                chunk(b"EXIF", b"not tiff......"),
            ]),
        );
        assert_exempt(
            "webp exif empty",
            &riff(&[vp8x(0x08, 16, 12), vp8(), chunk(b"EXIF", b"")]),
        );
        assert_exempt(
            "webp exif before image",
            &riff(&[vp8x(0x08, 16, 12), chunk(b"EXIF", b"not tiff......"), vp8()]),
        );
        assert_exempt(
            "webp xmp bad",
            &riff(&[vp8x(0x04, 16, 12), vp8(), chunk(b"XMP ", b"not xml")]),
        );
        assert_exempt(
            "webp xmp duplicate",
            &riff(&[
                vp8x(0x04, 16, 12),
                vp8(),
                chunk(b"XMP ", b"not xml"),
                chunk(b"XMP ", b"not xml"),
            ]),
        );
        // ICC family stays exempt (the colour reader
        // owns the verdict).
        assert_exempt(
            "webp iccp bad",
            &riff(&[vp8x(0x20, 16, 12), chunk(b"ICCP", b"garbagegarbage"), vp8()]),
        );
        assert_exempt(
            "webp iccp duplicate",
            &riff(&[
                vp8x(0x20, 16, 12),
                chunk(b"ICCP", b"garbagegarbage"),
                chunk(b"ICCP", b"garbagegarbage"),
                vp8(),
            ]),
        );
        assert_exempt(
            "webp iccp after image",
            &riff(&[vp8x(0x20, 16, 12), vp8(), chunk(b"ICCP", b"garbagegarbage")]),
        );
        assert_exempt(
            "webp iccp empty",
            &riff(&[vp8x(0x20, 16, 12), chunk(b"ICCP", b""), vp8()]),
        );
        // Metadata placement in an animation is payload
        // placement, not frame structure.
        let mut between = anim_chunks();
        between.insert(3, chunk(b"EXIF", b"not tiff......"));
        between[0][8] |= 0x08;
        assert_exempt("webp exif between frames", &riff(&between));
        // Container structure is not metadata payload.
        assert_refused(
            "webp vp8x reserved flag again",
            &riff(&[vp8x(0x40, 16, 12), vp8()]),
        );
    }

    #[test]
    fn webp_suppressed_errors_refused() {
        // Past the findings cap the audit is incomplete,
        // not clean: suppressed errors refuse even when
        // every stored finding is exempt metadata
        // (PNG/JPEG parity).
        let mut many = vec![vp8x(0x08, 16, 12), vp8()];
        for _ in 0..200 {
            many.push(chunk(b"EXIF", b"not tiff......"));
        }
        let data = riff(&many);
        assert!(
            crate::hostile::audit_image(&data).suppressed_errors > 0,
            "fixture sanity: findings cap must suppress errors"
        );
        assert_refused("webp many duplicate exif", &data);
    }
}
