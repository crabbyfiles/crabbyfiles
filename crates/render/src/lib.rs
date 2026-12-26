//! Software renderer for CrabbyFiles.
//!
//! A CPU framebuffer (`Vec<u32>` ARGB) plus an anti-aliased [`Painter`],
//! a recorded [`Scene`] display list, and a Vulkan quad pipeline
//! ([`gpu`]) that presents the same painting model. The CPU painter is
//! the always-works baseline: no GPU, no drivers, identical output on
//! Windows and Linux; the GPU path composites the identical scene as
//! SDF/glyph/image quads. No external dependencies.

pub mod framebuffer;
pub mod gif;
pub mod gpu;
pub mod image;
pub mod jpeg;
pub mod painter;
pub mod pdf;
pub mod scene;
pub mod svg;
pub mod webp;

pub use framebuffer::{
    DamageRect, DamageSet, FramePacer, Framebuffer, MAX_FRAMEBUFFER_PIXELS,
};
pub use image::{decode_image, Image, ImageError};
pub use painter::{CornerRadii, Painter};
pub use pdf::{is_pdf, render_pdf_first_page, PdfDocument, PdfOptionalContentGroup};
pub use scene::{Scene, SceneStats};
pub use svg::{decode_svg, is_svg};
