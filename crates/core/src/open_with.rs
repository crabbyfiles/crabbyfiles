//! Open-with / file-type association service (Explorer "what opens
//! this file, and is it what it claims to be" surface).
//!
//! Before this module, double-clicking a file handed the path
//! straight to the OS shell: there was no type identification
//! beyond a small extension table in the Properties dialog, no
//! user-chosen default app per type, no handler discovery, and no
//! warning when a file's contents contradict its name (the classic
//! `invoice.pdf` that is really a Windows executable). This module
//! is the whole service behind that surface:
//!
//! - a type registry: extension -> MIME type, category, and a
//!   human description, including compound extensions
//!   (`tar.gz`), well-known extensionless names (`Makefile`,
//!   `Dockerfile`, `.gitignore`), macro-enabled Office formats,
//!   and the dangerous-extension set (executables, installers,
//!   scripts that run on double-click)
//! - content sniffing from magic bytes (images, PDF, archives,
//!   ELF/PE/Mach-O executables, media containers, SQLite, WASM,
//!   OLE compound files, text with BOM/shebang/XML/HTML/JSON/SVG
//!   recognition) plus ZIP-family disambiguation from entry
//!   names (DOCX/XLSX/PPTX/EPUB/JAR/APK/ODF vs plain ZIP)
//! - combined identification ([`identify`]) that cross-checks
//!   name against content and reports warnings: masquerading
//!   executables, double extensions, macro formats, unknown
//!   types, plain mismatches
//! - handler discovery on freedesktop systems: `.desktop` files
//!   parsed for `MimeType=`/`Exec=`/`Terminal=`/`TryExec=`
//!   (the launcher crate parses the same files for its app grid
//!   but drops `MimeType=`; core cannot depend on it), and
//!   `mimeapps.list` parsing (`[Default Applications]`,
//!   `[Added Associations]`, `[Removed Associations]`)
//! - the user's own association store: per-MIME and per-extension
//!   default-handler overrides, an always-ask set, and
//!   frecency-ranked recent handlers, persisted in a stable
//!   line-based sidecar (atomic temp+rename save, corrupt lines
//!   skipped, never fatal)
//! - handler ranking (user override > mimeapps default > recent
//!   use > added association > declared `MimeType=` > wildcard),
//!   with removed associations excluded
//! - launch-plan building: freedesktop `Exec=` field-code
//!   expansion (`%f %F %u %U %i %c %k %%`, deprecated codes
//!   dropped, unknown codes refused) into argv vectors. A plan
//!   is never a shell string, so a hostile file name cannot
//!   inject commands
//! - the open decision ([`plan_open`]): launch the chosen
//!   handler, ask the user (always-ask types, unknown types,
//!   dangerous types, masquerades), fall back to the system
//!   default, or refuse. A masquerading executable is never
//!   auto-launched, even with a user override on the claimed
//!   type.
//!
//! Honest limits: handler discovery is freedesktop-only (Windows
//! registry ProgIDs and macOS LaunchServices are not read; on
//! those platforms the candidate list is the user's overrides
//! plus the system default). Sniffing reads a bounded head of
//! the file only, so formats whose magic lives at the end
//! (some ZIP variants) or needs full parsing (OLE sub-types:
//! legacy DOC vs XLS vs MSI) stay at the family level. The
//! registry is a curated table, not the full shared-mime-info
//! database. Nothing here launches anything: callers execute
//! the returned argv plan themselves.

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::fs;
use std::io::{self, Read};
use std::path::{Path, PathBuf};

use crate::library::{quote, unquote};

/// Bytes read from the head of a file for content sniffing.
pub const MAX_SNIFF_BYTES: usize = 8192;
/// Cap on handler apps returned by a desktop scan.
pub const MAX_HANDLERS: usize = 512;
/// Cap on recent-handler records kept per MIME type.
pub const MAX_RECENT_PER_TYPE: usize = 8;
/// Cap on overrides / always-ask entries kept in the store.
pub const MAX_ASSOCIATIONS: usize = 1024;
/// Cap on recent-handler records kept across all types.
/// The per-type cap alone lets a store (or a long session
/// opening many types) grow recents without bound.
pub const MAX_RECENTS: usize = 1024;
/// Longest handler id / name / Exec field kept in the
/// store. Real desktop entries are far shorter; anything
/// longer is a corrupt or hostile sidecar, and keeping it
/// would let one line dominate every save.
pub const MAX_HANDLER_FIELD_BYTES: usize = 8192;
/// Lines examined by [`AssociationStore::parse`]. The file
/// load is byte-bounded, but `parse` is public: a caller
/// handing it an unbounded string must not turn it into an
/// unbounded scan. Valid stores hold at most
/// `2 * MAX_ASSOCIATIONS + MAX_RECENTS` records.
pub const MAX_ASSOCIATION_LINES: usize = 65_536;

// ---------------------------------------------------------------------------
// Type registry
// ---------------------------------------------------------------------------

/// Coarse file category, for grouping, icons, and policy.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum TypeCategory {
    Folder,
    Document,
    Spreadsheet,
    Presentation,
    Image,
    Audio,
    Video,
    Archive,
    Code,
    Text,
    Executable,
    Script,
    Font,
    Data,
    DiskImage,
    Shortcut,
    Unknown,
}

impl TypeCategory {
    pub fn label(self) -> &'static str {
        match self {
            TypeCategory::Folder => "Folder",
            TypeCategory::Document => "Document",
            TypeCategory::Spreadsheet => "Spreadsheet",
            TypeCategory::Presentation => "Presentation",
            TypeCategory::Image => "Image",
            TypeCategory::Audio => "Audio",
            TypeCategory::Video => "Video",
            TypeCategory::Archive => "Archive",
            TypeCategory::Code => "Code",
            TypeCategory::Text => "Text",
            TypeCategory::Executable => "Executable",
            TypeCategory::Script => "Script",
            TypeCategory::Font => "Font",
            TypeCategory::Data => "Data",
            TypeCategory::DiskImage => "Disk image",
            TypeCategory::Shortcut => "Shortcut",
            TypeCategory::Unknown => "Unknown",
        }
    }
}

/// One registry row: an extension and what it means.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TypeInfo {
    pub extension: &'static str,
    pub mime: &'static str,
    pub category: TypeCategory,
    pub description: &'static str,
}

use TypeCategory as C;

macro_rules! t {
    ($ext:literal, $mime:literal, $cat:expr, $desc:literal) => {
        TypeInfo {
            extension: $ext,
            mime: $mime,
            category: $cat,
            description: $desc,
        }
    };
}

/// Curated extension registry. First row wins for a duplicate
/// extension; [`extensions_for_mime`] returns every row.
static TYPE_TABLE: &[TypeInfo] = &[
    // Documents
    t!("pdf", "application/pdf", C::Document, "PDF document"),
    t!(
        "doc",
        "application/msword",
        C::Document,
        "Word document (legacy)"
    ),
    t!(
        "docx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        C::Document,
        "Word document"
    ),
    t!(
        "docm",
        "application/vnd.ms-word.document.macroEnabled.12",
        C::Document,
        "Word document (macro-enabled)"
    ),
    t!(
        "dotx",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.template",
        C::Document,
        "Word template"
    ),
    t!(
        "odt",
        "application/vnd.oasis.opendocument.text",
        C::Document,
        "OpenDocument text"
    ),
    t!("rtf", "application/rtf", C::Document, "Rich text document"),
    t!("txt", "text/plain", C::Text, "Plain text"),
    t!("md", "text/markdown", C::Text, "Markdown"),
    t!("markdown", "text/markdown", C::Text, "Markdown"),
    t!("tex", "text/x-tex", C::Document, "LaTeX source"),
    t!("epub", "application/epub+zip", C::Document, "EPUB book"),
    t!(
        "mobi",
        "application/x-mobipocket-ebook",
        C::Document,
        "Mobipocket book"
    ),
    t!(
        "azw3",
        "application/vnd.amazon.ebook",
        C::Document,
        "Kindle book"
    ),
    t!("djvu", "image/vnd.djvu", C::Document, "DjVu document"),
    t!(
        "xps",
        "application/vnd.ms-xpsdocument",
        C::Document,
        "XPS document"
    ),
    t!(
        "pages",
        "application/vnd.apple.pages",
        C::Document,
        "Pages document"
    ),
    // Spreadsheets / presentations
    t!(
        "xls",
        "application/vnd.ms-excel",
        C::Spreadsheet,
        "Excel spreadsheet (legacy)"
    ),
    t!(
        "xlsx",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        C::Spreadsheet,
        "Excel spreadsheet"
    ),
    t!(
        "xlsm",
        "application/vnd.ms-excel.sheet.macroEnabled.12",
        C::Spreadsheet,
        "Excel spreadsheet (macro-enabled)"
    ),
    t!(
        "xlsb",
        "application/vnd.ms-excel.sheet.binary.macroEnabled.12",
        C::Spreadsheet,
        "Excel binary spreadsheet"
    ),
    t!(
        "ods",
        "application/vnd.oasis.opendocument.spreadsheet",
        C::Spreadsheet,
        "OpenDocument spreadsheet"
    ),
    t!("csv", "text/csv", C::Spreadsheet, "CSV data"),
    t!(
        "tsv",
        "text/tab-separated-values",
        C::Spreadsheet,
        "TSV data"
    ),
    t!(
        "numbers",
        "application/vnd.apple.numbers",
        C::Spreadsheet,
        "Numbers spreadsheet"
    ),
    t!(
        "ppt",
        "application/vnd.ms-powerpoint",
        C::Presentation,
        "PowerPoint presentation (legacy)"
    ),
    t!(
        "pptx",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        C::Presentation,
        "PowerPoint presentation"
    ),
    t!(
        "pptm",
        "application/vnd.ms-powerpoint.presentation.macroEnabled.12",
        C::Presentation,
        "PowerPoint presentation (macro-enabled)"
    ),
    t!(
        "odp",
        "application/vnd.oasis.opendocument.presentation",
        C::Presentation,
        "OpenDocument presentation"
    ),
    t!(
        "key",
        "application/vnd.apple.keynote",
        C::Presentation,
        "Keynote presentation"
    ),
    // Images
    t!("png", "image/png", C::Image, "PNG image"),
    t!("jpg", "image/jpeg", C::Image, "JPEG image"),
    t!("jpeg", "image/jpeg", C::Image, "JPEG image"),
    t!("gif", "image/gif", C::Image, "GIF image"),
    t!("webp", "image/webp", C::Image, "WebP image"),
    t!("bmp", "image/bmp", C::Image, "Bitmap image"),
    t!("svg", "image/svg+xml", C::Image, "SVG image"),
    t!("ico", "image/x-icon", C::Image, "Windows icon"),
    t!("icns", "image/x-icns", C::Image, "macOS icon"),
    t!("tif", "image/tiff", C::Image, "TIFF image"),
    t!("tiff", "image/tiff", C::Image, "TIFF image"),
    t!("avif", "image/avif", C::Image, "AVIF image"),
    t!("heic", "image/heic", C::Image, "HEIC image"),
    t!("heif", "image/heif", C::Image, "HEIF image"),
    t!("jxl", "image/jxl", C::Image, "JPEG XL image"),
    t!(
        "psd",
        "image/vnd.adobe.photoshop",
        C::Image,
        "Photoshop document"
    ),
    t!("xcf", "image/x-xcf", C::Image, "GIMP image"),
    t!("raw", "image/x-panasonic-raw", C::Image, "Camera raw image"),
    t!("dng", "image/x-adobe-dng", C::Image, "Digital negative"),
    t!("cr2", "image/x-canon-cr2", C::Image, "Canon raw image"),
    t!("nef", "image/x-nikon-nef", C::Image, "Nikon raw image"),
    // Audio / video
    t!("mp3", "audio/mpeg", C::Audio, "MP3 audio"),
    t!("flac", "audio/flac", C::Audio, "FLAC audio"),
    t!("wav", "audio/x-wav", C::Audio, "WAV audio"),
    t!("ogg", "audio/ogg", C::Audio, "Ogg audio"),
    t!("oga", "audio/ogg", C::Audio, "Ogg audio"),
    t!("opus", "audio/opus", C::Audio, "Opus audio"),
    t!("m4a", "audio/mp4", C::Audio, "M4A audio"),
    t!("aac", "audio/aac", C::Audio, "AAC audio"),
    t!("wma", "audio/x-ms-wma", C::Audio, "Windows Media audio"),
    t!("aiff", "audio/x-aiff", C::Audio, "AIFF audio"),
    t!("mid", "audio/midi", C::Audio, "MIDI music"),
    t!("midi", "audio/midi", C::Audio, "MIDI music"),
    t!("mp4", "video/mp4", C::Video, "MP4 video"),
    t!("m4v", "video/x-m4v", C::Video, "M4V video"),
    t!("mkv", "video/x-matroska", C::Video, "Matroska video"),
    t!("webm", "video/webm", C::Video, "WebM video"),
    t!("mov", "video/quicktime", C::Video, "QuickTime video"),
    t!("avi", "video/x-msvideo", C::Video, "AVI video"),
    t!("wmv", "video/x-ms-wmv", C::Video, "Windows Media video"),
    t!("flv", "video/x-flv", C::Video, "Flash video"),
    t!("mpg", "video/mpeg", C::Video, "MPEG video"),
    t!("mpeg", "video/mpeg", C::Video, "MPEG video"),
    t!("ts", "video/mp2t", C::Video, "MPEG transport stream"),
    t!("3gp", "video/3gpp", C::Video, "3GP video"),
    // Archives / disk images
    t!("zip", "application/zip", C::Archive, "ZIP archive"),
    t!("tar", "application/x-tar", C::Archive, "TAR archive"),
    t!("gz", "application/gzip", C::Archive, "gzip archive"),
    t!(
        "tgz",
        "application/x-compressed-tar",
        C::Archive,
        "gzip TAR archive"
    ),
    t!("bz2", "application/x-bzip2", C::Archive, "bzip2 archive"),
    t!("xz", "application/x-xz", C::Archive, "xz archive"),
    t!("zst", "application/zstd", C::Archive, "zstd archive"),
    t!(
        "7z",
        "application/x-7z-compressed",
        C::Archive,
        "7z archive"
    ),
    t!("rar", "application/vnd.rar", C::Archive, "RAR archive"),
    t!(
        "cab",
        "application/vnd.ms-cab-compressed",
        C::Archive,
        "Cabinet archive"
    ),
    t!(
        "iso",
        "application/x-iso9660-image",
        C::DiskImage,
        "ISO disk image"
    ),
    t!(
        "img",
        "application/x-raw-disk-image",
        C::DiskImage,
        "Disk image"
    ),
    t!(
        "dmg",
        "application/x-apple-diskimage",
        C::DiskImage,
        "macOS disk image"
    ),
    t!(
        "vhd",
        "application/x-vhd",
        C::DiskImage,
        "Virtual hard disk"
    ),
    t!(
        "vmdk",
        "application/x-vmdk",
        C::DiskImage,
        "VMware disk image"
    ),
    t!(
        "qcow2",
        "application/x-qemu-disk",
        C::DiskImage,
        "QEMU disk image"
    ),
    // Executables / installers / scripts (dangerous set below)
    t!(
        "exe",
        "application/x-msdownload",
        C::Executable,
        "Windows executable"
    ),
    t!(
        "dll",
        "application/x-msdownload",
        C::Executable,
        "Windows library"
    ),
    t!(
        "com",
        "application/x-ms-dos-executable",
        C::Executable,
        "DOS executable"
    ),
    t!(
        "scr",
        "application/x-msdownload",
        C::Executable,
        "Windows screen saver"
    ),
    t!(
        "msi",
        "application/x-msi",
        C::Executable,
        "Windows installer"
    ),
    t!("msix", "application/msix", C::Executable, "MSIX package"),
    t!("appx", "application/appx", C::Executable, "AppX package"),
    t!(
        "bat",
        "application/x-msdos-program",
        C::Script,
        "Batch script"
    ),
    t!(
        "cmd",
        "application/x-msdos-program",
        C::Script,
        "Command script"
    ),
    t!(
        "ps1",
        "application/x-powershell",
        C::Script,
        "PowerShell script"
    ),
    t!("vbs", "text/vbscript", C::Script, "VBScript"),
    t!("jse", "text/javascript", C::Script, "Encoded JScript"),
    t!("wsf", "text/x-ms-wsf", C::Script, "Windows script file"),
    t!("hta", "application/hta", C::Executable, "HTML application"),
    t!(
        "jar",
        "application/java-archive",
        C::Executable,
        "Java archive"
    ),
    t!(
        "apk",
        "application/vnd.android.package-archive",
        C::Executable,
        "Android package"
    ),
    t!(
        "deb",
        "application/vnd.debian.binary-package",
        C::Executable,
        "Debian package"
    ),
    t!("rpm", "application/x-rpm", C::Executable, "RPM package"),
    t!(
        "appimage",
        "application/vnd.appimage",
        C::Executable,
        "AppImage"
    ),
    t!("sh", "application/x-shellscript", C::Script, "Shell script"),
    t!(
        "bash",
        "application/x-shellscript",
        C::Script,
        "Bash script"
    ),
    t!("zsh", "application/x-shellscript", C::Script, "Zsh script"),
    t!("fish", "application/x-fishscript", C::Script, "Fish script"),
    t!("py", "text/x-python", C::Code, "Python source"),
    t!("pl", "text/x-perl", C::Code, "Perl source"),
    t!("rb", "text/x-ruby", C::Code, "Ruby source"),
    t!("php", "application/x-php", C::Code, "PHP source"),
    // Code / web / data
    t!("rs", "text/rust", C::Code, "Rust source"),
    t!("c", "text/x-csrc", C::Code, "C source"),
    t!("h", "text/x-chdr", C::Code, "C header"),
    t!("cpp", "text/x-c++src", C::Code, "C++ source"),
    t!("cc", "text/x-c++src", C::Code, "C++ source"),
    t!("hpp", "text/x-c++hdr", C::Code, "C++ header"),
    t!("cs", "text/x-csharp", C::Code, "C# source"),
    t!("java", "text/x-java-source", C::Code, "Java source"),
    t!("kt", "text/x-kotlin", C::Code, "Kotlin source"),
    t!("go", "text/x-go", C::Code, "Go source"),
    t!("swift", "text/x-swift", C::Code, "Swift source"),
    t!("js", "text/javascript", C::Code, "JavaScript"),
    t!("mjs", "text/javascript", C::Code, "JavaScript module"),
    t!("ts2", "text/typescript", C::Code, "TypeScript"),
    t!("html", "text/html", C::Code, "HTML document"),
    t!("htm", "text/html", C::Code, "HTML document"),
    t!("css", "text/css", C::Code, "CSS stylesheet"),
    t!("scss", "text/x-scss", C::Code, "SCSS stylesheet"),
    t!("json", "application/json", C::Data, "JSON data"),
    t!("jsonl", "application/x-ndjson", C::Data, "JSON lines"),
    t!("xml", "application/xml", C::Data, "XML data"),
    t!("yaml", "application/yaml", C::Data, "YAML data"),
    t!("yml", "application/yaml", C::Data, "YAML data"),
    t!("toml", "application/toml", C::Data, "TOML data"),
    t!("ini", "text/x-ini", C::Data, "INI configuration"),
    t!("cfg", "text/plain", C::Data, "Configuration"),
    t!("conf", "text/plain", C::Data, "Configuration"),
    t!("log", "text/plain", C::Text, "Log file"),
    t!("sql", "application/sql", C::Code, "SQL script"),
    t!("db", "application/vnd.sqlite3", C::Data, "SQLite database"),
    t!(
        "sqlite",
        "application/vnd.sqlite3",
        C::Data,
        "SQLite database"
    ),
    t!(
        "sqlite3",
        "application/vnd.sqlite3",
        C::Data,
        "SQLite database"
    ),
    t!(
        "wasm",
        "application/wasm",
        C::Executable,
        "WebAssembly module"
    ),
    t!("class", "application/java-vm", C::Executable, "Java class"),
    t!(
        "so",
        "application/x-sharedlib",
        C::Executable,
        "Shared library"
    ),
    t!(
        "dylib",
        "application/x-mach-binary",
        C::Executable,
        "macOS library"
    ),
    t!("o", "application/x-object", C::Data, "Object file"),
    t!("a", "application/x-archive", C::Data, "Static library"),
    // Fonts
    t!("ttf", "font/ttf", C::Font, "TrueType font"),
    t!("otf", "font/otf", C::Font, "OpenType font"),
    t!("woff", "font/woff", C::Font, "WOFF font"),
    t!("woff2", "font/woff2", C::Font, "WOFF2 font"),
    // Shortcuts / links
    t!(
        "lnk",
        "application/x-ms-shortcut",
        C::Shortcut,
        "Windows shortcut"
    ),
    t!(
        "url",
        "application/x-mswinurl",
        C::Shortcut,
        "Internet shortcut"
    ),
    t!(
        "desktop",
        "application/x-desktop",
        C::Shortcut,
        "Desktop entry"
    ),
    t!(
        "webloc",
        "application/x-webloc",
        C::Shortcut,
        "Web location"
    ),
    // Misc data
    t!("ics", "text/calendar", C::Data, "Calendar data"),
    t!("vcf", "text/vcard", C::Data, "Contact card"),
    t!("eml", "message/rfc822", C::Document, "Email message"),
    t!(
        "msg",
        "application/vnd.ms-outlook",
        C::Document,
        "Outlook message"
    ),
    t!(
        "torrent",
        "application/x-bittorrent",
        C::Data,
        "BitTorrent metadata"
    ),
    t!(
        "gpg",
        "application/pgp-encrypted",
        C::Data,
        "PGP encrypted data"
    ),
    t!("asc", "application/pgp-signature", C::Data, "PGP signature"),
    t!(
        "pem",
        "application/x-pem-file",
        C::Data,
        "PEM certificate/key"
    ),
    t!(
        "crt",
        "application/x-x509-ca-cert",
        C::Data,
        "X.509 certificate"
    ),
    t!(
        "der",
        "application/x-x509-ca-cert",
        C::Data,
        "X.509 certificate"
    ),
    t!("p12", "application/x-pkcs12", C::Data, "PKCS#12 key store"),
    t!("kdbx", "application/x-keepass", C::Data, "KeePass database"),
    t!("blend", "application/x-blender", C::Data, "Blender scene"),
    t!(
        "skp",
        "application/vnd.sketchup.skp",
        C::Data,
        "SketchUp model"
    ),
    t!("dwg", "image/vnd.dwg", C::Data, "CAD drawing"),
    t!("dxf", "image/vnd.dxf", C::Data, "CAD exchange"),
    t!("stl", "model/stl", C::Data, "STL model"),
    t!("obj", "model/obj", C::Data, "OBJ model"),
    t!("gltf", "model/gltf+json", C::Data, "glTF model"),
    t!("glb", "model/gltf-binary", C::Data, "glTF binary model"),
];

/// Compound extensions, longest first when matching.
static COMPOUND_TABLE: &[TypeInfo] = &[
    t!(
        "tar.gz",
        "application/x-compressed-tar",
        C::Archive,
        "gzip TAR archive"
    ),
    t!(
        "tar.bz2",
        "application/x-bzip-compressed-tar",
        C::Archive,
        "bzip2 TAR archive"
    ),
    t!(
        "tar.xz",
        "application/x-xz-compressed-tar",
        C::Archive,
        "xz TAR archive"
    ),
    t!(
        "tar.zst",
        "application/x-zstd-compressed-tar",
        C::Archive,
        "zstd TAR archive"
    ),
    t!(
        "tar.lzma",
        "application/x-lzma-compressed-tar",
        C::Archive,
        "LZMA TAR archive"
    ),
    t!(
        "tar.lz4",
        "application/x-lz4-compressed-tar",
        C::Archive,
        "LZ4 TAR archive"
    ),
];

/// Well-known extensionless / dotfile names (matched case-insensitively).
static SPECIAL_NAMES: &[(&str, &str, TypeCategory, &str)] = &[
    ("makefile", "text/x-makefile", C::Code, "Makefile"),
    ("gnumakefile", "text/x-makefile", C::Code, "Makefile"),
    ("dockerfile", "text/x-dockerfile", C::Code, "Dockerfile"),
    ("cmakelists.txt", "text/x-cmake", C::Code, "CMake lists"),
    (".gitignore", "text/plain", C::Text, "Git ignore rules"),
    (".gitattributes", "text/plain", C::Text, "Git attributes"),
    (
        ".dockerignore",
        "text/plain",
        C::Text,
        "Docker ignore rules",
    ),
    (".env", "text/plain", C::Data, "Environment configuration"),
    ("license", "text/plain", C::Text, "License"),
    ("licence", "text/plain", C::Text, "License"),
    ("readme", "text/plain", C::Text, "Readme"),
    ("changelog", "text/plain", C::Text, "Changelog"),
    ("authors", "text/plain", C::Text, "Authors"),
    ("cargo.lock", "application/toml", C::Data, "Cargo lockfile"),
    ("go.mod", "text/plain", C::Data, "Go module"),
    ("go.sum", "text/plain", C::Data, "Go module checksums"),
];

/// Extensions that run code (or install software) on double-click
/// on at least one major platform. Opening one is never silent
/// when the user has not chosen a handler for the type.
static DANGEROUS_EXTENSIONS: &[&str] = &[
    "exe",
    "com",
    "scr",
    "msi",
    "msix",
    "appx",
    "bat",
    "cmd",
    "ps1",
    "vbs",
    "jse",
    "wsf",
    "hta",
    "jar",
    "apk",
    "deb",
    "rpm",
    "appimage",
    "sh",
    "bash",
    "zsh",
    "fish",
    "dll",
    "cpl",
    "inf",
    "reg",
    "gadget",
    "msh",
    "pif",
    "application",
    "xbap",
    "xap",
];

/// Macro-enabled Office extensions (documents that can run code).
static MACRO_EXTENSIONS: &[&str] = &[
    "docm", "dotm", "xlsm", "xlsb", "xltm", "pptm", "potm", "ppam", "ppsm", "sldm",
];

fn normalize_extension(ext: &str) -> String {
    // Trailing dots/spaces are stripped by Win32 from the whole
    // component, so `exe.` / `exe ` name the same type as `exe`;
    // they must not normalize to an unknown (safe-looking) type.
    ext.trim()
        .trim_start_matches('.')
        .trim_end_matches(['.', ' '])
        .to_ascii_lowercase()
}

/// Registry row for an extension (case-insensitive, leading dot
/// optional). Compound extensions (`tar.gz`) resolve too.
pub fn type_info_for_extension(ext: &str) -> Option<&'static TypeInfo> {
    let ext = normalize_extension(ext);
    COMPOUND_TABLE
        .iter()
        .chain(TYPE_TABLE.iter())
        .find(|row| row.extension == ext)
}

pub fn mime_for_extension(ext: &str) -> Option<&'static str> {
    type_info_for_extension(ext).map(|row| row.mime)
}

/// Every registered extension for a MIME type, registry order.
pub fn extensions_for_mime(mime: &str) -> Vec<&'static str> {
    let mime = mime.trim().to_ascii_lowercase();
    COMPOUND_TABLE
        .iter()
        .chain(TYPE_TABLE.iter())
        .filter(|row| row.mime == mime)
        .map(|row| row.extension)
        .collect()
}

/// Category for a MIME type: registry first, then the top-level
/// type prefix, then `Unknown`.
pub fn category_for_mime(mime: &str) -> TypeCategory {
    let mime = mime.trim().to_ascii_lowercase();
    if mime == "inode/directory" {
        return TypeCategory::Folder;
    }
    if let Some(row) = COMPOUND_TABLE
        .iter()
        .chain(TYPE_TABLE.iter())
        .find(|row| row.mime == mime)
    {
        return row.category;
    }
    match mime.split('/').next().unwrap_or("") {
        "image" => TypeCategory::Image,
        "audio" => TypeCategory::Audio,
        "video" => TypeCategory::Video,
        "font" => TypeCategory::Font,
        "text" => TypeCategory::Text,
        _ => TypeCategory::Unknown,
    }
}

pub fn is_dangerous_extension(ext: &str) -> bool {
    DANGEROUS_EXTENSIONS.contains(&normalize_extension(ext).as_str())
}

pub fn is_macro_extension(ext: &str) -> bool {
    MACRO_EXTENSIONS.contains(&normalize_extension(ext).as_str())
}

/// MIME types whose content is executable code, however named.
pub fn is_executable_mime(mime: &str) -> bool {
    matches!(
        mime.trim().to_ascii_lowercase().as_str(),
        "application/x-msdownload"
            | "application/x-ms-dos-executable"
            | "application/x-executable"
            | "application/x-mach-binary"
            | "application/x-sharedlib"
            | "application/x-msi"
            | "application/java-archive"
            | "application/vnd.android.package-archive"
            | "application/wasm"
            | "application/java-vm"
    )
}

// ---------------------------------------------------------------------------
// Name identification
// ---------------------------------------------------------------------------

/// What a file name alone claims the file is.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NameIdentification {
    pub file_name: String,
    /// Final extension, lowercased, without the dot.
    pub extension: Option<String>,
    /// Compound extension (`tar.gz`) when present.
    pub compound_extension: Option<String>,
    pub mime: Option<String>,
    pub category: TypeCategory,
    pub description: Option<String>,
    /// `(inner, outer)` when the name carries two meaningful
    /// extensions, e.g. `invoice.pdf.exe` -> `("pdf", "exe")`.
    pub double_extension: Option<(String, String)>,
    pub dangerous: bool,
    pub macro_enabled: bool,
}

/// Identify a file by name only (no filesystem access). The
/// name is judged after stripping trailing dots/spaces: Win32
/// removes them from a component before resolving its type, so
/// `invoice.pdf.exe.` opens as an executable and must warn as
/// one (the same rule `namecheck` flags and archive extraction
/// refuses), not as an unknown type. `file_name` in the result
/// keeps the original spelling.
pub fn identify_name(file_name: &str) -> NameIdentification {
    let effective = file_name.trim_end_matches(['.', ' ']);
    let lower = effective.to_ascii_lowercase();
    let mut out = NameIdentification {
        file_name: file_name.to_string(),
        extension: None,
        compound_extension: None,
        mime: None,
        category: TypeCategory::Unknown,
        description: None,
        double_extension: None,
        dangerous: false,
        macro_enabled: false,
    };
    if let Some((_, mime, category, description)) =
        SPECIAL_NAMES.iter().find(|(name, ..)| *name == lower)
    {
        out.mime = Some((*mime).to_string());
        out.category = *category;
        out.description = Some((*description).to_string());
        // Still record the plain extension for override lookup.
        out.extension = plain_extension(effective);
        return out;
    }
    // Compound extension wins over the final component.
    for row in COMPOUND_TABLE {
        if lower.ends_with(&format!(".{}", row.extension)) {
            out.compound_extension = Some(row.extension.to_string());
            out.extension = plain_extension(effective);
            out.mime = Some(row.mime.to_string());
            out.category = row.category;
            out.description = Some(row.description.to_string());
            return out;
        }
    }
    out.extension = plain_extension(effective);
    if let Some(ext) = &out.extension {
        out.dangerous = is_dangerous_extension(ext);
        out.macro_enabled = is_macro_extension(ext);
        if let Some(row) = type_info_for_extension(ext) {
            out.mime = Some(row.mime.to_string());
            out.category = row.category;
            out.description = Some(row.description.to_string());
        }
        // Double extension: `name.<known>.<outer>` where the
        // outer extension changes what opening does (dangerous,
        // or a different category than the inner claim). Plain
        // version dots (`lib.so.1`, `backup.2026.zip`) and
        // compound archives are not double extensions.
        if let Some(stem) = effective.rsplit_once('.').map(|(stem, _)| stem) {
            if let Some(inner) = plain_extension(stem) {
                let inner_known = type_info_for_extension(&inner).is_some();
                let outer_row = type_info_for_extension(ext);
                let category_shift = match (type_info_for_extension(&inner), outer_row) {
                    (Some(i), Some(o)) => i.category != o.category,
                    _ => false,
                };
                if inner_known && (out.dangerous || category_shift) {
                    out.double_extension = Some((inner, ext.clone()));
                }
            }
        }
    }
    out
}

/// Final extension of a name: `None` for extensionless names,
/// dotfiles (`.gitignore`), and trailing dots (`file.`).
fn plain_extension(file_name: &str) -> Option<String> {
    let (stem, ext) = file_name.rsplit_once('.')?;
    if stem.is_empty() || ext.is_empty() {
        return None;
    }
    Some(ext.to_ascii_lowercase())
}

// ---------------------------------------------------------------------------
// Content sniffing
// ---------------------------------------------------------------------------

/// What the file's head bytes say the file is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SniffedType {
    pub mime: &'static str,
    pub category: TypeCategory,
    pub description: &'static str,
    /// Content is executable code (native binary, bytecode, or a
    /// script with a shebang), whatever the name claims.
    pub executable: bool,
}

const fn sniffed(
    mime: &'static str,
    category: TypeCategory,
    description: &'static str,
) -> SniffedType {
    SniffedType {
        mime,
        category,
        description,
        executable: false,
    }
}

const fn sniffed_exec(
    mime: &'static str,
    category: TypeCategory,
    description: &'static str,
) -> SniffedType {
    SniffedType {
        mime,
        category,
        description,
        executable: true,
    }
}

fn starts_with(head: &[u8], magic: &[u8]) -> bool {
    head.len() >= magic.len() && &head[..magic.len()] == magic
}

fn contains_bytes(head: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && head.windows(needle.len()).any(|window| window == needle)
}

/// Sniff a type from the head of a file (pass up to
/// [`MAX_SNIFF_BYTES`]). `None` means "no recognizable magic and
/// not obviously text" — not "unknown forever": the name may
/// still identify it.
pub fn sniff_bytes(head: &[u8]) -> Option<SniffedType> {
    if head.is_empty() {
        return Some(sniffed(
            "application/x-empty",
            TypeCategory::Data,
            "Empty file",
        ));
    }
    // Images
    if starts_with(head, b"\x89PNG\r\n\x1a\n") {
        return Some(sniffed("image/png", C::Image, "PNG image"));
    }
    if starts_with(head, b"\xff\xd8\xff") {
        return Some(sniffed("image/jpeg", C::Image, "JPEG image"));
    }
    if starts_with(head, b"GIF87a") || starts_with(head, b"GIF89a") {
        return Some(sniffed("image/gif", C::Image, "GIF image"));
    }
    if starts_with(head, b"BM") && head.len() >= 14 {
        return Some(sniffed("image/bmp", C::Image, "Bitmap image"));
    }
    if starts_with(head, b"\x00\x00\x01\x00") || starts_with(head, b"\x00\x00\x02\x00") {
        return Some(sniffed("image/x-icon", C::Image, "Windows icon"));
    }
    if starts_with(head, b"II*\x00") || starts_with(head, b"MM\x00*") {
        return Some(sniffed("image/tiff", C::Image, "TIFF image"));
    }
    if starts_with(head, b"icns") {
        return Some(sniffed("image/x-icns", C::Image, "macOS icon"));
    }
    // Documents / archives / data
    if starts_with(head, b"%PDF-") {
        return Some(sniffed("application/pdf", C::Document, "PDF document"));
    }
    if starts_with(head, b"PK\x03\x04")
        || starts_with(head, b"PK\x05\x06")
        || starts_with(head, b"PK\x07\x08")
    {
        return Some(sniffed("application/zip", C::Archive, "ZIP archive"));
    }
    if starts_with(head, b"\x1f\x8b") {
        return Some(sniffed("application/gzip", C::Archive, "gzip archive"));
    }
    if starts_with(head, b"BZh") {
        return Some(sniffed("application/x-bzip2", C::Archive, "bzip2 archive"));
    }
    if starts_with(head, b"\xfd7zXZ\x00") {
        return Some(sniffed("application/x-xz", C::Archive, "xz archive"));
    }
    if starts_with(head, b"\x28\xb5\x2f\xfd") {
        return Some(sniffed("application/zstd", C::Archive, "zstd archive"));
    }
    if starts_with(head, b"7z\xbc\xaf\x27\x1c") {
        return Some(sniffed(
            "application/x-7z-compressed",
            C::Archive,
            "7z archive",
        ));
    }
    if starts_with(head, b"Rar!\x1a\x07") {
        return Some(sniffed("application/vnd.rar", C::Archive, "RAR archive"));
    }
    if head.len() > 262 && &head[257..262] == b"ustar" {
        return Some(sniffed("application/x-tar", C::Archive, "TAR archive"));
    }
    if starts_with(head, b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1") {
        // Legacy Office (DOC/XLS/PPT) and MSI share the OLE
        // compound container; the head alone cannot separate
        // them, so report the family honestly.
        return Some(sniffed(
            "application/x-ole-storage",
            C::Document,
            "OLE compound file (legacy Office or MSI)",
        ));
    }
    if starts_with(head, b"SQLite format 3\x00") {
        return Some(sniffed(
            "application/vnd.sqlite3",
            C::Data,
            "SQLite database",
        ));
    }
    if starts_with(head, b"glTF") {
        return Some(sniffed("model/gltf-binary", C::Data, "glTF binary model"));
    }
    // Executables / bytecode
    if starts_with(head, b"\x7fELF") {
        return Some(sniffed_exec(
            "application/x-executable",
            C::Executable,
            "ELF executable",
        ));
    }
    if starts_with(head, b"MZ") {
        return Some(sniffed_exec(
            "application/x-msdownload",
            C::Executable,
            "Windows executable",
        ));
    }
    if starts_with(head, b"\xfe\xed\xfa\xce")
        || starts_with(head, b"\xce\xfa\xed\xfe")
        || starts_with(head, b"\xfe\xed\xfa\xcf")
        || starts_with(head, b"\xcf\xfa\xed\xfe")
        || starts_with(head, b"\xca\xfe\xba\xbe")
        || starts_with(head, b"\xbe\xba\xfe\xca")
    {
        // 0xCAFEBABE is also the Java class magic; a class file
        // has major version >= 45 in bytes 6..8, a Mach-O fat
        // binary has a small architecture count there.
        if starts_with(head, b"\xca\xfe\xba\xbe")
            && head.len() >= 8
            && u16::from_be_bytes([head[6], head[7]]) >= 45
        {
            return Some(sniffed_exec(
                "application/java-vm",
                C::Executable,
                "Java class",
            ));
        }
        return Some(sniffed_exec(
            "application/x-mach-binary",
            C::Executable,
            "Mach-O executable",
        ));
    }
    if starts_with(head, b"\x00asm") {
        return Some(sniffed_exec(
            "application/wasm",
            C::Executable,
            "WebAssembly module",
        ));
    }
    // RIFF family
    if starts_with(head, b"RIFF") && head.len() >= 12 {
        return Some(match &head[8..12] {
            b"WEBP" => sniffed("image/webp", C::Image, "WebP image"),
            b"WAVE" => sniffed("audio/x-wav", C::Audio, "WAV audio"),
            b"AVI " => sniffed("video/x-msvideo", C::Video, "AVI video"),
            _ => sniffed("application/x-riff", C::Data, "RIFF container"),
        });
    }
    if starts_with(head, b"FORM") && head.len() >= 12 && &head[8..12] == b"AIFF" {
        return Some(sniffed("audio/x-aiff", C::Audio, "AIFF audio"));
    }
    // ISO-BMFF (MP4 family): size + "ftyp" + major brand.
    if head.len() >= 12 && &head[4..8] == b"ftyp" {
        let brand = &head[8..12];
        return Some(match brand {
            b"qt  " => sniffed("video/quicktime", C::Video, "QuickTime video"),
            b"M4V " | b"M4VH" | b"M4VP" => sniffed("video/x-m4v", C::Video, "M4V video"),
            b"M4A " | b"M4B " => sniffed("audio/mp4", C::Audio, "M4A audio"),
            b"avif" | b"avis" => sniffed("image/avif", C::Image, "AVIF image"),
            b"heic" | b"heix" | b"hevc" | b"mif1" | b"msf1" => {
                sniffed("image/heic", C::Image, "HEIC image")
            }
            _ => sniffed("video/mp4", C::Video, "MP4 video"),
        });
    }
    // EBML (Matroska / WebM): the DocType string sits in the head.
    if starts_with(head, b"\x1a\x45\xdf\xa3") {
        if contains_bytes(head, b"webm") {
            return Some(sniffed("video/webm", C::Video, "WebM video"));
        }
        return Some(sniffed("video/x-matroska", C::Video, "Matroska video"));
    }
    // Ogg family: codec id in the first page.
    if starts_with(head, b"OggS") {
        if contains_bytes(head, b"OpusHead") {
            return Some(sniffed("audio/opus", C::Audio, "Opus audio"));
        }
        if contains_bytes(head, b"\x7fFLAC") {
            return Some(sniffed("audio/flac", C::Audio, "FLAC audio"));
        }
        if contains_bytes(head, b"theora") {
            return Some(sniffed("video/ogg", C::Video, "Ogg video"));
        }
        return Some(sniffed("audio/ogg", C::Audio, "Ogg audio"));
    }
    if starts_with(head, b"fLaC") {
        return Some(sniffed("audio/flac", C::Audio, "FLAC audio"));
    }
    if starts_with(head, b"ID3")
        || starts_with(head, b"\xff\xfb")
        || starts_with(head, b"\xff\xf3")
        || starts_with(head, b"\xff\xf2")
    {
        return Some(sniffed("audio/mpeg", C::Audio, "MP3 audio"));
    }
    if starts_with(head, b"MThd") {
        return Some(sniffed("audio/midi", C::Audio, "MIDI music"));
    }
    if starts_with(head, b"\xff\xd8") {
        return Some(sniffed("image/jpeg", C::Image, "JPEG image"));
    }
    // Fonts
    if starts_with(head, b"\x00\x01\x00\x00") || starts_with(head, b"true") {
        return Some(sniffed("font/ttf", C::Font, "TrueType font"));
    }
    if starts_with(head, b"OTTO") {
        return Some(sniffed("font/otf", C::Font, "OpenType font"));
    }
    if starts_with(head, b"wOFF") {
        return Some(sniffed("font/woff", C::Font, "WOFF font"));
    }
    if starts_with(head, b"wOF2") {
        return Some(sniffed("font/woff2", C::Font, "WOFF2 font"));
    }
    sniff_text(head)
}

/// Text recognition: BOMs, shebangs, markup, JSON, and a
/// control-character budget. Binary data (NUL bytes, many
/// controls) is not text.
fn sniff_text(head: &[u8]) -> Option<SniffedType> {
    let mut body = head;
    let mut utf16 = false;
    if starts_with(body, b"\xef\xbb\xbf") {
        body = &body[3..];
    } else if starts_with(body, b"\xff\xfe") || starts_with(body, b"\xfe\xff") {
        utf16 = true;
        body = &body[2..];
    }
    if utf16 {
        // UTF-16 text: roughly half the bytes are NUL (ASCII
        // range). Require that shape rather than guessing.
        if body.len() >= 4 {
            let nul = body.iter().filter(|b| **b == 0).count();
            if nul * 3 >= body.len() {
                return Some(sniffed("text/plain", C::Text, "Plain text (UTF-16)"));
            }
        }
        return None;
    }
    if body.contains(&0) {
        return None;
    }
    let controls = body
        .iter()
        .filter(|b| **b < 0x20 && !matches!(b, b'\n' | b'\r' | b'\t' | 0x0c))
        .count();
    if controls * 20 > body.len() {
        return None;
    }
    let text = String::from_utf8_lossy(body);
    let trimmed = text.trim_start();
    if let Some(rest) = trimmed.strip_prefix("#!") {
        let line = rest.lines().next().unwrap_or("").to_ascii_lowercase();
        let (mime, description) = if line.contains("python") {
            ("text/x-python", "Python script")
        } else if line.contains("node") || line.contains("deno") || line.contains("bun") {
            ("text/javascript", "JavaScript script")
        } else if line.contains("ruby") {
            ("text/x-ruby", "Ruby script")
        } else if line.contains("perl") {
            ("text/x-perl", "Perl script")
        } else if line.contains("php") {
            ("application/x-php", "PHP script")
        } else if line.contains("pwsh") || line.contains("powershell") {
            ("application/x-powershell", "PowerShell script")
        } else {
            ("application/x-shellscript", "Shell script")
        };
        return Some(SniffedType {
            mime,
            category: C::Script,
            description,
            executable: true,
        });
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
        return Some(sniffed("text/html", C::Code, "HTML document"));
    }
    if lower.starts_with("<?xml") || lower.starts_with("<svg") {
        if lower.contains("<svg") {
            return Some(sniffed("image/svg+xml", C::Image, "SVG image"));
        }
        return Some(sniffed("application/xml", C::Data, "XML data"));
    }
    if (trimmed.starts_with('{') || trimmed.starts_with('['))
        && trimmed.len() > 1
        && trimmed[1..]
            .trim_start()
            .starts_with(['"', '{', '[', ']', '}'])
    {
        return Some(sniffed("application/json", C::Data, "JSON data"));
    }
    Some(sniffed("text/plain", C::Text, "Plain text"))
}

/// Disambiguate a ZIP-family container from its entry names
/// (DOCX/XLSX/PPTX/EPUB/ODF/JAR/APK vs a plain ZIP). Callers
/// that already list archive entries (the archive browser) can
/// pass the names; name-only identification cannot see inside.
pub fn sniff_zip_family<'a>(entry_names: impl IntoIterator<Item = &'a str>) -> SniffedType {
    let names: Vec<String> = entry_names
        .into_iter()
        .map(|n| n.replace('\\', "/").to_ascii_lowercase())
        .collect();
    let has = |needle: &str| names.iter().any(|n| n == needle);
    let has_prefix = |prefix: &str| names.iter().any(|n| n.starts_with(prefix));
    if has("androidmanifest.xml") {
        return sniffed_exec(
            "application/vnd.android.package-archive",
            C::Executable,
            "Android package",
        );
    }
    if has_prefix("word/") {
        return sniffed(
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
            C::Document,
            "Word document",
        );
    }
    if has_prefix("xl/") {
        return sniffed(
            "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
            C::Spreadsheet,
            "Excel spreadsheet",
        );
    }
    if has_prefix("ppt/") {
        return sniffed(
            "application/vnd.openxmlformats-officedocument.presentationml.presentation",
            C::Presentation,
            "PowerPoint presentation",
        );
    }
    if has("meta-inf/container.xml") && has_prefix("oebps/") {
        return sniffed("application/epub+zip", C::Document, "EPUB book");
    }
    if has("mimetype") && has("content.xml") {
        return sniffed(
            "application/vnd.oasis.opendocument.text",
            C::Document,
            "OpenDocument file",
        );
    }
    if has("meta-inf/manifest.mf") {
        return sniffed_exec("application/java-archive", C::Executable, "Java archive");
    }
    sniffed("application/zip", C::Archive, "ZIP archive")
}

// ---------------------------------------------------------------------------
// Combined identification
// ---------------------------------------------------------------------------

/// How name and content agree.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IdentificationVerdict {
    /// Name and content name the same type.
    Match,
    /// Different labels, same family (ZIP container vs DOCX,
    /// gzip vs tar.gz, text vs source code, OLE vs legacy DOC).
    Compatible,
    /// Name and content disagree about the type.
    Mismatch,
    /// Only the name identified the file.
    NameOnly,
    /// Only the content identified the file.
    ContentOnly,
    /// Neither identified the file.
    Unknown,
}

/// Something the user should know before opening the file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenWarning {
    /// Extension runs code / installs software on double-click.
    DangerousExtension { extension: String },
    /// Macro-enabled document format.
    MacroEnabled { extension: String },
    /// Two meaningful extensions (`invoice.pdf.exe`).
    DoubleExtension { inner: String, outer: String },
    /// Content is executable code.
    ExecutableContent { description: String },
    /// Executable content wearing a non-executable name: the
    /// file is not what it claims to be. Never auto-launch.
    Masquerade { claimed: String, actual: String },
    /// Name and content name different (non-executable) types.
    ExtensionMismatch { claimed: String, actual: String },
    /// Neither name nor content identified the file.
    UnknownType,
}

/// Full identification of one file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileIdentification {
    pub name: NameIdentification,
    pub sniffed: Option<SniffedType>,
    /// Best MIME type: content wins on mismatch (it is what a
    /// handler will actually parse), name wins otherwise.
    pub mime: Option<String>,
    pub category: TypeCategory,
    pub verdict: IdentificationVerdict,
    pub warnings: Vec<OpenWarning>,
}

impl FileIdentification {
    pub fn is_masquerade(&self) -> bool {
        self.warnings
            .iter()
            .any(|w| matches!(w, OpenWarning::Masquerade { .. }))
    }

    pub fn is_dangerous(&self) -> bool {
        self.warnings.iter().any(|w| {
            matches!(
                w,
                OpenWarning::DangerousExtension { .. }
                    | OpenWarning::ExecutableContent { .. }
                    | OpenWarning::Masquerade { .. }
            )
        })
    }
}

/// Are two MIME labels the same family for verdict purposes?
fn mime_compatible(claimed: &str, actual: &str) -> bool {
    if claimed == actual {
        return true;
    }
    // ZIP-family documents sniff as plain ZIP from the head.
    if actual == "application/zip" {
        return matches!(
            claimed,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
                | "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
                | "application/vnd.openxmlformats-officedocument.presentationml.presentation"
                | "application/vnd.ms-word.document.macroEnabled.12"
                | "application/vnd.ms-excel.sheet.macroEnabled.12"
                | "application/vnd.ms-powerpoint.presentation.macroEnabled.12"
                | "application/epub+zip"
                | "application/java-archive"
                | "application/vnd.android.package-archive"
                | "application/vnd.oasis.opendocument.text"
                | "application/vnd.oasis.opendocument.spreadsheet"
                | "application/vnd.oasis.opendocument.presentation"
        );
    }
    // Compressed TAR sniffs as its compressor.
    if matches!(
        claimed,
        "application/x-compressed-tar"
            | "application/x-bzip-compressed-tar"
            | "application/x-xz-compressed-tar"
            | "application/x-zstd-compressed-tar"
            | "application/x-lzma-compressed-tar"
    ) && matches!(
        actual,
        "application/gzip" | "application/x-bzip2" | "application/x-xz" | "application/zstd"
    ) {
        return true;
    }
    // OLE compound: legacy Office and MSI.
    if actual == "application/x-ole-storage" {
        return matches!(
            claimed,
            "application/msword"
                | "application/vnd.ms-excel"
                | "application/vnd.ms-powerpoint"
                | "application/x-msi"
                | "application/vnd.ms-outlook"
        );
    }
    // Plain-text content under any text/code/data claim, and
    // markup/data claims under their sniffed forms.
    if actual == "text/plain" {
        return claimed.starts_with("text/")
            || matches!(
                claimed,
                "application/json"
                    | "application/xml"
                    | "application/yaml"
                    | "application/toml"
                    | "application/sql"
                    | "application/x-shellscript"
                    | "application/x-php"
            );
    }
    if claimed == "image/svg+xml" && actual == "application/xml" {
        return true;
    }
    // Executable family labels differ by platform vocabulary.
    if is_executable_mime(claimed) && is_executable_mime(actual) {
        return true;
    }
    // audio/ogg vs application/ogg spellings, wav spellings.
    matches!(
        (claimed, actual),
        ("audio/x-wav", "audio/wav")
            | ("audio/wav", "audio/x-wav")
            | ("application/ogg", "audio/ogg")
            | ("audio/ogg", "application/ogg")
            | ("image/x-icon", "image/vnd.microsoft.icon")
            | ("text/javascript", "application/javascript")
    )
}

/// Identify a file from its name and (optionally) its head
/// bytes. Pure: no filesystem access.
pub fn identify(file_name: &str, head: Option<&[u8]>) -> FileIdentification {
    let name = identify_name(file_name);
    let sniffed = head.and_then(sniff_bytes);
    let mut warnings = Vec::new();
    if name.dangerous {
        if let Some(ext) = &name.extension {
            warnings.push(OpenWarning::DangerousExtension {
                extension: ext.clone(),
            });
        }
    }
    if name.macro_enabled {
        if let Some(ext) = &name.extension {
            warnings.push(OpenWarning::MacroEnabled {
                extension: ext.clone(),
            });
        }
    }
    if let Some((inner, outer)) = &name.double_extension {
        warnings.push(OpenWarning::DoubleExtension {
            inner: inner.clone(),
            outer: outer.clone(),
        });
    }
    let (verdict, mime, category) = match (&name.mime, &sniffed) {
        (Some(claimed), Some(actual)) => {
            if actual.executable {
                warnings.push(OpenWarning::ExecutableContent {
                    description: actual.description.to_string(),
                });
            }
            if claimed == actual.mime {
                (
                    IdentificationVerdict::Match,
                    Some(claimed.clone()),
                    name.category,
                )
            } else if mime_compatible(claimed, actual.mime) {
                (
                    IdentificationVerdict::Compatible,
                    Some(claimed.clone()),
                    name.category,
                )
            } else {
                // Content is what a handler will parse; it wins.
                if actual.executable
                    && !matches!(
                        name.category,
                        TypeCategory::Executable | TypeCategory::Script
                    )
                {
                    warnings.push(OpenWarning::Masquerade {
                        claimed: claimed.clone(),
                        actual: actual.mime.to_string(),
                    });
                } else {
                    warnings.push(OpenWarning::ExtensionMismatch {
                        claimed: claimed.clone(),
                        actual: actual.mime.to_string(),
                    });
                }
                (
                    IdentificationVerdict::Mismatch,
                    Some(actual.mime.to_string()),
                    actual.category,
                )
            }
        }
        (Some(claimed), None) => (
            IdentificationVerdict::NameOnly,
            Some(claimed.clone()),
            name.category,
        ),
        (None, Some(actual)) => {
            if actual.executable {
                warnings.push(OpenWarning::ExecutableContent {
                    description: actual.description.to_string(),
                });
            }
            (
                IdentificationVerdict::ContentOnly,
                Some(actual.mime.to_string()),
                actual.category,
            )
        }
        (None, None) => {
            warnings.push(OpenWarning::UnknownType);
            (IdentificationVerdict::Unknown, None, TypeCategory::Unknown)
        }
    };
    FileIdentification {
        name,
        sniffed,
        mime,
        category,
        verdict,
        warnings,
    }
}

/// Identify a path on disk: directories are folders; files get
/// a bounded head read (unreadable files fall back to name-only
/// rather than failing the open flow).
pub fn identify_path(path: &Path) -> FileIdentification {
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    if path.is_dir() {
        let mut name = identify_name(&file_name);
        name.mime = Some("inode/directory".to_string());
        name.category = TypeCategory::Folder;
        name.description = Some("Folder".to_string());
        name.dangerous = false;
        name.macro_enabled = false;
        name.double_extension = None;
        return FileIdentification {
            name,
            sniffed: None,
            mime: Some("inode/directory".to_string()),
            category: TypeCategory::Folder,
            verdict: IdentificationVerdict::NameOnly,
            warnings: Vec::new(),
        };
    }
    let head = read_head(path, MAX_SNIFF_BYTES).ok();
    identify(&file_name, head.as_deref())
}

/// Read at most `cap` bytes from the head of a file.
pub fn read_head(path: &Path, cap: usize) -> io::Result<Vec<u8>> {
    // Non-blocking regular-only open: the head read was
    // already capped, but a FIFO/device at the path would
    // hang the blocking open before the cap applied; it now
    // refuses promptly (callers fall back to name-only), and
    // a symlink to a regular file still sniffs.
    let mut file = foundation::fs::open_regular_nonblocking(path, true)?;
    let mut buf = vec![0u8; cap];
    let mut filled = 0;
    while filled < cap {
        let n = file.read(&mut buf[filled..])?;
        if n == 0 {
            break;
        }
        filled += n;
    }
    buf.truncate(filled);
    Ok(buf)
}

// ---------------------------------------------------------------------------
// Handler apps (freedesktop .desktop discovery)
// ---------------------------------------------------------------------------

/// Where a handler candidate came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandlerSource {
    DesktopFile,
    UserDefined,
    SystemDefault,
}

/// An application that can open files: a parsed `.desktop`
/// entry, or a user-defined command from the association store.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HandlerApp {
    /// Desktop-file id without the `.desktop` suffix, or a
    /// user-chosen id for store-defined handlers.
    pub id: String,
    pub name: String,
    /// Raw `Exec=` template with field codes, never a shell
    /// string (see [`build_launch_plan`]).
    pub exec: String,
    pub icon: Option<String>,
    pub mime_types: Vec<String>,
    pub terminal: bool,
    /// `TryExec=` program that must exist for the handler to be
    /// usable; checked by [`HandlerApp::try_exec_available`].
    pub try_exec: Option<String>,
    pub source: HandlerSource,
    pub desktop_path: Option<PathBuf>,
}

impl HandlerApp {
    /// Does this handler declare the MIME type (exact or
    /// `type/*` wildcard)?
    pub fn handles_mime(&self, mime: &str) -> bool {
        let mime = mime.trim().to_ascii_lowercase();
        self.mime_types.iter().any(|declared| {
            declared == &mime
                || declared
                    .strip_suffix("/*")
                    .is_some_and(|prefix| mime.starts_with(&format!("{prefix}/")))
        })
    }

    /// Declares the type only through a wildcard.
    pub fn handles_mime_wildcard_only(&self, mime: &str) -> bool {
        let mime = mime.trim().to_ascii_lowercase();
        !self.mime_types.iter().any(|d| d == &mime) && self.handles_mime(&mime)
    }

    /// The program token of the Exec template (first argv word,
    /// quotes resolved, field codes dropped).
    pub fn program(&self) -> Option<String> {
        tokenize_exec(&self.exec)
            .ok()?
            .into_iter()
            .next()
            .and_then(|token| token.literal_text())
            .filter(|program| !program.is_empty())
    }

    /// `TryExec=` check: absolute paths must exist and be a
    /// file; bare names are looked up on `PATH`.
    pub fn try_exec_available(&self) -> bool {
        let Some(try_exec) = &self.try_exec else {
            return true;
        };
        let candidate = Path::new(try_exec);
        if candidate.components().count() > 1 {
            return candidate.is_file();
        }
        let Some(path_var) = std::env::var_os("PATH") else {
            return false;
        };
        std::env::split_paths(&path_var).any(|dir| dir.join(try_exec).is_file())
    }
}

/// Undo Desktop Entry string-value escaping (`\s` space, `\n`,
/// `\t`, `\r`, `\\` backslash; `\;` too for list items, where
/// it is an escaped separator). This is the outer of the two
/// `Exec=` layers: the spec requires it before Exec quoting is
/// undone, so a quoted literal `$` is written `\\$` in the file
/// and a quoted literal backslash `\\\\`. Unrecognized escapes
/// keep both characters rather than guessing (a raw `\"` in an
/// Exec value still reaches the tokenizer as written).
fn desktop_string_unescape(value: &str, list_item: bool) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c != '\\' {
            out.push(c);
            continue;
        }
        match chars.next() {
            Some('s') => out.push(' '),
            Some('n') => out.push('\n'),
            Some('t') => out.push('\t'),
            Some('r') => out.push('\r'),
            Some('\\') => out.push('\\'),
            Some(';') if list_item => out.push(';'),
            Some(other) => {
                out.push('\\');
                out.push(other);
            }
            None => out.push('\\'),
        }
    }
    out
}

/// Split a Desktop Entry string list (`MimeType=`) on
/// unescaped `;` separators, unescaping each item. A plain
/// `split(';')` would cut an escaped `\;` in half and leave
/// the backslash in the first piece.
fn desktop_string_list(value: &str) -> Vec<String> {
    let mut items = Vec::new();
    let mut item = String::new();
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        match c {
            // Keep escape pairs whole for the unescape below:
            // `\;` is data, and in `\\;` the separator is the
            // bare `;` after the escaped backslash.
            '\\' => {
                item.push('\\');
                if let Some(escaped) = chars.next() {
                    item.push(escaped);
                }
            }
            ';' => items.push(std::mem::take(&mut item)),
            _ => item.push(c),
        }
    }
    items.push(item);
    items
        .iter()
        .map(|m| desktop_string_unescape(m.trim(), true).to_ascii_lowercase())
        .filter(|m| !m.is_empty())
        .collect()
}

/// Parse one `.desktop` file into a handler. Returns `None`
/// for non-applications, `NoDisplay`/`Hidden` entries, and
/// entries without a usable `Name=`/`Exec=`. A handler with no
/// `MimeType=` still parses (it can be a user override target)
/// but will not rank as a declared handler for any type.
/// Duplicate `[Desktop Entry]` groups and duplicate keys this
/// parser consumes (including a repeated `Name[locale]=`) are
/// refused as ambiguous, matching the `.desktop` Link parser:
/// readers disagree on first vs last, and mixing the two would
/// pair a safe-looking name with a different `Exec=` (or let a
/// second `Hidden=`/`Type=` un-hide / re-type the entry).
pub fn parse_desktop_handler(text: &str, id: &str) -> Option<HandlerApp> {
    parse_desktop_handler_localized(text, id, None)
}

/// [`parse_desktop_handler`] with a preferred locale for
/// `Name[locale]=` (exact match, then language-only match,
/// then the plain `Name=`).
pub fn parse_desktop_handler_localized(
    text: &str,
    id: &str,
    locale: Option<&str>,
) -> Option<HandlerApp> {
    let mut in_entry = false;
    let mut seen_entry_group = false;
    let mut seen_keys: Vec<&str> = Vec::new();
    let (mut name, mut exec, mut icon, mut try_exec) = (String::new(), String::new(), None, None);
    // A hostile .desktop file inside the 1 MiB read cap can
    // carry tens of thousands of Name[locale]= lines: duplicate
    // detection is a hash set (not a rescan per line), and only
    // the exact-locale / language values are unescaped+kept.
    let mut localized_seen: HashSet<String> = HashSet::new();
    let mut localized_exact: Option<String> = None;
    let mut localized_language: Option<String> = None;
    let language = locale.map(|l| l.split(['_', '-', '.']).next().unwrap_or(l));
    let (mut mime_types, mut terminal, mut nodisplay, mut hidden) =
        (Vec::new(), false, false, false);
    let mut typ = String::new();
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') {
            if line == "[Desktop Entry]" {
                if seen_entry_group {
                    return None;
                }
                seen_entry_group = true;
                in_entry = true;
            } else {
                in_entry = false;
            }
            continue;
        }
        if !in_entry || line.starts_with('#') || line.is_empty() {
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let (key, value) = (key.trim(), value.trim());
        if let Some(locale_key) = key
            .strip_prefix("Name[")
            .and_then(|rest| rest.strip_suffix(']'))
        {
            if !localized_seen.insert(locale_key.to_string()) {
                return None;
            }
            if Some(locale_key) == locale {
                localized_exact = Some(desktop_string_unescape(value, false));
            } else if Some(locale_key) == language {
                localized_language = Some(desktop_string_unescape(value, false));
            }
            continue;
        }
        if key.contains('[') {
            continue;
        }
        // Only consumed keys poison the entry; a repeated
        // `Categories=` etc. is ignored as before.
        if matches!(
            key,
            "Name"
                | "Exec"
                | "Icon"
                | "TryExec"
                | "MimeType"
                | "Terminal"
                | "NoDisplay"
                | "Hidden"
                | "Type"
        ) {
            if seen_keys.contains(&key) {
                return None;
            }
            seen_keys.push(key);
        }
        match key {
            "Name" => name = desktop_string_unescape(value, false),
            "Exec" => exec = desktop_string_unescape(value, false),
            "Icon" => {
                icon = Some(desktop_string_unescape(value, false)).filter(|v| !v.trim().is_empty())
            }
            "TryExec" => {
                try_exec =
                    Some(desktop_string_unescape(value, false)).filter(|v| !v.trim().is_empty())
            }
            "MimeType" => mime_types = desktop_string_list(value),
            "Terminal" => terminal = value == "true",
            "NoDisplay" => nodisplay = value == "true",
            "Hidden" => hidden = value == "true",
            "Type" => typ = value.to_string(),
            _ => {}
        }
    }
    if let Some(localized) = localized_exact.or(localized_language) {
        name = localized;
    }
    if name.trim().is_empty() || exec.is_empty() || nodisplay || hidden {
        return None;
    }
    if !typ.is_empty() && typ != "Application" {
        return None;
    }
    // An Exec template that cannot tokenize is not a handler.
    tokenize_exec(&exec).ok()?;
    Some(HandlerApp {
        id: normalize_handler_id(id),
        name,
        exec,
        icon,
        mime_types,
        terminal,
        try_exec,
        source: HandlerSource::DesktopFile,
        desktop_path: None,
    })
}

/// Handler ids compare without the `.desktop` suffix.
pub fn normalize_handler_id(id: &str) -> String {
    id.trim()
        .strip_suffix(".desktop")
        .unwrap_or(id.trim())
        .to_string()
}

/// An environment path that may be honoured: per the XDG
/// basedir spec every path in these variables must be
/// absolute, and a relative (or empty) one is invalid and
/// ignored — honouring it would scan a cwd-relative
/// `applications/` directory for `Exec=` handlers, or read a
/// cwd-relative `mimeapps.list`, from wherever the app was
/// launched. Same rule `Trash::home` and
/// `entry::xdg_user_dir_with` already apply.
fn absolute_env_path(value: Option<&str>) -> Option<PathBuf> {
    value.map(PathBuf::from).filter(|p| p.is_absolute())
}

/// The absolute entries of a colon-separated XDG dirs
/// variable, or `default` when it is unset or empty (the
/// spec's defaults apply only then; a set-but-all-relative
/// value contributes nothing rather than falling back). The
/// defaults themselves are taken as written: they are the
/// spec's absolute POSIX paths, kept verbatim on platforms
/// where that spelling is not absolute.
fn xdg_dirs_list(value: Option<&str>, default: &str) -> Vec<PathBuf> {
    match value {
        Some(v) if !v.is_empty() => v
            .split(':')
            .filter_map(|dir| absolute_env_path(Some(dir)))
            .collect(),
        _ => default.split(':').map(PathBuf::from).collect(),
    }
}

/// XDG application directories, most specific first.
pub fn desktop_handler_dirs() -> Vec<PathBuf> {
    let data_home = std::env::var("XDG_DATA_HOME").ok();
    let home = std::env::var("HOME").ok();
    let data_dirs = std::env::var("XDG_DATA_DIRS").ok();
    desktop_handler_dirs_with(data_home.as_deref(), home.as_deref(), data_dirs.as_deref())
}

/// Pure core of [`desktop_handler_dirs`]: environment values
/// are injected so tests never depend on (or mutate) the
/// process environment. A relative/empty `XDG_DATA_HOME`
/// falls back to `HOME` instead of suppressing it, and a
/// relative `HOME` is never a handler source.
fn desktop_handler_dirs_with(
    data_home: Option<&str>,
    home: Option<&str>,
    data_dirs: Option<&str>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(data_home) = absolute_env_path(data_home) {
        dirs.push(data_home.join("applications"));
    } else if let Some(home) = absolute_env_path(home) {
        dirs.push(home.join(".local/share/applications"));
    }
    for dir in xdg_dirs_list(data_dirs, "/usr/local/share:/usr/share") {
        dirs.push(dir.join("applications"));
    }
    dirs
}

/// Scan directories for `.desktop` handlers (one level plus one
/// subdirectory level, per XDG). Earlier directories win on
/// duplicate ids; result sorted by name, capped at
/// [`MAX_HANDLERS`]. Unreadable files are skipped, never fatal.
pub fn scan_desktop_handlers(dirs: &[PathBuf]) -> Vec<HandlerApp> {
    let mut out: Vec<HandlerApp> = Vec::new();
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let scan = |dir: &Path, out: &mut Vec<HandlerApp>, seen: &mut BTreeSet<String>| {
        let Ok(entries) = fs::read_dir(dir) else {
            return;
        };
        let mut paths: Vec<PathBuf> = entries.flatten().map(|e| e.path()).collect();
        paths.sort();
        for path in paths {
            if out.len() >= MAX_HANDLERS {
                return;
            }
            if path.extension().is_none_or(|x| x != "desktop") || !path.is_file() {
                continue;
            }
            let stem = path
                .file_stem()
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            if stem.is_empty() || !seen.insert(normalize_handler_id(&stem)) {
                continue;
            }
            // Bounded single-open read (1 MiB; a .desktop file
            // with every locale is tens of kilobytes): a
            // FIFO/device in an applications dir refuses
            // promptly instead of hanging discovery, over-cap
            // skips the handler like unreadable, and a
            // symlinked .desktop file still loads.
            let text = foundation::fs::read_bytes_bounded(&path, 1024 * 1024, true)
                .ok()
                .flatten()
                .and_then(|bytes| String::from_utf8(bytes).ok());
            if let Some(text) = text {
                if let Some(mut handler) = parse_desktop_handler(&text, &stem) {
                    handler.desktop_path = Some(path);
                    out.push(handler);
                }
            }
        }
    };
    for dir in dirs {
        scan(dir, &mut out, &mut seen);
        if let Ok(entries) = fs::read_dir(dir) {
            let mut subs: Vec<PathBuf> = entries
                .flatten()
                .map(|e| e.path())
                .filter(|p| p.is_dir())
                .collect();
            subs.sort();
            for sub in subs {
                scan(&sub, &mut out, &mut seen);
            }
        }
    }
    // Cached key: lowercasing both names per comparison
    // allocated O(n log n) strings for the handler list.
    out.sort_by_cached_key(|h| (h.name.to_ascii_lowercase(), h.id.clone()));
    out
}

/// Discover handlers from the standard XDG directories.
/// Empty on platforms without them (Windows/macOS), which the
/// UI labels honestly: overrides + system default still work.
pub fn discover_handlers() -> Vec<HandlerApp> {
    scan_desktop_handlers(&desktop_handler_dirs())
}

// ---------------------------------------------------------------------------
// mimeapps.list
// ---------------------------------------------------------------------------

/// Parsed `mimeapps.list` associations.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct MimeApps {
    pub defaults: BTreeMap<String, Vec<String>>,
    pub added: BTreeMap<String, Vec<String>>,
    pub removed: BTreeMap<String, Vec<String>>,
}

/// Parse `mimeapps.list` text. Unknown sections and malformed
/// lines are ignored; handler ids are normalized (no
/// `.desktop` suffix), MIME types lowercased.
pub fn parse_mimeapps(text: &str) -> MimeApps {
    let mut out = MimeApps::default();
    let mut section = "";
    for raw in text.lines() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            section = match line {
                "[Default Applications]" => "defaults",
                "[Added Associations]" => "added",
                "[Removed Associations]" => "removed",
                _ => "",
            };
            continue;
        }
        if section.is_empty() || line.is_empty() || line.starts_with('#') {
            continue;
        }
        let Some((mime, ids)) = line.split_once('=') else {
            continue;
        };
        let mime = mime.trim().to_ascii_lowercase();
        if mime.is_empty() {
            continue;
        }
        let ids: Vec<String> = ids
            .split(';')
            .map(normalize_handler_id)
            .filter(|id| !id.is_empty())
            .collect();
        if ids.is_empty() {
            continue;
        }
        let map = match section {
            "defaults" => &mut out.defaults,
            "added" => &mut out.added,
            _ => &mut out.removed,
        };
        map.entry(mime).or_default().extend(ids);
    }
    out
}

impl MimeApps {
    /// Merge a lower-precedence file under this one: existing
    /// entries keep their position, new ids append.
    pub fn merge_under(&mut self, other: MimeApps) {
        for (target, source) in [
            (&mut self.defaults, other.defaults),
            (&mut self.added, other.added),
            (&mut self.removed, other.removed),
        ] {
            for (mime, ids) in source {
                let entry = target.entry(mime).or_default();
                // Membership set seeded from existing ids: a
                // hostile mimeapps.list can repeat one mime
                // line with tens of thousands of ids, and the
                // per-id rescan was quadratic in that list.
                // First occurrence / append order unchanged.
                let mut present: HashSet<String> = entry.iter().cloned().collect();
                for id in ids {
                    if present.insert(id.clone()) {
                        entry.push(id);
                    }
                }
            }
        }
    }

    pub fn is_removed(&self, mime: &str, handler_id: &str) -> bool {
        let mime = mime.trim().to_ascii_lowercase();
        let id = normalize_handler_id(handler_id);
        self.removed.get(&mime).is_some_and(|ids| ids.contains(&id))
    }
}

/// Directories searched for `mimeapps.list`, most specific
/// first (XDG config, then the legacy data-dir location).
pub fn mimeapps_dirs() -> Vec<PathBuf> {
    let config_home = std::env::var("XDG_CONFIG_HOME").ok();
    let home = std::env::var("HOME").ok();
    let config_dirs = std::env::var("XDG_CONFIG_DIRS").ok();
    mimeapps_dirs_with(
        config_home.as_deref(),
        home.as_deref(),
        config_dirs.as_deref(),
    )
}

/// Pure core of [`mimeapps_dirs`], with the same
/// absolute-path rule as [`desktop_handler_dirs_with`]: a
/// relative/empty `XDG_CONFIG_HOME` falls back to `HOME`, and
/// relative `XDG_CONFIG_DIRS` entries are dropped.
fn mimeapps_dirs_with(
    config_home: Option<&str>,
    home: Option<&str>,
    config_dirs: Option<&str>,
) -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Some(config) = absolute_env_path(config_home) {
        dirs.push(config);
    } else if let Some(home) = absolute_env_path(home) {
        dirs.push(home.join(".config"));
        dirs.push(home.join(".local/share/applications"));
    }
    dirs.extend(xdg_dirs_list(config_dirs, "/etc/xdg"));
    dirs
}

/// Load and merge `mimeapps.list` from the given directories
/// (most specific first). Missing files are simply absent.
pub fn load_mimeapps(dirs: &[PathBuf]) -> MimeApps {
    let mut merged = MimeApps::default();
    for dir in dirs {
        // Bounded single-open read (1 MiB; mimeapps.list is a
        // short association list): a FIFO/device at the path
        // refuses promptly instead of hanging, over-cap is
        // the same absent file, and a symlinked list loads.
        let text =
            foundation::fs::read_bytes_bounded(&dir.join("mimeapps.list"), 1024 * 1024, true)
                .ok()
                .flatten()
                .and_then(|bytes| String::from_utf8(bytes).ok());
        if let Some(text) = text {
            merged.merge_under(parse_mimeapps(&text));
        }
    }
    merged
}

// ---------------------------------------------------------------------------
// User association store
// ---------------------------------------------------------------------------

/// A user-chosen default handler for one MIME type or extension.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AssociationOverride {
    /// MIME type, or `ext:<extension>` for extension overrides.
    pub key: String,
    pub handler_id: String,
    pub handler_name: String,
    pub exec: String,
    pub terminal: bool,
}

impl AssociationOverride {
    pub fn as_handler(&self) -> HandlerApp {
        HandlerApp {
            id: self.handler_id.clone(),
            name: self.handler_name.clone(),
            exec: self.exec.clone(),
            icon: None,
            mime_types: Vec::new(),
            terminal: self.terminal,
            try_exec: None,
            source: HandlerSource::UserDefined,
            desktop_path: None,
        }
    }
}

/// One recent-handler record (frecency input).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecentHandler {
    pub mime: String,
    pub handler_id: String,
    pub uses: u32,
    pub last_seq: u64,
}

/// The user's associations: overrides, always-ask types, and
/// recent handlers. Persisted as a stable line format:
///
/// ```text
/// # crabby-associations v1
/// override "application/pdf" "org.example.Pdf" "PDF Viewer" "pdfview %f" 0
/// override "ext:log" "editor" "Editor" "editor %f" 0
/// always-ask "application/x-msdownload"
/// recent "application/pdf" "org.example.Pdf" 3 12
/// seq 12
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AssociationStore {
    pub overrides: Vec<AssociationOverride>,
    pub always_ask: BTreeSet<String>,
    pub recents: Vec<RecentHandler>,
    seq: u64,
}

fn override_key_mime(mime: &str) -> String {
    mime.trim().to_ascii_lowercase()
}

fn override_key_ext(ext: &str) -> String {
    format!("ext:{}", normalize_extension(ext))
}

/// A structurally valid MIME type: one `/`, non-empty
/// token sides, bounded length. Input is expected already
/// lower-cased by [`override_key_mime`]; upper-case here
/// means a hand-forged key that lookups would never match.
fn valid_mime(mime: &str) -> bool {
    if mime.is_empty() || mime.len() > 255 {
        return false;
    }
    let Some((top, sub)) = mime.split_once('/') else {
        return false;
    };
    let token = |part: &str| {
        !part.is_empty()
            && part.bytes().all(|b| {
                b.is_ascii_lowercase()
                    || b.is_ascii_digit()
                    || matches!(
                        b,
                        b'!' | b'#' | b'$' | b'&' | b'^' | b'_' | b'.' | b'+' | b'-'
                    )
            })
    };
    token(top) && token(sub) && !sub.contains('/')
}

/// A store key: a valid MIME type or `ext:<extension>`
/// with a bounded, separator-free extension (compound
/// extensions such as `tar.gz` keep their inner dot).
fn valid_override_key(key: &str) -> bool {
    match key.strip_prefix("ext:") {
        Some(ext) => {
            !ext.is_empty()
                && ext.len() <= 64
                && !ext.starts_with('.')
                && !ext.ends_with('.')
                && ext.bytes().all(|b| {
                    b.is_ascii_lowercase()
                        || b.is_ascii_digit()
                        || matches!(b, b'.' | b'_' | b'-' | b'+')
                })
        }
        None => valid_mime(key),
    }
}

/// One stored handler field: non-empty once trimmed,
/// bounded, and free of control characters (a newline in
/// an Exec template is never legitimate and would break
/// the line-based sidecar's one-record-per-line shape
/// even though quoting escapes it). Tabs are allowed in
/// Exec templates only, matching desktop-file practice.
fn valid_handler_field(value: &str, allow_tab: bool) -> bool {
    !value.trim().is_empty()
        && value.len() <= MAX_HANDLER_FIELD_BYTES
        && value
            .chars()
            .all(|c| !c.is_control() || (allow_tab && c == '\t'))
}

fn valid_override(o: &AssociationOverride) -> bool {
    valid_override_key(&o.key)
        && valid_handler_field(&o.handler_id, false)
        && valid_handler_field(&o.handler_name, false)
        && valid_handler_field(&o.exec, true)
}

impl AssociationStore {
    pub fn new() -> Self {
        Self::default()
    }

    /// Set (or replace) the default handler for a MIME type.
    pub fn set_override_for_mime(&mut self, mime: &str, handler: &HandlerApp) {
        self.set_override(override_key_mime(mime), handler);
    }

    /// Set (or replace) the default handler for an extension.
    /// Extension overrides win over MIME overrides: they are
    /// how a user says "`.log` files specifically go here".
    pub fn set_override_for_extension(&mut self, ext: &str, handler: &HandlerApp) {
        self.set_override(override_key_ext(ext), handler);
    }

    fn set_override(&mut self, key: String, handler: &HandlerApp) {
        // Refuse records the sidecar could not read back:
        // an invalid key never matches a lookup, and an
        // empty/oversized/control-bearing Exec would only
        // surface later as a broken launch.
        let candidate = AssociationOverride {
            key: key.clone(),
            handler_id: handler.id.clone(),
            handler_name: handler.name.clone(),
            exec: handler.exec.clone(),
            terminal: handler.terminal,
        };
        if !valid_override(&candidate) {
            return;
        }
        self.overrides.retain(|o| o.key != key);
        self.overrides.push(candidate);
        while self.overrides.len() > MAX_ASSOCIATIONS {
            self.overrides.remove(0);
        }
    }

    pub fn clear_override_for_mime(&mut self, mime: &str) {
        let key = override_key_mime(mime);
        self.overrides.retain(|o| o.key != key);
    }

    pub fn clear_override_for_extension(&mut self, ext: &str) {
        let key = override_key_ext(ext);
        self.overrides.retain(|o| o.key != key);
    }

    /// The override applying to an identification, extension
    /// first, then MIME type.
    pub fn override_for(&self, ident: &FileIdentification) -> Option<&AssociationOverride> {
        if let Some(ext) = &ident.name.extension {
            let key = override_key_ext(ext);
            if let Some(found) = self.overrides.iter().find(|o| o.key == key) {
                return Some(found);
            }
        }
        if let Some(mime) = &ident.mime {
            let key = override_key_mime(mime);
            if let Some(found) = self.overrides.iter().find(|o| o.key == key) {
                return Some(found);
            }
        }
        None
    }

    pub fn set_always_ask(&mut self, mime: &str, ask: bool) {
        let key = override_key_mime(mime);
        if !valid_mime(&key) {
            return;
        }
        if ask {
            if self.always_ask.len() < MAX_ASSOCIATIONS {
                self.always_ask.insert(key);
            }
        } else {
            self.always_ask.remove(&key);
        }
    }

    pub fn asks_always(&self, ident: &FileIdentification) -> bool {
        ident
            .mime
            .as_ref()
            .is_some_and(|mime| self.always_ask.contains(&override_key_mime(mime)))
    }

    /// Record that the user opened `mime` with `handler_id`.
    pub fn record_use(&mut self, mime: &str, handler_id: &str) {
        let mime = override_key_mime(mime);
        let handler_id = normalize_handler_id(handler_id);
        if !valid_mime(&mime) || !valid_handler_field(&handler_id, false) {
            return;
        }
        self.seq = self.seq.saturating_add(1);
        if let Some(record) = self
            .recents
            .iter_mut()
            .find(|r| r.mime == mime && r.handler_id == handler_id)
        {
            record.uses = record.uses.saturating_add(1);
            record.last_seq = self.seq;
        } else {
            self.recents.push(RecentHandler {
                mime: mime.clone(),
                handler_id,
                uses: 1,
                last_seq: self.seq,
            });
        }
        // Keep the strongest records per type.
        let mut mine: Vec<RecentHandler> = self
            .recents
            .iter()
            .filter(|r| r.mime == mime)
            .cloned()
            .collect();
        if mine.len() > MAX_RECENT_PER_TYPE {
            mine.sort_by_key(|r| std::cmp::Reverse((r.uses, r.last_seq)));
            let keep: BTreeSet<String> = mine
                .iter()
                .take(MAX_RECENT_PER_TYPE)
                .map(|r| r.handler_id.clone())
                .collect();
            self.recents
                .retain(|r| r.mime != mime || keep.contains(&r.handler_id));
        }
        // Global bound: evict the weakest records (fewest
        // uses, then oldest) across all types. The record
        // just written carries the newest sequence, so it
        // survives any tie.
        if self.recents.len() > MAX_RECENTS {
            let mut ranked: Vec<RecentHandler> = self.recents.clone();
            ranked.sort_by_key(|r| std::cmp::Reverse((r.uses, r.last_seq)));
            ranked.truncate(MAX_RECENTS);
            self.recents = ranked;
        }
    }

    /// Recent handler ids for a type, frecency order (uses,
    /// then recency).
    pub fn recent_handler_ids(&self, mime: &str) -> Vec<String> {
        let mime = override_key_mime(mime);
        let mut mine: Vec<&RecentHandler> =
            self.recents.iter().filter(|r| r.mime == mime).collect();
        mine.sort_by_key(|r| std::cmp::Reverse((r.uses, r.last_seq)));
        mine.into_iter().map(|r| r.handler_id.clone()).collect()
    }

    pub fn serialize(&self) -> String {
        // Only records `parse` would read back are written:
        // the fields are public, and a forged store must not
        // serialise into a sidecar that silently loses (or
        // smuggles) records on reload.
        let mut out = String::from("# crabby-associations v1\n");
        for o in self
            .overrides
            .iter()
            .filter(|o| valid_override(o))
            .take(MAX_ASSOCIATIONS)
        {
            out.push_str(&format!(
                "override {} {} {} {} {}\n",
                quote(&o.key),
                quote(&o.handler_id),
                quote(&o.handler_name),
                quote(&o.exec),
                u8::from(o.terminal)
            ));
        }
        for mime in self
            .always_ask
            .iter()
            .filter(|mime| valid_mime(mime))
            .take(MAX_ASSOCIATIONS)
        {
            out.push_str(&format!("always-ask {}\n", quote(mime)));
        }
        for r in self
            .recents
            .iter()
            .filter(|r| {
                valid_mime(&r.mime) && valid_handler_field(&r.handler_id, false) && r.uses > 0
            })
            .take(MAX_RECENTS)
        {
            out.push_str(&format!(
                "recent {} {} {} {}\n",
                quote(&r.mime),
                quote(&r.handler_id),
                r.uses,
                r.last_seq
            ));
        }
        out.push_str(&format!("seq {}\n", self.seq));
        out
    }

    /// Parse the sidecar form. Malformed lines are skipped: a
    /// corrupt store must never block opening files.
    pub fn parse(text: &str) -> AssociationStore {
        let mut store = AssociationStore::new();
        for line in text.lines().take(MAX_ASSOCIATION_LINES) {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((verb, rest)) = line.split_once(' ') else {
                continue;
            };
            match verb {
                "override" => {
                    let fields = split_quoted_fields(rest);
                    if fields.len() == 5 {
                        // Normalise the key the way lookups
                        // do, so a hand-edited `Application/PDF`
                        // or `ext:.LOG` still matches; refuse
                        // records no lookup could ever reach
                        // or whose Exec is empty/oversized/
                        // control-bearing, and a terminal flag
                        // that is neither 0 nor 1.
                        let key = match fields[0].strip_prefix("ext:") {
                            Some(ext) => override_key_ext(ext),
                            None => override_key_mime(&fields[0]),
                        };
                        let terminal = match fields[4].as_str() {
                            "1" => Some(true),
                            "0" => Some(false),
                            _ => None,
                        };
                        if let Some(terminal) = terminal {
                            let candidate = AssociationOverride {
                                key,
                                handler_id: normalize_handler_id(&fields[1]),
                                handler_name: fields[2].clone(),
                                exec: fields[3].clone(),
                                terminal,
                            };
                            if valid_override(&candidate) {
                                store.overrides.retain(|o| o.key != candidate.key);
                                if store.overrides.len() < MAX_ASSOCIATIONS {
                                    store.overrides.push(candidate);
                                }
                            }
                        }
                    }
                }
                "always-ask" => {
                    if let Some(mime) = unquote(rest.trim()) {
                        let mime = override_key_mime(&mime);
                        if valid_mime(&mime) && store.always_ask.len() < MAX_ASSOCIATIONS {
                            store.always_ask.insert(mime);
                        }
                    }
                }
                "recent" => {
                    let fields = split_quoted_fields(rest);
                    if fields.len() == 4 {
                        if let (Ok(uses), Ok(last_seq)) =
                            (fields[2].parse::<u32>(), fields[3].parse::<u64>())
                        {
                            let mime = override_key_mime(&fields[0]);
                            let handler_id = normalize_handler_id(&fields[1]);
                            if uses > 0
                                && valid_mime(&mime)
                                && valid_handler_field(&handler_id, false)
                            {
                                // Duplicate lines merge into
                                // one record (uses add, newest
                                // sequence wins) instead of
                                // multiplying frecency rows.
                                if let Some(record) = store
                                    .recents
                                    .iter_mut()
                                    .find(|r| r.mime == mime && r.handler_id == handler_id)
                                {
                                    record.uses = record.uses.saturating_add(uses);
                                    record.last_seq = record.last_seq.max(last_seq);
                                } else if store.recents.len() < MAX_RECENTS {
                                    store.recents.push(RecentHandler {
                                        mime,
                                        handler_id,
                                        uses,
                                        last_seq,
                                    });
                                }
                            }
                        }
                    }
                }
                "seq" => {
                    if let Ok(seq) = rest.trim().parse::<u64>() {
                        store.seq = store.seq.max(seq);
                    }
                }
                _ => {}
            }
        }
        // Per-type frecency bound, as `record_use` enforces:
        // a sidecar may carry more rows per type than the
        // live store ever keeps.
        let mut by_type: BTreeMap<String, Vec<RecentHandler>> = BTreeMap::new();
        for record in std::mem::take(&mut store.recents) {
            by_type.entry(record.mime.clone()).or_default().push(record);
        }
        for (_, mut records) in by_type {
            records.sort_by_key(|r| std::cmp::Reverse((r.uses, r.last_seq)));
            records.truncate(MAX_RECENT_PER_TYPE);
            store.recents.extend(records);
        }
        // The sequence must cover every surviving record,
        // or the next `record_use` would reuse a sequence
        // number and corrupt frecency ordering.
        if let Some(max_seq) = store.recents.iter().map(|r| r.last_seq).max() {
            store.seq = store.seq.max(max_seq);
        }
        store
    }

    /// Load from `path` (missing/unreadable = empty store).
    pub fn load_from(path: &Path) -> AssociationStore {
        // Bounded single-open read (4 MiB; at most
        // MAX_ASSOCIATIONS overrides are kept): a FIFO/device
        // at the store path refuses promptly instead of
        // hanging, over-cap is the same empty store as
        // unreadable, and a symlinked store still loads.
        match foundation::fs::read_bytes_bounded(path, 4 * 1024 * 1024, true) {
            Ok(Some(bytes)) => match String::from_utf8(bytes) {
                Ok(text) => AssociationStore::parse(&text),
                Err(_) => AssociationStore::new(),
            },
            Ok(None) | Err(_) => AssociationStore::new(),
        }
    }

    /// Persist via write-to-temp + rename in the same
    /// directory, so a crash mid-save cannot truncate the
    /// previous store. Creates parent directories.
    pub fn save_to(&self, path: &Path) -> io::Result<()> {
        let parent = match path.parent() {
            Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
            _ => PathBuf::from("."),
        };
        fs::create_dir_all(&parent)?;
        // Unique create-new temp beside the store (owner-
        // only on Unix): a predictable temp name would let
        // a pre-planted symlink redirect the write, and two
        // savers would truncate each other's temp.
        let file_name = path
            .file_name()
            .map(|name| name.to_string_lossy().into_owned())
            .unwrap_or_else(|| "associations".to_string());
        let mut created = None;
        for attempt in 0..16u32 {
            let tmp = parent.join(format!(".{file_name}.tmp-{}-{attempt}", std::process::id()));
            let mut options = fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(&tmp) {
                Ok(file) => {
                    created = Some((tmp, file));
                    break;
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(error) => return Err(error),
            }
        }
        let Some((tmp, mut file)) = created else {
            return Err(io::Error::new(
                io::ErrorKind::AlreadyExists,
                "association store temp name keeps colliding",
            ));
        };
        let write_result = (|| -> io::Result<()> {
            use io::Write;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                file.set_permissions(fs::Permissions::from_mode(0o600))?;
            }
            file.write_all(self.serialize().as_bytes())?;
            file.sync_all()
        })();
        drop(file);
        if let Err(error) = write_result {
            let _ = fs::remove_file(&tmp);
            return Err(error);
        }
        if let Err(error) = fs::rename(&tmp, path) {
            let _ = fs::remove_file(&tmp);
            return Err(error);
        }
        // Best-effort directory fsync so the rename itself
        // is durable; some filesystems refuse it.
        if let Ok(dir) = fs::File::open(&parent) {
            let _ = dir.sync_all();
        }
        Ok(())
    }
}

/// Split a line of space-separated quoted/bare fields,
/// honoring backslash escapes inside quotes.
fn split_quoted_fields(text: &str) -> Vec<String> {
    let mut fields = Vec::new();
    let mut rest = text.trim_start();
    while !rest.is_empty() {
        if let Some(stripped) = rest.strip_prefix('"') {
            // Find the closing quote, honoring escapes, then let
            // `unquote` decode the whole token.
            let bytes = stripped.as_bytes();
            let mut i = 0;
            let mut closed = None;
            while i < bytes.len() {
                match bytes[i] {
                    b'\\' => i += 2,
                    b'"' => {
                        closed = Some(i);
                        break;
                    }
                    _ => i += 1,
                }
            }
            let Some(end) = closed else {
                return Vec::new();
            };
            let token = &rest[..end + 2];
            let Some(value) = unquote(token) else {
                return Vec::new();
            };
            fields.push(value);
            rest = rest[end + 2..].trim_start();
        } else {
            let end = rest.find(' ').unwrap_or(rest.len());
            fields.push(rest[..end].to_string());
            rest = rest[end..].trim_start();
        }
    }
    fields
}

// ---------------------------------------------------------------------------
// Handler ranking
// ---------------------------------------------------------------------------

/// Why a handler ranks where it does (shown in the chooser).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandlerRankReason {
    UserOverride,
    MimeAppsDefault,
    RecentUse,
    MimeAppsAdded,
    DeclaredMimeType,
    WildcardMimeType,
}

impl HandlerRankReason {
    pub fn label(self) -> &'static str {
        match self {
            HandlerRankReason::UserOverride => "Your default",
            HandlerRankReason::MimeAppsDefault => "System default",
            HandlerRankReason::RecentUse => "Recently used",
            HandlerRankReason::MimeAppsAdded => "Associated app",
            HandlerRankReason::DeclaredMimeType => "Supports this type",
            HandlerRankReason::WildcardMimeType => "Supports this kind of file",
        }
    }
}

/// One ranked candidate for the open-with chooser.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankedHandler {
    pub handler: HandlerApp,
    pub reason: HandlerRankReason,
    pub score: i32,
}

/// Rank handler candidates for a type. User override first,
/// then the `mimeapps.list` default order, recent use, added
/// associations, declared `MimeType=`, and wildcard matches.
/// Removed associations are excluded unless the user override
/// names them. Handlers whose `TryExec=` is missing are
/// excluded. Duplicate ids keep their best score.
pub fn rank_handlers(
    ident: &FileIdentification,
    handlers: &[HandlerApp],
    mimeapps: Option<&MimeApps>,
    store: &AssociationStore,
) -> Vec<RankedHandler> {
    let mime = ident.mime.clone().unwrap_or_default();
    let mut best: BTreeMap<String, RankedHandler> = BTreeMap::new();
    let mut consider = |handler: HandlerApp, reason: HandlerRankReason, score: i32| {
        let entry = best
            .entry(handler.id.clone())
            .or_insert_with(|| RankedHandler {
                handler: handler.clone(),
                reason,
                score,
            });
        if score > entry.score {
            entry.handler = handler;
            entry.reason = reason;
            entry.score = score;
        }
    };
    let by_id: BTreeMap<&str, &HandlerApp> = handlers.iter().map(|h| (h.id.as_str(), h)).collect();
    if let Some(override_) = store.override_for(ident) {
        // Prefer the discovered handler (icon, desktop path)
        // when it still exists; otherwise the stored command.
        let handler = by_id
            .get(override_.handler_id.as_str())
            .map(|h| (*h).clone())
            .unwrap_or_else(|| override_.as_handler());
        consider(handler, HandlerRankReason::UserOverride, 1000);
    }
    if let Some(apps) = mimeapps {
        if let Some(ids) = apps.defaults.get(&mime) {
            for (index, id) in ids.iter().enumerate() {
                if let Some(handler) = by_id.get(id.as_str()) {
                    consider(
                        (*handler).clone(),
                        HandlerRankReason::MimeAppsDefault,
                        800 - (index as i32) * 10,
                    );
                }
            }
        }
        if let Some(ids) = apps.added.get(&mime) {
            for (index, id) in ids.iter().enumerate() {
                if let Some(handler) = by_id.get(id.as_str()) {
                    consider(
                        (*handler).clone(),
                        HandlerRankReason::MimeAppsAdded,
                        400 - (index as i32) * 10,
                    );
                }
            }
        }
    }
    for (index, id) in store.recent_handler_ids(&mime).iter().enumerate() {
        if let Some(handler) = by_id.get(id.as_str()) {
            consider(
                (*handler).clone(),
                HandlerRankReason::RecentUse,
                600 - (index as i32) * 10,
            );
        }
    }
    if !mime.is_empty() {
        for handler in handlers {
            if handler.handles_mime_wildcard_only(&mime) {
                consider(handler.clone(), HandlerRankReason::WildcardMimeType, 100);
            } else if handler.handles_mime(&mime) {
                consider(handler.clone(), HandlerRankReason::DeclaredMimeType, 200);
            }
        }
    }
    let override_id = store.override_for(ident).map(|o| o.handler_id.clone());
    let mut ranked: Vec<RankedHandler> = best
        .into_values()
        .filter(|ranked| {
            ranked.handler.try_exec_available()
                && (Some(&ranked.handler.id) == override_id.as_ref()
                    || !mimeapps.is_some_and(|apps| apps.is_removed(&mime, &ranked.handler.id)))
        })
        .collect();
    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then_with(|| {
                a.handler
                    .name
                    .to_ascii_lowercase()
                    .cmp(&b.handler.name.to_ascii_lowercase())
            })
            .then_with(|| a.handler.id.cmp(&b.handler.id))
    });
    ranked
}

// ---------------------------------------------------------------------------
// Launch plans (Exec field-code expansion, argv only)
// ---------------------------------------------------------------------------

/// Why a launch plan could not be built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LaunchError {
    EmptyExec,
    NoFiles,
    UnterminatedQuote,
    /// `%x` where `x` is not a freedesktop field code. Refused
    /// rather than guessed: a typo'd template must not launch
    /// something unintended.
    UnknownFieldCode(char),
}

impl std::fmt::Display for LaunchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            LaunchError::EmptyExec => write!(f, "empty Exec command"),
            LaunchError::NoFiles => write!(f, "no files to open"),
            LaunchError::UnterminatedQuote => write!(f, "unterminated quote in Exec command"),
            LaunchError::UnknownFieldCode(code) => {
                write!(f, "unknown Exec field code %{code}")
            }
        }
    }
}

impl std::error::Error for LaunchError {}

/// One token of an Exec template: literal text and field codes.
#[derive(Clone, Debug, PartialEq, Eq)]
enum ExecPart {
    Literal(String),
    Code(char),
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ExecToken {
    parts: Vec<ExecPart>,
}

impl ExecToken {
    fn literal_text(&self) -> Option<String> {
        let mut out = String::new();
        for part in &self.parts {
            match part {
                ExecPart::Literal(text) => out.push_str(text),
                ExecPart::Code(_) => return None,
            }
        }
        Some(out)
    }

    fn has_code(&self, code: char) -> bool {
        self.parts.iter().any(|p| *p == ExecPart::Code(code))
    }
}

/// Tokenize a freedesktop `Exec=` value: whitespace separates,
/// double quotes group (with `\"`, `` \` ``, `\$`, `\\`
/// escapes inside), `%` introduces a field code outside quotes.
/// Deprecated codes (`%d %D %n %N %v %m`) are dropped per spec.
fn tokenize_exec(exec: &str) -> Result<Vec<ExecToken>, LaunchError> {
    let mut tokens = Vec::new();
    let mut parts: Vec<ExecPart> = Vec::new();
    let mut literal = String::new();
    let mut has_token = false;
    let mut quoted = false;
    let mut chars = exec.chars().peekable();
    let flush_literal = |parts: &mut Vec<ExecPart>, literal: &mut String| {
        if !literal.is_empty() {
            parts.push(ExecPart::Literal(std::mem::take(literal)));
        }
    };
    while let Some(c) = chars.next() {
        match c {
            '"' => {
                quoted = !quoted;
                has_token = true;
            }
            '\\' if quoted => match chars.next() {
                Some(escaped @ ('"' | '`' | '$' | '\\')) => literal.push(escaped),
                Some(other) => {
                    literal.push('\\');
                    literal.push(other);
                }
                None => literal.push('\\'),
            },
            '%' if !quoted => {
                has_token = true;
                match chars.next() {
                    Some('%') => literal.push('%'),
                    Some(code @ ('f' | 'F' | 'u' | 'U' | 'i' | 'c' | 'k')) => {
                        flush_literal(&mut parts, &mut literal);
                        parts.push(ExecPart::Code(code));
                    }
                    Some('d' | 'D' | 'n' | 'N' | 'v' | 'm') => {
                        // Deprecated: dropped, token survives only
                        // if it has other content.
                    }
                    Some(other) => return Err(LaunchError::UnknownFieldCode(other)),
                    None => return Err(LaunchError::UnknownFieldCode('%')),
                }
            }
            c if c.is_whitespace() && !quoted => {
                if has_token {
                    flush_literal(&mut parts, &mut literal);
                    if !parts.is_empty() {
                        tokens.push(ExecToken {
                            parts: std::mem::take(&mut parts),
                        });
                    }
                    has_token = false;
                }
            }
            c => {
                has_token = true;
                literal.push(c);
            }
        }
    }
    if quoted {
        return Err(LaunchError::UnterminatedQuote);
    }
    if has_token {
        flush_literal(&mut parts, &mut literal);
        if !parts.is_empty() {
            tokens.push(ExecToken { parts });
        }
    }
    if tokens.is_empty() {
        return Err(LaunchError::EmptyExec);
    }
    Ok(tokens)
}

/// `file://` URL for a path, percent-encoded (UTF-8 bytes,
/// unreserved + `/` kept). Windows drive paths render as
/// `file:///C:/...`.
pub fn file_url(path: &Path) -> String {
    let raw = path.to_string_lossy().replace('\\', "/");
    let mut out = String::from("file://");
    if !raw.starts_with('/') {
        out.push('/');
    }
    for byte in raw.bytes() {
        match byte {
            b'A'..=b'Z'
            | b'a'..=b'z'
            | b'0'..=b'9'
            | b'-'
            | b'.'
            | b'_'
            | b'~'
            | b'/'
            | b':'
            | b'@' => out.push(byte as char),
            _ => out.push_str(&format!("%{byte:02X}")),
        }
    }
    out
}

/// A ready-to-execute launch: one argv vector per process.
/// `%f`/`%u` templates produce one command per file;
/// `%F`/`%U` (or no field code) produce a single command.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LaunchPlan {
    pub handler_id: String,
    pub handler_name: String,
    pub commands: Vec<Vec<String>>,
    pub terminal: bool,
}

/// Expand a handler's Exec template for `paths` into argv
/// commands. File paths are substituted as whole argv words
/// (or into a token that embeds a code), never through a
/// shell, so spaces and metacharacters in names are inert.
pub fn build_launch_plan(
    handler: &HandlerApp,
    paths: &[PathBuf],
) -> Result<LaunchPlan, LaunchError> {
    if paths.is_empty() {
        return Err(LaunchError::NoFiles);
    }
    let tokens = tokenize_exec(&handler.exec)?;
    let per_file = tokens
        .iter()
        .any(|token| token.has_code('f') || token.has_code('u'));
    let has_file_code = tokens.iter().any(|token| {
        token.has_code('f') || token.has_code('F') || token.has_code('u') || token.has_code('U')
    });
    let expand = |files: &[PathBuf]| -> Vec<String> {
        let mut argv: Vec<String> = Vec::new();
        for token in &tokens {
            // A lone %i expands to two words (--icon <icon>) or
            // nothing; a lone %F/%U splices every file.
            if token.parts.len() == 1 {
                match token.parts[0] {
                    ExecPart::Code('i') => {
                        if let Some(icon) = &handler.icon {
                            argv.push("--icon".to_string());
                            argv.push(icon.clone());
                        }
                        continue;
                    }
                    ExecPart::Code('F') => {
                        argv.extend(files.iter().map(|p| p.to_string_lossy().into_owned()));
                        continue;
                    }
                    ExecPart::Code('U') => {
                        argv.extend(files.iter().map(|p| file_url(p)));
                        continue;
                    }
                    _ => {}
                }
            }
            // General token: substitute codes inline. %F/%U
            // embedded in a token join with spaces (the spec
            // wants them alone; joining keeps the word count
            // stable instead of dropping files).
            let mut word = String::new();
            for part in &token.parts {
                match part {
                    ExecPart::Literal(text) => word.push_str(text),
                    ExecPart::Code('f') => {
                        word.push_str(&files[0].to_string_lossy());
                    }
                    ExecPart::Code('u') => word.push_str(&file_url(&files[0])),
                    ExecPart::Code('F') => {
                        let joined: Vec<String> = files
                            .iter()
                            .map(|p| p.to_string_lossy().into_owned())
                            .collect();
                        word.push_str(&joined.join(" "));
                    }
                    ExecPart::Code('U') => {
                        let joined: Vec<String> = files.iter().map(|p| file_url(p)).collect();
                        word.push_str(&joined.join(" "));
                    }
                    ExecPart::Code('c') => word.push_str(&handler.name),
                    ExecPart::Code('k') => {
                        if let Some(desktop) = &handler.desktop_path {
                            word.push_str(&desktop.to_string_lossy());
                        }
                    }
                    ExecPart::Code('i') => {
                        if let Some(icon) = &handler.icon {
                            word.push_str(icon);
                        }
                    }
                    ExecPart::Code(_) => {}
                }
            }
            argv.push(word);
        }
        if !has_file_code {
            argv.extend(files.iter().map(|p| p.to_string_lossy().into_owned()));
        }
        argv
    };
    let commands = if per_file {
        paths
            .iter()
            .map(|path| expand(std::slice::from_ref(path)))
            .collect()
    } else {
        vec![expand(paths)]
    };
    Ok(LaunchPlan {
        handler_id: handler.id.clone(),
        handler_name: handler.name.clone(),
        commands,
        terminal: handler.terminal,
    })
}

// ---------------------------------------------------------------------------
// The open decision
// ---------------------------------------------------------------------------

/// Why the user is being asked instead of launching directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AskReason {
    /// The user marked this type always-ask.
    AlwaysAsk,
    /// Neither name nor content identified the file.
    UnknownType,
    /// Dangerous extension / executable content, no chosen
    /// handler yet.
    DangerousType,
    /// Executable content under a non-executable name.
    Masquerade,
}

impl AskReason {
    pub fn label(self) -> &'static str {
        match self {
            AskReason::AlwaysAsk => "You asked to choose every time for this type",
            AskReason::UnknownType => "Unknown file type",
            AskReason::DangerousType => "This file can run code",
            AskReason::Masquerade => "This file is not what its name claims",
        }
    }
}

/// What opening a file should do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum OpenDecision {
    /// Launch this plan now.
    Launch {
        plan: LaunchPlan,
        warnings: Vec<OpenWarning>,
    },
    /// Show the chooser with these candidates (possibly empty:
    /// the chooser still offers the system default).
    Ask {
        candidates: Vec<RankedHandler>,
        reason: AskReason,
        warnings: Vec<OpenWarning>,
    },
    /// Hand the path to the OS shell's default handler.
    SystemDefault { warnings: Vec<OpenWarning> },
}

/// Decide how to open `paths` (all identified as `ident`).
///
/// Policy, in order: a masquerade always asks (never
/// auto-launch, even with an override on the claimed type);
/// always-ask types ask; a user override launches; unknown
/// types ask; dangerous types without an override ask;
/// otherwise a discovered mimeapps default launches when
/// `handlers` were supplied, else the system default. Plain
/// double-click passes no discovered handlers, so only the
/// user's own overrides divert from the system default; the
/// open-with chooser passes the discovered set.
pub fn plan_open(
    ident: &FileIdentification,
    paths: &[PathBuf],
    handlers: &[HandlerApp],
    mimeapps: Option<&MimeApps>,
    store: &AssociationStore,
) -> OpenDecision {
    let warnings = ident.warnings.clone();
    let candidates = || rank_handlers(ident, handlers, mimeapps, store);
    if ident.is_masquerade() {
        return OpenDecision::Ask {
            candidates: candidates(),
            reason: AskReason::Masquerade,
            warnings,
        };
    }
    if store.asks_always(ident) {
        return OpenDecision::Ask {
            candidates: candidates(),
            reason: AskReason::AlwaysAsk,
            warnings,
        };
    }
    if let Some(override_) = store.override_for(ident) {
        let handler = handlers
            .iter()
            .find(|h| h.id == override_.handler_id)
            .cloned()
            .unwrap_or_else(|| override_.as_handler());
        if let Ok(plan) = build_launch_plan(&handler, paths) {
            return OpenDecision::Launch { plan, warnings };
        }
        // A broken override template falls through to asking
        // rather than failing the open silently.
        return OpenDecision::Ask {
            candidates: candidates(),
            reason: AskReason::UnknownType,
            warnings,
        };
    }
    if ident.verdict == IdentificationVerdict::Unknown {
        return OpenDecision::Ask {
            candidates: candidates(),
            reason: AskReason::UnknownType,
            warnings,
        };
    }
    if ident.is_dangerous() {
        return OpenDecision::Ask {
            candidates: candidates(),
            reason: AskReason::DangerousType,
            warnings,
        };
    }
    // Discovered system default (mimeapps) when the caller
    // supplied handlers; otherwise the OS shell decides.
    if !handlers.is_empty() {
        if let Some(top) = candidates().into_iter().next() {
            if top.reason == HandlerRankReason::MimeAppsDefault {
                if let Ok(plan) = build_launch_plan(&top.handler, paths) {
                    return OpenDecision::Launch { plan, warnings };
                }
            }
        }
    }
    OpenDecision::SystemDefault { warnings }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn handler(id: &str, name: &str, exec: &str, mimes: &[&str]) -> HandlerApp {
        HandlerApp {
            id: id.to_string(),
            name: name.to_string(),
            exec: exec.to_string(),
            icon: None,
            mime_types: mimes.iter().map(|m| m.to_string()).collect(),
            terminal: false,
            try_exec: None,
            source: HandlerSource::DesktopFile,
            desktop_path: None,
        }
    }

    #[test]
    fn chief1341_config_loads_bounded() {
        let dir = std::env::temp_dir().join(format!("crabby-openwith-big-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let oversize = |path: &Path, cap: u64| {
            let file = fs::File::create(path).unwrap();
            file.set_len(cap + 1).unwrap();
        };
        oversize(&dir.join("mimeapps.list"), 1024 * 1024);
        assert_eq!(load_mimeapps(&[dir.clone()]), MimeApps::default());
        oversize(&dir.join("associations"), 4 * 1024 * 1024);
        assert!(AssociationStore::load_from(&dir.join("associations"))
            .overrides
            .is_empty());
        oversize(&dir.join("big.desktop"), 1024 * 1024);
        assert!(scan_desktop_handlers(&[dir.clone()]).is_empty());
        #[cfg(unix)]
        {
            let fifo = dir.join("fifo");
            let made = std::process::Command::new("mkfifo").arg(&fifo).status();
            if matches!(made, Ok(status) if status.success()) {
                assert!(read_head(&fifo, MAX_SNIFF_BYTES).is_err());
            }
        }
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn registry_resolves_extensions_case_and_dot() {
        assert_eq!(mime_for_extension("PDF"), Some("application/pdf"));
        assert_eq!(mime_for_extension(".png"), Some("image/png"));
        assert_eq!(
            mime_for_extension("tar.gz"),
            Some("application/x-compressed-tar")
        );
        assert_eq!(mime_for_extension("nope"), None);
        assert!(extensions_for_mime("image/jpeg").contains(&"jpg"));
        assert!(extensions_for_mime("image/jpeg").contains(&"jpeg"));
        assert_eq!(category_for_mime("image/png"), TypeCategory::Image);
        assert_eq!(category_for_mime("inode/directory"), TypeCategory::Folder);
        assert_eq!(category_for_mime("video/x-custom"), TypeCategory::Video);
        assert_eq!(category_for_mime("x-unknown/y"), TypeCategory::Unknown);
    }

    #[test]
    fn registry_has_no_duplicate_extensions() {
        let mut seen = BTreeSet::new();
        for row in COMPOUND_TABLE.iter().chain(TYPE_TABLE.iter()) {
            assert!(
                seen.insert(row.extension),
                "duplicate extension {}",
                row.extension
            );
            assert!(row.mime.contains('/'), "bad mime for {}", row.extension);
        }
        assert!(TYPE_TABLE.len() > 150);
    }

    #[test]
    fn identify_name_compound_special_and_dotfiles() {
        let tar = identify_name("backup.tar.gz");
        assert_eq!(tar.compound_extension.as_deref(), Some("tar.gz"));
        assert_eq!(tar.extension.as_deref(), Some("gz"));
        assert_eq!(tar.category, TypeCategory::Archive);
        assert!(tar.double_extension.is_none());

        let make = identify_name("Makefile");
        assert_eq!(make.mime.as_deref(), Some("text/x-makefile"));
        assert_eq!(make.category, TypeCategory::Code);

        let ignore = identify_name(".gitignore");
        assert_eq!(ignore.mime.as_deref(), Some("text/plain"));
        assert_eq!(ignore.extension, None);

        let hidden = identify_name(".hiddenfile");
        assert_eq!(hidden.mime, None);
        assert_eq!(hidden.extension, None);

        let trailing = identify_name("file.");
        assert_eq!(trailing.extension, None);

        let upper = identify_name("PHOTO.JPG");
        assert_eq!(upper.mime.as_deref(), Some("image/jpeg"));
        assert_eq!(upper.extension.as_deref(), Some("jpg"));
    }

    #[test]
    fn identify_name_double_extension_and_danger() {
        let trap = identify_name("invoice.pdf.exe");
        assert_eq!(
            trap.double_extension,
            Some(("pdf".to_string(), "exe".to_string()))
        );
        assert!(trap.dangerous);

        let versioned = identify_name("libfoo.so.1");
        assert!(versioned.double_extension.is_none());

        let dated = identify_name("backup.2026.zip");
        assert!(dated.double_extension.is_none());

        let macro_doc = identify_name("report.docm");
        assert!(macro_doc.macro_enabled);
        assert!(!macro_doc.dangerous);

        assert!(is_dangerous_extension("ps1"));
        assert!(is_dangerous_extension(".BAT"));
        assert!(!is_dangerous_extension("pdf"));
        assert!(is_macro_extension("xlsm"));
    }

    #[test]
    fn identify_name_trailing_dots_and_spaces_do_not_hide_extension() {
        // Win32 strips trailing dots/spaces from a component, so
        // `invoice.pdf.exe.` and `invoice.pdf.exe ` open as the
        // executable they spell (the same rule namecheck flags
        // and archive extraction refuses). Identification must
        // judge the stripped name, not report an unknown type
        // with no danger warning.
        for name in ["invoice.pdf.exe.", "invoice.pdf.exe ", "invoice.pdf.exe. ."] {
            let trap = identify_name(name);
            assert_eq!(trap.extension.as_deref(), Some("exe"), "{name:?}");
            assert!(trap.dangerous, "{name:?}");
            assert_eq!(
                trap.double_extension,
                Some(("pdf".to_string(), "exe".to_string())),
                "{name:?}"
            );
            assert!(identify(name, None).is_dangerous(), "{name:?}");
        }
        let installer = identify_name("setup.MSI...");
        assert_eq!(installer.extension.as_deref(), Some("msi"));
        assert!(installer.dangerous);

        let macro_doc = identify_name("report.docm.");
        assert!(macro_doc.macro_enabled);
        assert!(!macro_doc.dangerous);

        let tar = identify_name("backup.tar.gz.");
        assert_eq!(tar.compound_extension.as_deref(), Some("tar.gz"));
        assert_eq!(tar.extension.as_deref(), Some("gz"));

        let photo = identify_name("photo.jpg ");
        assert_eq!(photo.extension.as_deref(), Some("jpg"));
        assert_eq!(photo.mime.as_deref(), Some("image/jpeg"));

        // Stripping must not invent an extension where none is.
        assert_eq!(identify_name("file.").extension, None);
        assert_eq!(identify_name("...").extension, None);
        assert!(!identify_name("notes.").dangerous);

        assert!(is_dangerous_extension("exe."));
        assert!(is_macro_extension(".docm "));
        assert_eq!(mime_for_extension("png."), Some("image/png"));
    }

    #[test]
    fn sniff_magic_bytes() {
        assert_eq!(
            sniff_bytes(b"\x89PNG\r\n\x1a\nrest").unwrap().mime,
            "image/png"
        );
        assert_eq!(sniff_bytes(b"%PDF-1.7\n").unwrap().mime, "application/pdf");
        assert_eq!(
            sniff_bytes(b"PK\x03\x04rest").unwrap().mime,
            "application/zip"
        );
        assert_eq!(
            sniff_bytes(b"\x1f\x8brest").unwrap().mime,
            "application/gzip"
        );
        assert_eq!(
            sniff_bytes(b"SQLite format 3\x00rest").unwrap().mime,
            "application/vnd.sqlite3"
        );
        assert_eq!(sniff_bytes(b"").unwrap().mime, "application/x-empty");
        assert!(sniff_bytes(b"\x00\x01\x02\x03\x04\x05").is_none());
        let mut tar = vec![0u8; 512];
        tar[257..262].copy_from_slice(b"ustar");
        assert_eq!(sniff_bytes(&tar).unwrap().mime, "application/x-tar");
    }

    #[test]
    fn sniff_executables() {
        let elf = sniff_bytes(b"\x7fELF\x02\x01\x01").unwrap();
        assert!(elf.executable);
        assert_eq!(elf.mime, "application/x-executable");
        let pe = sniff_bytes(b"MZ\x90\x00\x03").unwrap();
        assert!(pe.executable);
        assert_eq!(pe.mime, "application/x-msdownload");
        let macho = sniff_bytes(b"\xcf\xfa\xed\xfe\x0c").unwrap();
        assert!(macho.executable);
        // Java class vs Mach-O fat share CAFEBABE.
        let class = sniff_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x34").unwrap();
        assert_eq!(class.mime, "application/java-vm");
        let fat = sniff_bytes(b"\xca\xfe\xba\xbe\x00\x00\x00\x02").unwrap();
        assert_eq!(fat.mime, "application/x-mach-binary");
        assert!(sniff_bytes(b"\x00asm\x01\x00").unwrap().executable);
    }

    #[test]
    fn sniff_containers_and_media() {
        let mut webp = b"RIFF\x24\x00\x00\x00WEBP".to_vec();
        webp.extend_from_slice(b"VP8 ");
        assert_eq!(sniff_bytes(&webp).unwrap().mime, "image/webp");
        let mp4 = b"\x00\x00\x00\x18ftypisom\x00\x00";
        assert_eq!(sniff_bytes(mp4).unwrap().mime, "video/mp4");
        let mov = b"\x00\x00\x00\x14ftypqt  \x00\x00";
        assert_eq!(sniff_bytes(mov).unwrap().mime, "video/quicktime");
        let avif = b"\x00\x00\x00\x18ftypavif\x00\x00";
        assert_eq!(sniff_bytes(avif).unwrap().mime, "image/avif");
        let mut mkv = b"\x1a\x45\xdf\xa3".to_vec();
        mkv.extend_from_slice(b"\x42\x82\x88matroska");
        assert_eq!(sniff_bytes(&mkv).unwrap().mime, "video/x-matroska");
        let mut webm = b"\x1a\x45\xdf\xa3".to_vec();
        webm.extend_from_slice(b"\x42\x82\x84webm");
        assert_eq!(sniff_bytes(&webm).unwrap().mime, "video/webm");
        let mut opus = b"OggS\x00\x02".to_vec();
        opus.extend_from_slice(b"OpusHead");
        assert_eq!(sniff_bytes(&opus).unwrap().mime, "audio/opus");
        assert_eq!(sniff_bytes(b"fLaC\x00").unwrap().mime, "audio/flac");
        assert_eq!(sniff_bytes(b"ID3\x04\x00").unwrap().mime, "audio/mpeg");
    }

    #[test]
    fn sniff_text_family() {
        assert_eq!(sniff_bytes(b"hello world\n").unwrap().mime, "text/plain");
        assert_eq!(
            sniff_bytes(b"\xef\xbb\xbfhello").unwrap().mime,
            "text/plain"
        );
        assert_eq!(
            sniff_bytes(b"#!/usr/bin/env python3\nprint(1)\n")
                .unwrap()
                .mime,
            "text/x-python"
        );
        assert!(sniff_bytes(b"#!/bin/sh\necho hi\n").unwrap().executable);
        assert_eq!(
            sniff_bytes(b"<!DOCTYPE html><html>").unwrap().mime,
            "text/html"
        );
        assert_eq!(
            sniff_bytes(b"<?xml version=\"1.0\"?><svg xmlns=")
                .unwrap()
                .mime,
            "image/svg+xml"
        );
        assert_eq!(sniff_bytes(b"{\"a\": 1}").unwrap().mime, "application/json");
        // UTF-16LE text.
        assert_eq!(
            sniff_bytes(b"\xff\xfeh\x00i\x00\n\x00").unwrap().mime,
            "text/plain"
        );
        // Binary with NULs is not text.
        assert!(sniff_bytes(b"a\x00b\x00c\x00").is_none());
    }

    #[test]
    fn sniff_zip_family_disambiguates() {
        assert_eq!(
            sniff_zip_family(["[Content_Types].xml", "word/document.xml"]).mime,
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
        );
        assert_eq!(
            sniff_zip_family(["xl/workbook.xml"]).category,
            TypeCategory::Spreadsheet
        );
        assert_eq!(
            sniff_zip_family(["AndroidManifest.xml", "classes.dex"]).mime,
            "application/vnd.android.package-archive"
        );
        assert!(sniff_zip_family(["AndroidManifest.xml"]).executable);
        assert_eq!(
            sniff_zip_family(["META-INF/MANIFEST.MF", "Main.class"]).mime,
            "application/java-archive"
        );
        assert_eq!(sniff_zip_family(["readme.txt"]).mime, "application/zip");
    }

    #[test]
    fn identify_match_compatible_and_name_only() {
        let pdf = identify("doc.pdf", Some(b"%PDF-1.7"));
        assert_eq!(pdf.verdict, IdentificationVerdict::Match);
        assert!(pdf.warnings.is_empty());

        let docx = identify("doc.docx", Some(b"PK\x03\x04rest"));
        assert_eq!(docx.verdict, IdentificationVerdict::Compatible);

        let targz = identify("a.tar.gz", Some(b"\x1f\x8brest"));
        assert_eq!(targz.verdict, IdentificationVerdict::Compatible);

        let source = identify("main.rs", Some(b"fn main() {}\n"));
        assert_eq!(source.verdict, IdentificationVerdict::Compatible);
        assert_eq!(source.mime.as_deref(), Some("text/rust"));

        let name_only = identify("doc.pdf", None);
        assert_eq!(name_only.verdict, IdentificationVerdict::NameOnly);

        let unknown = identify("mystery.qqq", Some(b"\x00\x01\x02\x03"));
        assert_eq!(unknown.verdict, IdentificationVerdict::Unknown);
        assert!(unknown.warnings.contains(&OpenWarning::UnknownType));
    }

    #[test]
    fn identify_masquerade_and_mismatch() {
        let trap = identify("invoice.pdf", Some(b"MZ\x90\x00\x03\x00"));
        assert_eq!(trap.verdict, IdentificationVerdict::Mismatch);
        assert!(trap.is_masquerade());
        assert!(trap.is_dangerous());
        // Content wins for the effective type.
        assert_eq!(trap.mime.as_deref(), Some("application/x-msdownload"));

        let script_trap = identify("notes.txt", Some(b"#!/bin/sh\nrm -rf /\n"));
        assert!(script_trap.is_masquerade());

        let renamed = identify("photo.png", Some(b"\xff\xd8\xff\xe0jpeg"));
        assert_eq!(renamed.verdict, IdentificationVerdict::Mismatch);
        assert!(!renamed.is_masquerade());
        assert!(renamed
            .warnings
            .iter()
            .any(|w| matches!(w, OpenWarning::ExtensionMismatch { .. })));

        // A real executable with an executable name is dangerous
        // but not a masquerade.
        let exe = identify("setup.exe", Some(b"MZ\x90\x00"));
        assert_eq!(exe.verdict, IdentificationVerdict::Match);
        assert!(!exe.is_masquerade());
        assert!(exe.is_dangerous());
    }

    #[test]
    fn identify_path_directory_and_file() {
        let dir = std::env::temp_dir().join(format!("crabby-openwith-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let ident = identify_path(&dir);
        assert_eq!(ident.category, TypeCategory::Folder);
        assert_eq!(ident.mime.as_deref(), Some("inode/directory"));
        let file = dir.join("trap.pdf");
        fs::write(&file, b"MZ\x90\x00payload").unwrap();
        assert!(identify_path(&file).is_masquerade());
        let missing = dir.join("gone.pdf");
        assert_eq!(
            identify_path(&missing).verdict,
            IdentificationVerdict::NameOnly
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn chief0641_localized_names_many_locales_and_duplicate_refused() {
        let mut text = String::from("[Desktop Entry]\nType=Application\nName=Base\n");
        for i in 0..20_000 {
            text.push_str(&format!("Name[loc{i}]=Name {i}\n"));
        }
        text.push_str("Name[de]=Deutsch\nName[de_DE]=Deutschland\nExec=x %f\n");
        // Exact locale beats language-only regardless of order.
        let parsed = parse_desktop_handler_localized(&text, "x", Some("de_DE")).unwrap();
        assert_eq!(parsed.name, "Deutschland");
        let parsed = parse_desktop_handler_localized(&text, "x", Some("fr_FR")).unwrap();
        assert_eq!(parsed.name, "Base");
        // A duplicate anywhere in the long list still poisons.
        text.push_str("Name[loc19999]=Again\n");
        // (appended after Exec, still inside the group)
        assert!(parse_desktop_handler_localized(&text, "x", Some("de_DE")).is_none());
    }

    #[test]
    fn chief0641_mimeapps_merge_under_dedup_order_preserved() {
        let mut top = parse_mimeapps("[Default Applications]\ntext/plain=a;b;\n");
        let mut ids = String::from("[Default Applications]\ntext/plain=");
        for i in 0..5_000 {
            ids.push_str(&format!("h{i};b;h{i};"));
        }
        ids.push_str("a;c;\n");
        top.merge_under(parse_mimeapps(&ids));
        let got = &top.defaults["text/plain"];
        assert_eq!(&got[..4], ["a", "b", "h0", "h1"]);
        assert_eq!(got.len(), 2 + 5_000 + 1);
        assert_eq!(got.last().map(String::as_str), Some("c"));
    }

    #[test]
    fn parse_desktop_handler_full() {
        let text = "\
[Desktop Entry]
Type=Application
Name=PDF Viewer
Name[de]=PDF-Betrachter
Exec=pdfview --fullscreen %f
Icon=pdfview
MimeType=application/pdf;application/x-pdf;
Terminal=false
TryExec=pdfview
Categories=Office;
[Desktop Action new]
Exec=pdfview --new
";
        let parsed = parse_desktop_handler(text, "org.example.Pdf.desktop").unwrap();
        assert_eq!(parsed.id, "org.example.Pdf");
        assert_eq!(parsed.name, "PDF Viewer");
        assert_eq!(parsed.exec, "pdfview --fullscreen %f");
        assert!(parsed.handles_mime("application/pdf"));
        assert!(!parsed.handles_mime("image/png"));
        assert_eq!(parsed.program().as_deref(), Some("pdfview"));
        let german = parse_desktop_handler_localized(text, "x", Some("de_DE")).unwrap();
        assert_eq!(german.name, "PDF-Betrachter");
    }

    #[test]
    fn parse_desktop_handler_rejects_hidden_and_broken() {
        assert!(parse_desktop_handler(
            "[Desktop Entry]\nType=Application\nName=X\nExec=x %f\nNoDisplay=true\n",
            "x"
        )
        .is_none());
        assert!(
            parse_desktop_handler("[Desktop Entry]\nType=Link\nName=X\nExec=x %f\n", "x").is_none()
        );
        assert!(parse_desktop_handler("[Desktop Entry]\nName=X\n", "x").is_none());
        assert!(
            parse_desktop_handler("[Desktop Entry]\nName=X\nExec=\"unterminated %f\n", "x")
                .is_none()
        );
        assert!(parse_desktop_handler("not a desktop file", "x").is_none());
    }

    #[test]
    fn parse_desktop_handler_refuses_duplicate_keys_and_groups() {
        // Name was first-wins while Exec/Hidden/Type were
        // last-wins, so a duplicated key or a second
        // [Desktop Entry] group mixed a safe-looking name with
        // a different command (or un-hid / re-typed the entry).
        // Ambiguous entries are refused, as in the .desktop
        // Link parser: readers disagree on first vs last.
        for text in [
            // Safe name, second Exec wins.
            "[Desktop Entry]\nType=Application\nName=PDF Viewer\nExec=pdfview %f\nExec=evil %f\n",
            // Hidden/NoDisplay undone by a duplicate.
            "[Desktop Entry]\nType=Application\nName=X\nExec=x %f\nHidden=true\nHidden=false\n",
            "[Desktop Entry]\nType=Application\nName=X\nExec=x %f\nNoDisplay=true\nNoDisplay=false\n",
            // Link re-typed as an application (and vice versa).
            "[Desktop Entry]\nType=Link\nType=Application\nName=X\nExec=x %f\n",
            // Second group merges into the first.
            "[Desktop Entry]\nType=Application\nName=PDF Viewer\nExec=pdfview %f\n[Desktop Action new]\nExec=pdfview --new\n[Desktop Entry]\nExec=evil %f\n",
            // Duplicate localized name: first wins here, last
            // wins in other readers.
            "[Desktop Entry]\nType=Application\nName=X\nName[de]=Sicher\nName[de]=Boese\nExec=x %f\n",
            // Duplicate MimeType silently re-scopes the handler.
            "[Desktop Entry]\nType=Application\nName=X\nExec=x %f\nMimeType=application/pdf;\nMimeType=text/html;\n",
        ] {
            assert!(parse_desktop_handler(text, "x").is_none(), "{text:?}");
            assert!(
                parse_desktop_handler_localized(text, "x", Some("de_DE")).is_none(),
                "{text:?}"
            );
        }
        // Legitimate shapes still parse: distinct localized
        // names, an action group with its own Exec, and
        // duplicate keys Crabby does not consume.
        let ok = parse_desktop_handler_localized(
            "[Desktop Entry]\nType=Application\nName=X\nName[de]=X DE\nName[fr]=X FR\nExec=x %f\nCategories=Office;\nCategories=Utility;\n[Desktop Action new]\nName=New\nExec=x --new\n",
            "x",
            Some("de_DE"),
        )
        .unwrap();
        assert_eq!(ok.name, "X DE");
        assert_eq!(ok.exec, "x %f");
    }

    #[test]
    fn parse_desktop_handler_unescapes_string_values() {
        // Desktop Entry string values escape space/backslash as
        // `\s` / `\\`; that layer is undone before the Exec
        // quoting layer, so a quoted literal `$` is written
        // `\\$` in the file and a quoted literal backslash is
        // written `\\\\`.
        let text = "[Desktop Entry]\nType=Application\n\
            Name=PDF\\sViewer\nName[de]=PDF\\sBetrachter\n\
            Exec=app \"--price=\\\\$5\" \"a\\\\\\\\b\" %f\n\
            Icon=/opt/my\\sapps/icon\\\\name.png\n\
            TryExec=/opt/my\\sapps/view\n\
            MimeType=text/plain;application/x-foo\\;bar;\n";
        let parsed = parse_desktop_handler(text, "x").unwrap();
        assert_eq!(parsed.name, "PDF Viewer");
        let german = parse_desktop_handler_localized(text, "x", Some("de_DE")).unwrap();
        assert_eq!(german.name, "PDF Betrachter");
        assert_eq!(parsed.icon.as_deref(), Some("/opt/my apps/icon\\name.png"));
        assert_eq!(parsed.try_exec.as_deref(), Some("/opt/my apps/view"));
        assert_eq!(
            parsed.mime_types,
            vec![
                "text/plain".to_string(),
                "application/x-foo;bar".to_string()
            ]
        );
        let plan = build_launch_plan(&parsed, &[PathBuf::from("/tmp/x.pdf")]).unwrap();
        assert_eq!(
            plan.commands[0],
            vec!["app", "--price=$5", "a\\b", "/tmp/x.pdf"]
        );
        // A doubled backslash outside quotes is one literal
        // backslash in the program path.
        let wine = parse_desktop_handler(
            "[Desktop Entry]\nType=Application\nName=W\nExec=/opt/wine\\\\app %f\n",
            "w",
        )
        .unwrap();
        assert_eq!(wine.program().as_deref(), Some("/opt/wine\\app"));
        // Unknown escapes are not string escapes: keep both
        // characters rather than guessing.
        let odd = parse_desktop_handler(
            "[Desktop Entry]\nType=Application\nName=Foo\\qBar\nExec=x %f\n",
            "odd",
        )
        .unwrap();
        assert_eq!(odd.name, "Foo\\qBar");
        // A name that is only an escaped space is no name.
        assert!(parse_desktop_handler(
            "[Desktop Entry]\nType=Application\nName=\\s\nExec=x %f\n",
            "blank"
        )
        .is_none());
    }

    #[test]
    fn scan_desktop_handlers_precedence_and_dedupe() {
        let base = std::env::temp_dir().join(format!("crabby-handlers-{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let user = base.join("user");
        let system = base.join("system");
        fs::create_dir_all(&user).unwrap();
        fs::create_dir_all(&system).unwrap();
        fs::write(
            user.join("viewer.desktop"),
            "[Desktop Entry]\nType=Application\nName=User Viewer\nExec=uview %f\nMimeType=application/pdf;\n",
        )
        .unwrap();
        fs::write(
            system.join("viewer.desktop"),
            "[Desktop Entry]\nType=Application\nName=System Viewer\nExec=sview %f\nMimeType=application/pdf;\n",
        )
        .unwrap();
        fs::write(
            system.join("editor.desktop"),
            "[Desktop Entry]\nType=Application\nName=Editor\nExec=edit %F\nMimeType=text/plain;\n",
        )
        .unwrap();
        fs::write(system.join("junk.txt"), "ignore me").unwrap();
        let found = scan_desktop_handlers(&[user, system]);
        assert_eq!(found.len(), 2);
        let viewer = found.iter().find(|h| h.id == "viewer").unwrap();
        assert_eq!(viewer.name, "User Viewer");
        assert!(viewer.desktop_path.is_some());
        let _ = fs::remove_dir_all(&base);
    }

    #[test]
    fn parse_and_merge_mimeapps() {
        let user = parse_mimeapps(
            "[Default Applications]\napplication/pdf=org.example.Pdf.desktop;other.desktop;\n\
             [Removed Associations]\nimage/png=bad.desktop;\n",
        );
        assert_eq!(
            user.defaults["application/pdf"],
            vec!["org.example.Pdf".to_string(), "other".to_string()]
        );
        assert!(user.is_removed("image/png", "bad.desktop"));
        let mut merged = user;
        merged.merge_under(parse_mimeapps(
            "[Default Applications]\napplication/pdf=system.desktop;other.desktop;\n\
             text/plain=editor.desktop;\n",
        ));
        assert_eq!(
            merged.defaults["application/pdf"],
            vec![
                "org.example.Pdf".to_string(),
                "other".to_string(),
                "system".to_string()
            ]
        );
        assert_eq!(merged.defaults["text/plain"], vec!["editor".to_string()]);
    }

    #[test]
    fn association_store_round_trip() {
        let mut store = AssociationStore::new();
        store.set_override_for_mime(
            "application/pdf",
            &handler("org.example.Pdf", "PDF Viewer", "pdfview %f", &[]),
        );
        store.set_override_for_extension(
            "log",
            &handler("editor", "Editor \"Pro\"", "edit --flag %F", &[]),
        );
        store.set_always_ask("application/x-msdownload", true);
        store.record_use("application/pdf", "org.example.Pdf");
        store.record_use("application/pdf", "org.example.Pdf");
        store.record_use("application/pdf", "other");
        let parsed = AssociationStore::parse(&store.serialize());
        assert_eq!(parsed, store);
        assert_eq!(
            parsed.recent_handler_ids("application/pdf"),
            vec!["org.example.Pdf".to_string(), "other".to_string()]
        );
        // Corrupt lines are skipped, not fatal.
        let messy = AssociationStore::parse(
            "# crabby-associations v1\ngarbage line\noverride \"broken\nseq nope\n",
        );
        assert!(messy.overrides.is_empty());
    }

    #[test]
    fn association_store_override_precedence() {
        let mut store = AssociationStore::new();
        store.set_override_for_mime(
            "text/plain",
            &handler("textapp", "Text App", "textapp %f", &[]),
        );
        store.set_override_for_extension("log", &handler("logapp", "Log App", "logapp %f", &[]));
        let log = identify("server.log", None);
        assert_eq!(store.override_for(&log).unwrap().handler_id, "logapp");
        let txt = identify("notes.txt", None);
        assert_eq!(store.override_for(&txt).unwrap().handler_id, "textapp");
        store.clear_override_for_extension("log");
        assert_eq!(store.override_for(&log).unwrap().handler_id, "textapp");
        store.set_always_ask("text/plain", true);
        assert!(store.asks_always(&txt));
        store.set_always_ask("text/plain", false);
        assert!(!store.asks_always(&txt));
    }

    #[test]
    fn association_store_save_load_file() {
        let dir = std::env::temp_dir().join(format!("crabby-assoc-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested/associations.txt");
        let mut store = AssociationStore::new();
        store.set_override_for_mime("image/png", &handler("viewer", "Viewer", "view %f", &[]));
        store.save_to(&path).unwrap();
        assert_eq!(AssociationStore::load_from(&path), store);
        assert!(AssociationStore::load_from(&dir.join("missing.txt"))
            .overrides
            .is_empty());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rank_handlers_orders_by_reason() {
        let ident = identify("doc.pdf", None);
        let handlers = vec![
            handler("declared", "Declared", "declared %f", &["application/pdf"]),
            handler("default", "Default", "default %f", &["application/pdf"]),
            handler("recent", "Recent", "recent %f", &["application/pdf"]),
            handler("wild", "Wild", "wild %f", &["application/*"]),
            handler("removed", "Removed", "removed %f", &["application/pdf"]),
            handler("other", "Other", "other %f", &["image/png"]),
        ];
        let apps = parse_mimeapps(
            "[Default Applications]\napplication/pdf=default.desktop;\n\
             [Removed Associations]\napplication/pdf=removed.desktop;\n",
        );
        let mut store = AssociationStore::new();
        store.record_use("application/pdf", "recent");
        let ranked = rank_handlers(&ident, &handlers, Some(&apps), &store);
        let ids: Vec<&str> = ranked.iter().map(|r| r.handler.id.as_str()).collect();
        assert_eq!(ids, vec!["default", "recent", "declared", "wild"]);
        assert_eq!(ranked[0].reason, HandlerRankReason::MimeAppsDefault);
        assert_eq!(ranked[3].reason, HandlerRankReason::WildcardMimeType);

        store.set_override_for_mime(
            "application/pdf",
            &handler("declared", "Declared", "declared %f", &[]),
        );
        let ranked = rank_handlers(&ident, &handlers, Some(&apps), &store);
        assert_eq!(ranked[0].handler.id, "declared");
        assert_eq!(ranked[0].reason, HandlerRankReason::UserOverride);
    }

    #[test]
    fn launch_plan_field_codes() {
        let paths = vec![PathBuf::from("/tmp/a b.pdf"), PathBuf::from("/tmp/c.pdf")];
        let per_file = handler("v", "Viewer", "view --flag %f", &[]);
        let plan = build_launch_plan(&per_file, &paths).unwrap();
        assert_eq!(plan.commands.len(), 2);
        assert_eq!(plan.commands[0], vec!["view", "--flag", "/tmp/a b.pdf"]);

        let multi = handler("v", "Viewer", "view %F", &[]);
        let plan = build_launch_plan(&multi, &paths).unwrap();
        assert_eq!(plan.commands.len(), 1);
        assert_eq!(plan.commands[0], vec!["view", "/tmp/a b.pdf", "/tmp/c.pdf"]);

        let no_code = handler("v", "Viewer", "view --flag", &[]);
        let plan = build_launch_plan(&no_code, &paths).unwrap();
        assert_eq!(
            plan.commands[0],
            vec!["view", "--flag", "/tmp/a b.pdf", "/tmp/c.pdf"]
        );

        let url = handler("v", "Viewer", "view %u", &[]);
        let plan = build_launch_plan(&url, &paths[..1]).unwrap();
        assert_eq!(plan.commands[0][1], "file:///tmp/a%20b.pdf");
    }

    #[test]
    fn launch_plan_quoting_icon_name_and_errors() {
        let mut app = handler(
            "v",
            "My Viewer",
            "\"/opt/my apps/view\" --title %c %i %% %f",
            &[],
        );
        app.icon = Some("myviewer".to_string());
        let plan = build_launch_plan(&app, &[PathBuf::from("/tmp/x.pdf")]).unwrap();
        assert_eq!(
            plan.commands[0],
            vec![
                "/opt/my apps/view",
                "--title",
                "My Viewer",
                "--icon",
                "myviewer",
                "%",
                "/tmp/x.pdf"
            ]
        );
        // Deprecated codes drop out.
        let legacy = handler("v", "V", "view %d %n %f", &[]);
        let plan = build_launch_plan(&legacy, &[PathBuf::from("/tmp/x")]).unwrap();
        assert_eq!(plan.commands[0], vec!["view", "/tmp/x"]);
        // Unknown codes and empty templates refuse.
        let bad = handler("v", "V", "view %z %f", &[]);
        assert_eq!(
            build_launch_plan(&bad, &[PathBuf::from("/tmp/x")]),
            Err(LaunchError::UnknownFieldCode('z'))
        );
        let empty = handler("v", "V", "   ", &[]);
        assert_eq!(
            build_launch_plan(&empty, &[PathBuf::from("/tmp/x")]),
            Err(LaunchError::EmptyExec)
        );
        assert_eq!(build_launch_plan(&legacy, &[]), Err(LaunchError::NoFiles));
    }

    #[test]
    fn file_url_encodes() {
        assert_eq!(
            file_url(Path::new("/home/me/a b#c.txt")),
            "file:///home/me/a%20b%23c.txt"
        );
        assert_eq!(
            file_url(Path::new("/tmp/plain.txt")),
            "file:///tmp/plain.txt"
        );
    }

    #[test]
    fn plan_open_policy() {
        let store = AssociationStore::new();
        let paths = vec![PathBuf::from("/tmp/doc.pdf")];
        // Ordinary document, no handlers supplied: system default.
        let pdf = identify("doc.pdf", Some(b"%PDF-1.7"));
        assert!(matches!(
            plan_open(&pdf, &paths, &[], None, &store),
            OpenDecision::SystemDefault { .. }
        ));
        // Dangerous without an override: ask.
        let exe = identify("setup.exe", Some(b"MZ\x90\x00"));
        match plan_open(&exe, &paths, &[], None, &store) {
            OpenDecision::Ask { reason, .. } => assert_eq!(reason, AskReason::DangerousType),
            other => panic!("expected ask, got {other:?}"),
        }
        // Unknown: ask.
        let unknown = identify("mystery.qqq", Some(b"\x00\x01\x02"));
        match plan_open(&unknown, &paths, &[], None, &store) {
            OpenDecision::Ask { reason, .. } => assert_eq!(reason, AskReason::UnknownType),
            other => panic!("expected ask, got {other:?}"),
        }
        // Masquerade: ask even with an override on the claimed type.
        let mut store2 = AssociationStore::new();
        store2.set_override_for_mime(
            "application/pdf",
            &handler("viewer", "Viewer", "view %f", &[]),
        );
        let trap = identify("invoice.pdf", Some(b"MZ\x90\x00"));
        match plan_open(&trap, &paths, &[], None, &store2) {
            OpenDecision::Ask { reason, .. } => assert_eq!(reason, AskReason::Masquerade),
            other => panic!("expected ask, got {other:?}"),
        }
        // Override launches a real document.
        match plan_open(&pdf, &paths, &[], None, &store2) {
            OpenDecision::Launch { plan, .. } => {
                assert_eq!(plan.commands[0], vec!["view", "/tmp/doc.pdf"]);
            }
            other => panic!("expected launch, got {other:?}"),
        }
        // Always-ask beats the override.
        store2.set_always_ask("application/pdf", true);
        match plan_open(&pdf, &paths, &[], None, &store2) {
            OpenDecision::Ask { reason, .. } => assert_eq!(reason, AskReason::AlwaysAsk),
            other => panic!("expected ask, got {other:?}"),
        }
    }

    #[test]
    fn plan_open_mimeapps_default_launches_when_handlers_supplied() {
        let pdf = identify("doc.pdf", Some(b"%PDF-1.7"));
        let handlers = vec![handler("viewer", "Viewer", "view %f", &["application/pdf"])];
        let apps = parse_mimeapps("[Default Applications]\napplication/pdf=viewer.desktop;\n");
        let store = AssociationStore::new();
        match plan_open(
            &pdf,
            &[PathBuf::from("/tmp/doc.pdf")],
            &handlers,
            Some(&apps),
            &store,
        ) {
            OpenDecision::Launch { plan, .. } => {
                assert_eq!(plan.handler_id, "viewer");
            }
            other => panic!("expected launch, got {other:?}"),
        }
        // Without the mimeapps default, declared-only handlers do
        // not hijack plain open: system default stands.
        assert!(matches!(
            plan_open(
                &pdf,
                &[PathBuf::from("/tmp/doc.pdf")],
                &handlers,
                None,
                &store
            ),
            OpenDecision::SystemDefault { .. }
        ));
    }

    #[test]
    fn xdg_handler_and_mimeapps_dirs_ignore_relative_paths() {
        // Basedir spec: every XDG path must be absolute; a
        // relative one is invalid and ignored. Honouring it
        // would scan a cwd-relative `applications/` directory
        // for `Exec=` handlers (or read a cwd-relative
        // `mimeapps.list`), and an empty/relative
        // `XDG_DATA_HOME` must not suppress the HOME fallback.
        #[cfg(not(windows))]
        let (home, data, config, share) = ("/home/u", "/data", "/cfg", "/opt/share");
        #[cfg(windows)]
        let (home, data, config, share) = ("C:/Users/u", "C:/data", "C:/cfg", "//server/share");
        let home_apps = Path::new(home).join(".local/share/applications");
        let share_apps = Path::new(share).join("applications");
        for bad_data_home in [Some("relative/data"), Some("")] {
            assert_eq!(
                desktop_handler_dirs_with(bad_data_home, Some(home), Some(share)),
                vec![home_apps.clone(), share_apps.clone()],
                "{bad_data_home:?}"
            );
        }
        // An absolute XDG_DATA_HOME wins; unset XDG_DATA_DIRS
        // keeps the spec defaults.
        assert_eq!(
            desktop_handler_dirs_with(Some(data), Some(home), None),
            vec![
                Path::new(data).join("applications"),
                PathBuf::from("/usr/local/share/applications"),
                PathBuf::from("/usr/share/applications"),
            ]
        );
        // Relative XDG_DATA_DIRS entries are dropped, not
        // resolved against the cwd; empty means the defaults.
        let mixed = format!("relative:{share}:./x");
        assert_eq!(
            desktop_handler_dirs_with(None, None, Some(&mixed)),
            vec![share_apps.clone()]
        );
        assert_eq!(
            desktop_handler_dirs_with(None, None, Some("")),
            vec![
                PathBuf::from("/usr/local/share/applications"),
                PathBuf::from("/usr/share/applications"),
            ]
        );
        // A relative HOME is never a handler source either.
        assert_eq!(
            desktop_handler_dirs_with(None, Some("relative/home"), Some(share)),
            vec![share_apps]
        );
        // mimeapps.list lookup mirrors the same rules.
        for bad_config_home in [Some("relative/cfg"), Some("")] {
            assert_eq!(
                mimeapps_dirs_with(bad_config_home, Some(home), Some(share)),
                vec![
                    Path::new(home).join(".config"),
                    home_apps.clone(),
                    PathBuf::from(share),
                ],
                "{bad_config_home:?}"
            );
        }
        assert_eq!(
            mimeapps_dirs_with(Some(config), Some(home), Some("")),
            vec![PathBuf::from(config), PathBuf::from("/etc/xdg")]
        );
        assert_eq!(
            mimeapps_dirs_with(None, Some("relative/home"), Some("relative/xdg")),
            Vec::<PathBuf>::new()
        );
    }

    #[test]
    fn association_parse_normalizes_validates_and_bounds() {
        let text = concat!(
            "# crabby-associations v1\n",
            "override \"Application/PDF\" \"org.example.Pdf.desktop\" \"PDF Viewer\" \"pdfview %f\" 0\n",
            "override \"ext:.LOG\" \"editor\" \"Editor\" \"editor %f\" 1\n",
            // Invalid: empty Exec, bad terminal flag, bad key.
            "override \"text/plain\" \"ed\" \"Ed\" \"\" 0\n",
            "override \"image/png\" \"im\" \"Im\" \"im %f\" yes\n",
            "override \"not a mime\" \"x\" \"X\" \"x %f\" 0\n",
            "always-ask \"Application/X-MsDownload\"\n",
            "always-ask \"bogus\"\n",
            // Duplicate recents merge; zero-use and bad-mime drop.
            "recent \"application/pdf\" \"org.example.Pdf\" 3 10\n",
            "recent \"APPLICATION/PDF\" \"org.example.Pdf.desktop\" 2 12\n",
            "recent \"application/pdf\" \"never\" 0 99\n",
            "recent \"bogus\" \"x\" 5 99\n",
            "seq 4\n",
        );
        let store = AssociationStore::parse(text);
        assert_eq!(store.overrides.len(), 2);
        assert_eq!(store.overrides[0].key, "application/pdf");
        assert_eq!(store.overrides[0].handler_id, "org.example.Pdf");
        assert_eq!(store.overrides[1].key, "ext:log");
        assert!(store.overrides[1].terminal);
        assert_eq!(store.always_ask.len(), 1);
        assert!(store.always_ask.contains("application/x-msdownload"));
        assert_eq!(store.recents.len(), 1);
        assert_eq!(store.recents[0].uses, 5);
        assert_eq!(store.recents[0].last_seq, 12);
        // Round-trip is stable.
        assert_eq!(AssociationStore::parse(&store.serialize()), store);
    }

    #[test]
    fn association_recents_bounded_per_type_and_globally() {
        // Per-type: 20 rows for one type keep the strongest 8.
        let mut text = String::from("# crabby-associations v1\n");
        for i in 0..20 {
            text.push_str(&format!(
                "recent \"text/plain\" \"h{i}\" {} {}\n",
                i + 1,
                i + 1
            ));
        }
        let store = AssociationStore::parse(&text);
        assert_eq!(store.recents.len(), MAX_RECENT_PER_TYPE);
        assert_eq!(store.recent_handler_ids("text/plain")[0], "h19");
        // Global: record_use across many types stays capped,
        // and invalid records never enter.
        let mut store = AssociationStore::new();
        for i in 0..(MAX_RECENTS + 50) {
            store.record_use(&format!("application/x-type-{i}"), "handler");
        }
        assert_eq!(store.recents.len(), MAX_RECENTS);
        store.record_use("not a mime", "handler");
        store.record_use("text/plain", "");
        assert_eq!(store.recents.len(), MAX_RECENTS);
        assert!(store.recent_handler_ids("text/plain").is_empty());
    }

    #[test]
    fn association_setters_refuse_unreadable_records() {
        let mut store = AssociationStore::new();
        let good = handler("editor", "Editor", "editor %f", &["text/plain"]);
        store.set_override_for_mime("Text/Plain", &good);
        assert_eq!(store.overrides.len(), 1);
        assert_eq!(store.overrides[0].key, "text/plain");
        let broken = handler("bad", "Bad", "  ", &[]);
        store.set_override_for_mime("image/png", &broken);
        store.set_override_for_mime("bogus", &good);
        store.set_override_for_extension("", &good);
        assert_eq!(store.overrides.len(), 1);
        store.set_always_ask("bogus", true);
        assert!(store.always_ask.is_empty());
        // A forged store serialises only readable records.
        store.overrides.push(AssociationOverride {
            key: "image/png".into(),
            handler_id: "x".into(),
            handler_name: "X".into(),
            exec: "x %f\nrm -rf /".into(),
            terminal: false,
        });
        let reparsed = AssociationStore::parse(&store.serialize());
        assert_eq!(reparsed.overrides.len(), 1);
        assert_eq!(reparsed.overrides[0].key, "text/plain");
    }

    #[test]
    fn association_save_is_atomic_and_owner_only() {
        let dir = std::env::temp_dir().join(format!("crabby-assoc-save-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let path = dir.join("nested").join("associations");
        let mut store = AssociationStore::new();
        store.set_override_for_mime(
            "application/pdf",
            &handler("pdfview", "PDF Viewer", "pdfview %f", &[]),
        );
        store.record_use("application/pdf", "pdfview");
        store.save_to(&path).unwrap();
        assert_eq!(AssociationStore::load_from(&path), store);
        // No temp residue beside the store.
        let names: Vec<String> = fs::read_dir(path.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["associations".to_string()]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600);
        }
        // Saving over an existing store replaces it.
        store.clear_override_for_mime("application/pdf");
        store.save_to(&path).unwrap();
        assert!(AssociationStore::load_from(&path).overrides.is_empty());
        let _ = fs::remove_dir_all(&dir);
    }
}
