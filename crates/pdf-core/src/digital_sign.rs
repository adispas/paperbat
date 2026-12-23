//! Certificate-based PDF signatures: detached CMS over SHA-256 (`adbe.pkcs7.detached`).
//!
//! This is the format Adobe Reader writes by default and the one ANAF's declaration portal is
//! known to accept. The CMS also binds the signing certificate (ESS signing-certificate-v2).
//!
//! The document is never rewritten: the signature is appended as an incremental update, so
//! signatures already present stay valid. This module never touches a private key. The caller
//! passes a closure that signs one SHA-256 digest, which is how smart cards and USB tokens work.

use crate::der::{children, read, seq, sorted_concat, tlv};
use crate::{NormalizedRect, PdfError, Result};
use lopdf::{
    Dictionary, Document, IncrementalDocument, Object, ObjectId, Stream, StringFormat, dictionary,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use skrifa::{FontRef, MetadataProvider, instance::LocationRef, instance::Size};
use std::collections::BTreeMap;
use std::path::Path;

const FONT: &[u8] = include_bytes!("../assets/NotoSans-Signature.ttf");

/// Bytes reserved for the CMS blob. A signature with a full chain is normally 5-8 KB.
const CONTENTS_CAPACITY: usize = 24 * 1024;
/// Ten-digit marker, patched with real offsets once the file layout is known.
const RANGE_MARK: i64 = 9_999_999_999;

const OID_CN: &[u8] = &[0x55, 0x04, 0x03];
const OID_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x01];
const OID_EC: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const OID_KEY_USAGE: &[u8] = &[0x55, 0x1d, 0x0f];
const OID_QC_STATEMENTS: &[u8] = &[0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x01, 0x03];
const OID_QC_COMPLIANCE: &[u8] = &[0x04, 0x00, 0x8e, 0x46, 0x01, 0x01];
const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const OID_SIGNING_CERT_V2: &[u8] = &[
    0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x10, 0x02, 0x2f,
];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_SHA256_RSA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SignatureAlgorithm {
    /// RSASSA-PKCS1-v1_5 with SHA-256.
    RsaSha256,
    /// ECDSA with SHA-256; the signer must return a DER `SEQUENCE { r, s }`.
    EcdsaSha256,
}

/// What a person needs to recognise a certificate.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CertificateInfo {
    /// SHA-1 thumbprint, as Windows shows it. Empty when it is not from the Windows store.
    pub thumbprint: String,
    pub subject: String,
    pub issuer: String,
    /// `YYYY-MM-DD`, UTC.
    pub valid_from: String,
    pub valid_until: String,
    /// Inside its validity period right now.
    pub is_current: bool,
    /// The certificate declares itself an EU (eIDAS) qualified certificate.
    pub is_qualified: bool,
    /// Its key usage allows document signatures.
    pub can_sign: bool,
}

/// The signer's certificate plus any intermediates to embed.
pub struct SignerCertificate {
    leaf: Vec<u8>,
    chain: Vec<Vec<u8>>,
    issuer_raw: Vec<u8>,
    serial_raw: Vec<u8>,
    algorithm: SignatureAlgorithm,
    info: CertificateInfo,
}

fn bad_cert() -> PdfError {
    PdfError::Signing("The certificate could not be read.".into())
}

fn text_of(tag: u8, body: &[u8]) -> String {
    match tag {
        // BMPString
        0x1e => {
            let units: Vec<u16> = body
                .chunks_exact(2)
                .map(|c| u16::from_be_bytes([c[0], c[1]]))
                .collect();
            String::from_utf16_lossy(&units)
        }
        // TeletexString is Latin-1 in practice
        0x14 => body.iter().map(|b| *b as char).collect(),
        _ => String::from_utf8_lossy(body).into_owned(),
    }
}

/// Common name of an X.501 `Name`, or the first attribute when there is none.
fn common_name(name_body: &[u8]) -> String {
    let mut fallback = String::new();
    for rdn in children(name_body).unwrap_or_default() {
        for attr in children(rdn.body).unwrap_or_default() {
            let parts = children(attr.body).unwrap_or_default();
            if parts.len() != 2 {
                continue;
            }
            let value = text_of(parts[1].tag, parts[1].body);
            if parts[0].body == OID_CN {
                return value;
            }
            if fallback.is_empty() {
                fallback = value;
            }
        }
    }
    fallback
}

/// `UTCTime` / `GeneralizedTime` as `YYYYMMDDHHMMSS`, which sorts chronologically.
fn time_of(tag: u8, body: &[u8]) -> Option<String> {
    let s = std::str::from_utf8(body).ok()?.trim_end_matches('Z');
    let full = match tag {
        0x17 => {
            let yy: u32 = s.get(..2)?.parse().ok()?;
            format!("{}{s}", if yy < 50 { "20" } else { "19" })
        }
        0x18 => s.to_string(),
        _ => return None,
    };
    let digits = full.get(..14)?;
    digits
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| digits.to_string())
}

fn iso_day(t: &str) -> String {
    format!("{}-{}-{}", &t[..4], &t[4..6], &t[6..8])
}

impl SignerCertificate {
    /// Parse a DER certificate. `chain` holds DER intermediates, without the root.
    pub fn from_der(leaf: Vec<u8>, chain: Vec<Vec<u8>>, thumbprint: &str) -> Result<Self> {
        let (cert, _) = read(&leaf).ok_or_else(bad_cert)?;
        let (tbs, _) = read(cert.body).ok_or_else(bad_cert)?;
        let mut fields = children(tbs.body).ok_or_else(bad_cert)?;
        if fields.first().is_some_and(|f| f.tag == 0xa0) {
            fields.remove(0); // explicit version
        }
        // serial, signature algorithm, issuer, validity, subject, public key, [extensions]
        if fields.len() < 6 {
            return Err(bad_cert());
        }
        let dates = children(fields[3].body).ok_or_else(bad_cert)?;
        if dates.len() != 2 {
            return Err(bad_cert());
        }
        let from = time_of(dates[0].tag, dates[0].body).ok_or_else(bad_cert)?;
        let until = time_of(dates[1].tag, dates[1].body).ok_or_else(bad_cert)?;

        let (key_alg, _) = read(fields[5].body).ok_or_else(bad_cert)?;
        let (key_oid, _) = read(key_alg.body).ok_or_else(bad_cert)?;
        let algorithm = match key_oid.body {
            OID_RSA => SignatureAlgorithm::RsaSha256,
            OID_EC => SignatureAlgorithm::EcdsaSha256,
            _ => {
                return Err(PdfError::Signing(
                    "This certificate uses a key type that is not supported.".into(),
                ));
            }
        };

        let mut is_qualified = false;
        let mut can_sign = true;
        if let Some(ext_field) = fields[6..].iter().find(|f| f.tag == 0xa3) {
            let (list, _) = read(ext_field.body).ok_or_else(bad_cert)?;
            for ext in children(list.body).ok_or_else(bad_cert)? {
                let parts = children(ext.body).ok_or_else(bad_cert)?;
                let (Some(oid), Some(value)) = (parts.first(), parts.last()) else {
                    continue;
                };
                if oid.body == OID_KEY_USAGE {
                    if let Some((bits, _)) = read(value.body) {
                        // digitalSignature (bit 0) or nonRepudiation (bit 1)
                        can_sign = bits.body.get(1).is_some_and(|b| b & 0xc0 != 0);
                    }
                } else if oid.body == OID_QC_STATEMENTS
                    && let Some((statements, _)) = read(value.body)
                {
                    is_qualified = children(statements.body)
                        .unwrap_or_default()
                        .iter()
                        .any(|s| read(s.body).is_some_and(|(id, _)| id.body == OID_QC_COMPLIANCE));
                }
            }
        }

        let now = Moment::now(0).compact();
        let info = CertificateInfo {
            thumbprint: thumbprint.to_string(),
            subject: common_name(fields[4].body),
            issuer: common_name(fields[2].body),
            valid_from: iso_day(&from),
            valid_until: iso_day(&until),
            is_current: from <= now && now <= until,
            is_qualified,
            can_sign,
        };
        let issuer_raw = fields[2].raw.to_vec();
        let serial_raw = fields[0].raw.to_vec();
        Ok(Self {
            issuer_raw,
            serial_raw,
            algorithm,
            info,
            leaf,
            chain,
        })
    }

    pub fn info(&self) -> &CertificateInfo {
        &self.info
    }

    pub fn algorithm(&self) -> SignatureAlgorithm {
        self.algorithm
    }
}

/// Where and how the signature appears in the document.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct SignOptions {
    /// 1-based page that carries the signature field.
    pub page: u32,
    /// Visible box in displayed-page coordinates; `None` makes an invisible signature.
    pub rect: Option<NormalizedRect>,
    #[serde(default)]
    pub reason: String,
    #[serde(default)]
    pub location: String,
    /// Write the labels in the visible box in Romanian instead of English.
    #[serde(default)]
    pub romanian: bool,
    /// Local time zone, in minutes east of UTC.
    #[serde(default)]
    pub utc_offset_minutes: i32,
}

struct Moment {
    y: i64,
    mo: u32,
    d: u32,
    h: u32,
    mi: u32,
    s: u32,
    offset: i32,
}

impl Moment {
    fn now(offset: i32) -> Self {
        let unix = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs() as i64);
        Self::from_unix(unix, offset)
    }

    fn from_unix(unix: i64, offset: i32) -> Self {
        let local = unix + i64::from(offset) * 60;
        let days = local.div_euclid(86_400);
        let secs = local.rem_euclid(86_400) as u32;
        // Civil-from-days (Howard Hinnant)
        let z = days + 719_468;
        let era = z.div_euclid(146_097);
        let doe = z.rem_euclid(146_097);
        let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let mo = if mp < 10 { mp + 3 } else { mp - 9 };
        Self {
            y: yoe + era * 400 + i64::from(mo <= 2),
            mo: mo as u32,
            d: (doy - (153 * mp + 2) / 5 + 1) as u32,
            h: secs / 3600,
            mi: secs / 60 % 60,
            s: secs % 60,
            offset,
        }
    }

    fn compact(&self) -> String {
        format!(
            "{:04}{:02}{:02}{:02}{:02}{:02}",
            self.y, self.mo, self.d, self.h, self.mi, self.s
        )
    }

    fn sign_and_offset(&self) -> (char, i32, i32) {
        let abs = self.offset.abs();
        (if self.offset < 0 { '-' } else { '+' }, abs / 60, abs % 60)
    }

    fn pdf(&self) -> String {
        let (sign, h, m) = self.sign_and_offset();
        format!("D:{}{sign}{h:02}'{m:02}'", self.compact())
    }

    fn human(&self) -> String {
        let (sign, h, m) = self.sign_and_offset();
        format!(
            "{:02}.{:02}.{:04} {:02}:{:02}:{:02} {sign}{h:02}:{m:02}",
            self.d, self.mo, self.y, self.h, self.mi, self.s
        )
    }
}

/// PDF text string: ASCII as is, anything else as UTF-16BE with a byte-order mark.
fn pdf_text(s: &str) -> Object {
    if s.is_ascii() {
        return Object::string_literal(s);
    }
    let mut bytes = vec![0xfe, 0xff];
    for unit in s.encode_utf16() {
        bytes.extend_from_slice(&unit.to_be_bytes());
    }
    Object::String(bytes, StringFormat::Hexadecimal)
}

fn resolve<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Object> {
    match obj {
        Object::Reference(id) => doc.get_object(*id).ok(),
        other => Some(other),
    }
}

fn number(obj: &Object) -> Option<f32> {
    match obj {
        Object::Integer(i) => Some(*i as f32),
        Object::Real(r) => Some(*r as f32),
        _ => None,
    }
}

fn inherited(doc: &Document, page: ObjectId, key: &[u8]) -> Option<Object> {
    let mut current = Some(page);
    for _ in 0..32 {
        let dict = doc.get_object(current?).ok()?.as_dict().ok()?;
        if let Ok(value) = dict.get(key) {
            return resolve(doc, value).cloned();
        }
        current = dict.get(b"Parent").ok().and_then(|p| p.as_reference().ok());
    }
    None
}

fn page_box(doc: &Document, page: ObjectId, key: &[u8]) -> Option<[f32; 4]> {
    let value = inherited(doc, page, key)?;
    let v: Vec<f32> = value
        .as_array()
        .ok()?
        .iter()
        .filter_map(|o| resolve(doc, o).and_then(number))
        .collect();
    let v: [f32; 4] = v.try_into().ok()?;
    let b = [
        v[0].min(v[2]),
        v[1].min(v[3]),
        v[0].max(v[2]),
        v[1].max(v[3]),
    ];
    (b[2] - b[0] > 1.0 && b[3] - b[1] > 1.0).then_some(b)
}

struct Placement {
    /// Annotation rectangle in PDF user space.
    rect: [f32; 4],
    /// Appearance size as the reader sees it.
    width: f32,
    height: f32,
    /// Turns the appearance upright on rotated pages.
    matrix: [f32; 6],
}

fn place(doc: &Document, page: ObjectId, r: NormalizedRect) -> Placement {
    let media = page_box(doc, page, b"MediaBox").unwrap_or([0.0, 0.0, 595.0, 842.0]);
    let crop = page_box(doc, page, b"CropBox").unwrap_or(media);
    let mut b = [
        crop[0].max(media[0]),
        crop[1].max(media[1]),
        crop[2].min(media[2]),
        crop[3].min(media[3]),
    ];
    if b[2] <= b[0] || b[3] <= b[1] {
        b = media;
    }
    let (w, h) = (b[2] - b[0], b[3] - b[1]);
    let rotation = inherited(doc, page, b"Rotate")
        .as_ref()
        .and_then(number)
        .map_or(0, |deg| (deg as i32).rem_euclid(360) / 90);

    let rw = r.width.clamp(0.05, 1.0);
    let rh = r.height.clamp(0.02, 1.0);
    let u0 = r.x.clamp(0.0, 1.0 - rw);
    let v0 = r.y.clamp(0.0, 1.0 - rh);
    let map = |u: f32, v: f32| match rotation {
        1 => (b[0] + v * w, b[1] + u * h),
        2 => (b[0] + (1.0 - u) * w, b[1] + v * h),
        3 => (b[0] + (1.0 - v) * w, b[1] + (1.0 - u) * h),
        _ => (b[0] + u * w, b[1] + (1.0 - v) * h),
    };
    let (ax, ay) = map(u0, v0);
    let (bx, by) = map(u0 + rw, v0 + rh);
    let rect = [ax.min(bx), ay.min(by), ax.max(bx), ay.max(by)];
    let (pw, ph) = (rect[2] - rect[0], rect[3] - rect[1]);
    let (width, height) = if rotation % 2 == 1 {
        (ph, pw)
    } else {
        (pw, ph)
    };
    let matrix = match rotation {
        1 => [0.0, 1.0, -1.0, 0.0, height, 0.0],
        2 => [-1.0, 0.0, 0.0, -1.0, width, height],
        3 => [0.0, -1.0, 1.0, 0.0, 0.0, width],
        _ => [1.0, 0.0, 0.0, 1.0, 0.0, 0.0],
    };
    Placement {
        rect,
        width,
        height,
        matrix,
    }
}

/// Lays out text in the embedded font and remembers which glyphs were used.
struct Typesetter<'a> {
    font: FontRef<'a>,
    used: BTreeMap<u32, (char, i64)>,
}

impl<'a> Typesetter<'a> {
    fn new() -> Result<Self> {
        let font = FontRef::new(FONT)
            .map_err(|e| PdfError::Signing(format!("Signature font is unreadable: {e}")))?;
        Ok(Self {
            font,
            used: BTreeMap::new(),
        })
    }

    /// Glyph ids as big-endian hex-ready bytes, and the width in 1/1000 em.
    fn shape(&mut self, text: &str) -> (Vec<u8>, f32) {
        let charmap = self.font.charmap();
        let metrics = self
            .font
            .glyph_metrics(Size::new(1000.0), LocationRef::default());
        let mut bytes = Vec::new();
        let mut width = 0.0;
        for ch in text.chars() {
            let Some((glyph, ch)) = charmap
                .map(ch)
                .map(|g| (g, ch))
                .or_else(|| charmap.map('?').map(|g| (g, '?')))
            else {
                continue;
            };
            let advance = metrics.advance_width(glyph).unwrap_or(600.0);
            let id = glyph.to_u32();
            bytes.extend_from_slice(&(id as u16).to_be_bytes());
            self.used.entry(id).or_insert((ch, advance.round() as i64));
            width += advance;
        }
        (bytes, width)
    }

    fn embed(&self, doc: &mut Document) -> Result<ObjectId> {
        let mut file = Stream::new(
            dictionary! { "Length1" => FONT.len() as i64 },
            FONT.to_vec(),
        );
        file.compress()?;
        let file_id = doc.add_object(file);
        let descriptor = doc.add_object(dictionary! {
            "Type" => "FontDescriptor", "FontName" => "NotoSans", "Flags" => 32,
            "FontBBox" => vec![(-621).into(), (-389).into(), 2800.into(), 1067.into()],
            "ItalicAngle" => 0, "Ascent" => 1069, "Descent" => -293, "CapHeight" => 714,
            "StemV" => 80, "FontFile2" => file_id,
        });
        let mut widths = Vec::new();
        let mut unicode = String::from(
            "/CIDInit /ProcSet findresource begin\n12 dict begin\nbegincmap\n\
             /CMapName /Adobe-Identity-UCS def\n/CMapType 2 def\n\
             1 begincodespacerange\n<0000> <FFFF>\nendcodespacerange\n",
        );
        let entries: Vec<_> = self.used.iter().collect();
        for chunk in entries.chunks(100) {
            unicode.push_str(&format!("{} beginbfchar\n", chunk.len()));
            for (id, (ch, width)) in chunk {
                widths.push(Object::Integer(i64::from(**id)));
                widths.push(vec![Object::Integer(*width)].into());
                unicode.push_str(&format!("<{id:04X}> <{:04X}>\n", *ch as u32));
            }
            unicode.push_str("endbfchar\n");
        }
        unicode.push_str("endcmap\nCMapName currentdict /CMap defineresource pop\nend\nend\n");
        let to_unicode = doc.add_object(Stream::new(Dictionary::new(), unicode.into_bytes()));
        let cid_font = doc.add_object(dictionary! {
            "Type" => "Font", "Subtype" => "CIDFontType2", "BaseFont" => "NotoSans",
            "CIDSystemInfo" => dictionary! {
                "Registry" => Object::string_literal("Adobe"),
                "Ordering" => Object::string_literal("Identity"), "Supplement" => 0,
            },
            "FontDescriptor" => descriptor, "DW" => 600, "W" => widths,
            "CIDToGIDMap" => "Identity",
        });
        Ok(doc.add_object(dictionary! {
            "Type" => "Font", "Subtype" => "Type0", "BaseFont" => "NotoSans",
            "Encoding" => "Identity-H", "DescendantFonts" => vec![cid_font.into()],
            "ToUnicode" => to_unicode,
        }))
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02X}")).collect()
}

fn build_appearance(
    doc: &mut Document,
    p: &Placement,
    cert: &CertificateInfo,
    opts: &SignOptions,
    when: &Moment,
) -> Result<ObjectId> {
    let ro = opts.romanian;
    let pick = |en: &'static str, rom: &'static str| if ro { rom } else { en };
    // (text, is the signer's name)
    let mut lines = vec![
        (
            pick("Digitally signed by", "Semnat digital de").to_string(),
            false,
        ),
        (cert.subject.clone(), true),
        (format!("{}: {}", pick("Date", "Data"), when.human()), false),
    ];
    for (label, value) in [
        (pick("Reason", "Motiv"), &opts.reason),
        (pick("Location", "Loc"), &opts.location),
    ] {
        if !value.trim().is_empty() {
            lines.push((format!("{label}: {}", value.trim()), false));
        }
    }
    lines.push((
        format!("{}: {}", pick("Issuer", "Emitent"), cert.issuer),
        false,
    ));

    const NAME_SCALE: f32 = 1.4;
    const LEADING: f32 = 1.25;
    let pad = (p.height * 0.06).clamp(1.5, 5.0);
    let bar = 2.0;
    let avail_w = (p.width - 2.0 * pad - bar - 2.0).max(4.0);
    let avail_h = (p.height - 2.0 * pad).max(4.0);
    let units: f32 = lines
        .iter()
        .map(|(_, big)| if *big { NAME_SCALE } else { 1.0 })
        .sum();
    let base = (avail_h / (units * LEADING)).min(11.0);

    let mut type_ = Typesetter::new()?;
    let mut ops = format!(
        "q 1 1 1 rg 0 0 {w:.2} {h:.2} re f 0.16 0.33 0.62 rg 0 0 {bar:.2} {h:.2} re f \
         0.6 0.66 0.76 RG 0.5 w 0.25 0.25 {iw:.2} {ih:.2} re S Q\nBT 0.1 0.12 0.18 rg\n",
        w = p.width,
        h = p.height,
        iw = p.width - 0.5,
        ih = p.height - 0.5,
    );
    // Centre the block vertically
    let mut y = p.height - pad - (avail_h - base * LEADING * units) / 2.0;
    for (text, big) in &lines {
        let line = base * if *big { NAME_SCALE } else { 1.0 };
        let (glyphs, width) = type_.shape(text);
        // Long lines shrink to fit instead of being cut off
        let size = line.min(avail_w * 1000.0 / width.max(1.0));
        y -= line * LEADING;
        ops.push_str(&format!(
            "/F0 {size:.2} Tf 1 0 0 1 {:.2} {:.2} Tm <{}> Tj\n",
            pad + bar + 2.0,
            y + line * 0.32,
            hex(&glyphs)
        ));
    }
    ops.push_str("ET\n");

    let font = type_.embed(doc)?;
    let matrix: Vec<Object> = p.matrix.iter().map(|v| (*v).into()).collect();
    let mut form = Stream::new(
        dictionary! {
            "Type" => "XObject", "Subtype" => "Form",
            "BBox" => vec![0.into(), 0.into(), p.width.into(), p.height.into()],
            "Matrix" => matrix,
            "Resources" => dictionary! { "Font" => dictionary! { "F0" => font } },
        },
        ops.into_bytes(),
    );
    form.compress()?;
    Ok(doc.add_object(form))
}

fn oid(body: &[u8]) -> Vec<u8> {
    tlv(0x06, body)
}

fn attribute(id: &[u8], value: &[u8]) -> Vec<u8> {
    seq(&[&oid(id), &tlv(0x31, value)])
}

/// CMS `SignedData` over a detached document digest.
fn build_cms(
    cert: &SignerCertificate,
    document_digest: &[u8],
    sign_digest: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>>,
) -> Result<Vec<u8>> {
    let sha256 = seq(&[&oid(OID_SHA256)]);
    let cert_hash = tlv(0x04, &Sha256::digest(&cert.leaf));
    // The claimed signing time lives in the PDF dictionary (/M), not in a CMS attribute.
    let attrs = sorted_concat(vec![
        attribute(OID_CONTENT_TYPE, &oid(OID_DATA)),
        attribute(OID_MESSAGE_DIGEST, &tlv(0x04, document_digest)),
        attribute(OID_SIGNING_CERT_V2, &seq(&[&seq(&[&seq(&[&cert_hash])])])),
    ]);
    let to_sign: [u8; 32] = Sha256::digest(tlv(0x31, &attrs)).into();
    let signature = sign_digest(&to_sign)?;

    let sig_alg = match cert.algorithm {
        SignatureAlgorithm::RsaSha256 => seq(&[&oid(OID_SHA256_RSA), &[0x05, 0x00]]),
        SignatureAlgorithm::EcdsaSha256 => seq(&[&oid(OID_ECDSA_SHA256)]),
    };
    let version = [0x02, 0x01, 0x01];
    let signer = seq(&[
        &version,
        &seq(&[&cert.issuer_raw, &cert.serial_raw]),
        &sha256,
        &tlv(0xa0, &attrs),
        &sig_alg,
        &tlv(0x04, &signature),
    ]);
    let mut certs = vec![cert.leaf.clone()];
    certs.extend(cert.chain.iter().cloned());
    let signed_data = seq(&[
        &version,
        &tlv(0x31, &sha256),
        &seq(&[&oid(OID_DATA)]),
        &tlv(0xa0, &sorted_concat(certs)),
        &tlv(0x31, &signer),
    ]);
    Ok(seq(&[&oid(OID_SIGNED_DATA), &tlv(0xa0, &signed_data)]))
}

fn find(haystack: &[u8], needle: &[u8], from: usize) -> Option<usize> {
    haystack
        .get(from..)?
        .windows(needle.len())
        .position(|w| w == needle)
        .map(|p| p + from)
}

fn layout_error() -> PdfError {
    PdfError::Signing("Could not reserve space for the signature.".into())
}

/// Terminal fields of the form, with their names; bounded against cyclic files.
fn form_fields(doc: &Document) -> Vec<&Dictionary> {
    let mut out = Vec::new();
    let mut stack: Vec<&Object> = doc
        .catalog()
        .ok()
        .and_then(|c| c.get(b"AcroForm").ok())
        .and_then(|a| resolve(doc, a))
        .and_then(|a| a.as_dict().ok())
        .and_then(|a| a.get(b"Fields").ok())
        .and_then(|f| resolve(doc, f))
        .and_then(|f| f.as_array().ok())
        .map(|a| a.iter().collect())
        .unwrap_or_default();
    while let Some(obj) = stack.pop() {
        if out.len() > 20_000 {
            break;
        }
        let Some(dict) = resolve(doc, obj).and_then(|o| o.as_dict().ok()) else {
            continue;
        };
        out.push(dict);
        if let Some(kids) = dict
            .get(b"Kids")
            .ok()
            .and_then(|k| resolve(doc, k))
            .and_then(|k| k.as_array().ok())
        {
            stack.extend(kids.iter());
        }
    }
    out
}

/// A digital signature already present in a PDF.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ExistingSignature {
    pub signer: String,
    /// The signed range reaches the end of the file: nothing was added after signing.
    /// This is a layout check only; it does not verify the signature or the certificate.
    pub covers_whole_file: bool,
}

fn signatures_in(doc: &Document, file_len: usize) -> Vec<ExistingSignature> {
    form_fields(doc)
        .into_iter()
        .filter(|f| {
            f.get(b"FT")
                .and_then(Object::as_name)
                .is_ok_and(|n| n == b"Sig")
        })
        .filter_map(|f| resolve(doc, f.get(b"V").ok()?)?.as_dict().ok())
        .map(|sig| {
            let end = sig
                .get(b"ByteRange")
                .and_then(Object::as_array)
                .ok()
                .filter(|a| a.len() == 4)
                .and_then(|a| Some(a[2].as_i64().ok()?.saturating_add(a[3].as_i64().ok()?)));
            ExistingSignature {
                signer: sig
                    .get(b"Name")
                    .ok()
                    .and_then(|n| lopdf::decode_text_string(n).ok())
                    .unwrap_or_default(),
                covers_whole_file: end == Some(file_len as i64),
            }
        })
        .collect()
}

pub fn list_signatures(input: &Path) -> Result<Vec<ExistingSignature>> {
    let bytes = std::fs::read(input)?;
    let doc = Document::load_mem(&bytes)?;
    Ok(signatures_in(&doc, bytes.len()))
}

/// Sign `input` and write the result to `output`.
///
/// `sign_digest` receives the SHA-256 digest to sign and returns the raw signature. It is called
/// once, after everything else has succeeded, so a PIN prompt never precedes an avoidable error.
pub fn sign_pdf_with(
    input: &Path,
    output: &Path,
    cert: &SignerCertificate,
    opts: &SignOptions,
    sign_digest: impl FnOnce(&[u8; 32]) -> Result<Vec<u8>>,
) -> Result<()> {
    if !cert.info.is_current {
        return Err(PdfError::Signing(format!(
            "This certificate is only valid from {} to {}.",
            cert.info.valid_from, cert.info.valid_until
        )));
    }
    if !cert.info.can_sign {
        return Err(PdfError::Signing(
            "This certificate is not meant for signing documents.".into(),
        ));
    }

    let original = std::fs::read(input)?;
    let prev = Document::load_mem(&original)?;
    if prev.is_encrypted() || prev.was_encrypted() {
        return Err(PdfError::Signing(
            "Remove the PDF password first, then sign.".into(),
        ));
    }
    if is_xfa_form(&prev) {
        return Err(PdfError::Signing(
            "This is an interactive Adobe form (XFA), such as ANAF's fill-in PDF forms. Sign it in \
             Adobe Reader, in the form's own signature field."
                .into(),
        ));
    }
    if prev.xref_start == 0 {
        return Err(PdfError::Signing(
            "This PDF is damaged. Export or re-save it first, then sign.".into(),
        ));
    }
    let pages = prev.get_pages();
    let page_id = *pages.get(&opts.page).ok_or(PdfError::PageOutOfRange {
        page: opts.page,
        total: pages.len() as u32,
    })?;
    if locked_by_certification(&prev) {
        return Err(PdfError::Signing(
            "The author of this PDF locked it against any change, including new signatures.".into(),
        ));
    }
    let taken: Vec<String> = form_fields(&prev)
        .iter()
        .filter_map(|f| lopdf::decode_text_string(f.get(b"T").ok()?).ok())
        .collect();
    let field_name = (1..)
        .map(|n| format!("Signature{n}"))
        .find(|n| !taken.contains(n))
        .unwrap_or_default();

    let when = Moment::now(opts.utc_offset_minutes);
    let placement = opts.rect.map(|r| place(&prev, page_id, r));
    let root_id = prev.trailer.get(b"Root")?.as_reference()?;

    let mut inc = IncrementalDocument::create_from(original, prev);
    // These describe the previous cross-reference section only.
    for key in [
        &b"XRefStm"[..],
        b"Index",
        b"W",
        b"Filter",
        b"DecodeParms",
        b"Length",
        b"Type",
    ] {
        inc.new_document.trailer.remove(key);
    }

    let mut sig = dictionary! {
        "Type" => "Sig", "Filter" => "Adobe.PPKLite", "SubFilter" => "adbe.pkcs7.detached",
        "ByteRange" => vec![0.into(), RANGE_MARK.into(), RANGE_MARK.into(), RANGE_MARK.into()],
        "Contents" => Object::String(vec![0; CONTENTS_CAPACITY], StringFormat::Hexadecimal),
        "M" => Object::string_literal(when.pdf()),
        "Name" => pdf_text(&cert.info.subject),
        "Prop_Build" => dictionary! { "App" => dictionary! { "Name" => "Paperbat" } },
    };
    for (key, value) in [("Reason", &opts.reason), ("Location", &opts.location)] {
        if !value.trim().is_empty() {
            sig.set(key, pdf_text(value.trim()));
        }
    }
    let sig_id = inc.new_document.add_object(sig);

    let rect = placement.as_ref().map_or([0.0; 4], |p| p.rect);
    let mut widget = dictionary! {
        "Type" => "Annot", "Subtype" => "Widget", "FT" => "Sig",
        "T" => Object::string_literal(field_name), "V" => sig_id, "P" => page_id,
        // Print + Locked
        "F" => 132,
        "Rect" => rect.iter().map(|v| (*v).into()).collect::<Vec<Object>>(),
    };
    if let Some(p) = &placement {
        let form = build_appearance(&mut inc.new_document, p, &cert.info, opts, &when)?;
        widget.set("AP", dictionary! { "N" => form });
    }
    let widget_id = inc.new_document.add_object(widget);

    append_to_array(&mut inc, page_id, b"Annots", widget_id.into())?;

    // The form dictionary may be missing, inline in the catalog, or its own object.
    inc.opt_clone_object_to_new_document(root_id)?;
    let form_id = {
        let catalog = inc.new_document.get_object_mut(root_id)?.as_dict_mut()?;
        match catalog.get(b"AcroForm") {
            Ok(Object::Reference(id)) => Some(*id),
            other => {
                let form = other
                    .ok()
                    .cloned()
                    .unwrap_or_else(|| Dictionary::new().into());
                let id = inc.new_document.add_object(form);
                inc.new_document
                    .get_object_mut(root_id)?
                    .as_dict_mut()?
                    .set("AcroForm", id);
                Some(id)
            }
        }
    }
    .ok_or_else(layout_error)?;
    append_to_array(&mut inc, form_id, b"Fields", widget_id.into())?;
    inc.new_document
        .get_object_mut(form_id)?
        .as_dict_mut()?
        // SignaturesExist + AppendOnly
        .set("SigFlags", 3);

    let base_len = inc.get_prev_documents_bytes().len();
    let mut file = Vec::with_capacity(base_len + 128 * 1024);
    inc.save_to(&mut file)?;

    // Fill in the byte range, keeping every offset unchanged.
    let mark = RANGE_MARK.to_string();
    let contents =
        find(&file, &vec![b'0'; CONTENTS_CAPACITY * 2], base_len).ok_or_else(layout_error)?;
    let open = contents.checked_sub(1).ok_or_else(layout_error)?;
    let close = contents + CONTENTS_CAPACITY * 2 + 1;
    if file.get(open) != Some(&b'<') || file.get(close - 1) != Some(&b'>') {
        return Err(layout_error());
    }
    let mut at = base_len;
    for value in [open, close, file.len() - close] {
        at = find(&file, mark.as_bytes(), at).ok_or_else(layout_error)?;
        let text = format!("{value:<width$}", width = mark.len());
        file[at..at + mark.len()].copy_from_slice(text.as_bytes());
        at += mark.len();
    }

    let mut hasher = Sha256::new();
    hasher.update(&file[..open]);
    hasher.update(&file[close..]);
    let cms = build_cms(cert, &hasher.finalize(), sign_digest)?;
    if cms.len() > CONTENTS_CAPACITY {
        return Err(PdfError::Signing(
            "The certificate chain is too large to embed.".into(),
        ));
    }
    let encoded = hex(&cms);
    file[contents..contents + encoded.len()].copy_from_slice(encoded.as_bytes());

    crate::write_atomic(output, &file)
}

/// XFA forms carry their own signature field and only Adobe can process them.
fn is_xfa_form(doc: &Document) -> bool {
    doc.catalog()
        .ok()
        .and_then(|c| resolve(doc, c.get(b"AcroForm").ok()?)?.as_dict().ok())
        .is_some_and(|form| form.has(b"XFA"))
}

/// True when a certification signature forbids every later change (DocMDP level 1).
fn locked_by_certification(doc: &Document) -> bool {
    let level = || -> Option<i64> {
        let perms = resolve(doc, doc.catalog().ok()?.get(b"Perms").ok()?)?;
        let sig = resolve(doc, perms.as_dict().ok()?.get(b"DocMDP").ok()?)?;
        let refs = resolve(doc, sig.as_dict().ok()?.get(b"Reference").ok()?)?;
        let first = resolve(doc, refs.as_array().ok()?.first()?)?;
        let params = resolve(doc, first.as_dict().ok()?.get(b"TransformParams").ok()?)?;
        params.as_dict().ok()?.get(b"P").ok()?.as_i64().ok()
    };
    level() == Some(1)
}

/// Append to an array that may be missing, inline or indirect, touching as few objects as possible.
fn append_to_array(
    inc: &mut IncrementalDocument,
    owner: ObjectId,
    key: &[u8],
    value: Object,
) -> Result<()> {
    if inc.new_document.get_object(owner).is_err() {
        inc.opt_clone_object_to_new_document(owner)?;
    }
    let dict = inc.new_document.get_object_mut(owner)?.as_dict_mut()?;
    match dict.get_mut(key) {
        Ok(Object::Array(list)) => list.push(value),
        Ok(Object::Reference(id)) => {
            let id = *id;
            inc.opt_clone_object_to_new_document(id)?;
            inc.new_document
                .get_object_mut(id)?
                .as_array_mut()?
                .push(value);
        }
        _ => dict.set(key, vec![value]),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::Moment;

    #[test]
    fn formats_local_time_with_offset() {
        // 2026-12-23 12:16:05 UTC, shown in Bucharest
        let m = Moment::from_unix(1_798_028_165, 120);
        assert_eq!(m.pdf(), "D:20261223141605+02'00'");
        assert_eq!(m.human(), "23.12.2026 14:16:05 +02:00");
        let leap = Moment::from_unix(951_782_400, 0);
        assert_eq!(leap.compact(), "20000229000000");
        assert_eq!(Moment::from_unix(0, -330).pdf(), "D:19691231183000-05'30'");
    }
}
