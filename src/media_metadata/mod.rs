//! Removes private metadata from photos and videos before they are uploaded.
//!
//! Cameras write the place, the time, the device and often a serial number into
//! the files they produce. Nodes store uploads byte for byte, so whatever is in
//! the file is readable by everyone who can open it. This module takes that data
//! out on the sender's side.
//!
//! It works on the container only: pixels, colour profile, animation and image
//! orientation stay as they are, and nothing is recompressed.
//!
//! Handled: JPEG, PNG, WebP, GIF, JPEG XL, HEIC/HEIF/AVIF, MP4/MOV.
//! Refused (they carry camera data and cannot be cleaned here): TIFF, camera raw
//! files, JPEG 2000, JPEG XR, PSD, and handled formats that are damaged.
//! Every other file type is returned untouched. In particular WebM, AVI, MP3, PDF
//! and SVG are NOT cleaned.
//!
//! In MP4, MOV and HEIC only bytes that belong to a kept picture, video or sound
//! survive; all other media data is overwritten.
//!
//! What the file is meant to show is kept: orientation, colour profile, animation,
//! 360-degree projection, HDR gain map, subtitles and chapters. A subtitle track
//! goes only if it holds camera data (coordinates, recording time), as drones
//! write it.
//!
//! Known remainder: previews inside HEIC/AVIF, the format brand of a file, and data
//! that a camera or encoder wrote into the video or sound stream itself. Free-form
//! notes in H.264 and H.265 streams are removed, those of other codecs are not.
//!
//! Same rules and same output as `mediaMetadata.ts` in sdk-js. Files come from
//! strangers: every read is checked, and sizes from a file are added saturating.

mod boxes;
#[cfg(test)]
mod tests;
mod xmp;

use std::borrow::Cow;

use crate::error::SdkError;
use xmp::{display_xmp, is_gain_map_xmp};

/// Why a file cannot be cleaned.
#[derive(Debug)]
struct Refused(&'static str);

type Res<T> = Result<T, Refused>;

// ── Reading ─────────────────────────────────────────────────────────

const TOO_SHORT: Refused = Refused("damaged file");

/// Up to `len` bytes from `at`; shorter or empty at the end of the file.
fn part(b: &[u8], at: usize, len: usize) -> &[u8] {
    let from = at.min(b.len());
    &b[from..at.saturating_add(len).min(b.len()).max(from)]
}

fn array<const N: usize>(b: &[u8], at: usize) -> Res<[u8; N]> {
    part(b, at, N).try_into().map_err(|_| TOO_SHORT)
}

fn u8_at(b: &[u8], at: usize) -> Res<u8> {
    b.get(at).copied().ok_or(TOO_SHORT)
}

fn be16(b: &[u8], at: usize) -> Res<usize> {
    Ok(u16::from_be_bytes(array(b, at)?).into())
}

fn be32(b: &[u8], at: usize) -> Res<usize> {
    Ok(u32::from_be_bytes(array(b, at)?) as usize)
}

/// A number too big for this machine is beyond the end of any file here.
fn be64(b: &[u8], at: usize) -> Res<usize> {
    Ok(usize::try_from(u64::from_be_bytes(array(b, at)?)).unwrap_or(usize::MAX))
}

fn le32(b: &[u8], at: usize) -> Res<usize> {
    Ok(u32::from_le_bytes(array(b, at)?) as usize)
}

/// Position of the next 0xFF byte.
fn next_ff(b: &[u8], from: usize) -> Option<usize> {
    Some(from + b.get(from..)?.iter().position(|c| *c == 0xff)?)
}

// ── Recognition ─────────────────────────────────────────────────────

enum Format {
    Jpeg,
    Png,
    Webp,
    Gif,
    Jxl,
    Bmff,
    Refused,
}

/// First bytes of photo formats that carry camera data and are not handled here.
const REFUSED_SIGNATURES: &[&[u8]] = &[
    b"II*\0", b"MM\0*", b"II+\0", b"MM\0+", // TIFF, BigTIFF, DNG, CR2, NEF, ARW
    b"IIU\0", b"IIRO\x08\0\0\0", b"IIRS\x08\0\0\0", b"MMOR\0\0\0\x08", // Panasonic, Olympus
    b"II\x1a\0", b"\0MRM", b"FUJIFILMCCD-RAW", // Canon CRW, Minolta, Fuji
    b"II\xbc\x01", b"8BPS\0", // JPEG XR, Photoshop
];

/// Recognise a format by its first bytes; file names and MIME types can be wrong.
/// Text must not be mistaken for media.
fn sniff(b: &[u8]) -> Option<Format> {
    if b.len() < 4 {
        return None;
    }
    if b.starts_with(&[0xff, 0xd8, 0xff]) {
        return Some(Format::Jpeg);
    }
    if b.starts_with(b"\x89PNG") {
        return Some(Format::Png);
    }
    if b.starts_with(b"RIFF") && part(b, 8, 4) == b"WEBP" {
        return Some(Format::Webp);
    }
    if b.starts_with(b"GIF87a") || b.starts_with(b"GIF89a") {
        // A sentence about GIFs has only readable characters where a GIF has its header.
        let is_text = part(b, 6, 7).iter().all(|c| (0x20..0x7f).contains(c));
        return (!is_text).then_some(Format::Gif);
    }
    let sigma_raw = b.starts_with(b"FOVb") && b.get(5) == Some(&0);
    let kind = part(b, 4, 4);
    if sigma_raw || kind == b"jP  " || REFUSED_SIGNATURES.iter().any(|sig| b.starts_with(sig)) {
        return Some(Format::Refused);
    }
    if kind == b"JXL " {
        return Some(Format::Jxl);
    }
    boxes::is_box_file(b).then_some(Format::Bmff)
}

// ── EXIF orientation ────────────────────────────────────────────────

/// Read the orientation (1-8) from a TIFF block; 1 (upright) when absent or unreadable.
fn read_orientation(tiff: &[u8]) -> u8 {
    let find = || -> Res<u16> {
        let little = match part(tiff, 0, 2) {
            b"II" => true,
            b"MM" => false,
            _ => return Err(TOO_SHORT),
        };
        let u16_at = |at| -> Res<u16> {
            let raw = array(tiff, at)?;
            Ok(if little { u16::from_le_bytes(raw) } else { u16::from_be_bytes(raw) })
        };
        let ifd = if little { le32(tiff, 4)? } else { be32(tiff, 4)? };
        let entries = usize::from(u16_at(ifd)?);
        for i in 0..entries {
            let at = ifd.saturating_add(2 + i * 12);
            let entry: [u8; 12] = array(tiff, at)?;
            if entry[..2] == (if little { [0x12, 0x01] } else { [0x01, 0x12] }) {
                return u16_at(at + 8);
            }
        }
        Ok(1)
    };
    match find() {
        Ok(value @ 1..=8) => value as u8,
        _ => 1,
    }
}

/// A TIFF block that holds the orientation and nothing else.
fn orientation_tiff(orientation: u8) -> [u8; 26] {
    [
        0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, // big endian, first directory at 8
        0, 1, // one entry
        0x01, 0x12, 0, 3, 0, 0, 0, 1, 0, orientation, 0, 0, //
        0, 0, 0, 0, // no further directory
    ]
}

fn without_exif_prefix(b: &[u8]) -> &[u8] {
    b.strip_prefix(b"Exif\0\0").unwrap_or(b)
}

// ── JPEG ────────────────────────────────────────────────────────────

const XMP_LABEL: &[u8] = b"http://ns.adobe.com/xap/1.0/\0";
/// ISO 21496-1 gain map data: a version in the photo, the numbers in the gain map.
const ISO_GAIN_LABEL: &[u8] = b"urn:iso:std:iso:ts:21496:-1\0";
const ISO_GAIN_MAX: usize = 4 + 1 + 16 + 3 * 40;

struct JpegParts<'a> {
    jfif: Option<&'a [u8]>,
    orientation: u8,
    /// Display values are taken from it, the text itself is never copied.
    xmp: &'a [u8],
    iso_gain: Option<&'a [u8]>,
    /// Everything needed to show the picture.
    kept: Vec<u8>,
    ended: bool,
    /// Position after the end marker.
    end: usize,
}

/// Take a JPEG apart, starting at its first byte.
fn read_jpeg(b: &[u8], from: usize) -> Res<JpegParts<'_>> {
    const DAMAGED: Refused = Refused("damaged JPEG");
    let mut r = JpegParts {
        jfif: None,
        orientation: 1,
        xmp: &[],
        iso_gain: None,
        kept: Vec::new(),
        ended: false,
        end: b.len(),
    };
    let mut saw_exif = false;
    let mut saw_scan = false;
    let mut p = from + 2;

    // Decoders skip stray bytes between segments; those are dropped here.
    while let Some(ff) = next_ff(b, p) {
        p = ff;
        while b.get(p) == Some(&0xff) {
            p += 1; // fill bytes
        }
        let Some(&marker) = b.get(p) else { break };
        p += 1;
        match marker {
            0x00 | 0x01 | 0xd8 | 0xd0..=0xd7 => continue,
            0xd9 => {
                r.ended = true;
                r.end = p;
                break;
            }
            _ => {}
        }
        let len = be16(b, p).unwrap_or(0);
        if len < 2 || p + len > b.len() {
            if saw_scan {
                break; // cut-off file: keep what can be displayed
            }
            return Err(DAMAGED);
        }
        let body = &b[p + 2..p + len];
        let start = p - 2;
        p += len;

        match marker {
            0xe0 if r.jfif.is_none() && body.starts_with(b"JFIF\0") && body.len() >= 14 => {
                r.jfif = Some(&body[..12]);
            }
            0xe1 if !saw_exif && body.starts_with(b"Exif\0\0") => {
                saw_exif = true;
                r.orientation = read_orientation(&body[6..]);
            }
            0xe1 if r.xmp.is_empty() && body.starts_with(XMP_LABEL) => r.xmp = &body[XMP_LABEL.len()..],
            0xe2 if r.iso_gain.is_none()
                && body.starts_with(ISO_GAIN_LABEL)
                && body.len() <= ISO_GAIN_LABEL.len() + ISO_GAIN_MAX =>
            {
                r.iso_gain = Some(&body[ISO_GAIN_LABEL.len()..]);
            }
            0xe2 if body.starts_with(b"ICC_PROFILE\0") => r.kept.extend(&b[start..p]),
            0xee if body.starts_with(b"Adobe") => r.kept.extend(&b[start..p]), // colour transform
            0xc0..=0xdf => {
                if marker == 0xda {
                    saw_scan = true;
                    p = end_of_scan(b, p);
                }
                r.kept.extend(&b[start..p]);
            }
            _ => {} // camera data, comments, and markers no decoder needs
        }
    }
    if saw_scan {
        Ok(r)
    } else {
        Err(DAMAGED)
    }
}

/// Image data runs to the next real marker (not a stuffed zero or restart).
fn end_of_scan(b: &[u8], from: usize) -> usize {
    let mut p = from;
    while let Some(ff) = next_ff(b, p) {
        match b.get(ff + 1) {
            None => break,
            Some(0x00 | 0xd0..=0xd7) => p = ff + 2,
            Some(0xff) => p = ff + 1,
            Some(_) => return ff,
        }
    }
    b.len()
}

/// Add a segment. All callers pass short data that is made here.
fn push_segment(out: &mut Vec<u8>, marker: u8, label: &[u8], body: &[u8]) {
    let len = (2 + label.len() + body.len()) as u16;
    out.extend([0xff, marker]);
    out.extend(len.to_be_bytes());
    out.extend(label);
    out.extend(body);
}

/// The start of a cleaned JPEG, up to the picture itself.
fn jpeg_head(r: &JpegParts, xmp: Option<&str>, iso_gain: Option<&[u8]>) -> Vec<u8> {
    let mut out = vec![0xff, 0xd8];
    if let Some(jfif) = r.jfif {
        // Rewritten without its optional embedded thumbnail.
        push_segment(&mut out, 0xe0, jfif, &[0, 0]);
    }
    if r.orientation != 1 {
        push_segment(&mut out, 0xe1, b"Exif\0\0", &orientation_tiff(r.orientation));
    }
    if let Some(xmp) = xmp {
        push_segment(&mut out, 0xe1, XMP_LABEL, xmp.as_bytes());
    }
    if let Some(iso_gain) = iso_gain {
        push_segment(&mut out, 0xe2, ISO_GAIN_LABEL, iso_gain);
    }
    out
}

fn push_picture(out: &mut Vec<u8>, r: &JpegParts) {
    out.extend(&r.kept);
    if r.ended {
        out.extend([0xff, 0xd9]);
    }
}

/// HDR photos carry a second, small JPEG after the end marker that says how
/// bright each area is. Returns it cleaned.
fn find_gain_map(b: &[u8], from: usize) -> Option<Vec<u8>> {
    let mut p = from;
    for _ in 0..8 {
        while !b.get(p..)?.starts_with(&[0xff, 0xd8, 0xff]) {
            p = next_ff(b, p + 1)?;
        }
        let next = read_jpeg(b, p).ok()?;
        let is_gain = is_gain_map_xmp(next.xmp) || next.iso_gain.is_some_and(|x| x.len() > 4);
        if is_gain && next.ended {
            let mut out = jpeg_head(&next, display_xmp(next.xmp, None).as_deref(), next.iso_gain);
            push_picture(&mut out, &next);
            return Some(out);
        }
        p = next.end;
    }
    None
}

/// Size of the segment made by [`push_picture_index`].
const PICTURE_INDEX_BYTES: usize = 4 + 4 + 82;

/// Index of the two pictures in an HDR photo. `at`: offset of the gain map from
/// the TIFF header in it. A JPEG here is far below 4 GB.
fn push_picture_index(out: &mut Vec<u8>, main_bytes: usize, gain_bytes: usize, at: usize) {
    let mut body = [0u8; 82];
    body[..10].copy_from_slice(&[0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, 0, 3]);
    body[10..22].copy_from_slice(&[0xb0, 0x00, 0, 7, 0, 0, 0, 4, 0x30, 0x31, 0x30, 0x30]); // version 0100
    body[22..34].copy_from_slice(&[0xb0, 0x01, 0, 4, 0, 0, 0, 1, 0, 0, 0, 2]); // two pictures
    body[34..46].copy_from_slice(&[0xb0, 0x02, 0, 7, 0, 0, 0, 32, 0, 0, 0, 50]); // list at 50
    let mut put = |at: usize, n: usize| body[at..at + 4].copy_from_slice(&(n as u32).to_be_bytes());
    put(50, 0x0003_0000); // main picture
    put(54, main_bytes);
    put(70, gain_bytes);
    put(74, at);
    push_segment(out, 0xe2, b"MPF\0", &body);
}

fn strip_jpeg(b: &[u8]) -> Res<Vec<u8>> {
    let main = read_jpeg(b, 0)?;
    // Everything after the end marker (motion photo video, further pictures with
    // their own camera data) is dropped, except for the HDR gain map.
    let gain = if main.ended { find_gain_map(b, main.end) } else { None };
    let Some(gain) = gain else {
        let mut out = jpeg_head(&main, display_xmp(main.xmp, None).as_deref(), None);
        push_picture(&mut out, &main);
        return Ok(out);
    };
    let xmp = display_xmp(main.xmp, Some(gain.len()));
    let mut out = jpeg_head(&main, xmp.as_deref(), main.iso_gain.filter(|x| x.len() <= 4));
    let tiff_at = out.len() + 8; // after marker, length and label
    let main_bytes = out.len() + PICTURE_INDEX_BYTES + main.kept.len() + 2;
    push_picture_index(&mut out, main_bytes, gain.len(), main_bytes - tiff_at);
    push_picture(&mut out, &main);
    out.extend(gain);
    Ok(out)
}

// ── PNG ─────────────────────────────────────────────────────────────

/// Optional chunks that change how the image looks. All other optional chunks go.
const PNG_KEEP: &[&[u8]] = &[
    b"tRNS", b"gAMA", b"cHRM", b"sRGB", b"iCCP", b"sBIT", b"bKGD", b"hIST", b"pHYs", b"sPLT", //
    b"cICP", b"mDCV", b"cLLI", b"acTL", b"fcTL", b"fdAT",
];

/// Keyword, then: not compressed, no language, no translated keyword.
const PNG_XMP_LABEL: &[u8] = b"XML:com.adobe.xmp\0\0\0\0\0";

/// How much of an XMP text is looked at.
const MAX_XMP: usize = 65536;

fn crc32(b: &[u8]) -> u32 {
    let step = |c: u32, _| if c & 1 == 1 { (c >> 1) ^ 0xedb8_8320 } else { c >> 1 };
    !b.iter().fold(u32::MAX, |c, byte| (0..8).fold(c ^ u32::from(*byte), step))
}

fn png_chunk(kind: &[u8], label: &[u8], data: &[u8]) -> Vec<u8> {
    let mut out = ((label.len() + data.len()) as u32).to_be_bytes().to_vec();
    out.extend([kind, label, data].concat());
    let crc = crc32(&out[4..]);
    out.extend(crc.to_be_bytes());
    out
}

fn strip_png(b: &[u8]) -> Res<Vec<u8>> {
    const DAMAGED: Refused = Refused("damaged PNG");
    let mut out = part(b, 0, 8).to_vec();
    let mut orientation = 1;
    let mut xmp = None;
    let mut first_data = None;
    let mut p = 8;
    while p + 12 <= b.len() {
        let end = be32(b, p)?.saturating_add(p + 12);
        if end > b.len() {
            return Err(DAMAGED);
        }
        let kind = part(b, p + 4, 4);
        let body = &b[p + 8..end - 4];
        match kind {
            b"eXIf" => orientation = read_orientation(without_exif_prefix(body)),
            b"iTXt" if xmp.is_none() => {
                xmp = body.strip_prefix(PNG_XMP_LABEL).and_then(|x| display_xmp(part(x, 0, MAX_XMP), None));
            }
            b"IDAT" => first_data = first_data.or(Some(out.len())),
            _ => {}
        }
        let required = kind[0] & 0x20 == 0; // upper-case first letter
        if required || PNG_KEEP.contains(&kind) {
            out.extend(&b[p..end]);
        }
        p = end;
        if kind == b"IEND" {
            break; // data after the image is dropped
        }
    }
    let first_data = first_data.ok_or(DAMAGED)?;
    let mut notes = xmp.map_or(Vec::new(), |x| png_chunk(b"iTXt", PNG_XMP_LABEL, x.as_bytes()));
    if orientation != 1 {
        notes.extend(png_chunk(b"eXIf", &[], &orientation_tiff(orientation)));
    }
    out.splice(first_data..first_data, notes);
    Ok(out)
}

// ── WebP ────────────────────────────────────────────────────────────

const DAMAGED_WEBP: Refused = Refused("damaged WebP");

/// Add a chunk with its size and the filler byte after an odd size. Nothing here
/// is bigger than the file it comes from, whose sizes have 32 bits.
fn push_riff(out: &mut Vec<u8>, kind: &[u8], body: &[u8]) {
    out.extend(kind);
    out.extend((body.len() as u32).to_le_bytes());
    out.extend(body);
    if body.len() % 2 == 1 {
        out.push(0);
    }
}

/// The chunk at `p` and the position after it.
fn riff_chunk(b: &[u8], p: usize) -> Res<(&[u8], &[u8], usize)> {
    let size = le32(b, p + 4)?;
    let body = b.get(p + 8..size.saturating_add(p + 8)).ok_or(DAMAGED_WEBP)?;
    Ok((part(b, p, 4), body, p + 8 + size + size % 2))
}

/// Keep only the image parts of an animation frame.
fn clean_frame(body: &[u8]) -> Res<Vec<u8>> {
    let mut out = part(body, 0, 16).to_vec();
    let mut p = 16;
    while p + 8 <= body.len() {
        let (kind, data, next) = riff_chunk(body, p)?;
        if matches!(kind, b"ALPH" | b"VP8 " | b"VP8L") {
            push_riff(&mut out, kind, data);
        }
        p = next;
    }
    Ok(out)
}

fn strip_webp(b: &[u8]) -> Res<Vec<u8>> {
    let limit = le32(b, 4)?.saturating_add(8).min(b.len());
    let mut out = part(b, 0, 12).to_vec();
    let mut flags_at = None;
    let mut orientation = 1;
    let mut xmp = None;
    let mut saw_image = false;
    let mut p = 12;
    while p + 8 <= limit {
        let (kind, body, next) = riff_chunk(b, p)?;
        match kind {
            b"XMP " if xmp.is_none() => xmp = display_xmp(part(body, 0, MAX_XMP), None),
            b"EXIF" => orientation = read_orientation(without_exif_prefix(body)),
            b"VP8X" => {
                if body.len() >= 10 {
                    flags_at = flags_at.or(Some(out.len() + 8));
                }
                push_riff(&mut out, kind, body);
            }
            b"ALPH" | b"ANIM" | b"ICCP" => push_riff(&mut out, kind, body),
            b"VP8 " | b"VP8L" => {
                saw_image = true;
                push_riff(&mut out, kind, body);
            }
            b"ANMF" => {
                saw_image = true;
                push_riff(&mut out, kind, &clean_frame(body)?);
            }
            _ => {}
        }
        p = next;
    }
    if !saw_image {
        return Err(DAMAGED_WEBP);
    }
    if let Some(at) = flags_at {
        out[at] &= !0x0c; // no EXIF, no XMP
        if orientation != 1 {
            out[at] |= 0x08;
            push_riff(&mut out, b"EXIF", &orientation_tiff(orientation));
        }
        if let Some(xmp) = xmp {
            out[at] |= 0x04;
            push_riff(&mut out, b"XMP ", xmp.as_bytes());
        }
    }
    let size = (out.len() - 8) as u32;
    out[4..8].copy_from_slice(&size.to_le_bytes());
    Ok(out)
}

// ── GIF ─────────────────────────────────────────────────────────────

/// Application blocks that matter for display: looping and colour profile.
const GIF_KEEP_APPS: &[&[u8]] = &[b"NETSCAPE2.0", b"ANIMEXTS1.0", b"ICCRGBG1012"];

fn strip_gif(b: &[u8]) -> Res<Vec<u8>> {
    const DAMAGED: Refused = Refused("damaged GIF");
    let palette = |flags: u8| if flags & 0x80 == 0 { 0 } else { 3 * (2usize << (flags & 7)) };
    let skip_sub_blocks = |mut at: usize| loop {
        let n = *b.get(at).ok_or(DAMAGED)?;
        at += 1 + usize::from(n);
        if n == 0 {
            return Ok(at);
        }
    };
    let mut p = 13 + palette(u8_at(b, 10)?);
    let mut out = b.get(..p).ok_or(DAMAGED)?.to_vec();
    let mut saw_image = false;
    while let Some(kind) = b.get(p) {
        let start = p;
        match kind {
            0x3b => break,
            0x00 => p += 1, // stray padding some encoders write
            0x2c => {
                p = skip_sub_blocks(p + 10 + palette(u8_at(b, p + 9)?) + 1)?;
                saw_image = true;
                out.extend(&b[start..p]);
            }
            0x21 => {
                let label = u8_at(b, p + 1)?;
                p = skip_sub_blocks(p + 2)?;
                let is_kept_app = || GIF_KEEP_APPS.contains(&part(b, start + 3, 11));
                if matches!(label, 0xf9 | 0x01) || (label == 0xff && is_kept_app()) {
                    out.extend(&b[start..p]);
                }
            }
            _ if saw_image => break, // unknown trailing data
            _ => return Err(DAMAGED),
        }
    }
    if !saw_image {
        return Err(DAMAGED);
    }
    out.push(0x3b);
    Ok(out)
}

// ── Public function ─────────────────────────────────────────────────

/// Return the file without private metadata (place, time, device, editing
/// history). The pixels are untouched. File types without a known metadata
/// format come back as they are ([`Cow::Borrowed`]), see the
/// [module documentation](self) for the list.
///
/// Call this before [`encrypt_file`](crate::media::encrypt_file): a node cannot
/// clean an encrypted file. [`OgmaraClient::upload_media`] does it on its own.
///
/// Large files take a moment; in async code, call it in
/// `tokio::task::spawn_blocking`.
///
/// # Errors
///
/// [`SdkError::MediaMetadata`] when the file is a photo or video that cannot be
/// cleaned (TIFF, camera raw, damaged). Do not upload it as it is.
///
/// [`OgmaraClient::upload_media`]: crate::OgmaraClient::upload_media
pub fn strip_media_metadata(file: &[u8]) -> Result<Cow<'_, [u8]>, SdkError> {
    let Some(format) = sniff(file) else { return Ok(Cow::Borrowed(file)) };
    let cleaned = match format {
        Format::Jpeg => strip_jpeg(file),
        Format::Png => strip_png(file),
        Format::Webp => strip_webp(file),
        Format::Gif => strip_gif(file),
        Format::Jxl => boxes::strip_jxl(file),
        Format::Bmff => boxes::strip_bmff(file),
        Format::Refused => Err(Refused("unsupported photo format")),
    };
    match cleaned {
        Ok(out) => Ok(Cow::Owned(out)),
        Err(Refused(reason)) => Err(SdkError::MediaMetadata(reason.into())),
    }
}
