//! Metadata removal for box based files: MP4, MOV, HEIC, AVIF, JPEG XL.
//!
//! MP4-like files are cleaned in place, because their tables hold file offsets.
//! Everything works by allowlist: known boxes stay, and media data stays only
//! where a kept track or image item refers to it. The rest is overwritten.

use std::collections::HashMap;
use std::sync::LazyLock;

use regex::bytes::Regex;

use super::xmp::{display_xmp, spherical_xml};
use super::{array, be16, be32, be64, part, u8_at, Refused, Res, MAX_XMP};

type Kind = [u8; 4];
type Kinds = &'static [&'static Kind];

/// Position of a box: its first byte, its content, and the byte after it.
#[derive(Clone, Copy)]
struct Area {
    kind: Kind,
    start: usize,
    body: usize,
    end: usize,
}

const DAMAGED: Refused = Refused("damaged file structure");

/// Far more parts than real files have; keeps crafted ones from using up the memory.
const MAX_PARTS: usize = 500_000;

/// Append to a list of file parts, refusing absurd amounts.
fn add_part<T>(list: &mut Vec<T>, item: T) -> Res<()> {
    if list.len() >= MAX_PARTS {
        return Err(DAMAGED);
    }
    list.push(item);
    Ok(())
}

// ── Recognition ─────────────────────────────────────────────────────

/// True when the file starts with a chain of boxes that leads to media.
pub(super) fn is_box_file(b: &[u8]) -> bool {
    let mut p = 0;
    while let Ok(kind) = array::<4>(b, p + 4) {
        if !kind.iter().all(|c| matches!(c, 0x20..=0x7e | 0xa9)) {
            return false;
        }
        if &kind == b"ftyp" {
            return true;
        }
        let size = match be32(b, p) {
            Ok(0) => b.len() - p,
            Ok(1) => be64(b, p + 8).unwrap_or(0),
            Ok(size) => size,
            Err(_) => 0,
        };
        let fits = size >= 8 && p.saturating_add(size) <= b.len();
        // A cut-off file still counts, a text with such a word in it does not.
        if matches!(&kind, b"moov" | b"moof" | b"mdat") && (fits || b[p] < 0x20) {
            return true;
        }
        if !fits {
            return false;
        }
        p += size;
    }
    false
}

// ── Box helpers ─────────────────────────────────────────────────────

/// List the boxes in `from..to`.
fn boxes(b: &[u8], from: usize, to: usize, top_level: bool) -> Res<Vec<Area>> {
    let mut out: Vec<Area> = Vec::new();
    let mut p = from;
    while p + 8 <= to {
        let kind = array(b, p + 4)?;
        let mut head = 8;
        let size = match be32(b, p)? {
            1 if p + 16 <= to => {
                head = 16;
                be64(b, p + 8)?
            }
            // QuickTime ends some lists with a zero; at the top it means "to the end".
            0 if !top_level => break,
            0 => to - p,
            size => size,
        };
        let mut end = p.saturating_add(size);
        if end > to && top_level && &kind == b"mdat" {
            end = to; // cut-off recording
        }
        if size < head || end > to {
            // Some cameras append their own data after a complete video; it is dropped.
            let has = |t: &Kind| out.iter().any(|x| &x.kind == t);
            if top_level && has(b"mdat") && (has(b"moov") || has(b"meta")) {
                break;
            }
            return Err(DAMAGED);
        }
        add_part(&mut out, Area { kind, start: p, body: p + head, end })?;
        p = end;
    }
    Ok(out)
}

/// Boxes inside a box, after `skip` bytes of its own data.
fn children(b: &[u8], parent: &Area, skip: usize) -> Res<Vec<Area>> {
    boxes(b, parent.body + skip, parent.end, false)
}

fn find(list: &[Area], kind: &Kind) -> Option<Area> {
    list.iter().find(|x| &x.kind == kind).copied()
}

/// Follow a path of box types down from `parent`.
fn descend(b: &[u8], parent: &Area, path: &[&Kind]) -> Res<Option<Area>> {
    let mut at = *parent;
    for kind in path {
        match find(&children(b, &at, 0)?, kind) {
            Some(next) => at = next,
            None => return Ok(None),
        }
    }
    Ok(Some(at))
}

/// End of the last box, or `empty` when there is none.
fn end_of(list: &[Area], empty: usize) -> usize {
    list.last().map_or(empty, |x| x.end)
}

/// Overwrite `from..to`, as far as it exists.
fn fill(out: &mut [u8], from: usize, to: usize, value: u8) {
    let to = to.min(out.len());
    if let Some(range) = out.get_mut(from..to) {
        range.fill(value);
    }
}

fn write(out: &mut [u8], at: usize, bytes: &[u8]) -> Res<()> {
    let end = at.saturating_add(bytes.len());
    out.get_mut(at..end).ok_or(DAMAGED)?.copy_from_slice(bytes);
    Ok(())
}

/// Turn a box into empty filler of the same size, so that no file offset moves.
fn blank(out: &mut [u8], x: &Area) {
    fill(out, x.body, x.end, 0);
    out[x.start + 4..x.start + 8].copy_from_slice(b"free");
}

/// Remove maker and name, keep the kind of track.
fn blank_handler_name(out: &mut [u8], hdlr: &Area) {
    fill(out, hdlr.body + 12, hdlr.end, 0);
}

fn is_filler(kind: &Kind) -> bool {
    matches!(kind, b"free" | b"skip" | b"wide")
}

// ── JPEG XL ─────────────────────────────────────────────────────────

pub(super) fn strip_jxl(b: &[u8]) -> Res<Vec<u8>> {
    let mut out = Vec::new();
    let mut saw_image = false;
    for x in boxes(b, 0, b.len(), true)? {
        let is_image = matches!(&x.kind, b"jxlc" | b"jxlp");
        if is_image || matches!(&x.kind, b"JXL " | b"ftyp" | b"jxll" | b"jxli") {
            out.extend(&b[x.start..x.end]);
        }
        saw_image |= is_image;
    }
    if saw_image {
        Ok(out)
    } else {
        Err(Refused("damaged JPEG XL"))
    }
}

// ── Media data ──────────────────────────────────────────────────────

/// Overwrites all media data, then brings back what is asked for.
struct MediaData<'a> {
    src: &'a [u8],
    out: Vec<u8>,
    /// The `mdat` and `idat` boxes in file order.
    areas: Vec<Area>,
    budget: usize,
    /// Told about every range that is brought back.
    text: Option<TextTrack>,
}

impl<'a> MediaData<'a> {
    fn new(src: &'a [u8], mut out: Vec<u8>, areas: Vec<Area>) -> Self {
        for a in &areas {
            fill(&mut out, a.body, a.end, 0);
        }
        // Real files use each byte about once; much more is a crafted table.
        Self { src, out, areas, budget: src.len().saturating_mul(8), text: None }
    }

    fn area_at(&self, offset: usize) -> Option<&Area> {
        let next = self.areas.partition_point(|a| a.end <= offset);
        self.areas.get(next).filter(|a| a.body <= offset)
    }

    /// Bring back a range; returns the number of bytes that exist.
    fn keep(&mut self, from: usize, length: usize) -> Res<usize> {
        if length == 0 {
            return Ok(0);
        }
        // The addition also bounds the number of calls.
        self.budget = self.budget.checked_sub(length.saturating_add(32)).ok_or(DAMAGED)?;
        let Some(area) = self.area_at(from) else {
            if from >= self.src.len() {
                return Ok(0); // cut-off file
            }
            return Err(DAMAGED); // would silently lose part of the video
        };
        let end = from.saturating_add(length).min(area.end);
        self.out[from..end].copy_from_slice(&self.src[from..end]);
        if let Some(text) = &mut self.text {
            text.see(&self.out, from, end)?;
        }
        Ok(end - from)
    }

    /// Bring back one picture without the notes in it.
    fn keep_sample(&mut self, from: usize, length: usize, nal: Option<NalFormat>) -> Res<()> {
        let present = self.keep(from, length)?;
        if let (Some(nal), true) = (nal, present > 0) {
            scrub_sample(&mut self.out, from, from + present, nal);
        }
        Ok(())
    }

    /// Replace overwritten data, filled up with spaces. Does nothing if `text`
    /// does not fit or the range is not media data. Call before [`Self::keep`].
    fn put(&mut self, from: usize, length: usize, text: &[u8]) {
        let end = from.saturating_add(length);
        if text.len() <= length && self.area_at(from).is_some_and(|a| end <= a.end) {
            self.out[from..end].fill(b' ');
            self.out[from..from + text.len()].copy_from_slice(text);
        }
    }
}

// ── Notes inside H.264 / H.265 streams ──────────────────────────────

#[derive(Clone, Copy)]
struct NalFormat {
    hevc: bool,
    length_size: usize,
}

/// Remove free-form notes (some cameras write GPS and time there) from one picture.
fn scrub_sample(out: &mut [u8], from: usize, end: usize, nal: NalFormat) {
    let mut p = from;
    while p + nal.length_size < end {
        let size = out[p..p + nal.length_size].iter().fold(0usize, |n, x| (n << 8) | usize::from(*x));
        p += nal.length_size;
        let stop = p.saturating_add(size).min(end);
        if nal.hevc && matches!((out[p] >> 1) & 0x3f, 39 | 40) {
            scrub_sei(out, p + 2, stop, true);
        } else if !nal.hevc && out[p] & 0x1f == 6 {
            scrub_sei(out, p + 1, stop, false);
        }
        p = stop;
    }
}

/// Reads a note byte by byte, stepping over the inserted 0x03 bytes.
struct SeiReader {
    p: usize,
    to: usize,
    zeros: usize,
}

impl SeiReader {
    fn next(&mut self, b: &[u8]) -> Option<u8> {
        if self.p < self.to && self.zeros >= 2 && b[self.p] == 3 {
            self.p += 1;
            self.zeros = 0;
        }
        if self.p >= self.to {
            return None;
        }
        let byte = b[self.p];
        self.zeros = if byte == 0 { self.zeros + 1 } else { 0 };
        self.p += 1;
        Some(byte)
    }

    fn number(&mut self, b: &[u8]) -> Option<usize> {
        let mut n = 0usize;
        loop {
            let byte = self.next(b)?;
            n = n.saturating_add(byte.into());
            if byte != 0xff {
                return Some(n);
            }
        }
    }
}

/// `to` must not be after the end of `out`.
fn scrub_sei(out: &mut [u8], from: usize, to: usize, hevc: bool) {
    let mut r = SeiReader { p: from, to, zeros: 0 };
    while r.p + 1 < to {
        // The last byte is the end mark.
        let (Some(kind), Some(size)) = (r.number(out), r.number(out)) else { return };
        let start = r.p;
        let mut head = [0u8; 7];
        for i in 0..size {
            let Some(byte) = r.next(out) else { break };
            if let Some(slot) = head.get_mut(i) {
                *slot = byte;
            }
        }
        // Registered notes stay when they matter for display: HDR10+ and captions.
        let display = head.starts_with(&[0xb5, 0, 0x3c]) || &head == b"\xb5\0\x31GA94";
        if kind == 5 || (kind == 4 && !display) || (hevc && kind == 136) {
            // Not zeros: those could look like the start of a picture. Inserted bytes
            // (00 00 03) stay in place so that the length remains right.
            let mut i = start;
            while i < r.p {
                if i + 2 < to && out[i..i + 3] == [0, 0, 3] {
                    i += 3;
                } else {
                    out[i] = 0xff;
                    i += 1;
                }
            }
            r.zeros = out[start..r.p].iter().rev().take_while(|x| **x == 0).count();
        }
    }
}

// ── Movies ──────────────────────────────────────────────────────────

const TOP_KEEP: Kinds =
    &[b"ftyp", b"styp", b"moov", b"mdat", b"moof", b"mfra", b"sidx", b"ssix", b"pdin", b"meta"];
const LINKS_KEEP: Kinds = &[b"auxl", b"vdep", b"cdep", b"chap", b"sbtl", b"subt", b"folw"];

/// What may stay inside a container. Everything else is blanked.
fn movie_keep(container: &Kind) -> Option<Kinds> {
    Some(match container {
        b"moov" => &[b"mvhd", b"trak", b"mvex", b"iods", b"ctab", b"clip"],
        b"trak" => &[b"tkhd", b"mdia", b"edts", b"tref", b"tapt", b"load", b"clip", b"matt"],
        b"tref" => LINKS_KEEP,
        b"mdia" => &[b"mdhd", b"hdlr", b"minf", b"elng"],
        b"minf" => &[b"vmhd", b"smhd", b"nmhd", b"sthd", b"gmhd", b"hdlr", b"dinf", b"stbl"],
        b"dinf" => &[b"dref"],
        b"stbl" => &[
            b"stsd", b"stts", b"ctts", b"cslg", b"stsc", b"stsz", b"stz2", b"stco", b"co64", b"stss", //
            b"stps", b"stsh", b"stdp", b"sdtp", b"sbgp", b"sgpd", b"subs", b"padb",
        ],
        b"mvex" => &[b"mehd", b"trex", b"trep", b"leva"],
        b"edts" => &[b"elst"],
        b"tapt" => &[b"clef", b"prof", b"enof"],
        b"clip" => &[b"crgn"],
        b"matt" => &[b"kmat"],
        b"gmhd" => &[b"gmin", b"text"],
        b"mfra" => &[b"tfra", b"mfro"],
        b"traf" => &[b"tfhd", b"tfdt", b"trun", b"sdtp", b"sbgp", b"sgpd", b"subs"],
        _ => return None,
    })
}

/// Decoder settings and display hints inside a sample description.
const CODEC_KEEP: Kinds = &[
    b"avcC", b"hvcC", b"lhvC", b"av1C", b"vpcC", b"vvcC", b"dvcC", b"dvvC", b"dvwC", b"esds", b"glbl", //
    b"d263", b"damr", b"colr", b"pasp", b"clap", b"fiel", b"gama", b"btrt", b"mdcv", b"clli", b"cclv", //
    b"amve", b"SmDm", b"CoLL", b"ccst", b"auxi", b"apvC", b"evcC", b"hvcE", b"avcE", b"SMI ", b"sv3d", //
    b"st3d", b"vexu", b"hfov", b"wave", b"chan", b"chnl", b"srat", b"pcmC", b"SA3D", b"dOps", b"dfLa", //
    b"dac3", b"dec3", b"dac4", b"alac", b"dapa", b"mhaC", b"mhaP", b"dmlp", b"ddts", b"udts", b"iacb", //
    b"wfex",
];

/// What a track holds. Any other track goes: sensor data, and time codes, which
/// often hold the clock time.
#[derive(Clone, Copy, PartialEq)]
enum TrackKind {
    Picture,
    Sound,
    /// Subtitles and chapters. They stay unless they hold camera data.
    Text,
}

fn track_kind(b: &[u8], trak: &Area) -> Res<Option<TrackKind>> {
    let Some(hdlr) = descend(b, trak, &[b"mdia", b"hdlr"])? else { return Ok(None) };
    if hdlr.body + 12 > hdlr.end {
        return Ok(None);
    }
    Ok(match part(b, hdlr.body + 8, 4) {
        b"vide" | b"pict" | b"auxv" => Some(TrackKind::Picture),
        b"soun" => Some(TrackKind::Sound),
        b"text" | b"sbtl" | b"subt" | b"clcp" => Some(TrackKind::Text),
        _ => None,
    })
}

/// Coordinates or a full recording time, the way drones, dashcams and cameras write
/// them into subtitles. Ordinary sentences with numbers or dates must not match.
/// Works on bytes: `\xc2` and `\xe2\x80` start the UTF-8 form of a degree and a minute sign.
static CAMERA_TEXT: LazyLock<Regex> = LazyLock::new(|| {
    let patterns = [
        // GPS (13.4050, ...), [latitude: 52.52], GPS(E: 13.4050
        r"(?:^|[^a-z])(?:gps|gnss|lat|latitude|lon|lng|longitude)[^a-z0-9]{0,6}(?:[NSEW][: ]{0,2})?[-+]?\d{1,3}\.\d{2}",
        r"(?:^|[^a-z])(?:home|long)[^a-z0-9]{0,6}[-+]?\d{1,3}\.\d{4}",
        // 52.520008, 13.404954 and N52.520008 E013.404954
        r"\d{1,3}\.\d{4,12}[NSEW]?[,;/ ]{1,3}(?:[EWNS][: ]{0,2})?[-+]?\d{1,3}\.\d{4}",
        // +52.5200+013.4050/
        r"[-+]\d{2}\.\d{2,12}[-+]\d{3}\.\d{2}",
        // GPS receiver sentences: $GPRMC, or 4529.87489,N,
        r"(?:^|[^a-z])G[A-Z](?:RMC|GGA),",
        r"\d{4,5}\.\d{2,8},[NSEW](?:,|$)",
        // lat=52,520008
        r"(?:^|[^a-z])(?:gps|gnss|lat|latitude|lon|lng|longitude)[^a-z0-9]{0,6}(?:[NSEW][: ]{0,2})?[-+]?\d{1,3},\d{4}",
        // 52.520008°
        r"\d{1,3}\.\d{4,12} ?[\xc2\xe2]?\xb0",
        // 2024-05-01 14:37:21 and 01/05/2024 14:37:21
        r"(?:19|20)\d\d[-./:]\d\d?[-./:]\d\d?[ T,]{1,3}\d\d?:\d\d:\d\d",
        r"\d\d?[-./]\d\d?[-./](?:19|20)\d\d[ T,]{1,3}\d\d?:\d\d:\d\d",
        // 20240501 143721
        r"(?:^|[^0-9])(?:19|20)\d\d[01]\d[0-3]\d[ T_][0-2]\d[0-5]\d[0-5]\d(?:[^0-9]|$)",
    ];
    // Degrees and minutes. A temperature with a baking time ("180° 20'") looks the same, so
    // seconds, N or S, or decimal minutes have to follow. Not E or W, and upper case only:
    // those are words.
    let minute = r"(?:'|\xe2\x80[\x98\x99\xb2]|\xc2?\xb4)";
    let second = format!(r#"(?:"|\xe2\x80[\x9d\xb3]|{minute}{minute})"#);
    let start = r"\d{1,3}(?:\xc2?[\xb0\xba]|\xcb\x9a| ?deg) ?\d{1,2}";
    let degrees = [
        // 52°31'12.5" and 52°31.2' N
        format!(
            r"{start}(?:[.,]\d{{1,8}})? ?{minute} ?(?:\d{{1,2}}(?:[.,]\d{{1,8}})? ?{second}|[NS](?:[^A-Za-z]|$))"
        ),
        // N 52°31'
        format!(r"(?:^|[^A-Za-z])[NS][: ]{{0,2}}{start}(?:[.,]\d{{1,8}})? ?{minute}"),
        // 52°31.20' and N52° 31.205
        format!(r"{start}[.,]\d{{2,8}} ?{minute}"),
        format!(r"(?:^|[^A-Za-z])[NS][: ]{{0,2}}{start}[.,]\d{{3,8}}"),
    ];
    let pattern = format!("(?-u)(?i:{})|{}", patterns.join("|"), degrees.join("|"));
    Regex::new(&pattern).expect("fixed pattern, covered by tests")
});

/// Remembers what a subtitle track says, to decide whether it is camera data.
#[derive(Default)]
struct TextTrack {
    ranges: Vec<(usize, usize)>,
    is_camera_data: bool,
}

impl TextTrack {
    /// Look at one subtitle.
    fn see(&mut self, b: &[u8], from: usize, end: usize) -> Res<()> {
        add_part(&mut self.ranges, (from, end))?;
        // Most formats start with the length of the text, which must not be read as a letter.
        let size = end - from;
        let has_length = size >= 2 && be16(b, from)? <= size - 2;
        let start = if has_length { from + 2 } else { from };
        for at in (start..end).step_by(4000) {
            if self.is_camera_data {
                break;
            }
            // Overlapping pieces; dropping zeros also covers UTF-16.
            let mut text = b[at..end.min(at + 4200)].to_vec();
            text.retain(|c| *c != 0);
            self.is_camera_data = CAMERA_TEXT.is_match(&text);
        }
        Ok(())
    }

    fn erase(&self, out: &mut [u8]) {
        for (from, end) in &self.ranges {
            fill(out, *from, *end, 0);
        }
    }
}

/// A kept track.
struct Track {
    /// Stream format of each sample description.
    formats: Vec<Option<NalFormat>>,
    text: Option<TextTrack>,
}

/// Defaults for fragments; needed for removed tracks too, to find the data of the next one.
#[derive(Clone, Copy)]
struct FragmentDefaults {
    description: usize,
    size: usize,
}

#[derive(Default)]
struct Movie {
    tracks: HashMap<usize, Track>,
    defaults: HashMap<usize, FragmentDefaults>,
}

pub(super) fn strip_bmff(b: &[u8]) -> Res<Vec<u8>> {
    if part(b, 4, 4) == b"ftyp" && part(b, 8, 4) == b"crx " {
        return Err(Refused("camera raw file"));
    }
    let top = boxes(b, 0, b.len(), true)?;
    // Bytes after the last box are not part of the media.
    let src = &b[..end_of(&top, 0)];
    let mut image_metas = top.iter().filter(|x| &x.kind == b"meta" && is_image_meta(src, x));
    let image_meta = image_metas.next();
    if image_metas.next().is_some() {
        return Err(DAMAGED); // the format allows one
    }
    let mut areas: Vec<Area> = top.iter().filter(|x| &x.kind == b"mdat").copied().collect();
    if let Some(meta) = image_meta {
        areas.extend(children(src, meta, 4)?.iter().filter(|x| &x.kind == b"idat"));
    }
    areas.sort_by_key(|x| x.start);
    let mut data = MediaData::new(src, src.to_vec(), areas);

    // Notes for removed items are written first, kept data always wins.
    if let Some(meta) = image_meta {
        for (from, length, nal) in strip_image_meta(&mut data, meta)? {
            data.keep_sample(from, length, nal)?;
        }
    }

    let mut movie = Movie::default();
    let mut saw_movie = false;
    for x in &top {
        if &x.kind == b"moov" {
            saw_movie = true;
            strip_movie(&mut data, x, &mut movie)?;
        } else if &x.kind == b"mfra" && children(&data.out, x, 0).is_ok() {
            clean_container(&mut data.out, x, None, &movie.tracks)?;
        } else if is_filler(&x.kind) {
            fill(&mut data.out, x.body, x.end, 0); // can hide leftovers of an edit
        } else if !TOP_KEEP.contains(&&x.kind)
            || &x.kind == b"mfra"
            || (&x.kind == b"meta" && image_meta.map(|m| m.start) != Some(x.start))
        {
            blank(&mut data.out, x);
        }
    }
    if !saw_movie && image_meta.is_none() {
        return Err(DAMAGED);
    }
    for x in top.iter().filter(|x| &x.kind == b"moof") {
        strip_fragment(&mut data, x, &mut movie)?;
    }
    // In a fragmented file the texts are known only now; erased ones show as empty.
    for text in movie.tracks.values().filter_map(|x| x.text.as_ref()) {
        if text.is_camera_data {
            text.erase(&mut data.out);
        }
    }
    Ok(data.out)
}

fn strip_movie(data: &mut MediaData, moov: &Area, movie: &mut Movie) -> Res<()> {
    let parts = children(&data.out, moov, 0)?;
    if find(&parts, b"cmov").is_some() {
        return Err(Refused("compressed movie header"));
    }
    for trak in parts.iter().filter(|x| &x.kind == b"trak") {
        let Some(kind) = track_kind(&data.out, trak)? else {
            blank(&mut data.out, trak);
            continue;
        };
        let tkhd = descend(&data.out, trak, &[b"tkhd"])?.ok_or(DAMAGED)?;
        let stbl = descend(&data.out, trak, &[b"mdia", b"minf", b"stbl"])?.ok_or(DAMAGED)?;
        let formats = if kind == TrackKind::Picture { nal_formats(&data.out, &stbl)? } else { Vec::new() };
        data.text = (kind == TrackKind::Text).then(TextTrack::default);
        keep_samples(data, &stbl, kind, &formats)?;
        let text = data.text.take();
        if let Some(text) = text.as_ref().filter(|x| x.is_camera_data) {
            text.erase(&mut data.out);
            blank(&mut data.out, trak);
            continue;
        }
        let id_at = tkhd.body + if u8_at(&data.out, tkhd.body)? == 1 { 20 } else { 12 };
        movie.tracks.insert(be32(&data.out, id_at)?, Track { formats, text });
    }
    if let Some(mvex) = find(&parts, b"mvex") {
        for trex in children(&data.out, &mvex, 0)? {
            if &trex.kind != b"trex" || trex.body + 24 > trex.end {
                continue;
            }
            let field = |at| be32(&data.out, trex.body + at);
            movie.defaults.insert(field(4)?, FragmentDefaults { description: field(8)?, size: field(16)? });
        }
    }
    clean_container(&mut data.out, moov, None, &movie.tracks)
}

/// Blank everything private in a container and the containers below it.
fn clean_container(
    out: &mut [u8],
    parent: &Area,
    kind: Option<TrackKind>,
    tracks: &HashMap<usize, Track>,
) -> Res<()> {
    let keep = movie_keep(&parent.kind).unwrap_or(&[]);
    let parts = children(out, parent, 0)?;
    // Whatever follows an early end of the list is not part of it.
    fill(out, end_of(&parts, parent.body), parent.end, 0);
    for x in &parts {
        match (&parent.kind, &x.kind) {
            (_, k) if is_filler(k) => fill(out, x.body, x.end, 0),
            (b"trak", b"uuid") if clean_spherical(out, x) => {}
            (b"moov", b"udta") if keep_chapters(out, x) => {}
            (_, k) if !keep.contains(&k) => blank(out, x),
            (b"tref", _) => {
                if !links_to_kept(out, x, tracks)? {
                    blank(out, x);
                }
            }
            (_, b"mvhd" | b"tkhd" | b"mdhd") => {
                // Creation and modification time, 32 or 64 bit each.
                let end = x.body + 4 + if out.get(x.body) == Some(&1) { 16 } else { 8 };
                if end > x.end {
                    return Err(DAMAGED);
                }
                fill(out, x.body + 4, end, 0);
            }
            (_, b"hdlr") => blank_handler_name(out, x),
            (_, b"dref") => clean_data_references(out, x)?,
            (_, b"stsd") => {
                let entries = children(out, x, 8)?;
                fill(out, end_of(&entries, x.body + 8), x.end, 0);
                for entry in &entries {
                    clean_sample_entry(out, entry, kind)?;
                }
            }
            (_, b"tref") => {
                let mut any = false;
                for link in children(out, x, 0)? {
                    any = any || (LINKS_KEEP.contains(&&link.kind) && links_to_kept(out, &link, tracks)?);
                }
                if any {
                    clean_container(out, x, kind, tracks)?;
                } else {
                    blank(out, x); // an empty list is not allowed
                }
            }
            (_, b"trak") => {
                let kind = track_kind(out, x)?;
                clean_container(out, x, kind, tracks)?;
            }
            // Display hints a movie can do without; damaged ones do not refuse the file.
            (_, b"edts" | b"tapt" | b"clip" | b"matt" | b"gmhd") if children(out, x, 0).is_err() => blank(out, x),
            (_, k) if movie_keep(k).is_some() => clean_container(out, x, kind, tracks)?,
            _ => {}
        }
    }
    Ok(())
}

/// "In this file", without the path on the computer it was made with.
fn clean_data_references(out: &mut [u8], dref: &Area) -> Res<()> {
    let entries = children(out, dref, 8)?;
    fill(out, end_of(&entries, dref.body + 8), dref.end, 0);
    for entry in entries {
        if entry.body + 4 > entry.end {
            return Err(DAMAGED);
        }
        write(out, entry.body, &[0, 0, 0, 1])?;
        fill(out, entry.body + 4, entry.end, 0);
    }
    Ok(())
}

/// Move links to removed tracks out of the way; false if none is left.
fn links_to_kept(out: &mut [u8], link: &Area, tracks: &HashMap<usize, Track>) -> Res<bool> {
    let mut to = link.body;
    let mut p = link.body;
    while p + 4 <= link.end {
        let id: [u8; 4] = array(out, p)?;
        if tracks.contains_key(&(u32::from_be_bytes(id) as usize)) {
            write(out, to, &id)?;
            to += 4;
        }
        p += 4;
    }
    fill(out, to, link.end, 0); // 0 marks an unused entry
    Ok(to > link.body)
}

/// Keep the chapter list of `udta` and nothing else. False if there is none, or it holds camera data.
fn keep_chapters(out: &mut [u8], udta: &Area) -> bool {
    let Ok(parts) = children(out, udta, 0) else { return false }; // not a list of boxes
    let Some(list) = find(&parts, b"chpl") else { return false };
    let size = list.end - list.body;
    if size > 65536 || CAMERA_TEXT.is_match(part(out, list.body, size)) {
        return false;
    }
    fill(out, end_of(&parts, udta.body), udta.end, 0);
    for x in parts.iter().filter(|x| x.start != list.start) {
        blank(out, x);
    }
    true
}

const SPHERICAL_ID: &[u8] = b"\xff\xcc\x82\x63\xf8\x55\x4a\x93\x88\x14\x58\x7a\x02\x52\x1f\xdd";

/// Rewrite the 360-degree note of a video with its display values only. False if it is none.
fn clean_spherical(out: &mut [u8], x: &Area) -> bool {
    let Some(xml) = out[x.body..x.end].strip_prefix(SPHERICAL_ID) else { return false };
    let Some(text) = spherical_xml(part(xml, 0, MAX_XMP)) else { return false };
    let from = x.body + SPHERICAL_ID.len();
    if from + text.len() > x.end {
        return false;
    }
    fill(out, from, x.end, b' ');
    out[from..from + text.len()].copy_from_slice(text.as_bytes());
    true
}

/// The boxes inside a sample description entry; its fixed part depends on the version.
fn entry_children(b: &[u8], entry: &Area, kind: Option<TrackKind>) -> Res<Vec<Area>> {
    let mut at = entry.start + 86;
    if kind == Some(TrackKind::Sound) {
        let version = if entry.start + 18 <= entry.end { be16(b, entry.start + 16)? } else { 0 };
        at = entry.start
            + match version {
                // MP4 writers use version 1 without the QuickTime fields.
                1 if CODEC_KEEP.iter().any(|x| part(b, entry.start + 40, 4) == *x) => 36,
                1 => 52,
                2 => 72,
                _ => 36,
            };
    } else if entry.start + 94 <= entry.end {
        // QuickTime videos with up to 256 colours can have their palette first.
        let field = |at| be16(b, entry.start + at);
        let colours = field(92)? + 1;
        let after = entry.start + 94 + colours * 8;
        if field(84)? == 0 && field(82)? & 31 <= 8 && colours <= 256 && after <= entry.end {
            at = after;
        }
    }
    boxes(b, at, entry.end, false)
}

fn clean_sample_entry(out: &mut [u8], entry: &Area, kind: Option<TrackKind>) -> Res<()> {
    if kind == Some(TrackKind::Text) {
        return Ok(()); // fonts and styles
    }
    let parts = entry_children(out, entry, kind)?;
    // Without boxes the rest may be settings of an old format, so it stays.
    fill(out, end_of(&parts, entry.end), entry.end, 0);
    for x in &parts {
        if !CODEC_KEEP.contains(&&x.kind) {
            blank(out, x);
        } else if matches!(&x.kind, b"hvcC" | b"lhvC") {
            scrub_decoder_settings(out, x)?;
        }
    }
    // Compressor name, often the camera model.
    if kind != Some(TrackKind::Sound) && entry.start + 86 <= entry.end {
        fill(out, entry.start + 50, entry.start + 82, 0);
    }
    Ok(())
}

/// Stream format of each sample description; clips joined into one file can differ.
fn nal_formats(b: &[u8], stbl: &Area) -> Res<Vec<Option<NalFormat>>> {
    let Some(stsd) = descend(b, stbl, &[b"stsd"])? else { return Ok(Vec::new()) };
    let format = |entry: &Area| {
        for x in entry_children(b, entry, Some(TrackKind::Picture))? {
            let length_size = |at| Ok(usize::from(u8_at(b, x.body + at)? & 3) + 1);
            if &x.kind == b"avcC" && x.body + 5 <= x.end {
                return Ok(Some(NalFormat { hevc: false, length_size: length_size(4)? }));
            }
            if &x.kind == b"hvcC" && x.body + 22 <= x.end {
                return Ok(Some(NalFormat { hevc: true, length_size: length_size(21)? }));
            }
        }
        Ok(None)
    };
    children(b, &stsd, 8)?.iter().map(format).collect()
}

/// Remove the notes that H.265 encoders put next to the decoder settings.
fn scrub_decoder_settings(out: &mut [u8], x: &Area) -> Res<()> {
    let mut p = x.body + if &x.kind == b"hvcC" { 22 } else { 5 };
    if p >= x.end {
        return Ok(());
    }
    let lists = u8_at(out, p)?;
    p += 1;
    for _ in 0..lists {
        if p + 3 > x.end {
            break;
        }
        let kind = u8_at(out, p)? & 0x3f;
        let count = be16(out, p + 1)?;
        p += 3;
        for _ in 0..count {
            if p + 2 > x.end {
                break;
            }
            let stop = (p + 2 + be16(out, p)?).min(x.end);
            if matches!(kind, 39 | 40) {
                scrub_sei(out, p + 4, stop, true);
            }
            p = stop;
        }
    }
    Ok(())
}

/// Entry of a sample description, counted from 1; a number out of range means the first one.
fn described_by<T: Copy>(list: &[Option<T>], number: usize) -> Option<T> {
    let entry = number.checked_sub(1).and_then(|i| list.get(i));
    entry.or(list.first()).copied().flatten()
}

/// Bring back the samples listed in a track's own table.
fn keep_samples(data: &mut MediaData, stbl: &Area, kind: TrackKind, formats: &[Option<NalFormat>]) -> Res<()> {
    let parts = children(&data.out, stbl, 0)?;
    let stsz = find(&parts, b"stsz").or(find(&parts, b"stz2"));
    let stsc = find(&parts, b"stsc");
    let stco = find(&parts, b"stco").or(find(&parts, b"co64"));
    let (stsz, stsc, stco) = match (stsz, stsc, stco) {
        (Some(a), Some(b), Some(c)) => (a, b, c),
        // A fragmented file may leave the tables out; it has its samples elsewhere.
        (None, None, None) => return Ok(()),
        _ => return Err(DAMAGED),
    };
    if stsz.body + 12 > stsz.end || stsc.body + 8 > stsc.end || stco.body + 8 > stco.end {
        return Err(DAMAGED);
    }
    // The tables are outside the media data, so the original can be read.
    let b = data.src;
    let compact = &stsz.kind == b"stz2";
    let bits = if compact { usize::from(u8_at(b, stsz.body + 7)?) } else { 32 };
    if !matches!(bits, 4 | 8 | 16 | 32) {
        return Err(DAMAGED);
    }
    let fixed = if compact { 0 } else { be32(b, stsz.body + 4)? };
    let samples = be32(b, stsz.body + 8)?;
    let runs = be32(b, stsc.body + 4)?;
    let chunks = be32(b, stco.body + 4)?;
    let wide = if &stco.kind == b"co64" { 8 } else { 4 };
    let fits = |x: &Area, head: usize, count: usize, bits: usize| {
        count.saturating_mul(bits).div_ceil(8) <= x.end - x.body - head
    };
    if (fixed == 0 && !fits(&stsz, 12, samples, bits))
        || !fits(&stsc, 8, runs, 96)
        || !fits(&stco, 8, chunks, wide * 8)
        || (samples > 0 && chunks > 0 && runs == 0)
    {
        return Err(DAMAGED);
    }
    let size_of = |i: usize| -> Res<usize> {
        let at = stsz.body + 12;
        match bits {
            32 => be32(b, at + i * 4),
            16 => be16(b, at + i * 2),
            8 => Ok(u8_at(b, at + i)?.into()),
            _ => Ok(usize::from(u8_at(b, at + i / 2)? >> (4 - i % 2 * 4) & 15)),
        }
    };
    let mut sounds = Vec::new();
    if let (true, TrackKind::Sound, Some(stsd)) = (fixed > 0, kind, find(&parts, b"stsd")) {
        for entry in children(b, &stsd, 8)? {
            sounds.push(sound_packets(b, &entry, fixed)?);
        }
    }

    let mut sample = 0;
    let mut run = 0;
    for c in 0..chunks {
        if sample >= samples {
            break;
        }
        while run + 1 < runs && be32(b, stsc.body + 8 + (run + 1) * 12)? <= c + 1 {
            run += 1;
        }
        let run_at = stsc.body + 8 + run * 12;
        let count = be32(b, run_at + 4)?.min(samples - sample);
        let description = be32(b, run_at + 8)?;
        let nal = described_by(formats, description);
        let at = stco.body + 8 + c * wide;
        let mut offset = if wide == 8 { be64(b, at)? } else { be32(b, at)? };
        if nal.is_some() || kind == TrackKind::Text {
            // Subtitles are looked at one by one.
            for i in 0..count {
                let size = if fixed > 0 { fixed } else { size_of(sample + i)? };
                data.keep_sample(offset, size, nal)?;
                offset = offset.saturating_add(size);
            }
        } else if fixed > 0 {
            let real = described_by(&sounds, description).map_or(0, |x| x.bytes(count));
            data.keep(offset, fixed.saturating_mul(count).max(real))?;
        } else {
            let mut length = 0usize;
            for i in 0..count {
                length = length.saturating_add(size_of(sample + i)?);
            }
            data.keep(offset, length)?;
        }
        sample += count;
    }
    Ok(())
}

/// How uncompressed sound is packed.
#[derive(Clone, Copy)]
struct Packets {
    samples: usize,
    bytes: usize,
}

impl Packets {
    /// Byte length of `n` samples.
    fn bytes(self, n: usize) -> usize {
        n.div_ceil(self.samples).saturating_mul(self.bytes)
    }
}

/// QuickTime may give a sample size of 1 for uncompressed sound; the real size is
/// in the sample description. `None`: the given size is right.
fn sound_packets(b: &[u8], entry: &Area, fixed: usize) -> Res<Option<Packets>> {
    let at = entry.start;
    if at + 36 > entry.end {
        return Ok(None);
    }
    let packets = match be16(b, at + 16)? {
        1 if at + 52 <= entry.end => (be32(b, at + 36)?, be32(b, at + 44)?),
        2 if at + 72 <= entry.end => (be32(b, at + 68)?, be32(b, at + 64)?),
        _ => (0, 0),
    };
    if packets.0 > 0 {
        return Ok(Some(Packets { samples: packets.0, bytes: packets.1 }));
    }
    let channels = be16(b, at + 24)?;
    let word = be16(b, at + 26)?.div_ceil(8);
    let (samples, bytes) = match &entry.kind {
        b"alaw" | b"ulaw" => (1, 1),
        b"raw " | b"NONE" | b"twos" | b"sowt" | b"lpcm" => (1, word),
        b"in24" => (1, 3),
        b"in32" | b"fl32" => (1, 4),
        b"fl64" => (1, 8),
        b"ima4" => (64, 34),
        // MP4 sound: the sample size is right and covers all channels.
        b"ipcm" | b"fpcm" => return Ok(None),
        // Rather refuse than cut the sound without a word.
        _ if fixed == 1 => return Err(Refused("unknown sound format")),
        _ => return Ok(None),
    };
    Ok(Some(Packets { samples, bytes: bytes * channels }))
}

/// Clean one fragment and bring back the samples of its kept tracks.
fn strip_fragment(data: &mut MediaData, moof: &Area, movie: &mut Movie) -> Res<()> {
    let mut previous_end = moof.start;
    let fragments = children(&data.out, moof, 0)?;
    fill(&mut data.out, end_of(&fragments, moof.body), moof.end, 0);
    for x in fragments {
        if is_filler(&x.kind) {
            fill(&mut data.out, x.body, x.end, 0);
            continue;
        }
        if &x.kind == b"mfhd" {
            continue;
        }
        if &x.kind != b"traf" {
            blank(&mut data.out, &x);
            continue;
        }
        // Outside the media data, so the original can be read.
        let b = data.src;
        let parts = children(b, &x, 0)?;
        let tfhd = find(&parts, b"tfhd").filter(|t| t.body + 8 <= t.end).ok_or(DAMAGED)?;
        let flags = be32(b, tfhd.body)?;
        let id = be32(b, tfhd.body + 4)?;
        let FragmentDefaults { mut description, size: mut default_size } =
            movie.defaults.get(&id).copied().unwrap_or(FragmentDefaults { description: 1, size: 0 });
        let mut p = tfhd.body + 8;
        let mut base = if flags & 0x20000 != 0 { moof.start } else { previous_end };
        if flags & 0x1 != 0 {
            base = be64(b, p)?;
            p += 8;
        }
        if flags & 0x2 != 0 {
            description = be32(b, p)?;
            p += 4;
        }
        if flags & 0x8 != 0 {
            p += 4;
        }
        if flags & 0x10 != 0 {
            default_size = be32(b, p)?;
            p += 4;
        }
        if p > tfhd.end {
            return Err(DAMAGED);
        }
        let track = movie.tracks.get_mut(&id);
        let is_kept = track.is_some();
        let nal = track.as_ref().and_then(|t| described_by(&t.formats, description));
        data.text = track.and_then(|t| t.text.take());

        let mut at = base;
        for trun in parts.iter().filter(|t| &t.kind == b"trun") {
            if trun.body + 8 > trun.end {
                return Err(DAMAGED);
            }
            let f = be32(b, trun.body)?;
            let count = be32(b, trun.body + 4)?;
            let mut q = trun.body + 8;
            if f & 0x1 != 0 {
                let delta = i32::from_be_bytes(array(b, q)?) as isize;
                at = base.checked_add_signed(delta).ok_or(DAMAGED)?;
                q += 4;
            }
            if f & 0x4 != 0 {
                q += 4;
            }
            let size_at = if f & 0x100 != 0 { 4 } else { 0 };
            let fields = [0x100, 0x200, 0x400, 0x800].iter().filter(|x| f & **x != 0).count();
            let stride = fields * 4;
            if count.saturating_mul(stride).saturating_add(q) > trun.end {
                return Err(DAMAGED);
            }
            if f & 0x200 != 0 {
                for i in 0..count {
                    let size = be32(b, q + i * stride + size_at)?;
                    if is_kept {
                        data.keep_sample(at, size, nal)?;
                    }
                    at = at.saturating_add(size);
                }
            } else if (nal.is_some() || data.text.is_some()) && default_size > 0 {
                for _ in 0..count {
                    data.keep_sample(at, default_size, nal)?;
                    at = at.saturating_add(default_size);
                }
            } else {
                let length = count.saturating_mul(default_size);
                if is_kept {
                    data.keep(at, length)?;
                }
                at = at.saturating_add(length);
            }
        }
        previous_end = at;
        let text = data.text.take();
        if let Some(track) = movie.tracks.get_mut(&id) {
            track.text = text;
            clean_container(&mut data.out, &x, None, &movie.tracks)?;
        } else {
            blank(&mut data.out, &x);
        }
    }
    Ok(())
}

// ── HEIC and AVIF ───────────────────────────────────────────────────

const IMAGE_KEEP: Kinds =
    &[b"hdlr", b"dinf", b"pitm", b"iloc", b"iinf", b"iprp", b"iref", b"idat", b"grpl"];
/// Items that are pictures or build one from others.
const ITEM_KEEP: Kinds = &[
    b"hvc1", b"hev1", b"lhv1", b"hvt1", b"av01", b"avc1", b"vvc1", b"evc1", b"jpeg", b"j2k1", b"unci", //
    b"grid", b"iovl", b"iden", b"tmap", b"tili", b"mski",
];
const PROPERTY_KEEP: Kinds = &[
    b"hvcC", b"lhvC", b"av1C", b"avcC", b"vvcC", b"evcC", b"jpgC", b"j2kH", b"cmpd", b"uncC", b"cmpC", //
    b"icef", b"tilC", b"ispe", b"pixi", b"colr", b"pasp", b"clap", b"irot", b"imir", b"iscl", b"rloc", //
    b"rref", b"auxC", b"lsel", b"a1op", b"a1lx", b"tols", b"oinf", b"clli", b"mdcv", b"cclv", b"amve", //
    b"reve", b"ndwt", b"mskC",
];
/// Portrait photos have several, one per depth map or mask; reading thousands takes too long.
const MAX_TEXT_ITEMS: usize = 64;
const XMP_TYPE: &[u8] = b"application/rdf+xml\0";
/// Offset field, TIFF header, directory without entries.
const EMPTY_EXIF_ITEM: &[u8] = &[0, 0, 0, 0, 0x4d, 0x4d, 0, 0x2a, 0, 0, 0, 8, 0, 0, 0, 0, 0, 0];

fn is_image_meta(b: &[u8], meta: &Area) -> bool {
    // QuickTime writes this box without the version field; it holds no picture then.
    let Ok(parts) = children(b, meta, 4) else { return false };
    find(&parts, b"hdlr").is_some_and(|x| x.body + 12 <= x.end && part(b, x.body + 8, 4) == b"pict")
}

/// Media data that belongs to a picture: position, length, and format if notes can be in it.
type Range = (usize, usize, Option<NalFormat>);

/// Clean the image index. Returns where the data of the kept items is.
/// Orientation is stored in the index and stays.
fn strip_image_meta(data: &mut MediaData, meta: &Area) -> Res<Vec<Range>> {
    const BAD: Refused = Refused("damaged image index");
    let out = &mut data.out;
    let parts = children(out, meta, 4)?;
    fill(out, end_of(&parts, meta.body + 4), meta.end, 0);
    let mut hevc = None;
    for x in &parts {
        if is_filler(&x.kind) {
            fill(out, x.body, x.end, 0);
        } else if !IMAGE_KEEP.contains(&&x.kind) {
            blank(out, x);
        } else if &x.kind == b"hdlr" {
            blank_handler_name(out, x);
        } else if &x.kind == b"dinf" {
            let entries = children(out, x, 0)?;
            fill(out, end_of(&entries, x.body), x.end, 0);
            for entry in entries {
                if &entry.kind == b"dref" {
                    clean_data_references(out, &entry)?;
                } else {
                    blank(out, &entry);
                }
            }
        } else if &x.kind == b"iprp" {
            let lists = children(out, x, 0)?;
            fill(out, end_of(&lists, x.body), x.end, 0);
            for ipco in &lists {
                if &ipco.kind != b"ipco" {
                    if &ipco.kind != b"ipma" {
                        blank(out, ipco);
                    }
                    continue;
                }
                let props = children(out, ipco, 0)?;
                fill(out, end_of(&props, ipco.body), ipco.end, 0);
                for prop in props {
                    // Properties are referenced by position, so the box itself stays.
                    if !PROPERTY_KEEP.contains(&&prop.kind) {
                        fill(out, prop.body, prop.end, 0);
                    } else if &prop.kind == b"hvcC" && prop.body + 22 <= prop.end {
                        let length_size = usize::from(u8_at(out, prop.body + 21)? & 3) + 1;
                        hevc = hevc.or(Some(NalFormat { hevc: true, length_size }));
                        scrub_decoder_settings(out, &prop)?;
                    }
                }
            }
        }
    }

    let iinf = find(&parts, b"iinf").filter(|x| x.body + 6 <= x.end).ok_or(BAD)?;
    let iloc = find(&parts, b"iloc").filter(|x| x.body + 8 <= x.end).ok_or(BAD)?;
    let mut types: HashMap<usize, Kind> = HashMap::new();
    let head = if u8_at(out, iinf.body)? == 0 { 6 } else { 8 };
    let entries = children(out, &iinf, head)?;
    fill(out, end_of(&entries, iinf.body + head), iinf.end, 0);
    for infe in entries {
        let version = out.get(infe.body).copied().unwrap_or(0);
        if &infe.kind != b"infe" || version < 2 {
            fill(out, infe.body + 8, infe.end, 0); // older entries have no item type, only texts
            continue;
        }
        let wide = version >= 3;
        let type_at = infe.body + if wide { 10 } else { 8 };
        if type_at + 4 > infe.end {
            return Err(BAD);
        }
        let id = if wide { be32(out, infe.body + 4)? } else { be16(out, infe.body + 4)? };
        let kind = array(out, type_at)?;
        types.insert(id, kind);
        // Item name; it can be free text.
        let name = &mut out[type_at + 4..infe.end];
        let mut end = name.iter().position(|c| *c == 0).unwrap_or(name.len());
        name[..end].fill(b' ');
        // What follows is free text too, except for the type that marks a block of display values.
        if &kind == b"mime" && part(name, end + 1, XMP_TYPE.len()) == XMP_TYPE {
            end += XMP_TYPE.len();
        }
        let size = name.len();
        fill(name, end + 1, size, 0);
    }

    let idat = find(&parts, b"idat");
    let mut index = Fields { bytes: &data.src[iloc.body..iloc.end] };
    let version = index.number(1)?;
    index.number(3)?;
    let sizes = index.number(2)?;
    let offset_size = sizes >> 12;
    let length_size = (sizes >> 8) & 15;
    let base_size = (sizes >> 4) & 15;
    let index_size = if version == 0 { 0 } else { sizes & 15 };
    let id_size = if version < 2 { 2 } else { 4 };
    let count = index.number(id_size)?;
    let mut ranges = Vec::new();
    let mut texts = 0;
    for _ in 0..count {
        let id = index.number(id_size)?;
        let method = if version == 0 { 0 } else { index.number(2)? & 15 };
        index.number(2)?; // data reference
        let base = index.number(base_size)?;
        let extents = index.number(2)?;
        let kind = types.get(&id).copied().unwrap_or_default();
        // Without a length the item is "the whole file", which cannot be cleaned.
        if extents > 0 && length_size == 0 {
            return Err(BAD);
        }
        for _ in 0..extents {
            index.number(index_size)?;
            let offset = base.saturating_add(index.number(offset_size)?);
            let length = index.number(length_size)?;
            let from = match method {
                0 => offset,
                1 => {
                    let area = idat.ok_or(BAD)?;
                    let from = offset.saturating_add(area.body);
                    if from.saturating_add(length) > area.end {
                        return Err(BAD);
                    }
                    from
                }
                _ => continue, // data taken from another item
            };
            if ITEM_KEEP.contains(&&kind) {
                if length == 0 && &kind != b"iden" {
                    return Err(BAD); // "the whole file"
                }
                // Notes can only be found when the picture is stored in one piece.
                let has_notes = extents == 1 && matches!(&kind, b"hvc1" | b"hev1");
                add_part(&mut ranges, (from, length, hevc.filter(|_| has_notes)))?;
            } else if &kind == b"Exif" && extents == 1 && length >= EMPTY_EXIF_ITEM.len() {
                // Strict readers reject a block of zeros, so leave a valid empty one.
                data.put(from, EMPTY_EXIF_ITEM.len(), EMPTY_EXIF_ITEM);
            } else if &kind == b"mime" && extents == 1 && texts < MAX_TEXT_ITEMS {
                texts += 1;
                // 360-degree projection or HDR values; the rest of the block becomes spaces.
                if let Some(xmp) = display_xmp(part(data.src, from, length.min(MAX_XMP)), None) {
                    data.put(from, length, xmp.as_bytes());
                }
            }
        }
    }
    if ranges.is_empty() {
        return Err(BAD);
    }
    Ok(ranges)
}

/// Reads numbers of varying size, one after the other.
struct Fields<'a> {
    bytes: &'a [u8],
}

impl Fields<'_> {
    /// Up to 15 bytes; a number too big for this machine points nowhere anyway.
    fn number(&mut self, size: usize) -> Res<usize> {
        if size > self.bytes.len() {
            return Err(Refused("damaged image index"));
        }
        let (field, rest) = self.bytes.split_at(size);
        self.bytes = rest;
        Ok(field.iter().fold(0usize, |n, x| n.saturating_mul(256).saturating_add((*x).into())))
    }
}
