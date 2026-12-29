//! XMP is a free-form text block. Most of it is private, but some of it tells a
//! viewer how to show the picture: 360-degree projection and HDR gain map. Those
//! values are read, checked one by one and written into a new block. Nothing else
//! of the original text is copied.

/// What a value may look like. Only values that pass are copied.
#[derive(Clone, Copy)]
enum Allowed {
    Number,
    Bool,
    Version,
    Projection,
    Stereo,
}

use Allowed::{Bool, Number, Projection, Stereo, Version};

type Props = &'static [(&'static str, Allowed)];

const PANO: Props = &[
    ("ProjectionType", Projection),
    ("UsePanoramaViewer", Bool),
    ("CroppedAreaImageWidthPixels", Number),
    ("CroppedAreaImageHeightPixels", Number),
    ("FullPanoWidthPixels", Number),
    ("FullPanoHeightPixels", Number),
    ("CroppedAreaLeftPixels", Number),
    ("CroppedAreaTopPixels", Number),
    // Not PoseHeadingDegrees: it is the compass direction at the place.
    ("PosePitchDegrees", Number),
    ("PoseRollDegrees", Number),
    ("InitialViewHeadingDegrees", Number),
    ("InitialViewPitchDegrees", Number),
    ("InitialViewRollDegrees", Number),
    ("InitialHorizontalFOVDegrees", Number),
];

/// Adobe / Android gain map description.
const GAIN: Props = &[
    ("Version", Version),
    ("BaseRenditionIsHDR", Bool),
    ("GainMapMin", Number),
    ("GainMapMax", Number),
    ("Gamma", Number),
    ("OffsetSDR", Number),
    ("OffsetHDR", Number),
    ("HDRCapacityMin", Number),
    ("HDRCapacityMax", Number),
];
const APPLE_GAIN: Props = &[("HDRGainMapVersion", Version), ("HDRGainMapHeadroom", Number)];
/// Additional values of 360-degree videos; the rest is the same as in photos.
const SPHERICAL: Props =
    &[("Spherical", Bool), ("Stitched", Bool), ("ProjectionType", Projection), ("StereoMode", Stereo)];

const PANO_NS: &str = "http://ns.google.com/photos/1.0/panorama/";
const GAIN_NS: &str = "http://ns.adobe.com/hdr-gain-map/1.0/";
const APPLE_GAIN_NS: &str = "http://ns.apple.com/HDRGainMap/1.0/";

/// Longest value and longest element that is looked at.
const MAX_VALUE: usize = 64;
const MAX_ELEMENT: usize = 1024;

/// Digits, then optionally a point and more digits.
fn is_decimal(value: &str, whole: usize, fraction: usize) -> bool {
    let digits = |s: &str, max| (1..=max).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_digit());
    match value.split_once('.') {
        Some((a, b)) => digits(a, whole) && digits(b, fraction),
        None => digits(value, whole),
    }
}

impl Allowed {
    fn accepts(self, value: &str) -> bool {
        match self {
            Number => is_decimal(value.strip_prefix(['-', '+']).unwrap_or(value), 10, 12),
            Bool => value.eq_ignore_ascii_case("true") || value.eq_ignore_ascii_case("false"),
            Version => is_decimal(value, 6, 6),
            Projection => ["equirectangular", "cylindrical", "cubemap"].contains(&value),
            Stereo => ["mono", "left-right", "top-bottom"].contains(&value),
        }
    }
}

fn is_space(c: u8) -> bool {
    matches!(c, b'\t'..=b'\r' | b' ' | 0xa0)
}

fn find(text: &[u8], what: &[u8]) -> Option<usize> {
    text.windows(what.len()).position(|w| w == what)
}

/// Skip up to eight spaces.
fn skip_spaces(text: &[u8]) -> &[u8] {
    let n = text.iter().take(8).take_while(|c| is_space(**c)).count();
    &text[n..]
}

/// The quoted value of an attribute; `text` starts after the name.
fn attribute(text: &[u8]) -> Option<&[u8]> {
    let quoted = skip_spaces(skip_spaces(text).strip_prefix(b"=")?);
    let value = quoted.strip_prefix(b"\"").or_else(|| quoted.strip_prefix(b"'"))?;
    let end = value.iter().position(|c| matches!(c, b'"' | b'\'' | b'<'))?;
    ((1..=MAX_VALUE).contains(&end) && value[end] != b'<').then(|| &value[..end])
}

/// Items of an XMP list.
fn list_items(mut body: &[u8]) -> Vec<&[u8]> {
    const OPEN: &[u8] = b"<rdf:li>";
    let mut items = Vec::new();
    while let Some(at) = find(body, OPEN) {
        body = &body[at + OPEN.len()..];
        let end = body.iter().position(|c| *c == b'<').unwrap_or(body.len());
        if (1..=MAX_VALUE).contains(&end) && body[end..].starts_with(b"</rdf:li>") {
            items.push(&body[..end]);
        }
    }
    items
}

/// Values of one property: written as attribute, element, or list of up to three
/// (one per colour). Empty if one of them is not allowed.
fn read_values(xmp: &[u8], name: &str, allowed: Allowed) -> Vec<String> {
    let mut rest = xmp;
    let raw = loop {
        let Some(at) = find(rest, name.as_bytes()) else { return Vec::new() };
        let after = &rest[at + name.len()..];
        if let Some(value) = attribute(after) {
            break vec![value];
        }
        if let Some(element) = skip_spaces(after).strip_prefix(b">") {
            let element = &element[..element.len().min(MAX_ELEMENT)];
            let body = &element[..find(element, format!("</{name}").as_bytes()).unwrap_or(0)];
            break if body.contains(&b'<') { list_items(body) } else { vec![body] };
        }
        rest = &rest[at + 1..];
    };
    if raw.len() > 3 {
        return Vec::new();
    }
    let checked = raw.into_iter().map(|value| {
        let start = value.iter().position(|c| !is_space(*c))?;
        let end = value.iter().rposition(|c| !is_space(*c))? + 1;
        let text = std::str::from_utf8(&value[start..end]).ok()?;
        allowed.accepts(text).then(|| text.to_string())
    });
    checked.collect::<Option<_>>().unwrap_or_default()
}

/// The values of one group, collected for a new block.
#[derive(Default)]
struct Description {
    attributes: String,
    lists: String,
}

impl Description {
    fn add(&mut self, prefix: &str, namespace: &str, props: Props, xmp: &[u8]) {
        let mut attributes = String::new();
        let mut lists = String::new();
        for (key, allowed) in props {
            let name = format!("{prefix}:{key}");
            match read_values(xmp, &name, *allowed).as_slice() {
                [] => {}
                [one] => attributes += &format!(" {name}=\"{one}\""),
                many => {
                    let items: String = many.iter().map(|x| format!("<rdf:li>{x}</rdf:li>")).collect();
                    lists += &format!("<{name}><rdf:Seq>{items}</rdf:Seq></{name}>");
                }
            }
        }
        if !attributes.is_empty() || !lists.is_empty() {
            self.attributes += &format!(" xmlns:{prefix}=\"{namespace}\"{attributes}");
            self.lists += &lists;
        }
    }
}

/// New XMP with the display values of `xmp`, or `None` when it has none.
/// `gain_map_bytes`: for an HDR photo, the size of the gain map that follows it.
pub(super) fn display_xmp(xmp: &[u8], gain_map_bytes: Option<usize>) -> Option<String> {
    let mut d = Description::default();
    if !read_values(xmp, "GPano:ProjectionType", Projection).is_empty() {
        d.add("GPano", PANO_NS, PANO, xmp);
    }
    d.add("HDRGainMap", APPLE_GAIN_NS, APPLE_GAIN, xmp);
    if let Some(bytes) = gain_map_bytes {
        let item = |rest: &str| {
            format!("<rdf:li rdf:parseType=\"Resource\"><Container:Item Item:Mime=\"image/jpeg\" {rest}/></rdf:li>")
        };
        d.attributes += &format!(
            " xmlns:Container=\"http://ns.google.com/photos/1.0/container/\"\
             \x20xmlns:Item=\"http://ns.google.com/photos/1.0/container/item/\"\
             \x20xmlns:hdrgm=\"{GAIN_NS}\" hdrgm:Version=\"1.0\""
        );
        d.lists += &format!(
            "<Container:Directory><rdf:Seq>{}{}</rdf:Seq></Container:Directory>",
            item("Item:Semantic=\"Primary\""),
            item(&format!("Item:Semantic=\"GainMap\" Item:Length=\"{bytes}\"")),
        );
    } else if is_gain_map_xmp(xmp) {
        d.add("hdrgm", GAIN_NS, GAIN, xmp);
    }
    if d.attributes.is_empty() {
        return None;
    }
    Some(format!(
        "<x:xmpmeta xmlns:x=\"adobe:ns:meta/\"><rdf:RDF xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\">\
         <rdf:Description rdf:about=\"\"{}>{}</rdf:Description></rdf:RDF></x:xmpmeta>",
        d.attributes, d.lists
    ))
}

/// True for the XMP of the gain map image itself (the main photo only has a version).
pub(super) fn is_gain_map_xmp(xmp: &[u8]) -> bool {
    !read_values(xmp, "hdrgm:GainMapMax", Number).is_empty()
}

/// New XML for the 360-degree note of a video, or `None` when it is not one.
pub(super) fn spherical_xml(xml: &[u8]) -> Option<String> {
    if read_values(xml, "GSpherical:Spherical", Bool).is_empty() {
        return None;
    }
    // Required by the format.
    let mut body = "<GSpherical:StitchingSoftware>-</GSpherical:StitchingSoftware>".to_string();
    // The first entry of PANO is the projection, which SPHERICAL has already.
    for (key, allowed) in SPHERICAL.iter().chain(&PANO[1..]) {
        let name = format!("GSpherical:{key}");
        if let Some(value) = read_values(xml, &name, *allowed).first() {
            body += &format!("<{name}>{value}</{name}>");
        }
    }
    Some(format!(
        "<?xml version=\"1.0\"?><rdf:SphericalVideo xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\"\
         \x20xmlns:GSpherical=\"http://ns.google.com/videos/1.0/spherical/\">{body}</rdf:SphericalVideo>"
    ))
}
