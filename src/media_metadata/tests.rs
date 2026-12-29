//! Files built by hand, small enough to see what each byte is for. The secret must
//! never survive. sdk-js has the same cases in `mediaMetadata.test.ts`.

use super::*;

const SECRET: &[u8] = b"GPS-52.5200N-13.4050E";

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.concat()
}

fn be(n: usize) -> [u8; 4] {
    (n as u32).to_be_bytes()
}

fn count(b: &[u8], what: &[u8]) -> usize {
    b.windows(what.len()).filter(|w| *w == what).count()
}

fn has(b: &[u8], what: &[u8]) -> bool {
    count(b, what) > 0
}

fn at(b: &[u8], what: &[u8]) -> usize {
    b.windows(what.len()).position(|w| w == what).unwrap()
}

/// Clean, and check what holds for every cleaned file.
#[track_caller]
fn clean(b: &[u8]) -> Vec<u8> {
    let out = strip_media_metadata(b).unwrap().into_owned();
    assert!(!has(&out, SECRET), "secret survived: {}", String::from_utf8_lossy(&out));
    assert_eq!(strip_media_metadata(&out).unwrap(), out, "a second run changes something");
    out
}

#[track_caller]
fn assert_refused(b: &[u8]) {
    let result = strip_media_metadata(b);
    assert!(matches!(result, Err(SdkError::MediaMetadata(_))), "{result:?}");
}

/// Little-endian TIFF block with an orientation and a secret.
fn tiff(orientation: u8) -> Vec<u8> {
    cat(&[b"II*\0\x08\0\0\0\x01\0\x12\x01\x03\0\x01\0\0\0", &[orientation, 0, 0, 0], &[0; 4], SECRET])
}

// ── JPEG ──

fn seg(marker: u8, body: &[u8]) -> Vec<u8> {
    cat(&[&[0xff, marker], &(body.len() as u16 + 2).to_be_bytes(), body])
}

const SOI: &[u8] = &[0xff, 0xd8];
const EOI: &[u8] = &[0xff, 0xd9];

/// Tables and image data with a stuffed zero and a restart marker, which are not segment starts.
fn picture() -> Vec<u8> {
    cat(&[&seg(0xdb, &[0, 1, 2, 3]), &seg(0xda, &[1, 1, 0, 0, 63, 0]), &[5, 0xff, 0, 6, 0xff, 0xd0, 7]])
}

fn exif(orientation: u8) -> Vec<u8> {
    seg(0xe1, &cat(&[b"Exif\0\0", &tiff(orientation)]))
}

fn xmp(text: &[u8]) -> Vec<u8> {
    seg(0xe1, &cat(&[b"http://ns.adobe.com/xap/1.0/\0", text]))
}

fn colours() -> Vec<u8> {
    cat(&[&seg(0xe2, b"ICC_PROFILE\0\x01\x01colour"), &seg(0xee, b"Adobe\0\x64\0\0\0\0\x01")])
}

fn jpeg(orientation: u8, tail: &[u8]) -> Vec<u8> {
    let jfif = seg(0xe0, b"JFIF\0\x01\x01\0\0\x01\0\x01\x01\x01\x09\x09\x09"); // 1x1 thumbnail
    cat(&[
        SOI, &jfif, &exif(orientation), &xmp(SECRET), &seg(0xed, SECRET), &seg(0xfe, SECRET), &colours(),
        &picture(), &seg(0xfe, SECRET), &picture(), EOI, tail,
    ])
}

#[test]
fn jpeg_keeps_only_what_shows_the_picture() {
    let jfif = seg(0xe0, b"JFIF\0\x01\x01\0\0\x01\0\x01\0\0");
    let expected = cat(&[SOI, &jfif, &colours(), &picture(), &picture(), EOI]);
    assert_eq!(clean(&jpeg(1, &[])), expected);
    // A video or a second picture after the end goes too.
    assert_eq!(clean(&jpeg(1, &cat(&[b"ftypmp42", SECRET, &jpeg(1, &[])]))), expected);
    let turned = clean(&jpeg(6, &[]));
    assert!(has(&turned, b"Exif\0\0MM"));
    assert_eq!(turned.len(), expected.len() + 36);
}

#[test]
fn jpeg_cut_off_is_kept_and_without_picture_refused() {
    assert_eq!(clean(&cat(&[SOI, &exif(1), &picture()])), cat(&[SOI, &picture()]));
    assert_refused(&cat(&[SOI, &seg(0xfe, SECRET)]));
    assert_refused(&cat(&[SOI, &[0xff, 0xe1, 0xff, 0xff], SECRET]));
}

#[test]
fn hdr_photos_keep_a_cleaned_gain_map_and_the_offsets_fit() {
    let list = "<hdrgm:GainMapMax><rdf:Seq><rdf:li>1.5</rdf:li><rdf:li>2</rdf:li><rdf:li>-0.25</rdf:li></rdf:Seq></hdrgm:GainMapMax>";
    let secret = std::str::from_utf8(SECRET).unwrap();
    let gain_xmp = format!("<r hdrgm:Version=\"1.0\" hdrgm:HDRCapacityMax=\"2.3\" x=\"{secret}\">{list}</r>");
    let gain = cat(&[SOI, &exif(1), &xmp(gain_xmp.as_bytes()), &picture(), EOI]);
    let plain = cat(&[SOI, &xmp(SECRET), &picture(), EOI]);
    let index = seg(0xe2, &cat(&[b"MPF\0", SECRET]));
    let out = clean(&jpeg(6, &cat(&[&index, &plain, &gain, b"ftypmp42", SECRET])));
    assert!(has(&out, list.as_bytes()) && has(&out, b"hdrgm:HDRCapacityMax=\"2.3\""));
    let tiff_at = at(&out, b"MPF\0") + 4;
    let field = |n| be32(&out, tiff_at + n).unwrap();
    let gain_at = tiff_at + field(74);
    assert_eq!(out[gain_at - 2..gain_at + 2], [0xff, 0xd9, 0xff, 0xd8]);
    assert_eq!((field(54), field(70)), (gain_at, out.len() - gain_at));
    assert!(has(&out, format!("Item:Length=\"{}\"", out.len() - gain_at).as_bytes()));
}

// ── PNG, WebP, GIF, JPEG XL ──

fn chunk(kind: &[u8], body: &[u8]) -> Vec<u8> {
    cat(&[&be(body.len()), kind, body, &[1, 2, 3, 4]])
}

fn png(before: &[u8], after: &[u8]) -> Vec<u8> {
    let (header, data) = (chunk(b"IHDR", b"header"), chunk(b"IDAT", b"pixels"));
    cat(&[b"\x89PNG\r\n\x1a\n", &header, before, &data, &data, after, &chunk(b"IEND", b"")])
}

#[test]
fn png_drops_text_exif_unknown_chunks_and_trailing_data() {
    let profile = chunk(b"iCCP", b"p");
    let notes: Vec<u8> =
        [b"tEXt", b"iTXt", b"tIME", b"caBX", b"zTXt"].iter().flat_map(|k| chunk(*k, SECRET)).collect();
    let input = png(&cat(&[&profile, &notes, &chunk(b"eXIf", &tiff(1))]), &notes);
    assert_eq!(clean(&cat(&[&input, SECRET])), png(&profile, &[]));
    // The orientation moves in front of the pixels.
    let turned = clean(&png(&[], &chunk(b"eXIf", &tiff(8))));
    assert!(at(&turned, b"eXIf") < at(&turned, b"IDAT"));
    assert_refused(&cat(&[&input[..40], &be(999), b"IDAT", SECRET]));
}

#[test]
fn png_checksum_is_right() {
    assert_eq!(png_chunk(b"IEND", &[], &[]), b"\0\0\0\0IEND\xae\x42\x60\x82");
}

fn riff(kind: &[u8], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    push_riff(&mut out, kind, body);
    out
}

fn webp(flags: u8, parts: &[&[u8]]) -> Vec<u8> {
    let header = riff(b"VP8X", &[flags, 0, 0, 0, 1, 0, 0, 1, 0, 0]);
    riff(b"RIFF", &cat(&[b"WEBP", &header, &parts.concat()]))
}

#[test]
fn webp_drops_exif_and_xmp_and_corrects_header_and_size() {
    let image = riff(b"VP8L", b"pix");
    let notes = cat(&[&riff(b"EXIF", &tiff(1)), &riff(b"XMP ", SECRET)]);
    assert_eq!(clean(&cat(&[&webp(0x1c, &[&image, &notes]), SECRET])), webp(0x10, &[&image]));
    let frame = |extra: &[u8]| riff(b"ANMF", &cat(&[&[0; 16], &image, extra]));
    assert_eq!(clean(&webp(2, &[&frame(&notes)])), webp(2, &[&frame(&[])]));
    let turned = clean(&webp(8, &[&image, &riff(b"EXIF", &cat(&[b"Exif\0\0", &tiff(3)]))]));
    assert_eq!(turned[20], 8);
    assert!(has(&turned, b"EXIF\x1a\0\0\0MM"));
}

#[test]
fn gif_drops_comments_and_keeps_the_animation() {
    let head = b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff";
    let looping = b"\x21\xff\x0bNETSCAPE2.0\x03\x01\0\0\0";
    let frame = b"\x21\xf9\x04\0\x0a\0\0\0\x2c\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0";
    let size = [SECRET.len() as u8];
    let comment = cat(&[b"\x21\xfe", &size, SECRET, b"\0"]);
    let xmp = cat(&[b"\x21\xff\x0bXMP DataXMP", &size, SECRET, b"\0"]);
    let input = cat(&[head, looping, &comment, frame, &xmp, frame, b"\x3b", SECRET]);
    assert_eq!(clean(&input), cat(&[head, looping, frame, frame, b"\x3b"]));
}

fn bx(kind: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    let body = parts.concat();
    cat(&[&be(body.len() + 8), kind, &body])
}

#[test]
fn jpeg_xl_drops_the_metadata_boxes() {
    let (head, image) = (bx(b"JXL ", &[b"\r\n\x87\n"]), bx(b"jxlc", &[b"pixels"]));
    let notes = [bx(b"Exif", &[SECRET]), bx(b"xml ", &[SECRET]), bx(b"brob", &[SECRET])].concat();
    assert_eq!(clean(&cat(&[&head, &notes, &image, &notes])), cat(&[&head, &image]));
}

// ── HEIC ──

/// `method` 0 stores the EXIF item next to the picture, 1 inside the index.
fn heic(method: u8, exif_offset: usize, extra: &[u8]) -> Vec<u8> {
    let exif = cat(&[&be(0), &tiff(6)]);
    let ftyp = bx(b"ftyp", &[b"heic\0\0\0\0mif1"]);
    let entry = |id, kind: &[u8]| bx(b"infe", &[&[2, 0, 0, 0, 0, id, 0, 0], kind, &[0], SECRET]);
    let meta = |picture_at: usize| {
        let exif_at = if method == 1 { 0 } else { picture_at + 6 };
        bx(b"meta", &[
            &[0; 4],
            &bx(b"hdlr", &[&[0; 8], b"pict", &[0; 13]]),
            &bx(b"iinf", &[&[0, 0, 0, 0, 0, 2], &entry(1, b"hvc1"), &entry(2, b"Exif")]),
            &bx(b"iloc", &[
                &[1, 0, 0, 0, 0x44, 0, 0, 2],
                &[0, 1, 0, 0, 0, 0, 0, 1], &be(picture_at), &be(6),
                &[0, 2, 0, method, 0, 0, 0, 1], &be(exif_at + exif_offset), &be(exif.len()),
            ]),
            &if method == 1 { bx(b"idat", &[&exif]) } else { Vec::new() },
            extra,
        ])
    };
    let media = bx(b"mdat", &[b"pixels", if method == 1 { &[] } else { &exif }]);
    cat(&[&ftyp, &meta(ftyp.len() + meta(0).len() + 8), &media, &bx(b"mpvd", &[SECRET])])
}

#[test]
fn heic_is_cleaned_in_place() {
    let properties = bx(b"ipco", &[&bx(b"udes", &[SECRET]), &bx(b"newp", &[SECRET]), &bx(b"irot", &[&[1]])]);
    let extra = cat(&[&bx(b"xyzw", &[SECRET]), &bx(b"iprp", &[&properties])]);
    for method in [0, 1] {
        let input = heic(method, 0, &extra);
        let out = clean(&input);
        assert_eq!((out.len(), at(&out, b"pixels")), (input.len(), at(&input, b"pixels")));
        assert!(has(&out, b"MM\0*\0\0\0\x08\0\0"), "a valid, empty EXIF block");
        assert!(has(&out, b"udes") && has(&out, b"irot\x01"));
    }
    // Data inside the index must be inside it. Elsewhere, nothing refers to it and it is gone.
    assert_refused(&heic(1, 0x7000_0000, &extra));
    clean(&heic(0, 0x7000_0000, &extra));
}

/// An index that claims a lot must not cost time or memory.
#[test]
fn crafted_image_indexes_are_refused_quickly() {
    let build = |kind: &[u8], iloc: &[u8]| {
        let entry = bx(b"infe", &[&[2, 0, 0, 0, 0, 2, 0, 0], kind, &[0]]);
        let meta = bx(b"meta", &[
            &[0; 4],
            &bx(b"hdlr", &[&[0; 8], b"pict", &[0; 13]]),
            &bx(b"iinf", &[&[0, 0, 0, 0, 0, 1], &entry]),
            &bx(b"iloc", &[iloc]),
        ]);
        cat(&[&bx(b"ftyp", &[b"heic\0\0\0\0"]), &meta])
    };
    let start = std::time::Instant::now();
    let texts = [0, 2, 0, 0, 0, 1, 0, 0, 0, 0, 0, 1, 0, 0].repeat(40_000);
    assert_refused(&build(b"mime", &cat(&[&[0, 0, 0, 0, 0x44, 0], &40_000u16.to_be_bytes(), &texts])));
    let empty = [0, 1, 0, 0, 0xff, 0xff].repeat(20_000);
    assert_refused(&build(b"Exif", &cat(&[&[0, 0, 0, 0, 0, 0], &20_000u16.to_be_bytes(), &empty])));
    // A text item that says it has 4 GB, and numbers beyond every machine word.
    assert_refused(&build(b"mime", &cat(&[&[0, 0, 0, 0, 0x44, 0, 0, 1, 0, 2, 0, 0, 0, 1], &[0; 4], &[0xff; 4]])));
    assert_refused(&build(b"mime", &cat(&[&[0, 0, 0, 0, 0xff, 0xf0, 0, 1, 0, 2, 0, 0], &[0xff; 47]])));
    assert!(start.elapsed().as_secs() < 2);
}

// ── MP4 and MOV ──

fn table(kind: &[u8], numbers: &[usize]) -> Vec<u8> {
    bx(kind, &[&[0; 4], &numbers.iter().flat_map(|n| be(*n)).collect::<Vec<_>>()])
}

/// A track with its own sample table.
fn track(id: usize, kind: &[u8], stbl: &[&[u8]], extra: &[u8]) -> Vec<u8> {
    bx(b"trak", &[
        &bx(b"tkhd", &[&[0, 0, 0, 7], &[9; 8], &be(id), &[0; 4]]),
        &bx(b"udta", &[SECRET]),
        extra,
        &bx(b"mdia", &[&bx(b"hdlr", &[&[0; 8], kind, &[0; 12], SECRET]), &bx(b"minf", &[&bx(b"stbl", stbl)])]),
    ])
}

/// A track with one piece of data.
fn simple(id: usize, kind: &[u8], size: usize, offset: usize, extra: &[u8]) -> Vec<u8> {
    let tables = [table(b"stsz", &[0, 1, size]), table(b"stsc", &[1, 1, 1, 1]), table(b"stco", &[1, offset])];
    track(id, kind, &[&tables.concat()], extra)
}

fn ftyp() -> Vec<u8> {
    bx(b"ftyp", &[b"qt  ", &[0; 4]])
}

/// Position of the first media byte in files that start with [`ftyp`] and `mdat`.
const FIRST: usize = 24;

#[test]
fn movies_lose_place_time_and_data_tracks_without_moving_anything() {
    let media = cat(&[b"frame1", SECRET, b"frame2"]);
    let (note, after) = (FIRST + 6, FIRST + 6 + SECRET.len());
    let movie = |kind| {
        bx(b"moov", &[
            &bx(b"mvhd", &[&[0; 4], &[8; 8], &[0, 0, 3, 232]]),
            &simple(1, b"vide", 6, FIRST, &bx(b"tref", &[&bx(b"tmcd", &[&be(2)]), &bx(b"cdsc", &[&be(2)])])),
            &simple(2, kind, SECRET.len(), note, &[]),
            &simple(3, b"soun", 6, after, &[]),
            &bx(b"meta", &[SECRET]),
            &bx(b"udta", &[&bx(b"\xa9xyz", &[SECRET])]),
            &bx(b"gps ", &[SECRET]),
        ])
    };
    for kind in [b"meta", b"tmcd", b"text", b"sbtl", b"subt"] {
        let input = cat(&[&ftyp(), &bx(b"mdat", &[&media]), &movie(kind), &bx(b"uuid", &[SECRET])]);
        let out = clean(&input);
        assert_eq!(out.len(), input.len());
        assert_eq!((at(&out, b"frame1"), at(&out, b"frame2")), (FIRST, after));
        assert_eq!((count(&out, b"trak"), count(&out, b"tref")), (2, 0));
        assert!(!has(&out, &[8; 8]) && !has(&out, &[9; 8]));
        // Data of the camera after a complete video is dropped.
        assert_eq!(clean(&cat(&[&input, &[0xff; 4], b"junk", SECRET])), out);
    }
}

#[test]
fn unused_media_data_is_erased_wherever_it_hides() {
    // A complete older index and a dashcam block between the pictures.
    let media = cat(&[b"frame1", &bx(b"moov", &[&bx(b"udta", &[SECRET])]), b"freeGPS ", SECRET]);
    let movie = bx(b"moov", &[&simple(1, b"vide", 6, FIRST, &[])]);
    let out = clean(&cat(&[&ftyp(), &bx(b"mdat", &[&media]), &movie, &bx(b"free", &[SECRET])]));
    assert_eq!((at(&out, b"frame1"), count(&out, b"moov")), (FIRST, 1));
    for first in [b"uuid", b"junk", b"PICT", b"sidx", b"wide"] {
        clean(&cat(&[&bx(first, &[&[0; 30]]), &bx(b"mdat", &[b"xx"]), &bx(b"moov", &[&bx(b"udta", &[SECRET])])]));
    }
    assert_refused(&cat(&[&ftyp(), &bx(b"mdat", &[&media])]));
}

#[test]
fn sample_descriptions_and_data_references_are_cleaned() {
    let config = bx(b"avcC", &[b"config"]);
    let entry = bx(b"avc1", &[&[0; 42], SECRET, &[0; 15], &config, &bx(b"uuid", &[SECRET])]);
    let stsd = bx(b"stsd", &[&[0; 4], &be(1), &entry]);
    let paths = bx(b"dinf", &[&bx(b"dref", &[&[0; 4], &be(1), &bx(b"alis", &[&[0; 4], SECRET])])]);
    let trak = bx(b"trak", &[
        &bx(b"tkhd", &[&[0; 20]]),
        &bx(b"mdia", &[
            &bx(b"hdlr", &[&[0; 8], b"vide", &[0; 12]]),
            &bx(b"minf", &[&paths, &bx(b"stbl", &[&stsd])]),
        ]),
    ]);
    let out = clean(&cat(&[&ftyp(), &bx(b"moov", &[&trak])]));
    assert!(has(&out, b"config") && has(&out, b"alis\0\0\0\x01"));
}

/// Known boxes do not hide unknown ones, and the paths and names in a HEIC index go.
#[test]
fn free_text_deeper_in_the_index_goes() {
    let hidden = bx(b"note", &[SECRET]);
    let edits = bx(b"edts", &[&bx(b"elst", &[b"edits"]), &hidden]);
    let trex = bx(b"trex", &[&[0; 24]]);
    let movie = bx(b"moov", &[
        &bx(b"mvex", &[&trex, &hidden]), &bx(b"clip", &[&bx(b"crgn", &[b"region"]), &hidden]),
        &track(1, b"vide", &[], &edits),
    ]);
    let index = bx(b"mfra", &[&bx(b"tfra", &[b"index"]), &hidden]);
    let out = clean(&cat(&[&ftyp(), &movie, &index]));
    assert!(has(&out, b"tfraindex"));
    assert!(has(&out, &trex) && has(&out, b"elstedits") && has(&out, b"crgnregion"));

    let paths = bx(b"dinf", &[&bx(b"dref", &[&[0; 4], &be(1), &bx(b"url ", &[&[0; 4], SECRET])]), &hidden]);
    let properties = bx(b"iprp", &[&bx(b"ipma", &[b"links"]), &hidden]);
    let out = clean(&heic(0, 0, &cat(&[&paths, &properties])));
    assert!(has(&out, b"url \0\0\0\x01") && has(&out, b"ipmalinks"));
}

/// The palette is where other formats have boxes.
#[test]
fn quicktime_videos_keep_their_palette() {
    for seed in [0, 0x421] {
        let palette = cat(&[&be(seed), &[0, 0, 0, 255], &[7; 256 * 8]]);
        let head = cat(&[&[0; 74], &[0, 8], &[0, 0]]);
        let entry = bx(b"raw ", &[&head, &palette, &bx(b"note", &[SECRET])]);
        let trak = track(1, b"vide", &[&bx(b"stsd", &[&[0; 4], &be(1), &entry])], &[]);
        assert!(has(&clean(&cat(&[&ftyp(), &bx(b"moov", &[&trak])])), &palette));
    }
}

/// Clean a movie with one track that has full control over descriptions and
/// chunks; returns its media data.
fn media_of(kind: &[u8], entries: &[&[u8]], stsz: &[usize], stsc: &[usize], data: &[u8]) -> Res<Vec<u8>> {
    let runs = cat(&[&be(stsc.len() / 3), &stsc.iter().flat_map(|n| be(*n)).collect::<Vec<_>>()]);
    let trak = track(1, kind, &[
        &bx(b"stsd", &[&[0; 4], &be(entries.len()), &entries.concat()]),
        &table(b"stsz", stsz),
        &bx(b"stsc", &[&[0; 4], &runs]),
        &table(b"stco", &[1, FIRST]),
    ], &[]);
    let out = boxes::strip_bmff(&cat(&[&ftyp(), &bx(b"mdat", &[data]), &bx(b"moov", &[&trak])]))?;
    assert!(!has(&out, SECRET));
    Ok(out[FIRST..FIRST + data.len()].to_vec())
}

#[test]
fn notes_inside_h264_pictures_go_captions_and_lengths_stay() {
    let size = SECRET.len();
    // 00 00 03 01: an inserted byte. The picture only looks like text.
    let note = cat(&[&[5, size as u8 + 5], SECRET, &[0, 0, 3, 1, 9, 0]]);
    let gone = cat(&[&[5, size as u8 + 5], &vec![0xff; size], &[0, 0, 3, 0xff, 0xff, 0xff]]);
    let captions = b"\x04\x0a\xb5\0\x31GA94\x03\x01\x02";
    let sample = |note: &[u8]| {
        let sei = cat(&[&[6], note, &[1, 1, 7], captions, &[0x80]]);
        cat(&[&be(sei.len()), &sei, &be(9), b"\x65GPS-12.3"])
    };
    let entry = bx(b"avc1", &[&[0; 78], &bx(b"avcC", &[&[1, 0, 0, 0, 0xff]])]);
    let input = sample(&note);
    let out = media_of(b"vide", &[&entry], &[0, 1, input.len()], &[1, 1, 1], &input).unwrap();
    assert_eq!(out, sample(&gone));
}

#[test]
fn joined_clips_use_the_format_of_their_own_description() {
    let avc = bx(b"avc1", &[&[0; 78], &bx(b"avcC", &[&[1, 0, 0, 0, 0xff]])]);
    let note = cat(&[&[39 << 1, 1, 5, SECRET.len() as u8], SECRET, &[0x80]]);
    let settings = cat(&[&[0; 21], &[3, 1, 39, 0, 1, 0, note.len() as u8], &note]);
    let hevc = bx(b"hvc1", &[&[0; 78], &bx(b"hvcC", &[&settings])]);
    let picture = cat(&[&[19 << 1, 1, 5, 30], &[9; 40]]); // looks like a note in H.264
    let sample = cat(&[&be(picture.len()), &picture, &be(note.len()), &note]);
    let out = media_of(b"vide", &[&avc, &hevc], &[0, 1, sample.len()], &[1, 1, 2], &sample).unwrap();
    assert_eq!(out[..4 + picture.len()], sample[..4 + picture.len()]);
}

#[test]
fn uncompressed_sound_is_kept_whole_and_nothing_after_it() {
    let entry = |codec: &[u8], channels: u8, bits: u8| {
        bx(codec, &[&[0; 16], &[0, channels, 0, bits], &[0; 8]])
    };
    let other = entry(b"twos", 1, 8);
    for (codec, bits, bytes) in
        [(b"raw ", 16, 400), (b"NONE", 16, 400), (b"lpcm", 16, 400), (b"twos", 8, 200), (b"ima4", 16, 136)]
    {
        let sound = vec![7; bytes];
        let entries: &[&[u8]] = &[&other, &entry(codec, 2, bits)];
        assert_eq!(media_of(b"soun", entries, &[1, 100], &[1, 100, 2], &sound).unwrap(), sound);
    }
    // A description number out of range means the first one.
    for number in [0, 9] {
        let sound = vec![7; 400];
        let entries: &[&[u8]] = &[&entry(b"twos", 2, 16)];
        assert_eq!(media_of(b"soun", entries, &[1, 100], &[1, 100, number], &sound).unwrap(), sound);
    }
    for codec in [b"ipcm", b"fpcm"] {
        let data = cat(&[&[7; 400], SECRET]);
        let out = media_of(b"soun", &[&entry(codec, 2, 16)], &[4, 100], &[1, 100, 1], &data).unwrap();
        assert_eq!(out, cat(&[&[7; 400], &[0; SECRET.len()]]));
    }
    // Rather refuse than cut.
    assert!(media_of(b"soun", &[&entry(b"zzzz", 2, 16)], &[1, 100], &[1, 100, 1], &[0; 400]).is_err());
}

#[test]
fn overlapping_chunks_are_refused_instead_of_copied_for_minutes() {
    let (chunks, size) = (200_000, 1_000_000);
    let offsets = [&[chunks][..], &vec![FIRST; chunks]].concat();
    let tables = [table(b"stsz", &[size, chunks]), table(b"stsc", &[1, 1, 1, 1]), table(b"stco", &offsets)];
    let trak = track(1, b"vide", &[&tables.concat()], &[]);
    let input = cat(&[&ftyp(), &bx(b"mdat", &[&vec![0; size]]), &bx(b"moov", &[&trak])]);
    let start = std::time::Instant::now();
    assert_refused(&input);
    assert!(start.elapsed().as_secs() < 2);
}

#[test]
fn fragmented_files_are_cleaned() {
    let run = |id, offset: usize, size: usize| {
        bx(b"traf", &[
            &bx(b"tfhd", &[&[0, 2, 0, 0], &be(id)]),
            &bx(b"trun", &[&[0, 0, 2, 1], &be(1), &be(offset), &be(size)]),
        ])
    };
    let build = |kind: &[u8], text: &[u8]| {
        let head = cat(&[&ftyp(), &bx(b"moov", &[&track(1, b"vide", &[], &[]), &track(2, kind, &[], &[])])]);
        let fragment = |frame: &[u8]| {
            let moof = |at| bx(b"moof", &[&run(1, at, 6), &run(2, at + 6, text.len())]);
            cat(&[&moof(moof(0).len() + 8), &bx(b"mdat", &[frame, text])])
        };
        cat(&[&head, &fragment(b"frame1"), &fragment(b"frame2")])
    };
    for kind in [b"meta", b"text"] {
        let input = build(kind, SECRET);
        let out = clean(&input);
        assert_eq!(out.len(), input.len());
        assert!(has(&out, b"frame1\0\0\0") && has(&out, b"frame2\0\0\0"));
    }
    assert!(has(&clean(&build(b"text", b"Hello")), b"frame1Hello"));
}

// ── What the file is meant to show stays ──

#[test]
fn projection_of_360_degree_photos_stays() {
    let secret = std::str::from_utf8(SECRET).unwrap();
    let text = format!(
        "<x xmp:CreatorTool=\"Cam X\" GPano:ProjectionType=\"equirectangular\" GPano:PoseHeadingDegrees=\"123.4\" \
         GPano:FullPanoWidthPixels = '8000' GPano:CroppedAreaTopPixels=\"{secret}\">\
         <GPano:FullPanoHeightPixels>4000</GPano:FullPanoHeightPixels><exif:GPSLatitude>{secret}</exif:GPSLatitude>"
    );
    let text = text.as_bytes();
    let itxt = chunk(b"iTXt", &cat(&[b"XML:com.adobe.xmp\0\0\0\0\0", text]));
    let files = [
        cat(&[SOI, &xmp(text), &picture(), EOI]),
        png(&itxt, &[]),
        webp(4, &[&riff(b"VP8L", b"pi"), &riff(b"XMP ", text)]),
    ];
    for file in files {
        let out = clean(&file);
        assert!(has(&out, b"GPano:ProjectionType=\"equirectangular\""));
        assert!(has(&out, b"GPano:FullPanoWidthPixels=\"8000\""));
        assert!(has(&out, b"GPano:FullPanoHeightPixels=\"4000\""));
        assert!(!has(&out, b"Cam X") && !has(&out, b"PoseHeading"));
    }
}

#[test]
fn projection_of_360_degree_videos_stays() {
    let xml = cat(&[
        b"<?xml version=\"1.0\"?><rdf:SphericalVideo xmlns:rdf=\"http://www.w3.org/1999/02/22-rdf-syntax-ns#\" ",
        b"xmlns:GSpherical=\"http://ns.google.com/videos/1.0/spherical/\">",
        b"<GSpherical:Spherical>true</GSpherical:Spherical><GSpherical:StitchingSoftware>",
        SECRET,
        b"</GSpherical:StitchingSoftware><GSpherical:ProjectionType>equirectangular</GSpherical:ProjectionType>",
        b"</rdf:SphericalVideo>",
    ]);
    let id = b"\xff\xcc\x82\x63\xf8\x55\x4a\x93\x88\x14\x58\x7a\x02\x52\x1f\xdd";
    let notes = cat(&[&bx(b"uuid", &[id, &xml]), &bx(b"uuid", &[&[0; 16], SECRET])]);
    let out = clean(&cat(&[&ftyp(), &bx(b"moov", &[&track(1, b"vide", &[], &notes)])]));
    assert!(has(&out, b"<GSpherical:Spherical>true<"));
    assert!(has(&out, b"<GSpherical:ProjectionType>equirectangular<"));
}

#[test]
fn chapter_lists_stay_without_their_neighbours() {
    let movie = |title: &[u8]| {
        let list = bx(b"chpl", &[&[0; 9], title]);
        cat(&[&ftyp(), &bx(b"moov", &[&bx(b"udta", &[&bx(b"\xa9xyz", &[SECRET]), &list])])])
    };
    assert!(has(&clean(&movie(b"Intro")), b"Intro"));
    clean(&movie(SECRET));
}

#[test]
fn subtitles_stay_unless_they_hold_camera_data() {
    let build = |text: &[u8]| {
        let links = bx(b"tref", &[&bx(b"chap", &[&be(2)])]);
        let video = simple(1, b"vide", 6, FIRST, &links);
        let texts = simple(2, b"text", text.len(), FIRST + 6, &[]);
        cat(&[&ftyp(), &bx(b"mdat", &[b"frame1", text]), &bx(b"moov", &[&video, &texts])])
    };
    let sentences: &[&str] = &[
        "We meet at 10:30 near the GPS shop.", "Chapter 12.5", "It costs 12.50, or 13.75", "On 2024-05-01 we left",
        "How long? 12.50 minutes!", "She lived in a flat. 10.45 was the time", "I go home. 12.50 euros",
        "From 20° to 25°", "Turn it 90° 2 times", "El 1º 10.000 euros", "1º 10.000 €, 2º 5.000 €", "Waschen bei 30° 1.200 Umdrehungen", "At 40° 10,000 people came",
        "FORNO A 180° 20' E PRONTO", "W PIEKARNIKU 180° 20' W FOLII", "Fase E: 180° 20'", "Horno 180º 20' 5' reposo", "Four 180° 20’ 10’ de repos",
        "Horno a 180º 20' y listo", "Forno a 180° 20' e pronto", "Bake at 350° 45' until golden", "wash at 30° 40° 60°", "Os 1º 2º e 3º lugares", "El 1º 10 € y el 2º 5 €", "Set it to 20° 30 – 40 minutes", "5° 12 ¿Qué?", "Gol en el 1º 45'",
        "Call 20240501 or 1437215",
    ];
    for line in sentences {
        let out = clean(&build(line.as_bytes()));
        assert!(has(&out, line.as_bytes()) && has(&out, b"chap"), "{line}");
        assert_eq!(count(&out, b"trak"), 2);
    }
    let camera: &[&[u8]] = &[
        b"F/2.8, SS 60, ISO 100, GPS (13.4050, 52.5200, 20)", b"[latitude: 52.5200] [longitude: 13.4050]",
        b"HOME(13.4050,52.5200)", b"2024-05-01 14:37:21", b"52.520008, 13.404954",
        b"GNRMC,161313.00,A,4529.87489,N,07337.01215,W", b"A,270519,201555.000,3356.8925,N,08420.2071,W",
        b"N:52.520008 E:13.404954", b"N52.520008 E013.404954", b"GPS(E: 13.4050, N: 52.5200)", b"+52.5200+013.4050/",
        b"52.520008/13.404954", b"01/05/2024 14:37:21", b"2024-5-1 14:37:21", b"52.520008\xc2\xb0 N",
        b"N 52\xb031'12\"", "N 52°31'12.5\" E 13°24'18.2\"".as_bytes(), "52° 31' 12\" N, 13° 24' 18\" E".as_bytes(),
        "52°31.2050' N 13°24.3000' E".as_bytes(), "52°31′12″N 13°24′18″E".as_bytes(), "52º31'12\"N".as_bytes(), "N 52° 31' sector".as_bytes(), "52°31.2' N sector".as_bytes(),
        "N52° 31.205 E013° 24.300".as_bytes(), "N 52°31,205' E 13°24,300'".as_bytes(), "52 deg 31' 12.00\" N, 13 deg 24' 18.00\" E".as_bytes(), "52˚31'12\"N".as_bytes(),
        b"lat=52,520008 lon=13,404954", b"DJI 20240501 143721 Z", b"\0G\0P\0S\0 \x005\x002\0.\x005\x002",
    ];
    for line in camera {
        let out = clean(&build(line));
        assert!(!has(&out, &line[line.len() - 9..]) && !has(&out, b"chap"), "{}", String::from_utf8_lossy(line));
        assert_eq!(count(&out, b"trak"), 1);
    }
}

/// MP4 subtitles start with their length. 78 is an "N", which once made this a coordinate.
#[test]
fn the_length_of_a_subtitle_is_not_text() {
    for size in 60..90u8 {
        let mut line = b"180\xc2\xb0 20' en el horno".to_vec();
        line.resize(size.into(), b'.');
        let cues = cat(&[&[0, size], &line, &[0, size], &line]);
        let one = line.len() + 2;
        let tables = [table(b"stsz", &[0, 2, one, one]), table(b"stsc", &[1, 1, 2, 1]), table(b"stco", &[1, FIRST])];
        let movie = bx(b"moov", &[&track(1, b"sbtl", &[&tables.concat()], &[])]);
        assert!(has(&clean(&cat(&[&ftyp(), &bx(b"mdat", &[&cues]), &movie])), &cues), "{size}");
    }
}

// ── Other files ──

#[test]
fn tiff_and_raw_files_are_refused() {
    let signatures: &[&[u8]] = &[
        b"II*\0", b"MM\0*", b"II\x1a\0\0\0HEAPCCDR", b"FOVb\x03\0\x02\0", b"II\xbc\x01", b"\0MRM",
        b"FUJIFILMCCD-RAW 0201", b"IIRO\x08\0\0\0", b"8BPS\0\x01", b"\0\0\0\x0cjP  \r\n",
    ];
    for signature in signatures {
        assert_refused(&cat(&[signature, SECRET]));
    }
    assert_refused(&cat(&[&bx(b"ftyp", &[b"crx \0\0\0\0"]), &bx(b"moov", &[])]));
}

#[test]
fn everything_else_comes_back_untouched() {
    let files = [
        "", "a", "hello world, plain text", "%PDF-1.7 abc", "ID3 music", "BM bitmap file",
        "The free software movement began", "Get skip the line tickets", "MMORPG guild rules",
        "FUJIFILM X100V review", "GIF89a is a format from 1989",
    ];
    for file in files {
        assert!(matches!(strip_media_metadata(file.as_bytes()), Ok(Cow::Borrowed(b)) if b == file.as_bytes()));
    }
}

/// Reading past the end or adding up absurd sizes would panic here.
#[test]
fn damaged_files_never_panic() {
    let movie = bx(b"moov", &[&simple(1, b"vide", 6, FIRST, &[]), &simple(2, b"text", 5, FIRST + 6, &[])]);
    let samples = [
        jpeg(6, &[]),
        png(&chunk(b"eXIf", &tiff(3)), &[]),
        webp(8, &[&riff(b"VP8L", b"pix"), &riff(b"EXIF", &tiff(3))]),
        b"GIF89a\x01\0\x01\0\x80\0\0\0\0\0\xff\xff\xff\x2c\0\0\0\0\x01\0\x01\0\0\x02\x02\x44\x01\0\x3b".to_vec(),
        heic(0, 0, &[]),
        heic(1, 0, &[]),
        cat(&[&ftyp(), &bx(b"mdat", &[b"frame1Hello"]), &movie]),
    ];
    let mut seed = 1u64;
    let mut random = |n: usize| {
        seed = seed * 48271 % 2147483647;
        seed as usize % n
    };
    for i in 0..20_000 {
        let mut file = samples[i % samples.len()].clone();
        file.truncate(20 + random(file.len()));
        for _ in 0..1 + random(4) {
            let at = random(file.len());
            file[at] = [0, 1, 0x7f, 0xff, random(256) as u8][random(5)];
        }
        let _ = strip_media_metadata(&file);
    }
}
