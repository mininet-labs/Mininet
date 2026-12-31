//! Choosing a photo or video and getting it ready to post.
//!
//! The person picks a file (or drops one on the window) and sees it; they
//! never type a path or a media type. What the file *is* comes from its
//! bytes, not from its name. Still photos are turned upright, scaled to a
//! size peers can carry, and re-encoded, which leaves camera metadata such
//! as GPS position behind. Videos keep their pictures and sound untouched,
//! but the MP4 boxes that hold descriptive metadata are blanked.
//!
//! A video the player cannot show is converted by Windows' own codecs
//! (`mini-windows-media`) before it is attached.
//!
//! Limits, stated plainly: HEIC/AVIF photos are refused with an explanation,
//! animations are kept as they are except for their tags, and blanking MP4 metadata boxes
//! does not remove anything visible or audible in the recording itself.

use eframe::egui;
use image::{DynamicImage, ImageDecoder, ImageFormat};
use mini_windows_media::{Failure, Progress};
use std::io::{Cursor, Read};
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// Longest side of a posted photo.
const PHOTO_EDGE: u32 = 2048;
/// Largest side accepted from a camera before scaling.
const MAX_SOURCE_EDGE: u32 = 16_384;
const MAX_DECODE_ALLOCATION: u64 = 768 * 1024 * 1024;
const MAX_PHOTO_SOURCE: u64 = 64 * 1024 * 1024;
/// Feeds decode images up to this size, so nothing larger is posted.
pub(crate) const MAX_IMAGE_BYTES: u64 = 8 * 1024 * 1024;
/// One media manifest; larger files belong in the Library.
const MAX_VIDEO_BYTES: u64 = mini_media::COLLECTION_PART_BYTES;
const PREVIEW_EDGE: u32 = 640;

/// What a file dialog was opened for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Purpose {
    Post,
    ProfilePhoto,
    Library,
    /// Save this library item to disk under a suggested name.
    Save {
        id: mini_objects::ObjectId,
        name: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Picked {
    File(PathBuf),
    Cancelled,
    /// No dialog program exists here; dropping a file still works.
    Unavailable,
}

const PHOTOS: &[&str] = &["jpg", "jpeg", "png", "gif", "webp"];
const VIDEOS: &[&str] = &["mp4", "m4v", "mov", "mkv", "webm", "avi"];

/// Open the system's own file dialog. Blocks, so call it from a worker.
#[cfg(windows)]
pub(crate) fn open_dialog(dialog: rfd::FileDialog, purpose: &Purpose) -> Picked {
    let both: Vec<&str> = PHOTOS.iter().chain(VIDEOS).copied().collect();
    let chosen = match purpose {
        Purpose::Post => dialog
            .set_title("Choose a photo or video")
            .add_filter("Photos and videos", &both)
            .pick_file(),
        Purpose::ProfilePhoto => dialog
            .set_title("Choose a profile photo")
            .add_filter("Photos", PHOTOS)
            .pick_file(),
        Purpose::Library => dialog.set_title("Choose a file").pick_file(),
        Purpose::Save { name, .. } => dialog
            .set_title("Save a copy")
            .set_file_name(safe_file_name(name))
            .save_file(),
    };
    chosen.map_or(Picked::Cancelled, Picked::File)
}

/// Linux desktops ship one of these dialog programs; no toolkit is linked.
#[cfg(not(windows))]
pub(crate) fn open_dialog(purpose: &Purpose) -> Picked {
    let globs = |sets: &[&[&str]]| {
        sets.iter()
            .flat_map(|set| set.iter())
            .map(|ext| format!("*.{ext} *.{}", ext.to_uppercase()))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let filter = match purpose {
        Purpose::Post => Some(globs(&[PHOTOS, VIDEOS])),
        Purpose::ProfilePhoto => Some(globs(&[PHOTOS])),
        _ => None,
    };
    let mut zenity = std::process::Command::new("zenity");
    zenity.arg("--file-selection");
    let mut kdialog = std::process::Command::new("kdialog");
    if let Purpose::Save { name, .. } = purpose {
        let name = safe_file_name(name);
        zenity.args(["--save", "--confirm-overwrite"]);
        zenity.arg(format!("--filename={name}"));
        kdialog.args(["--getsavefilename", &name]);
    } else {
        kdialog.args(["--getopenfilename", "."]);
    }
    if let Some(filter) = filter {
        zenity.arg(format!("--file-filter=Photos and videos | {filter}"));
        kdialog.arg(filter);
    }
    for command in [&mut zenity, &mut kdialog] {
        let Ok(output) = command.output() else {
            continue;
        };
        let text = String::from_utf8_lossy(&output.stdout);
        let path = text.trim_end_matches('\n');
        return if output.status.success() && !path.is_empty() {
            Picked::File(PathBuf::from(path))
        } else {
            Picked::Cancelled
        };
    }
    Picked::Unavailable
}

/// A peer chose this name, so keep only its last component and drop
/// characters a file system or dialog would interpret.
fn safe_file_name(name: &str) -> String {
    let last = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let clean: String = last
        .chars()
        .map(|c| {
            if c.is_control() || "<>:\"|?*".contains(c) {
                '_'
            } else {
                c
            }
        })
        .collect();
    let clean = clean.trim_matches(['.', ' ', '-']);
    if clean.is_empty() {
        "mininet-file".into()
    } else {
        clean.into()
    }
}

/// A photo or video that is ready to post and can be shown.
pub(crate) struct Attachment {
    pub name: String,
    pub content_type: &'static str,
    pub bytes: Arc<Vec<u8>>,
    /// Something the person should know before posting.
    pub warning: Option<String>,
    /// Set once the media itself is stored, so a retry never stores it twice.
    pub media_id: Option<String>,
    preview: Option<egui::ColorImage>,
    texture: Option<egui::TextureHandle>,
}

impl Attachment {
    pub fn is_video(&self) -> bool {
        self.content_type.starts_with("video/")
    }

    pub fn texture(&mut self, ctx: &egui::Context) -> Option<egui::TextureHandle> {
        if let Some(image) = self.preview.take() {
            self.texture =
                Some(ctx.load_texture("composer-attachment", image, egui::TextureOptions::LINEAR));
        }
        self.texture.clone()
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Sniffed {
    Still(ImageFormat),
    Animation(&'static str),
    Mp4,
    QuickTime,
    Heic,
    OtherVideo,
    Unknown,
}

fn sniff(bytes: &[u8]) -> Sniffed {
    if bytes.get(4..8) == Some(b"ftyp") {
        return match bytes.get(8..12) {
            Some(b"heic" | b"heix" | b"hevc" | b"mif1" | b"msf1" | b"avif" | b"avis") => {
                Sniffed::Heic
            }
            Some(b"qt  ") => Sniffed::QuickTime,
            _ => Sniffed::Mp4,
        };
    }
    if bytes.starts_with(&[0x1A, 0x45, 0xDF, 0xA3])
        || (bytes.starts_with(b"RIFF") && bytes.get(8..12) == Some(b"AVI "))
    {
        return Sniffed::OtherVideo;
    }
    match image::guess_format(bytes) {
        Ok(ImageFormat::Gif) => Sniffed::Animation("image/gif"),
        Ok(ImageFormat::WebP) => {
            let animated = image::codecs::webp::WebPDecoder::new(Cursor::new(bytes))
                .is_ok_and(|decoder| decoder.has_animation());
            if animated {
                Sniffed::Animation("image/webp")
            } else {
                Sniffed::Still(ImageFormat::WebP)
            }
        }
        Ok(format @ (ImageFormat::Jpeg | ImageFormat::Png)) => Sniffed::Still(format),
        _ => Sniffed::Unknown,
    }
}

/// Read, check and prepare one file. Runs on a worker thread. Without a
/// `progress`, only photos are accepted.
pub(crate) fn prepare(path: &Path, progress: Option<&Progress>) -> Result<Attachment, String> {
    let name = path
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let unreadable = |error: std::io::Error| format!("Could not open {name}: {error}");
    let metadata = std::fs::metadata(path).map_err(unreadable)?;
    if !metadata.is_file() {
        return Err("Choose a photo or video file, not a folder.".into());
    }
    let mut head = Vec::new();
    std::fs::File::open(path)
        .and_then(|file| file.take(64).read_to_end(&mut head))
        .map_err(unreadable)?;
    let video = match sniff(&head) {
        Sniffed::Mp4 => Some("video/mp4"),
        Sniffed::QuickTime => Some("video/quicktime"),
        Sniffed::OtherVideo => Some(""),
        _ => None,
    };
    match (video, progress) {
        (Some(_), None) => Err("Choose a photo rather than a video.".into()),
        (Some(content_type), Some(progress)) => {
            prepare_video_file(name, path, content_type, metadata.len(), progress)
        }
        (None, _) if metadata.len() > MAX_PHOTO_SOURCE => Err(format!(
            "{name} is {}, which is too large for a photo. You can share any file from Library.",
            crate::library::human_size(metadata.len())
        )),
        (None, _) => {
            let bytes = std::fs::read(path).map_err(unreadable)?;
            prepare_bytes(name, bytes)
        }
    }
}

const NO_CODEC: &str = "This PC has no codec for this recording, so it can't be converted. For iPhones and many newer phones, that is \"HEVC Video Extensions\" from the Microsoft Store.";

/// Why a video that cannot be converted is not attached as it is either.
fn refusal(name: &str, size: u64, plays_elsewhere: bool, reason: &Failure) -> String {
    if *reason == Failure::MissingCodec {
        format!("{NO_CODEC} You can share the file from Library.")
    } else if plays_elsewhere && size > MAX_VIDEO_BYTES {
        format!(
            "{name} is {} and could not be made smaller. You can share it from Library.",
            crate::library::human_size(size)
        )
    } else {
        format!("Mininet can't play {name}. Use an MP4 video, or share the file from Library.")
    }
}

/// Keep a video that already plays; otherwise let Windows convert it; if
/// that is impossible too, say what will happen before it is posted.
fn prepare_video_file(
    name: String,
    path: &Path,
    content_type: &'static str,
    size: u64,
    progress: &Progress,
) -> Result<Attachment, String> {
    let mut only_sound_is_wrong = false;
    let original = if !content_type.is_empty() && size <= MAX_VIDEO_BYTES {
        let bytes =
            std::fs::read(path).map_err(|error| format!("Could not open {name}: {error}"))?;
        if crate::video::playable(&bytes).is_ok() && !crate::video::is_sideways(&bytes) {
            only_sound_is_wrong = crate::video::sound_is_unplayable(&bytes);
            if !only_sound_is_wrong {
                return prepare_video(name, bytes, content_type);
            }
        }
        Some(bytes)
    } else {
        None
    };
    let reason = match mini_windows_media::to_playable(path, progress) {
        // Nothing gained: the original still has its sound for other apps.
        Ok(converted) if converted.sound_lost && only_sound_is_wrong => {
            Failure::Other("the sound has no decoder here".into())
        }
        Ok(converted) => match crate::video::playable(&converted.bytes) {
            Ok(()) => {
                let mut ready = prepare_video(name, converted.bytes, "video/mp4")?;
                if converted.sound_lost {
                    ready.warning = Some("The sound in this video could not be converted.".into());
                }
                return Ok(ready);
            }
            Err(error) => Failure::Other(error),
        },
        Err(Failure::Cancelled) => return Err(String::new()),
        Err(Failure::TooLong) => {
            return Err(format!(
                "{name} is longer than {} minutes. Trim it, or share the whole file from Library.",
                mini_windows_media::MAX_MINUTES
            ))
        }
        Err(reason) => reason,
    };
    let Some(bytes) = original else {
        return Err(refusal(&name, size, !content_type.is_empty(), &reason));
    };
    let mut ready = prepare_video(name, bytes, content_type)?;
    if only_sound_is_wrong {
        ready.warning = Some("This video will play without sound in Mininet. People can save it and watch it with sound in another app.".into());
    } else if ready.warning.is_none() {
        ready.warning = Some("This video may appear sideways.".into());
    } else if reason == Failure::MissingCodec {
        ready.warning = Some(format!("{NO_CODEC} It won't play in Mininet, but people can save it and watch it in another app."));
    }
    Ok(ready)
}

fn prepare_bytes(name: String, bytes: Vec<u8>) -> Result<Attachment, String> {
    match sniff(&bytes) {
        Sniffed::Still(format) => prepare_photo(name, &bytes, format),
        Sniffed::Animation(content_type) => {
            if bytes.len() as u64 > MAX_IMAGE_BYTES {
                return Err(format!(
                    "{name} is too large. Animations can be up to {}.",
                    crate::library::human_size(MAX_IMAGE_BYTES)
                ));
            }
            let bytes = crate::animation_tags::strip(&bytes).ok_or_else(|| {
                format!("{name} looks damaged, so its hidden details (such as location) can't be removed. Save it again and retry.")
            })?;
            let (image, _) = crate::decode_profile_image(&bytes)
                .map_err(|_| format!("{name} could not be opened. It may be damaged."))?;
            Ok(Attachment {
                preview: Some(preview(&image)),
                name,
                content_type,
                bytes: Arc::new(bytes),
                warning: None,
                media_id: None,
                texture: None,
            })
        }
        Sniffed::Heic => Err(format!(
            "{name} is in the HEIC format, which Mininet can't open yet. Save it as a JPEG and try again."
        )),
        Sniffed::Mp4 | Sniffed::QuickTime | Sniffed::OtherVideo | Sniffed::Unknown => Err(format!(
            "{name} is not a photo or video Mininet recognises. You can share any file from Library."
        )),
    }
}

fn preview(image: &DynamicImage) -> egui::ColorImage {
    let small = image.thumbnail(PREVIEW_EDGE, PREVIEW_EDGE).to_rgba8();
    egui::ColorImage::from_rgba_unmultiplied(
        [small.width() as usize, small.height() as usize],
        small.as_raw(),
    )
}

fn prepare_photo(name: String, bytes: &[u8], format: ImageFormat) -> Result<Attachment, String> {
    let damaged = |_| {
        format!("{name} could not be opened. It may be damaged or far larger than a normal photo.")
    };
    let mut reader = image::ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_SOURCE_EDGE);
    limits.max_image_height = Some(MAX_SOURCE_EDGE);
    limits.max_alloc = Some(MAX_DECODE_ALLOCATION);
    reader.limits(limits);
    let mut decoder = reader.into_decoder().map_err(damaged)?;
    // Phones store the sensor's orientation plus a "turn me" tag. The tag is
    // dropped with the rest of the metadata, so apply it to the pixels.
    let orientation = decoder
        .orientation()
        .unwrap_or(image::metadata::Orientation::NoTransforms);
    let mut image = DynamicImage::from_decoder(decoder).map_err(damaged)?;
    if image.width() > PHOTO_EDGE || image.height() > PHOTO_EDGE {
        image = image.resize(
            PHOTO_EDGE,
            PHOTO_EDGE,
            image::imageops::FilterType::CatmullRom,
        );
    }
    image.apply_orientation(orientation);
    let transparent =
        image.color().has_alpha() && image.to_rgba8().pixels().any(|pixel| pixel[3] != 255);
    let mut out = Vec::new();
    let mut content_type = "image/jpeg";
    if transparent {
        DynamicImage::ImageRgba8(image.to_rgba8())
            .write_to(&mut Cursor::new(&mut out), ImageFormat::Png)
            .map_err(|error| format!("Could not prepare {name}: {error}"))?;
        content_type = "image/png";
    } else {
        image::codecs::jpeg::JpegEncoder::new_with_quality(&mut out, 88)
            .encode_image(&image.to_rgb8())
            .map_err(|error| format!("Could not prepare {name}: {error}"))?;
    }
    if out.len() as u64 > MAX_IMAGE_BYTES {
        return Err(format!(
            "{name} is still too large after shrinking. Try saving it as a JPEG first."
        ));
    }
    Ok(Attachment {
        preview: Some(preview(&image)),
        name,
        content_type,
        bytes: Arc::new(out),
        warning: None,
        media_id: None,
        texture: None,
    })
}

fn prepare_video(
    name: String,
    mut bytes: Vec<u8>,
    content_type: &'static str,
) -> Result<Attachment, String> {
    // Location that might still be there is a reason not to post at all.
    blank_mp4_metadata(&mut bytes)
        .map_err(|()| format!("{name} looks damaged, so its hidden details (such as location) can't be removed. Export it again and retry."))?;
    let warning = crate::video::playable(&bytes).err().map(|_| {
        "This video uses a format Mininet can't play yet. People can still save it and watch it in another app.".to_string()
    });
    let preview = crate::video::poster(&bytes, PREVIEW_EDGE as usize)
        .ok()
        .map(|frame| egui::ColorImage::from_rgb([frame.width, frame.height], &frame.rgb));
    Ok(Attachment {
        name,
        content_type,
        bytes: Arc::new(bytes),
        warning,
        media_id: None,
        preview,
        texture: None,
    })
}

/// Turn every descriptive-metadata box into zeroed free space without moving
/// a byte, so sample offsets stay valid. Phones keep GPS position in
/// `moov/udta` or `moov/meta`; editors add XMP in a top-level `uuid`.
fn blank_mp4_metadata(bytes: &mut [u8]) -> Result<(), ()> {
    let whole = 0..bytes.len();
    blank_inside(bytes, whole, 0)
}

/// Depth 0 is the file, 1 is `moov`, 2 is `trak`; nothing deeper holds tags.
fn blank_inside(bytes: &mut [u8], within: Range<usize>, depth: u8) -> Result<(), ()> {
    for found in boxes(bytes, within)? {
        match &found.kind {
            b"udta" | b"meta" | b"uuid" => {
                // The size field, 32 or 64 bits, stays as it is.
                bytes[found.kind_at..found.kind_at + 4].copy_from_slice(b"free");
                bytes[found.body].fill(0);
            }
            b"moov" if depth == 0 => blank_inside(bytes, found.body, 1)?,
            b"trak" if depth == 1 => blank_inside(bytes, found.body, 2)?,
            _ => {}
        }
    }
    Ok(())
}

struct Mp4Box {
    kind: [u8; 4],
    kind_at: usize,
    body: Range<usize>,
}

/// Every box directly inside a range, or an error if one does not fit in it:
/// anything after such a box could not be checked. Fewer than eight trailing
/// bytes, or zeros, are padding.
fn boxes(bytes: &[u8], within: Range<usize>) -> Result<Vec<Mp4Box>, ()> {
    let mut found = Vec::new();
    let mut at = within.start;
    let to = within.end;
    while at + 8 <= to {
        if bytes[at..to].iter().all(|byte| *byte == 0) {
            break;
        }
        let word = |i: usize| <[u8; 4]>::try_from(&bytes[i..i + 4]).expect("four bytes");
        let (size, header) = match u32::from_be_bytes(word(at)) {
            0 => ((to - at) as u64, 8),
            1 if at + 16 <= to => (
                (u64::from(u32::from_be_bytes(word(at + 8))) << 32)
                    | u64::from(u32::from_be_bytes(word(at + 12))),
                16,
            ),
            size => (u64::from(size), 8),
        };
        if size < header || size > (to - at) as u64 {
            return Err(());
        }
        let stop = at + size as usize;
        found.push(Mp4Box {
            kind: word(at + 4),
            kind_at: at + 4,
            body: at + header as usize..stop,
        });
        at = stop;
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encode(image: DynamicImage, format: ImageFormat) -> Vec<u8> {
        let mut out = Cursor::new(Vec::new());
        image.write_to(&mut out, format).unwrap();
        out.into_inner()
    }

    /// A JPEG whose EXIF says "rotate 90° clockwise" and carries a marker
    /// string standing in for camera details.
    fn phone_jpeg(width: u32, height: u32) -> Vec<u8> {
        let plain = encode(
            DynamicImage::ImageRgb8(image::RgbImage::from_pixel(
                width,
                height,
                image::Rgb([200, 30, 30]),
            )),
            ImageFormat::Jpeg,
        );
        let mut tiff = b"II*\0\x08\0\0\0\x01\0".to_vec();
        tiff.extend_from_slice(&[0x12, 0x01, 3, 0, 1, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0]);
        tiff.extend_from_slice(b"GPS-SECRET");
        let mut out = plain[..2].to_vec();
        out.extend_from_slice(&[0xFF, 0xE1]);
        out.extend_from_slice(&((tiff.len() + 8) as u16).to_be_bytes());
        out.extend_from_slice(b"Exif\0\0");
        out.extend_from_slice(&tiff);
        out.extend_from_slice(&plain[2..]);
        out
    }

    fn contains(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|part| part == needle)
    }

    #[test]
    fn phone_photo_is_upright_smaller_and_carries_no_camera_metadata() {
        let source = phone_jpeg(4000, 3000);
        assert!(contains(&source, b"GPS-SECRET"));
        let ready = prepare_bytes("IMG_1.jpg".into(), source).unwrap();
        assert_eq!(ready.content_type, "image/jpeg");
        assert!(!contains(&ready.bytes, b"GPS-SECRET"));
        assert!(!contains(&ready.bytes, b"Exif"));
        let posted = image::load_from_memory(&ready.bytes).unwrap();
        assert_eq!((posted.width(), posted.height()), (1536, 2048));
        assert!(crate::decode_profile_image(&ready.bytes).is_ok());
    }

    #[test]
    fn content_decides_the_type_and_transparency_survives() {
        let clear = encode(
            DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(
                20,
                10,
                image::Rgba([1, 2, 3, 0]),
            )),
            ImageFormat::Png,
        );
        let ready = prepare_bytes("wrong-name.mp4".into(), clear).unwrap();
        assert_eq!(ready.content_type, "image/png");
        assert!(!ready.is_video());
        let posted = image::load_from_memory(&ready.bytes).unwrap().to_rgba8();
        assert_eq!(posted.get_pixel(0, 0)[3], 0);
        // An opaque screenshot becomes a compact JPEG.
        let opaque = encode(
            DynamicImage::ImageRgba8(image::RgbaImage::from_pixel(
                20,
                10,
                image::Rgba([1, 2, 3, 255]),
            )),
            ImageFormat::Png,
        );
        let ready = prepare_bytes("shot.png".into(), opaque).unwrap();
        assert_eq!(ready.content_type, "image/jpeg");
    }

    #[test]
    fn unsupported_files_are_refused_in_plain_words() {
        let refuse = |bytes: &[u8]| prepare_bytes("file".into(), bytes.to_vec()).err().unwrap();
        assert!(refuse(b"\0\0\0\x18ftypheic\0\0\0\0").contains("HEIC"));
        assert!(refuse(b"just some text").contains("Library"));
        assert!(refuse(b"").contains("Library"));
        assert!(refuse(&[0xFF, 0xD8, 0xFF, 0xE0, 0, 0]).contains("damaged"));
    }

    fn mp4_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = ((body.len() + 8) as u32).to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn mp4_location_is_blanked_in_place_and_media_is_untouched() {
        let place = mp4_box(b"udta", b"+51.5-000.1/");
        let trak = mp4_box(
            b"trak",
            &[mp4_box(b"tkhd", b"track"), place.clone()].concat(),
        );
        let moov = mp4_box(
            b"moov",
            &[
                mp4_box(b"mvhd", b"header"),
                trak,
                place.clone(),
                mp4_box(b"meta", b"+51.5-000.1/"),
            ]
            .concat(),
        );
        let mut big_mdat = 1u32.to_be_bytes().to_vec();
        big_mdat.extend_from_slice(b"mdat");
        big_mdat.extend_from_slice(&24u64.to_be_bytes());
        big_mdat.extend_from_slice(b"PICTURES");
        let mut file = [mp4_box(b"ftyp", b"isom"), big_mdat, moov].concat();
        let before = file.clone();
        blank_mp4_metadata(&mut file).unwrap();
        assert_eq!(file.len(), before.len());
        assert!(!contains(&file, b"+51.5"));
        for kept in [&b"PICTURES"[..], b"header", b"track", b"tkhd"] {
            assert!(contains(&file, kept));
        }
    }

    /// The same box with a 64-bit size field.
    fn wide_box(kind: &[u8; 4], body: &[u8]) -> Vec<u8> {
        let mut out = 1u32.to_be_bytes().to_vec();
        out.extend_from_slice(kind);
        out.extend_from_slice(&((body.len() + 16) as u64).to_be_bytes());
        out.extend_from_slice(body);
        out
    }

    #[test]
    fn location_in_boxes_with_wide_sizes_is_blanked_too() {
        let place = wide_box(b"udta", b"+51.5-000.1/");
        let trak = wide_box(
            b"trak",
            &[mp4_box(b"tkhd", b"track"), place.clone()].concat(),
        );
        let mut file = [
            mp4_box(b"ftyp", b"isom"),
            wide_box(b"moov", &[trak, place.clone()].concat()),
            wide_box(b"uuid", b"+51.5-000.1/"),
        ]
        .concat();
        let length = file.len();
        blank_mp4_metadata(&mut file).unwrap();
        assert_eq!(file.len(), length);
        assert!(!contains(&file, b"+51.5"));
        assert!(contains(&file, b"track"));
    }

    #[test]
    fn a_video_whose_metadata_cannot_be_checked_is_refused() {
        // Something after a box with a false size could hold a location.
        let mut file = mp4_box(b"ftyp", b"isom");
        file.extend_from_slice(&[0xFF, 0xFF, 0xFF, 0xFF]);
        file.extend_from_slice(b"skip");
        file.extend_from_slice(&mp4_box(b"udta", b"+51.5-000.1/"));
        assert!(blank_mp4_metadata(&mut file.clone()).is_err());
        assert!(prepare_video("clip.mp4".into(), file, "video/mp4")
            .err()
            .unwrap()
            .contains("location"));
        for bad in [&[0, 0, 0, 3, b'm', b'o', b'o', b'v'][..], &[255; 9]] {
            assert!(blank_mp4_metadata(&mut bad.to_vec()).is_err());
        }
        // Padding is not damage.
        for fine in [&[][..], &[0; 40], &[1, 2, 3]] {
            assert!(blank_mp4_metadata(&mut fine.to_vec()).is_ok());
        }
    }

    /// Tiny generated clips; see `testdata/README.md`.
    fn clip(name: &str) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("testdata")
            .join(name)
    }

    fn attach(name: &str) -> Attachment {
        prepare(&clip(name), Some(&Progress::default())).unwrap()
    }

    #[test]
    fn playable_clip_is_kept_as_it_is_without_its_location() {
        let source = std::fs::read(clip("clip-location.mp4")).unwrap();
        assert!(contains(&source, b"+51.5"));
        let ready = attach("clip-location.mp4");
        assert!(!contains(&ready.bytes, b"+51.5"));
        assert_eq!(ready.bytes.len(), source.len());
        assert_eq!(ready.content_type, "video/mp4");
        assert_eq!(ready.warning, None);
        assert!(ready.preview.is_some());
        #[cfg(windows)]
        assert!(crate::player::container_audio_opens(&ready.bytes));
    }

    #[test]
    fn a_video_is_refused_where_only_a_photo_makes_sense() {
        assert!(prepare(&clip("clip-location.mp4"), None)
            .err()
            .unwrap()
            .contains("photo"));
    }

    /// Without a converter the file is still attached, with a warning.
    #[cfg(not(windows))]
    #[test]
    fn clips_the_player_cannot_show_carry_a_warning() {
        for name in [
            "clip-bframes.mp4",
            "clip-location.mov",
            "clip-sideways.mp4",
            "clip-10bit.mp4",
        ] {
            let ready = attach(name);
            assert!(ready.warning.is_some(), "{name}");
            assert!(!contains(&ready.bytes, b"+51.5"), "{name}");
        }
    }

    /// The picture alone plays, so only the sound decides here. Whether
    /// Windows can decode AC-3 varies.
    #[test]
    fn a_video_with_unplayable_sound_is_converted_or_says_so() {
        for (name, unplayable) in [("clip-ac3.mp4", true), ("clip-location.mp4", false)] {
            let bytes = std::fs::read(clip(name)).unwrap();
            assert!(crate::video::playable(&bytes).is_ok());
            assert_eq!(crate::video::sound_is_unplayable(&bytes), unplayable);
        }
        let ready = attach("clip-ac3.mp4");
        assert!(crate::video::playable(&ready.bytes).is_ok());
        assert_eq!(
            crate::video::sound_is_unplayable(&ready.bytes),
            ready
                .warning
                .is_some_and(|warning| warning.contains("without sound"))
        );
    }

    /// The real thing, through the codecs of the Windows this runs on.
    #[cfg(windows)]
    #[test]
    fn phone_clips_are_converted_to_something_the_player_shows() {
        for name in ["clip-bframes.mp4", "clip-location.mov"] {
            let direct = mini_windows_media::to_playable(&clip(name), &Progress::default());
            assert!(direct.is_ok(), "{name}: {:?}", direct.err());
            let ready = attach(name);
            assert_eq!(ready.warning, None, "{name}");
            assert_eq!(ready.content_type, "video/mp4");
            assert!(!contains(&ready.bytes, b"+51.5"), "{name}");
            assert!(ready.preview.is_some(), "{name}");
            assert!(crate::player::container_audio_opens(&ready.bytes), "{name}");
        }
        // Shown upright, the white block is at the top right.
        let ready = attach("clip-sideways.mp4");
        assert_eq!(ready.warning, None);
        assert!(!crate::video::is_sideways(&ready.bytes));
        let frame = crate::video::poster(&ready.bytes, 128).unwrap();
        assert_eq!((frame.width, frame.height), (96, 128));
        let light = |x: usize, y: usize| frame.rgb[(y * frame.width + x) * 3] > 128;
        assert!(light(76, 20) && !light(20, 20) && !light(20, 100) && !light(76, 100));
    }

    /// HEVC and 10-bit decoders are optional in Windows, so both outcomes are
    /// right as long as the person is told.
    #[cfg(windows)]
    #[test]
    fn optional_codecs_convert_or_the_person_is_told() {
        for name in ["clip-hevc.mp4", "clip-10bit.mp4"] {
            let ready = attach(name);
            let playable = crate::video::playable(&ready.bytes).is_ok();
            assert_eq!(
                playable,
                ready.warning.is_none(),
                "{name}: {:?}",
                ready.warning
            );
        }
    }

    #[test]
    fn a_refused_video_also_names_the_missing_codec() {
        for (size, plays_elsewhere) in [(MAX_VIDEO_BYTES + 1, true), (1, false)] {
            let told = refusal("clip", size, plays_elsewhere, &Failure::MissingCodec);
            assert!(told.contains("HEVC Video Extensions"), "{told}");
            let told = refusal(
                "clip",
                size,
                plays_elsewhere,
                &Failure::Other(String::new()),
            );
            assert!(!told.contains("HEVC") && told.contains("Library"), "{told}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn a_cancelled_conversion_attaches_nothing_and_says_nothing() {
        let progress = Progress::default();
        progress.cancel();
        let result = prepare(&clip("clip-bframes.mp4"), Some(&progress));
        assert_eq!(result.err().as_deref(), Some(""));
    }

    #[test]
    fn suggested_save_names_cannot_leave_the_chosen_folder() {
        assert_eq!(safe_file_name("..\\..\\Startup\\run.exe"), "run.exe");
        assert_eq!(safe_file_name("/etc/passwd"), "passwd");
        assert_eq!(safe_file_name("--help"), "help");
        assert_eq!(safe_file_name("a:b?.mp4"), "a_b_.mp4");
        assert_eq!(safe_file_name("..."), "mininet-file");
    }
}
