//! Turn a phone's video into one the in-app player can show.
//!
//! The player decodes H.264 without B-frames in MP4. Phones record HEVC,
//! B-frames, QuickTime files, 4K, and "turn me" tags. Windows already ships
//! the decoders and an H.264/AAC encoder (Media Foundation), so the import
//! step uses those: read the file, scale and turn each picture, and write a
//! fresh Baseline-profile MP4. Nothing from the source file but pictures and
//! sound is copied, so its location and other tags do not survive.
//!
//! The caller checks the result with its own player before using it. This is
//! a separate crate because the client itself forbids `unsafe` code.
//!
//! Limits: Windows only; HEVC needs Microsoft's codec to be present; HDR is
//! reduced to 8 bits without tone mapping; only the first sound track is
//! kept, mixed to at most two channels.

#![cfg_attr(not(windows), forbid(unsafe_code))]
#![warn(missing_debug_implementations)]

use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};

/// Longest side of a converted video.
#[cfg(any(windows, test))]
const EDGE: usize = 1280;
/// With the bitrate below, ten minutes stays under one 256 MiB manifest.
pub const MAX_MINUTES: u64 = 10;

/// Shared between the worker and the window.
#[derive(Debug, Default)]
pub struct Progress {
    /// 0 while a file is only being read; 1..=100 while converting.
    percent: AtomicU8,
    cancelled: AtomicBool,
}

impl Progress {
    pub fn percent(&self) -> u8 {
        self.percent.load(Ordering::Relaxed)
    }
    pub fn cancel(&self) {
        self.cancelled.store(true, Ordering::Relaxed);
    }
    pub fn is_cancelled(&self) -> bool {
        self.cancelled.load(Ordering::Relaxed)
    }
    #[cfg(any(windows, test))]
    fn set(&self, done: i64, total: u64) {
        let percent = (done.max(0) as u64).saturating_mul(100) / total.max(1);
        self.percent
            .store(percent.clamp(1, 100) as u8, Ordering::Relaxed);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Failure {
    Cancelled,
    TooLong,
    /// This computer has no decoder for the recording.
    MissingCodec,
    /// Not possible here; the text is for a tooltip or a log.
    Other(String),
}

#[derive(Debug)]
pub struct Converted {
    pub bytes: Vec<u8>,
    pub sound_lost: bool,
}

/// How far a picture must be turned clockwise to stand upright.
#[cfg(any(windows, test))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Turn {
    None,
    Quarter,
    Half,
    ThreeQuarters,
}

/// Even width and height, no longer than `EDGE`, never enlarged.
#[cfg(any(windows, test))]
fn fit(width: usize, height: usize) -> (usize, usize) {
    let longest = width.max(height).max(1);
    let scale = |side: usize| {
        let side = if longest > EDGE {
            side * EDGE / longest
        } else {
            side
        };
        (side & !1).max(2)
    };
    (scale(width), scale(height))
}

/// One decoded 4:2:0 picture as Windows hands it over: a luma plane and an
/// interleaved chroma plane, `stride` bytes per row.
#[cfg(any(windows, test))]
struct Picture<'a> {
    data: &'a [u8],
    stride: usize,
    /// Rows in the luma plane, including padding below the visible part.
    rows: usize,
    left: usize,
    top: usize,
    width: usize,
    height: usize,
    /// 10-bit samples in 16-bit words (P010) rather than bytes (NV12).
    deep: bool,
}

#[cfg(any(windows, test))]
impl Picture<'_> {
    fn check(&self) -> Result<(), String> {
        let bytes = if self.deep { 2 } else { 1 };
        let fits = self.width >= 2
            && self.height >= 2
            && (self.left + self.width).saturating_mul(bytes) <= self.stride
            && self.top + self.height <= self.rows
            && self
                .stride
                .checked_mul(self.rows + self.rows.div_ceil(2))
                .is_some_and(|need| need <= self.data.len());
        if fits {
            Ok(())
        } else {
            Err("a decoded picture is smaller than it says".into())
        }
    }

    fn sample(&self, offset: usize) -> u32 {
        // The high byte of a little-endian P010 word is the 8-bit value.
        u32::from(if self.deep {
            self.data[offset * 2 + 1]
        } else {
            self.data[offset]
        })
    }

    /// Average the source box under each output sample, then turn.
    fn to_nv12(&self, turn: Turn, scaled: (usize, usize)) -> Vec<u8> {
        let (w, h) = scaled;
        let stride = if self.deep {
            self.stride / 2
        } else {
            self.stride
        };
        let luma = shrink((self.width, self.height), (w, h), |x, y| {
            self.sample((self.top + y) * stride + self.left + x)
        });
        let base = self.rows * stride;
        let (left, top) = (self.left / 2, self.top / 2);
        let chroma = |part: usize| {
            shrink((self.width / 2, self.height / 2), (w / 2, h / 2), |x, y| {
                self.sample(base + (top + y) * stride + (left + x) * 2 + part)
            })
        };
        let mut out = turned(&luma, w, h, turn);
        let u = turned(&chroma(0), w / 2, h / 2, turn);
        let v = turned(&chroma(1), w / 2, h / 2, turn);
        out.reserve(u.len() * 2);
        for (u, v) in u.into_iter().zip(v) {
            out.push(u);
            out.push(v);
        }
        out
    }
}

#[cfg(any(windows, test))]
fn shrink(
    from: (usize, usize),
    to: (usize, usize),
    sample: impl Fn(usize, usize) -> u32,
) -> Vec<u8> {
    let spans = |from: usize, to: usize| -> Vec<(usize, usize)> {
        (0..to)
            .map(|i| {
                let start = i * from / to;
                (
                    start,
                    ((i + 1) * from / to).clamp(start + 1, from.max(start + 1)),
                )
            })
            .collect()
    };
    let columns = spans(from.0, to.0);
    let mut out = Vec::with_capacity(to.0 * to.1);
    for (y0, y1) in spans(from.1, to.1) {
        for &(x0, x1) in &columns {
            let mut sum = 0;
            for y in y0..y1 {
                for x in x0..x1 {
                    sum += sample(x, y);
                }
            }
            out.push((sum / ((y1 - y0) * (x1 - x0)) as u32) as u8);
        }
    }
    out
}

#[cfg(any(windows, test))]
fn turned(plane: &[u8], w: usize, h: usize, turn: Turn) -> Vec<u8> {
    match turn {
        Turn::None => plane.to_vec(),
        Turn::Half => plane.iter().rev().copied().collect(),
        Turn::Quarter => (0..w)
            .flat_map(|x| (0..h).rev().map(move |y| plane[y * w + x]))
            .collect(),
        Turn::ThreeQuarters => (0..w)
            .rev()
            .flat_map(|x| (0..h).map(move |y| plane[y * w + x]))
            .collect(),
    }
}

#[cfg(not(windows))]
pub fn to_playable(_path: &std::path::Path, _progress: &Progress) -> Result<Converted, Failure> {
    Err(Failure::Other(
        "converting video is built for Windows in this client".into(),
    ))
}

#[cfg(windows)]
pub use media_foundation::to_playable;

#[cfg(windows)]
mod media_foundation {
    use super::*;
    use std::path::{Path, PathBuf};
    use windows::core::{Error, GUID, HSTRING};
    use windows::Win32::Media::MediaFoundation::*;
    use windows::Win32::System::Com::{CoInitializeEx, CoUninitialize, COINIT_MULTITHREADED};

    const ANY_STREAM: u32 = 0xFFFF_FFFE;
    const MEDIA_SOURCE: u32 = 0xFFFF_FFFF;
    const TICKS_PER_SECOND: i64 = 10_000_000;
    const VIDEO_BITRATE: u32 = 3_000_000;

    impl From<Error> for Failure {
        fn from(error: Error) -> Self {
            let code = error.code();
            if [
                MF_E_TOPO_CODEC_NOT_FOUND,
                MF_E_INVALIDMEDIATYPE,
                MF_E_UNSUPPORTED_BYTESTREAM_TYPE,
            ]
            .contains(&code)
            {
                Failure::MissingCodec
            } else {
                Failure::Other(error.to_string())
            }
        }
    }

    /// COM and Media Foundation are per-worker here and always released.
    struct Session;
    impl Session {
        fn start() -> Result<Self, Failure> {
            // SAFETY: plain initialisation; matched by `Drop` on this thread.
            unsafe {
                CoInitializeEx(None, COINIT_MULTITHREADED).ok()?;
                if let Err(error) = MFStartup(MF_VERSION, MFSTARTUP_FULL) {
                    CoUninitialize();
                    return Err(Failure::Other(error.to_string()));
                }
            }
            Ok(Self)
        }
    }
    impl Drop for Session {
        fn drop(&mut self) {
            // SAFETY: matches the successful calls in `start`.
            unsafe {
                let _ = MFShutdown();
                CoUninitialize();
            }
        }
    }

    /// The encoder can only write to a path; the copy never outlives this.
    struct Scratch(PathBuf);
    impl Scratch {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
            Self(std::env::temp_dir().join(format!(
                "mininet-convert-{}-{}.mp4",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            )))
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.0);
        }
    }

    fn pair(high: u32, low: u32) -> u64 {
        (u64::from(high) << 32) | u64::from(low)
    }

    fn media_type(major: &GUID, subtype: &GUID) -> Result<IMFMediaType, Failure> {
        // SAFETY: COM calls on a freshly created object.
        unsafe {
            let kind = MFCreateMediaType()?;
            kind.SetGUID(&MF_MT_MAJOR_TYPE, major)?;
            kind.SetGUID(&MF_MT_SUBTYPE, subtype)?;
            Ok(kind)
        }
    }

    /// What the decoder's buffers look like right now.
    struct Layout {
        stride: usize,
        rows: usize,
        left: usize,
        top: usize,
        width: usize,
        height: usize,
        deep: bool,
    }

    fn layout(reader: &IMFSourceReader, stream: u32) -> Result<Layout, Failure> {
        // SAFETY: COM getters; the aperture blob is read into a buffer of the
        // exact size of the plain C struct it is documented to hold.
        unsafe {
            let kind = reader.GetCurrentMediaType(stream)?;
            let size = kind.GetUINT64(&MF_MT_FRAME_SIZE)?;
            let (coded_width, coded_height) = ((size >> 32) as usize, size as u32 as usize);
            let deep = kind.GetGUID(&MF_MT_SUBTYPE)? == MFVideoFormat_P010;
            let stride = kind
                .GetUINT32(&MF_MT_DEFAULT_STRIDE)
                .map(|stride| (stride as i32).unsigned_abs() as usize)
                .unwrap_or(coded_width * if deep { 2 } else { 1 });
            let mut blob = [0u8; std::mem::size_of::<MFVideoArea>()];
            let area = kind
                .GetBlob(&MF_MT_MINIMUM_DISPLAY_APERTURE, &mut blob, None)
                .ok()
                .map(|()| std::ptr::read_unaligned(blob.as_ptr().cast::<MFVideoArea>()));
            let (left, top, width, height) = match area {
                Some(area) if area.Area.cx > 0 && area.Area.cy > 0 => (
                    area.OffsetX.value.max(0) as usize,
                    area.OffsetY.value.max(0) as usize,
                    area.Area.cx as usize,
                    area.Area.cy as usize,
                ),
                _ => (0, 0, coded_width, coded_height),
            };
            Ok(Layout {
                stride,
                rows: coded_height,
                // Chroma is shared by 2x2 pixels, so crop on even positions.
                left: left & !1,
                top: top & !1,
                width: width & !1,
                height: height & !1,
                deep,
            })
        }
    }

    /// Ask for 16-bit PCM the AAC encoder accepts. `None` if this track
    /// cannot be decoded.
    fn pcm_type(reader: &IMFSourceReader, stream: u32) -> Option<IMFMediaType> {
        // SAFETY: COM calls on live objects.
        unsafe {
            let native = reader.GetNativeMediaType(stream, 0).ok()?;
            let rate = native.GetUINT32(&MF_MT_AUDIO_SAMPLES_PER_SECOND).ok()?;
            let channels = native.GetUINT32(&MF_MT_AUDIO_NUM_CHANNELS).ok()?;
            let rate = if rate == 44_100 { rate } else { 48_000 };
            let channels = channels.clamp(1, 2);
            let wanted = media_type(&MFMediaType_Audio, &MFAudioFormat_PCM).ok()?;
            for (key, value) in [
                (&MF_MT_AUDIO_BITS_PER_SAMPLE, 16),
                (&MF_MT_AUDIO_SAMPLES_PER_SECOND, rate),
                (&MF_MT_AUDIO_NUM_CHANNELS, channels),
                (&MF_MT_AUDIO_BLOCK_ALIGNMENT, channels * 2),
                (&MF_MT_AUDIO_AVG_BYTES_PER_SECOND, rate * channels * 2),
            ] {
                wanted.SetUINT32(key, value).ok()?;
            }
            reader.SetCurrentMediaType(stream, None, &wanted).ok()?;
            reader.GetCurrentMediaType(stream).ok()
        }
    }

    pub fn to_playable(path: &Path, progress: &Progress) -> Result<Converted, Failure> {
        let _session = Session::start()?;
        let scratch = Scratch::new();
        let sound_lost = run(path, &scratch.0, progress)?;
        let bytes = std::fs::read(&scratch.0).map_err(|error| Failure::Other(error.to_string()))?;
        Ok(Converted { bytes, sound_lost })
    }

    fn run(source: &Path, target: &Path, progress: &Progress) -> Result<bool, Failure> {
        // SAFETY: every pointer passed below is a live local, every COM object
        // is owned by a smart pointer, and locked buffers are copied from
        // before they are unlocked.
        unsafe {
            let reader = MFCreateSourceReaderFromURL(&HSTRING::from(source.as_os_str()), None)?;
            let duration = reader
                .GetPresentationAttribute(MEDIA_SOURCE, &MF_PD_DURATION)
                .ok()
                .and_then(|value| u64::try_from(&value).ok())
                .unwrap_or(0);
            let limit = MAX_MINUTES * 60 * TICKS_PER_SECOND as u64;
            if duration > limit {
                return Err(Failure::TooLong);
            }

            let (mut video, mut audio) = (None, None);
            for index in 0..64 {
                let Ok(native) = reader.GetNativeMediaType(index, 0) else {
                    break;
                };
                let major = native.GetMajorType()?;
                if major == MFMediaType_Video && video.is_none() {
                    video = Some((index, native));
                } else if major == MFMediaType_Audio && audio.is_none() {
                    audio = Some(index);
                }
            }
            let (video, native) =
                video.ok_or_else(|| Failure::Other("the file has no video track".into()))?;
            reader.SetStreamSelection(ANY_STREAM, false)?;
            reader.SetStreamSelection(video, true)?;
            let nv12 = media_type(&MFMediaType_Video, &MFVideoFormat_NV12)?;
            if reader.SetCurrentMediaType(video, None, &nv12).is_err() {
                let p010 = media_type(&MFMediaType_Video, &MFVideoFormat_P010)?;
                reader.SetCurrentMediaType(video, None, &p010)?;
            }
            let pcm = audio.and_then(|index| {
                reader.SetStreamSelection(index, true).ok()?;
                let kind = pcm_type(&reader, index);
                if kind.is_none() {
                    let _ = reader.SetStreamSelection(index, false);
                }
                kind.map(|kind| (index, kind))
            });
            let sound_lost = audio.is_some() && pcm.is_none();

            // The tag says how the stored picture is turned counter-clockwise.
            let turn = match native.GetUINT32(&MF_MT_VIDEO_ROTATION).unwrap_or(0) {
                90 => Turn::Quarter,
                180 => Turn::Half,
                270 => Turn::ThreeQuarters,
                _ => Turn::None,
            };
            let mut shape = layout(&reader, video)?;
            let scaled = fit(shape.width, shape.height);
            let (width, height) = match turn {
                Turn::None | Turn::Half => scaled,
                Turn::Quarter | Turn::ThreeQuarters => (scaled.1, scaled.0),
            };

            let mut options = None;
            MFCreateAttributes(&mut options, 1)?;
            let options = options.ok_or_else(|| Failure::Other("no attributes".into()))?;
            // Sound and picture arrive in file order, so the writer never has
            // to hold one back for the other, and must not block waiting.
            options.SetUINT32(&MF_SINK_WRITER_DISABLE_THROTTLING, 1)?;
            let writer =
                MFCreateSinkWriterFromURL(&HSTRING::from(target.as_os_str()), None, &options)?;
            let describe = |kind: &IMFMediaType| -> Result<(), Error> {
                kind.SetUINT64(&MF_MT_FRAME_SIZE, pair(width as u32, height as u32))?;
                kind.SetUINT64(&MF_MT_FRAME_RATE, pair(30, 1))?;
                kind.SetUINT64(&MF_MT_PIXEL_ASPECT_RATIO, pair(1, 1))?;
                kind.SetUINT32(&MF_MT_INTERLACE_MODE, MFVideoInterlace_Progressive.0 as u32)
            };
            let encoded = media_type(&MFMediaType_Video, &MFVideoFormat_H264)?;
            describe(&encoded)?;
            encoded.SetUINT32(&MF_MT_AVG_BITRATE, VIDEO_BITRATE)?;
            // Baseline has no B-frames, which the in-app decoder needs.
            encoded.SetUINT32(&MF_MT_MPEG2_PROFILE, eAVEncH264VProfile_Base.0 as u32)?;
            let video_out = writer.AddStream(&encoded)?;
            let plain = media_type(&MFMediaType_Video, &MFVideoFormat_NV12)?;
            describe(&plain)?;
            writer.SetInputMediaType(video_out, &plain, None)?;
            let audio_out = match &pcm {
                None => None,
                Some((index, kind)) => {
                    let aac = media_type(&MFMediaType_Audio, &MFAudioFormat_AAC)?;
                    for key in [&MF_MT_AUDIO_SAMPLES_PER_SECOND, &MF_MT_AUDIO_NUM_CHANNELS] {
                        aac.SetUINT32(key, kind.GetUINT32(key)?)?;
                    }
                    aac.SetUINT32(&MF_MT_AUDIO_BITS_PER_SAMPLE, 16)?;
                    aac.SetUINT32(&MF_MT_AUDIO_AVG_BYTES_PER_SECOND, 16_000)?;
                    let stream = writer.AddStream(&aac)?;
                    writer.SetInputMediaType(stream, kind, None)?;
                    Some((*index, stream))
                }
            };
            writer.BeginWriting()?;

            let mut open = 1 + usize::from(audio_out.is_some());
            let mut next_picture = i64::MIN;
            let mut pictures = 0u64;
            while open > 0 {
                if progress.is_cancelled() {
                    return Err(Failure::Cancelled);
                }
                let (mut index, mut flags, mut time, mut sample) = (0, 0, 0, None);
                reader.ReadSample(
                    ANY_STREAM,
                    0,
                    Some(&mut index),
                    Some(&mut flags),
                    Some(&mut time),
                    Some(&mut sample),
                )?;
                if flags & MF_SOURCE_READERF_ERROR.0 as u32 != 0 {
                    return Err(Failure::Other("the file could not be read".into()));
                }
                if flags & MF_SOURCE_READERF_CURRENTMEDIATYPECHANGED.0 as u32 != 0 && index == video
                {
                    shape = layout(&reader, video)?;
                }
                if let Some(sample) = sample {
                    // A file may claim no duration, or a false one.
                    if time > limit as i64 {
                        return Err(Failure::TooLong);
                    }
                    if index == video {
                        // Keep at most 30 pictures a second.
                        if time >= next_picture {
                            next_picture = time + TICKS_PER_SECOND / 31;
                            let nv12 = picture(&sample, &shape, turn, scaled)?;
                            writer.WriteSample(video_out, &wrap(&nv12, time)?)?;
                            pictures += 1;
                        }
                        progress.set(time, duration);
                    } else if let Some((_, stream)) = audio_out {
                        writer.WriteSample(stream, &sample)?;
                    }
                }
                if flags & MF_SOURCE_READERF_ENDOFSTREAM.0 as u32 != 0 {
                    open -= 1;
                    let ended = match audio_out {
                        Some((source, stream)) if source == index => stream,
                        _ => video_out,
                    };
                    writer.NotifyEndOfSegment(ended)?;
                }
            }
            if pictures == 0 {
                return Err(Failure::MissingCodec);
            }
            writer.Finalize()?;
            Ok(sound_lost)
        }
    }

    fn picture(
        sample: &IMFSample,
        shape: &Layout,
        turn: Turn,
        scaled: (usize, usize),
    ) -> Result<Vec<u8>, Failure> {
        // SAFETY: the slice covers exactly the bytes `Lock` reported and is
        // dropped before `Unlock`.
        unsafe {
            let buffer = sample.ConvertToContiguousBuffer()?;
            let (mut data, mut length) = (std::ptr::null_mut(), 0);
            buffer.Lock(&mut data, None, Some(&mut length))?;
            let picture = Picture {
                data: std::slice::from_raw_parts(data, length as usize),
                stride: shape.stride,
                rows: shape.rows,
                left: shape.left,
                top: shape.top,
                width: shape.width,
                height: shape.height,
                deep: shape.deep,
            };
            let result = picture
                .check()
                .map(|()| picture.to_nv12(turn, scaled))
                .map_err(Failure::Other);
            buffer.Unlock()?;
            result
        }
    }

    fn wrap(bytes: &[u8], time: i64) -> Result<IMFSample, Failure> {
        // SAFETY: the buffer is created with room for exactly `bytes`.
        unsafe {
            let buffer = MFCreateMemoryBuffer(bytes.len() as u32)?;
            let mut data = std::ptr::null_mut();
            buffer.Lock(&mut data, None, None)?;
            std::ptr::copy_nonoverlapping(bytes.as_ptr(), data, bytes.len());
            buffer.Unlock()?;
            buffer.SetCurrentLength(bytes.len() as u32)?;
            let sample = MFCreateSample()?;
            sample.AddBuffer(&buffer)?;
            sample.SetSampleTime(time)?;
            sample.SetSampleDuration(TICKS_PER_SECOND / 30)?;
            Ok(sample)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_is_bounded_even_and_never_enlarged() {
        assert_eq!(fit(3840, 2160), (1280, 720));
        assert_eq!(fit(1080, 1920), (720, 1280));
        assert_eq!(fit(641, 479), (640, 478));
        assert_eq!(fit(4000, 1), (1280, 2));
    }

    #[test]
    fn planes_turn_clockwise() {
        // 1 2 3
        // 4 5 6
        let plane = [1, 2, 3, 4, 5, 6];
        assert_eq!(turned(&plane, 3, 2, Turn::Quarter), [4, 1, 5, 2, 6, 3]);
        assert_eq!(turned(&plane, 3, 2, Turn::Half), [6, 5, 4, 3, 2, 1]);
        assert_eq!(
            turned(&plane, 3, 2, Turn::ThreeQuarters),
            [3, 6, 2, 5, 1, 4]
        );
    }

    #[test]
    fn padding_is_cropped_and_ten_bit_becomes_eight() {
        // 4x2 visible inside a 6-byte stride with 4 rows.
        let mut data = vec![9u8; 6 * 4 + 6 * 2];
        for y in 0..2 {
            for x in 0..4 {
                data[y * 6 + x] = 100;
            }
        }
        data[24..28].copy_from_slice(&[10, 20, 10, 20]);
        let picture = Picture {
            data: &data,
            stride: 6,
            rows: 4,
            left: 0,
            top: 0,
            width: 4,
            height: 2,
            deep: false,
        };
        picture.check().unwrap();
        let expected = [&[100u8; 8][..], &[10, 20, 10, 20]].concat();
        assert_eq!(picture.to_nv12(Turn::None, (4, 2)), expected);

        let wide: Vec<u8> = data.iter().flat_map(|byte| [0xFF, *byte]).collect();
        let picture = Picture {
            data: &wide,
            stride: 12,
            deep: true,
            ..picture
        };
        picture.check().unwrap();
        assert_eq!(picture.to_nv12(Turn::None, (4, 2)), expected);
        let short = Picture {
            data: &wide[..40],
            ..picture
        };
        assert!(short.check().is_err());
    }

    #[test]
    fn progress_stays_in_range() {
        let progress = Progress::default();
        assert_eq!(progress.percent(), 0);
        progress.set(5, 0);
        assert_eq!(progress.percent(), 100);
        progress.set(-1, 100);
        assert_eq!(progress.percent(), 1);
    }
}
