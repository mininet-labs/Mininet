//! Remove everything but pictures and timing from GIF and animated WebP.
//!
//! An animation is posted as the person's own file, because re-encoding it
//! would cost quality. Comments, EXIF, XMP and colour profiles can carry a
//! location or a device name, so the file is rebuilt from an allow-list of
//! blocks. Anything that cannot be walked to its end is refused: `None`.

/// The same animation without tags, or `None` if the file is damaged.
pub(crate) fn strip(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.starts_with(b"GIF8") {
        gif(bytes)
    } else {
        webp(bytes)
    }
}

/// Bytes in a colour table announced by a packed GIF field.
fn colour_table(packed: u8) -> usize {
    if packed & 0x80 == 0 {
        0
    } else {
        3 << ((packed & 7) + 1)
    }
}

fn gif(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut at = 13 + colour_table(*bytes.get(10)?);
    let mut out = bytes.get(..at)?.to_vec();
    // Length of a run of data sub-blocks, with its terminator.
    let blocks = |from: usize| -> Option<usize> {
        let mut end = from;
        loop {
            let size = usize::from(*bytes.get(end)?);
            end += 1 + size;
            if size == 0 {
                return Some(end - from);
            }
        }
    };
    loop {
        match bytes.get(at) {
            // Some writers leave the trailer out. What follows it is dropped.
            None | Some(0x3B) if at <= bytes.len() => {
                out.push(0x3B);
                return Some(out);
            }
            Some(0x2C) => {
                let data = at + 10 + colour_table(*bytes.get(at + 9)?) + 1;
                let end = data + blocks(data)?;
                out.extend_from_slice(bytes.get(at..end)?);
                at = end;
            }
            Some(0x21) => {
                let end = at + 2 + blocks(at + 2)?;
                let block = bytes.get(at..end)?;
                match block[1] {
                    // Timing and transparency: exactly four bytes.
                    0xF9 if block.len() == 8 && block[2] == 4 => out.extend_from_slice(block),
                    // How often to repeat: a fixed form with two free bytes.
                    0xFF if block.len() == 19
                        && matches!(&block[2..14], b"\x0BNETSCAPE2.0" | b"\x0BANIMEXTS1.0")
                        && block[14..16] == [3, 1] =>
                    {
                        out.extend_from_slice(block);
                    }
                    _ => {}
                }
                at = end;
            }
            _ => return None,
        }
    }
}

fn webp(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.get(..4)? != b"RIFF" || bytes.get(8..12)? != b"WEBP" {
        return None;
    }
    let size = u32::from_le_bytes(bytes[4..8].try_into().ok()?) as usize;
    let body = bytes.get(12..size.checked_add(8)?)?;
    let mut out = b"RIFF\0\0\0\0WEBP".to_vec();
    webp_chunks(body, false, &mut out)?;
    let size = u32::try_from(out.len() - 8).ok()?;
    out[4..8].copy_from_slice(&size.to_le_bytes());
    Some(out)
}

fn webp_chunks(mut body: &[u8], in_frame: bool, out: &mut Vec<u8>) -> Option<()> {
    while !body.is_empty() {
        let kind = body.get(..4)?;
        let size = u32::from_le_bytes(body.get(4..8)?.try_into().ok()?) as usize;
        let data = body.get(8..size.checked_add(8)?)?;
        let kept = match (kind, in_frame) {
            (b"VP8 " | b"VP8L" | b"ALPH", _) => Some(data.to_vec()),
            (b"ANIM", false) => Some(data.get(..6)?.to_vec()),
            (b"VP8X", false) => {
                let mut header = data.get(..10)?.to_vec();
                // Only "has transparency" and "is animated" remain true.
                header[0] &= 0x12;
                header[1..4].fill(0);
                Some(header)
            }
            (b"ANMF", false) => {
                let mut frame = data.get(..16)?.to_vec();
                webp_chunks(&data[16..], true, &mut frame)?;
                Some(frame)
            }
            _ => None,
        };
        if let Some(kept) = kept {
            out.extend_from_slice(kind);
            out.extend_from_slice(&u32::try_from(kept.len()).ok()?.to_le_bytes());
            out.extend_from_slice(&kept);
            if kept.len() % 2 == 1 {
                out.push(0);
            }
        }
        // Chunks are padded to even lengths; the last pad may be missing.
        body = body.get(8 + size + size % 2..).unwrap_or_default();
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::AnimationDecoder;
    use std::io::Cursor;

    /// Generated two-frame animations; see `testdata/README.md`.
    const GIF: &[u8] = include_bytes!("../testdata/two-frames.gif");
    const WEBP: &[u8] = include_bytes!("../testdata/two-frames.webp");
    const PLACE: &[u8] = b"+51.5-000.1/";

    fn has_place(bytes: &[u8]) -> bool {
        bytes.windows(PLACE.len()).any(|window| window == PLACE)
    }

    fn frames(bytes: &[u8]) -> Vec<(image::Delay, Vec<u8>)> {
        let frames = if bytes.starts_with(b"GIF") {
            image::codecs::gif::GifDecoder::new(Cursor::new(bytes))
                .unwrap()
                .into_frames()
                .collect_frames()
        } else {
            image::codecs::webp::WebPDecoder::new(Cursor::new(bytes))
                .unwrap()
                .into_frames()
                .collect_frames()
        };
        frames
            .unwrap()
            .into_iter()
            .map(|frame| (frame.delay(), frame.into_buffer().into_raw()))
            .collect()
    }

    fn chunk(kind: &[u8; 4], data: &[u8]) -> Vec<u8> {
        let mut out = kind.to_vec();
        out.extend_from_slice(&(data.len() as u32).to_le_bytes());
        out.extend_from_slice(data);
        out.resize(out.len() + data.len() % 2, 0);
        out
    }

    #[test]
    fn gif_keeps_pictures_and_timing_but_no_tags() {
        let start = 13 + colour_table(GIF[10]);
        let block = |head: &[u8]| [head, &[PLACE.len() as u8], PLACE, &[0]].concat();
        let tagged = [
            &GIF[..start],
            &block(&[0x21, 0xFE]),
            &block(b"\x21\xFF\x0BXMP DataXMP"),
            &block(b"\x21\xFF\x0BNETSCAPE2.0"),
            &block(&[0x21, 0xF9]),
            &GIF[start..],
            PLACE,
        ]
        .concat();
        let clean = strip(&tagged).unwrap();
        assert!(!has_place(&clean));
        assert_eq!(frames(&clean).len(), 2);
        assert_eq!(frames(&clean), frames(GIF));
        let repeats = |bytes: &[u8]| bytes.windows(11).any(|window| window == b"NETSCAPE2.0");
        assert!(repeats(GIF) && repeats(&clean));
    }

    #[test]
    fn webp_keeps_pictures_and_timing_but_no_tags() {
        let mut tagged = WEBP.to_vec();
        for kind in [b"EXIF", b"XMP ", b"ICCP", b"note"] {
            tagged.extend_from_slice(&chunk(kind, PLACE));
        }
        let size = (tagged.len() - 8) as u32;
        tagged[4..8].copy_from_slice(&size.to_le_bytes());
        tagged[20] |= 0x2C;
        tagged.extend_from_slice(PLACE);
        let clean = strip(&tagged).unwrap();
        assert!(!has_place(&clean));
        assert_eq!(clean[20] & 0x2C, 0);
        assert_eq!(frames(&clean).len(), 2);
        assert_eq!(frames(&clean), frames(WEBP));

        // An unknown chunk inside a frame goes too.
        let frame = [&[0; 16][..], &chunk(b"VP8L", b"x"), &chunk(b"note", PLACE)].concat();
        let mut out = Vec::new();
        webp_chunks(&chunk(b"ANMF", &frame), false, &mut out).unwrap();
        assert!(!has_place(&out) && out.ends_with(b"x\0"));
    }

    #[test]
    fn cut_or_damaged_files_never_panic() {
        for file in [GIF, WEBP] {
            for end in 0..file.len() {
                let _ = strip(&file[..end]);
                let mut damaged = file.to_vec();
                damaged[end] ^= 0xFF;
                let _ = strip(&damaged);
            }
            assert!(strip(&file[..file.len() / 2]).is_none());
        }
    }
}
