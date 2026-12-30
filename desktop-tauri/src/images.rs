//! Todo lo que se dibuja pasa por aquí: la ventana solo recibe imágenes que ha
//! vuelto a crear este proceso, nunca los bytes que envió otra persona.

use std::io::Cursor;

use base64::prelude::{Engine as _, BASE64_STANDARD};
use image::codecs::jpeg::JpegEncoder;
use image::{DynamicImage, ImageDecoder, ImageFormat, ImageReader, Limits};

pub const PHOTO_SIDE: u32 = 2560;
const THUMB_SIDE: u32 = 320;
const THUMB_BYTES: usize = 16 << 10;
const MAX_PIXELS: u64 = 100_000_000;

/// Las medidas las declara el archivo: se comprueban antes de reservar memoria.
fn decode(bytes: &[u8], max_pixels: u64) -> Option<DynamicImage> {
    let mut r = ImageReader::new(Cursor::new(bytes)).with_guessed_format().ok()?;
    let mut l = Limits::default();
    l.max_alloc = Some(max_pixels * 8);
    r.limits(l);
    let mut d = r.into_decoder().ok()?;
    let (w, h) = d.dimensions();
    if w == 0 || h == 0 || w as u64 * h as u64 > max_pixels {
        return None;
    }
    let turn = d.orientation().ok();
    let mut i = DynamicImage::from_decoder(d).ok()?;
    if let Some(t) = turn {
        i.apply_orientation(t);
    }
    Some(i)
}

fn fit(i: &DynamicImage, side: u32) -> DynamicImage {
    if i.width().max(i.height()) <= side {
        return i.clone();
    }
    i.resize(side, side, image::imageops::FilterType::Triangle)
}

fn jpeg(i: &DynamicImage, quality: u8) -> Option<Vec<u8>> {
    // JPEG no tiene transparencia: se pone sobre blanco.
    let flat = if i.color().has_alpha() {
        let mut o = i.to_rgba8();
        for p in o.pixels_mut() {
            let a = p[3] as u32;
            for c in 0..3 {
                p[c] = ((p[c] as u32 * a + 255 * (255 - a)) / 255) as u8;
            }
        }
        DynamicImage::ImageRgba8(o).to_rgb8()
    } else {
        i.to_rgb8()
    };
    let mut out = vec![];
    JpegEncoder::new_with_quality(&mut out, quality).encode_image(&flat).ok()?;
    Some(out)
}

pub struct Photo {
    /// Sin ubicación, fecha ni otros datos del original.
    pub jpeg: Vec<u8>,
    pub thumbnail: Option<Vec<u8>>,
}

/// Rehace una imagen propia antes de enviarla.
pub fn photo(bytes: &[u8]) -> Option<Photo> {
    let i = fit(&decode(bytes, MAX_PIXELS)?, PHOTO_SIDE);
    let small = [THUMB_SIDE, 240, 160].iter().flat_map(|s| [75, 55, 35].map(|q| (*s, q)));
    let thumbnail = small.into_iter().find_map(|(s, q)| jpeg(&fit(&i, s), q).filter(|b| b.len() <= THUMB_BYTES));
    Some(Photo { jpeg: jpeg(&i, 85)?, thumbnail })
}

/// Miniatura ajena, lista para la ventana.
pub fn thumbnail(bytes: &[u8]) -> Option<String> {
    Some(data_url(&jpeg(&fit(&decode(bytes, 1 << 20)?, THUMB_SIDE), 80)?))
}

pub fn data_url(jpeg: &[u8]) -> String {
    format!("data:image/jpeg;base64,{}", BASE64_STANDARD.encode(jpeg))
}

/// Imagen ajena completa, lista para la ventana.
pub fn view(bytes: &[u8]) -> Option<Vec<u8>> {
    let i = fit(&decode(bytes, MAX_PIXELS)?, PHOTO_SIDE);
    if !i.color().has_alpha() {
        return jpeg(&i, 90);
    }
    let mut out = Cursor::new(vec![]);
    i.write_to(&mut out, ImageFormat::Png).ok()?;
    Some(out.into_inner())
}

pub fn mime(head: &[u8]) -> Option<&'static str> {
    let f = image::guess_format(head).ok()?;
    [ImageFormat::Jpeg, ImageFormat::Png, ImageFormat::WebP, ImageFormat::Gif].contains(&f).then(|| f.to_mime_type())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(w: u32, h: u32) -> DynamicImage {
        DynamicImage::ImageRgb8(image::RgbImage::from_fn(w, h, |x, y| image::Rgb([x as u8, y as u8, (x * y) as u8])))
    }

    #[test]
    fn photos_lose_their_metadata_and_keep_their_orientation() {
        let raw = jpeg(&sample(400, 100), 90).unwrap();
        // EXIF con orientación 6 (girar 90°) y una marca que no debe salir.
        let mut tiff = b"II*\0\x08\0\0\0\x02\0\x0e\x01\x02\0\x0a\0\0\0\x26\0\0\0\x12\x01\x03\0\x01\0\0\0\x06\0\0\0\0\0\0\0".to_vec();
        tiff.extend(b"MARCA-GPS\0");
        let mut exif = b"Exif\0\0".to_vec();
        exif.extend(&tiff);
        let mut b = raw[..2].to_vec();
        b.extend([0xff, 0xe1]);
        b.extend(((exif.len() + 2) as u16).to_be_bytes());
        b.extend(&exif);
        b.extend(&raw[2..]);
        assert!(b.windows(9).any(|w| w == b"MARCA-GPS"));
        let p = photo(&b).unwrap();
        for out in [&p.jpeg, p.thumbnail.as_ref().unwrap(), &view(&b).unwrap()] {
            assert!(!out.windows(5).any(|w| w == b"MARCA") && !out.windows(4).any(|w| w == b"Exif"));
            let i = decode(out, MAX_PIXELS).unwrap();
            assert!(i.height() > i.width());
        }
    }

    #[test]
    fn hostile_images_are_refused() {
        // PNG que declara 60000 × 60000.
        let mut png = Cursor::new(vec![]);
        sample(4, 4).write_to(&mut png, ImageFormat::Png).unwrap();
        let mut png = png.into_inner();
        png[16..24].copy_from_slice(&[0, 0, 0xea, 0x60, 0, 0, 0xea, 0x60]);
        assert!(view(&png).is_none() && photo(&png).is_none() && thumbnail(&png).is_none());
        for b in [&b"<svg xmlns='http://www.w3.org/2000/svg'/>"[..], b"GIF89a", b""] {
            assert!(view(b).is_none() && thumbnail(b).is_none());
        }
        assert_eq!(mime(b"<svg xmlns="), None);
        assert_eq!(mime(b"\xff\xd8\xff\xe0"), Some("image/jpeg"));
    }

    #[test]
    fn thumbnails_fit() {
        let noise = DynamicImage::ImageRgb8(image::RgbImage::from_fn(3000, 2000, |x, y| {
            let n = (x.wrapping_mul(2654435761) ^ y.wrapping_mul(40503)).wrapping_mul(2246822519);
            image::Rgb([n as u8, (n >> 8) as u8, (n >> 16) as u8])
        }));
        let p = photo(&jpeg(&noise, 60).unwrap()).unwrap();
        assert!(p.thumbnail.is_none_or(|t| t.len() <= THUMB_BYTES));
        assert_eq!(decode(&p.jpeg, MAX_PIXELS).unwrap().width(), PHOTO_SIDE);
    }
}
