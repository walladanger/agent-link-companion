use image::codecs::png::PngEncoder;
use image::{ExtendedColorType, ImageEncoder, Luma};
use qrcode::render::svg;
use qrcode::{EcLevel, QrCode};

use crate::error::OpenCodeError;

/// SVG QR of `payload`. Error correction is L so a combined link with several
/// addresses still fits. The SVG does not embed the payload as text.
pub fn render_qr_svg(payload: &str) -> Result<String, OpenCodeError> {
    let code = encode(payload)?;
    Ok(code
        .render::<svg::Color>()
        .min_dimensions(280, 280)
        .quiet_zone(true)
        .build())
}

pub fn render_qr_png(payload: &str) -> Result<Vec<u8>, OpenCodeError> {
    let code = encode(payload)?;
    let image = code
        .render::<Luma<u8>>()
        .min_dimensions(320, 320)
        .quiet_zone(true)
        .build();
    let mut bytes = Vec::new();
    PngEncoder::new(&mut bytes)
        .write_image(
            image.as_raw(),
            image.width(),
            image.height(),
            ExtendedColorType::L8,
        )
        .map_err(|err| OpenCodeError::Message(format!("png encode: {err}")))?;
    Ok(bytes)
}

fn encode(payload: &str) -> Result<QrCode, OpenCodeError> {
    QrCode::with_error_correction_level(payload.as_bytes(), EcLevel::L)
        .map_err(|err| OpenCodeError::Message(format!("qr encode: {err}")))
}
