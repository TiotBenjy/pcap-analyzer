//! `thumbs`: images of every decoded format, plus truncated and oversized ones.

use netsift_fixtures::images;

use super::{Out, Result, Seeds};

pub const SEEDS: Seeds = Seeds {
    handmade,
    ..Seeds::NONE
};

fn handmade(out: &mut Out) -> Result {
    let imgs = [
        ("png", images::png(24, 16, 0)),
        ("jpeg", images::jpeg(24, 16, 1)),
        ("gif", images::gif(24, 16, 2)),
        ("webp", images::webp(24, 16, 3)),
        ("bmp", images::bmp(24, 16, 4)),
        ("ico", images::ico(16)),
        ("pixel", images::pixel_gif()),
        ("truncated", images::truncated_jpeg(24, 16, 200)),
        ("bomb", images::dimension_bomb_png(100_000, 100_000)),
    ];
    for (name, img) in &imgs {
        out.put("thumbs", name, img)?;
    }
    Ok(())
}
