use super::*;
use crate::doc::{BarRow, EventRow, Part, Series, StackedRow, Tone, Unit};

fn texts(g: &Geometry) -> Vec<(u32, u32, u32, Anchor, String)> {
    g.shapes
        .iter()
        .filter_map(|s| match s {
            Shape::Text {
                x,
                y,
                size,
                anchor,
                text,
                ..
            } => Some((*x, *y, *size, *anchor, text.clone())),
            _ => None,
        })
        .collect()
}

/// Horizontal extent of a label from its estimated width.
fn extent(x: u32, size: u32, anchor: Anchor, text: &str) -> (i64, i64) {
    let w = i64::from(estimate(text, size));
    let x = i64::from(x);
    match anchor {
        Anchor::Start => (x, x + w),
        Anchor::Middle => (x - w / 2, x + w - w / 2),
        Anchor::End => (x - w, x),
    }
}

/// No label leaves the box, no two labels on the same line overlap, no text below the minimum
/// size, every mark inside the box.
fn assert_readable(g: &Geometry) {
    let labels = texts(g);
    for (x, y, size, anchor, text) in &labels {
        assert!(*size >= MIN_SIZE, "{text:?} at size {size}");
        let (start, end) = extent(*x, *size, *anchor, text);
        assert!(
            start >= 0 && end <= i64::from(g.width) + 1,
            "{text:?} [{start}, {end}] outside 0..{}",
            g.width
        );
        assert!(*y <= g.height, "{text:?} below the box");
    }
    for (i, (x1, y1, s1, a1, t1)) in labels.iter().enumerate() {
        for (x2, y2, s2, a2, t2) in labels.iter().skip(i + 1) {
            if y1.abs_diff(*y2) >= (*s1).max(*s2) {
                continue;
            }
            let (start1, end1) = extent(*x1, *s1, *a1, t1);
            let (start2, end2) = extent(*x2, *s2, *a2, t2);
            assert!(end1 <= start2 || end2 <= start1, "{t1:?} overlaps {t2:?}");
        }
    }
    for s in &g.shapes {
        match s {
            Shape::Rect {
                x,
                y,
                width,
                height,
                ..
            } => assert!(x + width <= g.width && y + height <= g.height, "{s:?}"),
            Shape::Line { x1, x2, y1, y2, .. } => {
                assert!(
                    (*x1).max(*x2) <= g.width && (*y1).max(*y2) <= g.height,
                    "{s:?}"
                );
            }
            Shape::Mark { cx, cy, r, .. } => {
                assert!(cx + r <= g.width + 2 && cy + r <= g.height, "{s:?}");
            }
            Shape::Text { .. } => {}
        }
    }
}

fn bar(label: &str, value: u64, shown: &str) -> BarRow {
    BarRow {
        label: label.to_owned(),
        value,
        shown: shown.to_owned(),
        tone: Tone::Series(0),
    }
}

#[test]
fn value_axes_are_rounded() {
    assert_eq!(nice_125(1), 1);
    assert_eq!(nice_125(3), 5);
    assert_eq!(nice_125(7), 10);
    assert_eq!(nice_125(11), 20);
    assert_eq!(nice_125(4_500), 5_000);
    // 0 to 1,000 in five steps of 200.
    assert_eq!(nice_axis(1_000, Unit::Count, 5), (200, 5));
    assert_eq!(nice_axis(999, Unit::Count, 5), (200, 5));
    assert_eq!(nice_axis(0, Unit::Count, 5), (1, 1));
    // Bytes step by powers of 1024: 3.4 MiB in steps of 1 MiB.
    let mib: u64 = 1024 * 1024;
    assert_eq!(
        nice_axis(3 * mib + mib / 2, Unit::Bytes, 5),
        (u128::from(mib), 4)
    );
    // 600 KiB: steps of 200 KiB; 900 KiB in 4 steps: 1 MiB (never 1000 KiB).
    assert_eq!(nice_axis(600 * 1024, Unit::Bytes, 5), (200 * 1024, 3));
    assert_eq!(
        nice_axis(3_000 * 1024, Unit::Bytes, 4),
        (u128::from(mib), 3)
    );
    // 1.9 GiB in 4 steps: 512 MiB, read 512 MiB, 1 GiB, 1.5 GiB, 2 GiB (not 1.4 GiB for 1500 MiB).
    let (step, n) = nice_axis(1_950 * mib, Unit::Bytes, 4);
    assert_eq!((step, n), (512 * u128::from(mib), 4));
    let labels: Vec<String> = (1..=n)
        .map(|i| tick_label(Lang::En, step * u128::from(i), Unit::Bytes))
        .collect();
    assert_eq!(
        labels,
        ["512\u{a0}MiB", "1\u{a0}GiB", "1.5\u{a0}GiB", "2\u{a0}GiB"]
    );
    // Under 1000 MiB, 500 MiB steps stay.
    assert_eq!(
        nice_axis(900 * mib, Unit::Bytes, 4),
        (500 * u128::from(mib), 2)
    );
    // Below a kibibyte, plain bytes.
    assert_eq!(nice_axis(900, Unit::Bytes, 5), (200, 5));
    // Never overflows.
    let (step, n) = nice_axis(u64::MAX, Unit::Bytes, 5);
    assert!(step * u128::from(n) >= u128::from(u64::MAX));
    let (step, n) = nice_axis(u64::MAX, Unit::Count, 5);
    assert!(step * u128::from(n) >= u128::from(u64::MAX));
}

#[test]
fn graduations_read_in_the_language() {
    assert_eq!(tick_label(Lang::En, 0, Unit::Bytes), "0\u{a0}B");
    assert_eq!(
        tick_label(Lang::En, 2 * 1024 * 1024, Unit::Bytes),
        "2\u{a0}MiB"
    );
    assert_eq!(tick_label(Lang::En, 1536, Unit::Bytes), "1.5\u{a0}KiB");
    assert_eq!(tick_label(Lang::Fr, 1536, Unit::Bytes), "1,5\u{a0}Kio");
    assert_eq!(tick_label(Lang::Fr, 512, Unit::Bytes), "512\u{a0}o");
    assert_eq!(tick_label(Lang::En, 12_000, Unit::Count), "12,000");
    assert_eq!(tick_label(Lang::Fr, 12_000, Unit::Count), "12\u{202f}000");
}

#[test]
fn time_axes_take_a_round_step_that_fits() {
    // 2023-11-14 22:13:20 UTC, 20 minutes, 560 units: steps of 5 minutes, labels HH:MM.
    let from = 1_700_000_000;
    let (ticks, caption) = time_ticks(from, from + 1200, 560, 10);
    assert_eq!(caption, "2023-11-14 (UTC)");
    let labels: Vec<&str> = ticks.iter().map(|t| t.1.as_str()).collect();
    assert_eq!(labels, ["22:15", "22:20", "22:25", "22:30"]);
    assert!(ticks.iter().all(|t| t.0 % 300 == 0));
    // Narrower: fewer graduations, same rounding.
    let (narrow, _) = time_ticks(from, from + 1200, 120, 10);
    assert!(narrow.len() < ticks.len() && !narrow.is_empty());
    // 40 seconds: seconds shown.
    let (ticks, _) = time_ticks(from, from + 40, 560, 10);
    assert!(ticks.iter().all(|t| t.1.len() == 8), "{ticks:?}");
    // Over several days: the day in every graduation, or dates only.
    let (ticks, caption) = time_ticks(from, from + 3 * 86_400, 560, 10);
    assert_eq!(caption, "UTC");
    // `HH:MM`, the date (`MM-DD`) at midnight, or dates only.
    assert!(
        ticks.iter().all(|t| t.1.len() == 5 || t.1.len() == 10),
        "{ticks:?}"
    );
    assert!(
        ticks
            .iter()
            .filter(|t| t.0 % 86_400 == 0)
            .all(|t| t.1.contains('-') || t.1.len() == 10),
        "{ticks:?}"
    );
    let (ticks, _) = time_ticks(from, from + 400 * 86_400, 560, 10);
    assert!(ticks.iter().all(|t| t.1.len() == 10), "{ticks:?}");
    // Under a second: no graduation, the instant in the caption.
    let (ticks, caption) = time_ticks(from, from, 560, 10);
    assert_eq!(ticks, Vec::new());
    assert_eq!(caption, "2023-11-14 22:13:20 (UTC)");
    // Extreme instants: no overflow, a bounded number of graduations.
    let (ticks, _) = time_ticks(i64::MIN / 1_000_000_000, i64::MAX / 1_000_000_000, 560, 10);
    assert!(ticks.len() <= 64);
}

#[test]
fn labels_are_cut_to_their_room() {
    assert_eq!(fit("HTTP", 11, 100), "HTTP");
    let cut = fit(&"a".repeat(100), 11, 60);
    assert!(cut.ends_with('\u{2026}'));
    assert!(estimate(&cut, 11) <= 60, "{cut}");
    // Wide scripts count a full em.
    assert_eq!(estimate("\u{4e2d}\u{6587}", 10), 20);
    let cjk = fit(&"\u{4e2d}".repeat(40), 10, 50);
    assert!(estimate(&cjk, 10) <= 50 && cjk.ends_with('\u{2026}'));
}

#[test]
fn bars_stand_beside_short_labels_and_under_long_ones() {
    let short = geometry(
        &Chart::Bars {
            title: String::new(),
            rows: vec![bar("HTTP", 9_000, "9.0 KiB"), bar("DNS", 3_000, "2.9 KiB")],
            legend: Vec::new(),
        },
        Lang::En,
        WIDTH,
    );
    assert_readable(&short);
    let t = texts(&short);
    assert_eq!(t[0].3, Anchor::End, "label beside, right-aligned");
    // Proportional bars, the largest leaving room for its value.
    let widths: Vec<u32> = short
        .shapes
        .iter()
        .filter_map(|s| match s {
            Shape::Rect { width, .. } => Some(*width),
            _ => None,
        })
        .collect();
    assert_eq!(widths.len(), 2);
    assert!(
        widths[0] / 3 == widths[1] || widths[0] / 3 == widths[1] + 1,
        "{widths:?}"
    );
    let long_name = "very-long-subdomain.of-an-example-domain.example.com";
    for width in [WIDTH, NARROW] {
        let long = geometry(
            &Chart::Bars {
                title: String::new(),
                rows: vec![bar(long_name, 10, "10"), bar("x", 0, "0")],
                legend: Vec::new(),
            },
            Lang::En,
            width,
        );
        assert_readable(&long);
        let t = texts(&long);
        assert_eq!(t[0].3, Anchor::Start, "label above its bar");
        if width == WIDTH {
            assert_eq!(t[0].4, long_name, "whole at full width");
        }
        // A zero value has no bar.
        let bars = long
            .shapes
            .iter()
            .filter(|s| matches!(s, Shape::Rect { .. }))
            .count();
        assert_eq!(bars, 1);
    }
}

#[test]
fn stacked_parts_end_at_their_running_total() {
    let g = geometry(
        &Chart::StackedBars {
            title: String::new(),
            parts: vec![
                Part {
                    label: "Sent".to_owned(),
                    tone: Tone::Series(0),
                },
                Part {
                    label: "Received".to_owned(),
                    tone: Tone::Series(1),
                },
            ],
            rows: vec![
                StackedRow {
                    label: "10.0.0.1".to_owned(),
                    values: vec![300, 100],
                    shown: "400 B".to_owned(),
                },
                StackedRow {
                    label: "10.0.0.2".to_owned(),
                    values: vec![0, 200],
                    shown: "200 B".to_owned(),
                },
            ],
        },
        Lang::En,
        WIDTH,
    );
    assert_readable(&g);
    let rects: Vec<(u32, u32, Color)> = g
        .shapes
        .iter()
        .filter_map(|s| match s {
            Shape::Rect {
                x, width, color, ..
            } => Some((*x, *width, *color)),
            _ => None,
        })
        .collect();
    // Two legend swatches, then the parts: two, then one.
    assert_eq!(rects.len(), 5, "{rects:?}");
    let (a, b, c) = (rects[2], rects[3], rects[4]);
    assert_eq!(a.2, Color::Series(0));
    assert_eq!(b.2, Color::Series(1));
    assert_eq!(a.0 + a.1 + 1, b.0, "one-unit gap between parts");
    // The second row is half the first.
    let first = b.0 + b.1 - a.0;
    assert!((c.1 * 2).abs_diff(first) <= 2, "{first} {}", c.1);
}

#[test]
fn shares_fill_the_width_with_a_legend() {
    let g = geometry(
        &Chart::Share {
            title: String::new(),
            parts: vec![
                bar("TLS", 600, "60.0%"),
                BarRow {
                    tone: Tone::Series(1),
                    ..bar("DNS", 300, "30.0%")
                },
                BarRow {
                    tone: Tone::Other,
                    ..bar("Other", 100, "10.0%")
                },
            ],
        },
        Lang::En,
        NARROW,
    );
    assert_readable(&g);
    let last = g.shapes.iter().find_map(|s| match s {
        Shape::Rect {
            x, width, color, ..
        } if *color == Color::Other && *width > 10 => Some(x + width),
        _ => None,
    });
    assert_eq!(last, Some(NARROW), "the bar fills the width");
    let t: Vec<String> = texts(&g).into_iter().map(|t| t.4).collect();
    assert_eq!(t, ["TLS 60.0%", "DNS 30.0%", "Other 10.0%"]);
}

fn traffic(points: usize, series: usize) -> Chart {
    Chart::TimeSeries {
        title: String::new(),
        start_s: 1_700_000_000,
        step_s: 30,
        unit: Unit::Bytes,
        series: (0..series)
            .map(|k| Series {
                label: format!("PROTO{k}"),
                tone: u8::try_from(k).map_or(Tone::Other, Tone::Series),
                values: (0..points as u64)
                    .map(|i| (i * 37 + k as u64) % 50 * 1024)
                    .collect(),
            })
            .collect(),
    }
}

#[test]
fn series_stack_to_their_total_under_a_rounded_axis() {
    for width in [WIDTH, NARROW] {
        let g = geometry(&traffic(120, 6), Lang::Fr, width);
        assert_readable(&g);
        let t: Vec<String> = texts(&g).into_iter().map(|t| t.4).collect();
        assert!(t.iter().any(|x| x == "0\u{a0}o"), "{t:?}");
        assert!(t.iter().any(|x| x.ends_with("Kio")), "{t:?}");
        assert!(t.iter().any(|x| x == "2023-11-14 (UTC)"), "{t:?}");
        assert!(t.iter().any(|x| x == "PROTO5"), "legend");
    }
    // One bucket of two series: segments stacked without a gap, as tall as the total.
    let g = geometry(
        &Chart::TimeSeries {
            title: String::new(),
            start_s: 0,
            step_s: 1,
            unit: Unit::Count,
            series: vec![
                Series {
                    label: "a".to_owned(),
                    tone: Tone::Series(0),
                    values: vec![60],
                },
                Series {
                    label: "b".to_owned(),
                    tone: Tone::Series(1),
                    values: vec![40],
                },
            ],
        },
        Lang::En,
        WIDTH,
    );
    let segs: Vec<(u32, u32)> = g
        .shapes
        .iter()
        .filter_map(|s| match s {
            Shape::Rect {
                y, height, width, ..
            } if *width > 10 => Some((*y, *height)),
            _ => None,
        })
        .collect();
    assert_eq!(segs.len(), 2, "{segs:?}");
    // Axis 0..100: 60 % then 40 % of 92 units.
    assert_eq!(segs[0].1, 55);
    assert_eq!(segs[1].1, 37);
    assert_eq!(segs[1].0 + segs[1].1, segs[0].0, "stacked");
}

#[test]
fn events_mark_each_instant_with_a_ring() {
    let from = 1_700_000_000_000_000_000_i64;
    let chart = Chart::Events {
        title: String::new(),
        from_ns: from,
        to_ns: from + 600_000_000_000,
        legend: vec![Part {
            label: "High".to_owned(),
            tone: Tone::High,
        }],
        rows: vec![
            EventRow {
                label: "Credentials sent in clear text".to_owned(),
                tone: Tone::High,
                times_ns: vec![
                    from,
                    from + 300_000_000_000,
                    from + 300_000_000_000,
                    i64::MAX,
                ],
            },
            EventRow {
                label: "Obsolete TLS".to_owned(),
                tone: Tone::Medium,
                times_ns: vec![from + 600_000_000_000],
            },
        ],
    };
    for width in [WIDTH, NARROW] {
        let g = geometry(&chart, Lang::En, width);
        assert_readable(&g);
        let marks: Vec<(u32, Mark, Color)> = g
            .shapes
            .iter()
            .filter_map(|s| match s {
                Shape::Mark {
                    cx, mark, color, ..
                } => Some((*cx, *mark, *color)),
                _ => None,
            })
            .collect();
        // Legend mark, then ring and mark per distinct instant in the period (the duplicate and
        // the instant outside the period are dropped).
        assert_eq!(marks.len(), 1 + 2 * 3, "{marks:?}");
        assert_eq!(marks[0].1, Mark::Circle);
        assert_eq!(marks[1].2, Color::Surface);
        assert_eq!(marks[2].2, Color::High);
        assert_eq!(marks[6].1, Mark::Diamond, "medium");
        // Start and end of the period at both ends of the track, the middle in the middle.
        let (start, mid, end) = (marks[2].0, marks[4].0, marks[6].0);
        assert!(start < mid && mid < end);
        assert!(u32::midpoint(start, end).abs_diff(mid) <= 1);
    }
}

#[test]
fn hostile_inputs_stay_in_the_box() {
    let huge = "\u{202e}W".repeat(500);
    let charts = [
        Chart::Bars {
            title: huge.clone(),
            rows: (0..100).map(|i| bar(&huge, u64::MAX - i, &huge)).collect(),
            legend: (0..30)
                .map(|_| Part {
                    label: huge.clone(),
                    tone: Tone::Series(200),
                })
                .collect(),
        },
        Chart::StackedBars {
            title: String::new(),
            parts: Vec::new(),
            rows: vec![StackedRow {
                label: String::new(),
                values: vec![u64::MAX; 20],
                shown: String::new(),
            }],
        },
        Chart::Share {
            title: String::new(),
            parts: vec![
                bar("a", u64::MAX, "x"),
                bar("b", u64::MAX, "y"),
                bar("c", 0, ""),
            ],
        },
        Chart::TimeSeries {
            title: String::new(),
            start_s: i64::MAX - 5,
            step_s: i64::MAX,
            unit: Unit::Count,
            series: vec![
                Series {
                    label: huge.clone(),
                    tone: Tone::Other,
                    values: vec![u64::MAX; 5000],
                };
                20
            ],
        },
        Chart::TimeSeries {
            title: String::new(),
            start_s: i64::MIN,
            step_s: -4,
            unit: Unit::Bytes,
            series: Vec::new(),
        },
        Chart::Events {
            title: String::new(),
            from_ns: i64::MAX,
            to_ns: i64::MIN,
            legend: Vec::new(),
            rows: (0..100)
                .map(|_| EventRow {
                    label: huge.clone(),
                    tone: Tone::Low,
                    times_ns: vec![0; 1000],
                })
                .collect(),
        },
    ];
    for chart in &charts {
        for width in [WIDTH, NARROW, 0, u32::MAX] {
            let g = geometry(chart, Lang::En, width);
            assert_readable(&g);
            // A chart never grows taller than a page of text in the PDF (920 units).
            assert!(g.height <= 920, "{} units", g.height);
            assert!(g.shapes.len() < 20_000);
        }
    }
}

#[test]
fn palette_is_distinct_and_stable() {
    // The seven hues of the application's families, then they repeat (never a generated hue).
    let colors: Vec<String> = (0..7).map(|i| Color::Series(i).hex()).collect();
    assert_eq!(
        colors,
        [
            "#0541c3", "#119390", "#e98a34", "#7673ee", "#863763", "#647102", "#6ebbe8"
        ]
    );
    assert_eq!(Color::Series(7).hex(), Color::Series(0).hex());
    // Neutral rankings, the rest and the low severity are three different greys.
    let greys = [Color::Neutral, Color::Other, Color::Low, Color::Muted].map(Color::hex);
    for (i, a) in greys.iter().enumerate() {
        assert!(greys.iter().skip(i + 1).all(|b| b != a), "{greys:?}");
    }
    // In black and white (Rec. 601 luma, that of the conversions to grey levels): the five
    // frequent families and the rest, and the three severities, at least 20 apart.
    let luma = |c: Color| {
        let (r, g, b) = c.rgb();
        0.299 * f64::from(r) + 0.587 * f64::from(g) + 0.114 * f64::from(b)
    };
    for group in [
        vec![
            Color::Series(0),
            Color::Series(1),
            Color::Series(2),
            Color::Series(3),
            Color::Series(4),
            Color::Other,
        ],
        vec![Color::High, Color::Medium, Color::Low],
    ] {
        for (i, a) in group.iter().enumerate() {
            for b in group.iter().skip(i + 1) {
                let d = (luma(*a) - luma(*b)).abs();
                assert!(d >= 20.0, "{a:?} {b:?}: {d:.1}");
            }
        }
    }
}

#[test]
fn many_long_rows_stay_beside_their_bars_on_a_wide_chart() {
    let rows: Vec<BarRow> = (0..12)
        .map(|i| {
            bar(
                &format!("A finding with a rather long title number {i}"),
                10 + i,
                "10 sessions",
            )
        })
        .collect();
    let chart = Chart::Bars {
        title: String::new(),
        rows,
        legend: Vec::new(),
    };
    let wide = geometry(&chart, Lang::En, WIDTH);
    assert_readable(&wide);
    let t = texts(&wide);
    assert_eq!(t[0].3, Anchor::End, "beside");
    assert!(t[0].4.ends_with('\u{2026}'), "cut: {}", t[0].4);
    assert!(wide.height < 12 * 24 + 10);
    // Narrow: above, whole when they fit.
    let narrow = geometry(&chart, Lang::En, NARROW);
    assert_readable(&narrow);
    assert_eq!(texts(&narrow)[0].3, Anchor::Start);
}

#[test]
fn a_day_on_a_narrow_chart_keeps_three_graduations() {
    // 2026-11-09 00:00 UTC, 24 hours, on the plot of a narrow chart.
    let from = 1_778_284_800;
    let (ticks, _) = time_ticks(from, from + 86_400, NARROW - 60, sizes(NARROW).1);
    assert!(ticks.len() >= 3, "{ticks:?}");
}

#[test]
fn legends_name_every_part_in_aligned_columns() {
    let long = [
        "Adresses privées du réseau local",
        "Adresses publiques sur Internet",
        "Diffusion",
        "Multidiffusion",
        "Lien local",
        "Bouclage",
        "CGNAT",
        "Autres",
    ];
    let chart = Chart::Share {
        title: String::new(),
        parts: long
            .iter()
            .enumerate()
            .map(|(i, l)| BarRow {
                label: (*l).to_owned(),
                value: 10 + i as u64,
                shown: "12 (14,0 %)".to_owned(),
                tone: u8::try_from(i).map_or(Tone::Other, Tone::Series),
            })
            .collect(),
    };
    for width in [NARROW, WIDTH] {
        let g = geometry(&chart, Lang::Fr, width);
        assert_readable(&g);
        let t = texts(&g);
        assert_eq!(t.len(), long.len(), "every part named at {width}");
        for (text, label) in t.iter().zip(long) {
            assert!(
                text.4.starts_with(label.split(' ').next().unwrap_or("")),
                "{text:?}"
            );
        }
        // Columns: every entry starts at a multiple of the column width.
        let xs: Vec<u32> = t.iter().map(|x| x.0).collect();
        let step = xs.iter().copied().filter(|x| *x > xs[0]).min().unwrap_or(0);
        assert!(
            xs.iter()
                .all(|x| step == 0 || (x - xs[0]).is_multiple_of(step)),
            "{xs:?}"
        );
        // One swatch per part in the bar, one per entry.
        let swatches = g
            .shapes
            .iter()
            .filter(|s| {
                matches!(
                    s,
                    Shape::Rect {
                        width: 10,
                        height: 10,
                        ..
                    }
                )
            })
            .count();
        assert_eq!(swatches, long.len());
    }
}

#[test]
fn close_instants_are_grouped_with_their_number() {
    let from = 1_700_000_000_000_000_000_i64;
    let second = 1_000_000_000_i64;
    let chart = Chart::Events {
        title: String::new(),
        from_ns: from,
        to_ns: from + 600 * second,
        legend: Vec::new(),
        rows: vec![EventRow {
            label: "Credentials sent in clear".to_owned(),
            tone: Tone::High,
            // Ten within a second, then two apart, then one at the very end.
            times_ns: (0..10)
                .map(|i| from + i * 100_000_000)
                .chain([
                    from + 300 * second,
                    from + 302 * second,
                    from + 600 * second,
                ])
                .collect(),
        }],
    };
    for width in [WIDTH, NARROW] {
        let g = geometry(&chart, Lang::En, width);
        assert_readable(&g);
        let marks: Vec<u32> = g
            .shapes
            .iter()
            .filter_map(|s| match s {
                Shape::Mark { cx, color, .. } if *color == Color::High => Some(*cx),
                _ => None,
            })
            .collect();
        assert_eq!(marks.len(), 3, "{marks:?}");
        assert!(marks.windows(2).all(|p| p[1] >= p[0] + 10), "{marks:?}");
        let counts: Vec<String> = texts(&g)
            .into_iter()
            .map(|t| t.4)
            .filter(|t| t.chars().all(|c| c.is_ascii_digit()))
            .collect();
        assert_eq!(counts, ["10", "2"]);
    }
    // Grouping keeps every instant: the counts add up.
    let xs = [0u32, 3, 6, 9, 12, 40, 41, 300];
    let groups = clusters(&xs, 10, 320);
    assert_eq!(groups.iter().map(|g| g.n).sum::<u32>(), 8);
    // A count at the right edge goes left of its mark.
    let edge = clusters(&[315, 316], 10, 320);
    assert!(edge[0].left);
}

#[test]
fn bar_and_event_charts_cut_a_label_the_same_way() {
    let label = "Address claimed by several machines on the network";
    let rows: Vec<String> = (0..12).map(|i| format!("{label} {i}")).collect();
    let bars = geometry(
        &Chart::Bars {
            title: String::new(),
            rows: rows.iter().map(|l| bar(l, 3, "3 addresses")).collect(),
            legend: Vec::new(),
        },
        Lang::En,
        WIDTH,
    );
    let events = geometry(
        &Chart::Events {
            title: String::new(),
            from_ns: 0,
            to_ns: 1_000_000_000,
            legend: Vec::new(),
            rows: rows
                .iter()
                .map(|l| EventRow {
                    label: l.clone(),
                    tone: Tone::Medium,
                    times_ns: vec![0],
                })
                .collect(),
        },
        Lang::En,
        WIDTH,
    );
    let first = |g: &Geometry| texts(g).into_iter().next().map(|t| (t.0, t.4));
    assert_eq!(first(&bars), first(&events));
}

/// Proofs at the exact bounds of the period: each ringed mark stays whole inside the track, clear
/// of the label column by at least [`EVENT_GAP`], and the count of the last group fits right of its
/// mark inside the box (it goes left only when it must).
#[test]
fn proofs_at_the_bounds_stay_clear_of_labels_and_edge() {
    let from = 1_700_000_000_000_000_000_i64;
    let to = from + 794 * 1_000_000_000;
    let rows = vec![
        EventRow {
            label: "Credentials sent in clear".to_owned(),
            tone: Tone::High,
            times_ns: vec![from],
        },
        EventRow {
            label: "Password hashes that can be cracked".to_owned(),
            tone: Tone::Medium,
            times_ns: vec![from, to - 1, to - 1, to, to, to],
        },
    ];
    let chart = Chart::Events {
        title: String::new(),
        from_ns: from,
        to_ns: to,
        legend: Vec::new(),
        rows,
    };
    for width in [WIDTH, NARROW, 510] {
        let g = geometry(&chart, Lang::En, width);
        assert_readable(&g);
        let labels = texts(&g);
        // The right end of the label column (labels beside their track, anchored at their end).
        let column_end = labels
            .iter()
            .filter(|t| t.3 == Anchor::End && !t.4.chars().all(|c| c.is_ascii_digit()))
            .map(|t| t.0)
            .max();
        let marks: Vec<(u32, u32)> = g
            .shapes
            .iter()
            .filter_map(|s| match s {
                Shape::Mark { cx, r, .. } => Some((*cx, *r)),
                _ => None,
            })
            .collect();
        assert_ne!(marks.len(), 0);
        for (cx, r) in &marks {
            if let Some(end) = column_end {
                assert!(
                    cx - r >= end + EVENT_GAP,
                    "{width}: mark at {cx} touches the labels"
                );
            }
            assert!(cx + r <= width, "{width}: mark at {cx} leaves the box");
        }
        // The last group's count is written right of its mark, inside the box.
        let last = marks.iter().map(|m| m.0).max().unwrap_or(0);
        let count = labels
            .iter()
            .find(|t| t.4.chars().all(|c| c.is_ascii_digit()) && t.0 > last)
            .unwrap_or_else(|| panic!("{width}: count of the last group not right of it"));
        assert_eq!(count.3, Anchor::Start);
        assert!(extent(count.0, count.2, count.3, &count.4).1 <= i64::from(width));
        // The time axis keeps its first and last graduations under the instants they name.
        let axis: Vec<u32> = g
            .shapes
            .iter()
            .filter_map(|s| match s {
                Shape::Line { x1, x2, y1, y2, .. } if x1 == x2 && y2 == &(y1 + 4) => Some(*x1),
                _ => None,
            })
            .collect();
        let first_mark = marks.iter().map(|m| m.0).min().unwrap_or(0);
        assert!(
            axis.iter().all(|x| *x >= first_mark && *x <= last + 1),
            "{axis:?}"
        );
    }
}
