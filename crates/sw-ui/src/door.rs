//! The pages before the menu: the sign in, the first password, and what went wrong (docs/ui-plan.md sections 5 and 7).
//!
//! The sign in shows the light over a horizon, as a field of dots. It is drawn once when it is first needed, from the
//! numbers below. Nothing in it says anything, so it is left out of what is read aloud.

use std::fmt::Write as _;
use std::sync::LazyLock;

use maud::{DOCTYPE, Html, html};

use crate::assets::stylesheet;
use crate::icons::dome;

/// The field of dots: columns and rows. A row is as high as a column is wide.
const WIDTH: u32 = 120;
const HEIGHT: u32 = 26;
/// The curve of the horizon: the radius of its circle, whose centre lies below the field.
const RADIUS: f64 = 260.0;

/// Dots of one kind, as one path. Neighbours in a row are written as steps, which is half as long.
#[derive(Clone, Default)]
struct Dots {
    path: String,
    last: Option<(u32, u32)>,
}

impl Dots {
    fn add(&mut self, x: u32, y: u32) {
        // Writing to a text cannot fail.
        let _ = match self.last {
            Some((before, row)) if row == y => write!(self.path, "m{} 0h0", x - before),
            _ => write!(self.path, "M{x}.5 {y}.5h0"),
        };
        self.last = Some((x, y));
    }
}

/// A number that looks random and is the same every time (FNV-1a, 32 bits, mixed once more).
fn mixed(kind: &str, x: u32, y: u32) -> u32 {
    let mut sum = format!("{kind}{x}:{y}")
        .bytes()
        .fold(2_166_136_261_u32, |sum, byte| {
            (sum ^ u32::from(byte)).wrapping_mul(16_777_619)
        });
    sum ^= sum >> 15;
    sum = sum.wrapping_mul(2_246_822_507);
    sum ^ (sum >> 13)
}

fn pick(list: &mut [Dots], number: u32) -> Option<&mut Dots> {
    let many = u32::try_from(list.len()).ok()?;
    list.get_mut(usize::try_from(number.checked_rem(many)?).ok()?)
}

fn layer(class: &str, kinds: &[(char, &[Dots])]) -> String {
    let mut out = format!(
        r#"<svg class="{class}" viewBox="0 0 {WIDTH} {HEIGHT}" preserveAspectRatio="xMidYMax slice">"#
    );
    for (kind, list) in kinds {
        for (at, dots) in list.iter().enumerate() {
            if !dots.path.is_empty() {
                let _ = write!(out, r#"<path class="{kind}{at}" d="{}"/>"#, dots.path);
            }
        }
    }
    out + "</svg>"
}

/// Its line spreads from the centre to both sides, then the light grows below it. After that single dots glint, a few
/// on the bright line go dark for a moment, and the stars flicker. The stylesheet does all of that.
static HORIZON: LazyLock<String> = LazyLock::new(|| {
    let four = || vec![Dots::default(); 4];
    let (mut light, mut line, mut stars) = (four(), four(), four());
    let mut glint = vec![Dots::default(); 18];
    let mut blink = vec![Dots::default(); 6];
    let centre = f64::from(WIDTH) / 2.0;
    // Row by row, so that neighbours follow each other. The first dot below the curve in each column is the line.
    let mut reached = vec![false; usize::try_from(WIDTH).unwrap_or(0)];
    for y in 0..HEIGHT {
        for (x, reached) in (0..WIDTH).zip(&mut reached) {
            let aside = f64::from(x) + 0.5 - centre;
            let down = RADIUS + 6.0 - f64::from(y) - 0.5;
            let depth = RADIUS - aside.hypot(down);
            if depth < -1.0 {
                let star = mixed("star", x, y);
                if star.is_multiple_of(96)
                    && let Some(dots) = pick(&mut stars, star)
                {
                    dots.add(x, y);
                }
                continue;
            }
            let side = aside / centre;
            let bright = (-depth / 3.2).exp() * (1.0 - side * side * 0.85);
            let level = [0.1, 0.3, 0.62].iter().filter(|l| bright > **l).count();
            let kind = if *reached { &mut light } else { &mut line };
            *reached = true;
            if let Some(dots) = kind.get_mut(level) {
                dots.add(x, y);
            }
            let chance = mixed("glint", x, y);
            let moving = if level == 3 {
                (chance % 1000 < 330).then_some(&mut blink)
            } else {
                let often = 60.0 + 560.0 * (-depth / 3.6).exp();
                (f64::from(chance % 1000) < often).then_some(&mut glint)
            };
            if let Some(dots) = moving.and_then(|list| pick(list, chance >> 10)) {
                dots.add(x, y);
            }
        }
    }
    let mut out = layer("glow", &[('h', &light)]);
    out += &layer("arc", &[('h', &line)]);
    out += &layer("glints", &[('s', &stars), ('b', &blink), ('g', &glint)]);
    out
});

/// The dome in dots, for sizes from 48 px on. The dots and their order are those of the studio.
const DOME: &str = include_str!("../assets/dome-dots.svg");

/// What a page before the menu is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Light {
    /// It rises as the page opens.
    Rises,
    /// It is there: the page was open before.
    Stays,
    /// A page about something that went wrong has none.
    None,
}

fn head(title: &str) -> Html {
    html! {
        head {
            meta charset="utf-8";
            meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover";
            title { (title) " · Horizon" }
            link rel="stylesheet" href=(stylesheet());
        }
    }
}

/// A page before the menu, with its one title and what is below it.
#[must_use]
pub fn before(title: &str, light: Light, body: Html) -> Html {
    html! {
        (DOCTYPE)
        html lang="en" {
            (head(title))
            body {
                div class=(match light { Light::Rises => "door", Light::Stays => "door stays", Light::None => "door plain" }) {
                    main id="main" {
                        @if light == Light::None { (dome()) h1 { (title) } }
                        @else { (Html::from_already_escaped_const(DOME)) h1 class="px" { (title) } }
                        (body)
                    }
                    @if light != Light::None {
                        div class="horizon" aria-hidden="true" { (Html::from_already_escaped(HORIZON.clone())) }
                    }
                }
            }
        }
    }
}

/// What a page before the menu says about what was just sent.
#[must_use]
pub fn said(bad: bool, words: &str) -> Html {
    html! { p class=(if bad { "say bad" } else { "say" }) role=(if bad { "alert" } else { "status" }) { (words) } }
}

/// A password that is typed. `autocomplete` tells the password manager whether it is a new one.
#[must_use]
pub fn password(label: &str, autocomplete: &str, hint: &str, wrong: &str, first: bool) -> Html {
    html! {
        label class="field" {
            span { (label) }
            input type="password" name="password" autocomplete=(autocomplete) required autofocus[first]
                aria-invalid=[(!wrong.is_empty()).then_some("true")];
            @if !wrong.is_empty() { span class="err" role="alert" { (wrong) } }
            @else if !hint.is_empty() { small { (hint) } }
        }
    }
}

/// The button of a form before the menu. It has no icon: a key would mean a security key.
#[must_use]
pub fn enter(word: &str) -> Html {
    html! { button type="submit" class="btn main" { (word) } }
}

#[cfg(test)]
mod tests {
    use super::{HORIZON, Light, before, html};

    #[test]
    fn the_horizon_is_drawn_whole_and_small() {
        let drawn = HORIZON.as_str();
        assert_eq!(drawn.matches("<svg").count(), 3);
        for kind in ["h0", "h1", "h2", "h3", "s0", "b5", "g17"] {
            assert!(drawn.contains(&format!("class=\"{kind}\"")), "{kind}");
        }
        assert!(drawn.len() < 32 * 1024, "{}", drawn.len());
        assert!(!drawn.contains("NaN") && !drawn.contains("style="));
    }

    #[test]
    fn only_a_page_that_opens_moves() {
        let page = |light| before("Sign in", light, html! {}).into_string();
        assert!(page(Light::Rises).contains("class=\"door\""));
        assert!(page(Light::Stays).contains("class=\"door stays\""));
        assert!(!page(Light::None).contains("horizon\""));
    }
}
