//! Sumi / Yuki 6-layer theme tokens, appearance resolution, and WCAG contrast utilities.

use serde::{Deserialize, Serialize};

pub const TOOLBAR_HEIGHT_PX: u32 = 44;
pub const MAX_CHROME_HEIGHT_PX: u32 = TOOLBAR_HEIGHT_PX;

pub const SIDEBAR_WIDTH_WIDE_PX: f64 = 224.0;
pub const SIDEBAR_WIDTH_NARROW_PX: f64 = 188.0;
pub const SIDEBAR_WIDE_BREAKPOINT_PX: f64 = 960.0;
pub const SIDEBAR_HEADER_HEIGHT_PX: u32 = TOOLBAR_HEIGHT_PX;
pub const SIDEBAR_FOOTER_HEIGHT_PX: u32 = 36;
pub const SIDEBAR_TAB_ROW_HEIGHT_PX: u32 = 32;
pub const SIDEBAR_STACK_HEADER_HEIGHT_PX: u32 = 30;

pub const DEFAULT_WINDOW_WIDTH: f64 = 1280.0;
pub const DEFAULT_WINDOW_HEIGHT: f64 = 800.0;
pub const MIN_WINDOW_WIDTH: f64 = 800.0;
pub const MIN_WINDOW_HEIGHT: f64 = 560.0;

pub const fn sidebar_width_for_window(window_width: f64) -> f64 {
    if window_width >= SIDEBAR_WIDE_BREAKPOINT_PX {
        SIDEBAR_WIDTH_WIDE_PX
    } else {
        SIDEBAR_WIDTH_NARROW_PX
    }
}

pub const RADIUS_SM_PX: u32 = 6;
pub const RADIUS_MD_PX: u32 = 8;
pub const RADIUS_LG_PX: u32 = 12;
pub const RADIUS_FULL_PX: u32 = 9999;
pub const SPACING_SCALE_PX: [u32; 5] = [4, 8, 12, 16, 24];

/// Operating-system dark or light appearance signal used when [`ThemeMode::Auto`] is active.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SystemAppearance {
    #[default]
    Dark,
    Light,
}

/// User-selected theme preference.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeMode {
    #[default]
    Sumi,
    Yuki,
    Auto,
}

/// Concrete resolved theme palette identifier.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ThemeVariant {
    #[default]
    Sumi,
    Yuki,
}

impl ThemeMode {
    pub const fn resolve(self, system: SystemAppearance) -> ThemeVariant {
        match self {
            Self::Sumi => ThemeVariant::Sumi,
            Self::Yuki => ThemeVariant::Yuki,
            Self::Auto => match system {
                SystemAppearance::Dark => ThemeVariant::Sumi,
                SystemAppearance::Light => ThemeVariant::Yuki,
            },
        }
    }
}

/// RGBA color value in sRGB space (`0..=255` per channel).
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgba {
    pub r: u8,
    pub g: u8,
    pub b: u8,
    pub a: u8,
}

impl Rgba {
    pub const fn rgb(r: u8, g: u8, b: u8) -> Self {
        Self { r, g, b, a: 255 }
    }

    pub const fn new(r: u8, g: u8, b: u8, a: u8) -> Self {
        Self { r, g, b, a }
    }

    pub fn to_f32_array(self) -> [f32; 4] {
        [
            f32::from(self.r) / 255.0,
            f32::from(self.g) / 255.0,
            f32::from(self.b) / 255.0,
            f32::from(self.a) / 255.0,
        ]
    }

    pub fn to_f64_array(self) -> [f64; 4] {
        [
            f64::from(self.r) / 255.0,
            f64::from(self.g) / 255.0,
            f64::from(self.b) / 255.0,
            f64::from(self.a) / 255.0,
        ]
    }

    pub fn to_css_string(self) -> String {
        if self.a == 255 {
            format!("#{:02x}{:02x}{:02x}", self.r, self.g, self.b)
        } else {
            let alpha = f64::from(self.a) / 255.0;
            format!("rgba({}, {}, {}, {alpha:.2})", self.r, self.g, self.b)
        }
    }

    pub fn composite_over(self, backdrop: Self) -> Self {
        if self.a == 255 {
            return self;
        }
        if self.a == 0 {
            return backdrop;
        }
        let fg_a = u32::from(self.a);
        let inv_a = 255 - fg_a;
        let blend = |fg: u8, bg: u8| -> u8 {
            let mixed = (u32::from(fg) * fg_a + u32::from(bg) * inv_a + 127) / 255;
            u8::try_from(mixed).unwrap_or(255)
        };
        Self {
            r: blend(self.r, backdrop.r),
            g: blend(self.g, backdrop.g),
            b: blend(self.b, backdrop.b),
            a: 255,
        }
    }

    pub fn relative_luminance(self) -> f64 {
        fn linearize(channel: u8) -> f64 {
            let s = f64::from(channel) / 255.0;
            if s <= 0.04045 {
                s / 12.92
            } else {
                ((s + 0.055) / 1.055).powf(2.4)
            }
        }
        0.2126 * linearize(self.r) + 0.7152 * linearize(self.g) + 0.0722 * linearize(self.b)
    }

    pub fn contrast_ratio(self, backdrop: Self) -> f64 {
        let fg = if self.a < 255 {
            self.composite_over(backdrop)
        } else {
            self
        };
        let l1 = fg.relative_luminance();
        let l2 = backdrop.relative_luminance();
        let lighter = l1.max(l2);
        let darker = l1.min(l2);
        (lighter + 0.05) / (darker + 0.05)
    }
}

/// Complete 6-layer color token set shared across Sumi (dark) and Yuki (light).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ThemePalette {
    // Layer 1: Surfaces
    pub surface: Rgba,
    pub surface_subtle: Rgba,
    pub surface_raised: Rgba,
    pub surface_sunken: Rgba,
    pub scrim: Rgba,
    // Layer 2: Text & foreground
    pub on_surface: Rgba,
    pub muted: Rgba,
    // Layer 3: Borders
    pub border_subtle: Rgba,
    pub border_control: Rgba,
    // Layer 4: Achromatic interaction overlays
    pub hover: Rgba,
    pub active: Rgba,
    // Layer 5: Primary accent
    pub primary: Rgba,
    pub on_primary: Rgba,
    pub primary_hover: Rgba,
    pub primary_subtle: Rgba,
    pub link: Rgba,
    // Layer 6: Semantic states
    pub success: Rgba,
    pub success_subtle: Rgba,
    pub on_success: Rgba,
    pub warning: Rgba,
    pub warning_subtle: Rgba,
    pub on_warning: Rgba,
    pub danger: Rgba,
    pub danger_subtle: Rgba,
    pub on_danger: Rgba,
}

pub const SUMI_PALETTE: ThemePalette = ThemePalette {
    surface: Rgba::rgb(0x13, 0x15, 0x17),
    surface_subtle: Rgba::rgb(0x1a, 0x1d, 0x20),
    surface_raised: Rgba::rgb(0x22, 0x26, 0x2a),
    surface_sunken: Rgba::rgb(0x0e, 0x10, 0x12),
    scrim: Rgba::new(0, 0, 0, 153),
    on_surface: Rgba::rgb(0xec, 0xef, 0xf2),
    muted: Rgba::rgb(0x97, 0xa0, 0xaa),
    border_subtle: Rgba::rgb(0x2d, 0x32, 0x38),
    border_control: Rgba::rgb(0x6d, 0x75, 0x7f),
    hover: Rgba::new(255, 255, 255, 15),
    active: Rgba::new(255, 255, 255, 28),
    primary: Rgba::rgb(0x7a, 0xa5, 0xd8),
    on_primary: Rgba::rgb(0x0d, 0x1a, 0x29),
    primary_hover: Rgba::rgb(0x92, 0xb7, 0xe2),
    primary_subtle: Rgba::new(122, 165, 216, 41),
    link: Rgba::rgb(0x7f, 0xb0, 0xe5),
    success: Rgba::rgb(0x4a, 0xc4, 0x7c),
    success_subtle: Rgba::rgb(0x15, 0x2d, 0x20),
    on_success: Rgba::rgb(0x0a, 0x21, 0x14),
    warning: Rgba::rgb(0xe5, 0xa9, 0x3b),
    warning_subtle: Rgba::rgb(0x2d, 0x23, 0x10),
    on_warning: Rgba::rgb(0x21, 0x16, 0x04),
    danger: Rgba::rgb(0xf2, 0x6d, 0x6d),
    danger_subtle: Rgba::rgb(0x36, 0x1a, 0x1b),
    on_danger: Rgba::rgb(0x29, 0x0a, 0x0a),
};

pub const YUKI_PALETTE: ThemePalette = ThemePalette {
    surface: Rgba::rgb(0xf6, 0xf7, 0xf8),
    surface_subtle: Rgba::rgb(0xed, 0xef, 0xf2),
    surface_raised: Rgba::rgb(0xff, 0xff, 0xff),
    surface_sunken: Rgba::rgb(0xf0, 0xf2, 0xf4),
    scrim: Rgba::new(28, 32, 36, 102),
    on_surface: Rgba::rgb(0x1c, 0x20, 0x24),
    muted: Rgba::rgb(0x58, 0x60, 0x69),
    border_subtle: Rgba::rgb(0xdc, 0xdf, 0xe4),
    border_control: Rgba::rgb(0x81, 0x88, 0x91),
    hover: Rgba::new(28, 32, 36, 15),
    active: Rgba::new(28, 32, 36, 28),
    primary: Rgba::rgb(0x2c, 0x4e, 0x78),
    on_primary: Rgba::rgb(0xff, 0xff, 0xff),
    primary_hover: Rgba::rgb(0x21, 0x3d, 0x60),
    primary_subtle: Rgba::new(44, 78, 120, 26),
    link: Rgba::rgb(0x1d, 0x5a, 0x9e),
    success: Rgba::rgb(0x17, 0x6d, 0x3b),
    success_subtle: Rgba::rgb(0xe7, 0xf5, 0xec),
    on_success: Rgba::rgb(0xff, 0xff, 0xff),
    warning: Rgba::rgb(0x8f, 0x59, 0x00),
    warning_subtle: Rgba::rgb(0xfd, 0xf2, 0xd8),
    on_warning: Rgba::rgb(0xff, 0xff, 0xff),
    danger: Rgba::rgb(0xb4, 0x29, 0x21),
    danger_subtle: Rgba::rgb(0xfb, 0xea, 0xe8),
    on_danger: Rgba::rgb(0xff, 0xff, 0xff),
};

impl ThemeVariant {
    pub const fn palette(self) -> &'static ThemePalette {
        match self {
            Self::Sumi => &SUMI_PALETTE,
            Self::Yuki => &YUKI_PALETTE,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_theme_mode_for_sumi_yuki_and_auto() {
        assert_eq!(
            ThemeMode::default(),
            ThemeMode::Sumi,
            "default theme mode should be Sumi"
        );
        assert_eq!(
            ThemeMode::Sumi.resolve(SystemAppearance::Light),
            ThemeVariant::Sumi,
            "explicit Sumi ignores OS light appearance"
        );
        assert_eq!(
            ThemeMode::Yuki.resolve(SystemAppearance::Dark),
            ThemeVariant::Yuki,
            "explicit Yuki ignores OS dark appearance"
        );
        assert_eq!(
            ThemeMode::Auto.resolve(SystemAppearance::Dark),
            ThemeVariant::Sumi,
            "Auto resolves OS dark appearance to Sumi"
        );
        assert_eq!(
            ThemeMode::Auto.resolve(SystemAppearance::Light),
            ThemeVariant::Yuki,
            "Auto resolves OS light appearance to Yuki"
        );
    }

    fn assert_palette_wcag_compliance(name: &str, p: &ThemePalette) {
        let surfaces = [
            ("surface", p.surface),
            ("surface_subtle", p.surface_subtle),
            ("surface_raised", p.surface_raised),
            ("surface_sunken", p.surface_sunken),
        ];

        for (s_name, bg) in surfaces {
            let body_ratio = p.on_surface.contrast_ratio(bg);
            assert!(
                body_ratio >= 4.5,
                "{name}: on_surface vs {s_name} contrast {body_ratio:.2} must be >= 4.5"
            );

            let muted_ratio = p.muted.contrast_ratio(bg);
            assert!(
                muted_ratio >= 4.5,
                "{name}: muted vs {s_name} contrast {muted_ratio:.2} must be >= 4.5"
            );

            let border_ratio = p.border_control.contrast_ratio(bg);
            assert!(
                border_ratio >= 3.0,
                "{name}: border_control vs {s_name} contrast {border_ratio:.2} must be >= 3.0"
            );

            let focus_ratio = p.primary.contrast_ratio(bg);
            assert!(
                focus_ratio >= 3.0,
                "{name}: primary focus ring vs {s_name} contrast {focus_ratio:.2} must be >= 3.0"
            );
        }

        assert!(
            p.on_primary.contrast_ratio(p.primary) >= 4.5,
            "{name}: on_primary vs primary must be >= 4.5"
        );
        assert!(
            p.on_primary.contrast_ratio(p.primary_hover) >= 4.5,
            "{name}: on_primary vs primary_hover must be >= 4.5"
        );
        assert!(
            p.link.contrast_ratio(p.surface) >= 4.5,
            "{name}: link vs surface must be >= 4.5"
        );
        assert!(
            p.link.contrast_ratio(p.surface_raised) >= 4.5,
            "{name}: link vs surface_raised must be >= 4.5"
        );

        assert!(
            p.on_success.contrast_ratio(p.success) >= 4.5,
            "{name}: on_success vs success must be >= 4.5"
        );
        assert!(
            p.success.contrast_ratio(p.success_subtle) >= 4.5,
            "{name}: success vs success_subtle must be >= 4.5"
        );
        assert!(
            p.on_warning.contrast_ratio(p.warning) >= 4.5,
            "{name}: on_warning vs warning must be >= 4.5"
        );
        assert!(
            p.warning.contrast_ratio(p.warning_subtle) >= 4.5,
            "{name}: warning vs warning_subtle must be >= 4.5"
        );
        assert!(
            p.on_danger.contrast_ratio(p.danger) >= 4.5,
            "{name}: on_danger vs danger must be >= 4.5"
        );
        assert!(
            p.danger.contrast_ratio(p.danger_subtle) >= 4.5,
            "{name}: danger vs danger_subtle must be >= 4.5"
        );
    }

    #[test]
    fn sumi_and_yuki_palettes_meet_wcag_aa_contrast() {
        assert_palette_wcag_compliance("Sumi", ThemeVariant::Sumi.palette());
        assert_palette_wcag_compliance("Yuki", ThemeVariant::Yuki.palette());
    }

    #[test]
    fn candidate_popover_and_workspace_badges_meet_wcag_aa_contrast() {
        for (name, variant) in [("Sumi", ThemeVariant::Sumi), ("Yuki", ThemeVariant::Yuki)] {
            let p = variant.palette();
            let rec_row_bg = p.primary_subtle.composite_over(p.surface_raised);
            let rec_text_ratio = p.on_surface.contrast_ratio(rec_row_bg);
            assert!(
                rec_text_ratio >= 4.5,
                "{name}: on_surface on recommended row contrast {rec_text_ratio:.2} must be >= 4.5"
            );

            let pref_badge_ratio = p.primary.contrast_ratio(p.surface_sunken);
            assert!(
                pref_badge_ratio >= 4.5,
                "{name}: primary text on surface_sunken badge contrast {pref_badge_ratio:.2} must be >= 4.5"
            );

            let neutral_badge_ratio = p.muted.contrast_ratio(p.surface_sunken);
            assert!(
                neutral_badge_ratio >= 4.5,
                "{name}: muted text on surface_sunken badge contrast {neutral_badge_ratio:.2} must be >= 4.5"
            );

            let ws_badge_ratio = p.primary.contrast_ratio(p.surface);
            assert!(
                ws_badge_ratio >= 4.5,
                "{name}: current-window badge primary text on surface contrast {ws_badge_ratio:.2} must be >= 4.5"
            );
        }
    }

    #[test]
    fn primary_tokens_are_slate_blue_and_never_warning_amber() {
        for variant in [ThemeVariant::Sumi, ThemeVariant::Yuki] {
            let p = variant.palette();
            assert!(
                p.primary.b > p.primary.r && p.primary.b > p.primary.g,
                "primary token must be slate blue, never yellow/amber"
            );
            assert!(
                p.warning.r > p.warning.b && p.warning.g > p.warning.b,
                "warning token carries the dedicated amber hue"
            );
        }
    }

    #[test]
    fn chrome_height_stays_within_spatial_budget_and_sidebar_switches_at_960px() {
        assert_eq!(
            MAX_CHROME_HEIGHT_PX, 44,
            "fixed top chrome height budget is single 44px toolbar row"
        );
        let normal_ratio = f64::from(MAX_CHROME_HEIGHT_PX) / DEFAULT_WINDOW_HEIGHT;
        let min_ratio = f64::from(MAX_CHROME_HEIGHT_PX) / MIN_WINDOW_HEIGHT;
        assert!(
            normal_ratio <= 0.15,
            "fixed chrome must stay <= 15% of default window height"
        );
        assert!(
            min_ratio <= 0.25,
            "fixed chrome must stay <= 25% of minimum window height"
        );

        assert_eq!(sidebar_width_for_window(1280.0), 224.0);
        assert_eq!(sidebar_width_for_window(960.0), 224.0);
        assert_eq!(sidebar_width_for_window(959.5), 188.0);
        assert_eq!(sidebar_width_for_window(800.0), 188.0);

        for (name, variant) in [("Sumi", ThemeVariant::Sumi), ("Yuki", ThemeVariant::Yuki)] {
            let p = variant.palette();
            let collapsed_active_bg = p.primary_subtle.composite_over(p.surface);
            let stack_title_ratio = p.on_surface.contrast_ratio(collapsed_active_bg);
            assert!(
                stack_title_ratio >= 4.5,
                "{name}: on_surface on collapsed active stack header contrast {stack_title_ratio:.2} must be >= 4.5"
            );
        }
    }

    #[test]
    fn update_indicator_contrast() {
        for variant in [ThemeVariant::Sumi, ThemeVariant::Yuki] {
            let p = variant.palette();
            for bg in [p.surface_subtle, p.warning_subtle] {
                assert!(
                    p.warning.contrast_ratio(bg) >= 3.0,
                    "badge outline and icon must contrast"
                );
            }
        }
    }
}
