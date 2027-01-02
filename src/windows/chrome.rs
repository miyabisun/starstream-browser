//! `Direct2D` + `DirectWrite` chrome renderer backed by a 32-bit top-down BGRA DIB section.
//!
//! All colors, spacing, typography, 4-tier button hierarchy, hairlines, vertical tabs, tab stacks,
//! workspace management sheet, and OAuth popup headers follow `DESIGN.md` and `WindowViewModel`.

use std::{collections::HashMap, ffi::c_void, fs, path::Path};

use windows::{
    Win32::{
        Foundation::RECT,
        Graphics::{
            Direct2D::{
                Common::{
                    D2D_RECT_F, D2D_SIZE_U, D2D1_ALPHA_MODE_PREMULTIPLIED, D2D1_COLOR_F,
                    D2D1_PIXEL_FORMAT,
                },
                D2D1_ANTIALIAS_MODE_PER_PRIMITIVE, D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
                D2D1_BITMAP_PROPERTIES, D2D1_CAP_STYLE_ROUND, D2D1_DASH_STYLE_DASH,
                D2D1_DASH_STYLE_SOLID, D2D1_DRAW_TEXT_OPTIONS_CLIP, D2D1_ELLIPSE,
                D2D1_FACTORY_TYPE_SINGLE_THREADED, D2D1_FEATURE_LEVEL_DEFAULT,
                D2D1_LINE_JOIN_ROUND, D2D1_RENDER_TARGET_PROPERTIES,
                D2D1_RENDER_TARGET_TYPE_DEFAULT, D2D1_RENDER_TARGET_USAGE_NONE, D2D1_ROUNDED_RECT,
                D2D1_STROKE_STYLE_PROPERTIES, D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE,
                D2D1CreateFactory, ID2D1Bitmap, ID2D1Brush, ID2D1DCRenderTarget, ID2D1Factory,
                ID2D1RenderTarget, ID2D1SolidColorBrush, ID2D1StrokeStyle,
            },
            DirectWrite::{
                DWRITE_FACTORY_TYPE_SHARED, DWRITE_FONT_STRETCH_NORMAL, DWRITE_FONT_STYLE_NORMAL,
                DWRITE_FONT_WEIGHT_MEDIUM, DWRITE_FONT_WEIGHT_REGULAR,
                DWRITE_FONT_WEIGHT_SEMI_BOLD, DWRITE_MEASURING_MODE_NATURAL,
                DWRITE_PARAGRAPH_ALIGNMENT_CENTER, DWRITE_PARAGRAPH_ALIGNMENT_NEAR,
                DWRITE_TEXT_ALIGNMENT_CENTER, DWRITE_TEXT_ALIGNMENT_LEADING, DWRITE_TRIMMING,
                DWRITE_TRIMMING_GRANULARITY_CHARACTER, DWRITE_WORD_WRAPPING_NO_WRAP,
                DWRITE_WORD_WRAPPING_WRAP, DWriteCreateFactory, IDWriteFactory, IDWriteTextFormat,
            },
            Dxgi::Common::DXGI_FORMAT_B8G8R8A8_UNORM,
            Gdi::{
                BI_RGB, BITMAPINFO, BITMAPINFOHEADER, BitBlt, CreateCompatibleDC, CreateDIBSection,
                DIB_RGB_COLORS, DeleteDC, DeleteObject, HBITMAP, HDC, HGDIOBJ, RGBQUAD, SRCCOPY,
                SelectObject,
            },
        },
    },
    core::{PCWSTR, w},
};
use windows_numerics::{Matrix3x2, Vector2};

use crate::{
    controller::{
        ColorF, PopupVaultViewModel, SerializedPalette, SerializedRect, SidebarDropPreview,
        SidebarRowViewModel, StatusTone, WindowViewModel,
    },
    theme::{RADIUS_LG_PX, RADIUS_MD_PX, RADIUS_SM_PX},
    windows::{
        icons::{ChromeIcon, draw_chrome_icon},
        layout::{
            HitTarget, PopupChromeLayout, compute_popup_chrome_layout,
            compute_workspace_sheet_layout, decode_png_to_rgba, effective_dpi, f64_to_f32,
            format_popup_origin, tab_close_button_rect, usize_to_f64,
        },
    },
};

/// Transient UI interaction state owned by a native browser window for hover/press/focus drawing.
#[derive(Debug, Default)]
pub struct ChromeRenderState {
    pub hover_target: Option<HitTarget>,
    pub pressed_target: Option<HitTarget>,
    pub focus_target: Option<HitTarget>,
    pub sidebar_scroll_y: f64,
    pub address_focused: bool,
    pub address_text_override: Option<String>,
    pub drag_preview: Option<SidebarDropPreview>,
    pub ws_create_name: String,
    pub ws_create_folder: String,
    pub active_ws_input: Option<HitTarget>,
    pub draw_address_text_in_dib: bool,
}

/// Shared `Direct2D` and `DirectWrite` factories, stroke styles, and text formats.
pub struct D2dContext {
    pub factory: ID2D1Factory,
    pub dwrite: IDWriteFactory,
    pub stroke_solid: ID2D1StrokeStyle,
    pub stroke_dashed: ID2D1StrokeStyle,
    pub fmt_h2: IDWriteTextFormat,
    pub fmt_label: IDWriteTextFormat,
    pub fmt_label_semibold: IDWriteTextFormat,
    pub fmt_body_sm: IDWriteTextFormat,
    pub fmt_body_sm_semibold: IDWriteTextFormat,
    pub fmt_caption: IDWriteTextFormat,
    pub fmt_caption_center: IDWriteTextFormat,
    pub fmt_badge_mono: IDWriteTextFormat,
    pub fmt_button_center: IDWriteTextFormat,
}

impl D2dContext {
    #[expect(
        clippy::too_many_lines,
        reason = "initializes Direct2D/DirectWrite factories, stroke styles, and typography scale together"
    )]
    pub fn new() -> Result<Self, String> {
        // SAFETY: Initializing single-threaded Direct2D factory on the UI thread.
        let factory: ID2D1Factory =
            unsafe { D2D1CreateFactory(D2D1_FACTORY_TYPE_SINGLE_THREADED, None) }
                .map_err(|e| format!("D2D1CreateFactory failed: {e}"))?;
        // SAFETY: Initializing shared DirectWrite factory on the UI thread.
        let dwrite: IDWriteFactory = unsafe { DWriteCreateFactory(DWRITE_FACTORY_TYPE_SHARED) }
            .map_err(|e| format!("DWriteCreateFactory failed: {e}"))?;

        let solid_props = D2D1_STROKE_STYLE_PROPERTIES {
            startCap: D2D1_CAP_STYLE_ROUND,
            endCap: D2D1_CAP_STYLE_ROUND,
            dashCap: D2D1_CAP_STYLE_ROUND,
            lineJoin: D2D1_LINE_JOIN_ROUND,
            miterLimit: 10.0,
            dashStyle: D2D1_DASH_STYLE_SOLID,
            dashOffset: 0.0,
        };
        // SAFETY: Valid stroke style properties passed to live ID2D1Factory.
        let stroke_solid = unsafe { factory.CreateStrokeStyle(&raw const solid_props, None) }
            .map_err(|e| format!("CreateStrokeStyle(solid) failed: {e}"))?;

        let dashed_props = D2D1_STROKE_STYLE_PROPERTIES {
            dashStyle: D2D1_DASH_STYLE_DASH,
            ..solid_props
        };
        // SAFETY: Valid dashed stroke style properties passed to live ID2D1Factory.
        let stroke_dashed = unsafe { factory.CreateStrokeStyle(&raw const dashed_props, None) }
            .map_err(|e| format!("CreateStrokeStyle(dashed) failed: {e}"))?;

        let ui_font = w!("Segoe UI");
        let mono_font = w!("Consolas");

        let fmt_h2 = make_text_format(
            &dwrite,
            ui_font,
            DWRITE_FONT_WEIGHT_SEMI_BOLD,
            16.0,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            false,
        )?;
        let fmt_label = make_text_format(
            &dwrite,
            ui_font,
            DWRITE_FONT_WEIGHT_MEDIUM,
            14.0,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            false,
        )?;
        let fmt_label_semibold = make_text_format(
            &dwrite,
            ui_font,
            DWRITE_FONT_WEIGHT_SEMI_BOLD,
            14.0,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            false,
        )?;
        let fmt_body_sm = make_text_format(
            &dwrite,
            ui_font,
            DWRITE_FONT_WEIGHT_REGULAR,
            13.0,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            false,
        )?;
        let fmt_body_sm_semibold = make_text_format(
            &dwrite,
            ui_font,
            DWRITE_FONT_WEIGHT_SEMI_BOLD,
            13.0,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            false,
        )?;
        let fmt_caption = make_text_format(
            &dwrite,
            ui_font,
            DWRITE_FONT_WEIGHT_REGULAR,
            12.0,
            DWRITE_TEXT_ALIGNMENT_LEADING,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            true,
        )?;
        let fmt_caption_center = make_text_format(
            &dwrite,
            ui_font,
            DWRITE_FONT_WEIGHT_MEDIUM,
            12.0,
            DWRITE_TEXT_ALIGNMENT_CENTER,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            false,
        )?;
        let fmt_badge_mono = make_text_format(
            &dwrite,
            mono_font,
            DWRITE_FONT_WEIGHT_SEMI_BOLD,
            10.5,
            DWRITE_TEXT_ALIGNMENT_CENTER,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            false,
        )?;
        let fmt_button_center = make_text_format(
            &dwrite,
            ui_font,
            DWRITE_FONT_WEIGHT_MEDIUM,
            13.0,
            DWRITE_TEXT_ALIGNMENT_CENTER,
            DWRITE_PARAGRAPH_ALIGNMENT_CENTER,
            false,
        )?;

        Ok(Self {
            factory,
            dwrite,
            stroke_solid,
            stroke_dashed,
            fmt_h2,
            fmt_label,
            fmt_label_semibold,
            fmt_body_sm,
            fmt_body_sm_semibold,
            fmt_caption,
            fmt_caption_center,
            fmt_badge_mono,
            fmt_button_center,
        })
    }

    pub fn create_dc_render_target(&self) -> Result<ID2D1DCRenderTarget, String> {
        let props = D2D1_RENDER_TARGET_PROPERTIES {
            r#type: D2D1_RENDER_TARGET_TYPE_DEFAULT,
            pixelFormat: D2D1_PIXEL_FORMAT {
                format: DXGI_FORMAT_B8G8R8A8_UNORM,
                alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
            },
            dpiX: 96.0,
            dpiY: 96.0,
            usage: D2D1_RENDER_TARGET_USAGE_NONE,
            minLevel: D2D1_FEATURE_LEVEL_DEFAULT,
        };
        // SAFETY: Creating a DC render target on a live ID2D1Factory with valid properties.
        unsafe { self.factory.CreateDCRenderTarget(&raw const props) }
            .map_err(|e| format!("CreateDCRenderTarget failed: {e}"))
    }
}

fn make_text_format(
    dwrite: &IDWriteFactory,
    font_family: PCWSTR,
    weight: windows::Win32::Graphics::DirectWrite::DWRITE_FONT_WEIGHT,
    size: f32,
    text_align: windows::Win32::Graphics::DirectWrite::DWRITE_TEXT_ALIGNMENT,
    para_align: windows::Win32::Graphics::DirectWrite::DWRITE_PARAGRAPH_ALIGNMENT,
    wrap: bool,
) -> Result<IDWriteTextFormat, String> {
    // SAFETY: DirectWrite CreateTextFormat with valid NUL-terminated font family and locale.
    let fmt = unsafe {
        dwrite.CreateTextFormat(
            font_family,
            None,
            weight,
            DWRITE_FONT_STYLE_NORMAL,
            DWRITE_FONT_STRETCH_NORMAL,
            size,
            w!("ja-JP"),
        )
    }
    .map_err(|e| format!("CreateTextFormat failed: {e}"))?;
    // SAFETY: Configuring alignment, wrapping, and ellipsis trimming on a live IDWriteTextFormat.
    unsafe {
        let _ = fmt.SetTextAlignment(text_align);
        let _ = fmt.SetParagraphAlignment(if wrap {
            DWRITE_PARAGRAPH_ALIGNMENT_NEAR
        } else {
            para_align
        });
        let _ = fmt.SetWordWrapping(if wrap {
            DWRITE_WORD_WRAPPING_WRAP
        } else {
            DWRITE_WORD_WRAPPING_NO_WRAP
        });
        if !wrap {
            let trimming = DWRITE_TRIMMING {
                granularity: DWRITE_TRIMMING_GRANULARITY_CHARACTER,
                delimiter: 0,
                delimiterCount: 0,
            };
            let sign = dwrite.CreateEllipsisTrimmingSign(&fmt).ok();
            let _ = fmt.SetTrimming(&raw const trimming, sign.as_ref());
        }
    }
    Ok(fmt)
}

/// Top-down 32-bit BGRA DIB section + `ID2D1DCRenderTarget` double buffer for flicker-free
/// painting and deterministic off-screen PNG capture.
pub struct DibSurface {
    dc: HDC,
    bitmap: HBITMAP,
    old_obj: HGDIOBJ,
    bits: *mut u8,
    width: i32,
    height: i32,
    target: ID2D1DCRenderTarget,
    favicon_cache: HashMap<String, ID2D1Bitmap>,
}

impl DibSurface {
    pub fn new(ctx: &D2dContext) -> Result<Self, String> {
        // SAFETY: Creating a memory DC compatible with the screen.
        let dc = unsafe { CreateCompatibleDC(None) };
        if dc.is_invalid() {
            return Err("CreateCompatibleDC failed".to_owned());
        }
        let target = ctx.create_dc_render_target()?;
        Ok(Self {
            dc,
            bitmap: HBITMAP::default(),
            old_obj: HGDIOBJ::default(),
            bits: std::ptr::null_mut(),
            width: 0,
            height: 0,
            target,
            favicon_cache: HashMap::new(),
        })
    }

    pub const fn pixel_size(&self) -> (i32, i32) {
        (self.width, self.height)
    }

    pub fn ensure_size(&mut self, width: i32, height: i32) -> Result<(), String> {
        let w = width.max(1);
        let h = height.max(1);
        if self.width == w && self.height == h && !self.bitmap.is_invalid() {
            return Ok(());
        }
        self.release_bitmap();

        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: u32::try_from(std::mem::size_of::<BITMAPINFOHEADER>()).unwrap_or(40),
                biWidth: w,
                biHeight: -h, // top-down DIB
                biPlanes: 1,
                biBitCount: 32,
                biCompression: BI_RGB.0,
                biSizeImage: 0,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            },
            bmiColors: [RGBQUAD::default()],
        };

        let mut raw_bits: *mut c_void = std::ptr::null_mut();
        // SAFETY: `bmi` is a valid initialized BITMAPINFO and `raw_bits` receives the DIB pointer.
        let bitmap = unsafe {
            CreateDIBSection(
                Some(self.dc),
                &raw const bmi,
                DIB_RGB_COLORS,
                &raw mut raw_bits,
                None,
                0,
            )
        }
        .map_err(|e| format!("CreateDIBSection({w}x{h}) failed: {e}"))?;
        if raw_bits.is_null() {
            // SAFETY: Cleaning up the newly created HBITMAP on null bits pointer.
            unsafe {
                let _ = DeleteObject(HGDIOBJ(bitmap.0));
            }
            return Err("CreateDIBSection returned null pixel buffer".to_owned());
        }
        // SAFETY: Selecting `bitmap` into our owned memory DC and saving the prior stock bitmap.
        let old_obj = unsafe { SelectObject(self.dc, HGDIOBJ(bitmap.0)) };
        self.bitmap = bitmap;
        self.old_obj = old_obj;
        self.bits = raw_bits.cast::<u8>();
        self.width = w;
        self.height = h;
        Ok(())
    }

    fn release_bitmap(&mut self) {
        if !self.bitmap.is_invalid() {
            // SAFETY: Restoring original GDI object before deleting our owned DIB section.
            unsafe {
                if !self.old_obj.is_invalid() {
                    let _ = SelectObject(self.dc, self.old_obj);
                }
                let _ = DeleteObject(HGDIOBJ(self.bitmap.0));
            }
            self.bitmap = HBITMAP::default();
            self.old_obj = HGDIOBJ::default();
            self.bits = std::ptr::null_mut();
            self.width = 0;
            self.height = 0;
        }
    }

    pub fn bind_and_draw(
        &mut self,
        dpi: u32,
        draw_fn: impl FnOnce(&ID2D1RenderTarget, &mut HashMap<String, ID2D1Bitmap>),
    ) -> Result<(), String> {
        if self.bitmap.is_invalid() || self.width <= 0 || self.height <= 0 {
            return Err("DibSurface not sized before draw".to_owned());
        }
        let sub_rect = RECT {
            left: 0,
            top: 0,
            right: self.width,
            bottom: self.height,
        };
        let eff_dpi = f64_to_f32(f64::from(effective_dpi(dpi)));
        // SAFETY: `self.dc` holds our valid DIB bitmap for the full BeginDraw..EndDraw duration.
        unsafe {
            self.target
                .BindDC(self.dc, &raw const sub_rect)
                .map_err(|e| format!("BindDC failed: {e}"))?;
            self.target.SetDpi(eff_dpi, eff_dpi);
            self.target.BeginDraw();
            self.target.SetTransform(&Matrix3x2::identity());
            self.target
                .SetAntialiasMode(D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
            self.target
                .SetTextAntialiasMode(D2D1_TEXT_ANTIALIAS_MODE_CLEARTYPE);
        }
        let rt: ID2D1RenderTarget = self.target.clone().into();
        draw_fn(&rt, &mut self.favicon_cache);
        // SAFETY: Matching EndDraw for BeginDraw above.
        unsafe {
            self.target
                .EndDraw(None, None)
                .map_err(|e| format!("EndDraw failed: {e}"))?;
        }
        Ok(())
    }

    pub fn blit_to(&self, dest_dc: HDC) {
        if self.bitmap.is_invalid() || self.width <= 0 || self.height <= 0 {
            return;
        }
        // SAFETY: `self.dc` and `dest_dc` are valid DCs during WM_PAINT.
        unsafe {
            let _ = BitBlt(
                dest_dc,
                0,
                0,
                self.width,
                self.height,
                Some(self.dc),
                0,
                0,
                SRCCOPY,
            );
        }
    }

    pub fn read_bgra_pixels(&self) -> Result<(u32, u32, Vec<u8>), String> {
        if self.bits.is_null() || self.width <= 0 || self.height <= 0 {
            return Err("DibSurface has no allocated pixel buffer".to_owned());
        }
        let w = u32::try_from(self.width).map_err(|_| "negative DIB width")?;
        let h = u32::try_from(self.height).map_err(|_| "negative DIB height")?;
        let byte_len = usize::try_from(w)
            .ok()
            .and_then(|ww| usize::try_from(h).ok().and_then(|hh| ww.checked_mul(hh)))
            .and_then(|px| px.checked_mul(4))
            .ok_or_else(|| "DIB byte length overflow".to_owned())?;
        // SAFETY: `self.bits` points to `width * height * 4` contiguous bytes owned by `self.bitmap`.
        let slice = unsafe { std::slice::from_raw_parts(self.bits, byte_len) };
        Ok((w, h, slice.to_vec()))
    }
}

impl Drop for DibSurface {
    fn drop(&mut self) {
        self.favicon_cache.clear();
        self.release_bitmap();
        if !self.dc.is_invalid() {
            // SAFETY: Deleting our owned memory DC once on drop.
            unsafe {
                let _ = DeleteDC(self.dc);
            }
            self.dc = HDC::default();
        }
    }
}

fn color_f(c: ColorF) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: f64_to_f32(c.0[0]),
        g: f64_to_f32(c.0[1]),
        b: f64_to_f32(c.0[2]),
        a: f64_to_f32(c.0[3]),
    }
}

fn color_with_alpha(c: ColorF, alpha_scale: f32) -> D2D1_COLOR_F {
    D2D1_COLOR_F {
        r: f64_to_f32(c.0[0]),
        g: f64_to_f32(c.0[1]),
        b: f64_to_f32(c.0[2]),
        a: (f64_to_f32(c.0[3]) * alpha_scale).clamp(0.0, 1.0),
    }
}

fn d2d_rect(r: SerializedRect) -> D2D_RECT_F {
    D2D_RECT_F {
        left: f64_to_f32(r.x),
        top: f64_to_f32(r.y),
        right: f64_to_f32(r.x + r.width),
        bottom: f64_to_f32(r.y + r.height),
    }
}

fn inset_rect(r: D2D_RECT_F, dx: f32, dy: f32) -> D2D_RECT_F {
    D2D_RECT_F {
        left: r.left + dx,
        top: r.top + dy,
        right: (r.right - dx).max(r.left + dx),
        bottom: (r.bottom - dy).max(r.top + dy),
    }
}

fn make_brush(rt: &ID2D1RenderTarget, color: D2D1_COLOR_F) -> Option<ID2D1SolidColorBrush> {
    // SAFETY: Creating a solid-color brush on a live ID2D1RenderTarget.
    unsafe { rt.CreateSolidColorBrush(&raw const color, None) }.ok()
}

fn fill_rect(rt: &ID2D1RenderTarget, rect: D2D_RECT_F, color: D2D1_COLOR_F) {
    if let Some(brush) = make_brush(rt, color) {
        let base: ID2D1Brush = brush.into();
        // SAFETY: Valid rect and brush inside active BeginDraw/EndDraw.
        unsafe {
            rt.FillRectangle(&raw const rect, &base);
        }
    }
}

fn fill_rounded(rt: &ID2D1RenderTarget, rect: D2D_RECT_F, radius: f32, color: D2D1_COLOR_F) {
    if let Some(brush) = make_brush(rt, color) {
        let base: ID2D1Brush = brush.into();
        let rr = D2D1_ROUNDED_RECT {
            rect,
            radiusX: radius,
            radiusY: radius,
        };
        // SAFETY: Valid rounded rect and brush inside active BeginDraw/EndDraw.
        unsafe {
            rt.FillRoundedRectangle(&raw const rr, &base);
        }
    }
}

fn stroke_rounded(
    rt: &ID2D1RenderTarget,
    rect: D2D_RECT_F,
    radius: f32,
    width: f32,
    color: D2D1_COLOR_F,
    style: &ID2D1StrokeStyle,
) {
    if let Some(brush) = make_brush(rt, color) {
        let base: ID2D1Brush = brush.into();
        let half = width * 0.5;
        let rr = D2D1_ROUNDED_RECT {
            rect: inset_rect(rect, half, half),
            radiusX: (radius - half).max(0.0),
            radiusY: (radius - half).max(0.0),
        };
        // SAFETY: Valid rounded rect, brush, and stroke style inside active BeginDraw/EndDraw.
        unsafe {
            rt.DrawRoundedRectangle(&raw const rr, &base, width, style);
        }
    }
}

fn draw_line(
    rt: &ID2D1RenderTarget,
    x0: f32,
    y0: f32,
    x1: f32,
    y1: f32,
    width: f32,
    color: D2D1_COLOR_F,
) {
    if let Some(brush) = make_brush(rt, color) {
        let base: ID2D1Brush = brush.into();
        // SAFETY: Valid coordinates and brush inside active BeginDraw/EndDraw.
        unsafe {
            rt.DrawLine(
                Vector2 { X: x0, Y: y0 },
                Vector2 { X: x1, Y: y1 },
                &base,
                width,
                None,
            );
        }
    }
}

fn draw_text(
    rt: &ID2D1RenderTarget,
    fmt: &IDWriteTextFormat,
    text: &str,
    rect: D2D_RECT_F,
    color: D2D1_COLOR_F,
) {
    if text.is_empty() {
        return;
    }
    let wide: Vec<u16> = text.encode_utf16().collect();
    if let Some(brush) = make_brush(rt, color) {
        let base: ID2D1Brush = brush.into();
        // SAFETY: Valid UTF-16 slice, text format, rect, and brush during BeginDraw/EndDraw.
        unsafe {
            rt.DrawText(
                &wide,
                fmt,
                &raw const rect,
                &base,
                D2D1_DRAW_TEXT_OPTIONS_CLIP,
                DWRITE_MEASURING_MODE_NATURAL,
            );
        }
    }
}

fn draw_icon_in_rect(
    ctx: &D2dContext,
    rt: &ID2D1RenderTarget,
    icon: ChromeIcon,
    rect: D2D_RECT_F,
    icon_size: f32,
    color: D2D1_COLOR_F,
) {
    let cx = f32::midpoint(rect.left, rect.right);
    let cy = f32::midpoint(rect.top, rect.bottom);
    let half = icon_size * 0.5;
    let icon_bounds = D2D_RECT_F {
        left: cx - half,
        top: cy - half,
        right: cx + half,
        bottom: cy + half,
    };
    if let Some(brush) = make_brush(rt, color) {
        let base: ID2D1Brush = brush.into();
        draw_chrome_icon(
            &ctx.factory,
            rt,
            &base,
            &ctx.stroke_solid,
            icon,
            icon_bounds,
        );
    }
}

fn load_cached_favicon<S: std::hash::BuildHasher>(
    rt: &ID2D1RenderTarget,
    cache: &mut HashMap<String, ID2D1Bitmap, S>,
    path: &str,
) -> Option<ID2D1Bitmap> {
    if let Some(existing) = cache.get(path) {
        return Some(existing.clone());
    }
    let bytes = fs::read(Path::new(path)).ok()?;
    let (w, h, rgba) = decode_png_to_rgba(&bytes).ok()?;
    if w == 0 || h == 0 {
        return None;
    }
    let mut bgra_premul = Vec::with_capacity(rgba.len());
    for px in rgba.as_chunks::<4>().0 {
        let a = u32::from(px[3]);
        let pm = |ch: u8| -> u8 { u8::try_from((u32::from(ch) * a + 127) / 255).unwrap_or(0) };
        bgra_premul.push(pm(px[2]));
        bgra_premul.push(pm(px[1]));
        bgra_premul.push(pm(px[0]));
        bgra_premul.push(px[3]);
    }
    let pitch = w.checked_mul(4)?;
    let props = D2D1_BITMAP_PROPERTIES {
        pixelFormat: D2D1_PIXEL_FORMAT {
            format: DXGI_FORMAT_B8G8R8A8_UNORM,
            alphaMode: D2D1_ALPHA_MODE_PREMULTIPLIED,
        },
        dpiX: 96.0,
        dpiY: 96.0,
    };
    // SAFETY: `bgra_premul` has length `h * pitch` bytes matching `D2D_SIZE_U { width: w, height: h }`.
    let bmp = unsafe {
        rt.CreateBitmap(
            D2D_SIZE_U {
                width: w,
                height: h,
            },
            Some(bgra_premul.as_ptr().cast::<c_void>()),
            pitch,
            &raw const props,
        )
    }
    .ok()?;
    cache.insert(path.to_owned(), bmp.clone());
    Some(bmp)
}

#[derive(Clone, Copy)]
struct IconButtonSpec<'a> {
    rect: SerializedRect,
    icon: ChromeIcon,
    tier: &'a str,
    enabled: bool,
    target: &'a HitTarget,
    badge: Option<&'a str>,
    warning_highlight: bool,
}

fn draw_icon_button(
    ctx: &D2dContext,
    rt: &ID2D1RenderTarget,
    p: &SerializedPalette,
    state: &ChromeRenderState,
    spec: IconButtonSpec<'_>,
) {
    let rect = d2d_rect(spec.rect);
    let r = f64_to_f32(f64::from(RADIUS_SM_PX));
    let is_hover = spec.enabled && state.hover_target.as_ref() == Some(spec.target);
    let is_pressed = spec.enabled && state.pressed_target.as_ref() == Some(spec.target);
    let is_focused = spec.enabled && state.focus_target.as_ref() == Some(spec.target);

    if spec.warning_highlight {
        fill_rounded(rt, rect, r, color_f(p.warning_subtle));
        stroke_rounded(rt, rect, r, 1.0, color_f(p.warning), &ctx.stroke_solid);
    } else if spec.tier == "secondary" {
        let fill = if spec.enabled {
            color_f(p.surface_raised)
        } else {
            color_with_alpha(p.surface_raised, 0.5)
        };
        fill_rounded(rt, rect, r, fill);
        let style = if spec.enabled {
            &ctx.stroke_solid
        } else {
            &ctx.stroke_dashed
        };
        stroke_rounded(
            rt,
            rect,
            r,
            1.0,
            color_with_alpha(p.border_control, if spec.enabled { 1.0 } else { 0.5 }),
            style,
        );
    } else if !spec.enabled {
        stroke_rounded(
            rt,
            rect,
            r,
            1.0,
            color_with_alpha(p.border_control, 0.45),
            &ctx.stroke_dashed,
        );
    }

    if is_pressed {
        fill_rounded(rt, rect, r, color_f(p.active));
    } else if is_hover {
        fill_rounded(rt, rect, r, color_f(p.hover));
    }

    let icon_color = if spec.warning_highlight {
        color_f(p.warning)
    } else if !spec.enabled {
        color_with_alpha(p.muted, 0.5)
    } else {
        color_f(p.on_surface)
    };
    draw_icon_in_rect(ctx, rt, spec.icon, rect, 18.0, icon_color);

    if spec.warning_highlight {
        let dot = D2D1_ELLIPSE {
            point: Vector2 {
                X: rect.right - 5.5,
                Y: rect.top + 5.5,
            },
            radiusX: 3.0,
            radiusY: 3.0,
        };
        if let Some(brush) = make_brush(rt, color_f(p.warning)) {
            let base: ID2D1Brush = brush.into();
            // SAFETY: Valid ellipse and brush inside active BeginDraw/EndDraw.
            unsafe {
                rt.FillEllipse(&raw const dot, &base);
            }
        }
    }

    if let Some(badge) = spec.badge {
        let badge_w = if badge.len() > 1 { 18.0 } else { 14.0 };
        let badge_rect = D2D_RECT_F {
            left: rect.right - badge_w + 2.0,
            top: rect.bottom - 13.0,
            right: rect.right + 2.0,
            bottom: rect.bottom + 1.0,
        };
        fill_rounded(rt, badge_rect, 7.0, color_f(p.primary));
        draw_text(
            rt,
            &ctx.fmt_badge_mono,
            badge,
            badge_rect,
            color_f(p.on_primary),
        );
    }

    if is_focused {
        let focus_rect = D2D_RECT_F {
            left: rect.left - 2.0,
            top: rect.top - 2.0,
            right: rect.right + 2.0,
            bottom: rect.bottom + 2.0,
        };
        stroke_rounded(
            rt,
            focus_rect,
            r + 2.0,
            2.0,
            color_f(p.primary),
            &ctx.stroke_solid,
        );
    }
}

/// Renders the entire main browser window chrome, sidebar, vertical tabs, optional settings pane,
/// modal Workspace sheet, and status toast into `rt`.
pub fn render_browser_chrome<S: std::hash::BuildHasher>(
    ctx: &D2dContext,
    rt: &ID2D1RenderTarget,
    favicon_cache: &mut HashMap<String, ID2D1Bitmap, S>,
    vm: &WindowViewModel,
    win_w: f64,
    win_h: f64,
    state: &ChromeRenderState,
) {
    let p = &vm.palette;

    // 1. Base surfaces.
    fill_rect(rt, d2d_rect(vm.sidebar_rect), color_f(p.surface));
    fill_rect(rt, d2d_rect(vm.toolbar_rect), color_f(p.surface_subtle));
    fill_rect(rt, d2d_rect(vm.webview_rect), color_f(p.surface));

    // 2. Top-left Workspace header controls.
    draw_workspace_header(ctx, rt, vm, state);

    // 3. Right-hand 44px single-row toolbar.
    draw_toolbar(ctx, rt, vm, state);

    // 4. Vertical scrollable tab strip inside `tabs_viewport_rect`.
    draw_sidebar_tabs(ctx, rt, favicon_cache, vm, state);

    // 5. Bottom 36px "+ 新しいタブ" footer.
    draw_sidebar_footer(ctx, rt, vm, state);

    // 6. 1px `border-subtle` structural hairlines meeting with zero gap/step.
    let sidebar_right_x = f64_to_f32(vm.sidebar_rect.x + vm.sidebar_rect.width) - 0.5;
    let header_bottom_y = f64_to_f32(vm.toolbar_rect.y + vm.toolbar_rect.height) - 0.5;
    let footer_top_y = f64_to_f32(vm.sidebar_footer_rect.y) + 0.5;
    let full_w = f64_to_f32(win_w);
    let full_h = f64_to_f32(win_h);
    let hairline = color_f(p.border_subtle);
    draw_line(
        rt,
        sidebar_right_x,
        0.0,
        sidebar_right_x,
        full_h,
        1.0,
        hairline,
    );
    draw_line(
        rt,
        0.0,
        header_bottom_y,
        full_w,
        header_bottom_y,
        1.0,
        hairline,
    );
    draw_line(
        rt,
        0.0,
        footer_top_y,
        sidebar_right_x,
        footer_top_y,
        1.0,
        hairline,
    );

    // 7. Settings pane when open inside `webview_rect`.
    if vm.settings_open {
        draw_settings_pane(ctx, rt, vm, state);
    }

    // 8. Transient status toast pill (bottom-right of `webview_rect`).
    if let Some(notice) = vm.status_notice.as_ref() {
        draw_status_toast(ctx, rt, p, vm.webview_rect, notice.tone, &notice.message);
    }

    // 9. Modal overlay (WorkspaceSheet / others).
    if vm.active_overlay == "workspace_sheet" {
        draw_workspace_sheet(ctx, rt, vm, win_w, win_h, state);
    }
}

fn draw_workspace_header(
    ctx: &D2dContext,
    rt: &ID2D1RenderTarget,
    vm: &WindowViewModel,
    state: &ChromeRenderState,
) {
    let p = &vm.palette;
    let sel_rect = d2d_rect(vm.workspace_select_rect);
    let r = f64_to_f32(f64::from(RADIUS_SM_PX));
    fill_rounded(rt, sel_rect, r, color_f(p.surface_raised));
    if state.pressed_target.as_ref() == Some(&HitTarget::WorkspaceSelectButton) {
        fill_rounded(rt, sel_rect, r, color_f(p.active));
    } else if state.hover_target.as_ref() == Some(&HitTarget::WorkspaceSelectButton) {
        fill_rounded(rt, sel_rect, r, color_f(p.hover));
    }
    stroke_rounded(
        rt,
        sel_rect,
        r,
        1.0,
        color_f(p.border_control),
        &ctx.stroke_solid,
    );

    let left_icon_rect = D2D_RECT_F {
        left: sel_rect.left + 8.0,
        top: sel_rect.top + 7.0,
        right: sel_rect.left + 24.0,
        bottom: sel_rect.top + 23.0,
    };
    draw_icon_in_rect(
        ctx,
        rt,
        ChromeIcon::WorkspaceCube,
        left_icon_rect,
        15.0,
        color_f(p.on_surface),
    );
    let chev_rect = D2D_RECT_F {
        left: sel_rect.right - 22.0,
        top: sel_rect.top + 7.0,
        right: sel_rect.right - 6.0,
        bottom: sel_rect.top + 23.0,
    };
    draw_icon_in_rect(
        ctx,
        rt,
        ChromeIcon::ChevronDown,
        chev_rect,
        14.0,
        color_f(p.on_surface),
    );
    let label_rect = D2D_RECT_F {
        left: sel_rect.left + 28.0,
        top: sel_rect.top,
        right: (sel_rect.right - 24.0).max(sel_rect.left + 32.0),
        bottom: sel_rect.bottom,
    };
    draw_text(
        rt,
        &ctx.fmt_label_semibold,
        &vm.workspace_name,
        label_rect,
        color_f(p.on_surface),
    );

    draw_icon_button(
        ctx,
        rt,
        p,
        state,
        IconButtonSpec {
            rect: vm.workspace_add_rect,
            icon: ChromeIcon::Plus,
            tier: "quiet",
            enabled: true,
            target: &HitTarget::WorkspaceAddButton,
            badge: None,
            warning_highlight: false,
        },
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "renders all single-row toolbar controls and address field in layout order"
)]
fn draw_toolbar(
    ctx: &D2dContext,
    rt: &ID2D1RenderTarget,
    vm: &WindowViewModel,
    state: &ChromeRenderState,
) {
    let p = &vm.palette;
    draw_icon_button(
        ctx,
        rt,
        p,
        state,
        IconButtonSpec {
            rect: vm.back_rect,
            icon: ChromeIcon::Back,
            tier: "quiet",
            enabled: vm.navigation.can_go_back,
            target: &HitTarget::BackButton,
            badge: None,
            warning_highlight: false,
        },
    );
    draw_icon_button(
        ctx,
        rt,
        p,
        state,
        IconButtonSpec {
            rect: vm.forward_rect,
            icon: ChromeIcon::Forward,
            tier: "quiet",
            enabled: vm.navigation.can_go_forward,
            target: &HitTarget::ForwardButton,
            badge: None,
            warning_highlight: false,
        },
    );
    draw_icon_button(
        ctx,
        rt,
        p,
        state,
        IconButtonSpec {
            rect: vm.reload_stop_rect,
            icon: if vm.navigation.reload_shows_stop {
                ChromeIcon::Stop
            } else {
                ChromeIcon::Reload
            },
            tier: "quiet",
            enabled: true,
            target: &HitTarget::ReloadStopButton,
            badge: None,
            warning_highlight: false,
        },
    );

    // Address input field (`surface-sunken`, single 1px `border-control` or 2px `primary` on focus).
    let addr_rect = d2d_rect(vm.address_rect);
    let r = f64_to_f32(f64::from(RADIUS_SM_PX));
    fill_rounded(rt, addr_rect, r, color_f(p.surface_sunken));
    if state.address_focused {
        stroke_rounded(rt, addr_rect, r, 2.0, color_f(p.primary), &ctx.stroke_solid);
    } else {
        stroke_rounded(
            rt,
            addr_rect,
            r,
            1.0,
            color_f(p.border_control),
            &ctx.stroke_solid,
        );
    }
    if state.draw_address_text_in_dib || !state.address_focused {
        let display_text = state
            .address_text_override
            .as_deref()
            .unwrap_or(&vm.address_text);
        let text_rect = D2D_RECT_F {
            left: addr_rect.left + 10.0,
            top: addr_rect.top,
            right: (addr_rect.right - 10.0).max(addr_rect.left + 14.0),
            bottom: addr_rect.bottom,
        };
        if display_text.is_empty() {
            draw_text(
                rt,
                &ctx.fmt_body_sm,
                "URL または検索語句を入力",
                text_rect,
                color_f(p.muted),
            );
        } else {
            draw_text(
                rt,
                &ctx.fmt_body_sm,
                display_text,
                text_rect,
                color_f(p.on_surface),
            );
        }
    }

    draw_icon_button(
        ctx,
        rt,
        p,
        state,
        IconButtonSpec {
            rect: vm.address_actions.address_go_rect,
            icon: ChromeIcon::Go,
            tier: "quiet",
            enabled: true,
            target: &HitTarget::AddressGoButton,
            badge: None,
            warning_highlight: false,
        },
    );
    draw_icon_button(
        ctx,
        rt,
        p,
        state,
        IconButtonSpec {
            rect: vm.address_actions.address_copy_rect,
            icon: ChromeIcon::Copy,
            tier: "quiet",
            enabled: vm.address_actions.can_copy_url,
            target: &HitTarget::AddressCopyButton,
            badge: None,
            warning_highlight: false,
        },
    );
    if let Some(share_rect) = vm.address_actions.address_share_rect {
        draw_icon_button(
            ctx,
            rt,
            p,
            state,
            IconButtonSpec {
                rect: share_rect,
                icon: ChromeIcon::Share,
                tier: "quiet",
                enabled: vm.address_actions.can_share_url,
                target: &HitTarget::AddressShareButton,
                badge: None,
                warning_highlight: false,
            },
        );
    }

    draw_icon_button(
        ctx,
        rt,
        p,
        state,
        IconButtonSpec {
            rect: vm.vault_rect,
            icon: if vm.vault.is_unlocked {
                ChromeIcon::Key
            } else {
                ChromeIcon::Shield
            },
            tier: &vm.vault.tier,
            enabled: true,
            target: &HitTarget::VaultButton,
            badge: vm.vault.badge.as_deref(),
            warning_highlight: false,
        },
    );
    draw_icon_button(
        ctx,
        rt,
        p,
        state,
        IconButtonSpec {
            rect: vm.remote_login_rect,
            icon: ChromeIcon::Bell,
            tier: &vm.remote_login.tier,
            enabled: true,
            target: &HitTarget::RemoteLoginButton,
            badge: vm.remote_login.badge.as_deref(),
            warning_highlight: false,
        },
    );
    draw_icon_button(
        ctx,
        rt,
        p,
        state,
        IconButtonSpec {
            rect: vm.downloads_rect,
            icon: ChromeIcon::Download,
            tier: "quiet",
            enabled: true,
            target: &HitTarget::DownloadsButton,
            badge: None,
            warning_highlight: false,
        },
    );
    draw_icon_button(
        ctx,
        rt,
        p,
        state,
        IconButtonSpec {
            rect: vm.hamburger_rect,
            icon: ChromeIcon::Hamburger,
            tier: "quiet",
            enabled: true,
            target: &HitTarget::HamburgerButton,
            badge: None,
            warning_highlight: vm.hamburger_update_highlight,
        },
    );
}

#[expect(
    clippy::too_many_lines,
    reason = "renders clipped vertical tab strip, pinned divider, stack guide rails, rows, and drag line"
)]
fn draw_sidebar_tabs<S: std::hash::BuildHasher>(
    ctx: &D2dContext,
    rt: &ID2D1RenderTarget,
    favicon_cache: &mut HashMap<String, ID2D1Bitmap, S>,
    vm: &WindowViewModel,
    state: &ChromeRenderState,
) {
    let p = &vm.palette;
    let vp = d2d_rect(vm.tabs_viewport_rect);
    let r = f64_to_f32(f64::from(RADIUS_SM_PX));
    let scroll_y = f64_to_f32(state.sidebar_scroll_y);

    // SAFETY: Matching PushAxisAlignedClip / PopAxisAlignedClip inside active BeginDraw/EndDraw.
    unsafe {
        rt.PushAxisAlignedClip(&raw const vp, D2D1_ANTIALIAS_MODE_PER_PRIMITIVE);
    }

    let doc_to_win = |rect: SerializedRect| D2D_RECT_F {
        left: vp.left + f64_to_f32(rect.x),
        top: vp.top + f64_to_f32(rect.y) - scroll_y,
        right: vp.left + f64_to_f32(rect.x + rect.width),
        bottom: vp.top + f64_to_f32(rect.y + rect.height) - scroll_y,
    };

    if let Some(div) = vm.pinned_divider_rect {
        let dr = doc_to_win(div);
        fill_rect(rt, dr, color_f(p.border_subtle));
    }

    for rail in &vm.stack_rails {
        let rr = doc_to_win(rail.rect);
        let col = if rail.contains_active_tab {
            color_f(p.primary)
        } else {
            color_f(p.border_control)
        };
        fill_rounded(rt, rr, 1.0, col);
    }

    for row in &vm.sidebar_rows {
        match row {
            SidebarRowViewModel::Tab {
                favicon_path,
                tab_id,
                title,
                is_active,
                is_pinned,
                rect,
                ..
            } => {
                let row_r = doc_to_win(*rect);
                if row_r.bottom < vp.top || row_r.top > vp.bottom {
                    continue;
                }
                let row_target = HitTarget::TabRow(tab_id.clone());
                let close_target = HitTarget::TabCloseButton(tab_id.clone());
                let is_hovered = state.hover_target.as_ref() == Some(&row_target)
                    || state.hover_target.as_ref() == Some(&close_target);

                if *is_active {
                    fill_rounded(rt, row_r, r, color_f(p.surface_raised));
                    stroke_rounded(
                        rt,
                        row_r,
                        r,
                        1.0,
                        color_f(p.border_subtle),
                        &ctx.stroke_solid,
                    );
                } else if is_hovered {
                    fill_rounded(rt, row_r, r, color_f(p.hover));
                }

                // 16x16 favicon or muted Globe vector icon.
                let icon_rect = D2D_RECT_F {
                    left: row_r.left + 8.0,
                    top: row_r.top + (row_r.bottom - row_r.top - 16.0) * 0.5,
                    right: row_r.left + 24.0,
                    bottom: row_r.top + f32::midpoint(row_r.bottom - row_r.top, 16.0),
                };
                if let Some(bmp) = favicon_path
                    .as_deref()
                    .and_then(|fp| load_cached_favicon(rt, favicon_cache, fp))
                {
                    // SAFETY: Valid ID2D1Bitmap and destination rect during BeginDraw/EndDraw.
                    unsafe {
                        rt.DrawBitmap(
                            &bmp,
                            Some(&raw const icon_rect),
                            1.0,
                            D2D1_BITMAP_INTERPOLATION_MODE_LINEAR,
                            None,
                        );
                    }
                } else {
                    draw_icon_in_rect(
                        ctx,
                        rt,
                        ChromeIcon::Globe,
                        icon_rect,
                        15.0,
                        color_f(p.muted),
                    );
                }

                // Right-side indicator: 12x12 Pin for pinned tabs, Close X on hover/active for unpinned.
                let right_pad = if *is_pinned {
                    let pin_r = D2D_RECT_F {
                        left: row_r.right - 20.0,
                        top: row_r.top + (row_r.bottom - row_r.top - 12.0) * 0.5,
                        right: row_r.right - 8.0,
                        bottom: row_r.top + f32::midpoint(row_r.bottom - row_r.top, 12.0),
                    };
                    draw_icon_in_rect(ctx, rt, ChromeIcon::Pin, pin_r, 12.0, color_f(p.muted));
                    24.0
                } else if is_hovered || *is_active {
                    let close_doc = tab_close_button_rect(*rect);
                    let close_r = doc_to_win(close_doc);
                    if state.hover_target.as_ref() == Some(&close_target) {
                        fill_rounded(rt, close_r, 4.0, color_f(p.active));
                    }
                    draw_icon_in_rect(ctx, rt, ChromeIcon::Close, close_r, 11.0, color_f(p.muted));
                    28.0
                } else {
                    8.0
                };

                let text_rect = D2D_RECT_F {
                    left: icon_rect.right + 8.0,
                    top: row_r.top,
                    right: (row_r.right - right_pad).max(icon_rect.right + 12.0),
                    bottom: row_r.bottom,
                };
                let label = if title.trim().is_empty() {
                    "新規タブ"
                } else {
                    title.as_str()
                };
                let text_color = if *is_active {
                    color_f(p.on_surface)
                } else {
                    color_f(p.muted)
                };
                let fmt = if *is_active {
                    &ctx.fmt_body_sm_semibold
                } else {
                    &ctx.fmt_body_sm
                };
                draw_text(rt, fmt, label, text_rect, text_color);
            }
            SidebarRowViewModel::StackHeader {
                stack_id,
                title,
                tab_count,
                collapsed,
                contains_active_tab,
                rect,
            } => {
                let row_r = doc_to_win(*rect);
                if row_r.bottom < vp.top || row_r.top > vp.bottom {
                    continue;
                }
                let target = HitTarget::StackHeader(stack_id.clone());
                let is_hovered = state.hover_target.as_ref() == Some(&target);

                if *collapsed && *contains_active_tab {
                    fill_rounded(rt, row_r, r, color_f(p.primary_subtle));
                    stroke_rounded(rt, row_r, r, 1.0, color_f(p.primary), &ctx.stroke_solid);
                    let accent = D2D_RECT_F {
                        left: row_r.left,
                        top: row_r.top + 4.0,
                        right: row_r.left + 3.0,
                        bottom: row_r.bottom - 4.0,
                    };
                    fill_rounded(rt, accent, 1.5, color_f(p.primary));
                } else {
                    fill_rounded(rt, row_r, r, color_f(p.surface_subtle));
                    if is_hovered {
                        fill_rounded(rt, row_r, r, color_f(p.hover));
                    }
                    stroke_rounded(
                        rt,
                        row_r,
                        r,
                        1.0,
                        color_f(p.border_subtle),
                        &ctx.stroke_solid,
                    );
                }

                let chev_r = D2D_RECT_F {
                    left: row_r.left + 6.0,
                    top: row_r.top + 7.0,
                    right: row_r.left + 22.0,
                    bottom: row_r.top + 23.0,
                };
                draw_icon_in_rect(
                    ctx,
                    rt,
                    if *collapsed {
                        ChromeIcon::ChevronRight
                    } else {
                        ChromeIcon::ChevronDown
                    },
                    chev_r,
                    13.0,
                    color_f(p.on_surface),
                );

                // Monospace tab count pill on right side.
                let count_str = tab_count.to_string();
                let pill_w = if *tab_count >= 10 { 24.0 } else { 20.0 };
                let pill_r = D2D_RECT_F {
                    left: row_r.right - pill_w - 6.0,
                    top: row_r.top + 6.0,
                    right: row_r.right - 6.0,
                    bottom: row_r.bottom - 6.0,
                };
                fill_rounded(rt, pill_r, 9.0, color_f(p.surface_sunken));
                draw_text(
                    rt,
                    &ctx.fmt_badge_mono,
                    &count_str,
                    pill_r,
                    color_f(p.muted),
                );

                let text_r = D2D_RECT_F {
                    left: chev_r.right + 4.0,
                    top: row_r.top,
                    right: (pill_r.left - 6.0).max(chev_r.right + 8.0),
                    bottom: row_r.bottom,
                };
                draw_text(
                    rt,
                    &ctx.fmt_body_sm_semibold,
                    title,
                    text_r,
                    color_f(p.on_surface),
                );
            }
        }
    }

    if let Some(preview) = state.drag_preview.as_ref() {
        let ind = doc_to_win(preview.indicator_rect);
        fill_rounded(rt, ind, 1.0, color_f(p.primary));
    }

    // SAFETY: Matches PushAxisAlignedClip above.
    unsafe {
        rt.PopAxisAlignedClip();
    }
}

fn draw_sidebar_footer(
    ctx: &D2dContext,
    rt: &ID2D1RenderTarget,
    vm: &WindowViewModel,
    state: &ChromeRenderState,
) {
    let p = &vm.palette;
    let btn_r = d2d_rect(vm.new_tab_rect);
    let r = f64_to_f32(f64::from(RADIUS_SM_PX));
    if state.pressed_target.as_ref() == Some(&HitTarget::NewTabButton) {
        fill_rounded(rt, btn_r, r, color_f(p.active));
    } else if state.hover_target.as_ref() == Some(&HitTarget::NewTabButton) {
        fill_rounded(rt, btn_r, r, color_f(p.hover));
    }
    let plus_r = D2D_RECT_F {
        left: btn_r.left + 8.0,
        top: btn_r.top + 6.0,
        right: btn_r.left + 24.0,
        bottom: btn_r.top + 22.0,
    };
    draw_icon_in_rect(
        ctx,
        rt,
        ChromeIcon::Plus,
        plus_r,
        14.0,
        color_f(p.on_surface),
    );
    let label_r = D2D_RECT_F {
        left: plus_r.right + 6.0,
        top: btn_r.top,
        right: btn_r.right - 8.0,
        bottom: btn_r.bottom,
    };
    draw_text(
        rt,
        &ctx.fmt_body_sm,
        "新しいタブ",
        label_r,
        color_f(p.on_surface),
    );
}

fn draw_settings_pane(
    ctx: &D2dContext,
    rt: &ID2D1RenderTarget,
    vm: &WindowViewModel,
    state: &ChromeRenderState,
) {
    let p = &vm.palette;
    let area = d2d_rect(vm.webview_rect);
    fill_rect(rt, area, color_f(p.surface));

    let title_r = D2D_RECT_F {
        left: area.left + 24.0,
        top: area.top + 16.0,
        right: area.right - 72.0,
        bottom: area.top + 48.0,
    };
    draw_text(rt, &ctx.fmt_h2, "設定", title_r, color_f(p.on_surface));

    let close_r = D2D_RECT_F {
        left: area.right - 24.0 - 32.0,
        top: area.top + 16.0,
        right: area.right - 24.0,
        bottom: area.top + 48.0,
    };
    if state.hover_target.as_ref() == Some(&HitTarget::SettingsCloseButton) {
        fill_rounded(rt, close_r, 6.0, color_f(p.hover));
    }
    draw_icon_in_rect(
        ctx,
        rt,
        ChromeIcon::Close,
        close_r,
        16.0,
        color_f(p.on_surface),
    );

    // Theme card (Sumi / Yuki / Auto) with Secondary selected state.
    let card_w = (area.right - area.left - 48.0).clamp(240.0, 720.0);
    let card_r = D2D_RECT_F {
        left: area.left + 24.0,
        top: area.top + 68.0,
        right: area.left + 24.0 + card_w,
        bottom: area.top + 168.0,
    };
    let card_rad = f64_to_f32(f64::from(RADIUS_MD_PX));
    fill_rounded(rt, card_r, card_rad, color_f(p.surface_raised));
    stroke_rounded(
        rt,
        card_r,
        card_rad,
        1.0,
        color_f(p.border_subtle),
        &ctx.stroke_solid,
    );

    let hdr_r = D2D_RECT_F {
        left: card_r.left + 16.0,
        top: card_r.top + 12.0,
        right: card_r.right - 16.0,
        bottom: card_r.top + 38.0,
    };
    draw_text(
        rt,
        &ctx.fmt_label_semibold,
        "外観テーマ",
        hdr_r,
        color_f(p.on_surface),
    );

    for (idx, (mode_key, mode_label)) in [
        ("sumi", "Sumi（暗）"),
        ("yuki", "Yuki（明）"),
        ("auto", "自動"),
    ]
    .iter()
    .enumerate()
    {
        let x = card_r.left + 16.0 + f64_to_f32(usize_to_f64(idx) * 108.0);
        let btn_r = D2D_RECT_F {
            left: x,
            top: card_r.top + 48.0,
            right: x + 96.0,
            bottom: card_r.top + 80.0,
        };
        let selected = vm.theme_mode == *mode_key;
        let r = f64_to_f32(f64::from(RADIUS_SM_PX));
        if selected {
            fill_rounded(rt, btn_r, r, color_f(p.primary_subtle));
            stroke_rounded(rt, btn_r, r, 1.5, color_f(p.primary), &ctx.stroke_solid);
        } else {
            fill_rounded(rt, btn_r, r, color_f(p.surface_raised));
            stroke_rounded(
                rt,
                btn_r,
                r,
                1.0,
                color_f(p.border_control),
                &ctx.stroke_solid,
            );
        }
        draw_text(
            rt,
            &ctx.fmt_button_center,
            mode_label,
            btn_r,
            color_f(p.on_surface),
        );
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "renders Workspace management modal sheet, delete confirmation, and creation form"
)]
fn draw_workspace_sheet(
    ctx: &D2dContext,
    rt: &ID2D1RenderTarget,
    vm: &WindowViewModel,
    win_w: f64,
    win_h: f64,
    state: &ChromeRenderState,
) {
    let p = &vm.palette;
    let full = D2D_RECT_F {
        left: 0.0,
        top: 0.0,
        right: f64_to_f32(win_w),
        bottom: f64_to_f32(win_h),
    };
    fill_rect(rt, full, color_f(p.scrim));

    let layout = compute_workspace_sheet_layout(win_w, win_h, vm);
    let card_r = d2d_rect(layout.card_rect);
    let card_rad = f64_to_f32(f64::from(RADIUS_LG_PX));
    let sm_rad = f64_to_f32(f64::from(RADIUS_SM_PX));

    fill_rounded(rt, card_r, card_rad, color_f(p.surface_raised));
    stroke_rounded(
        rt,
        card_r,
        card_rad,
        1.0,
        color_f(p.border_subtle),
        &ctx.stroke_solid,
    );

    // Header title + Close button.
    let title = if vm.pending_delete_workspace_id.is_some() {
        "Workspace を削除"
    } else {
        "Workspace 管理"
    };
    let title_r = D2D_RECT_F {
        left: card_r.left + 16.0,
        top: card_r.top + 12.0,
        right: card_r.right - 52.0,
        bottom: card_r.top + 42.0,
    };
    draw_text(rt, &ctx.fmt_h2, title, title_r, color_f(p.on_surface));

    let close_r = d2d_rect(layout.close_button_rect);
    if state.hover_target.as_ref() == Some(&HitTarget::WorkspaceSheetClose) {
        fill_rounded(rt, close_r, sm_rad, color_f(p.hover));
    }
    draw_icon_in_rect(
        ctx,
        rt,
        ChromeIcon::Close,
        close_r,
        15.0,
        color_f(p.on_surface),
    );

    if let (Some(cancel_rect), Some(confirm_rect)) =
        (layout.delete_cancel_rect, layout.delete_confirm_rect)
    {
        let target_name = vm
            .pending_delete_workspace_name
            .as_deref()
            .unwrap_or("Workspace");
        let msg = format!(
            "「{target_name}」と、その Workspace に保存された Cookie・サイトデータをすべて消去します。"
        );
        let msg_r = D2D_RECT_F {
            left: card_r.left + 16.0,
            top: card_r.top + 56.0,
            right: card_r.right - 16.0,
            bottom: card_r.bottom - 64.0,
        };
        draw_text(rt, &ctx.fmt_caption, &msg, msg_r, color_f(p.on_surface));

        let c_r = d2d_rect(cancel_rect);
        fill_rounded(rt, c_r, sm_rad, color_f(p.surface_raised));
        stroke_rounded(
            rt,
            c_r,
            sm_rad,
            1.0,
            color_f(p.border_control),
            &ctx.stroke_solid,
        );
        draw_text(
            rt,
            &ctx.fmt_button_center,
            "キャンセル",
            c_r,
            color_f(p.on_surface),
        );

        let d_r = d2d_rect(confirm_rect);
        let hovered_del =
            state.hover_target.as_ref() == Some(&HitTarget::WorkspaceSheetDeleteConfirm);
        fill_rounded(
            rt,
            d_r,
            sm_rad,
            if hovered_del {
                color_f(p.danger)
            } else {
                color_f(p.danger_subtle)
            },
        );
        stroke_rounded(rt, d_r, sm_rad, 1.0, color_f(p.danger), &ctx.stroke_solid);
        draw_text(
            rt,
            &ctx.fmt_button_center,
            "削除して消去",
            d_r,
            if hovered_del {
                color_f(p.on_danger)
            } else {
                color_f(p.danger)
            },
        );
        return;
    }

    // Existing Workspace rows.
    for row_geo in &layout.workspace_rows {
        let Some(ws) = vm.workspaces.iter().find(|w| w.id == row_geo.workspace_id) else {
            continue;
        };
        let rr = d2d_rect(row_geo.row_rect);
        if ws.is_current_window {
            fill_rounded(rt, rr, sm_rad, color_f(p.primary_subtle));
            stroke_rounded(rt, rr, sm_rad, 1.0, color_f(p.primary), &ctx.stroke_solid);
        } else {
            fill_rounded(rt, rr, sm_rad, color_f(p.surface_subtle));
            stroke_rounded(
                rt,
                rr,
                sm_rad,
                1.0,
                color_f(p.border_subtle),
                &ctx.stroke_solid,
            );
        }
        let name_r = D2D_RECT_F {
            left: rr.left + 10.0,
            top: rr.top,
            right: f64_to_f32(row_geo.delete_rect.x - 48.0).max(rr.left + 60.0),
            bottom: rr.bottom,
        };
        draw_text(
            rt,
            if ws.is_current_window {
                &ctx.fmt_label_semibold
            } else {
                &ctx.fmt_label
            },
            &ws.name,
            name_r,
            color_f(p.on_surface),
        );

        let count_r = D2D_RECT_F {
            left: f64_to_f32(row_geo.delete_rect.x - 44.0),
            top: rr.top + 8.0,
            right: f64_to_f32(row_geo.delete_rect.x - 8.0),
            bottom: rr.bottom - 8.0,
        };
        fill_rounded(rt, count_r, 9.0, color_f(p.surface_sunken));
        draw_text(
            rt,
            &ctx.fmt_badge_mono,
            &ws.tab_count.to_string(),
            count_r,
            color_f(p.muted),
        );

        let del_r = d2d_rect(row_geo.delete_rect);
        let del_hover =
            state.hover_target.as_ref() == Some(&HitTarget::WorkspaceSheetDelete(ws.id.clone()));
        fill_rounded(
            rt,
            del_r,
            sm_rad,
            if del_hover {
                color_f(p.danger)
            } else {
                color_f(p.danger_subtle)
            },
        );
        stroke_rounded(rt, del_r, sm_rad, 1.0, color_f(p.danger), &ctx.stroke_solid);
        draw_text(
            rt,
            &ctx.fmt_caption_center,
            "削除",
            del_r,
            if del_hover {
                color_f(p.on_danger)
            } else {
                color_f(p.danger)
            },
        );
    }

    // Create Workspace form (visible labels, surface-sunken inputs, single Primary button).
    let name_r = d2d_rect(layout.name_input_rect);
    let name_lbl = D2D_RECT_F {
        left: name_r.left,
        top: name_r.top - 18.0,
        right: name_r.right,
        bottom: name_r.top - 2.0,
    };
    draw_text(
        rt,
        &ctx.fmt_caption,
        "新しい Workspace 名",
        name_lbl,
        color_f(p.muted),
    );
    fill_rounded(rt, name_r, sm_rad, color_f(p.surface_sunken));
    let name_focused = state.active_ws_input == Some(HitTarget::WorkspaceSheetNameInput);
    stroke_rounded(
        rt,
        name_r,
        sm_rad,
        if name_focused { 2.0 } else { 1.0 },
        if name_focused {
            color_f(p.primary)
        } else {
            color_f(p.border_control)
        },
        &ctx.stroke_solid,
    );
    let name_text_r = inset_rect(name_r, 8.0, 0.0);
    if state.ws_create_name.is_empty() {
        draw_text(
            rt,
            &ctx.fmt_body_sm,
            "例: 仕事用",
            name_text_r,
            color_f(p.muted),
        );
    } else {
        draw_text(
            rt,
            &ctx.fmt_body_sm,
            &state.ws_create_name,
            name_text_r,
            color_f(p.on_surface),
        );
    }

    let folder_r = d2d_rect(layout.folder_input_rect);
    let folder_lbl = D2D_RECT_F {
        left: folder_r.left,
        top: folder_r.top - 18.0,
        right: folder_r.right,
        bottom: folder_r.top - 2.0,
    };
    draw_text(
        rt,
        &ctx.fmt_caption,
        "優先 Bitwarden フォルダ（任意）",
        folder_lbl,
        color_f(p.muted),
    );
    fill_rounded(rt, folder_r, sm_rad, color_f(p.surface_sunken));
    let folder_focused = state.active_ws_input == Some(HitTarget::WorkspaceSheetFolderInput);
    stroke_rounded(
        rt,
        folder_r,
        sm_rad,
        if folder_focused { 2.0 } else { 1.0 },
        if folder_focused {
            color_f(p.primary)
        } else {
            color_f(p.border_control)
        },
        &ctx.stroke_solid,
    );
    let folder_text_r = inset_rect(folder_r, 8.0, 0.0);
    if state.ws_create_folder.is_empty() {
        draw_text(
            rt,
            &ctx.fmt_body_sm,
            "例: Work",
            folder_text_r,
            color_f(p.muted),
        );
    } else {
        draw_text(
            rt,
            &ctx.fmt_body_sm,
            &state.ws_create_folder,
            folder_text_r,
            color_f(p.on_surface),
        );
    }

    if let Some(err) = vm.overlay_error.as_deref() {
        let err_r = D2D_RECT_F {
            left: name_r.left,
            top: folder_r.bottom + 6.0,
            right: f64_to_f32(layout.create_button_rect.x - 10.0),
            bottom: card_r.bottom - 12.0,
        };
        draw_text(rt, &ctx.fmt_caption, err, err_r, color_f(p.danger));
    }

    // Single Primary button in the entire window.
    let create_r = d2d_rect(layout.create_button_rect);
    let create_hover = state.hover_target.as_ref() == Some(&HitTarget::WorkspaceSheetCreate);
    fill_rounded(
        rt,
        create_r,
        sm_rad,
        if create_hover {
            color_f(p.primary_hover)
        } else {
            color_f(p.primary)
        },
    );
    draw_text(
        rt,
        &ctx.fmt_button_center,
        "Workspace を作成",
        create_r,
        color_f(p.on_primary),
    );
}

fn draw_status_toast(
    ctx: &D2dContext,
    rt: &ID2D1RenderTarget,
    p: &SerializedPalette,
    area: SerializedRect,
    tone: StatusTone,
    message: &str,
) {
    let (bg, border, fg) = match tone {
        StatusTone::Success => (p.success_subtle, p.success, p.success),
        StatusTone::Warning => (p.warning_subtle, p.warning, p.warning),
        StatusTone::Danger => (p.danger_subtle, p.danger, p.danger),
        StatusTone::Info => (p.surface_raised, p.border_control, p.on_surface),
    };
    let toast_w = (area.width - 32.0).clamp(160.0, 420.0);
    let toast_r = D2D_RECT_F {
        left: f64_to_f32(area.x + area.width - toast_w - 16.0),
        top: f64_to_f32(area.y + area.height - 46.0),
        right: f64_to_f32(area.x + area.width - 16.0),
        bottom: f64_to_f32(area.y + area.height - 14.0),
    };
    let rad = f64_to_f32(f64::from(RADIUS_MD_PX));
    fill_rounded(rt, toast_r, rad, color_f(bg));
    stroke_rounded(rt, toast_r, rad, 1.0, color_f(border), &ctx.stroke_solid);
    draw_text(
        rt,
        &ctx.fmt_caption,
        message,
        inset_rect(toast_r, 12.0, 0.0),
        color_f(fg),
    );
}

/// Renders the 34px read-only OAuth popup origin header and right-aligned 28x28 Bitwarden button.
#[expect(
    clippy::too_many_arguments,
    reason = "renders popup chrome directly from palette, dimensions, committed URL, and vault view model"
)]
pub fn render_popup_chrome(
    ctx: &D2dContext,
    rt: &ID2D1RenderTarget,
    palette: &SerializedPalette,
    win_w: f64,
    win_h: f64,
    committed_url: &str,
    vault: &PopupVaultViewModel,
    vault_hovered: bool,
) -> PopupChromeLayout {
    let layout = compute_popup_chrome_layout(win_w, win_h);
    fill_rect(
        rt,
        d2d_rect(layout.origin_bar_rect),
        color_f(palette.surface_subtle),
    );
    fill_rect(rt, d2d_rect(layout.webview_rect), color_f(palette.surface));

    let origin_text = format_popup_origin(committed_url, 48);
    draw_text(
        rt,
        &ctx.fmt_body_sm,
        &origin_text,
        d2d_rect(layout.origin_text_rect),
        color_f(palette.on_surface),
    );

    let btn_r = d2d_rect(layout.vault_button_rect);
    let r = f64_to_f32(f64::from(RADIUS_SM_PX));
    if vault.tier == "secondary" {
        fill_rounded(rt, btn_r, r, color_f(palette.surface_raised));
        stroke_rounded(
            rt,
            btn_r,
            r,
            1.0,
            color_f(palette.border_control),
            &ctx.stroke_solid,
        );
    }
    if vault_hovered {
        fill_rounded(rt, btn_r, r, color_f(palette.hover));
    }
    draw_icon_in_rect(
        ctx,
        rt,
        if vault.is_unlocked {
            ChromeIcon::Key
        } else {
            ChromeIcon::Shield
        },
        btn_r,
        16.0,
        color_f(palette.on_surface),
    );
    if let Some(badge) = vault.badge.as_deref() {
        let bw = if badge.len() > 1 { 17.0 } else { 13.0 };
        let br = D2D_RECT_F {
            left: btn_r.right - bw + 2.0,
            top: btn_r.bottom - 12.0,
            right: btn_r.right + 2.0,
            bottom: btn_r.bottom + 1.0,
        };
        fill_rounded(rt, br, 6.5, color_f(palette.primary));
        draw_text(
            rt,
            &ctx.fmt_badge_mono,
            badge,
            br,
            color_f(palette.on_primary),
        );
    }

    let bar_bottom = f64_to_f32(layout.origin_bar_rect.height) - 0.5;
    draw_line(
        rt,
        0.0,
        bar_bottom,
        f64_to_f32(win_w),
        bar_bottom,
        1.0,
        color_f(palette.border_subtle),
    );
    layout
}
