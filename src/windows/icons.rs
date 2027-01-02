//! `Direct2D` vector icon library on a 24x24 viewBox (`2px` stroke, round cap and join).

use windows::Win32::Graphics::Direct2D::{
    Common::{
        D2D_RECT_F, D2D_SIZE_F, D2D1_FIGURE_BEGIN_HOLLOW, D2D1_FIGURE_END_CLOSED,
        D2D1_FIGURE_END_OPEN,
    },
    D2D1_ARC_SEGMENT, D2D1_ARC_SIZE_LARGE, D2D1_ARC_SIZE_SMALL, D2D1_ELLIPSE, D2D1_ROUNDED_RECT,
    D2D1_SWEEP_DIRECTION_CLOCKWISE, ID2D1Brush, ID2D1Factory, ID2D1RenderTarget, ID2D1StrokeStyle,
};
use windows_numerics::Vector2;

/// Vector icons rendered across toolbar, sidebar, workspace selector, and popup headers.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ChromeIcon {
    Back,
    Forward,
    Reload,
    Stop,
    Go,
    Copy,
    Share,
    Shield,
    Key,
    Bell,
    Download,
    Hamburger,
    Pin,
    Globe,
    ChevronDown,
    ChevronRight,
    Plus,
    Close,
    WorkspaceCube,
}

struct IconCanvas<'a> {
    factory: &'a ID2D1Factory,
    rt: &'a ID2D1RenderTarget,
    brush: &'a ID2D1Brush,
    stroke: &'a ID2D1StrokeStyle,
    origin_x: f32,
    origin_y: f32,
    scale: f32,
    stroke_w: f32,
}

impl<'a> IconCanvas<'a> {
    fn new(
        factory: &'a ID2D1Factory,
        rt: &'a ID2D1RenderTarget,
        brush: &'a ID2D1Brush,
        stroke: &'a ID2D1StrokeStyle,
        bounds: D2D_RECT_F,
    ) -> Self {
        let w = (bounds.right - bounds.left).max(1.0);
        let h = (bounds.bottom - bounds.top).max(1.0);
        let side = w.min(h);
        let origin_x = bounds.left + (w - side) * 0.5;
        let origin_y = bounds.top + (h - side) * 0.5;
        let scale = side / 24.0;
        let stroke_w = (2.0 * scale).max(1.15);
        Self {
            factory,
            rt,
            brush,
            stroke,
            origin_x,
            origin_y,
            scale,
            stroke_w,
        }
    }

    fn pt(&self, x: f32, y: f32) -> Vector2 {
        Vector2 {
            X: self.origin_x + x * self.scale,
            Y: self.origin_y + y * self.scale,
        }
    }

    fn line(&self, x0: f32, y0: f32, x1: f32, y1: f32) {
        // SAFETY: `rt`, `brush`, and `stroke` are valid Direct2D objects during BeginDraw/EndDraw.
        unsafe {
            self.rt.DrawLine(
                self.pt(x0, y0),
                self.pt(x1, y1),
                self.brush,
                self.stroke_w,
                self.stroke,
            );
        }
    }

    fn polyline(&self, points: &[(f32, f32)], closed: bool) {
        let Some((first, rest)) = points.split_first() else {
            return;
        };
        // SAFETY: Creating a path geometry on a live ID2D1Factory is valid on the UI thread.
        let Ok(geo) = (unsafe { self.factory.CreatePathGeometry() }) else {
            return;
        };
        // SAFETY: Opening a fresh path geometry returns a valid ID2D1GeometrySink.
        let Ok(sink) = (unsafe { geo.Open() }) else {
            return;
        };
        // SAFETY: BeginFigure / AddLine / EndFigure / Close follow Direct2D sink state rules.
        unsafe {
            sink.BeginFigure(self.pt(first.0, first.1), D2D1_FIGURE_BEGIN_HOLLOW);
            for &(x, y) in rest {
                sink.AddLine(self.pt(x, y));
            }
            sink.EndFigure(if closed {
                D2D1_FIGURE_END_CLOSED
            } else {
                D2D1_FIGURE_END_OPEN
            });
            if sink.Close().is_ok() {
                self.rt
                    .DrawGeometry(&geo, self.brush, self.stroke_w, self.stroke);
            }
        }
    }

    fn circle(&self, cx: f32, cy: f32, r: f32) {
        let ellipse = D2D1_ELLIPSE {
            point: self.pt(cx, cy),
            radiusX: r * self.scale,
            radiusY: r * self.scale,
        };
        // SAFETY: `ellipse` is a valid stack struct passed to a live Direct2D render target.
        unsafe {
            self.rt
                .DrawEllipse(&raw const ellipse, self.brush, self.stroke_w, self.stroke);
        }
    }

    fn ellipse(&self, cx: f32, cy: f32, rx: f32, ry: f32) {
        let ellipse = D2D1_ELLIPSE {
            point: self.pt(cx, cy),
            radiusX: rx * self.scale,
            radiusY: ry * self.scale,
        };
        // SAFETY: `ellipse` is a valid stack struct passed to a live Direct2D render target.
        unsafe {
            self.rt
                .DrawEllipse(&raw const ellipse, self.brush, self.stroke_w, self.stroke);
        }
    }

    fn rounded_rect(&self, left: f32, top: f32, width: f32, height: f32, radius: f32) {
        let rr = D2D1_ROUNDED_RECT {
            rect: D2D_RECT_F {
                left: self.origin_x + left * self.scale,
                top: self.origin_y + top * self.scale,
                right: self.origin_x + (left + width) * self.scale,
                bottom: self.origin_y + (top + height) * self.scale,
            },
            radiusX: radius * self.scale,
            radiusY: radius * self.scale,
        };
        // SAFETY: `rr` is a valid stack struct passed to a live Direct2D render target.
        unsafe {
            self.rt
                .DrawRoundedRectangle(&raw const rr, self.brush, self.stroke_w, self.stroke);
        }
    }

    fn arc(&self, start: (f32, f32), end: (f32, f32), radius: f32, large: bool) {
        // SAFETY: Creating a path geometry on a live ID2D1Factory is valid on the UI thread.
        let Ok(geo) = (unsafe { self.factory.CreatePathGeometry() }) else {
            return;
        };
        // SAFETY: Opening a fresh path geometry returns a valid ID2D1GeometrySink.
        let Ok(sink) = (unsafe { geo.Open() }) else {
            return;
        };
        let seg = D2D1_ARC_SEGMENT {
            point: self.pt(end.0, end.1),
            size: D2D_SIZE_F {
                width: radius * self.scale,
                height: radius * self.scale,
            },
            rotationAngle: 0.0,
            sweepDirection: D2D1_SWEEP_DIRECTION_CLOCKWISE,
            arcSize: if large {
                D2D1_ARC_SIZE_LARGE
            } else {
                D2D1_ARC_SIZE_SMALL
            },
        };
        // SAFETY: BeginFigure / AddArc / EndFigure / Close follow Direct2D sink state rules.
        unsafe {
            sink.BeginFigure(self.pt(start.0, start.1), D2D1_FIGURE_BEGIN_HOLLOW);
            sink.AddArc(&raw const seg);
            sink.EndFigure(D2D1_FIGURE_END_OPEN);
            if sink.Close().is_ok() {
                self.rt
                    .DrawGeometry(&geo, self.brush, self.stroke_w, self.stroke);
            }
        }
    }
}

/// Renders a `ChromeIcon` scaled cleanly into `bounds` using 24x24 vector primitives.
#[expect(
    clippy::too_many_lines,
    reason = "single exhaustive match over all 19 vector chrome icons"
)]
pub fn draw_chrome_icon(
    factory: &ID2D1Factory,
    rt: &ID2D1RenderTarget,
    brush: &ID2D1Brush,
    stroke: &ID2D1StrokeStyle,
    icon: ChromeIcon,
    bounds: D2D_RECT_F,
) {
    let c = IconCanvas::new(factory, rt, brush, stroke, bounds);
    match icon {
        ChromeIcon::Back => {
            c.line(19.0, 12.0, 5.0, 12.0);
            c.polyline(&[(11.0, 6.0), (5.0, 12.0), (11.0, 18.0)], false);
        }
        ChromeIcon::Forward => {
            c.line(5.0, 12.0, 19.0, 12.0);
            c.polyline(&[(13.0, 6.0), (19.0, 12.0), (13.0, 18.0)], false);
        }
        ChromeIcon::Reload => {
            c.arc((19.0, 12.0), (18.0, 7.0), 7.0, true);
            c.polyline(&[(18.5, 3.5), (18.5, 7.5), (14.5, 7.5)], false);
        }
        ChromeIcon::Stop | ChromeIcon::Close => {
            c.line(6.0, 6.0, 18.0, 18.0);
            c.line(18.0, 6.0, 6.0, 18.0);
        }
        ChromeIcon::Go => {
            c.line(4.0, 12.0, 18.0, 12.0);
            c.polyline(&[(12.0, 6.0), (18.0, 12.0), (12.0, 18.0)], false);
        }
        ChromeIcon::Copy => {
            c.rounded_rect(9.0, 9.0, 11.0, 11.0, 2.0);
            c.polyline(
                &[
                    (6.0, 15.0),
                    (5.0, 15.0),
                    (4.0, 14.0),
                    (4.0, 5.0),
                    (5.0, 4.0),
                    (14.0, 4.0),
                    (15.0, 5.0),
                    (15.0, 6.0),
                ],
                false,
            );
        }
        ChromeIcon::Share => {
            c.line(12.0, 15.0, 12.0, 4.0);
            c.polyline(&[(8.0, 8.0), (12.0, 4.0), (16.0, 8.0)], false);
            c.polyline(
                &[(5.0, 13.0), (5.0, 19.0), (19.0, 19.0), (19.0, 13.0)],
                false,
            );
        }
        ChromeIcon::Shield => {
            c.polyline(
                &[
                    (12.0, 3.0),
                    (19.0, 6.0),
                    (19.0, 12.0),
                    (16.5, 17.0),
                    (12.0, 21.0),
                    (7.5, 17.0),
                    (5.0, 12.0),
                    (5.0, 6.0),
                ],
                true,
            );
            c.line(12.0, 3.5, 12.0, 20.5);
        }
        ChromeIcon::Key => {
            c.circle(8.5, 12.0, 4.0);
            c.line(12.5, 12.0, 21.0, 12.0);
            c.line(18.0, 12.0, 18.0, 15.5);
            c.line(21.0, 12.0, 21.0, 15.0);
        }
        ChromeIcon::Bell => {
            c.arc((6.5, 11.0), (17.5, 11.0), 5.5, false);
            c.polyline(
                &[
                    (6.5, 11.0),
                    (6.0, 15.5),
                    (4.5, 17.0),
                    (19.5, 17.0),
                    (18.0, 15.5),
                    (17.5, 11.0),
                ],
                false,
            );
            c.arc((10.0, 19.5), (14.0, 19.5), 2.2, false);
        }
        ChromeIcon::Download => {
            c.line(12.0, 4.0, 12.0, 15.0);
            c.polyline(&[(8.0, 11.0), (12.0, 15.0), (16.0, 11.0)], false);
            c.polyline(
                &[(4.5, 16.0), (4.5, 19.5), (19.5, 19.5), (19.5, 16.0)],
                false,
            );
        }
        ChromeIcon::Hamburger => {
            c.line(4.5, 7.0, 19.5, 7.0);
            c.line(4.5, 12.0, 19.5, 12.0);
            c.line(4.5, 17.0, 19.5, 17.0);
        }
        ChromeIcon::Pin => {
            c.polyline(
                &[
                    (9.0, 4.5),
                    (15.0, 4.5),
                    (14.0, 10.0),
                    (17.0, 13.0),
                    (7.0, 13.0),
                    (10.0, 10.0),
                ],
                true,
            );
            c.line(12.0, 13.0, 12.0, 20.0);
        }
        ChromeIcon::Globe => {
            c.circle(12.0, 12.0, 8.5);
            c.ellipse(12.0, 12.0, 4.0, 8.5);
            c.line(3.8, 12.0, 20.2, 12.0);
        }
        ChromeIcon::ChevronDown => {
            c.polyline(&[(6.5, 9.5), (12.0, 15.0), (17.5, 9.5)], false);
        }
        ChromeIcon::ChevronRight => {
            c.polyline(&[(9.5, 6.5), (15.0, 12.0), (9.5, 17.5)], false);
        }
        ChromeIcon::Plus => {
            c.line(12.0, 5.0, 12.0, 19.0);
            c.line(5.0, 12.0, 19.0, 12.0);
        }
        ChromeIcon::WorkspaceCube => {
            c.rounded_rect(4.0, 4.0, 7.0, 7.0, 1.5);
            c.rounded_rect(13.0, 4.0, 7.0, 7.0, 1.5);
            c.rounded_rect(4.0, 13.0, 7.0, 7.0, 1.5);
            c.rounded_rect(13.0, 13.0, 7.0, 7.0, 1.5);
        }
    }
}
