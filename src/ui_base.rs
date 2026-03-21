use windows_sys::Win32::{
    Foundation::RECT,
    Graphics::Gdi::{
        CreateFontW, CreateSolidBrush, DEFAULT_GUI_FONT, DeleteObject, DrawTextW, FillRect,
        GetStockObject, RoundRect, SelectObject, SetBkMode, SetTextColor,
    },
};

use crate::gdiplus;

pub const DT_LEFT: u32 = 0x0000;
pub const DT_CENTER: u32 = 0x0001;
pub const DT_VCENTER: u32 = 0x0004;
pub const DT_SINGLELINE: u32 = 0x0020;
pub const DT_WORDBREAK: u32 = 0x0010;
pub const DT_END_ELLIPSIS: u32 = 0x00008000;
pub const DT_CALCRECT: u32 = 0x00000400;
pub const TRANSPARENT: i32 = 1;
pub const FW_SEMIBOLD: i32 = 600;

#[derive(Clone, Copy)]
pub struct Theme {
    pub bg: u32,
    pub sidebar: u32,
    pub surface: u32,
    pub surface_alt: u32,
    pub border: u32,
    pub text: u32,
    pub text_muted: u32,
    pub accent: u32,
    pub accent_soft: u32,
    pub selection: u32,
}

impl Default for Theme {
    fn default() -> Self {
        Self {
            bg: rgb(242, 243, 245),
            sidebar: rgb(247, 248, 250),
            surface: rgb(255, 255, 255),
            surface_alt: rgb(249, 250, 252),
            border: rgb(224, 228, 233),
            text: rgb(28, 28, 30),
            text_muted: rgb(99, 103, 110),
            accent: rgb(55, 138, 221),
            accent_soft: rgb(230, 241, 251),
            selection: rgb(238, 246, 255),
        }
    }
}

pub fn rgb(r: u8, g: u8, b: u8) -> u32 {
    (r as u32) | ((g as u32) << 8) | ((b as u32) << 16)
}

pub fn to_wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}

pub fn rect(left: i32, top: i32, right: i32, bottom: i32) -> RECT {
    RECT {
        left,
        top,
        right,
        bottom,
    }
}

pub fn contains(rc: &RECT, x: i32, y: i32) -> bool {
    x >= rc.left && x < rc.right && y >= rc.top && y < rc.bottom
}

pub fn format_bytes(size: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KB", "MB", "GB", "TB"];
    let mut value = size as f64;
    let mut idx = 0usize;
    while value >= 1024.0 && idx < UNITS.len() - 1 {
        value /= 1024.0;
        idx += 1;
    }
    if idx == 0 {
        format!("{size} {}", UNITS[idx])
    } else {
        format!("{value:.1} {}", UNITS[idx])
    }
}

pub unsafe fn fill_rect_color(hdc: *mut core::ffi::c_void, rc: &RECT, color: u32) {
    let brush = CreateSolidBrush(color);
    FillRect(hdc, rc, brush);
    DeleteObject(brush as _);
}

pub unsafe fn draw_round_rect(
    hdc: *mut core::ffi::c_void,
    rc: &RECT,
    fill: u32,
    border: u32,
    radius: i32,
) {
    if gdiplus::draw_round_rect(
        hdc,
        rc.left,
        rc.top,
        rc.right,
        rc.bottom,
        fill,
        border,
        radius.max(1),
    ) {
        return;
    }
    let brush = CreateSolidBrush(fill);
    let old = SelectObject(hdc, brush as _);
    RoundRect(
        hdc,
        rc.left,
        rc.top,
        rc.right,
        rc.bottom,
        radius * 2,
        radius * 2,
    );
    SelectObject(hdc, old);
    DeleteObject(brush as _);
}

pub unsafe fn draw_text(
    hdc: *mut core::ffi::c_void,
    text: &str,
    rc: &RECT,
    color: u32,
    size: i32,
    bold: bool,
    center: bool,
) {
    draw_text_ex(
        hdc,
        text,
        rc,
        color,
        size,
        bold,
        (if center { DT_CENTER } else { DT_LEFT }) | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
    );
}

pub unsafe fn draw_text_named(
    hdc: *mut core::ffi::c_void,
    text: &str,
    rc: &RECT,
    color: u32,
    size: i32,
    bold: bool,
    center: bool,
    family: &str,
) {
    draw_text_ex_named(
        hdc,
        text,
        rc,
        color,
        size,
        bold,
        (if center { DT_CENTER } else { DT_LEFT }) | DT_VCENTER | DT_SINGLELINE | DT_END_ELLIPSIS,
        family,
    );
}

pub unsafe fn draw_text_multiline(
    hdc: *mut core::ffi::c_void,
    text: &str,
    rc: &RECT,
    color: u32,
    size: i32,
) {
    draw_text_ex(hdc, text, rc, color, size, false, DT_LEFT | DT_WORDBREAK);
}

pub unsafe fn measure_text_multiline(
    hdc: *mut core::ffi::c_void,
    text: &str,
    width: i32,
    size: i32,
    bold: bool,
) -> i32 {
    let family = font_family(size, bold);
    let font = create_font(size, bold, family);
    let font = if font.is_null() {
        GetStockObject(DEFAULT_GUI_FONT)
    } else {
        font
    };
    let old = SelectObject(hdc, font as _);
    let mut rc = rect(0, 0, width.max(1), 0);
    DrawTextW(
        hdc,
        to_wide(text).as_ptr(),
        -1,
        &mut rc,
        DT_LEFT | DT_WORDBREAK | DT_CALCRECT,
    );
    SelectObject(hdc, old);
    if !font.is_null() && font != GetStockObject(DEFAULT_GUI_FONT) {
        DeleteObject(font as _);
    }
    (rc.bottom - rc.top).max(size + 8)
}

pub unsafe fn draw_text_ex(
    hdc: *mut core::ffi::c_void,
    text: &str,
    rc: &RECT,
    color: u32,
    size: i32,
    bold: bool,
    flags: u32,
) {
    draw_text_ex_named(hdc, text, rc, color, size, bold, flags, font_family(size, bold));
}

pub unsafe fn draw_text_ex_named(
    hdc: *mut core::ffi::c_void,
    text: &str,
    rc: &RECT,
    color: u32,
    size: i32,
    bold: bool,
    flags: u32,
    family: &str,
) {
    SetBkMode(hdc, TRANSPARENT);
    SetTextColor(hdc, color);
    let font = create_font(size, bold, family);
    let font = if font.is_null() {
        GetStockObject(DEFAULT_GUI_FONT)
    } else {
        font
    };
    let old = SelectObject(hdc, font as _);
    let mut rc2 = *rc;
    DrawTextW(hdc, to_wide(text).as_ptr(), -1, &mut rc2, flags);
    SelectObject(hdc, old);
    if !font.is_null() && font != GetStockObject(DEFAULT_GUI_FONT) {
        DeleteObject(font as _);
    }
}

unsafe fn create_font(size: i32, bold: bool, family: &str) -> *mut core::ffi::c_void {
    CreateFontW(
        -size,
        0,
        0,
        0,
        if bold { FW_SEMIBOLD } else { 400 },
        0,
        0,
        0,
        1,
        0,
        0,
        5,
        0,
        to_wide(family).as_ptr(),
    )
}

fn font_family(size: i32, bold: bool) -> &'static str {
    let _ = bold;
    if size >= 24 {
        "Segoe UI Variable Display"
    } else {
        "Segoe UI Variable Text"
    }
}
