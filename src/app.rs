use std::ffi::c_void;

use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
    Graphics::Gdi::{BeginPaint, EndPaint, InvalidateRect, PAINTSTRUCT, UpdateWindow},
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::{
        CREATESTRUCTW, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, CreateWindowExW, DefWindowProcW,
        DispatchMessageW, GWLP_USERDATA, GetMessageW, GetWindowLongPtrW, ICON_BIG, ICON_SMALL,
        IDC_ARROW, LoadCursorW, LoadIconW, MSG, PostMessageW, PostQuitMessage, RegisterClassW,
        SW_SHOWDEFAULT, SendMessageW, SetWindowLongPtrW, ShowWindow, TranslateMessage, WM_APP,
        WM_CREATE, WM_DESTROY, WM_LBUTTONUP, WM_MOUSEWHEEL, WM_NCCREATE, WM_PAINT, WM_SETICON,
        WM_SIZE, WNDCLASSW, WS_OVERLAPPEDWINDOW, WS_VISIBLE,
    },
};

#[link(name = "user32")]
unsafe extern "system" {
    fn GetClientRect(hwnd: HWND, lpRect: *mut RECT) -> i32;
}

use crate::scanner::{clean_target, refresh_item, CleanTarget, Item, ItemKind, Snapshot, SummaryEntry};
use crate::shell::{copy_text, move_desktop_contents, open_parent, open_path, prepare_desktop_migration};
use crate::ui_base::{
    contains, draw_round_rect, draw_text, draw_text_multiline, fill_rect_color, format_bytes,
    measure_text_multiline, rect, rgb, to_wide, Theme,
};
use crate::win_buffered_paint::{begin_buffered_paint, end_buffered_paint};

const WINDOW_CLASS: &str = "CDRIVE_CLEANER_MAIN";
const WINDOW_TITLE: &str = "C盘清理";
const APP_ICON_ID: u16 = 1;
const WM_SCAN_DONE: u32 = WM_APP + 1;
const WM_SCAN_PROGRESS: u32 = WM_APP + 2;
const DEFAULT_WINDOW_WIDTH: i32 = 1280;
const DEFAULT_WINDOW_HEIGHT: i32 = 980;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    System,
    Apps,
    Large,
    Duplicate,
    Residue,
}

impl Page {
    fn all() -> [Page; 6] {
        [
            Page::Overview,
            Page::System,
            Page::Apps,
            Page::Large,
            Page::Duplicate,
            Page::Residue,
        ]
    }

    fn label(self) -> &'static str {
        match self {
            Page::Overview => "总览",
            Page::System => "系统清理",
            Page::Apps => "应用专项",
            Page::Large => "大文件",
            Page::Duplicate => "重复文件",
            Page::Residue => "残留清理",
        }
    }

    fn desc(self) -> &'static str {
        match self {
            Page::Overview => "汇总当前可清理空间、热点目录和风险项。",
            Page::System => "临时文件、更新缓存、缩略图缓存、转储文件和回收站。",
            Page::Apps => "WPS、Riot、微信、QQ、OneDrive、Docker、WSL 等专项处理。",
            Page::Large => "分析大文件、热点目录以及高占用类型分布。",
            Page::Duplicate => "按内容识别重复文件组，并支持保留最新文件。",
            Page::Residue => "检查卸载残留目录、无效启动项和注册表卸载残留。",
        }
    }

    fn index(self) -> usize {
        match self {
            Page::Overview => 0,
            Page::System => 1,
            Page::Apps => 2,
            Page::Large => 3,
            Page::Duplicate => 4,
            Page::Residue => 5,
        }
    }
}

#[derive(Clone, Copy)]
enum Action {
    Nav(Page),
    Scan,
    Select(usize),
    OpenSelected,
    OpenQuickAction,
    MoveDesktopFiles,
    CopyPath,
    CleanSelected,
    CleanResidueFiles,
    CleanSystemSafe,
    DialogConfirm,
    DialogCancel,
}

#[derive(Clone, Copy)]
enum QuickAction {
    Open(&'static str, &'static str),
    PrepareDesktopMove,
}

impl QuickAction {
    fn label(self) -> &'static str {
        match self {
            QuickAction::Open(label, _) => label,
            QuickAction::PrepareDesktopMove => "准备桌面迁移",
        }
    }
}

struct HitTarget {
    rect: RECT,
    action: Action,
}

enum DialogMode {
    Info,
    Confirm(DialogAction),
}

enum DialogAction {
    CleanSelected { page: Page, index: usize, item: Item },
    MoveDesktopFiles,
    CleanResidueFiles,
    CleanSystemSafe,
}

struct DialogState {
    title: String,
    body: String,
    mode: DialogMode,
}

enum ScanState {
    Idle,
    Scanning,
    Error(String),
}

struct AppState {
    theme: Theme,
    page: Page,
    scan_state: ScanState,
    scan_progress: u8,
    scan_message: String,
    snapshot: Snapshot,
    selected: [Option<usize>; 6],
    scroll: [i32; 6],
    hit_targets: Vec<HitTarget>,
    status: String,
    after_scan_note: Option<String>,
    dialog: Option<DialogState>,
}

impl AppState {
    fn new() -> Self {
        Self {
            theme: Theme::default(),
            page: Page::Overview,
            scan_state: ScanState::Idle,
            scan_progress: 0,
            scan_message: "等待扫描".to_string(),
            snapshot: Snapshot::default(),
            selected: [None, None, None, None, None, None],
            scroll: [0, 0, 0, 0, 0, 0],
            hit_targets: Vec::new(),
            status: "首次启动会自动扫描可清理内容。".to_string(),
            after_scan_note: None,
            dialog: None,
        }
    }

    fn items_for(&self, page: Page) -> &[Item] {
        match page {
            Page::Overview => &[],
            Page::System => &self.snapshot.system_items,
            Page::Apps => &self.snapshot.app_items,
            Page::Large => &self.snapshot.large_items,
            Page::Duplicate => &self.snapshot.duplicate_items,
            Page::Residue => &self.snapshot.residue_items,
        }
    }

    fn selected_item(&self) -> Option<&Item> {
        let idx = self.selected[self.page.index()]?;
        self.items_for(self.page).get(idx)
    }

    fn clamp_scroll(&mut self, content_h: i32, view_h: i32) {
        let page = self.page.index();
        let max_scroll = (content_h - view_h).max(0);
        self.scroll[page] = self.scroll[page].clamp(0, max_scroll);
    }

    fn active_status_text(&self) -> String {
        match &self.scan_state {
            ScanState::Idle => self.status.clone(),
            ScanState::Scanning => self.scan_message.clone(),
            ScanState::Error(err) => format!("扫描失败: {err}"),
        }
    }
}

fn items_for_mut(snapshot: &mut Snapshot, page: Page) -> &mut Vec<Item> {
    match page {
        Page::Overview => panic!("overview page has no editable items"),
        Page::System => &mut snapshot.system_items,
        Page::Apps => &mut snapshot.app_items,
        Page::Large => &mut snapshot.large_items,
        Page::Duplicate => &mut snapshot.duplicate_items,
        Page::Residue => &mut snapshot.residue_items,
    }
}

fn recompute_snapshot(snapshot: &mut Snapshot) {
    snapshot.system_total = snapshot.system_items.iter().map(|item| item.size_bytes).sum();
    snapshot.app_total = snapshot.app_items.iter().map(|item| item.size_bytes).sum();
    snapshot.large_total = snapshot.large_items.iter().map(|item| item.size_bytes).sum();
    snapshot.duplicate_total = snapshot.duplicate_items.iter().map(|item| item.size_bytes).sum();
    snapshot.residue_total = snapshot
        .residue_items
        .iter()
        .filter(|item| matches!(item.kind, ItemKind::ResidueDirectory | ItemKind::ResidueFile))
        .map(|item| item.size_bytes)
        .sum();
    snapshot.hotspot_count = snapshot
        .large_items
        .iter()
        .filter(|item| matches!(item.kind, ItemKind::Hotspot))
        .count();
    snapshot.app_item_count = snapshot.app_items.len();
    snapshot.registry_issue_count = snapshot
        .residue_items
        .iter()
        .filter(|item| matches!(item.kind, ItemKind::RegistryIssue))
        .count();
    snapshot.duplicate_group_count = snapshot.duplicate_items.len();
    snapshot.system_safe_count = snapshot.system_items.iter().filter(|item| item.can_clean).count();
    snapshot.large_file_count = snapshot
        .large_items
        .iter()
        .filter(|item| matches!(item.kind, ItemKind::LargeFile))
        .count();
    snapshot.large_file_count_1g = snapshot
        .large_items
        .iter()
        .filter(|item| matches!(item.kind, ItemKind::LargeFile) && item.size_bytes >= 1024 * 1024 * 1024)
        .count();
    snapshot.large_ext_summary = rebuild_large_ext_summary(&snapshot.large_items);
    snapshot.large_dir_summary = rebuild_large_dir_summary(&snapshot.large_items);
}

fn rebuild_large_ext_summary(items: &[Item]) -> Vec<SummaryEntry> {
    let mut buckets = std::collections::HashMap::<String, (u64, usize)>::new();
    for item in items.iter().filter(|item| matches!(item.kind, ItemKind::LargeFile)) {
        let ext = std::path::Path::new(&item.target)
            .extension()
            .and_then(|value| value.to_str())
            .map(|value| format!(".{}", value.to_ascii_lowercase()))
            .unwrap_or_else(|| "无扩展名".to_string());
        let entry = buckets.entry(ext).or_insert((0, 0));
        entry.0 = entry.0.saturating_add(item.size_bytes);
        entry.1 += 1;
    }
    let mut result = buckets
        .into_iter()
        .map(|(label, (size_bytes, count))| SummaryEntry {
            label,
            size_bytes,
            count,
        })
        .collect::<Vec<_>>();
    result.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    result.truncate(8);
    result
}

fn rebuild_large_dir_summary(items: &[Item]) -> Vec<SummaryEntry> {
    let mut buckets = std::collections::HashMap::<String, u64>::new();
    for item in items {
        let path = std::path::Path::new(&item.target);
        let root = path
            .components()
            .take(4)
            .map(|component| component.as_os_str().to_string_lossy().to_string())
            .collect::<Vec<_>>()
            .join("\\");
        let label = if root.is_empty() {
            item.title.clone()
        } else {
            root
        };
        let entry = buckets.entry(label).or_insert(0);
        *entry = (*entry).max(item.size_bytes);
    }
    let mut result = buckets
        .into_iter()
        .map(|(label, size_bytes)| SummaryEntry {
            label,
            size_bytes,
            count: 1,
        })
        .collect::<Vec<_>>();
    result.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    result.truncate(8);
    result
}

fn apply_single_item_refresh(state: &mut AppState, page: Page, index: usize, original: &Item) {
    let refreshed = refresh_item(original);
    let items = items_for_mut(&mut state.snapshot, page);
    if index >= items.len() {
        return;
    }
    match refreshed {
        Some(item) => items[index] = item,
        None => {
            items.remove(index);
        }
    }
    recompute_snapshot(&mut state.snapshot);
    let new_len = state.items_for(page).len();
    state.selected[page.index()] = if new_len == 0 {
        None
    } else {
        Some(index.min(new_len - 1))
    };
}

fn is_desktop_item(item: &Item) -> bool {
    matches!(item.title.as_str(), "桌面文件搬家" | "桌面目录")
}

fn show_info(state: &mut AppState, title: &str, body: impl Into<String>) {
    state.dialog = Some(DialogState {
        title: title.to_string(),
        body: body.into(),
        mode: DialogMode::Info,
    });
}

fn show_confirm(state: &mut AppState, title: &str, body: impl Into<String>, action: DialogAction) {
    state.dialog = Some(DialogState {
        title: title.to_string(),
        body: body.into(),
        mode: DialogMode::Confirm(action),
    });
}

struct ScanMessage {
    result: Result<Snapshot, String>,
}

struct ScanProgressMessage {
    progress: u8,
    message: String,
}

pub fn run() -> Result<(), String> {
    unsafe {
        let hinstance = GetModuleHandleW(std::ptr::null());
        let class_name = to_wide(WINDOW_CLASS);
        let icon = LoadIconW(hinstance, APP_ICON_ID as usize as *const u16);
        let wnd = WNDCLASSW {
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(window_proc),
            hInstance: hinstance,
            hIcon: icon,
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: std::ptr::null_mut(),
            lpszClassName: class_name.as_ptr(),
            ..std::mem::zeroed()
        };
        if RegisterClassW(&wnd) == 0 {
            return Err("RegisterClassW failed".to_string());
        }

        let state = Box::new(AppState::new());
        let hwnd = CreateWindowExW(
            0,
            class_name.as_ptr(),
            to_wide(WINDOW_TITLE).as_ptr(),
            WS_OVERLAPPEDWINDOW | WS_VISIBLE,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            DEFAULT_WINDOW_WIDTH,
            DEFAULT_WINDOW_HEIGHT,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            Box::into_raw(state) as *mut c_void,
        );
        if hwnd.is_null() {
            return Err("CreateWindowExW failed".to_string());
        }

        if !icon.is_null() {
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, icon as isize);
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, icon as isize);
        }

        ShowWindow(hwnd, SW_SHOWDEFAULT);
        UpdateWindow(hwnd);
        begin_scan(hwnd);

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }
    Ok(())
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_NCCREATE => {
            let create = &*(lparam as *const CREATESTRUCTW);
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, create.lpCreateParams as isize);
            return 1;
        }
        WM_CREATE => return 0,
        WM_DESTROY => {
            let ptr = get_state_ptr(hwnd);
            if !ptr.is_null() {
                let _ = Box::from_raw(ptr);
                SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            }
            PostQuitMessage(0);
            return 0;
        }
        WM_PAINT => {
            if let Some(state) = get_state_mut(hwnd) {
                paint(hwnd, state);
            }
            return 0;
        }
        WM_LBUTTONUP => {
            if let Some(state) = get_state_mut(hwnd) {
                let x = (lparam & 0xFFFF) as i16 as i32;
                let y = ((lparam >> 16) & 0xFFFF) as i16 as i32;
                on_click(hwnd, state, x, y);
            }
            return 0;
        }
        WM_MOUSEWHEEL => {
            if let Some(state) = get_state_mut(hwnd) {
                if state.page != Page::Overview {
                    let delta = ((wparam >> 16) & 0xFFFF) as i16 as i32;
                    state.scroll[state.page.index()] += if delta > 0 { -80 } else { 80 };
                    InvalidateRect(hwnd, std::ptr::null(), 1);
                }
            }
            return 0;
        }
        WM_SIZE => {
            InvalidateRect(hwnd, std::ptr::null(), 1);
            return 0;
        }
        WM_SCAN_PROGRESS => {
            let payload = Box::from_raw(lparam as *mut ScanProgressMessage);
            if let Some(state) = get_state_mut(hwnd) {
                state.scan_progress = payload.progress.min(100);
                state.scan_message = payload.message;
                state.scan_state = ScanState::Scanning;
                InvalidateRect(hwnd, std::ptr::null(), 1);
            }
            return 0;
        }
        WM_SCAN_DONE => {
            let payload = Box::from_raw(lparam as *mut ScanMessage);
            if let Some(state) = get_state_mut(hwnd) {
                match payload.result {
                    Ok(snapshot) => {
                        state.snapshot = snapshot;
                        state.scan_state = ScanState::Idle;
                        state.scan_progress = 100;
                        state.scan_message = "扫描完成".to_string();
                        let summary = format!(
                            "系统 {} / 应用 {} / 大文件 {} / 重复 {} / 残留 {}",
                            format_bytes(state.snapshot.system_total),
                            format_bytes(state.snapshot.app_total),
                            format_bytes(state.snapshot.large_total),
                            format_bytes(state.snapshot.duplicate_total),
                            format_bytes(state.snapshot.residue_total)
                        );
                        state.status = if let Some(note) = state.after_scan_note.take() {
                            format!("{note}，已重新统计: {summary}")
                        } else {
                            format!("扫描完成，当前可处理: {summary}")
                        };
                        for page in [
                            Page::System,
                            Page::Apps,
                            Page::Large,
                            Page::Duplicate,
                            Page::Residue,
                        ] {
                            state.selected[page.index()] = if state.items_for(page).is_empty() {
                                None
                            } else {
                                Some(0)
                            };
                            state.scroll[page.index()] = 0;
                        }
                    }
                    Err(err) => {
                        state.scan_state = ScanState::Error(err.clone());
                        state.scan_message = err.clone();
                        state.status = err;
                    }
                }
                InvalidateRect(hwnd, std::ptr::null(), 1);
            }
            return 0;
        }
        _ => {}
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

unsafe fn paint(hwnd: HWND, state: &mut AppState) {
    let mut ps: PAINTSTRUCT = std::mem::zeroed();
    let hdc = BeginPaint(hwnd, &mut ps);
    let mut client: RECT = std::mem::zeroed();
    GetClientRect(hwnd, &mut client);
    if let Some((buffer, paint_dc)) = begin_buffered_paint(hdc, &client) {
        fill_rect_color(paint_dc, &client, state.theme.bg);
        draw_ui(hwnd, state, paint_dc, client);
        end_buffered_paint(buffer, true);
    } else {
        fill_rect_color(hdc, &client, state.theme.bg);
        draw_ui(hwnd, state, hdc, client);
    }
    EndPaint(hwnd, &ps);
}
unsafe fn draw_ui(hwnd: HWND, state: &mut AppState, hdc: *mut c_void, client: RECT) {
    state.hit_targets.clear();
    let sidebar = rect(client.left, client.top, client.left + 236, client.bottom);
    let header = rect(sidebar.right + 10, client.top + 12, client.right - 12, client.top + 150);
    let content = rect(sidebar.right + 12, header.bottom + 12, client.right - 12, client.bottom - 12);

    fill_rect_color(hdc, &sidebar, state.theme.sidebar);
    fill_rect_color(hdc, &rect(sidebar.right, client.top + 16, sidebar.right + 1, client.bottom - 16), state.theme.border);
    draw_round_rect(hdc, &header, state.theme.surface, state.theme.border, 16);
    draw_round_rect(hdc, &content, state.theme.surface, state.theme.border, 16);

    draw_text(
        hdc,
        "C盘清理",
        &rect(sidebar.left + 22, sidebar.top + 22, sidebar.right - 22, sidebar.top + 50),
        state.theme.text,
        24,
        true,
        false,
    );
    draw_text_multiline(
        hdc,
        "系统垃圾、大文件、卸载残留",
        &rect(sidebar.left + 22, sidebar.top + 56, sidebar.right - 28, sidebar.top + 94),
        state.theme.text_muted,
        13,
    );

    let mut nav_top = sidebar.top + 146;
    for page in Page::all() {
        let rc = rect(sidebar.left + 12, nav_top, sidebar.right - 12, nav_top + 40);
        let active = page == state.page;
        if active {
            draw_round_rect(hdc, &rc, state.theme.selection, state.theme.selection, 10);
            let bar = rect(rc.left + 8, rc.top + 8, rc.left + 12, rc.bottom - 8);
            draw_round_rect(hdc, &bar, state.theme.accent, state.theme.accent, 2);
        }
        draw_text(
            hdc,
            page.label(),
            &rect(rc.left + 24, rc.top, rc.right - 8, rc.bottom),
            if active { state.theme.accent } else { state.theme.text },
            15,
            active,
            false,
        );
        state.hit_targets.push(HitTarget { rect: rc, action: Action::Nav(page) });
        nav_top += 44;
    }

    let sidebar_stat = rect(sidebar.left + 20, sidebar.bottom - 142, sidebar.right - 20, sidebar.bottom - 20);
    draw_text(
        hdc,
        "快速统计",
        &rect(sidebar_stat.left, sidebar_stat.top, sidebar_stat.right, sidebar_stat.top + 24),
        state.theme.text,
        15,
        true,
        false,
    );
    let sidebar_text = format!(
        "系统安全项: {}\n应用专项: {}\n热点目录: {}\n重复文件组: {}\n注册表问题: {}",
        state.snapshot.system_safe_count,
        state.snapshot.app_item_count,
        state.snapshot.hotspot_count,
        state.snapshot.duplicate_group_count,
        state.snapshot.registry_issue_count
    );
    draw_text_multiline(
        hdc,
        &sidebar_text,
        &rect(sidebar_stat.left, sidebar_stat.top + 30, sidebar_stat.right, sidebar_stat.bottom),
        state.theme.text_muted,
        13,
    );

    draw_text(
        hdc,
        state.page.label(),
        &rect(header.left + 24, header.top + 18, header.right - 250, header.top + 48),
        state.theme.text,
        24,
        true,
        false,
    );
    draw_text(
        hdc,
        state.page.desc(),
        &rect(header.left + 24, header.top + 48, header.right - 250, header.top + 68),
        state.theme.text_muted,
        13,
        false,
        false,
    );

    let scan_rc = rect(header.right - 180, header.top + 22, header.right - 24, header.top + 62);
    draw_round_rect(hdc, &scan_rc, state.theme.accent, state.theme.accent, 12);
    draw_text(
        hdc,
        if matches!(state.scan_state, ScanState::Scanning) { "扫描中" } else { "重新扫描" },
        &scan_rc,
        rgb(255, 255, 255),
        14,
        true,
        true,
    );
    if !matches!(state.scan_state, ScanState::Scanning) {
        state.hit_targets.push(HitTarget { rect: scan_rc, action: Action::Scan });
    }

    let progress_label = if matches!(state.scan_state, ScanState::Scanning) {
        format!("扫描中 {}%", state.scan_progress)
    } else {
        format!("最近扫描 {}%", state.scan_progress)
    };
    draw_text(
        hdc,
        &progress_label,
        &rect(header.left + 24, header.top + 76, header.right - 250, header.top + 94),
        state.theme.text_muted,
        12,
        false,
        false,
    );
    let progress_bg = rect(header.left + 24, header.top + 100, header.right - 250, header.top + 114);
    draw_round_rect(hdc, &progress_bg, state.theme.surface_alt, state.theme.border, 7);
    let progress_w = ((progress_bg.right - progress_bg.left - 2).max(0) * state.scan_progress as i32) / 100;
    if progress_w > 0 {
        let progress_fill = rect(progress_bg.left + 1, progress_bg.top + 1, progress_bg.left + 1 + progress_w.max(10), progress_bg.bottom - 1);
        draw_round_rect(hdc, &progress_fill, state.theme.accent, state.theme.accent, 6);
    }
    draw_text(
        hdc,
        &format!("当前阶段: {}", state.scan_message),
        &rect(header.left + 24, header.top + 120, header.right - 250, header.top + 138),
        state.theme.text_muted,
        12,
        false,
        false,
    );

    match state.page {
        Page::Overview => draw_overview(state, hdc, content),
        Page::System | Page::Apps | Page::Large | Page::Duplicate | Page::Residue => {
            draw_list_page(state, hdc, content)
        }
    }
    if state.dialog.is_some() {
        draw_dialog(state, hdc, client);
    }
    let _ = hwnd;
}

unsafe fn draw_overview(state: &mut AppState, hdc: *mut c_void, content: RECT) {
    let card_w = ((content.right - content.left) - 104) / 5;
    let top = content.top + 24;
    let cards = vec![
        (
            "系统可清理".to_string(),
            format_bytes(state.snapshot.system_total),
            format!("{} 项支持一键清理", state.snapshot.system_safe_count),
        ),
        (
            "应用专项".to_string(),
            format_bytes(state.snapshot.app_total),
            format!("{} 项应用目录", state.snapshot.app_item_count),
        ),
        (
            "大文件总量".to_string(),
            format_bytes(state.snapshot.large_total),
            format!("{} 个热点目录", state.snapshot.hotspot_count),
        ),
        (
            "重复可释放".to_string(),
            format_bytes(state.snapshot.duplicate_total),
            format!("{} 组重复文件", state.snapshot.duplicate_group_count),
        ),
        (
            "残留候选".to_string(),
            state.snapshot.residue_items.len().to_string(),
            format!("注册表问题 {} 项", state.snapshot.registry_issue_count),
        ),
    ];

    for (idx, card) in cards.iter().enumerate() {
        let left = content.left + 24 + idx as i32 * (card_w + 16);
        let rc = rect(left, top, left + card_w, top + 136);
        draw_round_rect(hdc, &rc, state.theme.surface_alt, state.theme.border, 14);
        draw_text(
            hdc,
            &card.0,
            &rect(rc.left + 18, rc.top + 18, rc.right - 18, rc.top + 42),
            state.theme.text_muted,
            13,
            false,
            false,
        );
        draw_text(
            hdc,
            &card.1,
            &rect(rc.left + 18, rc.top + 48, rc.right - 18, rc.top + 84),
            state.theme.text,
            24,
            true,
            false,
        );
        draw_text_multiline(
            hdc,
            &card.2,
            &rect(rc.left + 18, rc.top + 94, rc.right - 18, rc.bottom - 18),
            state.theme.text_muted,
            12,
        );
    }

    let status_rc = rect(content.left + 24, top + 160, content.right - 24, content.bottom - 24);
    draw_round_rect(hdc, &status_rc, state.theme.surface_alt, state.theme.border, 14);
    draw_text(
        hdc,
        "扫描状态",
        &rect(status_rc.left + 18, status_rc.top + 18, status_rc.right - 18, status_rc.top + 44),
        state.theme.text,
        18,
        true,
        false,
    );

    let status_text = format!(
        "当前状态: {}\n系统安全项: {} 项\n应用专项: {} 项，总量 {}\n热点目录: {} 个\n重复文件组: {} 组，预计可释放 {}\n注册表问题: {} 项\n大文件类型排行: {}\n重点目录排行: {}",
        state.active_status_text(),
        state.snapshot.system_safe_count,
        state.snapshot.app_item_count,
        format_bytes(state.snapshot.app_total),
        state.snapshot.hotspot_count,
        state.snapshot.duplicate_group_count,
        format_bytes(state.snapshot.duplicate_total),
        state.snapshot.registry_issue_count,
        format_summary_entries(&state.snapshot.large_ext_summary, 4, true),
        format_summary_entries(&state.snapshot.large_dir_summary, 4, false),
    );
    draw_text_multiline(
        hdc,
        &status_text,
        &rect(status_rc.left + 18, status_rc.top + 58, status_rc.right - 18, status_rc.bottom - 18),
        state.theme.text_muted,
        13,
    );
}

unsafe fn draw_list_page(state: &mut AppState, hdc: *mut c_void, content: RECT) {
    let list_rc = rect(
        content.left + 24,
        content.top + 24,
        content.left + ((content.right - content.left) * 60 / 100),
        content.bottom - 24,
    );
    let detail_rc = rect(list_rc.right + 16, content.top + 24, content.right - 24, content.bottom - 24);
    draw_round_rect(hdc, &list_rc, state.theme.surface_alt, state.theme.border, 14);
    draw_round_rect(hdc, &detail_rc, state.theme.surface_alt, state.theme.border, 14);

    let page = state.page;
    let items = state.items_for(page).to_vec();
    let item_h = 88;
    let head_h = 72;
    let view_h = list_rc.bottom - list_rc.top - head_h - 16;
    let content_h = items.len() as i32 * (item_h + 10);
    state.clamp_scroll(content_h, view_h);
    let scroll_y = state.scroll[page.index()];

    draw_text(
        hdc,
        page.label(),
        &rect(list_rc.left + 18, list_rc.top + 14, list_rc.right - 18, list_rc.top + 40),
        state.theme.text,
        18,
        true,
        false,
    );
    draw_text(
        hdc,
        &page_summary_text(state),
        &rect(list_rc.left + 18, list_rc.top + 42, list_rc.right - 18, list_rc.top + 62),
        state.theme.text_muted,
        12,
        false,
        false,
    );

    let list_top = list_rc.top + head_h;
    for (idx, item) in items.iter().enumerate() {
        let y = list_top + idx as i32 * (item_h + 10) - scroll_y;
        let row = rect(list_rc.left + 16, y, list_rc.right - 16, y + item_h);
        if row.bottom < list_top || row.top > list_rc.bottom - 16 {
            continue;
        }
        let selected = state.selected[page.index()] == Some(idx);
        draw_round_rect(
            hdc,
            &row,
            if selected { state.theme.selection } else { state.theme.surface },
            if selected { state.theme.accent } else { state.theme.border },
            12,
        );
        draw_text(
            hdc,
            &item.title,
            &rect(row.left + 16, row.top + 12, row.right - 140, row.top + 34),
            state.theme.text,
            15,
            true,
            false,
        );
        draw_text(
            hdc,
            &item.subtitle,
            &rect(row.left + 16, row.top + 36, row.right - 140, row.top + 56),
            state.theme.text_muted,
            12,
            false,
            false,
        );
        draw_text(
            hdc,
            &format!("{}  |  {}  |  {}", item.size_text(), item_kind_label(&item.kind), item.risk.label()),
            &rect(row.left + 16, row.top + 58, row.right - 140, row.bottom - 10),
            state.theme.text_muted,
            12,
            false,
            false,
        );
        let pill = rect(row.right - 120, row.top + 20, row.right - 16, row.top + 52);
        draw_round_rect(hdc, &pill, state.theme.accent_soft, state.theme.accent_soft, 10);
        draw_text(hdc, &item.size_text(), &pill, state.theme.accent, 12, true, true);
        state.hit_targets.push(HitTarget { rect: row, action: Action::Select(idx) });
    }

    if items.is_empty() {
        draw_text_multiline(
            hdc,
            "当前没有扫描结果。点击右上角“重新扫描”开始分析。",
            &rect(list_rc.left + 18, list_rc.top + 86, list_rc.right - 18, list_rc.bottom - 18),
            state.theme.text_muted,
            13,
        );
    }

    draw_detail(state, hdc, detail_rc);
}

unsafe fn draw_detail(state: &mut AppState, hdc: *mut c_void, rc: RECT) {
    draw_text(
        hdc,
        "详情",
        &rect(rc.left + 18, rc.top + 14, rc.right - 18, rc.top + 40),
        state.theme.text,
        18,
        true,
        false,
    );

    let mut section_top = rc.top + 52;
    if state.page == Page::System {
        let clean_all = rect(rc.left + 18, rc.top + 52, rc.right - 18, rc.top + 94);
        draw_round_rect(hdc, &clean_all, state.theme.accent, state.theme.accent, 12);
        draw_text(
            hdc,
            &format!("一键清理安全项 ({})", state.snapshot.system_safe_count),
            &clean_all,
            rgb(255, 255, 255),
            14,
            true,
            true,
        );
        if !matches!(state.scan_state, ScanState::Scanning) {
            state.hit_targets.push(HitTarget { rect: clean_all, action: Action::CleanSystemSafe });
        }
        section_top = rc.top + 110;
    }

    if state.page == Page::Large {
        let summary_rc = rect(rc.left + 18, rc.top + 52, rc.right - 18, rc.top + 166);
        draw_round_rect(hdc, &summary_rc, state.theme.surface, state.theme.border, 12);
        let summary = format!(
            "大文件: {} 个，其中 >= 1GB {} 个，热点目录 {} 个\n类型排行: {}\n目录排行: {}",
            state.snapshot.large_file_count,
            state.snapshot.large_file_count_1g,
            state.snapshot.hotspot_count,
            format_summary_entries(&state.snapshot.large_ext_summary, 3, true),
            format_summary_entries(&state.snapshot.large_dir_summary, 3, false),
        );
        draw_text_multiline(
            hdc,
            &summary,
            &rect(summary_rc.left + 16, summary_rc.top + 16, summary_rc.right - 16, summary_rc.bottom - 16),
            state.theme.text_muted,
            13,
        );
        section_top = summary_rc.bottom + 16;
    }

    if state.page == Page::Apps {
        let summary_rc = rect(rc.left + 18, rc.top + 52, rc.right - 18, rc.top + 170);
        draw_round_rect(hdc, &summary_rc, state.theme.surface, state.theme.border, 12);
        let summary = format!(
            "应用专项: {} 项，总量 {}\n覆盖范围: WPS / Riot / 微信 / QQ / OneDrive / Docker / WSL\n默认策略: 优先给出设置路径和手动处理步骤，避免误删业务数据。",
            state.snapshot.app_item_count,
            format_bytes(state.snapshot.app_total),
        );
        draw_text_multiline(
            hdc,
            &summary,
            &rect(
                summary_rc.left + 16,
                summary_rc.top + 16,
                summary_rc.right - 16,
                summary_rc.bottom - 16,
            ),
            state.theme.text_muted,
            13,
        );
        section_top = summary_rc.bottom + 16;
    }

    if state.page == Page::Duplicate {
        let summary_rc = rect(rc.left + 18, rc.top + 52, rc.right - 18, rc.top + 158);
        draw_round_rect(hdc, &summary_rc, state.theme.surface, state.theme.border, 12);
        let summary = format!(
            "重复文件组: {} 组\n预计可释放: {}\n默认策略: 保留最近修改的 1 个，其余移入回收站。",
            state.snapshot.duplicate_group_count,
            format_bytes(state.snapshot.duplicate_total),
        );
        draw_text_multiline(
            hdc,
            &summary,
            &rect(
                summary_rc.left + 16,
                summary_rc.top + 16,
                summary_rc.right - 16,
                summary_rc.bottom - 16,
            ),
            state.theme.text_muted,
            13,
        );
        section_top = summary_rc.bottom + 16;
    }

    if state.page == Page::Residue {
        let summary_rc = rect(rc.left + 18, rc.top + 52, rc.right - 18, rc.top + 188);
        draw_round_rect(hdc, &summary_rc, state.theme.surface, state.theme.border, 12);
        let residue_dir_count = state
            .snapshot
            .residue_items
            .iter()
            .filter(|item| matches!(item.kind, ItemKind::ResidueDirectory))
            .count();
        let installer_file_count = state
            .snapshot
            .residue_items
            .iter()
            .filter(|item| matches!(item.kind, ItemKind::ResidueFile))
            .count();
        let summary = format!(
            "候选目录: {} 项\n升级残留文件: {} 项\n注册表问题: {} 项\n目录默认只做人工确认；升级残留文件支持一键移入回收站。",
            residue_dir_count,
            installer_file_count,
            state.snapshot.registry_issue_count,
        );
        draw_text_multiline(
            hdc,
            &summary,
            &rect(summary_rc.left + 16, summary_rc.top + 16, summary_rc.right - 16, summary_rc.bottom - 16),
            state.theme.text_muted,
            13,
        );
        if installer_file_count > 0 && !matches!(state.scan_state, ScanState::Scanning) {
            let clean_installers = rect(summary_rc.left + 16, summary_rc.bottom - 54, summary_rc.right - 16, summary_rc.bottom - 12);
            draw_round_rect(hdc, &clean_installers, state.theme.accent, state.theme.accent, 12);
            draw_text(
                hdc,
                &format!("一键清理升级残留 ({installer_file_count})"),
                &clean_installers,
                rgb(255, 255, 255),
                14,
                true,
                true,
            );
            state.hit_targets.push(HitTarget { rect: clean_installers, action: Action::CleanResidueFiles });
        }
        section_top = summary_rc.bottom + 16;
    }

    if let Some(item) = state.selected_item().cloned() {
        let quick_action = quick_action_for(&item);
        draw_text(
            hdc,
            &item.title,
            &rect(rc.left + 18, section_top, rc.right - 18, section_top + 30),
            state.theme.text,
            18,
            true,
            false,
        );
        let mut detail = format!(
            "路径: {}\n大小: {}\n类型: {}\n风险: {}\n自动处理: {}\n建议: {}",
            item.target,
            item.size_text(),
            item_kind_label(&item.kind),
            item.risk.label(),
            if item.can_clean { "支持" } else { "仅提示" },
            item.action_hint,
        );
        if !item.analysis_lines.is_empty() {
            detail.push_str("\n分析:");
            for line in &item.analysis_lines {
                detail.push_str("\n- ");
                detail.push_str(line);
            }
        }
        let mut detail = detail;
        if item.analysis_lines.len() > 6 {
            let base = format!(
                "路径: {}\n大小: {}\n类型: {}\n风险: {}\n自动处理: {}\n建议: {}",
                item.target,
                item.size_text(),
                item_kind_label(&item.kind),
                item.risk.label(),
                if item.can_clean { "支持" } else { "仅提示" },
                item.action_hint,
            );
            let mut compact = base;
            compact.push_str("\n分析:");
            for line in item.analysis_lines.iter().take(6) {
                compact.push_str("\n- ");
                compact.push_str(line);
            }
            compact.push_str(&format!("\n- 其余 {} 条已省略", item.analysis_lines.len() - 6));
            detail = compact;
        }
        let detail_height = measure_text_multiline(hdc, &detail, rc.right - rc.left - 36, 13, false)
            .clamp(118, 236);
        draw_text_multiline(
            hdc,
            &detail,
            &rect(
                rc.left + 18,
                section_top + 36,
                rc.right - 18,
                section_top + 36 + detail_height,
            ),
            state.theme.text_muted,
            13,
        );

        let mut actions = Vec::new();
        if item.can_open {
            actions.push(("打开位置".to_string(), Action::OpenSelected, false));
        }
        if let Some(action) = quick_action {
            actions.push((action.label().to_string(), Action::OpenQuickAction, false));
        }
        if is_desktop_item(&item) {
            actions.push(("一键搬移桌面文件".to_string(), Action::MoveDesktopFiles, true));
        }
        if !item.target.trim().is_empty() {
            actions.push(("复制路径".to_string(), Action::CopyPath, false));
        }
        if item.can_clean && !matches!(item.clean_target, CleanTarget::None) {
            actions.push(("清理选中项".to_string(), Action::CleanSelected, true));
        }

        let mut button_top = section_top + 48 + detail_height;
        if !actions.is_empty() {
            let button_gap = 10;
            let button_w = ((rc.right - rc.left - 36) - button_gap) / 2;
            for (idx, (label, action, primary)) in actions.iter().enumerate() {
                let row_idx = (idx / 2) as i32;
                let col_idx = (idx % 2) as i32;
                let left = rc.left + 18 + col_idx * (button_w + button_gap);
                let top = button_top + row_idx * 52;
                let button_rc = rect(left, top, left + button_w, top + 42);
                draw_round_rect(
                    hdc,
                    &button_rc,
                    if *primary { state.theme.accent } else { state.theme.surface },
                    if *primary { state.theme.accent } else { state.theme.border },
                    12,
                );
                draw_text(
                    hdc,
                    label,
                    &button_rc,
                    if *primary { rgb(255, 255, 255) } else { state.theme.text },
                    14,
                    true,
                    true,
                );
                state.hit_targets.push(HitTarget { rect: button_rc, action: *action });
            }
            let rows = actions.len().div_ceil(2) as i32;
            button_top += rows * 52 + 4;
        }

        let guide_text = manual_steps_text(&item.manual_steps);
        let section_label = if guide_text.is_empty() { "处理建议" } else { "处理步骤" };
        draw_text(
            hdc,
            section_label,
            &rect(rc.left + 18, button_top, rc.right - 18, button_top + 28),
            state.theme.text,
            15,
            true,
            false,
        );
        if guide_text.is_empty() {
            draw_text_multiline(
                hdc,
                &item.manual_steps,
                &rect(rc.left + 18, button_top + 34, rc.right - 18, rc.bottom - 18),
                state.theme.text_muted,
                13,
            );
        } else {
            let guide_rc = rect(rc.left + 18, button_top + 36, rc.right - 18, rc.bottom - 18);
            draw_round_rect(hdc, &guide_rc, state.theme.surface, state.theme.border, 12);
            draw_text_multiline(
                hdc,
                &guide_text,
                &rect(guide_rc.left + 14, guide_rc.top + 12, guide_rc.right - 14, guide_rc.bottom - 12),
                state.theme.text_muted,
                13,
            );
        }
    } else {
        draw_text_multiline(
            hdc,
            "左侧选择一个扫描项，这里会显示路径、风险、分析摘要和操作建议。",
            &rect(rc.left + 18, section_top, rc.right - 18, rc.bottom - 18),
            state.theme.text_muted,
            13,
        );
    }
}

unsafe fn on_click(hwnd: HWND, state: &mut AppState, x: i32, y: i32) {
    let action = state
        .hit_targets
        .iter()
        .rev()
        .find(|hit| contains(&hit.rect, x, y))
        .map(|hit| hit.action);
    let Some(action) = action else {
        return;
    };
    if state.dialog.is_some() && !matches!(action, Action::DialogConfirm | Action::DialogCancel) {
        return;
    }

    match action {
        Action::Nav(page) => state.page = page,
        Action::Scan => {
            state.after_scan_note = None;
            begin_scan(hwnd);
        }
        Action::Select(idx) => state.selected[state.page.index()] = Some(idx),
        Action::OpenSelected => {
            if let Some(item) = state.selected_item().cloned() {
                if item.can_open {
                    open_parent(&item.target);
                }
            }
        }
        Action::OpenQuickAction => {
            if let Some(item) = state.selected_item().cloned() {
                if let Some(action) = quick_action_for(&item) {
                    match action {
                        QuickAction::Open(label, target) => {
                            open_path(target);
                            state.status = format!("已打开: {label}");
                        }
                        QuickAction::PrepareDesktopMove => match prepare_desktop_migration() {
                            Ok(msg) => {
                                state.status = msg;
                                show_info(
                                    state,
                                    "桌面迁移已准备",
                                    "已创建非系统盘迁移目录并生成桌面快捷方式。\n下一步请在“桌面 > 属性 > 位置 > 移动”中选择刚创建的文件夹，再确认迁移。",
                                );
                            }
                            Err(err) => {
                                state.status = err.clone();
                                show_info(state, "操作失败", err);
                            }
                        },
                    }
                }
            }
        }
        Action::MoveDesktopFiles => {
            show_confirm(
                state,
                "确认搬移桌面文件",
                "将把桌面上的普通文件和文件夹搬移到非系统盘的“C盘清理_桌面迁移”目录，快捷方式会保留在桌面。\n是否继续？",
                DialogAction::MoveDesktopFiles,
            );
        }
        Action::CopyPath => {
            if let Some(item) = state.selected_item().cloned() {
                if !item.target.trim().is_empty() {
                    match copy_text(&item.target) {
                        Ok(()) => state.status = format!("已复制路径: {}", item.title),
                        Err(err) => {
                            state.status = err.clone();
                            show_info(state, "复制失败", err);
                        }
                    }
                }
            }
        }
        Action::CleanSelected => {
            if let Some(item) = state.selected_item().cloned() {
                let page = state.page;
                let selected_index = state.selected[page.index()];
                if item.can_clean {
                    if let Some(index) = selected_index {
                        show_confirm(
                            state,
                            "确认清理",
                            format!("确定要清理“{}”吗？", item.title),
                            DialogAction::CleanSelected { page, index, item },
                        );
                    }
                }
            }
        }
        Action::CleanResidueFiles => {
            let cleanable = state
                .snapshot
                .residue_items
                .iter()
                .filter(|item| matches!(item.kind, ItemKind::ResidueFile) && item.can_clean)
                .cloned()
                .collect::<Vec<_>>();
            if cleanable.is_empty() {
                state.status = "当前没有可一键清理的升级残留文件。".to_string();
            } else {
                show_confirm(
                    state,
                    "确认批量清理",
                    format!("确定要一键清理 {} 个升级残留文件吗？", cleanable.len()),
                    DialogAction::CleanResidueFiles,
                );
            }
        }
        Action::CleanSystemSafe => {
            let cleanable = state
                .snapshot
                .system_items
                .iter()
                .filter(|item| item.can_clean)
                .cloned()
                .collect::<Vec<_>>();
            if cleanable.is_empty() {
                state.status = "当前没有可一键清理的系统安全项。".to_string();
            } else {
                show_confirm(
                    state,
                    "确认批量清理",
                    "确定要一键清理系统安全项吗？",
                    DialogAction::CleanSystemSafe,
                );
            }
        }
        Action::DialogConfirm => execute_dialog_confirm(hwnd, state),
        Action::DialogCancel => state.dialog = None,
    }
    InvalidateRect(hwnd, std::ptr::null(), 1);
}

unsafe fn execute_dialog_confirm(hwnd: HWND, state: &mut AppState) {
    let Some(dialog) = state.dialog.take() else {
        return;
    };
    let DialogMode::Confirm(action) = dialog.mode else {
        return;
    };

    match action {
        DialogAction::CleanSelected { page, index, item } => match clean_target(&item.clean_target) {
            Ok(msg) => {
                apply_single_item_refresh(state, page, index, &item);
                state.after_scan_note = None;
                state.status = format!("{msg}，已重新检查当前项。");
            }
            Err(err) => {
                state.status = err.clone();
                show_info(state, "清理失败", err);
            }
        },
        DialogAction::MoveDesktopFiles => match move_desktop_contents() {
            Ok(msg) => {
                state.status = msg;
                show_info(
                    state,
                    "桌面文件已搬移",
                    "桌面上的普通文件和文件夹已经搬到非系统盘迁移目录。\n如果要彻底把桌面默认位置迁到新盘，请继续使用“准备桌面迁移”，然后在“桌面 > 属性 > 位置 > 移动”里完成位置修改。",
                );
                begin_scan(hwnd);
            }
            Err(err) => {
                state.status = err.clone();
                show_info(state, "搬移失败", err);
            }
        },
        DialogAction::CleanResidueFiles => {
            let cleanable = state
                .snapshot
                .residue_items
                .iter()
                .filter(|item| matches!(item.kind, ItemKind::ResidueFile) && item.can_clean)
                .cloned()
                .collect::<Vec<_>>();
            let mut success = 0usize;
            let mut logs = Vec::new();
            for item in cleanable {
                match clean_target(&item.clean_target) {
                    Ok(msg) => {
                        success += 1;
                        logs.push(msg);
                    }
                    Err(err) => logs.push(err),
                }
            }
            state.after_scan_note = Some(format!("已处理 {success} 个升级残留文件"));
            state.status = if logs.is_empty() {
                "已执行升级残留文件清理，正在重新扫描...".to_string()
            } else {
                format!("{}，正在重新扫描...", logs.join("；"))
            };
            begin_scan(hwnd);
        }
        DialogAction::CleanSystemSafe => {
            let cleanable = state
                .snapshot
                .system_items
                .iter()
                .filter(|item| item.can_clean)
                .cloned()
                .collect::<Vec<_>>();
            let mut success = 0usize;
            let mut logs = Vec::new();
            for item in cleanable {
                match clean_target(&item.clean_target) {
                    Ok(msg) => {
                        success += 1;
                        logs.push(msg);
                    }
                    Err(err) => logs.push(err),
                }
            }
            state.after_scan_note = Some(format!("已处理 {success} 项系统安全项"));
            state.status = if logs.is_empty() {
                "已执行系统安全项清理，正在重新扫描...".to_string()
            } else {
                format!("{}，正在重新扫描...", logs.join("；"))
            };
            begin_scan(hwnd);
        }
    }
}

unsafe fn draw_dialog(state: &mut AppState, hdc: *mut c_void, client: RECT) {
    let Some(dialog) = &state.dialog else {
        return;
    };
    let shade = rect(client.left + 8, client.top + 8, client.right - 8, client.bottom - 8);
    draw_round_rect(hdc, &shade, rgb(236, 240, 246), rgb(236, 240, 246), 20);

    let width = 420;
    let height = 220;
    let panel = rect(
        client.left + (client.right - client.left - width) / 2,
        client.top + (client.bottom - client.top - height) / 2,
        client.left + (client.right - client.left + width) / 2,
        client.top + (client.bottom - client.top + height) / 2,
    );
    draw_round_rect(hdc, &panel, state.theme.surface, state.theme.border, 18);

    draw_text(
        hdc,
        &dialog.title,
        &rect(panel.left + 24, panel.top + 20, panel.right - 24, panel.top + 46),
        state.theme.text,
        18,
        true,
        false,
    );
    draw_text_multiline(
        hdc,
        &dialog.body,
        &rect(panel.left + 24, panel.top + 58, panel.right - 24, panel.bottom - 80),
        state.theme.text_muted,
        13,
    );

    let ok_label = if matches!(dialog.mode, DialogMode::Info) { "知道了" } else { "确认" };
    let ok_rc = rect(panel.right - 132, panel.bottom - 56, panel.right - 24, panel.bottom - 18);
    draw_round_rect(hdc, &ok_rc, state.theme.accent, state.theme.accent, 12);
    draw_text(hdc, ok_label, &ok_rc, rgb(255, 255, 255), 14, true, true);
    state.hit_targets.push(HitTarget { rect: ok_rc, action: if matches!(dialog.mode, DialogMode::Info) { Action::DialogCancel } else { Action::DialogConfirm } });

    if matches!(dialog.mode, DialogMode::Confirm(_)) {
        let cancel_rc = rect(panel.right - 250, panel.bottom - 56, panel.right - 142, panel.bottom - 18);
        draw_round_rect(hdc, &cancel_rc, state.theme.surface_alt, state.theme.border, 12);
        draw_text(hdc, "取消", &cancel_rc, state.theme.text, 14, true, true);
        state.hit_targets.push(HitTarget { rect: cancel_rc, action: Action::DialogCancel });
    }
}

unsafe fn begin_scan(hwnd: HWND) {
    if let Some(state) = get_state_mut(hwnd) {
        if matches!(state.scan_state, ScanState::Scanning) {
            return;
        }
        state.scan_state = ScanState::Scanning;
        state.scan_progress = 2;
        state.scan_message = "准备扫描...".to_string();
        if state.after_scan_note.is_none() {
            state.status = "正在扫描系统项、大文件和残留候选...".to_string();
        }
        InvalidateRect(hwnd, std::ptr::null(), 1);
    }

    let hwnd_value = hwnd as isize;
    std::thread::spawn(move || {
        let hwnd = hwnd_value as HWND;
        let progress_hwnd = hwnd;
        let payload = Box::new(ScanMessage {
            result: crate::scanner::run_scan_with_progress(|progress, message| {
                let progress_payload = Box::new(ScanProgressMessage { progress, message });
                let _ = PostMessageW(progress_hwnd, WM_SCAN_PROGRESS, 0, Box::into_raw(progress_payload) as isize);
            }),
        });
        let _ = PostMessageW(hwnd, WM_SCAN_DONE, 0, Box::into_raw(payload) as isize);
    });
}

unsafe fn get_state_ptr(hwnd: HWND) -> *mut AppState {
    GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut AppState
}

unsafe fn get_state_mut(hwnd: HWND) -> Option<&'static mut AppState> {
    let ptr = get_state_ptr(hwnd);
    if ptr.is_null() { None } else { Some(&mut *ptr) }
}

fn page_summary_text(state: &AppState) -> String {
    match state.page {
        Page::Overview => String::new(),
        Page::System => format!(
            "{} 项结果，{} 项可一键清理",
            state.snapshot.system_items.len(),
            state.snapshot.system_safe_count
        ),
        Page::Apps => format!(
            "{} 项结果，总量 {}",
            state.snapshot.app_item_count,
            format_bytes(state.snapshot.app_total)
        ),
        Page::Large => format!(
            "{} 项结果，>= 1GB {} 个，热点 {} 个",
            state.snapshot.large_items.len(),
            state.snapshot.large_file_count_1g,
            state.snapshot.hotspot_count
        ),
        Page::Duplicate => format!(
            "{} 组结果，预计可释放 {}",
            state.snapshot.duplicate_group_count,
            format_bytes(state.snapshot.duplicate_total)
        ),
        Page::Residue => {
            let installer_count = state
                .snapshot
                .residue_items
                .iter()
                .filter(|item| matches!(item.kind, ItemKind::ResidueFile))
                .count();
            format!(
                "{} 项结果，升级残留 {} 项，注册表问题 {} 项",
                state.snapshot.residue_items.len(),
                installer_count,
                state.snapshot.registry_issue_count
            )
        }
    }
}

fn quick_action_for(item: &Item) -> Option<QuickAction> {
    if matches!(item.kind, ItemKind::RegistryIssue) {
        if item.title.starts_with("无效启动项") {
            return Some(QuickAction::Open("打开任务管理器", "taskmgr.exe"));
        }
        return Some(QuickAction::Open("打开注册表编辑器", "regedit.exe"));
    }

    match item.title.as_str() {
        "回收站" => Some(QuickAction::Open("打开回收站", "shell:RecycleBinFolder")),
        "虚拟内存 pagefile.sys" => Some(QuickAction::Open(
            "打开高级系统设置",
            "SystemPropertiesAdvanced.exe",
        )),
        "旧版系统目录 Windows.old" => Some(QuickAction::Open("打开磁盘清理", "cleanmgr.exe")),
        "存储感知" => Some(QuickAction::Open("打开存储设置", "ms-settings:storagesense")),
        "新内容默认保存位置" => Some(QuickAction::Open("打开保存位置", "ms-settings:savelocations")),
        "桌面文件搬家" | "桌面目录" => Some(QuickAction::PrepareDesktopMove),
        _ => None,
    }
}

fn manual_steps_text(text: &str) -> String {
    let normalized = text.replace("\r\n", "\n");
    let mut output = Vec::new();
    let mut in_guide = false;
    let mut step_index = 1usize;

    for raw in normalized.lines() {
        let line = raw.trim();
        if line.is_empty() {
            continue;
        }
        if line.contains("设置教程") || line.contains("处理步骤") {
            in_guide = true;
            continue;
        }
        if let Some(step) = strip_step_prefix(line) {
            in_guide = true;
            output.push(format!("{step_index}. {step}"));
            step_index += 1;
            continue;
        }
        if in_guide {
            output.push(line.to_string());
        }
    }

    if output.is_empty() {
        normalized.trim().to_string()
    } else {
        output.join("\n")
    }
}

fn strip_step_prefix(line: &str) -> Option<&str> {
    let first = line.chars().next()?;
    if !first.is_ascii_digit() {
        return None;
    }
    let stripped = line.trim_start_matches(|ch: char| {
        ch.is_ascii_digit() || ch == '.' || ch == '、' || ch == ')' || ch == ' '
    });
    if stripped.is_empty() { None } else { Some(stripped) }
}

fn format_summary_entries(entries: &[SummaryEntry], limit: usize, with_count: bool) -> String {
    if entries.is_empty() {
        return "暂无".to_string();
    }
    entries
        .iter()
        .take(limit)
        .map(|entry| {
            if with_count {
                format!("{} {} ({}个)", entry.label, format_bytes(entry.size_bytes), entry.count)
            } else {
                format!("{} {}", entry.label, format_bytes(entry.size_bytes))
            }
        })
        .collect::<Vec<_>>()
        .join(" / ")
}

fn item_kind_label(kind: &ItemKind) -> &'static str {
    match kind {
        ItemKind::SystemBucket => "系统项",
        ItemKind::LargeFile => "大文件",
        ItemKind::LargeDirectory => "大目录",
        ItemKind::DuplicateGroup => "重复文件",
        ItemKind::Hotspot => "热点目录",
        ItemKind::ResidueDirectory => "残留目录",
        ItemKind::ResidueFile => "残留文件",
        ItemKind::RegistryIssue => "注册表/启动项",
    }
}
