use std::ffi::c_void;

use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, RECT, WPARAM},
    Graphics::Gdi::{BeginPaint, EndPaint, InvalidateRect, PAINTSTRUCT, UpdateWindow},
    System::LibraryLoader::GetModuleHandleW,
    UI::WindowsAndMessaging::{
        CREATESTRUCTW, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, CreateWindowExW, DefWindowProcW,
        DispatchMessageW, GWLP_USERDATA, GetMessageW, GetWindowLongPtrW, ICON_BIG, ICON_SMALL,
        IDC_ARROW, KillTimer, LoadCursorW, LoadIconW, MSG, PostMessageW, PostQuitMessage,
        RegisterClassW, SW_SHOWDEFAULT, SendMessageW, SetTimer, SetWindowLongPtrW, ShowWindow,
        TranslateMessage, WM_APP, WM_CREATE, WM_DESTROY, WM_LBUTTONUP, WM_MOUSEWHEEL,
        WM_NCCREATE, WM_PAINT, WM_SETICON, WM_SIZE, WM_TIMER, WNDCLASSW, WS_OVERLAPPEDWINDOW,
        WS_VISIBLE,
    },
};

#[link(name = "user32")]
unsafe extern "system" {
    fn GetClientRect(hwnd: HWND, lpRect: *mut RECT) -> i32;
}

use crate::scanner::{
    clean_target, refresh_item, CleanTarget, Item, ItemKind, RiskLevel, Snapshot, SummaryEntry,
    WechatDuplicateResult,
};
use crate::shell::{
    choose_folder, copy_text, disable_hibernation, move_desktop_contents,
    migrate_wechat_storage, move_pagefile_to_preferred_drive, open_parent, open_path, prepare_desktop_migration,
    prepare_jianying_migration,
    write_embedded_asset,
};
use crate::ui_base::{
    contains, draw_round_rect, draw_text, draw_text_multiline, draw_text_named, fill_rect_color,
    format_bytes, measure_text_multiline, rect, rgb, to_wide, Theme,
};
use crate::win_buffered_paint::{begin_buffered_paint, end_buffered_paint};

const WINDOW_CLASS: &str = "CDRIVE_CLEANER_MAIN";
const WINDOW_TITLE: &str = "C盘清理";
const APP_ICON_ID: u16 = 1;
const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
const REPO_URL: &str = "https://github.com/qiu7824/cclean";
const ISSUES_URL: &str = "https://github.com/qiu7824/cclean/issues";
const DONATE_IMAGE_BYTES: &[u8] = include_bytes!("../docs/images/donate.png");
const DONATE_IMAGE_FILE_NAME: &str = "cdrive_cleaner_donate.png";
static DONATE_IMAGE_PATH: std::sync::OnceLock<String> = std::sync::OnceLock::new();
const WM_SCAN_DONE: u32 = WM_APP + 1;
const WM_SCAN_PROGRESS: u32 = WM_APP + 2;
const WM_DUPLICATE_SCAN_DONE: u32 = WM_APP + 3;
const WM_WECHAT_SCAN_DONE: u32 = WM_APP + 4;
const DEFAULT_WINDOW_WIDTH: i32 = 1280;
const DEFAULT_WINDOW_HEIGHT: i32 = 1040;
const SCAN_ANIM_TIMER_ID: usize = 1;
const SCAN_ANIM_INTERVAL_MS: u32 = 90;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Page {
    Overview,
    System,
    Apps,
    Large,
    Duplicate,
    Wechat,
    Residue,
    About,
}

impl Page {
    fn all() -> [Page; 8] {
        [
            Page::Overview,
            Page::System,
            Page::Apps,
            Page::Large,
            Page::Duplicate,
            Page::Wechat,
            Page::Residue,
            Page::About,
        ]
    }

    fn label(self) -> &'static str {
        match self {
            Page::Overview => "总览",
            Page::System => "系统清理",
            Page::Apps => "应用专项",
            Page::Large => "大文件",
            Page::Duplicate => "重复文件",
            Page::Wechat => "微信专清",
            Page::Residue => "残留清理",
            Page::About => "关于",
        }
    }

    fn desc(self) -> &'static str {
        match self {
            Page::Overview => "汇总当前可清理空间、热点目录和风险项。",
            Page::System => "临时文件、更新缓存、缩略图缓存、转储文件和回收站。",
            Page::Apps => "WPS、Riot、微信、QQ、OneDrive、Docker、WSL 等专项处理。",
            Page::Large => "分析大文件、热点目录以及高占用类型分布。",
            Page::Duplicate => "按内容识别重复文件组，并支持保留最新文件。",
            Page::Wechat => "单独扫描微信存储目录中的重复图片、视频和文件。",
            Page::Residue => "检查卸载残留目录、无效启动项和注册表卸载残留。",
            Page::About => "查看项目版本、开源地址、反馈入口和支持开发说明。",
        }
    }

    fn index(self) -> usize {
        match self {
            Page::Overview => 0,
            Page::System => 1,
            Page::Apps => 2,
            Page::Large => 3,
            Page::Duplicate => 4,
            Page::Wechat => 5,
            Page::Residue => 6,
            Page::About => 7,
        }
    }
}

#[derive(Clone, Copy)]
enum Action {
    Nav(Page),
    Scan,
    ChooseWechatFolder,
    CleanWechatDuplicates,
    MigrateWechatDirectory,
    OpenLink(&'static str),
    CopyLink(&'static str),
    OpenDonateImage,
    Select(usize),
    OpenSelected,
    RefreshSelected,
    RunQuickAction(QuickAction),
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
    PrepareJianyingMove,
    DisableHibernate,
    MovePagefile,
}

impl QuickAction {
    fn label(self) -> &'static str {
        match self {
            QuickAction::Open(label, _) => label,
            QuickAction::PrepareDesktopMove => "准备桌面迁移",
            QuickAction::PrepareJianyingMove => "准备剪映迁移",
            QuickAction::DisableHibernate => "一键关闭休眠",
            QuickAction::MovePagefile => "迁移虚拟内存",
        }
    }

    fn is_primary(self) -> bool {
        matches!(self, QuickAction::PrepareJianyingMove | QuickAction::DisableHibernate | QuickAction::MovePagefile)
    }
}

fn ensure_donate_image_path() -> Option<String> {
    if let Some(path) = DONATE_IMAGE_PATH.get() {
        return Some(path.clone());
    }
    let path = write_embedded_asset(DONATE_IMAGE_FILE_NAME, DONATE_IMAGE_BYTES).ok()?;
    let _ = DONATE_IMAGE_PATH.set(path.clone());
    Some(path)
}

fn page_icon_text(page: Page) -> &'static str {
    match page {
        Page::Overview => "🏠",
        Page::System => "🧹",
        Page::Apps => "📦",
        Page::Large => "📁",
        Page::Duplicate => "🔁",
        Page::Wechat => "💬",
        Page::Residue => "🗑️",
        Page::About => "ℹ️",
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
    CleanWechatDuplicates,
    MigrateWechatDirectory { source: String },
    DisableHibernate { page: Page, index: usize, item: Item },
    MovePagefile { page: Page, index: usize, item: Item },
}

struct DialogState {
    title: String,
    body: String,
    mode: DialogMode,
}

enum ScanState {
    Idle,
    Scanning,
    Cleaning,
    Error(String),
}

struct AppState {
    theme: Theme,
    page: Page,
    has_scanned_once: bool,
    scan_state: ScanState,
    scan_progress: u8,
    scan_message: String,
    scan_anim_phase: u8,
    snapshot: Snapshot,
    selected: [Option<usize>; 8],
    scroll: [i32; 8],
    hit_targets: Vec<HitTarget>,
    status: String,
    after_scan_note: Option<String>,
    dialog: Option<DialogState>,
    wechat_manual_roots: Vec<String>,
}

impl AppState {
    fn new() -> Self {
        Self {
            theme: Theme::default(),
            page: Page::Overview,
            has_scanned_once: false,
            scan_state: ScanState::Idle,
            scan_progress: 0,
            scan_message: "等待扫描".to_string(),
            scan_anim_phase: 0,
            snapshot: Snapshot::default(),
            selected: [None, None, None, None, None, None, None, None],
            scroll: [0, 0, 0, 0, 0, 0, 0, 0],
            hit_targets: Vec::new(),
            status: "点击右上角“开始扫描”进行分析。".to_string(),
            after_scan_note: None,
            dialog: None,
            wechat_manual_roots: Vec::new(),
        }
    }

    fn items_for(&self, page: Page) -> &[Item] {
        match page {
            Page::Overview => &[],
            Page::System => &self.snapshot.system_items,
            Page::Apps => &self.snapshot.app_items,
            Page::Large => &self.snapshot.large_items,
            Page::Duplicate => &self.snapshot.duplicate_items,
            Page::Wechat => &self.snapshot.wechat_items,
            Page::Residue => &self.snapshot.residue_items,
            Page::About => &[],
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
            ScanState::Scanning | ScanState::Cleaning => self.scan_message.clone(),
            ScanState::Error(err) => format!("处理失败: {err}"),
        }
    }

    fn active_wechat_roots(&self) -> Vec<String> {
        if !self.wechat_manual_roots.is_empty() {
            self.wechat_manual_roots.clone()
        } else {
            self.snapshot.wechat_storage_paths.clone()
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
        Page::Wechat => &mut snapshot.wechat_items,
        Page::Residue => &mut snapshot.residue_items,
        Page::About => panic!("about page has no editable items"),
    }
}

fn recompute_snapshot(snapshot: &mut Snapshot) {
    snapshot.system_total = snapshot.system_items.iter().map(|item| item.size_bytes).sum();
    snapshot.app_total = snapshot.app_items.iter().map(|item| item.size_bytes).sum();
    snapshot.large_total = snapshot.large_items.iter().map(|item| item.size_bytes).sum();
    snapshot.duplicate_total = snapshot.duplicate_items.iter().map(|item| item.size_bytes).sum();
    snapshot.wechat_total = snapshot.wechat_items.iter().map(|item| item.size_bytes).sum();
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
    snapshot.wechat_group_count = snapshot.wechat_items.len();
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
    let mut buckets = std::collections::HashMap::<String, SummaryEntry>::new();
    for item in items
        .iter()
        .filter(|item| matches!(item.kind, ItemKind::LargeDirectory | ItemKind::Hotspot))
    {
        let label = if item.title.trim().is_empty() {
            std::path::Path::new(&item.target)
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("目录")
                .to_string()
        } else {
            item.title.clone()
        };
        let entry = buckets.entry(label.clone()).or_insert(SummaryEntry {
            label,
            size_bytes: 0,
            count: 0,
        });
        entry.size_bytes = entry.size_bytes.max(item.size_bytes);
        entry.count += 1;
    }
    let mut result = buckets.into_values().collect::<Vec<_>>();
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

fn normalize_selection(state: &mut AppState, page: Page) {
    let len = state.items_for(page).len();
    state.selected[page.index()] = if len == 0 {
        None
    } else {
        Some(state.selected[page.index()].unwrap_or(0).min(len - 1))
    };
}

fn refresh_page_matching<F>(state: &mut AppState, page: Page, mut should_refresh: F)
where
    F: FnMut(&Item) -> bool,
{
    {
        let items = items_for_mut(&mut state.snapshot, page);
        let mut index = 0usize;
        while index < items.len() {
            if !should_refresh(&items[index]) {
                index += 1;
                continue;
            }
            let original = items[index].clone();
            match refresh_item(&original) {
                Some(item) => {
                    items[index] = item;
                    index += 1;
                }
                None => {
                    items.remove(index);
                }
            }
        }
    }
    normalize_selection(state, page);
}

fn refresh_matching_targets(state: &mut AppState, targets: &[String]) {
    if targets.is_empty() {
        return;
    }
    for page in [
        Page::System,
        Page::Apps,
        Page::Large,
        Page::Duplicate,
        Page::Wechat,
        Page::Residue,
    ] {
        refresh_page_matching(state, page, |item| targets.iter().any(|target| item.target.eq_ignore_ascii_case(target)));
    }
    recompute_snapshot(&mut state.snapshot);
}

fn is_desktop_item(item: &Item) -> bool {
    matches!(item.title.as_str(), "桌面文件搬家" | "桌面目录")
}

fn has_filesystem_target(item: &Item) -> bool {
    std::path::Path::new(&item.target).is_absolute()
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

unsafe fn start_scan_animation(hwnd: HWND, state: &mut AppState) {
    state.scan_anim_phase = 0;
    let _ = SetTimer(hwnd, SCAN_ANIM_TIMER_ID, SCAN_ANIM_INTERVAL_MS, None);
}

unsafe fn stop_scan_animation(hwnd: HWND, state: &mut AppState) {
    state.scan_anim_phase = 0;
    let _ = KillTimer(hwnd, SCAN_ANIM_TIMER_ID);
}

unsafe fn begin_cleaning_progress(hwnd: HWND, state: &mut AppState, progress: u8, message: impl Into<String>) {
    state.scan_state = ScanState::Cleaning;
    state.scan_progress = progress.min(100);
    state.scan_message = message.into();
    start_scan_animation(hwnd, state);
    InvalidateRect(hwnd, std::ptr::null(), 1);
    UpdateWindow(hwnd);
}

unsafe fn finish_cleaning_progress(hwnd: HWND, state: &mut AppState, message: impl Into<String>) {
    state.scan_state = ScanState::Idle;
    state.scan_progress = 100;
    state.scan_message = message.into();
    stop_scan_animation(hwnd, state);
}

struct ScanMessage {
    result: Result<Snapshot, String>,
}

struct DuplicateScanMessage {
    result: Result<Vec<Item>, String>,
}

struct WechatScanMessage {
    result: Result<WechatDuplicateResult, String>,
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
        WM_TIMER => {
            if wparam == SCAN_ANIM_TIMER_ID {
                if let Some(state) = get_state_mut(hwnd) {
                    if matches!(state.scan_state, ScanState::Scanning | ScanState::Cleaning) {
                        state.scan_anim_phase = state.scan_anim_phase.wrapping_add(1) % 8;
                        InvalidateRect(hwnd, std::ptr::null(), 1);
                    } else {
                        stop_scan_animation(hwnd, state);
                    }
                }
                return 0;
            }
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
                        state.has_scanned_once = true;
                        state.scan_state = ScanState::Idle;
                        state.scan_progress = 100;
                        state.scan_message = "扫描完成".to_string();
                        stop_scan_animation(hwnd, state);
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
                            Page::Wechat,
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
                        stop_scan_animation(hwnd, state);
                    }
                }
                InvalidateRect(hwnd, std::ptr::null(), 1);
            }
            return 0;
        }
        WM_DUPLICATE_SCAN_DONE => {
            let payload = Box::from_raw(lparam as *mut DuplicateScanMessage);
            if let Some(state) = get_state_mut(hwnd) {
                match payload.result {
                    Ok(items) => {
                        state.snapshot.duplicate_items = items;
                        recompute_snapshot(&mut state.snapshot);
                        state.scan_state = ScanState::Idle;
                        state.scan_progress = 100;
                        state.scan_message = "重复文件扫描完成".to_string();
                        stop_scan_animation(hwnd, state);
                        state.selected[Page::Duplicate.index()] = if state.snapshot.duplicate_items.is_empty() {
                            None
                        } else {
                            Some(0)
                        };
                        state.scroll[Page::Duplicate.index()] = 0;
                        state.status = format!(
                            "重复文件扫描完成，识别到 {} 组，预计可释放 {}。",
                            state.snapshot.duplicate_group_count,
                            format_bytes(state.snapshot.duplicate_total)
                        );
                    }
                    Err(err) => {
                        state.scan_state = ScanState::Error(err.clone());
                        state.scan_message = err.clone();
                        state.status = err;
                        stop_scan_animation(hwnd, state);
                    }
                }
                InvalidateRect(hwnd, std::ptr::null(), 1);
            }
            return 0;
        }
        WM_WECHAT_SCAN_DONE => {
            let payload = Box::from_raw(lparam as *mut WechatScanMessage);
            if let Some(state) = get_state_mut(hwnd) {
                match payload.result {
                    Ok(result) => {
                        state.snapshot.wechat_items = result.items;
                        state.snapshot.wechat_storage_paths = result.roots.clone();
                        if !result.roots.is_empty() {
                            state.wechat_manual_roots = result.roots.clone();
                        }
                        state.snapshot.wechat_scanned = true;
                        recompute_snapshot(&mut state.snapshot);
                        state.scan_state = ScanState::Idle;
                        state.scan_progress = 100;
                        state.scan_message = "微信专清扫描完成".to_string();
                        stop_scan_animation(hwnd, state);
                        state.selected[Page::Wechat.index()] = if state.snapshot.wechat_items.is_empty() {
                            None
                        } else {
                            Some(0)
                        };
                        state.scroll[Page::Wechat.index()] = 0;
                        state.status = if state.active_wechat_roots().is_empty() {
                            "还没有选择微信目录。请先手动确认微信存储位置，再点击“手动选择目录”，然后回来扫描。".to_string()
                        } else {
                            format!(
                                "微信专清扫描完成，识别到 {} 组重复文件，预计可释放 {}。",
                                state.snapshot.wechat_group_count,
                                format_bytes(state.snapshot.wechat_total)
                            )
                        };
                    }
                    Err(err) => {
                        state.scan_state = ScanState::Error(err.clone());
                        state.scan_message = err.clone();
                        state.status = err;
                        stop_scan_animation(hwnd, state);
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
    let shell = rect(client.left + 10, client.top + 10, client.right - 10, client.bottom - 10);
    draw_round_rect(hdc, &shell, state.theme.surface, state.theme.border, 14);

    let sidebar = rect(shell.left, shell.top, shell.left + 196, shell.bottom);
    let main = rect(sidebar.right + 1, shell.top, shell.right, shell.bottom);
    let header = rect(main.left, main.top, main.right, main.top + 76);
    let status_bar = rect(main.left, main.bottom - 34, main.right, main.bottom);
    let content = rect(main.left, header.bottom + 1, main.right, status_bar.top - 1);

    fill_rect_color(hdc, &sidebar, state.theme.sidebar);
    fill_rect_color(hdc, &main, state.theme.bg);
    fill_rect_color(hdc, &header, state.theme.surface);
    fill_rect_color(hdc, &status_bar, state.theme.surface);
    fill_rect_color(hdc, &rect(sidebar.right, shell.top, sidebar.right + 1, shell.bottom), state.theme.border);
    fill_rect_color(hdc, &rect(main.left, header.bottom, main.right, header.bottom + 1), state.theme.border);
    fill_rect_color(hdc, &rect(main.left, status_bar.top, main.right, status_bar.top + 1), state.theme.border);

    draw_text(
        hdc,
        "C盘清理",
        &rect(sidebar.left + 20, sidebar.top + 20, sidebar.right - 18, sidebar.top + 48),
        state.theme.text,
        22,
        true,
        false,
    );
    draw_text_multiline(
        hdc,
        "快速清理、应用专项\n大文件、残留清理",
        &rect(sidebar.left + 20, sidebar.top + 48, sidebar.right - 18, sidebar.top + 88),
        state.theme.text_muted,
        11,
    );

    let mut nav_top = sidebar.top + 104;
    for page in Page::all() {
        let rc = rect(sidebar.left + 10, nav_top, sidebar.right - 10, nav_top + 40);
        let active = page == state.page;
        if active {
            draw_round_rect(hdc, &rc, state.theme.selection, state.theme.selection, 10);
            let bar = rect(rc.left + 8, rc.top + 7, rc.left + 12, rc.bottom - 7);
            draw_round_rect(hdc, &bar, state.theme.accent, state.theme.accent, 2);
        }
        draw_text_named(
            hdc,
            page_icon_text(page),
            &rect(rc.left + 16, rc.top - 1, rc.left + 40, rc.bottom),
            if active { state.theme.accent } else { state.theme.text_muted },
            15,
            false,
            true,
            "Segoe UI Emoji",
        );
        draw_text(
            hdc,
            page.label(),
            &rect(rc.left + 46, rc.top, rc.right - 56, rc.bottom),
            if active { state.theme.accent } else { state.theme.text },
            14,
            active,
            false,
        );
        if let Some(badge) = page_badge_text(state, page) {
            let badge_width = 28 + (badge.chars().count() as i32 * 7).min(56);
            let badge_rc = rect(rc.right - badge_width - 10, rc.top + 9, rc.right - 10, rc.bottom - 9);
            draw_round_rect(
                hdc,
                &badge_rc,
                if active { state.theme.accent_soft } else { state.theme.surface_alt },
                if active { state.theme.accent_soft } else { state.theme.surface_alt },
                10,
            );
            draw_text(
                hdc,
                &badge,
                &badge_rc,
                if active { state.theme.accent } else { state.theme.text_muted },
                11,
                active,
                true,
            );
        }
        state.hit_targets.push(HitTarget { rect: rc, action: Action::Nav(page) });
        nav_top += 44;
    }

    let reclaim = estimated_reclaimable_bytes(state);
    draw_text_multiline(
        hdc,
        &format!("可直接释放约 {}\n重复文件、微信专清支持单独扫描", format_bytes(reclaim)),
        &rect(sidebar.left + 18, sidebar.bottom - 66, sidebar.right - 18, sidebar.bottom - 12),
        state.theme.text_muted,
        10,
    );

    draw_text(
        hdc,
        state.page.label(),
        &rect(header.left + 20, header.top + 16, header.right - 220, header.top + 42),
        state.theme.text,
        24,
        true,
        false,
    );
    let header_summary = page_summary_text(state);
    let header_summary = if header_summary.is_empty() {
        state.page.desc().to_string()
    } else {
        header_summary
    };
    draw_text(
        hdc,
        &header_summary,
        &rect(header.left + 20, header.top + 46, header.right - 220, header.top + 66),
        state.theme.text_muted,
        12,
        false,
        false,
    );

    let scan_rc = rect(header.right - 148, header.top + 18, header.right - 20, header.top + 52);
    draw_round_rect(hdc, &scan_rc, state.theme.accent, state.theme.accent, 10);
    draw_text(
        hdc,
        if matches!(state.scan_state, ScanState::Scanning) {
            "扫描中"
        } else if matches!(state.scan_state, ScanState::Cleaning) {
            "清理中"
        } else if state.page == Page::About {
            "打开仓库"
        } else if state.page == Page::Duplicate {
            "扫描重复"
        } else if state.page == Page::Wechat {
            "扫描微信"
        } else if !state.has_scanned_once {
            "开始扫描"
        } else {
            "重新扫描"
        },
        &scan_rc,
        rgb(255, 255, 255),
        13,
        true,
        true,
    );
    if !is_busy_state(&state.scan_state) {
        state.hit_targets.push(HitTarget {
            rect: scan_rc,
            action: if state.page == Page::About {
                Action::OpenLink(REPO_URL)
            } else {
                Action::Scan
            },
        });
    }

    match state.page {
        Page::Overview => draw_overview(state, hdc, content),
        Page::About => draw_about(state, hdc, content),
        Page::System | Page::Apps | Page::Large | Page::Duplicate | Page::Wechat | Page::Residue => {
            draw_list_page(state, hdc, content)
        }
    }

    let dot_color = match state.scan_state {
        ScanState::Scanning => state.theme.accent,
        ScanState::Cleaning => rgb(59, 109, 17),
        ScanState::Error(_) => rgb(191, 65, 43),
        ScanState::Idle => rgb(99, 153, 34),
    };
    let dot_rc = rect(status_bar.left + 20, status_bar.top + 15, status_bar.left + 26, status_bar.top + 21);
    draw_round_rect(hdc, &dot_rc, dot_color, dot_color, 3);
    draw_text(
        hdc,
        &status_line_text(state),
        &rect(status_bar.left + 34, status_bar.top + 8, status_bar.right - 180, status_bar.bottom - 8),
        state.theme.text_muted,
        11,
        false,
        false,
    );
    draw_text(
        hdc,
        &format!("可直接释放 {}", format_bytes(reclaim)),
        &rect(status_bar.right - 160, status_bar.top + 8, status_bar.right - 18, status_bar.bottom - 8),
        state.theme.text_muted,
        11,
        false,
        true,
    );

    if matches!(state.scan_state, ScanState::Scanning | ScanState::Cleaning) {
        fill_rect_color(
            hdc,
            &rect(main.left, status_bar.top - 2, main.right, status_bar.top),
            state.theme.border,
        );
        let progress_width =
            ((main.right - main.left) as i64 * state.scan_progress as i64 / 100).clamp(0, (main.right - main.left) as i64)
                as i32;
        fill_rect_color(
            hdc,
            &rect(main.left, status_bar.top - 2, main.left + progress_width, status_bar.top),
            state.theme.accent,
        );
    }

    if matches!(state.scan_state, ScanState::Scanning | ScanState::Cleaning) {
        draw_scan_overlay(state, hdc, rect(main.left, main.top, main.right, status_bar.bottom));
    }

    if state.dialog.is_some() {
        draw_dialog(state, hdc, client);
    }
    let _ = hwnd;
}

fn scan_overlay_title(state: &AppState) -> String {
    let suffix = ".".repeat((state.scan_anim_phase % 3 + 1) as usize);
    match state.scan_state {
        ScanState::Scanning => format!("正在扫描{suffix}"),
        ScanState::Cleaning => format!("正在处理{suffix}"),
        _ => String::new(),
    }
}

fn scan_overlay_subtitle(state: &AppState) -> String {
    if state.scan_message.trim().is_empty() {
        if matches!(state.scan_state, ScanState::Cleaning) {
            "请稍候，正在执行清理任务。".to_string()
        } else {
            "请稍候，正在分析系统与应用目录。".to_string()
        }
    } else {
        state.scan_message.clone()
    }
}

unsafe fn draw_scan_overlay(state: &AppState, hdc: *mut c_void, rc: RECT) {
    fill_rect_color(hdc, &rc, rgb(243, 243, 243));

    let panel = rect(
        rc.left + ((rc.right - rc.left - 340) / 2),
        rc.top + ((rc.bottom - rc.top - 196) / 2),
        rc.left + ((rc.right - rc.left - 340) / 2) + 340,
        rc.top + ((rc.bottom - rc.top - 196) / 2) + 196,
    );
    draw_round_rect(hdc, &panel, state.theme.surface, state.theme.border, 12);

    let spinner_center_x = panel.left + ((panel.right - panel.left) / 2);
    let spinner_center_y = panel.top + 48;
    for idx in 0..8 {
        let phase = (state.scan_anim_phase as usize + 8 - idx) % 8;
        let color = match phase {
            0 => state.theme.accent,
            1 => rgb(76, 143, 212),
            2 => rgb(120, 169, 220),
            _ => state.theme.border,
        };
        let (dx, dy) = match idx {
            0 => (0, -18),
            1 => (13, -13),
            2 => (18, 0),
            3 => (13, 13),
            4 => (0, 18),
            5 => (-13, 13),
            6 => (-18, 0),
            _ => (-13, -13),
        };
        let dot = rect(
            spinner_center_x + dx - 4,
            spinner_center_y + dy - 4,
            spinner_center_x + dx + 4,
            spinner_center_y + dy + 4,
        );
        draw_round_rect(hdc, &dot, color, color, 4);
    }

    let title = scan_overlay_title(state);
    let subtitle = scan_overlay_subtitle(state);
    draw_text(
        hdc,
        &title,
        &rect(panel.left + 24, panel.top + 92, panel.right - 24, panel.top + 116),
        state.theme.text,
        16,
        true,
        true,
    );
    draw_text(
        hdc,
        &subtitle,
        &rect(panel.left + 24, panel.top + 122, panel.right - 24, panel.top + 144),
        state.theme.text_muted,
        12,
        false,
        true,
    );

    let progress_wrap = rect(panel.left + 40, panel.bottom - 40, panel.right - 40, panel.bottom - 34);
    draw_round_rect(hdc, &progress_wrap, state.theme.border, state.theme.border, 3);
    let fill_width = ((progress_wrap.right - progress_wrap.left) as i64 * state.scan_progress as i64 / 100)
        .clamp(0, (progress_wrap.right - progress_wrap.left) as i64) as i32;
    if fill_width > 0 {
        draw_round_rect(
            hdc,
            &rect(progress_wrap.left, progress_wrap.top, progress_wrap.left + fill_width, progress_wrap.bottom),
            state.theme.accent,
            state.theme.accent,
            3,
        );
    }
    draw_text(
        hdc,
        &format!("{}%", state.scan_progress),
        &rect(panel.left + 24, panel.bottom - 62, panel.right - 24, panel.bottom - 46),
        state.theme.accent,
        11,
        true,
        true,
    );
}

unsafe fn draw_overview(state: &mut AppState, hdc: *mut c_void, content: RECT) {
    let reclaim = estimated_reclaimable_bytes(state);
    let banner = rect(content.left + 16, content.top + 12, content.right - 16, content.top + 58);
    draw_round_rect(hdc, &banner, rgb(234, 243, 222), rgb(151, 196, 89), 10);
    draw_text(
        hdc,
        &format!(
            "当前可直接处理约 {}，系统安全项 {} 个，残留直清 {} 项",
            format_bytes(reclaim),
            state.snapshot.system_safe_count,
            cleanable_residue_count(state)
        ),
        &rect(banner.left + 14, banner.top, banner.right - 158, banner.bottom),
        rgb(39, 80, 10),
        13,
        false,
        false,
    );
    let quick_btn = rect(banner.right - 136, banner.top + 7, banner.right - 14, banner.bottom - 7);
    draw_round_rect(hdc, &quick_btn, rgb(59, 109, 17), rgb(59, 109, 17), 10);
    draw_text(hdc, "进入系统清理", &quick_btn, rgb(255, 255, 255), 12, true, true);
    state.hit_targets.push(HitTarget { rect: quick_btn, action: Action::Nav(Page::System) });

    let section_title_top = banner.bottom + 18;
    draw_text(
        hdc,
        "快速入口",
        &rect(content.left + 16, section_title_top, content.right - 16, section_title_top + 24),
        state.theme.text,
        16,
        true,
        false,
    );

    let rows = [
        (
            Page::System,
            "临时文件、更新缓存、缩略图和回收站",
            format!("{} 项可一键清理", state.snapshot.system_safe_count),
        ),
        (
            Page::Apps,
            "WPS、微信、QQ、OneDrive、Docker、WSL 等专项处理",
            format!("{} 项应用专项", state.snapshot.app_item_count),
        ),
        (
            Page::Large,
            "查看高占用目录、大文件和热点路径",
            format!("热点 {} 个", state.snapshot.hotspot_count),
        ),
        (
            Page::Residue,
            "对比卸载残留、升级包和注册表问题",
            format!("{} 项候选", state.snapshot.residue_items.len()),
        ),
    ];

    let mut row_top = section_title_top + 32;
    for (page, subtitle, meta) in rows {
        let row = rect(content.left + 16, row_top, content.right - 16, row_top + 62);
        draw_round_rect(hdc, &row, state.theme.surface, state.theme.border, 10);
        draw_text(
            hdc,
            page.label(),
            &rect(row.left + 16, row.top + 10, row.right - 180, row.top + 30),
            state.theme.text,
            14,
            true,
            false,
        );
        draw_text(
            hdc,
            subtitle,
            &rect(row.left + 16, row.top + 31, row.right - 180, row.bottom - 10),
            state.theme.text_muted,
            12,
            false,
            false,
        );
        draw_text(
            hdc,
            &meta,
            &rect(row.right - 204, row.top + 21, row.right - 98, row.top + 41),
            state.theme.text_muted,
            12,
            false,
            true,
        );
        let go = rect(row.right - 88, row.top + 15, row.right - 14, row.bottom - 15);
        draw_round_rect(hdc, &go, state.theme.accent_soft, state.theme.accent_soft, 8);
        draw_text(hdc, "进入", &go, state.theme.accent, 12, true, true);
        state.hit_targets.push(HitTarget { rect: row, action: Action::Nav(page) });
        state.hit_targets.push(HitTarget { rect: go, action: Action::Nav(page) });
        row_top += 70;
    }

    let special_title_top = row_top + 6;
    draw_text(
        hdc,
        "按需专项",
        &rect(content.left + 16, special_title_top, content.right - 16, special_title_top + 24),
        state.theme.text,
        16,
        true,
        false,
    );

    let half = ((content.right - content.left) - 40) / 2;
    let duplicate_rc = rect(content.left + 16, special_title_top + 32, content.left + 16 + half, special_title_top + 118);
    let wechat_rc = rect(duplicate_rc.right + 8, duplicate_rc.top, content.right - 16, duplicate_rc.bottom);
    for (rc, title, desc, meta, page) in [
        (
            duplicate_rc,
            "重复文件",
            "按需扫描通用目录里的重复内容",
            format!("{} 组，约 {}", state.snapshot.duplicate_group_count, format_bytes(state.snapshot.duplicate_total)),
            Page::Duplicate,
        ),
        (
            wechat_rc,
            "微信专清",
            "手动确认微信目录后单独扫描",
            format!("{} 组，约 {}", state.snapshot.wechat_group_count, format_bytes(state.snapshot.wechat_total)),
            Page::Wechat,
        ),
    ] {
        draw_round_rect(hdc, &rc, state.theme.surface_alt, state.theme.border, 10);
        draw_text(
            hdc,
            title,
            &rect(rc.left + 16, rc.top + 14, rc.right - 16, rc.top + 36),
            state.theme.text,
            14,
            true,
            false,
        );
        draw_text_multiline(
            hdc,
            desc,
            &rect(rc.left + 16, rc.top + 38, rc.right - 16, rc.top + 58),
            state.theme.text_muted,
            12,
        );
        draw_text(
            hdc,
            &meta,
            &rect(rc.left + 16, rc.bottom - 28, rc.right - 90, rc.bottom - 10),
            state.theme.text_muted,
            12,
            false,
            false,
        );
        let go = rect(rc.right - 76, rc.bottom - 38, rc.right - 14, rc.bottom - 12);
        draw_round_rect(hdc, &go, state.theme.accent_soft, state.theme.accent_soft, 8);
        draw_text(hdc, "打开", &go, state.theme.accent, 12, true, true);
        state.hit_targets.push(HitTarget { rect: rc, action: Action::Nav(page) });
        state.hit_targets.push(HitTarget { rect: go, action: Action::Nav(page) });
    }

    let status_rc = rect(content.left + 16, duplicate_rc.bottom + 18, content.right - 16, content.bottom - 12);
    draw_round_rect(hdc, &status_rc, state.theme.surface_alt, state.theme.border, 10);
    let status_text = format!(
        "当前状态: {}\n大文件类型排行: {}\n重点目录排行: {}\n注册表问题: {} 项",
        state.active_status_text(),
        format_summary_entries(&state.snapshot.large_ext_summary, 4, true),
        format_summary_entries(&state.snapshot.large_dir_summary, 4, false),
        state.snapshot.registry_issue_count,
    );
    draw_text_multiline(
        hdc,
        &status_text,
        &rect(status_rc.left + 16, status_rc.top + 14, status_rc.right - 16, status_rc.bottom - 14),
        state.theme.text_muted,
        13,
    );
}

unsafe fn draw_about(state: &mut AppState, hdc: *mut c_void, content: RECT) {
    let card_left = content.left + 16;
    let card_right = content.right - 16;
    let content_width = card_right - card_left - 36;

    let hero_text =
        "当前聚焦系统清理、应用专项、大文件、重复文件、微信专清和卸载残留处理。默认优先安全项，风险项先给路径和处理建议，再交给你确认。";
    let hero_text_h = measure_text_multiline(hdc, hero_text, content_width, 12, false).clamp(28, 72);
    let hero = rect(card_left, content.top + 12, card_right, content.top + 98 + hero_text_h);
    draw_round_rect(hdc, &hero, state.theme.surface_alt, state.theme.border, 10);
    draw_text(
        hdc,
        "C盘清理",
        &rect(hero.left + 18, hero.top + 16, hero.right - 18, hero.top + 42),
        state.theme.text,
        22,
        true,
        false,
    );
    draw_text(
        hdc,
        &format!("版本 v{} · 面向 Windows 的 C 盘清理与空间整理工具", APP_VERSION),
        &rect(hero.left + 18, hero.top + 46, hero.right - 18, hero.top + 66),
        state.theme.text_muted,
        12,
        false,
        false,
    );
    draw_text_multiline(
        hdc,
        hero_text,
        &rect(hero.left + 18, hero.top + 70, hero.right - 18, hero.bottom - 16),
        state.theme.text_muted,
        12,
    );

    let repo_desc = "欢迎通过 Star、Issue 和 PR 一起完善这个项目。";
    let repo_desc_h = measure_text_multiline(hdc, repo_desc, content_width, 12, false).clamp(18, 36);
    let repo_rc = rect(card_left, hero.bottom + 14, card_right, hero.bottom + 144 + repo_desc_h);
    draw_round_rect(hdc, &repo_rc, state.theme.surface, state.theme.border, 10);
    draw_text(
        hdc,
        "开源地址",
        &rect(repo_rc.left + 18, repo_rc.top + 14, repo_rc.right - 18, repo_rc.top + 36),
        state.theme.text,
        16,
        true,
        false,
    );
    draw_text(
        hdc,
        REPO_URL,
        &rect(repo_rc.left + 18, repo_rc.top + 42, repo_rc.right - 18, repo_rc.top + 64),
        state.theme.text_muted,
        12,
        false,
        false,
    );
    draw_text_multiline(
        hdc,
        repo_desc,
        &rect(repo_rc.left + 18, repo_rc.top + 72, repo_rc.right - 18, repo_rc.top + 72 + repo_desc_h),
        state.theme.text_muted,
        12,
    );
    let repo_btn_top = repo_rc.top + 72 + repo_desc_h + 12;
    let open_repo = rect(repo_rc.left + 18, repo_btn_top, repo_rc.left + 124, repo_btn_top + 32);
    let copy_repo = rect(open_repo.right + 10, open_repo.top, open_repo.right + 108, open_repo.bottom);
    let issues = rect(copy_repo.right + 10, open_repo.top, copy_repo.right + 108, open_repo.bottom);
    for (rc, label, primary, action) in [
        (open_repo, "打开仓库", true, Action::OpenLink(REPO_URL)),
        (copy_repo, "复制地址", false, Action::CopyLink(REPO_URL)),
        (issues, "问题反馈", false, Action::OpenLink(ISSUES_URL)),
    ] {
        draw_round_rect(
            hdc,
            &rc,
            if primary { state.theme.accent } else { state.theme.surface_alt },
            if primary { state.theme.accent } else { state.theme.border },
            8,
        );
        draw_text(
            hdc,
            label,
            &rc,
            if primary { rgb(255, 255, 255) } else { state.theme.text },
            12,
            true,
            true,
        );
        state.hit_targets.push(HitTarget { rect: rc, action });
    }

    let donate_desc =
        "赞赏码已经内嵌到程序里，右侧会直接显示。你也可以单独打开图片，或者在 README 里查看支持开发说明。";
    let donate_rc = rect(card_left, repo_rc.bottom + 14, card_right, repo_rc.bottom + 276);
    let image_rc = rect(donate_rc.right - 224, donate_rc.top + 18, donate_rc.right - 18, donate_rc.top + 242);
    let donate_text_width = (image_rc.left - donate_rc.left - 36).max(220);
    let donate_desc_h = measure_text_multiline(hdc, donate_desc, donate_text_width, 12, false).clamp(32, 76);
    draw_round_rect(hdc, &donate_rc, state.theme.surface, state.theme.border, 10);
    draw_text(
        hdc,
        "支持开发",
        &rect(donate_rc.left + 18, donate_rc.top + 14, donate_rc.right - 18, donate_rc.top + 36),
        state.theme.text,
        16,
        true,
        false,
    );
    draw_text_multiline(
        hdc,
        donate_desc,
        &rect(
            donate_rc.left + 18,
            donate_rc.top + 44,
            donate_rc.left + 18 + donate_text_width,
            donate_rc.top + 44 + donate_desc_h,
        ),
        state.theme.text_muted,
        12,
    );
    let donate_btn = rect(
        donate_rc.left + 18,
        donate_rc.top + 44 + donate_desc_h + 18,
        donate_rc.left + 124,
        donate_rc.top + 44 + donate_desc_h + 50,
    );
    draw_round_rect(hdc, &donate_btn, state.theme.accent, state.theme.accent, 8);
    draw_text(hdc, "打开赞赏码", &donate_btn, rgb(255, 255, 255), 12, true, true);
    state.hit_targets.push(HitTarget { rect: donate_btn, action: Action::OpenDonateImage });
    draw_round_rect(hdc, &image_rc, state.theme.surface_alt, state.theme.border, 10);
    if let Some(path) = ensure_donate_image_path() {
        if !crate::gdiplus::draw_image_file(hdc, &path, image_rc.left + 8, image_rc.top + 8, image_rc.right - 8, image_rc.bottom - 8) {
            draw_text_multiline(
                hdc,
                "赞赏码绘制失败。\n可以先点击“打开赞赏码”。",
                &rect(image_rc.left + 16, image_rc.top + 24, image_rc.right - 16, image_rc.bottom - 24),
                state.theme.text_muted,
                12,
            );
        }
    } else {
        draw_text_multiline(
            hdc,
            "赞赏码暂时不可用。\n可以稍后重试。",
            &rect(image_rc.left + 16, image_rc.top + 24, image_rc.right - 16, image_rc.bottom - 24),
            state.theme.text_muted,
            12,
        );
    }

    let meta = format!(
        "许可证: MIT\n仓库: {}\n反馈入口: {}\n当前可直接释放约 {}",
        REPO_URL,
        ISSUES_URL,
        format_bytes(estimated_reclaimable_bytes(state))
    );
    let meta_text_h = measure_text_multiline(hdc, &meta, content_width, 12, false).clamp(48, 96);
    let meta_rc = rect(card_left, donate_rc.bottom + 14, card_right, donate_rc.bottom + 46 + meta_text_h);
    draw_round_rect(hdc, &meta_rc, state.theme.surface_alt, state.theme.border, 10);
    draw_text_multiline(
        hdc,
        &meta,
        &rect(meta_rc.left + 18, meta_rc.top + 16, meta_rc.right - 18, meta_rc.bottom - 16),
        state.theme.text_muted,
        12,
    );
}

fn page_badge_text(state: &AppState, page: Page) -> Option<String> {
    match page {
        Page::Overview => None,
        Page::System => Some(state.snapshot.system_safe_count.to_string()),
        Page::Apps => Some(state.snapshot.app_item_count.to_string()),
        Page::Large => Some(state.snapshot.large_items.len().to_string()),
        Page::Duplicate => Some(format!("{}组", state.snapshot.duplicate_group_count)),
        Page::Wechat => Some(format!("{}组", state.snapshot.wechat_group_count)),
        Page::Residue => Some(state.snapshot.residue_items.len().to_string()),
        Page::About => None,
    }
}

fn cleanable_residue_count(state: &AppState) -> usize {
    state
        .snapshot
        .residue_items
        .iter()
        .filter(|item| item.can_clean && matches!(item.kind, ItemKind::ResidueFile | ItemKind::ResidueDirectory))
        .count()
}

fn cleanable_wechat_count(state: &AppState) -> usize {
    state
        .snapshot
        .wechat_items
        .iter()
        .filter(|item| item.can_clean)
        .count()
}

fn cleanable_residue_total(state: &AppState) -> u64 {
    state
        .snapshot
        .residue_items
        .iter()
        .filter(|item| item.can_clean && matches!(item.kind, ItemKind::ResidueFile | ItemKind::ResidueDirectory))
        .map(|item| item.size_bytes)
        .sum()
}

fn estimated_reclaimable_bytes(state: &AppState) -> u64 {
    let system = state
        .snapshot
        .system_items
        .iter()
        .filter(|item| item.can_clean)
        .map(|item| item.size_bytes)
        .sum::<u64>();
    system + cleanable_residue_total(state) + state.snapshot.duplicate_total + state.snapshot.wechat_total
}

fn collect_wechat_recycle_paths(state: &AppState) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    let mut paths = Vec::new();
    for item in &state.snapshot.wechat_items {
        if let CleanTarget::RecycleSet(values) = &item.clean_target {
            for value in values {
                if seen.insert(value.to_ascii_lowercase()) {
                    paths.push(value.clone());
                }
            }
        }
    }
    paths
}

fn is_busy_state(state: &ScanState) -> bool {
    matches!(state, ScanState::Scanning | ScanState::Cleaning)
}

fn status_line_text(state: &AppState) -> String {
    match &state.scan_state {
        ScanState::Scanning => format!("扫描中 {}% · {}", state.scan_progress, state.scan_message),
        ScanState::Cleaning => format!("清理中 {}% · {}", state.scan_progress, state.scan_message),
        ScanState::Error(err) => format!("处理失败 · {err}"),
        ScanState::Idle => {
            if let Some(note) = &state.after_scan_note {
                note.clone()
            } else {
                state.status.clone()
            }
        }
    }
}

fn risk_color(risk: RiskLevel) -> u32 {
    match risk {
        RiskLevel::Low => rgb(99, 153, 34),
        RiskLevel::Medium => rgb(186, 117, 23),
        RiskLevel::High => rgb(191, 65, 43),
    }
}

fn item_primary_label(item: &Item, selected: bool) -> &'static str {
    if selected {
        "收起"
    } else if item.can_clean {
        "处理"
    } else {
        "查看"
    }
}

fn item_preview_text(item: &Item) -> String {
    let mut lines = Vec::new();
    if !item.action_hint.trim().is_empty() {
        lines.push(format!("建议: {}", item.action_hint.trim()));
    }

    let guide = manual_steps_text(&item.manual_steps);
    if !guide.trim().is_empty() {
        let guide_lines = guide
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty())
            .take(5)
            .map(|line| line.to_string())
            .collect::<Vec<_>>();
        lines.extend(guide_lines);
    } else if !item.analysis_lines.is_empty() {
        lines.extend(
            item.analysis_lines
                .iter()
                .take(4)
                .map(|line| format!("- {line}")),
        );
    }

    lines.join("\n")
}

fn item_actions(item: &Item) -> Vec<(String, Action, bool)> {
    let mut actions = Vec::new();
    if item.can_clean && !matches!(item.clean_target, CleanTarget::None) {
        actions.push(("立即清理".to_string(), Action::CleanSelected, true));
    }
    if item.can_open {
        actions.push(("打开位置".to_string(), Action::OpenSelected, false));
    }
    if has_filesystem_target(item) {
        actions.push(("复扫当前项".to_string(), Action::RefreshSelected, false));
    }
    for action in quick_actions_for(item) {
        actions.push((action.label().to_string(), Action::RunQuickAction(action), action.is_primary()));
    }
    if is_desktop_item(item) {
        actions.push(("一键搬移桌面文件".to_string(), Action::MoveDesktopFiles, true));
    }
    if !item.target.trim().is_empty() {
        actions.push(("复制路径".to_string(), Action::CopyPath, false));
    }
    actions
}

unsafe fn draw_list_page(state: &mut AppState, hdc: *mut c_void, content: RECT) {
    let page = state.page;
    let items = state.items_for(page).to_vec();
    let mut top = content.top + 12;
    match page {
        Page::System => {
            if state.snapshot.system_safe_count > 0 {
                let cleanable_total = state
                    .snapshot
                    .system_items
                    .iter()
                    .filter(|item| item.can_clean)
                    .map(|item| item.size_bytes)
                    .sum::<u64>();
                let banner = rect(content.left + 16, top, content.right - 16, top + 46);
                draw_round_rect(hdc, &banner, rgb(234, 243, 222), rgb(151, 196, 89), 10);
                draw_text(
                    hdc,
                    &format!(
                        "{} 项安全项可直接清理，共约 {}",
                        state.snapshot.system_safe_count,
                        format_bytes(cleanable_total)
                    ),
                    &rect(banner.left + 14, banner.top, banner.right - 170, banner.bottom),
                    rgb(39, 80, 10),
                    13,
                    false,
                    false,
                );
                let btn = rect(banner.right - 144, banner.top + 7, banner.right - 14, banner.bottom - 7);
                draw_round_rect(hdc, &btn, rgb(59, 109, 17), rgb(59, 109, 17), 10);
                draw_text(hdc, "一键清理安全项", &btn, rgb(255, 255, 255), 12, true, true);
                if !is_busy_state(&state.scan_state) {
                    state.hit_targets.push(HitTarget { rect: btn, action: Action::CleanSystemSafe });
                }
                top = banner.bottom + 12;
            }
        }
        Page::Residue => {
            let cleanable_count = cleanable_residue_count(state);
            if cleanable_count > 0 {
                let banner = rect(content.left + 16, top, content.right - 16, top + 46);
                draw_round_rect(hdc, &banner, rgb(234, 243, 222), rgb(151, 196, 89), 10);
                draw_text(
                    hdc,
                    &format!(
                        "{} 项通用残留已确认可直接清理，共约 {}",
                        cleanable_count,
                        format_bytes(cleanable_residue_total(state))
                    ),
                    &rect(banner.left + 14, banner.top, banner.right - 170, banner.bottom),
                    rgb(39, 80, 10),
                    13,
                    false,
                    false,
                );
                let btn = rect(banner.right - 144, banner.top + 7, banner.right - 14, banner.bottom - 7);
                draw_round_rect(hdc, &btn, rgb(59, 109, 17), rgb(59, 109, 17), 10);
                draw_text(hdc, "清理升级残留", &btn, rgb(255, 255, 255), 12, true, true);
                if !is_busy_state(&state.scan_state) {
                    state.hit_targets.push(HitTarget { rect: btn, action: Action::CleanResidueFiles });
                }
                top = banner.bottom + 12;
            }
        }
        Page::Wechat => {
            let banner = rect(content.left + 16, top, content.right - 16, top + 92);
            draw_round_rect(hdc, &banner, state.theme.accent_soft, state.theme.border, 10);
            let roots = state.active_wechat_roots();
            let guide = if roots.is_empty() {
                "先在微信里确认“设置 > 账号与存储 > 存储位置”，再点右侧“手动选择目录”。选好目录后，本页会只对该目录做 MD5 重复扫描。".to_string()
            } else {
                format!(
                    "已选择目录:\n{}\n点击右上角“扫描微信”后会只对该目录做 MD5 重复扫描；这里只处理微信里的图片、视频和常见文件。",
                    roots[0]
                )
            };
            draw_text_multiline(
                hdc,
                &guide,
                &rect(banner.left + 14, banner.top + 10, banner.right - 154, banner.top + 54),
                state.theme.text_muted,
                12,
            );
            let choose_btn = rect(banner.right - 130, banner.top + 14, banner.right - 14, banner.top + 46);
            draw_round_rect(hdc, &choose_btn, state.theme.surface, state.theme.border, 8);
            draw_text(hdc, "手动选择目录", &choose_btn, state.theme.text, 12, true, true);
            if !is_busy_state(&state.scan_state) {
                state.hit_targets.push(HitTarget { rect: choose_btn, action: Action::ChooseWechatFolder });
            }
            let migrate_btn = rect(banner.right - 130, banner.top + 50, banner.right - 14, banner.top + 82);
            let can_migrate = !roots.is_empty();
            draw_round_rect(
                hdc,
                &migrate_btn,
                if can_migrate { state.theme.accent } else { state.theme.surface },
                if can_migrate { state.theme.accent } else { state.theme.border },
                8,
            );
            draw_text(
                hdc,
                "一键迁移目录",
                &migrate_btn,
                if can_migrate { rgb(255, 255, 255) } else { state.theme.text_muted },
                12,
                true,
                true,
            );
            if can_migrate && !is_busy_state(&state.scan_state) {
                state.hit_targets.push(HitTarget { rect: migrate_btn, action: Action::MigrateWechatDirectory });
            }
            top = banner.bottom + 12;
        }
        Page::Duplicate => {
            let banner = rect(content.left + 16, top, content.right - 16, top + 46);
            draw_round_rect(hdc, &banner, state.theme.accent_soft, state.theme.border, 10);
            draw_text(
                hdc,
                "重复文件按需单独扫描，只在你点击“扫描重复”后计算内容哈希。",
                &rect(banner.left + 14, banner.top, banner.right - 14, banner.bottom),
                state.theme.text_muted,
                12,
                false,
                false,
            );
            top = banner.bottom + 12;
        }
        _ => {}
    }

    let list_rc = rect(content.left + 16, top, content.right - 16, content.bottom - 12);
    let page = state.page;
    let row_head_height = 82;
    let mut heights = Vec::with_capacity(items.len());
    let expanded_width = (list_rc.right - list_rc.left - 40).max(260);
    let mut content_h = 0i32;
    for (idx, item) in items.iter().enumerate() {
        let expanded = state.selected[page.index()] == Some(idx);
        let preview = item_preview_text(item);
        let preview_h = if expanded {
            if preview.is_empty() {
                0
            } else {
                measure_text_multiline(hdc, &preview, expanded_width - 24, 13, false).clamp(28, 164)
            }
        } else {
            0
        };
        let actions = item_actions(item);
        let action_rows = if expanded && !actions.is_empty() {
            let cols = actions.len().min(3).max(1) as i32;
            (actions.len() as i32 + cols - 1) / cols
        } else {
            0
        };
        let expanded_h = if expanded {
            18 + 30 + 10 + preview_h + if action_rows > 0 { 14 + action_rows * 40 } else { 0 } + 16
        } else {
            0
        };
        let height = row_head_height + expanded_h;
        heights.push(height);
        content_h += height + 8;
    }

    let view_h = list_rc.bottom - list_rc.top;
    state.clamp_scroll(content_h, view_h);
    let scroll_y = state.scroll[page.index()];

    let mut y = list_rc.top - scroll_y;
    for (idx, item) in items.iter().enumerate() {
        let item_h = heights[idx];
        let row = rect(list_rc.left, y, list_rc.right, y + item_h);
        if row.bottom < list_rc.top || row.top > list_rc.bottom {
            y += item_h + 8;
            continue;
        }
        let selected = state.selected[page.index()] == Some(idx);
        draw_round_rect(
            hdc,
            &row,
            if selected { state.theme.surface_alt } else { state.theme.surface },
            if selected { state.theme.accent_soft } else { state.theme.border },
            10,
        );

        let row_head = rect(row.left, row.top, row.right, row.top + row_head_height);
        let risk_dot = rect(row_head.left + 16, row_head.top + 24, row_head.left + 22, row_head.top + 30);
        draw_round_rect(hdc, &risk_dot, risk_color(item.risk), risk_color(item.risk), 3);
        draw_text(
            hdc,
            &item.title,
            &rect(row_head.left + 32, row_head.top + 8, row_head.right - 210, row_head.top + 30),
            state.theme.text,
            14,
            true,
            false,
        );
        draw_text_multiline(
            hdc,
            &item.subtitle,
            &rect(row_head.left + 32, row_head.top + 30, row_head.right - 210, row_head.top + 58),
            state.theme.text_muted,
            12,
        );
        draw_text(
            hdc,
            item.risk.label(),
            &rect(row_head.left + 32, row_head.top + 58, row_head.right - 210, row_head.bottom - 8),
            risk_color(item.risk),
            11,
            false,
            false,
        );

        let size_rc = rect(row_head.right - 190, row_head.top + 26, row_head.right - 102, row_head.bottom - 26);
        draw_text(hdc, &item.size_text(), &size_rc, state.theme.text_muted, 12, false, true);
        let action_rc = rect(row_head.right - 92, row_head.top + 22, row_head.right - 14, row_head.bottom - 22);
        draw_round_rect(hdc, &action_rc, state.theme.accent_soft, state.theme.accent_soft, 8);
        draw_text(
            hdc,
            item_primary_label(item, selected),
            &action_rc,
            state.theme.accent,
            12,
            true,
            true,
        );
        state.hit_targets.push(HitTarget { rect: row_head, action: Action::Select(idx) });
        state.hit_targets.push(HitTarget { rect: action_rc, action: Action::Select(idx) });

        if selected {
            fill_rect_color(
                hdc,
                &rect(row.left + 1, row.top + row_head_height, row.right - 1, row.top + row_head_height + 1),
                state.theme.border,
            );
            let path_rc = rect(row.left + 16, row.top + row_head_height + 14, row.right - 16, row.top + row_head_height + 42);
            draw_round_rect(hdc, &path_rc, state.theme.surface, state.theme.border, 8);
            draw_text(
                hdc,
                &item.target,
                &rect(path_rc.left + 10, path_rc.top, path_rc.right - 10, path_rc.bottom),
                state.theme.text_muted,
                11,
                false,
                false,
            );

            let preview = item_preview_text(item);
            let preview_h = if preview.is_empty() {
                0
            } else {
                measure_text_multiline(hdc, &preview, row.right - row.left - 56, 13, false).clamp(28, 164)
            };
            let mut block_top = path_rc.bottom + 10;
            if !preview.is_empty() {
                draw_text_multiline(
                    hdc,
                    &preview,
                    &rect(row.left + 16, block_top, row.right - 16, block_top + preview_h),
                    state.theme.text_muted,
                    13,
                );
                block_top += preview_h + 14;
            }

            let actions = item_actions(item);
            if !actions.is_empty() {
                let cols = actions.len().min(3).max(1) as i32;
                let gap = 10;
                let button_w = ((row.right - row.left - 32) - gap * (cols - 1)) / cols;
                for (action_idx, (label, action, primary)) in actions.iter().enumerate() {
                    let row_idx = action_idx as i32 / cols;
                    let col_idx = action_idx as i32 % cols;
                    let btn = rect(
                        row.left + 16 + col_idx * (button_w + gap),
                        block_top + row_idx * 40,
                        row.left + 16 + col_idx * (button_w + gap) + button_w,
                        block_top + row_idx * 40 + 32,
                    );
                    draw_round_rect(
                        hdc,
                        &btn,
                        if *primary { state.theme.accent } else { state.theme.surface },
                        if *primary { state.theme.accent } else { state.theme.border },
                        8,
                    );
                    draw_text(
                        hdc,
                        label,
                        &btn,
                        if *primary { rgb(255, 255, 255) } else { state.theme.text },
                        12,
                        *primary,
                        true,
                    );
                    state.hit_targets.push(HitTarget { rect: btn, action: *action });
                }
            }
        }
        y += item_h + 8;
    }

    if items.is_empty() {
        let empty_text = if page == Page::Wechat {
            let wechat_roots = state.active_wechat_roots();
            if state.snapshot.wechat_scanned {
                if wechat_roots.is_empty() {
                    "当前还没有确认微信存储位置。\n请先在微信里打开“设置 > 账号与存储”，查看“存储位置”，再点击“手动选择目录”，最后回来点右上角“扫描微信”。"
                } else {
                    "当前没有扫描到微信重复文件。\n如果微信里还有大量聊天图片或视频，可以先在微信“账号与存储 > 存储空间”里确认目录，再继续复扫。"
                }
            } else {
                "这是微信重复文件专清页。\n先点击“手动选择目录”，再点击右上角“扫描微信”，程序只会扫描你选中的微信存储目录，不会重跑全局扫描。"
            }
        } else if page == Page::Duplicate {
            "这是通用重复文件页。\n点击右上角“扫描重复”后，程序只会扫描通用重复文件，不会重跑全局扫描。"
        } else {
            "当前没有扫描结果。点击右上角“重新扫描”开始分析。"
        };
        draw_text_multiline(
            hdc,
            empty_text,
            &rect(list_rc.left + 18, list_rc.top + 18, list_rc.right - 18, list_rc.bottom - 18),
            state.theme.text_muted,
            13,
        );
    }
}

#[allow(dead_code)]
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

    if state.page == Page::Wechat {
        let summary_rc = rect(rc.left + 18, rc.top + 52, rc.right - 18, rc.top + 244);
        draw_round_rect(hdc, &summary_rc, state.theme.surface, state.theme.border, 12);
        let storage_text = if state.snapshot.wechat_storage_paths.is_empty() {
            "未自动识别".to_string()
        } else {
            state.snapshot
                .wechat_storage_paths
                .iter()
                .take(2)
                .cloned()
                .collect::<Vec<_>>()
                .join("\n")
        };
        let summary = format!(
            "微信重复文件组: {} 组\n预计可释放: {}\n识别到的存储位置:\n{}\n策略: 仅扫描微信目录，使用 MD5 校验重复内容。",
            state.snapshot.wechat_group_count,
            format_bytes(state.snapshot.wechat_total),
            storage_text,
        );
        draw_text_multiline(
            hdc,
            &summary,
            &rect(
                summary_rc.left + 16,
                summary_rc.top + 16,
                summary_rc.right - 16,
                summary_rc.bottom - 74,
            ),
            state.theme.text_muted,
            13,
        );
        let clean_count = cleanable_wechat_count(state);
        let has_root = !state.active_wechat_roots().is_empty();
        let button_top = summary_rc.bottom - 48;
        let button_gap = 10;
        let button_w = ((summary_rc.right - summary_rc.left - 32) - button_gap) / 2;
        let clean_btn = rect(summary_rc.left + 16, button_top, summary_rc.left + 16 + button_w, button_top + 32);
        let migrate_btn = rect(clean_btn.right + button_gap, button_top, clean_btn.right + button_gap + button_w, button_top + 32);
        draw_round_rect(
            hdc,
            &clean_btn,
            if clean_count > 0 { rgb(59, 109, 17) } else { state.theme.surface_alt },
            if clean_count > 0 { rgb(59, 109, 17) } else { state.theme.surface_alt },
            10,
        );
        draw_text(
            hdc,
            &format!("一键清理微信重复 ({clean_count})"),
            &clean_btn,
            if clean_count > 0 { rgb(255, 255, 255) } else { state.theme.text_muted },
            12,
            true,
            true,
        );
        draw_round_rect(
            hdc,
            &migrate_btn,
            if has_root { state.theme.accent } else { state.theme.surface_alt },
            if has_root { state.theme.accent } else { state.theme.surface_alt },
            10,
        );
        draw_text(
            hdc,
            "一键迁移微信目录",
            &migrate_btn,
            if has_root { rgb(255, 255, 255) } else { state.theme.text_muted },
            12,
            true,
            true,
        );
        if clean_count > 0 && !is_busy_state(&state.scan_state) {
            state.hit_targets.push(HitTarget { rect: clean_btn, action: Action::CleanWechatDuplicates });
        }
        if has_root && !is_busy_state(&state.scan_state) {
            state.hit_targets.push(HitTarget { rect: migrate_btn, action: Action::MigrateWechatDirectory });
        }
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
        let quick_actions = quick_actions_for(&item);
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
        if has_filesystem_target(&item) {
            actions.push(("复扫当前项".to_string(), Action::RefreshSelected, false));
        }
        for action in quick_actions {
            actions.push((action.label().to_string(), Action::RunQuickAction(action), action.is_primary()));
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
        let empty_detail = if state.page == Page::Wechat {
            let detected = if state.snapshot.wechat_storage_paths.is_empty() {
                "当前未自动识别到微信存储位置。".to_string()
            } else {
                format!(
                    "已识别到的微信目录:\n{}",
                    state.snapshot
                        .wechat_storage_paths
                        .iter()
                        .take(3)
                        .cloned()
                        .collect::<Vec<_>>()
                        .join("\n")
                )
            };
            format!(
                "{}\n\n手动查找步骤:\n1. 打开微信电脑版。\n2. 进入 设置 > 账号与存储。\n3. 查看“存储位置”，必要时点击“更改”。\n4. 在“存储空间”里点“管理”先做官方清理。\n5. 回到本页点击右上角“扫描微信”。",
                detected
            )
        } else {
            "左侧选择一个扫描项，这里会显示路径、风险、分析摘要和操作建议。".to_string()
        };
        draw_text_multiline(
            hdc,
            &empty_detail,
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
    if is_busy_state(&state.scan_state) {
        return;
    }
    if state.dialog.is_some() && !matches!(action, Action::DialogConfirm | Action::DialogCancel) {
        return;
    }

    match action {
        Action::Nav(page) => state.page = page,
        Action::Scan => {
            state.after_scan_note = None;
            if state.page == Page::Duplicate {
                begin_duplicate_scan(hwnd);
            } else if state.page == Page::Wechat {
                begin_wechat_scan(hwnd);
            } else {
                begin_scan(hwnd);
            }
        }
        Action::OpenLink(link) => {
            open_path(link);
            state.status = format!("已打开: {link}");
        }
        Action::CopyLink(link) => match copy_text(link) {
            Ok(()) => state.status = format!("已复制地址: {link}"),
            Err(err) => {
                state.status = err.clone();
                show_info(state, "复制失败", err);
            }
        },
        Action::OpenDonateImage => {
            match ensure_donate_image_path() {
                Some(path) => {
                    open_path(&path);
                    state.status = "已打开赞赏码图片。".to_string();
                }
                None => {
                    let err = "赞赏码导出失败。请检查临时目录写入权限。".to_string();
                    state.status = err.clone();
                    show_info(state, "打开赞赏码失败", err);
                }
            }
        }
        Action::ChooseWechatFolder => {
            let initial = state.wechat_manual_roots.first().cloned();
            match choose_folder(initial.as_deref(), "选择微信当前账号的存储目录") {
                Ok(Some(path)) => {
                    state.wechat_manual_roots = vec![path.clone()];
                    state.snapshot.wechat_storage_paths = vec![path.clone()];
                    state.snapshot.wechat_items.clear();
                    state.snapshot.wechat_total = 0;
                    state.snapshot.wechat_group_count = 0;
                    state.snapshot.wechat_scanned = false;
                    state.selected[Page::Wechat.index()] = None;
                    recompute_snapshot(&mut state.snapshot);
                    state.status = format!("已选择微信目录: {path}");
                }
                Ok(None) => {
                    state.status = "已取消选择微信目录。".to_string();
                }
                Err(err) => {
                    state.status = err.clone();
                    show_info(state, "选择目录失败", err);
                }
            }
        }
        Action::CleanWechatDuplicates => {
            let cleanable_paths = collect_wechat_recycle_paths(state);
            if cleanable_paths.is_empty() {
                state.status = "当前没有可一键清理的微信重复文件。".to_string();
            } else {
                show_confirm(
                    state,
                    "确认批量清理微信重复",
                    format!(
                        "确定要把 {} 个微信重复文件副本移入回收站吗？\n系统会保留每组里最近修改的 1 个文件。",
                        cleanable_paths.len()
                    ),
                    DialogAction::CleanWechatDuplicates,
                );
            }
        }
        Action::MigrateWechatDirectory => {
            let Some(source) = state.active_wechat_roots().first().cloned() else {
                state.status = "请先手动选择微信目录，再执行迁移。".to_string();
                InvalidateRect(hwnd, std::ptr::null(), 1);
                return;
            };
            show_confirm(
                state,
                "确认迁移微信目录",
                format!(
                    "将把当前选中的微信目录复制到非系统盘的 WeChatData 目录，并把本工具后续扫描目录切到新位置。\n\n当前目录:\n{source}\n\n旧目录不会被自动删除，迁移后仍需你在微信“设置 > 账号与存储 > 存储位置”里切到新目录。\n是否继续？"
                ),
                DialogAction::MigrateWechatDirectory { source },
            );
        }
        Action::Select(idx) => {
            let slot = &mut state.selected[state.page.index()];
            *slot = if *slot == Some(idx) { None } else { Some(idx) };
        }
        Action::OpenSelected => {
            if let Some(item) = state.selected_item().cloned() {
                if item.can_open {
                    open_parent(&item.target);
                }
            }
        }
        Action::RefreshSelected => {
            if let Some(item) = state.selected_item().cloned() {
                let page = state.page;
                if let Some(index) = state.selected[page.index()] {
                    apply_single_item_refresh(state, page, index, &item);
                    state.status = format!("已重新检查: {}", item.title);
                }
            }
        }
        Action::RunQuickAction(action) => {
            if let Some(item) = state.selected_item().cloned() {
                let page = state.page;
                let selected_index = state.selected[page.index()];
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
                    QuickAction::PrepareJianyingMove => match prepare_jianying_migration() {
                        Ok(msg) => {
                            state.status = "已准备剪映迁移目录。".to_string();
                            show_info(state, "剪映迁移已准备", msg);
                        }
                        Err(err) => {
                            state.status = err.clone();
                            show_info(state, "操作失败", err);
                        }
                    },
                    QuickAction::DisableHibernate => {
                        if let Some(index) = selected_index {
                            show_confirm(
                                state,
                                "确认关闭休眠",
                                "将执行系统级休眠关闭操作，并删除 hiberfil.sys 释放空间。\n该操作通常需要管理员权限。是否继续？",
                                DialogAction::DisableHibernate { page, index, item },
                            );
                        }
                    }
                    QuickAction::MovePagefile => {
                        if let Some(index) = selected_index {
                            show_confirm(
                                state,
                                "确认迁移虚拟内存",
                                "将把虚拟内存配置迁移到首个非系统盘并关闭 C 盘分页文件。\n该操作通常需要管理员权限，重启后生效。是否继续？",
                                DialogAction::MovePagefile { page, index, item },
                            );
                        }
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
        DialogAction::CleanSelected { page, index, item } => {
            begin_cleaning_progress(hwnd, state, 20, format!("正在清理: {}", item.title));
            match clean_target(&item.clean_target) {
            Ok(msg) => {
                apply_single_item_refresh(state, page, index, &item);
                state.after_scan_note = None;
                finish_cleaning_progress(hwnd, state, "清理完成");
                state.status = format!("{msg}，已重新检查当前项。");
            }
            Err(err) => {
                state.scan_state = ScanState::Error(err.clone());
                state.scan_progress = 0;
                state.status = err.clone();
                stop_scan_animation(hwnd, state);
                show_info(state, "清理失败", err);
            }
        }
        }
        DialogAction::MoveDesktopFiles => {
            begin_cleaning_progress(hwnd, state, 20, "正在搬移桌面文件...");
            match move_desktop_contents() {
            Ok(msg) => {
            finish_cleaning_progress(hwnd, state, "桌面搬移完成");
                state.status = msg;
                if let Some(target) = state.selected_item().map(|item| item.target.clone()) {
                    refresh_matching_targets(state, &[target]);
                }
                show_info(
                    state,
                    "桌面文件已搬移",
                    "桌面上的普通文件和文件夹已经搬到非系统盘迁移目录。\n如果要彻底把桌面默认位置迁到新盘，请继续使用“准备桌面迁移”，然后在“桌面 > 属性 > 位置 > 移动”里完成位置修改。",
                );
            }
            Err(err) => {
                state.scan_state = ScanState::Error(err.clone());
                state.scan_progress = 0;
                state.status = err.clone();
                stop_scan_animation(hwnd, state);
                show_info(state, "搬移失败", err);
            }
        }
        }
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
            let total = cleanable.len().max(1);
            begin_cleaning_progress(hwnd, state, 8, "准备清理升级残留...");
            for (idx, item) in cleanable.into_iter().enumerate() {
                let progress = 10 + (((idx + 1) * 80) / total) as u8;
                begin_cleaning_progress(hwnd, state, progress, format!("清理升级残留 {}/{}", idx + 1, total));
                match clean_target(&item.clean_target) {
                    Ok(msg) => {
                        success += 1;
                        logs.push(msg);
                    }
                    Err(err) => logs.push(err),
                }
            }
            state.after_scan_note = Some(format!("已处理 {success} 个升级残留文件"));
            finish_cleaning_progress(hwnd, state, "升级残留清理完成");
            state.status = if logs.is_empty() {
                "已执行升级残留文件清理，已刷新残留文件结果。".to_string()
            } else {
                format!("{}，已刷新残留文件结果。", logs.join("；"))
            };
            refresh_page_matching(state, Page::Residue, |item| matches!(item.kind, ItemKind::ResidueFile));
            recompute_snapshot(&mut state.snapshot);
        }
        DialogAction::CleanWechatDuplicates => {
            let paths = collect_wechat_recycle_paths(state);
            let total = paths.len().max(1);
            let target = CleanTarget::RecycleSet(paths);
            begin_cleaning_progress(hwnd, state, 8, "准备清理微信重复文件...");
            match clean_target(&target) {
                Ok(msg) => {
                    begin_cleaning_progress(hwnd, state, 92, format!("清理微信重复文件 {total} 项"));
                    refresh_page_matching(state, Page::Wechat, |_| true);
                    recompute_snapshot(&mut state.snapshot);
                    state.after_scan_note = Some("已批量清理微信重复副本".to_string());
                    finish_cleaning_progress(hwnd, state, "微信重复清理完成");
                    state.status = format!("{msg}，已刷新微信专清结果。");
                    state.selected[Page::Wechat.index()] = if state.snapshot.wechat_items.is_empty() {
                        None
                    } else {
                        Some(0)
                    };
                }
                Err(err) => {
                    state.scan_state = ScanState::Error(err.clone());
                    state.scan_progress = 0;
                    state.status = err.clone();
                    stop_scan_animation(hwnd, state);
                    show_info(state, "清理失败", err);
                }
            }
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
            let total = cleanable.len().max(1);
            begin_cleaning_progress(hwnd, state, 8, "准备清理系统安全项...");
            for (idx, item) in cleanable.into_iter().enumerate() {
                let progress = 10 + (((idx + 1) * 80) / total) as u8;
                begin_cleaning_progress(hwnd, state, progress, format!("清理系统安全项 {}/{}", idx + 1, total));
                match clean_target(&item.clean_target) {
                    Ok(msg) => {
                        success += 1;
                        logs.push(msg);
                    }
                    Err(err) => logs.push(err),
                }
            }
            state.after_scan_note = Some(format!("已处理 {success} 项系统安全项"));
            finish_cleaning_progress(hwnd, state, "系统清理完成");
            state.status = if logs.is_empty() {
                "已执行系统安全项清理，已刷新系统项。".to_string()
            } else {
                format!("{}，已刷新系统项。", logs.join("；"))
            };
            refresh_page_matching(state, Page::System, |_| true);
            recompute_snapshot(&mut state.snapshot);
        }
        DialogAction::MigrateWechatDirectory { source } => {
            begin_cleaning_progress(hwnd, state, 16, "正在迁移微信目录...");
            match migrate_wechat_storage(&source) {
                Ok((target, msg)) => {
                    state.wechat_manual_roots = vec![target.clone()];
                    state.snapshot.wechat_storage_paths = vec![target.clone()];
                    state.snapshot.wechat_items.clear();
                    state.snapshot.wechat_total = 0;
                    state.snapshot.wechat_group_count = 0;
                    state.snapshot.wechat_scanned = false;
                    state.selected[Page::Wechat.index()] = None;
                    recompute_snapshot(&mut state.snapshot);
                    finish_cleaning_progress(hwnd, state, "微信目录迁移完成");
                    state.status = format!("微信目录已复制到新位置: {target}");
                    show_info(state, "微信目录已迁移", msg);
                }
                Err(err) => {
                    state.scan_state = ScanState::Error(err.clone());
                    state.scan_progress = 0;
                    state.status = err.clone();
                    stop_scan_animation(hwnd, state);
                    show_info(state, "迁移失败", err);
                }
            }
        }
        DialogAction::DisableHibernate { page, index, item } => {
            begin_cleaning_progress(hwnd, state, 24, "正在关闭休眠...");
            match disable_hibernation() {
            Ok(msg) => {
                apply_single_item_refresh(state, page, index, &item);
            finish_cleaning_progress(hwnd, state, "休眠关闭完成");
                state.status = msg.clone();
                show_info(state, "休眠已关闭", msg);
            }
            Err(err) => {
                state.scan_state = ScanState::Error(err.clone());
                state.scan_progress = 0;
                state.status = err.clone();
                stop_scan_animation(hwnd, state);
                show_info(state, "操作失败", err);
            }
        }
        }
        DialogAction::MovePagefile { page, index, item } => {
            begin_cleaning_progress(hwnd, state, 24, "正在调整虚拟内存...");
            match move_pagefile_to_preferred_drive() {
            Ok(msg) => {
                apply_single_item_refresh(state, page, index, &item);
            finish_cleaning_progress(hwnd, state, "虚拟内存调整完成");
                state.status = msg.clone();
                show_info(
                    state,
                    "虚拟内存已调整",
                    format!("{msg}\n如果当前页面里的 pagefile 大小暂时没有变化，这是正常现象，重启后再重新扫描即可。"),
                );
            }
            Err(err) => {
                state.scan_state = ScanState::Error(err.clone());
                state.scan_progress = 0;
                state.status = err.clone();
                stop_scan_animation(hwnd, state);
                show_info(state, "操作失败", err);
            }
        }
        }
    }
}

unsafe fn draw_dialog(state: &mut AppState, hdc: *mut c_void, client: RECT) {
    let Some(dialog) = &state.dialog else {
        return;
    };
    let width = 448;
    let body_h = measure_text_multiline(hdc, &dialog.body, width - 56, 13, false).clamp(44, 132);
    let height = (body_h + 122).clamp(164, 244);
    let panel = rect(
        client.left + ((client.right - client.left - width) / 2),
        client.top + ((client.bottom - client.top - height) / 2),
        client.left + ((client.right - client.left - width) / 2) + width,
        client.top + ((client.bottom - client.top - height) / 2) + height,
    );
    let shadow = rect(panel.left + 6, panel.top + 10, panel.right + 6, panel.bottom + 10);
    draw_round_rect(hdc, &shadow, rgb(229, 234, 240), rgb(229, 234, 240), 18);
    draw_round_rect(hdc, &panel, state.theme.surface, state.theme.border, 16);

    draw_text(
        hdc,
        &dialog.title,
        &rect(panel.left + 24, panel.top + 18, panel.right - 24, panel.top + 42),
        state.theme.text,
        16,
        true,
        false,
    );
    let title_line = rect(panel.left + 24, panel.top + 50, panel.right - 24, panel.top + 51);
    fill_rect_color(hdc, &title_line, state.theme.border);
    draw_text_multiline(
        hdc,
        &dialog.body,
        &rect(panel.left + 24, panel.top + 64, panel.right - 24, panel.top + 64 + body_h),
        state.theme.text_muted,
        13,
    );

    let ok_label = if matches!(dialog.mode, DialogMode::Info) { "知道了" } else { "继续" };
    let ok_rc = rect(panel.right - 132, panel.bottom - 50, panel.right - 24, panel.bottom - 16);
    draw_round_rect(hdc, &ok_rc, state.theme.accent, state.theme.accent, 12);
    draw_text(hdc, ok_label, &ok_rc, rgb(255, 255, 255), 14, true, true);
    state.hit_targets.push(HitTarget { rect: ok_rc, action: if matches!(dialog.mode, DialogMode::Info) { Action::DialogCancel } else { Action::DialogConfirm } });

    if matches!(dialog.mode, DialogMode::Confirm(_)) {
        let cancel_rc = rect(panel.right - 248, panel.bottom - 50, panel.right - 140, panel.bottom - 16);
        draw_round_rect(hdc, &cancel_rc, state.theme.surface_alt, state.theme.border, 12);
        draw_text(hdc, "取消", &cancel_rc, state.theme.text, 14, true, true);
        state.hit_targets.push(HitTarget { rect: cancel_rc, action: Action::DialogCancel });
    }
}

unsafe fn begin_scan(hwnd: HWND) {
    if let Some(state) = get_state_mut(hwnd) {
        if is_busy_state(&state.scan_state) {
            return;
        }
        state.scan_state = ScanState::Scanning;
        state.scan_progress = 2;
        state.scan_message = "准备扫描...".to_string();
        if state.after_scan_note.is_none() {
            state.status = "正在扫描系统项、大文件和残留候选...".to_string();
        }
        start_scan_animation(hwnd, state);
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

unsafe fn begin_wechat_scan(hwnd: HWND) {
    let roots = if let Some(state) = get_state_mut(hwnd) {
        if is_busy_state(&state.scan_state) {
            return;
        }
        let roots = state
            .wechat_manual_roots
            .iter()
            .map(std::path::PathBuf::from)
            .collect::<Vec<_>>();
        state.scan_state = ScanState::Scanning;
        state.scan_progress = 2;
        state.scan_message = "准备扫描微信存储...".to_string();
        state.status = if roots.is_empty() {
            "请先手动选择微信目录，再开始扫描。".to_string()
        } else {
            "正在扫描微信重复文件...".to_string()
        };
        start_scan_animation(hwnd, state);
        InvalidateRect(hwnd, std::ptr::null(), 1);
        roots
    } else {
        return;
    };

    if roots.is_empty() {
        if let Some(state) = get_state_mut(hwnd) {
            state.scan_state = ScanState::Idle;
            state.scan_progress = 0;
            state.scan_message = "等待扫描".to_string();
            stop_scan_animation(hwnd, state);
        }
        return;
    }

    let hwnd_value = hwnd as isize;
    std::thread::spawn(move || {
        let hwnd = hwnd_value as HWND;
        let payload = Box::new(WechatScanMessage {
            result: std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                crate::scanner::scan_wechat_duplicates_at_roots_with_progress(roots, |progress, message| {
                    let progress_payload = Box::new(ScanProgressMessage { progress, message });
                    let _ = PostMessageW(hwnd, WM_SCAN_PROGRESS, 0, Box::into_raw(progress_payload) as isize);
                })
            }))
            .unwrap_or_else(|_| {
                Err("微信专清扫描发生异常，已安全中止。建议重新选择更具体的账号目录，或只扫描图片、视频等子目录。".to_string())
            }),
        });
        let _ = PostMessageW(hwnd, WM_WECHAT_SCAN_DONE, 0, Box::into_raw(payload) as isize);
    });
}

unsafe fn begin_duplicate_scan(hwnd: HWND) {
    if let Some(state) = get_state_mut(hwnd) {
        if is_busy_state(&state.scan_state) {
            return;
        }
        state.scan_state = ScanState::Scanning;
        state.scan_progress = 2;
        state.scan_message = "准备扫描重复文件...".to_string();
        state.status = "正在扫描重复文件...".to_string();
        start_scan_animation(hwnd, state);
        InvalidateRect(hwnd, std::ptr::null(), 1);
    }

    let hwnd_value = hwnd as isize;
    std::thread::spawn(move || {
        let hwnd = hwnd_value as HWND;
        let payload = Box::new(DuplicateScanMessage {
            result: crate::scanner::scan_duplicates_with_progress(|progress, message| {
                let progress_payload = Box::new(ScanProgressMessage { progress, message });
                let _ = PostMessageW(hwnd, WM_SCAN_PROGRESS, 0, Box::into_raw(progress_payload) as isize);
            }),
        });
        let _ = PostMessageW(hwnd, WM_DUPLICATE_SCAN_DONE, 0, Box::into_raw(payload) as isize);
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
            "{} 组结果，预计可释放 {}{}",
            state.snapshot.duplicate_group_count,
            format_bytes(state.snapshot.duplicate_total),
            if state.snapshot.duplicate_group_count == 0 {
                "，按需单独扫描".to_string()
            } else {
                String::new()
            }
        ),
        Page::Wechat => format!(
            "{} 组结果，识别目录 {} 个，预计可释放 {}",
            state.snapshot.wechat_group_count,
            state.active_wechat_roots().len(),
            format_bytes(state.snapshot.wechat_total)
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
        Page::About => format!("v{} · MIT License · 开源仓库", APP_VERSION),
    }
}

fn quick_actions_for(item: &Item) -> Vec<QuickAction> {
    if matches!(item.kind, ItemKind::RegistryIssue) {
        if item.title.starts_with("无效启动项") {
            return vec![QuickAction::Open("打开任务管理器", "taskmgr.exe")];
        }
        return vec![QuickAction::Open("打开注册表编辑器", "regedit.exe")];
    }

    match item.title.as_str() {
        "回收站" => vec![QuickAction::Open("打开回收站", "shell:RecycleBinFolder")],
        "休眠文件 hiberfil.sys" => vec![QuickAction::DisableHibernate],
        "虚拟内存设置" => vec![
            QuickAction::MovePagefile,
            QuickAction::Open("打开高级系统设置", "SystemPropertiesAdvanced.exe"),
        ],
        "剪映本地目录 JianyingPro" => vec![QuickAction::PrepareJianyingMove],
        "旧版系统目录 Windows.old" => vec![QuickAction::Open("打开磁盘清理", "cleanmgr.exe")],
        "存储感知" => vec![QuickAction::Open("打开存储设置", "ms-settings:storagesense")],
        "新内容默认保存位置" => vec![QuickAction::Open("打开保存位置", "ms-settings:savelocations")],
        "桌面文件搬家" | "桌面目录" => vec![QuickAction::PrepareDesktopMove],
        _ => Vec::new(),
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

#[allow(dead_code)]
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
