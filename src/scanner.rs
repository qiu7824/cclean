use std::collections::{HashMap, HashSet};
use std::env;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use serde::Deserialize;
use windows_sys::Win32::UI::Shell::{SHQUERYRBINFO, SHQueryRecycleBinW};

use crate::shell::hidden_command;
use crate::ui_base::format_bytes;

const LARGE_FILE_THRESHOLD: u64 = 512 * 1024 * 1024;
const HUGE_FILE_THRESHOLD: u64 = 1024 * 1024 * 1024;
const LARGE_DIR_THRESHOLD: u64 = 1024 * 1024 * 1024;
const RESIDUE_DIR_THRESHOLD: u64 = 256 * 1024 * 1024;
const LOCAL_RESIDUE_DIR_THRESHOLD: u64 = 128 * 1024 * 1024;
const ROAMING_RESIDUE_DIR_THRESHOLD: u64 = 64 * 1024 * 1024;
const NESTED_RESIDUE_DIR_THRESHOLD: u64 = 48 * 1024 * 1024;
const INSTALLER_RESIDUE_FILE_THRESHOLD: u64 = 4 * 1024 * 1024;
const INSTALLER_RESIDUE_MAX_RESULTS: usize = 60;
const DUPLICATE_MIN_SIZE: u64 = 32 * 1024 * 1024;
const DUPLICATE_MAX_GROUPS: usize = 60;
const DUPLICATE_VERIFY_GROUP_LIMIT: usize = 180;
const WECHAT_DUPLICATE_MIN_SIZE: u64 = 256 * 1024;
const WECHAT_DUPLICATE_MAX_GROUPS: usize = 40;
const WECHAT_DUPLICATE_MAX_FILES_PER_GROUP: usize = 80;
const WECHAT_DUPLICATE_MAX_HASH_FILES: usize = 1800;
const DAY: Duration = Duration::from_secs(24 * 60 * 60);
const ANALYSIS_CHILD_LIMIT: usize = 4;

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum RiskLevel {
    #[default]
    Low,
    Medium,
    High,
}

impl RiskLevel {
    pub fn label(self) -> &'static str {
        match self {
            RiskLevel::Low => "低风险",
            RiskLevel::Medium => "需要确认",
            RiskLevel::High => "高风险",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ItemKind {
    SystemBucket,
    LargeFile,
    LargeDirectory,
    DuplicateGroup,
    Hotspot,
    ResidueDirectory,
    ResidueFile,
    RegistryIssue,
}

#[derive(Clone)]
pub enum CleanTarget {
    None,
    FolderContents(Vec<String>),
    FileSet(Vec<String>),
    RecycleSet(Vec<String>),
    RecycleBin,
    RecyclePath(String),
}

#[derive(Clone, Default)]
pub struct SummaryEntry {
    pub label: String,
    pub size_bytes: u64,
    pub count: usize,
}

#[derive(Clone)]
pub struct Item {
    pub title: String,
    pub subtitle: String,
    pub target: String,
    pub size_bytes: u64,
    pub kind: ItemKind,
    pub risk: RiskLevel,
    pub can_open: bool,
    pub can_clean: bool,
    pub clean_target: CleanTarget,
    pub action_hint: String,
    pub manual_steps: String,
    pub analysis_lines: Vec<String>,
}

impl Item {
    pub fn size_text(&self) -> String {
        if self.size_bytes == 0 {
            "-".to_string()
        } else {
            format_bytes(self.size_bytes)
        }
    }
}

#[derive(Clone, Default)]
pub struct Snapshot {
    pub system_items: Vec<Item>,
    pub app_items: Vec<Item>,
    pub large_items: Vec<Item>,
    pub duplicate_items: Vec<Item>,
    pub wechat_items: Vec<Item>,
    pub residue_items: Vec<Item>,
    pub system_total: u64,
    pub app_total: u64,
    pub large_total: u64,
    pub duplicate_total: u64,
    pub wechat_total: u64,
    pub residue_total: u64,
    pub hotspot_count: usize,
    pub app_item_count: usize,
    pub registry_issue_count: usize,
    pub duplicate_group_count: usize,
    pub wechat_group_count: usize,
    pub system_safe_count: usize,
    pub large_file_count: usize,
    pub large_file_count_1g: usize,
    pub large_ext_summary: Vec<SummaryEntry>,
    pub large_dir_summary: Vec<SummaryEntry>,
    pub wechat_storage_paths: Vec<String>,
    pub wechat_scanned: bool,
}

struct LargeScanRoot {
    label: &'static str,
    path: PathBuf,
    max_depth: usize,
}

struct LargeScanResult {
    items: Vec<Item>,
    total_bytes: u64,
    large_file_count: usize,
    large_file_count_1g: usize,
    ext_summary: Vec<SummaryEntry>,
    dir_summary: Vec<SummaryEntry>,
}

pub struct WechatDuplicateResult {
    pub items: Vec<Item>,
    pub roots: Vec<String>,
}

#[derive(Default)]
struct SummaryCounter {
    size_bytes: u64,
    count: usize,
}

#[derive(Default)]
struct LargeContext {
    files: Vec<Item>,
    seen: HashSet<String>,
    ext_totals: HashMap<String, SummaryCounter>,
    large_file_count: usize,
    large_file_count_1g: usize,
}

#[allow(dead_code)]
pub fn run_scan() -> Result<Snapshot, String> {
    run_scan_with_progress(|_, _| {})
}

pub fn run_scan_with_progress<F>(mut progress: F) -> Result<Snapshot, String>
where
    F: FnMut(u8, String),
{
    emit_progress(&mut progress, 2, "准备扫描...");
    emit_progress(&mut progress, 10, "扫描系统清理项...");
    let system_items = scan_system_items();

    emit_progress(&mut progress, 28, "分析大文件和热点目录...");
    let large = scan_large_items(&mut progress);

    emit_progress(&mut progress, 75, "整理应用专项...");
    let app_items = scan_app_items();

    let duplicate_items: Vec<Item> = Vec::new();

    emit_progress(&mut progress, 76, "扫描卸载残留...");
    let residue_items = scan_residue_items(&mut progress);

    emit_progress(&mut progress, 100, "扫描完成");

    Ok(Snapshot {
        system_total: system_items.iter().map(|item| item.size_bytes).sum(),
        app_total: app_items.iter().map(|item| item.size_bytes).sum(),
        large_total: large.total_bytes,
        duplicate_total: duplicate_items.iter().map(|item| item.size_bytes).sum(),
        wechat_total: 0,
        residue_total: residue_items
            .iter()
            .filter(|item| matches!(item.kind, ItemKind::ResidueDirectory | ItemKind::ResidueFile))
            .map(|item| item.size_bytes)
            .sum(),
        hotspot_count: large
            .items
            .iter()
            .filter(|item| matches!(item.kind, ItemKind::Hotspot))
            .count(),
        app_item_count: app_items.len(),
        registry_issue_count: residue_items
            .iter()
            .filter(|item| matches!(item.kind, ItemKind::RegistryIssue))
            .count(),
        duplicate_group_count: duplicate_items.len(),
        wechat_group_count: 0,
        system_safe_count: system_items.iter().filter(|item| item.can_clean).count(),
        large_file_count: large.large_file_count,
        large_file_count_1g: large.large_file_count_1g,
        large_ext_summary: large.ext_summary,
        large_dir_summary: large.dir_summary,
        system_items,
        app_items,
        large_items: large.items,
        duplicate_items,
        wechat_items: Vec::new(),
        residue_items,
        wechat_storage_paths: Vec::new(),
        wechat_scanned: false,
    })
}

pub fn scan_duplicates_with_progress<F>(mut progress: F) -> Result<Vec<Item>, String>
where
    F: FnMut(u8, String),
{
    emit_progress(&mut progress, 2, "准备扫描重复文件...");
    let items = scan_duplicate_items(&mut progress);
    emit_progress(&mut progress, 100, "重复文件扫描完成");
    Ok(items)
}

#[allow(dead_code)]
pub fn scan_wechat_duplicates_with_progress<F>(progress: F) -> Result<WechatDuplicateResult, String>
where
    F: FnMut(u8, String),
{
    scan_wechat_duplicates_at_roots_with_progress(wechat_storage_roots(), progress)
}

pub fn scan_wechat_duplicates_at_roots_with_progress<F>(
    roots: Vec<PathBuf>,
    mut progress: F,
) -> Result<WechatDuplicateResult, String>
where
    F: FnMut(u8, String),
{
    emit_progress(&mut progress, 2, "准备扫描微信存储...");
    if roots.is_empty() {
        emit_progress(&mut progress, 100, "请先手动选择微信存储目录");
        return Ok(WechatDuplicateResult {
            items: Vec::new(),
            roots: Vec::new(),
        });
    }
    emit_progress(&mut progress, 10, "识别微信存储目录...");
    let items = scan_wechat_duplicate_items(&mut progress, &roots);
    emit_progress(&mut progress, 100, "微信专清扫描完成");
    Ok(WechatDuplicateResult {
        items,
        roots: roots
            .into_iter()
            .map(|path| path.display().to_string())
            .collect(),
    })
}

fn emit_progress<F>(progress: &mut F, value: u8, message: impl Into<String>)
where
    F: FnMut(u8, String),
{
    progress(value.min(100), message.into());
}

fn scan_system_items() -> Vec<Item> {
    let mut items = Vec::new();

    if let Some(path) = local_app_data().map(|value| value.join("Temp")) {
        items.push(Item {
            title: "用户临时文件".to_string(),
            subtitle: "优先清理的低风险项".to_string(),
            target: path.display().to_string(),
            size_bytes: dir_size(&path),
            kind: ItemKind::SystemBucket,
            risk: RiskLevel::Low,
            can_open: true,
            can_clean: true,
            clean_target: CleanTarget::FolderContents(vec![path.display().to_string()]),
            action_hint: "可自动清理".to_string(),
            manual_steps: "会删除该目录下的临时文件，正在使用中的文件可能会被系统跳过。".to_string(),
            analysis_lines: analyze_directory_path(&path),
        });
    }

    let windows_temp = PathBuf::from(r"C:\Windows\Temp");
    items.push(Item {
        title: "Windows Temp".to_string(),
        subtitle: "系统临时目录".to_string(),
        target: windows_temp.display().to_string(),
        size_bytes: dir_size(&windows_temp),
        kind: ItemKind::SystemBucket,
        risk: RiskLevel::Medium,
        can_open: true,
        can_clean: true,
        clean_target: CleanTarget::FolderContents(vec![windows_temp.display().to_string()]),
        action_hint: "可以尝试自动清理，部分文件可能需要更高权限".to_string(),
        manual_steps: "如果清理失败，建议以管理员权限重新运行后再处理。".to_string(),
        analysis_lines: analyze_directory_path(&windows_temp),
    });

    let update_cache = PathBuf::from(r"C:\Windows\SoftwareDistribution\Download");
    items.push(Item {
        title: "Windows 更新缓存".to_string(),
        subtitle: "更新下载缓存和残留包".to_string(),
        target: update_cache.display().to_string(),
        size_bytes: dir_size(&update_cache),
        kind: ItemKind::SystemBucket,
        risk: RiskLevel::Medium,
        can_open: true,
        can_clean: true,
        clean_target: CleanTarget::FolderContents(vec![update_cache.display().to_string()]),
        action_hint: "适合在系统更新完成后清理".to_string(),
        manual_steps: "如果系统正在安装更新，先不要清理该目录。".to_string(),
        analysis_lines: analyze_directory_path(&update_cache),
    });

    if let Some(path) = local_app_data().map(|value| value.join(r"Microsoft\Windows\Explorer")) {
        let files = collect_matching_files(&path, |name| {
            let lower = name.to_ascii_lowercase();
            lower.starts_with("thumbcache") || lower.starts_with("iconcache")
        });
        let size = files.iter().map(|value| file_size(Path::new(value))).sum();
        items.push(Item {
            title: "缩略图与图标缓存".to_string(),
            subtitle: "Explorer 生成的缓存数据库".to_string(),
            target: path.display().to_string(),
            size_bytes: size,
            kind: ItemKind::SystemBucket,
            risk: RiskLevel::Low,
            can_open: true,
            can_clean: !files.is_empty(),
            clean_target: CleanTarget::FileSet(files),
            action_hint: "清理后会自动重建".to_string(),
            manual_steps: "再次打开文件夹时，缩略图和图标会重新生成。".to_string(),
            analysis_lines: analyze_directory_path(&path),
        });
    }

    let mut dump_files = Vec::new();
    let memory_dump = PathBuf::from(r"C:\Windows\MEMORY.DMP");
    if memory_dump.exists() {
        dump_files.push(memory_dump.display().to_string());
    }
    let minidump = PathBuf::from(r"C:\Windows\Minidump");
    dump_files.extend(collect_all_files(&minidump));
    let dump_size = dump_files.iter().map(|value| file_size(Path::new(value))).sum();
    items.push(Item {
        title: "系统转储文件".to_string(),
        subtitle: "蓝屏或崩溃后生成的诊断文件".to_string(),
        target: r"C:\Windows\Minidump / MEMORY.DMP".to_string(),
        size_bytes: dump_size,
        kind: ItemKind::SystemBucket,
        risk: RiskLevel::Low,
        can_open: true,
        can_clean: !dump_files.is_empty(),
        clean_target: CleanTarget::FileSet(dump_files),
        action_hint: "调试问题结束后可清理".to_string(),
        manual_steps: "如果近期还在排查蓝屏或崩溃，建议先保留这些转储。".to_string(),
        analysis_lines: vec![
            format!("文件数量: {}", count_existing_files(&minidump, memory_dump.exists())),
            "适合在排错完成后再删除".to_string(),
        ],
    });

    let (recycle_size, recycle_items) = recycle_bin_info();
    items.push(Item {
        title: "回收站".to_string(),
        subtitle: format!("{recycle_items} 个项目"),
        target: "回收站".to_string(),
        size_bytes: recycle_size,
        kind: ItemKind::SystemBucket,
        risk: RiskLevel::Low,
        can_open: false,
        can_clean: recycle_size > 0,
        clean_target: CleanTarget::RecycleBin,
        action_hint: "可直接清空".to_string(),
        manual_steps: "会清空系统回收站。\n设置教程:\n1. 右键回收站 > 属性。\n2. 选择 C 盘对应位置。\n3. 调整回收站最大占用空间，避免长期吃掉过多 C 盘容量。".to_string(),
        analysis_lines: vec![
            format!("当前回收站项目: {recycle_items}"),
            "如果有误删风险，建议先手动打开回收站确认".to_string(),
        ],
    });

    let hiberfil = PathBuf::from(r"C:\hiberfil.sys");
    if hiberfil.exists() {
        let size = file_size(&hiberfil);
        items.push(Item {
            title: "休眠文件 hiberfil.sys".to_string(),
            subtitle: "关闭休眠功能可释放大文件".to_string(),
            target: hiberfil.display().to_string(),
            size_bytes: size,
            kind: ItemKind::SystemBucket,
            risk: RiskLevel::Low,
            can_open: true,
            can_clean: false,
            clean_target: CleanTarget::None,
            action_hint: "可直接用右侧按钮关闭休眠并释放空间".to_string(),
            manual_steps: "设置教程:\n1. 开始菜单搜索 cmd。\n2. 右键“命令提示符”，选择“以管理员身份运行”。\n3. 输入 powercfg -h off 并回车。\n4. 如需恢复休眠，执行 powercfg -h on。".to_string(),
            analysis_lines: analyze_file_path(&hiberfil, size),
        });
    }

    let pagefile = PathBuf::from(r"C:\pagefile.sys");
    let pagefile_exists = pagefile.exists();
    let size = if pagefile_exists { file_size(&pagefile) } else { 0 };
    let mut analysis = if pagefile_exists {
        analyze_file_path(&pagefile, size)
    } else {
        vec![
            "当前 C 盘未检测到 pagefile.sys，可能已迁移或由系统其他位置托管".to_string(),
            "可继续通过右侧按钮直接打开或迁移虚拟内存设置".to_string(),
        ]
    };
    if !pagefile_exists {
        analysis.push("迁移后通常需要重启电脑才会完全生效".to_string());
    }
    items.push(Item {
        title: "虚拟内存设置".to_string(),
        subtitle: if pagefile_exists {
            "可迁移到其他盘，不建议直接关闭".to_string()
        } else {
            "可直接打开并迁移虚拟内存".to_string()
        },
        target: pagefile.display().to_string(),
        size_bytes: size,
        kind: ItemKind::SystemBucket,
        risk: RiskLevel::Medium,
        can_open: pagefile_exists,
        can_clean: false,
        clean_target: CleanTarget::None,
        action_hint: "可直接用右侧按钮迁移到其他盘，重启后生效".to_string(),
        manual_steps: "设置教程:\n1. 右键“此电脑” > 属性 > 高级系统设置。\n2. 在“高级”页签进入 性能 > 设置 > 高级。\n3. 打开“虚拟内存”更改。\n4. 取消“自动管理所有驱动器分页文件大小”。\n5. 选中 C 盘设为“无分页文件”，再到 D 盘或其他盘设置“系统管理的大小”或“自定义大小”。\n6. 点击设置并重启电脑生效。".to_string(),
        analysis_lines: analysis,
    });

    let windows_old = PathBuf::from(r"C:\Windows.old");
    if windows_old.exists() {
        items.push(Item {
            title: "旧版系统目录 Windows.old".to_string(),
            subtitle: "建议通过磁盘清理删除".to_string(),
            target: windows_old.display().to_string(),
            size_bytes: dir_size(&windows_old),
            kind: ItemKind::SystemBucket,
            risk: RiskLevel::Low,
            can_open: true,
            can_clean: false,
            clean_target: CleanTarget::None,
            action_hint: "确认不需要回退系统后再清理".to_string(),
            manual_steps: "设置教程:\n1. 右键 C 盘 > 属性 > 磁盘清理。\n2. 点击“清理系统文件”。\n3. 勾选“以前的 Windows 安装”或“Windows 更新清理”。\n4. 确认删除。".to_string(),
            analysis_lines: analyze_directory_path(&windows_old),
        });
    }

    if let Some(home) = user_profile() {
        let desktop = home.join("Desktop");
        if desktop.exists() {
            items.push(Item {
                title: "桌面文件搬家".to_string(),
                subtitle: "桌面长期堆积会持续占用 C 盘".to_string(),
                target: desktop.display().to_string(),
                size_bytes: dir_size(&desktop),
                kind: ItemKind::SystemBucket,
                risk: RiskLevel::Low,
                can_open: true,
                can_clean: false,
                clean_target: CleanTarget::None,
                action_hint: "建议把桌面位置迁到其他盘".to_string(),
                manual_steps: "设置教程:\n1. 先在 D 盘等非系统盘新建一个桌面迁移文件夹。\n2. 可使用本工具右侧的“准备桌面迁移”，自动创建文件夹和桌面快捷方式。\n3. 打开“此电脑”，找到“桌面”，右键 > 属性 > 位置。\n4. 点击“移动”，选择刚创建的新文件夹。\n5. 确认迁移原有文件，完成后重新扫描。".to_string(),
                analysis_lines: analyze_directory_path(&desktop),
            });
        }
    }

    items.push(Item {
        title: "存储感知".to_string(),
        subtitle: "让系统自动清理临时文件和回收站".to_string(),
        target: "设置 > 系统 > 存储".to_string(),
        size_bytes: 0,
        kind: ItemKind::SystemBucket,
        risk: RiskLevel::Low,
        can_open: false,
        can_clean: false,
        clean_target: CleanTarget::None,
        action_hint: "建议开启自动维护".to_string(),
        manual_steps: "设置教程:\n1. 打开 设置 > 系统 > 存储。\n2. 进入“存储感知”或“配置存储感知”。\n3. 开启存储感知，并设置运行频率。\n4. 开启临时文件清理、回收站清理和下载清理规则。".to_string(),
        analysis_lines: vec![
            "来自参考文章的推荐项".to_string(),
            "适合长期保持 C 盘可用空间".to_string(),
        ],
    });

    items.push(Item {
        title: "新内容默认保存位置".to_string(),
        subtitle: "把下载、文档、图片、视频默认保存到其他盘".to_string(),
        target: "设置 > 系统 > 存储 > 更改新内容的保存位置".to_string(),
        size_bytes: 0,
        kind: ItemKind::SystemBucket,
        risk: RiskLevel::Low,
        can_open: false,
        can_clean: false,
        clean_target: CleanTarget::None,
        action_hint: "建议把新文件默认落到 D 盘".to_string(),
        manual_steps: "设置教程:\n1. 打开 设置 > 系统 > 存储。\n2. 找到“更改新内容的保存位置”。\n3. 将新的应用、文档、音乐、图片、视频默认位置改到非 C 盘。\n4. 后续下载和新建内容尽量不要再落到系统盘。".to_string(),
        analysis_lines: vec![
            "来自参考文章的推荐项".to_string(),
            "适合从源头减少 C 盘持续增长".to_string(),
        ],
    });

    items.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    items
}

fn count_existing_files(minidump: &Path, has_memory_dump: bool) -> usize {
    let mut count = usize::from(has_memory_dump);
    let Ok(entries) = fs::read_dir(minidump) else {
        return count;
    };
    for entry in entries.flatten() {
        if entry.path().is_file() {
            count += 1;
        }
    }
    count
}
fn scan_large_items<F>(progress: &mut F) -> LargeScanResult
where
    F: FnMut(u8, String),
{
    let roots = large_scan_roots();
    let mut ctx = LargeContext::default();
    let mut root_totals = HashMap::<String, u64>::new();
    let mut directory_items = Vec::new();
    let root_count = roots.len().max(1);

    for (index, root) in roots.iter().enumerate() {
        let stage = 30 + (index as u8 * 42 / root_count as u8);
        emit_progress(progress, stage, format!("分析大文件: {}", root.label));
        let (total, mut root_dirs) = scan_large_root(root, &mut ctx);
        root_totals.insert(root.label.to_string(), total);
        directory_items.append(&mut root_dirs);
    }

    emit_progress(progress, 74, "分析热点目录...");
    let mut items = detect_hotspots();
    items.extend(directory_items);
    items.extend(ctx.files);
    items.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    items.truncate(100);
    let dir_summary = large_directory_summary(&items, &root_totals);

    LargeScanResult {
        items,
        total_bytes: root_totals.values().copied().sum(),
        large_file_count: ctx.large_file_count,
        large_file_count_1g: ctx.large_file_count_1g,
        ext_summary: map_to_summary_entries(ctx.ext_totals, 5),
        dir_summary,
    }
}

fn scan_large_root(root: &LargeScanRoot, ctx: &mut LargeContext) -> (u64, Vec<Item>) {
    let Ok(entries) = fs::read_dir(&root.path) else {
        return (0, Vec::new());
    };

    let mut total = 0u64;
    let mut directories = Vec::new();
    for entry in entries.flatten() {
        let child = entry.path();
        let child_total = scan_large_tree(&child, 1, root.max_depth, ctx);
        total = total.saturating_add(child_total);
        if child_total < LARGE_DIR_THRESHOLD || !child.is_dir() {
            continue;
        }
        directories.push(build_large_directory_item(&child, child_total));
    }

    directories.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    directories.truncate(24);
    (total, directories)
}

fn scan_duplicate_items<F>(progress: &mut F) -> Vec<Item>
where
    F: FnMut(u8, String),
{
    let wechat_roots = wechat_storage_roots();
    let roots = duplicate_scan_roots();
    let mut buckets = HashMap::<u64, Vec<PathBuf>>::new();
    let root_count = roots.len().max(1);

    for (index, root) in roots.iter().enumerate() {
        let stage = 76 + (index as u8 * 3 / root_count as u8);
        emit_progress(progress, stage, format!("收集重复文件候选: {}", root.label));
        collect_duplicate_candidates_filtered(
            &root.path,
            &mut buckets,
            DUPLICATE_MIN_SIZE,
            false,
            &wechat_roots,
        );
    }

    let mut size_groups = buckets
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .collect::<Vec<_>>();
    size_groups.sort_by(|left, right| right.0.cmp(&left.0));
    size_groups.truncate(DUPLICATE_VERIFY_GROUP_LIMIT);

    let group_count = size_groups.len().max(1);
    let mut verified = HashMap::<(u64, String), Vec<PathBuf>>::new();
    for (index, (size, paths)) in size_groups.into_iter().enumerate() {
        let stage = 79 + (index as u8 * 4 / group_count as u8);
        emit_progress(
            progress,
            stage,
            format!("校验重复内容: {}/{}", index + 1, group_count),
        );
        for path in paths {
            if let Some(hash) = hash_file(&path) {
                verified.entry((size, hash)).or_default().push(path);
            }
        }
    }

    let mut items = Vec::new();
    for ((single_size, _), mut paths) in verified {
        if paths.len() < 2 {
            continue;
        }
        paths.sort();
        let keep_idx = choose_duplicate_keep_index(&paths);
        let keep_path = paths.remove(keep_idx);
        let remove_paths = paths
            .iter()
            .map(|path| path.display().to_string())
            .collect::<Vec<_>>();
        let reclaimable = single_size.saturating_mul(remove_paths.len() as u64);

        let mut analysis = vec![
            format!("单文件大小: {}", format_bytes(single_size)),
            format!("重复副本: {} 个", remove_paths.len() + 1),
            format!("可释放空间: {}", format_bytes(reclaimable)),
            format!("建议保留: {}", keep_path.display()),
        ];
        for path in paths.iter().take(4) {
            analysis.push(format!("副本: {}", path.display()));
        }

        items.push(Item {
            title: keep_path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or("重复文件组")
                .to_string(),
            subtitle: format!("{} 个重复文件，保留最近修改的 1 个", remove_paths.len() + 1),
            target: keep_path.display().to_string(),
            size_bytes: reclaimable,
            kind: ItemKind::DuplicateGroup,
            risk: RiskLevel::Medium,
            can_open: true,
            can_clean: !remove_paths.is_empty(),
            clean_target: CleanTarget::RecycleSet(remove_paths),
            action_hint: "可一键保留最近文件，其余副本移入回收站".to_string(),
            manual_steps:
                "建议先确认这些文件确实是重复副本，尤其注意项目文件、素材目录和备份目录。"
                    .to_string(),
            analysis_lines: analysis,
        });
    }

    items.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    items.truncate(DUPLICATE_MAX_GROUPS);
    items
}

fn scan_wechat_duplicate_items<F>(progress: &mut F, roots: &[PathBuf]) -> Vec<Item>
where
    F: FnMut(u8, String),
{
    if roots.is_empty() {
        return Vec::new();
    }

    let mut buckets = HashMap::<u64, Vec<PathBuf>>::new();
    let root_count = roots.len().max(1);
    for (index, root) in roots.iter().enumerate() {
        let stage = 80 + (index as u8 * 2 / root_count as u8);
        emit_progress(progress, stage, format!("收集微信重复候选: {}", root.display()));
        collect_duplicate_candidates_filtered(root, &mut buckets, WECHAT_DUPLICATE_MIN_SIZE, true, &[]);
    }

    let mut size_groups = buckets
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .collect::<Vec<_>>();
    size_groups.sort_by(|left, right| right.0.cmp(&left.0));
    size_groups.truncate(WECHAT_DUPLICATE_MAX_GROUPS * 4);

    let group_count = size_groups.len().max(1);
    let mut verified = HashMap::<(u64, String), Vec<PathBuf>>::new();
    let mut hashed_files = 0usize;
    for (index, (size, paths)) in size_groups.into_iter().enumerate() {
        let stage = 82 + (index as u8 * 2 / group_count as u8);
        emit_progress(progress, stage, format!("微信 MD5 校验: {}/{}", index + 1, group_count));
        if hashed_files >= WECHAT_DUPLICATE_MAX_HASH_FILES {
            break;
        }
        for path in paths.into_iter().take(WECHAT_DUPLICATE_MAX_FILES_PER_GROUP) {
            if hashed_files >= WECHAT_DUPLICATE_MAX_HASH_FILES {
                break;
            }
            if let Some(hash) = hash_file_md5(&path) {
                verified.entry((size, hash)).or_default().push(path);
            }
            hashed_files += 1;
        }
    }

    let mut items = Vec::new();
    for ((single_size, _), mut paths) in verified {
        if paths.len() < 2 {
            continue;
        }
        paths.sort();
        let keep_idx = choose_duplicate_keep_index(&paths);
        let keep_path = paths.remove(keep_idx);
        let remove_paths = paths.iter().map(|path| path.display().to_string()).collect::<Vec<_>>();
        let reclaimable = single_size.saturating_mul(remove_paths.len() as u64);
        let category = wechat_file_category(&keep_path);
        let root_label = roots
            .iter()
            .find(|root| keep_path.starts_with(root))
            .map(|root| root.display().to_string())
            .unwrap_or_else(|| "微信存储目录".to_string());

        let mut analysis = vec![
            format!("命中目录: {root_label}"),
            format!("文件类型: {category}"),
            format!("单文件大小: {}", format_bytes(single_size)),
            format!("重复副本: {} 个", remove_paths.len() + 1),
            format!("可释放空间: {}", format_bytes(reclaimable)),
            format!("保留建议: {}", keep_path.display()),
            "校验方式: MD5 内容比对".to_string(),
        ];
        for path in paths.iter().take(4) {
            analysis.push(format!("副本: {}", path.display()));
        }

        let keep_name = keep_path
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("微信重复文件")
            .to_string();
        items.push(Item {
            title: format!("微信重复{category}: {keep_name}"),
            subtitle: format!("{} 个微信重复文件，已按 MD5 校验", remove_paths.len() + 1),
            target: keep_path.display().to_string(),
            size_bytes: reclaimable,
            kind: ItemKind::DuplicateGroup,
            risk: RiskLevel::Medium,
            can_open: true,
            can_clean: !remove_paths.is_empty(),
            clean_target: CleanTarget::RecycleSet(remove_paths),
            action_hint: "可一键保留最近文件，其余微信重复副本移入回收站".to_string(),
            manual_steps: "处理步骤:\n1. 该结果只扫描微信目录下的图片、视频和常见文件。\n2. 已使用 MD5 做内容校验，避免只按文件名误判。\n3. 清理前仍建议先打开所在目录，确认不是不同账号或不同会话需要保留的副本。\n4. 确认后可直接一键移入回收站。".to_string(),
            analysis_lines: analysis,
        });
    }

    items.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    items.truncate(WECHAT_DUPLICATE_MAX_GROUPS);
    if hashed_files >= WECHAT_DUPLICATE_MAX_HASH_FILES {
        items.insert(
            0,
            Item {
                title: "微信目录较大，已启用安全限流".to_string(),
                subtitle: "本次只校验了一部分重复候选，建议缩小到具体账号或图片/视频子目录".to_string(),
                target: roots
                    .first()
                    .map(|value| value.display().to_string())
                    .unwrap_or_default(),
                size_bytes: 0,
                kind: ItemKind::Hotspot,
                risk: RiskLevel::Low,
                can_open: true,
                can_clean: false,
                clean_target: CleanTarget::None,
                action_hint: "建议先选择更具体的微信账号目录，或只选图片、视频等子目录再扫描".to_string(),
                manual_steps: "处理步骤:\n1. 当前微信目录体量较大，本次已自动限制 MD5 校验量，避免程序卡死或退出。\n2. 建议重新选择更具体的目录，例如某个账号目录下的 FileStorage、Image、Video 等子目录。\n3. 缩小扫描范围后再次执行微信专清。".to_string(),
                analysis_lines: vec![
                    format!("已校验文件数: {hashed_files}"),
                    format!("单组最多校验: {} 个文件", WECHAT_DUPLICATE_MAX_FILES_PER_GROUP),
                    "目的: 避免超大微信目录导致程序异常退出".to_string(),
                ],
            },
        );
    }
    items
}

fn scan_large_tree(path: &Path, depth: usize, max_depth: usize, ctx: &mut LargeContext) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        let len = meta.len();
        if len >= LARGE_FILE_THRESHOLD {
            let key = path.display().to_string();
            if ctx.seen.insert(key.clone()) {
                ctx.large_file_count += 1;
                if len >= HUGE_FILE_THRESHOLD {
                    ctx.large_file_count_1g += 1;
                }
                let ext = extension_label(path);
                let bucket = ctx.ext_totals.entry(ext).or_default();
                bucket.size_bytes = bucket.size_bytes.saturating_add(len);
                bucket.count += 1;
                ctx.files.push(Item {
                    title: path
                        .file_name()
                        .and_then(|value| value.to_str())
                        .unwrap_or("大文件")
                        .to_string(),
                    subtitle: "单个大文件".to_string(),
                    target: key.clone(),
                    size_bytes: len,
                    kind: ItemKind::LargeFile,
                    risk: RiskLevel::Medium,
                    can_open: true,
                    can_clean: true,
                    clean_target: CleanTarget::RecyclePath(key),
                    action_hint: "确认用途后可直接移入回收站".to_string(),
                    manual_steps: "建议先确认文件仍然需要，再执行删除。".to_string(),
                    analysis_lines: analyze_file_path(path, len),
                });
            }
        }
        return len;
    }

    if depth > max_depth {
        return dir_size_limited(path, 2);
    }

    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        total = total.saturating_add(scan_large_tree(&entry.path(), depth + 1, max_depth, ctx));
    }

    total
}

fn build_large_directory_item(path: &Path, total: u64) -> Item {
    let key = path.display().to_string();
    let title = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or(key.as_str())
        .to_string();
    Item {
        title,
        subtitle: "上级目录聚合".to_string(),
        target: key,
        size_bytes: total,
        kind: ItemKind::LargeDirectory,
        risk: RiskLevel::Medium,
        can_open: true,
        can_clean: false,
        clean_target: CleanTarget::None,
        action_hint: "建议先打开这个上级目录，再按子项清理".to_string(),
        manual_steps: "处理步骤:\n1. 先打开该目录确认最占空间的子目录或大文件。\n2. 目录结果已按上级目录聚合，不再重复列出同一条链路上的上下级目录。\n3. 对确认无用的子项再执行删除或迁移。".to_string(),
        analysis_lines: analyze_directory_path(path),
    }
}

struct HotspotRule {
    title: &'static str,
    subtitle: &'static str,
    path_pattern: &'static str,
    risk: RiskLevel,
    app_specific: bool,
    can_clean: bool,
    action_hint: &'static str,
    manual_steps: &'static str,
}

fn hotspot_rules() -> [HotspotRule; 12] {
    [
        HotspotRule {
            title: "VALORANT / 无畏时刻目录",
            subtitle: "录屏与本地片段热点",
            path_pattern: "%USERPROFILE%\\AppData\\ACLOS",
            risk: RiskLevel::Medium,
            app_specific: true,
            can_clean: false,
            action_hint: "建议先确认录像内容，再到录制设置里迁移保存路径",
            manual_steps: "设置教程:\n1. 打开《无畏契约》或相关录制工具。\n2. 进入录制、回放或“无畏时刻”设置。\n3. 把本地片段保存位置改到 D 盘或其他数据盘。\n4. 返回这里打开目录，手动删除不再需要的旧录像。\n5. 清理后重新扫描确认释放空间。",
        },
        HotspotRule {
            title: "Riot Games 本地目录",
            subtitle: "客户端缓存、日志与安装残留",
            path_pattern: "%LOCALAPPDATA%\\Riot Games",
            risk: RiskLevel::Medium,
            app_specific: true,
            can_clean: false,
            action_hint: "建议先确认 Riot Client 与游戏安装状态",
            manual_steps: "设置教程:\n1. 如果游戏仍在使用，不要直接删除整个目录。\n2. 先在 Riot Client 或游戏设置中检查安装位置、录制目录和缓存。\n3. 若游戏已卸载，再打开目录确认是否只剩日志、缓存或安装残留。\n4. 对确认无用的子目录再手动删除。",
        },
        HotspotRule {
            title: "WPS 本地备份",
            subtitle: "文档自动备份与历史版本",
            path_pattern: "%APPDATA%\\Kingsoft\\office6\\backup",
            risk: RiskLevel::Medium,
            app_specific: true,
            can_clean: false,
            action_hint: "建议先在 WPS 备份管理里确认",
            manual_steps: "设置教程:\n1. 打开 WPS 任一文档。\n2. 进入 Backup Management / 备份管理。\n3. 点击 View Other Backups 打开备份目录。\n4. 先删除过期备份，再回到本工具复扫。\n5. 若版本支持，优先把备份或缓存位置迁移到非 C 盘。",
        },
        HotspotRule {
            title: "WPS Office 缓存目录",
            subtitle: "Kingsoft / WPS 本地缓存",
            path_pattern: "%LOCALAPPDATA%\\Kingsoft\\WPS Office",
            risk: RiskLevel::Medium,
            app_specific: true,
            can_clean: false,
            action_hint: "建议先按子目录检查是否为缓存或备份",
            manual_steps: "设置教程:\n1. 先打开目录确认是缓存、下载、云文档还是备份。\n2. 在 WPS 内部先处理备份管理和最近文件缓存。\n3. 对确认无用的缓存、下载和旧版本目录再手动删除。\n4. 不要直接删除仍在使用的云文档同步目录。",
        },
        HotspotRule {
            title: "微信文件目录",
            subtitle: "聊天接收文件与图片视频",
            path_pattern: "%USERPROFILE%\\Documents\\WeChat Files",
            risk: RiskLevel::Medium,
            app_specific: true,
            can_clean: false,
            action_hint: "建议先用微信存储管理，再打开目录复核",
            manual_steps: "设置教程:\n1. 打开微信电脑版。\n2. 左下角菜单或三横按钮进入 设置。\n3. 进入 文件管理；部分版本在 通用设置 或 聊天文件。\n4. 使用 更改/修改 按钮，把文件保存位置迁到 D 盘。\n5. 再进入 存储空间管理 或 管理聊天文件，清理缓存、图片、视频和接收文件。\n6. 回到本工具重新扫描。",
        },
        HotspotRule {
            title: "微信文件目录（新版）",
            subtitle: "xwechat_files",
            path_pattern: "%USERPROFILE%\\Documents\\xwechat_files",
            risk: RiskLevel::Medium,
            app_specific: true,
            can_clean: false,
            action_hint: "建议先用微信内置存储管理",
            manual_steps: "设置教程:\n1. 打开微信电脑版新版。\n2. 进入 设置 > 文件管理 或 存储空间。\n3. 把聊天文件和接收文件保存路径迁到 D 盘。\n4. 先在微信内部清理缓存，再回到该目录复核并删除旧文件。",
        },
        HotspotRule {
            title: "QQ 文件目录",
            subtitle: "聊天接收文件与缓存",
            path_pattern: "%USERPROFILE%\\Documents\\Tencent Files",
            risk: RiskLevel::Medium,
            app_specific: true,
            can_clean: false,
            action_hint: "建议先用 QQ 文件管理清理",
            manual_steps: "设置教程:\n1. 打开 QQ 电脑版。\n2. 左下角主菜单进入 设置。\n3. 找到 文件管理；部分版本在 通用设置 > 文件管理。\n4. 修改个人文件夹或接收文件保存位置到 D 盘。\n5. 在 文件管理 或 存储清理里删除旧接收文件、缓存和图片。\n6. 回到本工具重新扫描。",
        },
        HotspotRule {
            title: "剪映本地目录 JianyingPro",
            subtitle: "草稿、模板、缓存与本地资源",
            path_pattern: "%LOCALAPPDATA%\\JianyingPro",
            risk: RiskLevel::High,
            app_specific: true,
            can_clean: false,
            action_hint: "建议按专用搬移逻辑迁移到 D 盘，并用符号链接保留原路径",
            manual_steps: "处理步骤:\n1. 打开 C:\\Users\\<用户名>\\AppData\\Local\\JianyingPro，先完整备份整个文件夹。\n2. 把备份复制到非系统盘，例如 D:\\Programs\\JianyingPro_backup。\n3. 以管理员身份打开命令提示符。\n4. 依次执行 rmdir /s /q \"C:\\Users\\<用户名>\\AppData\\Local\\JianyingPro\"、rmdir /s /q \"D:\\Programs\\JianyingPro\"、mklink /d \"C:\\Users\\<用户名>\\AppData\\Local\\JianyingPro\" \"D:\\Programs\\JianyingPro\"。\n5. 将最初备份的 JianyingPro 文件夹内容恢复到 D:\\Programs\\JianyingPro。\n6. 启动剪映确认草稿、素材和模板正常后，再删除备份目录。",
        },
        HotspotRule {
            title: "OneDrive 同步目录",
            subtitle: "云同步文件与本地常驻副本",
            path_pattern: "%OneDrive%",
            risk: RiskLevel::Low,
            app_specific: true,
            can_clean: false,
            action_hint: "优先启用按需文件并对不常用文件执行“释放空间”",
            manual_steps: "设置教程:\n1. 点击任务栏右下角 OneDrive 云朵图标。\n2. 进入 设置。\n3. 启用 Files On-Demand / 按需文件。\n4. 对不常用的大文件或目录右键，选择 释放空间。\n5. 如仍占用过大，取消同步不需要的文件夹，或把同步目录迁到非 C 盘。",
        },
        HotspotRule {
            title: "Docker Desktop 数据盘",
            subtitle: "Docker 镜像、容器和卷数据",
            path_pattern: "%LOCALAPPDATA%\\Docker\\wsl\\data\\docker_data.vhdx",
            risk: RiskLevel::High,
            app_specific: true,
            can_clean: false,
            action_hint: "不要直接删除 vhdx，优先在 Docker Desktop 内部清理",
            manual_steps: "设置教程:\n1. 打开 Docker Desktop。\n2. 进入 Troubleshoot 或设置页面，先清理未使用的镜像、容器、卷和构建缓存。\n3. 确认重要数据已备份后，再考虑更换 Docker data 位置。\n4. 不要直接删除 docker_data.vhdx，否则容器数据会丢失。",
        },
        HotspotRule {
            title: "下载目录",
            subtitle: "常见的大文件堆积点",
            path_pattern: "%USERPROFILE%\\Downloads",
            risk: RiskLevel::Low,
            app_specific: false,
            can_clean: false,
            action_hint: "适合按大小手动整理",
            manual_steps: "设置教程:\n1. 打开 设置 > 系统 > 存储 > 更改新内容的保存位置。\n2. 把后续下载相关内容默认保存到 D 盘。\n3. 回到当前下载目录，优先清理旧安装包、压缩包、视频素材和重复下载文件。\n4. 也可配合存储感知定期清理下载目录。",
        },
        HotspotRule {
            title: "桌面目录",
            subtitle: "桌面散落文件",
            path_pattern: "%USERPROFILE%\\Desktop",
            risk: RiskLevel::Low,
            app_specific: false,
            can_clean: false,
            action_hint: "适合先打开整理",
            manual_steps: "设置教程:\n1. 先在 D 盘等非系统盘新建一个桌面迁移文件夹。\n2. 可使用本工具右侧的“准备桌面迁移”，自动创建文件夹和桌面快捷方式。\n3. 右键桌面 > 属性 > 位置，点击“移动”。\n4. 选择新文件夹后确认迁移。\n5. 再整理旧安装包、导出文件和临时素材。",
        },
    ]
}

fn build_hotspot_items(app_only: bool) -> Vec<Item> {
    let mut items = Vec::new();
    for rule in hotspot_rules() {
        if app_only && !rule.app_specific {
            continue;
        }
        if let Some(path) = expand_env_path(rule.path_pattern) {
            let size = path_size(&path);
            if size == 0 {
                continue;
            }
            items.push(Item {
                title: rule.title.to_string(),
                subtitle: rule.subtitle.to_string(),
                target: path.display().to_string(),
                size_bytes: size,
                kind: ItemKind::Hotspot,
                risk: rule.risk,
                can_open: true,
                can_clean: rule.can_clean,
                clean_target: if rule.can_clean {
                    CleanTarget::RecyclePath(path.display().to_string())
                } else {
                    CleanTarget::None
                },
                action_hint: rule.action_hint.to_string(),
                manual_steps: rule.manual_steps.to_string(),
                analysis_lines: analyze_path(&path),
            });
        }
    }
    if app_only {
        items.extend(detect_wsl_hotspots());
    }
    items.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    items
}

fn detect_hotspots() -> Vec<Item> {
    build_hotspot_items(false)
}

fn scan_app_items() -> Vec<Item> {
    let mut items = build_hotspot_items(true)
        .into_iter()
        .filter(|item| !matches!(item.title.as_str(), "微信文件目录" | "微信文件目录（新版）"))
        .collect::<Vec<_>>();
    items.push(Item {
        title: "微信存储位置".to_string(),
        subtitle: "按微信当前账号手动设置的目录为准".to_string(),
        target: "微信 > 设置 > 账号与存储".to_string(),
        size_bytes: 0,
        kind: ItemKind::Hotspot,
        risk: RiskLevel::Low,
        can_open: false,
        can_clean: false,
        clean_target: CleanTarget::None,
        action_hint: "先在微信里确认“存储位置”，再去微信专清页扫描".to_string(),
        manual_steps: "设置教程:\n1. 打开微信电脑版。\n2. 进入 设置 > 账号与存储。\n3. 查看“存储位置”，这才是当前账号真实使用的目录。\n4. 如有需要，点击“更改”把存储位置迁到非 C 盘。\n5. 在“存储空间”里点“管理”先做微信内置清理。\n6. 再回到本工具的“微信专清”页点击“扫描微信”。".to_string(),
        analysis_lines: vec![
            "不再把 Documents\\WeChat Files 或 xwechat_files 直接当成唯一真值".to_string(),
            "程序优先按微信客户端里显示的“存储位置”来处理".to_string(),
        ],
    });
    if let Some(path) = roaming_app_data().map(|root| root.join("Tencent").join("xwechat")) {
        let size = path_size(&path);
        if size > 0 {
            items.push(Item {
                title: "微信（新版）运行目录 xwechat".to_string(),
                subtitle: "小程序、配置、运行缓存".to_string(),
                target: path.display().to_string(),
                size_bytes: size,
                kind: ItemKind::Hotspot,
                risk: RiskLevel::High,
                can_open: true,
                can_clean: false,
                clean_target: CleanTarget::None,
                action_hint: "不要直接删除整个目录，优先在微信内清理或只处理 Cache / Temp".to_string(),
                manual_steps: "处理步骤:\n1. 不要手动删除整个 xwechat 目录。\n2. 先在微信里打开“设置 → 存储空间管理”清理缓存。\n3. 如需手动处理，只建议优先查看 Cache、Temp 等缓存子目录。\n4. 删除整个目录可能导致小程序异常、登录状态丢失或设置重置。".to_string(),
                analysis_lines: vec![
                    "识别软件: 微信（新版）".to_string(),
                    "目录用途: 小程序、配置、运行缓存".to_string(),
                    "空间占用: 通常几百 MB 到几 GB，主要来自小程序缓存".to_string(),
                ],
            });
        }
    }
    if let Some(path) = user_profile().map(|root| root.join("Documents").join("xwechat_files")) {
        let size = path_size(&path);
        if size > 0 {
            items.push(Item {
                title: "微信主数据目录 xwechat_files".to_string(),
                subtitle: "聊天记录、图片、文件、视频主数据".to_string(),
                target: path.display().to_string(),
                size_bytes: size,
                kind: ItemKind::Hotspot,
                risk: RiskLevel::High,
                can_open: true,
                can_clean: false,
                clean_target: CleanTarget::None,
                action_hint: "这是微信主数据目录，不要直接删除，优先在微信里调整存储位置".to_string(),
                manual_steps: "处理步骤:\n1. 这是聊天记录、图片、文件、视频等主数据目录。\n2. 请先在微信“设置 → 账号与存储”里确认当前存储位置。\n3. 如需腾空间，优先点击“更改”迁移到非 C 盘，并在“存储空间”里做官方清理。\n4. 不建议手动直接删除整个目录。".to_string(),
                analysis_lines: vec![
                    "识别软件: 微信（新版）".to_string(),
                    "目录用途: 聊天记录、图片、文件、视频主数据".to_string(),
                ],
            });
        }
    }
    if let Some(path) = roaming_app_data().map(|root| root.join("Tencent").join("WeChat")) {
        let size = path_size(&path);
        if size > 0 {
            items.push(Item {
                title: "旧版微信目录 WeChat".to_string(),
                subtitle: "旧版微信（3.9 及以下）的配置与缓存".to_string(),
                target: path.display().to_string(),
                size_bytes: size,
                kind: ItemKind::Hotspot,
                risk: RiskLevel::Medium,
                can_open: true,
                can_clean: false,
                clean_target: CleanTarget::None,
                action_hint: "如果当前已经迁移到新版 xwechat，可把它视为旧版残留候选".to_string(),
                manual_steps: "处理步骤:\n1. 该目录通常属于旧版微信（3.9 及以下）的配置与缓存。\n2. 如果当前已经使用新版 xwechat，或旧版微信已卸载，可把它当成残留候选处理。\n3. 不确定时先打开目录复核，再去“残留清理”页统一处理。".to_string(),
                analysis_lines: vec![
                    "识别软件: 旧版微信 WeChat".to_string(),
                    "目录用途: 旧版微信（3.9 及以下）的配置与缓存".to_string(),
                ],
            });
        }
    }
    items.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    items
}

fn detect_wsl_hotspots() -> Vec<Item> {
    let mut items = Vec::new();
    let Some(local) = local_app_data() else {
        return items;
    };
    let packages = local.join("Packages");
    let Ok(entries) = fs::read_dir(packages) else {
        return items;
    };

    for entry in entries.flatten() {
        let package = entry.path();
        let vhdx = package.join("LocalState").join("ext4.vhdx");
        if !vhdx.exists() {
            continue;
        }
        let size = file_size(&vhdx);
        if size == 0 {
            continue;
        }
        let package_name = package
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or("WSL")
            .to_string();
        let mut analysis = analyze_file_path(&vhdx, size);
        analysis.insert(0, format!("包名: {package_name}"));
        items.push(Item {
            title: format!("WSL 虚拟磁盘: {package_name}"),
            subtitle: "Linux 发行版 ext4.vhdx".to_string(),
            target: vhdx.display().to_string(),
            size_bytes: size,
            kind: ItemKind::Hotspot,
            risk: RiskLevel::High,
            can_open: true,
            can_clean: false,
            clean_target: CleanTarget::None,
            action_hint: "不要直接删除 vhdx，先在 WSL 内清理数据后再压缩磁盘".to_string(),
            manual_steps: "设置教程:\n1. 进入对应 WSL 发行版，先删除日志、缓存、包管理器缓存和无用项目。\n2. 确认发行版已关闭，再执行磁盘压缩或导出/导入迁移。\n3. 不要直接删除 ext4.vhdx，否则该发行版数据会丢失。".to_string(),
            analysis_lines: analysis,
        });
    }

    items
}

fn scan_residue_items<F>(progress: &mut F) -> Vec<Item>
where
    F: FnMut(u8, String),
{
    emit_progress(progress, 86, "检查卸载注册表项...");
    let uninstall_entries = collect_uninstall_entries();

    emit_progress(progress, 90, "检查启动项残留...");
    let startup_entries = collect_startup_entries();

    let installed_tokens = build_installed_tokens(&uninstall_entries);
    let mut items = Vec::new();

    for entry in uninstall_entries {
        let title = entry.display_name.trim();
        if title.is_empty() {
            continue;
        }
        let install_missing = entry
            .install_location
            .as_deref()
            .filter(|value| !value.trim().is_empty())
            .is_some_and(|value| !Path::new(value).exists());
        let icon_missing = entry
            .display_icon
            .as_deref()
            .and_then(extract_file_path)
            .is_some_and(|value| !Path::new(&value).exists());
        let uninstall_missing = entry
            .uninstall_string
            .as_deref()
            .and_then(extract_file_path)
            .is_some_and(|value| !Path::new(&value).exists());

        if install_missing || icon_missing || uninstall_missing {
            let mut analysis = Vec::new();
            if install_missing {
                analysis.push("安装目录已不存在".to_string());
            }
            if icon_missing {
                analysis.push("DisplayIcon 指向的文件已丢失".to_string());
            }
            if uninstall_missing {
                analysis.push("卸载命令指向的文件已丢失".to_string());
            }
            items.push(Item {
                title: format!("注册表卸载残留: {title}"),
                subtitle: "卸载项仍存在，但目标路径已失效".to_string(),
                target: entry.key,
                size_bytes: 0,
                kind: ItemKind::RegistryIssue,
                risk: RiskLevel::High,
                can_open: false,
                can_clean: false,
                clean_target: CleanTarget::None,
                action_hint: "建议先导出注册表备份，再手动删除残留项".to_string(),
                manual_steps: "第一版只扫描不自动删除。建议先在 regedit 中导出对应键，再删除无效卸载项。".to_string(),
                analysis_lines: analysis,
            });
        }
    }

    for run in startup_entries {
        if let Some(target) = extract_file_path(&run.value) {
            if !Path::new(&target).exists() {
                items.push(Item {
                    title: format!("无效启动项: {}", run.name),
                    subtitle: "开机自启指向了不存在的程序".to_string(),
                    target: run.key,
                    size_bytes: 0,
                    kind: ItemKind::RegistryIssue,
                    risk: RiskLevel::Medium,
                    can_open: false,
                    can_clean: false,
                    clean_target: CleanTarget::None,
                    action_hint: "建议在启动项或注册表里手动删除".to_string(),
                    manual_steps: "可在任务管理器、Autoruns 或 regedit 中清理该无效启动项。".to_string(),
                    analysis_lines: vec![format!("失效目标: {target}")],
                });
            }
        }
    }

    emit_progress(progress, 92, "扫描升级残留文件...");
    items.extend(scan_installer_residue_files(progress));

    emit_progress(progress, 94, "分析残留目录...");
    items.extend(scan_residue_directories(&installed_tokens, progress));
    items.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    items.truncate(100);
    items
}

fn scan_residue_directories<F>(installed_tokens: &HashSet<String>, progress: &mut F) -> Vec<Item>
where
    F: FnMut(u8, String),
{
    let mut items = Vec::new();
    let mut seen = HashSet::new();
    let roots = vec![
        ("AppData Local", local_app_data()),
        ("AppData Roaming", roaming_app_data()),
        ("ProgramData", Some(PathBuf::from(r"C:\ProgramData"))),
    ];
    let root_count = roots.len().max(1);

    for (index, (label, root)) in roots.into_iter().enumerate() {
        let Some(root) = root else {
            continue;
        };
        emit_progress(progress, 94 + (index as u8 * 5 / root_count as u8), format!("残留目录扫描: {label}"));
        let Ok(entries) = fs::read_dir(&root) else {
            continue;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            collect_residue_candidate(
                &mut items,
                &mut seen,
                installed_tokens,
                label,
                &root,
                &path,
                0,
            );

            if !is_known_safe_vendor(
                path.file_name()
                    .and_then(|value| value.to_str())
                    .unwrap_or_default(),
            ) && matches!(label, "AppData Local" | "AppData Roaming")
            {
                let Ok(children) = fs::read_dir(&path) else {
                    continue;
                };
                for child in children.flatten() {
                    collect_residue_candidate(
                        &mut items,
                        &mut seen,
                        installed_tokens,
                        label,
                        &root,
                        &child.path(),
                        1,
                    );
                }
            }
        }
    }
    items
}

fn collect_residue_candidate(
    items: &mut Vec<Item>,
    seen: &mut HashSet<String>,
    installed_tokens: &HashSet<String>,
    label: &str,
    root: &Path,
    path: &Path,
    depth: usize,
) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if !meta.is_dir() || meta.file_type().is_symlink() {
        return;
    }
    if !is_older_than(meta.modified().ok(), 45) {
        return;
    }
    let Some(name) = path.file_name().and_then(|value| value.to_str()) else {
        return;
    };
    if is_known_safe_vendor(name) {
        return;
    }

    let key = path.display().to_string();
    if !seen.insert(key.clone()) {
        return;
    }

    let size = dir_size(path);
    if size < residue_threshold(label, depth) {
        return;
    }

    let relative = path
        .strip_prefix(root)
        .ok()
        .map(|value| value.display().to_string())
        .unwrap_or_else(|| name.to_string());
    if matches_installed(name, installed_tokens) && depth == 0 {
        return;
    }
    if matches_installed(&relative, installed_tokens) && depth > 0 {
        return;
    }

    let guide = known_residue_guidance(&relative).or_else(|| known_residue_guidance(name));
    let profile = residue_path_profile(path, &relative, installed_tokens);
    let can_clean_directly = profile
        .as_ref()
        .map(|profile| profile.can_clean_directly)
        .unwrap_or_else(|| {
            guide.map(|rule| matches!(rule.mode, ResidueRuleMode::SafeIfUninstalled))
                .unwrap_or(false)
        });
    let mut analysis = analyze_directory_path(path);
    analysis.insert(0, format!("发现位置: {label}"));
    if depth > 0 {
        analysis.insert(1, format!("子目录候选: {relative}"));
    }
    if let Some(profile) = &profile {
        for note in profile.analysis_notes.iter().rev() {
            analysis.insert(2.min(analysis.len()), note.clone());
        }
    }
    if let Some(rule) = guide {
        analysis.insert(2.min(analysis.len()), format!("维护表命中: {}", rule.name));
        analysis.insert(
            3.min(analysis.len()),
            if can_clean_directly {
                "维护结论: 软件已不在安装列表中，可直接清理".to_string()
            } else {
                "维护结论: 需要先人工确认".to_string()
            },
        );
    }
    analysis.push(if can_clean_directly {
        "该目录命中通用维护表，且软件不在安装列表中，可直接移入回收站".to_string()
    } else {
        "仅作为候选目录，需要人工确认后处理".to_string()
    });

    items.push(Item {
        title: profile
            .as_ref()
            .map(|profile| profile.title.clone())
            .unwrap_or_else(|| format!("残留目录候选: {relative}")),
        subtitle: profile.as_ref().map(|profile| profile.subtitle.clone()).unwrap_or_else(|| {
            if depth == 0 {
                if can_clean_directly {
                    "长期未更新，命中维护表，可直接清理".to_string()
                } else {
                    "长期未更新且体积较大".to_string()
                }
            } else {
                if can_clean_directly {
                    "Roaming/Local 下的旧子目录，可直接清理".to_string()
                } else {
                    "Roaming/Local 下的旧子目录".to_string()
                }
            }
        }),
        target: key,
        size_bytes: size,
        kind: ItemKind::ResidueDirectory,
        risk: profile
            .as_ref()
            .map(|profile| profile.risk)
            .unwrap_or(if can_clean_directly { RiskLevel::Medium } else { RiskLevel::High }),
        can_open: true,
        can_clean: can_clean_directly,
        clean_target: if can_clean_directly {
            CleanTarget::RecyclePath(path.display().to_string())
        } else {
            CleanTarget::None
        },
        action_hint: profile
            .as_ref()
            .map(|profile| profile.hint.clone())
            .unwrap_or_else(|| {
                guide.map(|rule| rule.hint)
                    .unwrap_or("建议先确认软件已卸载，再手动处理")
                    .to_string()
            }),
        manual_steps: profile
            .as_ref()
            .map(|profile| profile.steps.clone())
            .unwrap_or_else(|| {
                guide.map(|rule| rule.steps)
                    .unwrap_or("这是候选目录，不一定可以直接删除。建议先查看目录内容，确认软件已卸载且没有用户数据后再处理。")
                    .to_string()
            }),
        analysis_lines: analysis,
    });
}

fn residue_threshold(label: &str, depth: usize) -> u64 {
    match (label, depth) {
        ("AppData Roaming", 0) => ROAMING_RESIDUE_DIR_THRESHOLD,
        ("AppData Roaming", _) => NESTED_RESIDUE_DIR_THRESHOLD,
        ("AppData Local", 0) => LOCAL_RESIDUE_DIR_THRESHOLD,
        ("AppData Local", _) => NESTED_RESIDUE_DIR_THRESHOLD,
        _ => RESIDUE_DIR_THRESHOLD,
    }
}

fn scan_installer_residue_files<F>(progress: &mut F) -> Vec<Item>
where
    F: FnMut(u8, String),
{
    let Some(root) = local_app_data() else {
        return Vec::new();
    };
    let mut items = Vec::new();
    collect_installer_residue_files(&root, &root, 0, &mut items, progress);
    items.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    items.truncate(INSTALLER_RESIDUE_MAX_RESULTS);
    items
}

fn collect_installer_residue_files<F>(
    root: &Path,
    path: &Path,
    depth: usize,
    items: &mut Vec<Item>,
    progress: &mut F,
) where
    F: FnMut(u8, String),
{
    if depth > 4 || items.len() >= INSTALLER_RESIDUE_MAX_RESULTS * 2 {
        return;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    let path_text = path
        .strip_prefix(root)
        .ok()
        .map(|value| value.display().to_string())
        .unwrap_or_else(|| "AppData\\Local".to_string());
    emit_progress(progress, 92, format!("升级残留扫描: {path_text}"));

    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            if should_descend_installer_dir(root, &child, depth) {
                collect_installer_residue_files(root, &child, depth + 1, items, progress);
            }
            continue;
        }
        if let Some(item) = build_installer_residue_item(root, &child, &meta) {
            items.push(item);
        }
    }
}

fn should_descend_installer_dir(root: &Path, path: &Path, depth: usize) -> bool {
    let lower = path
        .strip_prefix(root)
        .ok()
        .map(|value| value.display().to_string().to_ascii_lowercase())
        .unwrap_or_default();
    if lower.contains("\\programs")
        || lower.starts_with("programs\\")
        || lower.contains("\\microsoft\\")
        || lower.starts_with("microsoft\\")
        || lower.contains("\\packages\\")
        || lower.starts_with("packages\\")
    {
        return false;
    }
    if depth == 0 {
        return true;
    }
    contains_installer_keyword(&lower)
}

fn build_installer_residue_item(root: &Path, path: &Path, meta: &fs::Metadata) -> Option<Item> {
    let ext = path
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase())?;
    if !matches!(ext.as_str(), "exe" | "msi" | "msix" | "msixbundle") {
        return None;
    }
    if meta.len() < INSTALLER_RESIDUE_FILE_THRESHOLD || !is_older_than(meta.modified().ok(), 10) {
        return None;
    }

    let relative = path.strip_prefix(root).ok()?.display().to_string();
    let lower = relative.to_ascii_lowercase();
    if lower.contains("\\programs\\")
        || lower.starts_with("programs\\")
        || lower.contains("\\microsoft\\")
        || lower.starts_with("microsoft\\")
    {
        return None;
    }
    let file_name = path.file_name()?.to_string_lossy().to_string();
    let lower_name = file_name.to_ascii_lowercase();
    if !contains_installer_keyword(&lower)
        && !contains_installer_keyword(&lower_name)
        && !(meta.len() >= 24 * 1024 * 1024 && is_older_than(meta.modified().ok(), 30))
    {
        return None;
    }

    let mut analysis = analyze_file_path(path, meta.len());
    analysis.insert(0, format!("Local 相对路径: {relative}"));
    analysis.insert(1, "命中规则: 升级/安装残留文件".to_string());
    Some(Item {
        title: format!("升级残留文件: {file_name}"),
        subtitle: "AppData\\Local 下的旧安装包或升级包".to_string(),
        target: path.display().to_string(),
        size_bytes: meta.len(),
        kind: ItemKind::ResidueFile,
        risk: RiskLevel::Medium,
        can_open: true,
        can_clean: true,
        clean_target: CleanTarget::RecyclePath(path.display().to_string()),
        action_hint: "升级完成且确认无用后，可一键移入回收站".to_string(),
        manual_steps: "处理步骤:\n1. 先确认软件已经升级完成，且该文件不是当前安装目录内的主程序。\n2. 这类旧安装包、升级包通常可直接移入回收站。\n3. 清理后如果软件异常，再从官网下载最新安装包。".to_string(),
        analysis_lines: analysis,
    })
}

fn contains_installer_keyword(value: &str) -> bool {
    [
        "update",
        "upgrade",
        "setup",
        "install",
        "installer",
        "patch",
        "staging",
        "package",
        "download",
        "cache",
        "temp",
        "full",
        "launcher",
    ]
    .iter()
    .any(|keyword| value.contains(keyword))
}

fn large_scan_roots() -> Vec<LargeScanRoot> {
    let mut roots = Vec::new();
    if let Some(home) = user_profile() {
        for (label, name, max_depth) in [
            ("下载", "Downloads", 8),
            ("桌面", "Desktop", 6),
            ("文档", "Documents", 8),
            ("视频", "Videos", 8),
        ] {
            let path = home.join(name);
            if path.exists() {
                roots.push(LargeScanRoot {
                    label,
                    path,
                    max_depth,
                });
            }
        }
    }
    if let Ok(one_drive) = env::var("OneDrive") {
        let path = PathBuf::from(one_drive);
        if path.exists() {
            roots.push(LargeScanRoot {
                label: "OneDrive",
                path,
                max_depth: 8,
            });
        }
    }
    roots
}

fn duplicate_scan_roots() -> Vec<LargeScanRoot> {
    let mut roots = Vec::new();
    if let Some(home) = user_profile() {
        for (label, name) in [
            ("下载", "Downloads"),
            ("桌面", "Desktop"),
            ("文档", "Documents"),
            ("视频", "Videos"),
        ] {
            let path = home.join(name);
            if path.exists() {
                roots.push(LargeScanRoot {
                    label,
                    path,
                    max_depth: 8,
                });
            }
        }
    }
    if let Ok(one_drive) = env::var("OneDrive") {
        let path = PathBuf::from(one_drive);
        if path.exists() {
            roots.push(LargeScanRoot {
                label: "OneDrive",
                path,
                max_depth: 8,
            });
        }
    }
    roots
}

fn wechat_storage_roots() -> Vec<PathBuf> {
    Vec::new()
}

fn user_profile() -> Option<PathBuf> {
    env::var("USERPROFILE").ok().map(PathBuf::from)
}

fn local_app_data() -> Option<PathBuf> {
    env::var("LOCALAPPDATA").ok().map(PathBuf::from)
}

fn roaming_app_data() -> Option<PathBuf> {
    env::var("APPDATA").ok().map(PathBuf::from)
}

fn expand_env_path(pattern: &str) -> Option<PathBuf> {
    let mut result = pattern.to_string();
    for (name, value) in [
        ("USERPROFILE", env::var("USERPROFILE").ok()),
        ("LOCALAPPDATA", env::var("LOCALAPPDATA").ok()),
        ("APPDATA", env::var("APPDATA").ok()),
        ("OneDrive", env::var("OneDrive").ok()),
        ("ProgramData", env::var("ProgramData").ok()),
    ] {
        if let Some(value) = value {
            result = result.replace(&format!("%{name}%"), &value);
        }
    }
    let path = PathBuf::from(result);
    if path.exists() { Some(path) } else { None }
}

fn dir_size(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| dir_size(&entry.path()))
        .fold(0, u64::saturating_add)
}

fn dir_size_limited(path: &Path, depth: usize) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        return meta.len();
    }
    if depth == 0 {
        return 0;
    }
    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    entries
        .flatten()
        .map(|entry| dir_size_limited(&entry.path(), depth - 1))
        .fold(0, u64::saturating_add)
}

fn file_size(path: &Path) -> u64 {
    fs::metadata(path).map(|meta| meta.len()).unwrap_or(0)
}

fn path_size(path: &Path) -> u64 {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return 0;
    };
    if meta.file_type().is_symlink() {
        return 0;
    }
    if meta.is_file() {
        meta.len()
    } else {
        dir_size(path)
    }
}

fn analyze_path(path: &Path) -> Vec<String> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return vec!["目标路径当前不存在".to_string()];
    };
    if meta.is_file() {
        analyze_file_path(path, meta.len())
    } else {
        analyze_directory_path(path)
    }
}

fn collect_duplicate_candidates_filtered(
    path: &Path,
    buckets: &mut HashMap<u64, Vec<PathBuf>>,
    min_size: u64,
    wechat_only: bool,
    excluded_roots: &[PathBuf],
) {
    if excluded_roots.iter().any(|root| path.starts_with(root)) {
        return;
    }
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_file() {
        if meta.len() >= min_size && (!wechat_only || is_wechat_duplicate_file(path)) {
            buckets
                .entry(meta.len())
                .or_default()
                .push(path.to_path_buf());
        }
        return;
    }

    let Ok(entries) = fs::read_dir(path) else {
        return;
    };
    for entry in entries.flatten() {
        collect_duplicate_candidates_filtered(
            &entry.path(),
            buckets,
            min_size,
            wechat_only,
            excluded_roots,
        );
    }
}

fn collect_all_files(path: &Path) -> Vec<String> {
    let Ok(entries) = fs::read_dir(path) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            files.extend(collect_all_files(&path));
        } else {
            files.push(path.display().to_string());
        }
    }
    files
}

fn hash_file(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut reader = std::io::BufReader::new(file);
    let mut hasher = blake3::Hasher::new();
    let mut buffer = [0u8; 1024 * 1024];
    loop {
        let read = reader.read(&mut buffer).ok()?;
        if read == 0 {
            break;
        }
        hasher.update(&buffer[..read]);
    }
    Some(hasher.finalize().to_hex().to_string())
}

fn hash_file_md5(path: &Path) -> Option<String> {
    let file = fs::File::open(path).ok()?;
    let mut reader = std::io::BufReader::new(file);
    let mut context = md5::Context::new();
    let mut buffer = [0u8; 1024 * 1024];
    loop {
        let count = reader.read(&mut buffer).ok()?;
        if count == 0 {
            break;
        }
        context.consume(&buffer[..count]);
    }
    Some(format!("{:x}", context.compute()))
}

fn choose_duplicate_keep_index(paths: &[PathBuf]) -> usize {
    paths.iter()
        .enumerate()
        .max_by_key(|(_, path)| modified_epoch_seconds(path))
        .map(|(index, _)| index)
        .unwrap_or(0)
}

fn modified_epoch_seconds(path: &Path) -> u64 {
    fs::metadata(path)
        .ok()
        .and_then(|meta| meta.modified().ok())
        .and_then(|time| time.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|value| value.as_secs())
        .unwrap_or(0)
}

fn collect_matching_files<F>(path: &Path, mut predicate: F) -> Vec<String>
where
    F: FnMut(&str) -> bool,
{
    let Ok(entries) = fs::read_dir(path) else {
        return Vec::new();
    };
    let mut files = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_file() {
            if let Some(name) = path.file_name().and_then(|value| value.to_str()) {
                if predicate(name) {
                    files.push(path.display().to_string());
                }
            }
        }
    }
    files
}

fn recycle_bin_info() -> (u64, u64) {
    unsafe {
        let mut info = SHQUERYRBINFO {
            cbSize: std::mem::size_of::<SHQUERYRBINFO>() as u32,
            i64Size: 0,
            i64NumItems: 0,
        };
        if SHQueryRecycleBinW(std::ptr::null(), &mut info) == 0 {
            (info.i64Size.max(0) as u64, info.i64NumItems.max(0) as u64)
        } else {
            (0, 0)
        }
    }
}

#[derive(Deserialize)]
struct PsUninstallEntry {
    #[serde(rename = "Key")]
    key: Option<String>,
    #[serde(rename = "DisplayName")]
    display_name: Option<String>,
    #[serde(rename = "InstallLocation")]
    install_location: Option<String>,
    #[serde(rename = "DisplayIcon")]
    display_icon: Option<String>,
    #[serde(rename = "UninstallString")]
    uninstall_string: Option<String>,
}

#[derive(Clone)]
struct UninstallEntry {
    key: String,
    display_name: String,
    install_location: Option<String>,
    display_icon: Option<String>,
    uninstall_string: Option<String>,
}

#[derive(Deserialize)]
struct PsStartupEntry {
    #[serde(rename = "Key")]
    key: Option<String>,
    #[serde(rename = "Name")]
    name: Option<String>,
    #[serde(rename = "Value")]
    value: Option<String>,
}

#[derive(Clone)]
struct StartupEntry {
    key: String,
    name: String,
    value: String,
}

fn collect_uninstall_entries() -> Vec<UninstallEntry> {
    let script = r#"
$roots = @(
  'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*',
  'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*'
)
$items = foreach ($root in $roots) {
  Get-ItemProperty $root -ErrorAction SilentlyContinue | ForEach-Object {
    [pscustomobject]@{
      Key = $_.PSPath
      DisplayName = $_.DisplayName
      InstallLocation = $_.InstallLocation
      DisplayIcon = $_.DisplayIcon
      UninstallString = $_.UninstallString
    }
  }
}
$items | ConvertTo-Json -Compress -Depth 4
"#;
    parse_ps_output::<PsUninstallEntry>(script)
        .into_iter()
        .filter_map(|item| {
            Some(UninstallEntry {
                key: item.key?,
                display_name: item.display_name.unwrap_or_default(),
                install_location: clean_optional(item.install_location),
                display_icon: clean_optional(item.display_icon),
                uninstall_string: clean_optional(item.uninstall_string),
            })
        })
        .collect()
}

fn collect_startup_entries() -> Vec<StartupEntry> {
    let script = r#"
$roots = @(
  'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run',
  'HKLM:\Software\Microsoft\Windows\CurrentVersion\Run'
)
$items = foreach ($root in $roots) {
  if (Test-Path $root) {
    $props = Get-ItemProperty -Path $root -ErrorAction SilentlyContinue
    foreach ($p in $props.PSObject.Properties) {
      if ($p.Name -notlike 'PS*') {
        [pscustomobject]@{
          Key = $root
          Name = $p.Name
          Value = [string]$p.Value
        }
      }
    }
  }
}
$items | ConvertTo-Json -Compress -Depth 4
"#;
    parse_ps_output::<PsStartupEntry>(script)
        .into_iter()
        .filter_map(|item| {
            Some(StartupEntry {
                key: item.key?,
                name: item.name?,
                value: item.value.unwrap_or_default(),
            })
        })
        .collect()
}
fn parse_ps_output<T: for<'de> Deserialize<'de>>(script: &str) -> Vec<T> {
    let Ok(output) = hidden_command("powershell.exe")
        .args(["-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", script])
        .output()
    else {
        return Vec::new();
    };
    if !output.status.success() {
        return Vec::new();
    }
    let raw = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if raw.is_empty() || raw == "null" {
        return Vec::new();
    }
    let Ok(parsed) = serde_json::from_str::<serde_json::Value>(&raw) else {
        return Vec::new();
    };
    match parsed {
        serde_json::Value::Array(values) => values
            .into_iter()
            .filter_map(|value| serde_json::from_value(value).ok())
            .collect(),
        value => serde_json::from_value(value).ok().into_iter().collect(),
    }
}

fn clean_optional(value: Option<String>) -> Option<String> {
    value.and_then(|value| {
        let text = value.trim().trim_matches('"').to_string();
        if text.is_empty() { None } else { Some(text) }
    })
}

fn build_installed_tokens(entries: &[UninstallEntry]) -> HashSet<String> {
    let mut tokens = HashSet::new();
    for entry in entries {
        let normalized = normalize_name(&entry.display_name);
        if !normalized.is_empty() {
            tokens.insert(normalized);
        }
        for alias in app_alias_tokens(&entry.display_name) {
            tokens.insert(alias.to_string());
        }
    }
    tokens
}

fn app_alias_tokens(value: &str) -> Vec<&'static str> {
    let lower = value.to_ascii_lowercase();
    let mut aliases = Vec::new();
    if value.contains("微信")
        || lower.contains("wechat")
        || lower.contains("weixin")
        || lower.contains("xwechat")
    {
        aliases.extend(["wechat", "weixin", "xwechat"]);
    }
    if lower.contains("qq") || value.contains("腾讯QQ") || value.contains("腾讯 qq") || value.contains("tim") {
        aliases.extend(["qq", "tencentfiles"]);
    }
    if value.contains("企业微信") || lower.contains("wecom") || lower.contains("wxwork") {
        aliases.extend(["wecom", "wxwork"]);
    }
    if value.contains("钉钉") || lower.contains("dingtalk") {
        aliases.push("dingtalk");
    }
    if value.contains("飞书") || lower.contains("feishu") || lower.contains("lark") {
        aliases.extend(["feishu", "lark"]);
    }
    if lower.contains("wps") || value.contains("金山") || value.contains("WPS") {
        aliases.extend(["wps", "kingsoft"]);
    }
    if value.contains("百度网盘") || lower.contains("baidunetdisk") || lower.contains("baidu netdisk") {
        aliases.extend(["baidunetdisk", "baiduyun"]);
    }
    if value.contains("夸克") || lower.contains("quark") {
        aliases.extend(["quark", "quarkpan"]);
    }
    if value.contains("无畏契约") || lower.contains("valorant") || lower.contains("riot") {
        aliases.extend(["valorant", "riot", "aclos"]);
    }
    if value.contains("剪映") || lower.contains("jianying") || lower.contains("capcut") {
        aliases.extend(["jianying", "jianyingpro", "capcut"]);
    }
    if lower.contains("onedrive") {
        aliases.push("onedrive");
    }
    if lower.contains("docker") {
        aliases.push("docker");
    }
    if lower.contains("node.js") || lower.contains("nodejs") || lower == "node" {
        aliases.extend(["nodejs", "node", "npm"]);
    }
    if lower.contains("pnpm") {
        aliases.push("pnpm");
    }
    if lower.contains("yarn") {
        aliases.push("yarn");
    }
    if lower.contains("gradle") {
        aliases.push("gradle");
    }
    if lower.contains("jetbrains")
        || lower.contains("pycharm")
        || lower.contains("intellij")
        || lower.contains("webstorm")
        || lower.contains("clion")
        || lower.contains("goland")
        || lower.contains("rider")
    {
        aliases.extend(["jetbrains", "pycharm", "intellijidea", "webstorm", "clion", "goland", "rider"]);
    }
    if lower.contains("visual studio code") || lower.contains("vscode") {
        aliases.push("vscode");
    }
    if lower.contains("android studio") {
        aliases.extend(["androidstudio", "gradle"]);
    }
    if lower.contains("adobe")
        || lower.contains("photoshop")
        || lower.contains("premiere")
        || lower.contains("after effects")
        || lower.contains("lightroom")
    {
        aliases.extend(["adobe", "photoshop", "premierepro", "aftereffects", "lightroom"]);
    }
    if lower.contains("steam") {
        aliases.push("steam");
    }
    if lower.contains("epic games") || lower.contains("epicgames") {
        aliases.extend(["epicgames", "epicgameslauncher"]);
    }
    if lower.contains("unity") {
        aliases.push("unity");
    }
    if lower.contains("unreal") {
        aliases.extend(["unreal", "unrealengine"]);
    }
    if value.contains("迅雷") || lower.contains("thunder") {
        aliases.extend(["thunder", "thundernetwork"]);
    }
    if value.contains("适用于 Linux 的 Windows 子系统") || lower.contains("wsl") {
        aliases.push("wsl");
    }
    aliases
}

fn normalize_name(value: &str) -> String {
    value
        .chars()
        .filter(|ch| ch.is_ascii_alphanumeric())
        .flat_map(|ch| ch.to_lowercase())
        .collect()
}

fn matches_installed(name: &str, installed_tokens: &HashSet<String>) -> bool {
    let normalized = normalize_name(name);
    if normalized.len() < 4 {
        return true;
    }
    installed_tokens
        .iter()
        .any(|token| token == &normalized || token.contains(&normalized) || normalized.contains(token))
}

fn matches_any_installed(names: &[&str], installed_tokens: &HashSet<String>) -> bool {
    names.iter().any(|name| matches_installed(name, installed_tokens))
}

#[derive(Clone, Copy)]
enum ResidueRuleMode {
    ManualOnly,
    SafeIfUninstalled,
}

#[derive(Clone, Copy)]
struct ResidueMaintenanceRule {
    name: &'static str,
    tokens: &'static [&'static str],
    mode: ResidueRuleMode,
    hint: &'static str,
    steps: &'static str,
}

struct ResiduePathProfile {
    title: String,
    subtitle: String,
    hint: String,
    steps: String,
    can_clean_directly: bool,
    risk: RiskLevel,
    analysis_notes: Vec<String>,
}

fn residue_maintenance_rules() -> [ResidueMaintenanceRule; 17] {
    [
        ResidueMaintenanceRule {
            name: "WPS / Kingsoft",
            tokens: &["kingsoft", "wps"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "建议先检查 WPS 备份与本地缓存，再决定是否删除",
            steps: "先打开目录确认是否为备份、缓存或云文档残留。优先在 WPS 内部清理备份管理，再处理该目录。",
        },
        ResidueMaintenanceRule {
            name: "腾讯系目录",
            tokens: &["wechat", "weixin", "xwechat", "tencent files", "qq", "tim", "wecom", "wxwork"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "建议先在微信/QQ 内部迁移文件保存位置，再处理残留目录",
            steps: "如果是微信或 QQ 相关目录，先在软件的文件管理或存储管理中把保存路径迁到 D 盘，再删除已确认无用的残留目录。",
        },
        ResidueMaintenanceRule {
            name: "办公与协作软件",
            tokens: &["dingtalk", "feishu", "lark"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "建议先确认是否还有聊天记录、缓存或企业数据需要保留",
            steps: "钉钉、飞书、企业微信等目录可能包含聊天缓存、登录信息和企业配置。优先在软件内部清理，再处理残留目录。",
        },
        ResidueMaintenanceRule {
            name: "网盘与同步软件",
            tokens: &["baidunetdisk", "baiduyun", "quark", "quarkpan"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "网盘目录可能包含离线文件和同步数据，建议先人工确认",
            steps: "百度网盘、夸克网盘等目录可能包含离线文件、同步缓存和登录信息。优先在软件内部释放空间或迁移下载目录，再处理残留目录。",
        },
        ResidueMaintenanceRule {
            name: "OneDrive",
            tokens: &["onedrive"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "优先启用按需文件，不要直接删同步目录",
            steps: "先在 OneDrive 设置中启用按需文件，并对不常用文件执行“释放空间”。确认不再同步后，再处理残留目录。",
        },
        ResidueMaintenanceRule {
            name: "Riot / VALORANT",
            tokens: &["riot", "valorant", "aclos"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "建议先确认录制目录和游戏缓存是否已迁移",
            steps: "如果与 VALORANT 或无畏时刻相关，先在游戏或录制工具中修改保存路径，再处理旧目录。",
        },
        ResidueMaintenanceRule {
            name: "剪映 / CapCut",
            tokens: &["jianying", "jianyingpro", "capcut"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "建议优先按剪映专用搬移逻辑迁移到非系统盘，不要直接删草稿目录",
            steps: "剪映目录可能包含草稿、模板和缓存。优先备份整个 JianyingPro 目录，迁移到非系统盘后再用符号链接保留原路径。",
        },
        ResidueMaintenanceRule {
            name: "容器/虚拟化",
            tokens: &["docker", "wsl", "hyper-v", "virtualbox"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "建议先确认镜像和发行版是否仍在使用",
            steps: "Docker、WSL 或虚拟化相关目录可能包含镜像和数据盘，不要直接删除。先在对应工具中卸载或清理。",
        },
        ResidueMaintenanceRule {
            name: "JetBrains / IDE",
            tokens: &["jetbrains", "pycharm", "intellijidea", "webstorm", "clion", "goland", "rider", "androidstudio", "vscode"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "开发工具目录常包含插件、索引、配置和项目历史，建议先人工确认",
            steps: "IDE 目录可能包含插件、索引、配置和草稿历史。先确认软件是否仍在使用，再决定保留设置还是删除残留。",
        },
        ResidueMaintenanceRule {
            name: "Node.js 与包管理器",
            tokens: &["nodejs", "npm", "pnpm", "yarn"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "Node 包缓存可释放空间，但仍建议先人工确认",
            steps: "npm、pnpm、yarn 等目录通常是包缓存和下载缓存。若对应环境已卸载，可清理；若仍在使用，清理后会重新下载依赖。",
        },
        ResidueMaintenanceRule {
            name: "Gradle / Android Studio",
            tokens: &["gradle", "androidstudio"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "Gradle 和 Android Studio 目录常包含依赖缓存与 SDK 信息，建议先人工确认",
            steps: "Gradle、Android Studio 目录可能包含依赖缓存、索引和 SDK 配置。先确认项目和环境是否仍在使用，再处理残留目录。",
        },
        ResidueMaintenanceRule {
            name: "Unity / Unreal",
            tokens: &["unity", "unreal", "unrealengine"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "游戏开发工具目录常包含导入缓存和构建缓存，建议先人工确认",
            steps: "Unity、Unreal 目录可能包含编辑器缓存、Shader 缓存和构建缓存。先确认项目和引擎是否仍在使用，再处理残留目录。",
        },
        ResidueMaintenanceRule {
            name: "Adobe / 设计软件",
            tokens: &["adobe", "photoshop", "premierepro", "aftereffects", "lightroom", "autodesk"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "设计软件目录可能包含素材缓存、插件和用户配置，建议先人工确认",
            steps: "Adobe、Autodesk 等目录可能包含媒体缓存、插件和用户配置。先在软件内部清理缓存，再处理残留目录。",
        },
        ResidueMaintenanceRule {
            name: "游戏平台与下载器",
            tokens: &["steam", "epicgames", "epicgameslauncher", "thunder", "thundernetwork"],
            mode: ResidueRuleMode::ManualOnly,
            hint: "游戏平台和下载器目录可能包含下载记录、缓存和登录信息，建议先人工确认",
            steps: "Steam、Epic、迅雷等目录可能包含下载配置、历史任务和登录信息。优先在软件内部清理，再处理残留目录。",
        },
        ResidueMaintenanceRule {
            name: "缓存目录",
            tokens: &["cache", "caches", "gpucache", "code cache", "shadercache", "dawncache"],
            mode: ResidueRuleMode::SafeIfUninstalled,
            hint: "命中通用维护表，可在软件已卸载时直接清理",
            steps: "这是缓存类目录。若对应软件已卸载且目录长期未更新，通常可以直接移入回收站。",
        },
        ResidueMaintenanceRule {
            name: "日志与崩溃目录",
            tokens: &["logs", "log", "crash", "crashes", "crashreports", "reports"],
            mode: ResidueRuleMode::SafeIfUninstalled,
            hint: "命中通用维护表，可在软件已卸载时直接清理",
            steps: "这是日志或崩溃报告目录。若对应软件已卸载且目录长期未更新，通常可以直接移入回收站。",
        },
        ResidueMaintenanceRule {
            name: "升级与安装残留目录",
            tokens: &["update", "updater", "installer", "install", "package", "staging", "patch", "temp"],
            mode: ResidueRuleMode::SafeIfUninstalled,
            hint: "命中通用维护表，可在软件已卸载时直接清理",
            steps: "这是升级、安装或临时残留目录。若对应软件已卸载且目录长期未更新，通常可以直接移入回收站。",
        },
    ]
}

fn known_residue_guidance(name: &str) -> Option<ResidueMaintenanceRule> {
    let lower = name.to_ascii_lowercase();
    residue_maintenance_rules()
        .into_iter()
        .find(|rule| rule.tokens.iter().any(|token| lower.contains(token)))
}

fn residue_path_profile(
    path: &Path,
    relative: &str,
    installed_tokens: &HashSet<String>,
) -> Option<ResiduePathProfile> {
    let lower = relative.replace('/', "\\").to_ascii_lowercase();

    if lower.ends_with("tencent\\xwechat") || lower.contains("tencent\\xwechat\\") {
        return Some(ResiduePathProfile {
            title: "微信（新版）运行目录 xwechat".to_string(),
            subtitle: "小程序、配置、运行缓存".to_string(),
            hint: "不要直接删除整个 xwechat 目录，优先在微信内清理缓存或只处理 Cache / Temp 子目录".to_string(),
            steps: "处理步骤:\n1. 不要直接删除整个 xwechat 目录，否则可能导致小程序异常、登录状态丢失或设置重置。\n2. 先在微信里打开“设置 → 存储空间管理”清理缓存。\n3. 如需手动处理，只建议优先查看 Cache、Temp 等缓存子目录。\n4. 目录体积通常为几百 MB 到几 GB，主要来自小程序缓存。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::High,
            analysis_notes: vec![
                "识别软件: 微信（新版）".to_string(),
                "目录用途: 小程序、配置、运行缓存".to_string(),
                "空间占用: 通常几百 MB 到几 GB，主要来自小程序缓存".to_string(),
            ],
        });
    }

    if lower.ends_with("tencent\\wechat") || lower.contains("tencent\\wechat\\") {
        let has_new_wechat_sibling = path
            .parent()
            .map(|parent| parent.join("xwechat").exists())
            .unwrap_or(false);
        let current_wechat_present =
            matches_installed("wechat", installed_tokens) || matches_installed("xwechat", installed_tokens);
        let can_clean_directly = has_new_wechat_sibling || !current_wechat_present;
        let subtitle = if can_clean_directly {
            "旧版微信（3.9 及以下）配置与缓存残留，可清理"
        } else {
            "旧版微信（3.9 及以下）的配置与缓存"
        };
        let hint = if can_clean_directly {
            "已识别为旧版微信目录，满足条件时可直接清理残留"
        } else {
            "先确认当前是否仍在使用旧版微信，再决定是否清理"
        };
        let steps = if can_clean_directly {
            "处理步骤:\n1. 该目录通常属于旧版微信（3.9 及以下）的配置与缓存。\n2. 如果当前已经迁移到新版 xwechat，或微信已卸载，可直接把这个旧目录移入回收站。\n3. 清理后重新扫描，确认空间是否已释放。"
        } else {
            "处理步骤:\n1. 先确认当前是否仍在使用旧版微信。\n2. 如果已迁移到新版 xwechat 或旧版已卸载，这个目录通常可以清理。\n3. 如果不确定，先备份目录后再处理。"
        };
        let mut notes = vec![
            "识别软件: 旧版微信 WeChat".to_string(),
            "目录用途: 旧版微信（3.9 及以下）的配置与缓存".to_string(),
        ];
        if has_new_wechat_sibling {
            notes.push("检测到同级 xwechat 目录，说明当前机器大概率已存在新版微信目录".to_string());
        }
        return Some(ResiduePathProfile {
            title: "旧版微信目录 WeChat".to_string(),
            subtitle: subtitle.to_string(),
            hint: hint.to_string(),
            steps: steps.to_string(),
            can_clean_directly,
            risk: if can_clean_directly { RiskLevel::Medium } else { RiskLevel::High },
            analysis_notes: notes,
        });
    }

    if lower.ends_with("tencent\\qq") || lower.contains("tencent\\qq\\") {
        return Some(ResiduePathProfile {
            title: "腾讯 QQ 运行目录".to_string(),
            subtitle: "配置、缓存、登录信息".to_string(),
            hint: "不要直接删除整个 QQ 目录，优先在 QQ 内部清理文件和缓存".to_string(),
            steps: "处理步骤:\n1. 不要直接删除整个 QQ 运行目录。\n2. 先在 QQ 的文件管理或存储清理中迁移文件保存位置，并清理缓存和接收文件。\n3. 如果 QQ 已卸载，再把这个目录当成残留候选处理。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::High,
            analysis_notes: vec![
                "识别软件: 腾讯 QQ".to_string(),
                "目录用途: 配置、缓存、登录信息".to_string(),
            ],
        });
    }

    if lower.ends_with("tencent\\tim") || lower.contains("tencent\\tim\\") {
        return Some(ResiduePathProfile {
            title: "TIM 运行目录".to_string(),
            subtitle: "配置、缓存、登录信息".to_string(),
            hint: "不要直接删除整个 TIM 目录，优先在 TIM 内部清理文件和缓存".to_string(),
            steps: "处理步骤:\n1. 不要直接删除整个 TIM 运行目录。\n2. 先在 TIM 的文件管理中调整接收文件保存位置，并清理缓存。\n3. 如果 TIM 已卸载，再把这个目录当成残留候选处理。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::High,
            analysis_notes: vec![
                "识别软件: TIM".to_string(),
                "目录用途: 配置、缓存、登录信息".to_string(),
            ],
        });
    }

    if lower.ends_with("jianyingpro")
        || lower.contains("\\jianyingpro\\")
        || lower.contains("capcut")
    {
        let still_installed = matches_any_installed(&["jianying", "jianyingpro", "capcut"], installed_tokens);
        let subtitle = if still_installed {
            "草稿、模板、缓存与本地资源"
        } else {
            "可能是卸载后保留的草稿、模板与缓存目录"
        };
        let hint = if still_installed {
            "建议按剪映专用搬移逻辑迁移到 D 盘，并用符号链接保留原路径"
        } else {
            "如果剪映已卸载且草稿已备份，可人工确认后处理；仍建议先备份"
        };
        let mut notes = vec![
            "识别软件: 剪映 / CapCut".to_string(),
            "目录用途: 草稿、模板、缓存与本地资源".to_string(),
            "处理建议: 先完整备份 JianyingPro，再迁移到非系统盘并保留原路径链接".to_string(),
        ];
        if !still_installed {
            notes.push("当前未命中剪映安装记录，目录更像卸载后的本地残留".to_string());
        }
        return Some(ResiduePathProfile {
            title: "剪映本地目录 JianyingPro".to_string(),
            subtitle: subtitle.to_string(),
            hint: hint.to_string(),
            steps: "处理步骤:\n1. 打开 C:\\Users\\<用户名>\\AppData\\Local\\JianyingPro，先完整备份整个文件夹。\n2. 将备份复制到非系统盘，例如 D:\\Programs\\JianyingPro_backup。\n3. 以管理员身份打开命令提示符。\n4. 依次执行 rmdir /s /q \"C:\\Users\\<用户名>\\AppData\\Local\\JianyingPro\"、rmdir /s /q \"D:\\Programs\\JianyingPro\"、mklink /d \"C:\\Users\\<用户名>\\AppData\\Local\\JianyingPro\" \"D:\\Programs\\JianyingPro\"。\n5. 将最初备份的 JianyingPro 文件夹内容恢复到 D:\\Programs\\JianyingPro。\n6. 启动剪映确认草稿、素材和模板正常后，再删除备份目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::High,
            analysis_notes: notes,
        });
    }

    if lower.contains("kingsoft") || lower.contains("wps") {
        return Some(ResiduePathProfile {
            title: "WPS / 金山目录".to_string(),
            subtitle: "配置、模板、备份或缓存".to_string(),
            hint: "优先在 WPS 内部处理备份和缓存，不要直接删除整目录".to_string(),
            steps: "处理步骤:\n1. 该目录可能包含 WPS 配置、模板、备份或缓存。\n2. 优先在 WPS 内部检查备份管理和本地缓存。\n3. 如果 WPS 已卸载，再人工确认目录内容后处理残留。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::High,
            analysis_notes: vec![
                "识别软件: WPS / 金山办公".to_string(),
                "目录用途: 配置、模板、备份或缓存".to_string(),
            ],
        });
    }

    if lower.contains("docker") || lower.contains(".docker") {
        return Some(ResiduePathProfile {
            title: "Docker 数据目录".to_string(),
            subtitle: "镜像、容器配置或缓存".to_string(),
            hint: "不要直接删除 Docker 目录，先在 Docker Desktop 内清理".to_string(),
            steps: "处理步骤:\n1. Docker 目录可能包含镜像、容器配置和数据卷信息。\n2. 优先在 Docker Desktop 里执行清理或卸载。\n3. 确认 Docker 已不再使用后，再处理残留目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::High,
            analysis_notes: vec![
                "识别软件: Docker".to_string(),
                "目录用途: 镜像、容器配置或缓存".to_string(),
            ],
        });
    }

    if lower.contains("wecom") || lower.contains("wxwork") {
        return Some(ResiduePathProfile {
            title: "企业微信目录".to_string(),
            subtitle: "聊天缓存、配置或企业数据".to_string(),
            hint: "不要直接删除整个企业微信目录，优先在软件内部清理".to_string(),
            steps: "处理步骤:\n1. 企业微信目录可能包含聊天缓存、配置和企业数据。\n2. 优先在企业微信内部清理缓存并迁移文件保存位置。\n3. 如果企业微信已卸载，再人工确认后处理残留目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::High,
            analysis_notes: vec![
                "识别软件: 企业微信".to_string(),
                "目录用途: 聊天缓存、配置或企业数据".to_string(),
            ],
        });
    }

    if lower.contains("dingtalk") {
        return Some(ResiduePathProfile {
            title: "钉钉目录".to_string(),
            subtitle: "聊天缓存、配置或企业数据".to_string(),
            hint: "不要直接删除整个钉钉目录，优先在软件内部清理".to_string(),
            steps: "处理步骤:\n1. 钉钉目录可能包含聊天缓存、配置和企业数据。\n2. 优先在钉钉内部清理缓存和下载文件。\n3. 如果钉钉已卸载，再人工确认后处理残留目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::High,
            analysis_notes: vec![
                "识别软件: 钉钉".to_string(),
                "目录用途: 聊天缓存、配置或企业数据".to_string(),
            ],
        });
    }

    if lower.contains("feishu") || lower.contains("lark") {
        return Some(ResiduePathProfile {
            title: "飞书目录".to_string(),
            subtitle: "聊天缓存、配置或协作数据".to_string(),
            hint: "不要直接删除整个飞书目录，优先在软件内部清理".to_string(),
            steps: "处理步骤:\n1. 飞书目录可能包含聊天缓存、配置和协作数据。\n2. 优先在飞书内部清理缓存和下载文件。\n3. 如果飞书已卸载，再人工确认后处理残留目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::High,
            analysis_notes: vec![
                "识别软件: 飞书 / Lark".to_string(),
                "目录用途: 聊天缓存、配置或协作数据".to_string(),
            ],
        });
    }

    if lower.contains("baidunetdisk") || lower.contains("baiduyun") {
        return Some(ResiduePathProfile {
            title: "百度网盘目录".to_string(),
            subtitle: "离线文件、缓存或同步数据".to_string(),
            hint: "网盘目录可能包含离线文件和同步数据，建议先人工确认".to_string(),
            steps: "处理步骤:\n1. 百度网盘目录可能包含离线文件、缓存和同步数据。\n2. 优先在软件内部释放空间或迁移下载目录。\n3. 如果百度网盘已卸载，再人工确认后处理残留目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::High,
            analysis_notes: vec![
                "识别软件: 百度网盘".to_string(),
                "目录用途: 离线文件、缓存或同步数据".to_string(),
            ],
        });
    }

    if lower.contains("quark") || lower.contains("quarkpan") {
        return Some(ResiduePathProfile {
            title: "夸克网盘目录".to_string(),
            subtitle: "离线文件、缓存或同步数据".to_string(),
            hint: "网盘目录可能包含离线文件和同步数据，建议先人工确认".to_string(),
            steps: "处理步骤:\n1. 夸克目录可能包含离线文件、缓存和同步数据。\n2. 优先在夸克内部释放空间或迁移下载目录。\n3. 如果夸克已卸载，再人工确认后处理残留目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::High,
            analysis_notes: vec![
                "识别软件: 夸克 / 夸克网盘".to_string(),
                "目录用途: 离线文件、缓存或同步数据".to_string(),
            ],
        });
    }

    if lower.contains("npm-cache") || lower.contains("\\npm\\cache") || lower.contains("\\npm-cache\\") {
        let can_clean_directly = !matches_any_installed(&["nodejs", "npm"], installed_tokens);
        return Some(ResiduePathProfile {
            title: "npm 缓存目录".to_string(),
            subtitle: if can_clean_directly {
                "Node.js 包缓存残留，可清理"
            } else {
                "Node.js 包缓存"
            }
            .to_string(),
            hint: if can_clean_directly {
                "已识别为 npm 缓存，在 Node.js 环境已移除时可直接清理"
            } else {
                "清理 npm 缓存会释放空间，但后续安装依赖时需要重新下载"
            }
            .to_string(),
            steps: "处理步骤:\n1. 这是 npm 的包缓存目录。\n2. 如果 Node.js 环境已卸载，可直接把它当成残留清理。\n3. 如果仍在使用 Node.js，清理后会重新下载依赖，但不会影响源码项目。".to_string(),
            can_clean_directly,
            risk: if can_clean_directly { RiskLevel::Low } else { RiskLevel::Medium },
            analysis_notes: vec![
                "识别软件: npm / Node.js".to_string(),
                "目录用途: 包缓存与下载缓存".to_string(),
            ],
        });
    }

    if lower.contains("pnpm-store") || lower.contains(".pnpm-store") || lower.contains("pnpm\\store") {
        let can_clean_directly = !matches_any_installed(&["pnpm", "nodejs"], installed_tokens);
        return Some(ResiduePathProfile {
            title: "pnpm 缓存目录".to_string(),
            subtitle: if can_clean_directly {
                "pnpm 依赖缓存残留，可清理"
            } else {
                "pnpm 依赖缓存"
            }
            .to_string(),
            hint: if can_clean_directly {
                "已识别为 pnpm 缓存，在 Node.js / pnpm 环境已移除时可直接清理"
            } else {
                "清理 pnpm 缓存会释放空间，但后续安装依赖时需要重新下载"
            }
            .to_string(),
            steps: "处理步骤:\n1. 这是 pnpm 的依赖缓存目录。\n2. 如果 Node.js / pnpm 环境已卸载，可直接把它当成残留清理。\n3. 如果仍在使用，清理后会重新下载依赖，但不会影响源码项目。".to_string(),
            can_clean_directly,
            risk: if can_clean_directly { RiskLevel::Low } else { RiskLevel::Medium },
            analysis_notes: vec![
                "识别软件: pnpm".to_string(),
                "目录用途: 依赖缓存与下载缓存".to_string(),
            ],
        });
    }

    if lower.contains(".gradle") || lower.contains("gradle\\caches") {
        let can_clean_directly = !matches_any_installed(&["gradle", "androidstudio"], installed_tokens);
        return Some(ResiduePathProfile {
            title: "Gradle 缓存目录".to_string(),
            subtitle: if can_clean_directly {
                "Gradle / Android Studio 缓存残留，可清理"
            } else {
                "Gradle / Android Studio 缓存"
            }
            .to_string(),
            hint: if can_clean_directly {
                "已识别为 Gradle 缓存，在开发环境已移除时可直接清理"
            } else {
                "清理 Gradle 缓存会释放空间，但后续构建时需要重新下载依赖"
            }
            .to_string(),
            steps: "处理步骤:\n1. 这是 Gradle 或 Android Studio 的依赖缓存目录。\n2. 如果开发环境已卸载，可直接把它当成残留清理。\n3. 如果仍在使用，清理后会重新下载依赖并重建缓存。".to_string(),
            can_clean_directly,
            risk: if can_clean_directly { RiskLevel::Low } else { RiskLevel::Medium },
            analysis_notes: vec![
                "识别软件: Gradle / Android Studio".to_string(),
                "目录用途: 依赖缓存、索引和构建缓存".to_string(),
            ],
        });
    }

    if lower == "code" || lower.starts_with("code\\") || lower.contains("microsoft vscode") {
        return Some(ResiduePathProfile {
            title: "VS Code 目录".to_string(),
            subtitle: "插件、配置、缓存或工作区历史".to_string(),
            hint: "VS Code 目录常包含插件和配置，建议先人工确认".to_string(),
            steps: "处理步骤:\n1. 该目录可能包含 VS Code 插件、配置、缓存和工作区历史。\n2. 如果软件仍在使用，不建议直接删除整个目录。\n3. 如果 VS Code 已卸载，可先备份设置，再处理残留目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::Medium,
            analysis_notes: vec![
                "识别软件: Visual Studio Code".to_string(),
                "目录用途: 插件、配置、缓存或工作区历史".to_string(),
            ],
        });
    }

    if lower.contains("unity") {
        return Some(ResiduePathProfile {
            title: "Unity 目录".to_string(),
            subtitle: "编辑器缓存、导入缓存或配置".to_string(),
            hint: "Unity 目录可能包含编辑器缓存和导入缓存，建议先人工确认".to_string(),
            steps: "处理步骤:\n1. Unity 目录可能包含编辑器缓存、导入缓存和用户配置。\n2. 如果 Unity 仍在使用，不建议直接删除整个目录。\n3. 如果 Unity 已卸载，可先确认是否还有项目依赖，再处理残留目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::Medium,
            analysis_notes: vec![
                "识别软件: Unity".to_string(),
                "目录用途: 编辑器缓存、导入缓存或配置".to_string(),
            ],
        });
    }

    if lower.contains("unrealengine") || lower.contains("unreal") {
        return Some(ResiduePathProfile {
            title: "Unreal Engine 目录".to_string(),
            subtitle: "Shader 缓存、派生数据或配置".to_string(),
            hint: "Unreal 目录可能包含 Shader 缓存和派生数据，建议先人工确认".to_string(),
            steps: "处理步骤:\n1. Unreal 目录可能包含 Shader 缓存、派生数据和配置。\n2. 如果 Unreal 仍在使用，不建议直接删除整个目录。\n3. 如果 Unreal 已卸载，可先确认是否还有项目依赖，再处理残留目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::Medium,
            analysis_notes: vec![
                "识别软件: Unreal Engine".to_string(),
                "目录用途: Shader 缓存、派生数据或配置".to_string(),
            ],
        });
    }

    if lower.contains("jetbrains")
        || lower.contains("pycharm")
        || lower.contains("intellijidea")
        || lower.contains("webstorm")
        || lower.contains("clion")
        || lower.contains("goland")
        || lower.contains("rider")
        || lower.contains("androidstudio")
    {
        return Some(ResiduePathProfile {
            title: "JetBrains / IDE 目录".to_string(),
            subtitle: "配置、插件、索引或缓存".to_string(),
            hint: "开发工具目录常包含插件和配置，建议先人工确认".to_string(),
            steps: "处理步骤:\n1. 该目录可能包含 IDE 配置、插件、索引和历史缓存。\n2. 如果软件仍在使用，不建议直接删除整个目录。\n3. 如果软件已卸载，可先备份设置，再处理残留目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::Medium,
            analysis_notes: vec![
                "识别软件: JetBrains / 开发工具".to_string(),
                "目录用途: 配置、插件、索引或缓存".to_string(),
            ],
        });
    }

    if lower.contains("adobe")
        || lower.contains("photoshop")
        || lower.contains("premiere")
        || lower.contains("aftereffects")
        || lower.contains("lightroom")
        || lower.contains("autodesk")
    {
        return Some(ResiduePathProfile {
            title: "设计软件目录".to_string(),
            subtitle: "媒体缓存、插件或用户配置".to_string(),
            hint: "设计软件目录常包含媒体缓存和插件，建议先人工确认".to_string(),
            steps: "处理步骤:\n1. Adobe、Autodesk 等目录可能包含媒体缓存、插件和用户配置。\n2. 优先在软件内部清理缓存。\n3. 如果软件已卸载，再人工确认后处理残留目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::Medium,
            analysis_notes: vec![
                "识别软件: Adobe / Autodesk / 设计软件".to_string(),
                "目录用途: 媒体缓存、插件或用户配置".to_string(),
            ],
        });
    }

    if lower.contains("steam") || lower.contains("epicgames") || lower.contains("epic games") {
        return Some(ResiduePathProfile {
            title: "游戏平台目录".to_string(),
            subtitle: "下载配置、缓存或登录信息".to_string(),
            hint: "游戏平台目录可能保留下载和登录信息，建议先人工确认".to_string(),
            steps: "处理步骤:\n1. Steam、Epic 等目录可能包含下载配置、缓存和登录信息。\n2. 优先在平台客户端内执行清理。\n3. 如果平台已卸载，再处理残留目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::Medium,
            analysis_notes: vec![
                "识别软件: Steam / Epic Games".to_string(),
                "目录用途: 下载配置、缓存或登录信息".to_string(),
            ],
        });
    }

    if lower.contains("thunder") || lower.contains("thundernetwork") {
        return Some(ResiduePathProfile {
            title: "迅雷目录".to_string(),
            subtitle: "下载配置、缓存或历史任务".to_string(),
            hint: "迅雷目录可能包含历史任务和下载配置，建议先人工确认".to_string(),
            steps: "处理步骤:\n1. 迅雷目录可能包含下载配置、历史任务和缓存。\n2. 优先在迅雷内部清理下载记录和缓存。\n3. 如果迅雷已卸载，再处理残留目录。".to_string(),
            can_clean_directly: false,
            risk: RiskLevel::Medium,
            analysis_notes: vec![
                "识别软件: 迅雷".to_string(),
                "目录用途: 下载配置、缓存或历史任务".to_string(),
            ],
        });
    }

    None
}

fn is_known_safe_vendor(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "microsoft"
            | "packages"
            | "package cache"
            | "temp"
            | "connecteddevicesplatform"
            | "crashdumps"
            | "d3dscache"
            | "nvidia"
            | "amd"
            | "google"
            | "mozilla"
            | "docker"
            | "wsl"
            | "microsoftedge"
            | "comms"
            | "fonts"
    )
}

fn is_older_than(time: Option<SystemTime>, days: u64) -> bool {
    let Some(time) = time else {
        return false;
    };
    SystemTime::now()
        .duration_since(time)
        .map(|value| value >= DAY.saturating_mul(days as u32))
        .unwrap_or(false)
}

fn extract_file_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Some(rest) = trimmed.strip_prefix('"') {
        let end = rest.find('"')?;
        return Some(rest[..end].to_string());
    }
    let lower = trimmed.to_ascii_lowercase();
    for needle in [".exe", ".dll", ".ico", ".bat", ".cmd", ".msi"] {
        if let Some(index) = lower.find(needle) {
            return Some(trimmed[..index + needle.len()].trim().to_string());
        }
    }
    trimmed
        .split_whitespace()
        .next()
        .map(|value| value.trim_matches('"').to_string())
}

fn extension_label(path: &Path) -> String {
    path.extension()
        .and_then(|value| value.to_str())
        .filter(|value| !value.is_empty())
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_else(|| "(无扩展名)".to_string())
}

fn is_wechat_duplicate_file(path: &Path) -> bool {
    let ext = path
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_default();
    matches!(
        ext.as_str(),
        "jpg"
            | "jpeg"
            | "png"
            | "gif"
            | "bmp"
            | "webp"
            | "heic"
            | "mp4"
            | "mov"
            | "avi"
            | "mkv"
            | "m4v"
            | "flv"
            | "wmv"
            | "doc"
            | "docx"
            | "xls"
            | "xlsx"
            | "ppt"
            | "pptx"
            | "pdf"
            | "zip"
            | "rar"
            | "7z"
            | "txt"
    )
}

fn wechat_file_category(path: &Path) -> &'static str {
    match path
        .extension()
        .and_then(|value| value.to_str())
        .map(|value| value.to_ascii_lowercase())
        .unwrap_or_default()
        .as_str()
    {
        "jpg" | "jpeg" | "png" | "gif" | "bmp" | "webp" | "heic" => "图片",
        "mp4" | "mov" | "avi" | "mkv" | "m4v" | "flv" | "wmv" => "视频",
        _ => "文件",
    }
}

fn analyze_file_path(path: &Path, size_bytes: u64) -> Vec<String> {
    let mut lines = Vec::new();
    lines.push(format!("扩展名: {}", extension_label(path)));
    if let Some(parent) = path.parent() {
        lines.push(format!("所在目录: {}", parent.display()));
    }
    lines.push(format!("大小: {}", format_bytes(size_bytes)));
    if let Ok(meta) = fs::metadata(path) {
        if let Some(text) = modified_age_text(meta.modified().ok()) {
            lines.push(text);
        }
    }
    lines
}

fn analyze_directory_path(path: &Path) -> Vec<String> {
    if !path.exists() {
        return vec!["目标路径当前不存在".to_string()];
    }
    let Ok(entries) = fs::read_dir(path) else {
        return vec!["目录无法访问，可能需要更高权限".to_string()];
    };

    let mut file_count = 0usize;
    let mut dir_count = 0usize;
    let mut children = Vec::new();

    for entry in entries.flatten() {
        let child = entry.path();
        let Ok(meta) = fs::symlink_metadata(&child) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let size = if meta.is_dir() {
            dir_count += 1;
            dir_size_limited(&child, 2)
        } else {
            file_count += 1;
            meta.len()
        };
        if size == 0 {
            continue;
        }
        let name = child
            .file_name()
            .and_then(|value| value.to_str())
            .map(|value| value.to_string())
            .unwrap_or_else(|| child.display().to_string());
        children.push((name, size));
    }

    children.sort_by(|left, right| right.1.cmp(&left.1));
    children.truncate(ANALYSIS_CHILD_LIMIT);

    let mut lines = vec![format!("直接子项: {} 个文件夹, {} 个文件", dir_count, file_count)];
    if let Ok(meta) = fs::metadata(path) {
        if let Some(text) = modified_age_text(meta.modified().ok()) {
            lines.push(text);
        }
    }
    for (name, size) in children {
        lines.push(format!("子项: {name} ({})", format_bytes(size)));
    }
    lines
}

fn modified_age_text(time: Option<SystemTime>) -> Option<String> {
    let time = time?;
    let age = SystemTime::now().duration_since(time).ok()?;
    Some(format!("最近修改: {} 天前", age.as_secs() / DAY.as_secs()))
}

fn map_to_summary_entries(values: HashMap<String, SummaryCounter>, limit: usize) -> Vec<SummaryEntry> {
    let mut entries = values
        .into_iter()
        .map(|(label, counter)| SummaryEntry {
            label,
            size_bytes: counter.size_bytes,
            count: counter.count,
        })
        .collect::<Vec<_>>();
    entries.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    entries.truncate(limit);
    entries
}

fn root_totals_to_summary_entries(values: HashMap<String, u64>, limit: usize) -> Vec<SummaryEntry> {
    let mut entries = values
        .into_iter()
        .map(|(label, size_bytes)| SummaryEntry {
            label,
            size_bytes,
            count: 1,
        })
        .collect::<Vec<_>>();
    entries.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    entries.truncate(limit);
    entries
}

fn large_directory_summary(items: &[Item], fallback_roots: &HashMap<String, u64>) -> Vec<SummaryEntry> {
    let mut buckets = HashMap::<String, SummaryEntry>::new();
    for item in items
        .iter()
        .filter(|item| matches!(item.kind, ItemKind::LargeDirectory | ItemKind::Hotspot))
    {
        let label = if item.title.trim().is_empty() {
            Path::new(&item.target)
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
    let mut entries = buckets.into_values().collect::<Vec<_>>();
    if entries.is_empty() {
        return root_totals_to_summary_entries(fallback_roots.clone(), 5);
    }
    entries.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    entries.truncate(5);
    entries
}

pub fn refresh_item(item: &Item) -> Option<Item> {
    let mut updated = item.clone();

    match updated.clean_target {
        CleanTarget::RecycleBin => {
            let (size, count) = recycle_bin_info();
            updated.size_bytes = size;
            updated.subtitle = format!("{count} 个项目");
            updated.can_clean = size > 0;
            updated.analysis_lines = vec![
                format!("当前回收站项目: {count}"),
                if size == 0 {
                    "回收站已清空".to_string()
                } else {
                    "如果有误删风险，建议先手动打开回收站确认".to_string()
                },
            ];
            return Some(updated);
        }
        CleanTarget::RecycleSet(_) => return None,
        _ => {}
    }

    if matches!(updated.kind, ItemKind::RegistryIssue) {
        return Some(updated);
    }

    let path = PathBuf::from(&updated.target);
    if !path.exists() {
        return match updated.kind {
            ItemKind::SystemBucket => {
                updated.size_bytes = 0;
                updated.can_clean = false;
                updated.analysis_lines = vec!["目标已不存在或已被处理".to_string()];
                Some(updated)
            }
            _ => None,
        };
    }

    updated.size_bytes = path_size(&path);
    updated.analysis_lines = analyze_path(&path);
    updated.can_open = true;
    updated.can_clean = match &updated.clean_target {
        CleanTarget::None => false,
        CleanTarget::RecycleBin => updated.size_bytes > 0,
        CleanTarget::RecyclePath(_) => updated.size_bytes > 0,
        CleanTarget::FileSet(paths) => paths.iter().any(|path| Path::new(path).exists()),
        CleanTarget::RecycleSet(paths) => paths.iter().any(|path| Path::new(path).exists()),
        CleanTarget::FolderContents(paths) => paths.iter().any(|path| Path::new(path).exists()),
    };

    if updated.size_bytes == 0
        && matches!(
            updated.kind,
            ItemKind::LargeFile
                | ItemKind::LargeDirectory
                | ItemKind::DuplicateGroup
                | ItemKind::Hotspot
                | ItemKind::ResidueDirectory
                | ItemKind::ResidueFile
        )
    {
        return None;
    }

    Some(updated)
}

pub fn clean_target(target: &CleanTarget) -> Result<String, String> {
    match target {
        CleanTarget::None => Err("当前项目只提供手动处理建议。".to_string()),
        CleanTarget::RecycleBin => unsafe {
            crate::shell::empty_recycle_bin()?;
            Ok("已清空回收站。".to_string())
        },
        CleanTarget::RecyclePath(path) => unsafe {
            crate::shell::recycle_path(path)?;
            Ok(format!("已移入回收站: {path}"))
        },
        CleanTarget::FileSet(paths) => {
            let mut removed = 0usize;
            for path in paths {
                if delete_path(Path::new(path)).is_ok() {
                    removed += 1;
                }
            }
            Ok(format!("已尝试清理 {removed} 个文件。"))
        }
        CleanTarget::RecycleSet(paths) => {
            let mut removed = 0usize;
            for path in paths {
                unsafe {
                    if crate::shell::recycle_path(path).is_ok() {
                        removed += 1;
                    }
                }
            }
            Ok(format!("已移入回收站 {removed} 个重复副本。"))
        }
        CleanTarget::FolderContents(paths) => {
            let mut removed = 0usize;
            for path in paths {
                let Ok(entries) = fs::read_dir(path) else {
                    continue;
                };
                for entry in entries.flatten() {
                    if delete_path(&entry.path()).is_ok() {
                        removed += 1;
                    }
                }
            }
            Ok(format!("已尝试清理 {removed} 个项目。"))
        }
    }
}

fn delete_path(path: &Path) -> Result<(), String> {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return Ok(());
    };
    if meta.is_dir() {
        fs::remove_dir_all(path).map_err(|err| err.to_string())
    } else {
        fs::remove_file(path).map_err(|err| err.to_string())
    }
}
