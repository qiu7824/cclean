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
const DUPLICATE_MIN_SIZE: u64 = 16 * 1024 * 1024;
const DUPLICATE_MAX_GROUPS: usize = 60;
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

#[derive(Clone)]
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
    pub residue_items: Vec<Item>,
    pub system_total: u64,
    pub app_total: u64,
    pub large_total: u64,
    pub duplicate_total: u64,
    pub residue_total: u64,
    pub hotspot_count: usize,
    pub app_item_count: usize,
    pub registry_issue_count: usize,
    pub duplicate_group_count: usize,
    pub system_safe_count: usize,
    pub large_file_count: usize,
    pub large_file_count_1g: usize,
    pub large_ext_summary: Vec<SummaryEntry>,
    pub large_dir_summary: Vec<SummaryEntry>,
}

struct LargeScanRoot {
    label: &'static str,
    path: PathBuf,
}

struct LargeScanResult {
    items: Vec<Item>,
    total_bytes: u64,
    large_file_count: usize,
    large_file_count_1g: usize,
    ext_summary: Vec<SummaryEntry>,
    dir_summary: Vec<SummaryEntry>,
}

#[derive(Default)]
struct SummaryCounter {
    size_bytes: u64,
    count: usize,
}

#[derive(Default)]
struct LargeContext {
    files: Vec<Item>,
    directories: Vec<Item>,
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

    emit_progress(&mut progress, 76, "分析重复文件...");
    let duplicate_items = scan_duplicate_items(&mut progress);

    emit_progress(&mut progress, 84, "扫描卸载残留...");
    let residue_items = scan_residue_items(&mut progress);

    emit_progress(&mut progress, 100, "扫描完成");

    Ok(Snapshot {
        system_total: system_items.iter().map(|item| item.size_bytes).sum(),
        app_total: app_items.iter().map(|item| item.size_bytes).sum(),
        large_total: large.total_bytes,
        duplicate_total: duplicate_items.iter().map(|item| item.size_bytes).sum(),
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
        system_safe_count: system_items.iter().filter(|item| item.can_clean).count(),
        large_file_count: large.large_file_count,
        large_file_count_1g: large.large_file_count_1g,
        large_ext_summary: large.ext_summary,
        large_dir_summary: large.dir_summary,
        system_items,
        app_items,
        large_items: large.items,
        duplicate_items,
        residue_items,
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
            action_hint: "如果不用休眠，可关闭后释放空间".to_string(),
            manual_steps: "设置教程:\n1. 开始菜单搜索 cmd。\n2. 右键“命令提示符”，选择“以管理员身份运行”。\n3. 输入 powercfg -h off 并回车。\n4. 如需恢复休眠，执行 powercfg -h on。".to_string(),
            analysis_lines: analyze_file_path(&hiberfil, size),
        });
    }

    let pagefile = PathBuf::from(r"C:\pagefile.sys");
    if pagefile.exists() {
        let size = file_size(&pagefile);
        items.push(Item {
            title: "虚拟内存 pagefile.sys".to_string(),
            subtitle: "可迁移到其他盘，不建议直接关闭".to_string(),
            target: pagefile.display().to_string(),
            size_bytes: size,
            kind: ItemKind::SystemBucket,
            risk: RiskLevel::Medium,
            can_open: true,
            can_clean: false,
            clean_target: CleanTarget::None,
            action_hint: "优先迁移到其他盘，不建议直接删除".to_string(),
            manual_steps: "设置教程:\n1. 右键“此电脑” > 属性 > 高级系统设置。\n2. 在“高级”页签进入 性能 > 设置 > 高级。\n3. 打开“虚拟内存”更改。\n4. 取消“自动管理所有驱动器分页文件大小”。\n5. 选中 C 盘设为“无分页文件”，再到 D 盘或其他盘设置“自定义大小”。\n6. 点击设置并重启电脑生效。".to_string(),
            analysis_lines: analyze_file_path(&pagefile, size),
        });
    }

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
    let root_count = roots.len().max(1);

    for (index, root) in roots.iter().enumerate() {
        let stage = 30 + (index as u8 * 42 / root_count as u8);
        emit_progress(progress, stage, format!("分析大文件: {}", root.label));
        let total = scan_large_tree(&root.path, 0, 3, &mut ctx);
        root_totals.insert(root.label.to_string(), total);
    }

    emit_progress(progress, 74, "分析热点目录...");
    let mut items = detect_hotspots();
    items.extend(ctx.directories);
    items.extend(ctx.files);
    items.sort_by(|left, right| right.size_bytes.cmp(&left.size_bytes));
    items.truncate(100);

    LargeScanResult {
        items,
        total_bytes: root_totals.values().copied().sum(),
        large_file_count: ctx.large_file_count,
        large_file_count_1g: ctx.large_file_count_1g,
        ext_summary: map_to_summary_entries(ctx.ext_totals, 5),
        dir_summary: root_totals_to_summary_entries(root_totals, 5),
    }
}

fn scan_duplicate_items<F>(progress: &mut F) -> Vec<Item>
where
    F: FnMut(u8, String),
{
    let roots = duplicate_scan_roots();
    let mut buckets = HashMap::<u64, Vec<PathBuf>>::new();
    let root_count = roots.len().max(1);

    for (index, root) in roots.iter().enumerate() {
        let stage = 76 + (index as u8 * 3 / root_count as u8);
        emit_progress(progress, stage, format!("收集重复文件候选: {}", root.label));
        collect_duplicate_candidates(&root.path, &mut buckets);
    }

    let mut size_groups = buckets
        .into_iter()
        .filter(|(_, paths)| paths.len() >= 2)
        .collect::<Vec<_>>();
    size_groups.sort_by(|left, right| right.0.cmp(&left.0));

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

    let Ok(entries) = fs::read_dir(path) else {
        return 0;
    };
    let mut total = 0u64;
    for entry in entries.flatten() {
        total = total.saturating_add(scan_large_tree(&entry.path(), depth + 1, max_depth, ctx));
    }

    if depth <= max_depth && total >= LARGE_DIR_THRESHOLD {
        let key = path.display().to_string();
        if ctx.seen.insert(format!("dir:{key}")) {
            let title = path
                .file_name()
                .and_then(|value| value.to_str())
                .unwrap_or(key.as_str())
                .to_string();
            ctx.directories.push(Item {
                title,
                subtitle: "大目录聚合".to_string(),
                target: key,
                size_bytes: total,
                kind: ItemKind::LargeDirectory,
                risk: RiskLevel::Medium,
                can_open: true,
                can_clean: false,
                clean_target: CleanTarget::None,
                action_hint: "建议先打开目录，按子项确认后再删除".to_string(),
                manual_steps: "目录类结果第一版默认不自动删除，请先检查内部的大文件或子目录。".to_string(),
                analysis_lines: analyze_directory_path(path),
            });
        }
    }
    total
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

fn hotspot_rules() -> [HotspotRule; 11] {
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
    build_hotspot_items(true)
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
    let mut analysis = analyze_directory_path(path);
    analysis.insert(0, format!("发现位置: {label}"));
    if depth > 0 {
        analysis.insert(1, format!("子目录候选: {relative}"));
    }
    if let Some((rule_name, _, _)) = guide {
        analysis.insert(2.min(analysis.len()), format!("命中规则: {rule_name}"));
    }
    analysis.push("仅作为候选目录，需要人工确认后处理".to_string());

    items.push(Item {
        title: format!("残留目录候选: {relative}"),
        subtitle: if depth == 0 {
            "长期未更新且体积较大".to_string()
        } else {
            "Roaming/Local 下的旧子目录".to_string()
        },
        target: key,
        size_bytes: size,
        kind: ItemKind::ResidueDirectory,
        risk: RiskLevel::High,
        can_open: true,
        can_clean: false,
        clean_target: CleanTarget::None,
        action_hint: guide
            .map(|(_, hint, _)| hint)
            .unwrap_or("建议先确认软件已卸载，再手动处理")
            .to_string(),
        manual_steps: guide
            .map(|(_, _, steps)| steps)
            .unwrap_or("这是候选目录，不一定可以直接删除。建议先查看目录内容，确认软件已卸载且没有用户数据后再处理。")
            .to_string(),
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
    if depth < 2 {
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
        for (label, name) in [
            ("下载", "Downloads"),
            ("桌面", "Desktop"),
            ("文档", "Documents"),
            ("视频", "Videos"),
            ("AppData Local", "AppData\\Local"),
            ("AppData Roaming", "AppData\\Roaming"),
        ] {
            let path = home.join(name);
            if path.exists() {
                roots.push(LargeScanRoot { label, path });
            }
        }
    }
    if let Ok(one_drive) = env::var("OneDrive") {
        let path = PathBuf::from(one_drive);
        if path.exists() {
            roots.push(LargeScanRoot { label: "OneDrive", path });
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
            ("图片", "Pictures"),
            ("视频", "Videos"),
        ] {
            let path = home.join(name);
            if path.exists() {
                roots.push(LargeScanRoot { label, path });
            }
        }
    }
    if let Ok(one_drive) = env::var("OneDrive") {
        let path = PathBuf::from(one_drive);
        if path.exists() {
            roots.push(LargeScanRoot {
                label: "OneDrive",
                path,
            });
        }
    }
    roots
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

fn collect_duplicate_candidates(path: &Path, buckets: &mut HashMap<u64, Vec<PathBuf>>) {
    let Ok(meta) = fs::symlink_metadata(path) else {
        return;
    };
    if meta.file_type().is_symlink() {
        return;
    }
    if meta.is_file() {
        if meta.len() >= DUPLICATE_MIN_SIZE {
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
        collect_duplicate_candidates(&entry.path(), buckets);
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
    }
    tokens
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

fn known_residue_guidance(name: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let lower = name.to_ascii_lowercase();
    if lower.contains("kingsoft") || lower.contains("wps") {
        return Some((
            "WPS / Kingsoft",
            "建议先检查 WPS 备份与本地缓存，再决定是否删除",
            "先打开目录确认是否为备份、缓存或云文档残留。优先在 WPS 内部清理备份管理，再处理该目录。",
        ));
    }
    if lower.contains("tencent") || lower.contains("wechat") || lower.contains("weixin") {
        return Some((
            "腾讯系目录",
            "建议先在微信/QQ 内部迁移文件保存位置，再处理残留目录",
            "如果是微信或 QQ 相关目录，先在软件的文件管理或存储管理中把保存路径迁到 D 盘，再删除已确认无用的残留目录。",
        ));
    }
    if lower.contains("onedrive") {
        return Some((
            "OneDrive",
            "优先启用按需文件，不要直接删同步目录",
            "先在 OneDrive 设置中启用按需文件，并对不常用文件执行“释放空间”。确认不再同步后，再处理残留目录。",
        ));
    }
    if lower.contains("riot") || lower.contains("valorant") || lower.contains("aclos") {
        return Some((
            "Riot / VALORANT",
            "建议先确认录制目录和游戏缓存是否已迁移",
            "如果与 VALORANT 或无畏时刻相关，先在游戏或录制工具中修改保存路径，再处理旧目录。",
        ));
    }
    if lower.contains("docker") || lower.contains("wsl") {
        return Some((
            "容器/虚拟化",
            "建议先确认镜像和发行版是否仍在使用",
            "Docker、WSL 或虚拟化相关目录可能包含镜像和数据盘，不要直接删除。先在对应工具中卸载或清理。",
        ));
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
            dir_size(&child)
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
