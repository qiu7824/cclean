use std::env;
use std::fs;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::ptr;

use windows_sys::Win32::Foundation::GlobalFree;
use windows_sys::Win32::System::DataExchange::{
    CloseClipboard, EmptyClipboard, OpenClipboard, SetClipboardData,
};
use windows_sys::Win32::System::Memory::{GMEM_MOVEABLE, GlobalAlloc, GlobalLock, GlobalUnlock};
use windows_sys::Win32::System::Ole::CF_UNICODETEXT;
use windows_sys::Win32::UI::Shell::{
    FO_DELETE, FOF_ALLOWUNDO, FOF_NOCONFIRMATION, FOF_NOERRORUI, FOF_SILENT, SHERB_NOCONFIRMATION,
    SHERB_NOPROGRESSUI, SHERB_NOSOUND, SHEmptyRecycleBinW, SHFILEOPSTRUCTW, SHFileOperationW,
    ShellExecuteW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::SW_SHOWNORMAL;

use crate::ui_base::to_wide;

const CREATE_NO_WINDOW_FLAG: u32 = 0x08000000;

pub fn hidden_command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.creation_flags(CREATE_NO_WINDOW_FLAG);
    cmd
}

pub unsafe fn open_path(path: &str) {
    let op = to_wide("open");
    let file = to_wide(path);
    ShellExecuteW(
        std::ptr::null_mut(),
        op.as_ptr(),
        file.as_ptr(),
        std::ptr::null(),
        std::ptr::null(),
        SW_SHOWNORMAL,
    );
}

pub unsafe fn open_parent(path: &str) {
    let p = Path::new(path);
    if p.is_dir() {
        open_path(path);
    } else if let Some(parent) = p.parent().and_then(|v| v.to_str()) {
        open_path(parent);
    }
}

pub unsafe fn recycle_path(path: &str) -> Result<(), String> {
    let mut wide = to_wide(path);
    wide.push(0);
    let mut op = SHFILEOPSTRUCTW {
        hwnd: std::ptr::null_mut(),
        wFunc: FO_DELETE,
        pFrom: wide.as_ptr(),
        pTo: std::ptr::null(),
        fFlags: (FOF_ALLOWUNDO | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_SILENT) as u16,
        fAnyOperationsAborted: 0,
        hNameMappings: std::ptr::null_mut(),
        lpszProgressTitle: std::ptr::null(),
    };
    let code = SHFileOperationW(&mut op);
    if code == 0 {
        Ok(())
    } else {
        Err(format!("SHFileOperationW failed: {code}"))
    }
}

pub unsafe fn empty_recycle_bin() -> Result<(), String> {
    let code = SHEmptyRecycleBinW(
        std::ptr::null_mut(),
        std::ptr::null(),
        SHERB_NOCONFIRMATION | SHERB_NOPROGRESSUI | SHERB_NOSOUND,
    );
    if code == 0 {
        Ok(())
    } else {
        Err(format!("SHEmptyRecycleBinW failed: {code}"))
    }
}

pub unsafe fn copy_text(text: &str) -> Result<(), String> {
    let mut wide = to_wide(text);
    let bytes = wide.len().saturating_mul(std::mem::size_of::<u16>());
    let handle = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if handle.is_null() {
        return Err("GlobalAlloc failed".to_string());
    }

    let locked = GlobalLock(handle) as *mut u16;
    if locked.is_null() {
        GlobalFree(handle);
        return Err("GlobalLock failed".to_string());
    }

    ptr::copy_nonoverlapping(wide.as_mut_ptr(), locked, wide.len());
    GlobalUnlock(handle);

    if OpenClipboard(std::ptr::null_mut()) == 0 {
        GlobalFree(handle);
        return Err("OpenClipboard failed".to_string());
    }

    if EmptyClipboard() == 0 {
        CloseClipboard();
        GlobalFree(handle);
        return Err("EmptyClipboard failed".to_string());
    }

    if SetClipboardData(CF_UNICODETEXT as u32, handle).is_null() {
        CloseClipboard();
        GlobalFree(handle);
        return Err("SetClipboardData failed".to_string());
    }

    CloseClipboard();
    Ok(())
}

pub unsafe fn choose_folder(initial: Option<&str>, title: &str) -> Result<Option<String>, String> {
    let initial_script = initial
        .filter(|value| !value.trim().is_empty())
        .map(|value| {
            format!(
                "if (Test-Path -LiteralPath '{value}') {{ $dialog.SelectedPath = '{value}' }}; ",
                value = escape_ps_path(value)
            )
        })
        .unwrap_or_default();
    let script = format!(
        "[Console]::OutputEncoding = [System.Text.Encoding]::UTF8; \
         [System.Threading.Thread]::CurrentThread.CurrentUICulture = [System.Globalization.CultureInfo]::GetCultureInfo('zh-CN'); \
         [System.Threading.Thread]::CurrentThread.CurrentCulture = [System.Globalization.CultureInfo]::GetCultureInfo('zh-CN'); \
         Add-Type -AssemblyName System.Windows.Forms; \
         [System.Windows.Forms.Application]::EnableVisualStyles(); \
         $dialog = New-Object System.Windows.Forms.FolderBrowserDialog; \
         $dialog.Description = '{title}'; \
         $dialog.UseDescriptionForTitle = $true; \
         {initial_script}\
         if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ \
             Write-Output ([System.Uri]::EscapeDataString($dialog.SelectedPath)) \
         }}",
        title = escape_ps_path(title),
        initial_script = initial_script,
    );
    let script_path = write_temp_powershell_script("choose_folder.ps1", &script)?;
    let output = hidden_command("powershell.exe")
        .args([
            "-NoProfile",
            "-STA",
            "-ExecutionPolicy",
            "Bypass",
            "-File",
            &script_path,
        ])
        .output()
        .map_err(|err| err.to_string())?;
    if !output.status.success() {
        return Err(command_error(&output, "打开目录选择器失败。"));
    }
    let selected = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if selected.is_empty() {
        Ok(None)
    } else {
        Ok(Some(percent_decode_utf8(&selected)?))
    }
}

pub fn write_embedded_asset(file_name: &str, bytes: &[u8]) -> Result<String, String> {
    let output_dir = env::temp_dir().join("cdrive_cleaner");
    fs::create_dir_all(&output_dir).map_err(|err| err.to_string())?;
    let path = output_dir.join(file_name);
    let should_write = match fs::read(&path) {
        Ok(existing) => existing != bytes,
        Err(_) => true,
    };
    if should_write {
        fs::write(&path, bytes).map_err(|err| err.to_string())?;
    }
    path.to_str()
        .map(|value| value.to_string())
        .ok_or_else(|| "赞赏码输出路径编码失败。".to_string())
}

pub unsafe fn disable_hibernation() -> Result<String, String> {
    let output = hidden_command("powercfg.exe")
        .args(["/hibernate", "off"])
        .output()
        .map_err(|err| err.to_string())?;
    if output.status.success() {
        Ok("已关闭休眠，hiberfil.sys 会被移除。".to_string())
    } else {
        Err(command_error(&output, "关闭休眠失败，可能需要管理员权限。"))
    }
}

pub unsafe fn move_pagefile_to_preferred_drive() -> Result<String, String> {
    let Some(target_root) = preferred_data_drive() else {
        return Err("没有找到可用的非系统盘，无法迁移虚拟内存。".to_string());
    };
    let target = target_root.join("pagefile.sys");
    let target_text = target
        .to_str()
        .ok_or_else(|| "虚拟内存目标路径编码失败。".to_string())?;
    let script = format!(
        "$target = '{target}'; \
         $computer = Get-CimInstance -ClassName Win32_ComputerSystem; \
         if ($computer.AutomaticManagedPagefile) {{ \
             Set-CimInstance -InputObject $computer -Property @{{ AutomaticManagedPagefile = $false }} | Out-Null; \
         }}; \
         Get-CimInstance -ClassName Win32_PageFileSetting | Where-Object {{ $_.Name -ieq 'C:\\pagefile.sys' }} | ForEach-Object {{ Remove-CimInstance -InputObject $_ -ErrorAction SilentlyContinue }}; \
         $existing = Get-CimInstance -ClassName Win32_PageFileSetting | Where-Object {{ $_.Name -ieq $target }}; \
         if ($null -eq $existing) {{ \
             New-CimInstance -ClassName Win32_PageFileSetting -Property @{{ Name = $target; InitialSize = 0; MaximumSize = 0 }} | Out-Null; \
         }} else {{ \
             Set-CimInstance -InputObject $existing -Property @{{ InitialSize = 0; MaximumSize = 0 }} | Out-Null; \
         }}; \
         Write-Output $target",
        target = escape_ps_path(target_text),
    );
    let output = hidden_command("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .output()
        .map_err(|err| err.to_string())?;
    if output.status.success() {
        Ok(format!(
            "已把虚拟内存配置迁移到 {}，重启后生效。",
            target.display()
        ))
    } else {
        Err(command_error(
            &output,
            "迁移虚拟内存失败，可能需要管理员权限或系统策略阻止。",
        ))
    }
}

pub unsafe fn prepare_desktop_migration() -> Result<String, String> {
    let Some(target_root) = preferred_data_drive() else {
        return Err("没有找到可用的非系统盘，无法准备桌面迁移目录。".to_string());
    };
    let desktop = env::var("USERPROFILE")
        .map(PathBuf::from)
        .map_err(|_| "读取桌面路径失败。".to_string())?
        .join("Desktop");
    let target_dir = target_root.join("C盘清理_桌面迁移");
    fs::create_dir_all(&target_dir).map_err(|err| err.to_string())?;

    let shortcut = desktop.join("桌面迁移整理.lnk");
    create_shortcut(&shortcut, &target_dir)?;
    if let Some(path) = target_dir.to_str() {
        open_path(path);
    }
    Ok(format!(
        "已创建桌面迁移目录: {}，并在桌面生成快捷方式。",
        target_dir.display()
    ))
}

pub unsafe fn move_desktop_contents() -> Result<String, String> {
    let Some(target_root) = preferred_data_drive() else {
        return Err("没有找到可用的非系统盘，无法搬移桌面文件。".to_string());
    };
    let desktop = env::var("USERPROFILE")
        .map(PathBuf::from)
        .map_err(|_| "读取桌面路径失败。".to_string())?
        .join("Desktop");
    let target_dir = target_root.join("C盘清理_桌面迁移");
    fs::create_dir_all(&target_dir).map_err(|err| err.to_string())?;

    let mut moved = 0usize;
    let entries = fs::read_dir(&desktop).map_err(|err| err.to_string())?;
    for entry in entries.flatten() {
        let source = entry.path();
        let name = source
            .file_name()
            .and_then(|value| value.to_str())
            .unwrap_or_default()
            .to_string();
        if should_skip_desktop_entry(&name) {
            continue;
        }
        let mut destination = target_dir.join(&name);
        if destination.exists() {
            destination = unique_destination(&target_dir, &name);
        }
        if move_path_via_powershell(&source, &destination).is_ok() {
            moved += 1;
        }
    }

    create_shortcut(&desktop.join("桌面迁移整理.lnk"), &target_dir)?;
    if let Some(path) = target_dir.to_str() {
        open_path(path);
    }
    Ok(format!(
        "已搬移 {moved} 个桌面项目到 {}。",
        target_dir.display()
    ))
}

pub unsafe fn migrate_wechat_storage(source: &str) -> Result<(String, String), String> {
    let source_path = PathBuf::from(source);
    if source.trim().is_empty() {
        return Err("请先选择微信存储目录。".to_string());
    }
    if !source_path.exists() || !source_path.is_dir() {
        return Err("当前微信目录不存在，无法迁移。请重新选择目录后再试。".to_string());
    }

    let source_text = source_path
        .to_str()
        .ok_or_else(|| "微信源目录路径编码失败。".to_string())?;
    if !source_text.to_ascii_lowercase().starts_with("c:\\") {
        return Err("当前微信目录已经不在 C 盘，无需迁移。".to_string());
    }

    let Some(target_root) = preferred_data_drive() else {
        return Err("没有找到可用的非系统盘，无法迁移微信目录。".to_string());
    };

    let target_base = target_root.join("WeChatData");
    fs::create_dir_all(&target_base).map_err(|err| err.to_string())?;
    let folder_name = source_path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("wechat_storage");
    let mut target_dir = target_base.join(folder_name);
    if target_dir.exists() {
        target_dir = unique_destination(&target_base, folder_name);
    }

    copy_directory_via_robocopy(&source_path, &target_dir)?;
    if let Some(path) = target_dir.to_str() {
        open_path(path);
    }

    let target_text = target_dir
        .to_str()
        .ok_or_else(|| "微信目标目录路径编码失败。".to_string())?
        .to_string();
    let message = format!(
        "已将微信目录复制到:\n{target}\n\n下一步:\n1. 打开微信 > 设置 > 账号与存储。\n2. 在“存储位置”点击“更改”，选择:\n{target}\n3. 等微信切换到新位置后，确认聊天记录、图片、文件正常。\n4. 确认无误后，再清理旧目录:\n{source}\n\n说明:\n- 这次是安全复制，不会直接删除旧目录。\n- 本工具已经把后续扫描目录切换到新位置，你可以回来重新扫描微信专清。",
        target = target_text,
        source = source_text,
    );
    Ok((target_text, message))
}

pub unsafe fn prepare_jianying_migration() -> Result<String, String> {
    let source = env::var("LOCALAPPDATA")
        .map(PathBuf::from)
        .map_err(|_| "读取剪映本地目录失败。".to_string())?
        .join("JianyingPro");
    if !source.exists() {
        return Err("没有找到 C 盘上的 JianyingPro 目录。请先确认剪映已经安装，并且目录位于 AppData\\Local\\JianyingPro。".to_string());
    }

    let Some(target_root) = preferred_data_drive() else {
        return Err("没有找到可用的非系统盘，无法准备剪映迁移目录。".to_string());
    };

    let programs_dir = target_root.join("Programs");
    let target_dir = programs_dir.join("JianyingPro");
    let backup_dir = programs_dir.join("JianyingPro_backup");
    fs::create_dir_all(&programs_dir).map_err(|err| err.to_string())?;
    fs::create_dir_all(&backup_dir).map_err(|err| err.to_string())?;

    if let Some(path) = programs_dir.to_str() {
        open_path(path);
    }

    let source_text = source
        .to_str()
        .ok_or_else(|| "剪映源目录路径编码失败。".to_string())?;
    let target_text = target_dir
        .to_str()
        .ok_or_else(|| "剪映目标目录路径编码失败。".to_string())?;
    let backup_text = backup_dir
        .to_str()
        .ok_or_else(|| "剪映备份目录路径编码失败。".to_string())?;

    Ok(format!(
        "已准备剪映迁移目录。\n\n源目录:\n{source}\n\n目标目录:\n{target}\n\n建议先把整个 JianyingPro 文件夹复制到备份目录:\n{backup}\n\n随后按下面步骤处理:\n1. 先完整备份 {source} 到 {backup}。\n2. 以管理员身份打开命令提示符。\n3. 依次执行以下命令:\n   rmdir /s /q \"{source}\"\n   rmdir /s /q \"{target}\"\n   mklink /d \"{source}\" \"{target}\"\n4. 将最初备份的 JianyingPro 文件夹内容恢复到:\n   {target}\n5. 启动剪映，确认模板、草稿和素材引用正常后，再删除备份目录。\n\n说明:\n- 本工具默认把备份目录放在 {backup}，避免你把目标目录和备份目录混在一起误删。\n- 这类迁移涉及符号链接和大体积素材，不建议直接一键自动执行删除。",
        source = source_text,
        target = target_text,
        backup = backup_text,
    ))
}

fn preferred_data_drive() -> Option<PathBuf> {
    for letter in 'D'..='Z' {
        let root = PathBuf::from(format!("{letter}:\\"));
        if root.exists() {
            return Some(root);
        }
    }
    None
}

fn create_shortcut(shortcut: &Path, target: &Path) -> Result<(), String> {
    let shortcut = shortcut
        .to_str()
        .ok_or_else(|| "快捷方式路径编码失败。".to_string())?;
    let target = target
        .to_str()
        .ok_or_else(|| "目标路径编码失败。".to_string())?;
    let script = format!(
        "$ws = New-Object -ComObject WScript.Shell; \
         $lnk = $ws.CreateShortcut('{shortcut}'); \
         $lnk.TargetPath = '{target}'; \
         $lnk.WorkingDirectory = '{target}'; \
         $lnk.IconLocation = \"$env:SystemRoot\\\\System32\\\\imageres.dll,3\"; \
         $lnk.Save()",
        shortcut = escape_ps_path(shortcut),
        target = escape_ps_path(target),
    );
    let output = hidden_command("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .output()
        .map_err(|err| err.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

fn escape_ps_path(value: &str) -> String {
    value.replace('\'', "''")
}

fn write_temp_powershell_script(file_name: &str, script: &str) -> Result<String, String> {
    let output_dir = env::temp_dir().join("cdrive_cleaner");
    fs::create_dir_all(&output_dir).map_err(|err| err.to_string())?;
    let path = output_dir.join(file_name);
    let content = format!("\u{feff}{script}");
    fs::write(&path, content.as_bytes()).map_err(|err| err.to_string())?;
    path.to_str()
        .map(|value| value.to_string())
        .ok_or_else(|| "临时脚本路径编码失败。".to_string())
}

fn percent_decode_utf8(value: &str) -> Result<String, String> {
    let mut bytes = Vec::with_capacity(value.len());
    let raw = value.as_bytes();
    let mut index = 0usize;
    while index < raw.len() {
        if raw[index] == b'%' {
            if index + 2 >= raw.len() {
                return Err("目录选择结果解码失败。".to_string());
            }
            let hi = hex_value(raw[index + 1]).ok_or_else(|| "目录选择结果解码失败。".to_string())?;
            let lo = hex_value(raw[index + 2]).ok_or_else(|| "目录选择结果解码失败。".to_string())?;
            bytes.push((hi << 4) | lo);
            index += 3;
        } else {
            bytes.push(raw[index]);
            index += 1;
        }
    }
    String::from_utf8(bytes).map_err(|_| "目录选择结果解码失败。".to_string())
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn move_path_via_powershell(source: &Path, destination: &Path) -> Result<(), String> {
    let source = source
        .to_str()
        .ok_or_else(|| "源路径编码失败。".to_string())?;
    let destination = destination
        .to_str()
        .ok_or_else(|| "目标路径编码失败。".to_string())?;
    let script = format!(
        "Move-Item -LiteralPath '{source}' -Destination '{destination}' -Force",
        source = escape_ps_path(source),
        destination = escape_ps_path(destination),
    );
    let output = hidden_command("powershell.exe")
        .args([
            "-NoProfile",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
        ])
        .output()
        .map_err(|err| err.to_string())?;
    if output.status.success() {
        Ok(())
    } else {
        Err(String::from_utf8_lossy(&output.stderr).trim().to_string())
    }
}

fn copy_directory_via_robocopy(source: &Path, destination: &Path) -> Result<(), String> {
    let source = source
        .to_str()
        .ok_or_else(|| "微信源目录路径编码失败。".to_string())?;
    let destination = destination
        .to_str()
        .ok_or_else(|| "微信目标目录路径编码失败。".to_string())?;

    fs::create_dir_all(destination).map_err(|err| err.to_string())?;
    let output = hidden_command("robocopy.exe")
        .args([
            source,
            destination,
            "/E",
            "/R:1",
            "/W:1",
            "/NFL",
            "/NDL",
            "/NJH",
            "/NJS",
            "/NP",
        ])
        .output()
        .map_err(|err| err.to_string())?;

    let code = output.status.code().unwrap_or(16);
    if code <= 7 {
        Ok(())
    } else {
        Err(command_error(
            &output,
            "复制微信目录失败。请先关闭微信后重试，或手动选择更小的子目录进行迁移。",
        ))
    }
}

fn command_error(output: &Output, fallback: &str) -> String {
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_string();
    if !stderr.is_empty() {
        return stderr;
    }
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_string();
    if !stdout.is_empty() {
        return stdout;
    }
    fallback.to_string()
}

fn should_skip_desktop_entry(name: &str) -> bool {
    matches!(
        name.to_ascii_lowercase().as_str(),
        "desktop.ini" | "桌面迁移整理.lnk"
    ) || name.to_ascii_lowercase().ends_with(".lnk")
        || name.to_ascii_lowercase().ends_with(".url")
}

fn unique_destination(base: &Path, name: &str) -> PathBuf {
    let original = Path::new(name);
    let stem = original.file_stem().and_then(|value| value.to_str()).unwrap_or("项目");
    let ext = original.extension().and_then(|value| value.to_str()).unwrap_or("");
    for index in 2..1000 {
        let candidate = if ext.is_empty() {
            base.join(format!("{stem}_{index}"))
        } else {
            base.join(format!("{stem}_{index}.{ext}"))
        };
        if !candidate.exists() {
            return candidate;
        }
    }
    base.join(name)
}
