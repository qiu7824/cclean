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
         Add-Type -AssemblyName System.Windows.Forms; \
         $dialog = New-Object System.Windows.Forms.FolderBrowserDialog; \
         $dialog.Description = '{title}'; \
         $dialog.UseDescriptionForTitle = $true; \
         {initial_script}\
         if ($dialog.ShowDialog() -eq [System.Windows.Forms.DialogResult]::OK) {{ \
             Write-Output $dialog.SelectedPath \
         }}",
        title = escape_ps_path(title),
        initial_script = initial_script,
    );
    let output = hidden_command("powershell.exe")
        .args([
            "-NoProfile",
            "-STA",
            "-ExecutionPolicy",
            "Bypass",
            "-Command",
            &script,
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
        Ok(Some(selected))
    }
}

pub fn resolve_existing_path(candidates: &[&str]) -> Option<String> {
    let mut roots = Vec::new();
    if let Ok(exe) = env::current_exe() {
        if let Some(dir) = exe.parent() {
            roots.push(dir.to_path_buf());
        }
    }
    if let Ok(cwd) = env::current_dir() {
        roots.push(cwd);
    }
    for root in roots {
        for candidate in candidates {
            let path = root.join(candidate);
            if path.exists() {
                if let Some(text) = path.to_str() {
                    return Some(text.to_string());
                }
            }
        }
    }
    None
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
