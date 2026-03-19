# C盘清理

一个使用 Rust 编写的 Windows C 盘清理工具，界面风格参考 Windows 11 / WinUI 3，重点处理系统垃圾、应用专项、大文件、重复文件和卸载残留。

当前版本：`0.1.0`

## 功能

- 系统清理
  - 用户临时文件
  - Windows Temp
  - Windows 更新缓存
  - 缩略图与图标缓存
  - 系统转储文件
  - 回收站
- 应用专项
  - WPS
  - Riot / VALORANT / ACLOS
  - 微信
  - QQ
  - OneDrive
  - Docker
  - WSL
- 大文件分析
  - 大文件列表
  - 大目录聚合
  - 热点目录识别
  - 扩展名与目录汇总
- 重复文件清理
  - 基于内容识别重复文件
  - 默认保留最近修改文件，其余移入回收站
- 残留清理
  - AppData Local / Roaming / ProgramData 残留目录候选
  - 无效启动项
  - 卸载注册表残留
  - AppData Local 下旧升级/安装包残留文件
- 迁移与引导
  - 桌面迁移准备
  - 一键搬移桌面普通文件到非系统盘
  - 系统设置、磁盘清理、注册表编辑器等快捷入口

## 运行环境

- Windows 10 / Windows 11
- Rust stable
- MSVC toolchain

## 构建

```powershell
cargo build
```

发布版：

```powershell
cargo build --release
```

## 项目结构

- `src/app.rs`：主窗口、页面绘制、交互逻辑
- `src/scanner.rs`：扫描、规则、清理逻辑
- `src/shell.rs`：回收站、快捷方式、系统命令交互
- `src/ui_base.rs`：基础绘制与主题
- `assets/icons/`：程序图标与资源

## 当前版本说明

`0.1.0` 是首个公开版本，已经具备可用的扫描、清理和手动引导能力，但仍有一些后续计划：

- 详情区滚动
- 自动清理计划
- 数据迁移中心
- 更完整的 AppData 规则库
- 真正的 WinUI 3 外壳迁移

## 设计原则

- 默认优先安全项
- 高风险目录先扫描和提示，不直接一键删除
- 删除操作优先移入回收站
- 应用数据优先给“设置教程 + 打开位置”，避免误删

## 开源说明

本项目为独立实现。部分产品思路参考了公开的 Windows 清理类开源项目和 Windows 系统工具，但没有直接复制其核心实现代码。

## 许可证

本项目基于 `MIT License` 开源，详见 [LICENSE](LICENSE)。
