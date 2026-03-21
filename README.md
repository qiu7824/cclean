# C盘清理

一个用 Rust 编写的 Windows C 盘清理工具，界面风格参考 Windows 11 / WinUI 3，重点处理系统垃圾、应用专项、大文件、重复文件、微信专清和卸载残留。

当前版本：`0.2.0`

仓库地址：[https://github.com/qiu7824/cclean](https://github.com/qiu7824/cclean)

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
  - 通用重复文件按内容识别
  - 微信目录重复文件按 MD5 校验
  - 默认保留最近修改文件，其余移入回收站
- 残留清理
  - AppData Local / Roaming / ProgramData 候选残留目录
  - 无效启动项
  - 卸载注册表残留
  - AppData Local 下旧升级包 / 安装包残留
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
- `src/scanner.rs`：扫描、规则、局部复扫和清理目标
- `src/shell.rs`：回收站、快捷方式、系统命令和目录选择
- `src/ui_base.rs`：基础绘制与主题
- `assets/icons/`：程序图标与资源

## 当前版本说明

`0.2.0` 在首个公开版本基础上，重点补了这些内容：

- 更简洁的主界面布局和“关于”页
- 微信手动选目录后做 MD5 重复扫描
- 扫描/清理统一进度反馈
- 更完整的中文残留识别规则库
- 更细的 AppData 通用维护表

## 设计原则

- 默认优先安全项
- 高风险目录先扫描和提示，不直接一键删除
- 删除操作优先移入回收站
- 应用数据优先给“设置教程 + 打开位置”，尽量避免误删

## 开源说明

本项目为独立实现。部分产品思路参考了公开的 Windows 清理类开源项目和系统工具，但没有直接复制其核心实现代码。

## 支持开发

如果这个项目对你有帮助，欢迎通过这些方式支持：

- 给仓库点一个 Star
- 提交 Issue 反馈问题或需求
- 提交 PR 一起完善规则和界面

当前 README 和程序里的“关于”页已经加入了支持开发说明，并接入了本地赞赏码图片：

![赞赏码](docs/images/donate.png)

你也可以在程序的“关于”页里直接打开赞赏码图片。

## 许可证

本项目基于 [MIT License](LICENSE) 开源。
