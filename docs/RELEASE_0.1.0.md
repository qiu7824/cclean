# C盘清理 0.1.0

发布日期：2026-03-19

## 版本亮点

- 首个公开版本
- Rust 编写的 Windows C 盘清理工具
- 系统清理、应用专项、大文件、重复文件、残留清理五大能力
- 支持桌面迁移准备和桌面普通文件一键搬移
- 支持微信、QQ、WPS、Riot、OneDrive、Docker、WSL 等专项引导

## 包含功能

- 系统清理
  - 临时文件
  - 更新缓存
  - 缩略图缓存
  - 转储文件
  - 回收站
- 应用专项
  - WPS
  - Riot / VALORANT / ACLOS
  - 微信
  - QQ
  - OneDrive
  - Docker
  - WSL
- 大文件
  - 大文件扫描
  - 大目录聚合
  - 热点目录识别
- 重复文件
  - 内容级重复识别
  - 默认保留最近修改文件
- 残留清理
  - 残留目录候选
  - 无效启动项
  - 注册表卸载残留
  - 升级/安装残留文件

## 已知限制

- 当前 UI 为 Win32/GDI 自绘风格，仍在持续向 WinUI 3 视觉靠拢
- 详情区滚动和更细的过滤能力将在后续版本完善
- 自动清理计划和数据迁移中心还未加入本版本

## 发布文件建议

- `cdrive_cleaner.exe`
- `cdrive_cleaner-0.1.0-windows-x64.zip`
- `README.md`
- `LICENSE`

## 校验值

- `cdrive_cleaner.exe`
  - `SHA256: A01B35826CDCCC8847192E6DFA93A8EFA003715D7BED84C8E4DE0FC4654773F6`
- `cdrive_cleaner-0.1.0-windows-x64.zip`
  - `SHA256: C3AB92FB5A7F5E04B789F9A7A8E05AED7AB91031B2504DEC1FFEEEA67ED59298`

## Tag

- `0.1.0`
