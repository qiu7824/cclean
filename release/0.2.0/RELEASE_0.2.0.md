# C盘清理 0.2.0

发布日期：2026-03-21

## 版本亮点

- 主界面改成更简洁的 WinUI 风格布局
- 新增“关于”页，内置仓库、反馈入口和支持开发说明
- 微信专清支持手动选目录后做 MD5 重复扫描
- 微信专清新增一键清理重复副本和一键迁移目录
- 扫描和清理都统一进顶部进度条
- 残留清理扩充了大量中文软件识别规则，并加入剪映迁移引导

## 重点更新

- UI 改版
  - 总览页改成快速入口式布局
  - 列表项改成行内展开处理
  - 状态条和提示面板统一风格
- 微信专清
  - 先手动确认真实存储目录
  - 只扫描所选目录
  - 通过 MD5 校验重复图片、视频和常见文件
  - 支持批量清理重复副本
  - 支持一键复制迁移到非系统盘，并提示回到微信切换存储位置
- 残留清理规则库
  - 微信 / QQ / TIM / WPS / 企业微信 / 钉钉 / 飞书
  - 百度网盘 / 夸克网盘 / 迅雷
  - Docker / VS Code / JetBrains / Android Studio / Gradle
  - Unity / Unreal / Adobe / Steam / Epic
  - 剪映 / JianyingPro / CapCut
- 支持开发
  - README 和程序“关于”页加入赞赏码与开源地址说明

## 包含文件

- `cdrive_cleaner.exe`
- `README.md`
- `CHANGELOG.md`
- `LICENSE`
- `docs/images/donate.png`
- `cdrive_cleaner-0.2.0-windows-x64.zip`

## 校验值

- `cdrive_cleaner.exe`
  - `SHA256: 88D875DFFC0D224DA98748E04E21C2F24C08C61B3527F1981AF5D313042832AE`

说明：`zip` 包的校验值请以发布页或本次发布结果里的最终输出为准，避免文档内嵌后引起二次变化。

## Tag

- `0.2.0`
