# Fallout Shelter Save Editor · Modern

> 一个基于 [rakion99/shelter-editor](https://github.com/rakion99/shelter-editor) 的现代化衍生项目：
> **全新网页编辑器** + **零依赖 Python CLI** + **WorkBuddy Skill**。
> 上传 `.sav` 存档、描述要改什么，就能直接得到改好的存档。

![AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue)
![No dependencies](https://img.shields.io/badge/dependencies-none-green)
![Offline](https://img.shields.io/badge/runs-100%25%20local-orange)

## 为什么做这个

原项目的网页是 2017 年的 AngularJS + Bootstrap 页面，样式简陋、只能逐条编辑居民，且没有批量操作与命令行工具。本项目保留它验证过的加解密方式与装备字典，重做了界面、补了批量编辑、CLI 与可直接对话使用的 Skill。

**存档全程只在本地处理**：网页版在浏览器内解密/加密，不上传任何数据；CLI 与 Skill 也只读写本机文件。

## 三件套

### 1. 网页编辑器（推荐）

打开仓库根目录的 `index.html`（或用 GitHub Pages），拖入 `.sav` 文件即可。

- Vault-Tec / Pip-Boy 风格深色界面，响应式布局，**全中文界面**
- 概览统计、居民名册（搜索 / 排序 / 分页，含宠物列）、单居民详情编辑（含 S.P.E.C.I.A.L 8 项与宠物加成）
- 批量操作：全男性/女性、**随机指定 N 名男性 + M 名女性**、全体怀孕 + 待产、统一等级、替换带 `*` 的名字、随机名字、小孩转成年、以某人统一装备 / 宠物 / 属性 / 全部字段、克隆到 N 人
- **9 项快捷功能**（移植自原版编辑器）：移除岩石、解锁全部房间、解锁全部配方、全部居民属性拉满、全部居民幸福度拉满、治疗全部居民、清除所有房间紧急状态、接受所有等待中的居民、解锁全部主题；支持一键执行全部
- 中文资源面板（自动列出存档中的全部资源）；导出前自动做加密回读校验
- 装备与武器下拉使用游戏原名表（163 服装 + 181 武器）

也可以本地起一个静态服务器：

```bash
python3 -m http.server 8000
# 打开 http://localhost:8000
```

### 2. Python CLI / 核心库

`scripts/shelter_cli.py` 零第三方依赖，内置纯 Python AES-256-CBC（T-table 优化），加解密结果与 openssl 及原项目 sjcl 逐字节一致。

```bash
python3 scripts/shelter_cli.py inspect Vault1.sav
python3 scripts/shelter_cli.py inspect Vault1.sav --json
python3 scripts/shelter_cli.py decrypt Vault1.sav -o plain.json
python3 scripts/shelter_cli.py encrypt plain.json -o Vault1.sav
python3 scripts/shelter_cli.py apply   Vault1.sav --spec spec.json --dry-run
python3 scripts/shelter_cli.py apply   Vault1.sav --spec spec.json
python3 scripts/shelter_cli.py verify  Vault1.sav
```

`apply` 首次写入自动生成 `Vault1.sav.bak`，写完后独立解密回读比对明文，打印 `read-back verify: OK`。

**编辑用 JSON spec**（完整说明见 `skill/fallout-shelter-save-editor/references/save-format.md`）：

```json
{"ops": [
  {"op": "starred_names", "value": "Taylor"},
  {"op": "set_many", "values": {"gender": 1, "pregnant": true, "babyReady": true}},
  {"op": "set", "path": "experience.currentLevel", "value": 1},
  {"op": "set", "path": "experience.experienceValue", "value": 0},
  {"op": "equipment_from", "reference": {"name": "111111"}}
]}
```

可用 op：`set`、`set_many`、`starred_names`、`random_names`、`equipment_from`、`pets_from`、`copy_fields`、`grow_children`、`clone_to`、`raw`、`random_gender`、`quick`。可直接 `from shelter_cli import ShelterSave, apply_spec` 作为库使用。

新增 op 示例：

```json
{"ops": [
  {"op": "random_gender", "male": 20, "female": 30, "seed": 7},
  {"op": "pets_from", "reference": {"name": "111111"}},
  {"op": "quick", "all": true}
]}
```

`quick` 也支持 `{"op":"quick","actions":["remove_rocks","heal_all"]}` 或 `{"op":"quick","action":"unlock_rooms"}`。9 个 action 与网页快捷功能一一对应。

`examples/` 下有可直接套用的 spec 文件。

### 3. WorkBuddy Skill

把 `skill/fallout-shelter-save-editor/` 复制到 `~/.workbuddy/skills/`，之后在对话里上传存档并用自然语言描述要求即可自动完成修改（解密 → 生成/应用 spec → 加密写回 → 回读校验 → 报告）。

```bash
cp -R skill/fallout-shelter-save-editor ~/.workbuddy/skills/
```

Skill 自带同一份 CLI 脚本与 `references/save-format.md`，可独立分发。

## 存档格式

`.sav` 是单行 base64，解码后为 AES-256-CBC 密文（PKCS7），明文为紧凑 JSON。

| 项 | 值 |
|---|---|
| Key | 8 个大端 32-bit words → hex `a7ca9f3366d892c2f0bef417341ca971b69ae9f7bacccffcf43c62d1d7d021f9` |
| IV | hex `7475383967656A693334307438397532`（ASCII `tu89geji340t89u2`） |

居民在 `dwellers.dwellers[]`，任务中的角色镜像在 `questDwellers.dwellers[]`（批量操作会同步处理）。小孩由 `vault.rooms[*].children[]` + `taskMgr.tasks` 中的成长任务 + 本地通知共同构成，没有 `isChild` 字段——"小孩转成年"必须完整清理这三处。更多陷阱与字段字典见 references 文档。

## 项目结构

```
index.html                 网页编辑器（GitHub Pages 入口）
assets/
  app.js                   网页逻辑（解密、渲染、批量操作、导出）
  style.css                Vault-Tec 深色主题
  items.js                  163 服装 + 181 武器 ID → 名称
  gamedata.js               完整配方表 (311) 与房间解锁表 (20)
  sjcl.js                   原项目打包的 sjcl（加解密）
scripts/shelter_cli.py     零依赖核心库 + CLI
skill/fallout-shelter-save-editor/
  SKILL.md                  WorkBuddy Skill 定义
  scripts/shelter_cli.py   Skill 自带的 CLI 副本
  references/save-format.md 存档格式与字段字典
examples/                  可直接使用的 spec 示例
```

## 致谢与许可

- 基于 [rakion99/shelter-editor](https://github.com/rakion99/shelter-editor)（Copyright (C) 2017，AGPL-3.0），加解密参数、装备字典与 sjcl 均来自该项目。
- 原始解密器出自 [fossd](http://fossd.bitballoon.com/)。
- 本项目作为衍生作品同样采用 **GNU Affero General Public License v3.0**，见 [LICENSE](LICENSE)。

仅供修改自己的存档使用。请务必保留备份（`apply` 默认自动生成 `.bak`）；作者不对存档损坏或游戏数据丢失负责。
