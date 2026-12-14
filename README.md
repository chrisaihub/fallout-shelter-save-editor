# Fallout Shelter Save Editor · Modern

> 一个基于 [rakion99/shelter-editor](https://github.com/rakion99/shelter-editor) 的现代化衍生项目：
> **全新网页编辑器** + **零依赖 Python CLI** + **WorkBuddy Skill**。
> 上传 `.sav` 存档、描述要改什么，就能直接得到改好的存档。

## 🌐 在线使用（无需安装，直接打开）

**https://hendersonobrien123-ai.github.io/fallout-shelter-save-editor/**

由 GitHub Pages 免费托管，仓库 `main` 分支根目录即为网站根目录，推送后自动更新；存档全程只在你的浏览器本地解密，不会上传。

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
- **宠物选择是完整列表**：自动合并「存档库存中已解锁的宠物」与「游戏完整宠物目录（130 种）」，优先采用更全的目录；分组下拉显示中文名与加成，可一键把全员设为列表中的任意宠物
- **全中英对照字典**（`assets/i18n.js`）：343 件服装/武器、44 个宠物品种、62 个传说宠物专属名、20 种宠物加成全部译成中文，统一以 `中文 (English)` 显示，括号内保留英文原名与 ID；下拉按中文排序，名册支持中文搜索（含译名与加成名）
- **12 项快捷功能**（移植自原版编辑器 + 本项目新增）：移除岩石、解锁全部房间、解锁全部配方、全部居民属性拉满、全部居民幸福度拉满、治疗全部居民、**恢复巧手先生 / 咔嚓生命值至 5000**（含复活，作用于 `dwellers.actors` 中 `characterType=2` 的机器人，不影响宠物 actor）、清除所有房间紧急状态、接受所有等待中的居民、解锁全部主题、**解锁 / 点亮全部图鉴**（生存指南 6 类共 621 项）、**一键房间升满级**（可升级房间的 `level` → 3，电梯 / 大门 / 废土入口保持不动；按钮会显示还剩几间未满，若已全部 Lv3 会明确提示无需升级）；支持一键执行全部
- **房间布局可视化**：每层 12 个格子 × 25 层的网格图展示全部 92 间房间（中文名、等级、联数、按类型配色），电梯固定在第 3 / 7 格；点两个房间即可交换位置，或选中一个房间后点空白格把它移过去，自动做重叠 / 电梯井 / 越界校验并回滚非法改动；`savedRoom` 按房间 ID 引用，移动不会打乱居民分配
- 中文资源面板（自动列出存档中的全部资源）
- **spec 执行器（与 CLI 共用同一套语义）**：12 个预设一键填入 spec，也可粘贴任意 spec JSON；支持「预演（只显示改动）」「执行 spec」，执行前自动记录快照，支持 20 步逐步撤销、改动清单（列出变化的 JSON 路径与高风险操作）、导出前校验报告；导出本身还会做加密回读校验
- 装备与武器下拉使用游戏原名表（163 服装 + 181 武器），全部带 `中文 (English) (ID)` 对照；宠物加成如 `经验加成 (XPBoost)`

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
python3 scripts/shelter_cli.py apply   Vault1.sav --spec spec.json --dry-run --strict
python3 scripts/shelter_cli.py apply   Vault1.sav --spec spec.json
python3 scripts/shelter_cli.py verify  Vault1.sav
```

默认零依赖；若系统有 `openssl`，自动走 CBC 快路径（658 KB 存档约 0.06 s，纯 Python 约 2.7 s，输出逐字节一致）。用 `SHELTER_PURE_PYTHON=1` 可强制纯 Python 参考实现。

`apply` 每次写入前刷新 `Vault1.sav.bak`（可回滚一步）并保留最近 5 份时间戳快照，写完后独立解密回读比对明文，打印 `read-back verify: OK`。`--dry-run` 会额外打印 `Changed JSON paths: N` 及前 25 条变化路径；`--strict` 只拒绝未知 op / 未识别参数，高风险 op 仅提示不阻断。op 名称、中文标签、风险等级与参数统一定义在 `assets/opdata.json`（网页用的 `assets/opdata.js` 由构建脚本生成）。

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

可用 op：`set`、`set_many`、`starred_names`、`random_names`、`equipment_from`、`pets_from`、`copy_fields`、`grow_children`、`clone_to`、`raw`、`random_gender`、`send_to_wasteland`、`room_layout`、`resources`、`inventory`、`rooms`、`wasteland`、`objectives`、`stats_window`、`time`、`dweller_extra`、`quick`。可直接 `from shelter_cli import ShelterSave, apply_spec` 作为库使用。

**P1 新增的存档级 op**（每个都有 `examples/p1_*.json`）：

| op | 作用 | 关键参数 |
|---|---|---|
| `resources` | 一键拉满 / 精确设置 `vault.storage.resources`，可改午餐盒等顶层计数 | `max`、`max_value`、`set`、`extras` |
| `inventory` | 增删库存物品、批量发全部宠物目录、改宠物加成值 | `add`、`ids`、`type`、`add_pet_catalog`、`remove`、`clear`、`bonus_value` |
| `rooms` | 房间**状态**：供电、修复损坏、清加速、清紧急标记 | `power`、`repair`、`clear_rush`、`idle`、`emergency_done` |
| `wasteland` | 召回废土队伍（并给居民重新分派房间）、改队伍字段 | `recall` / `recall_all`、`recall_ids`、`set_field` |
| `objectives` | 完成日常目标与成就需求（不清空进度） | `complete`、`nuka_quantum` |
| `stats_window` | 编辑终身统计，或从存档实际状态同步可推导项 | `set`、`sync` |
| `time` | **高风险**：让定时任务立即到期、推进游戏时钟 | `complete_tasks`、`advance` |
| `dweller_extra` | 稀有度、外观随机、清空家谱、任意字段 | `rarity`、`random_appearance`、`clear_relations`、`fields`、`where` / `exclude`、`seed` |

`--dry-run` 现在会打印**改动 JSON 路径数与前 25 条路径**，方便预演核对。

`pets_from` 除 `reference` 外还支持 `pet_id` / `pet_name`（按 ID 或宠物名从存档库存、已装备宠物、内置目录依次查找，例如 `{"op":"pets_from","pet_name":"CX404"}`）；`send_to_wasteland` 用 `count` 指定人数，会创建合法的废土探索队伍并同步房间分配。

新增 op 示例：

```json
{"ops": [
  {"op": "random_gender", "male": 20, "female": 30, "seed": 7},
  {"op": "pets_from", "pet_name": "CX404"},
  {"op": "send_to_wasteland", "count": 25},
  {"op": "quick", "all": true}
]}
```

`quick` 也支持 `{"op":"quick","actions":["remove_rocks","heal_all"]}` 或 `{"op":"quick","action":"unlock_rooms"}`。12 个 action 与网页快捷功能一一对应。`heal_mr_handy` 可用 `value` 自定义目标血量（默认 5000）：`{"op":"quick","action":"heal_mr_handy","value":5000}`；`max_rooms` 可用 `level` 与 `merge` 自定义目标等级 / 是否同时合并到 3 格宽。

**调整房间位置**用 `room_layout` op，所有操作都带网格合法性校验（越界、重叠、电梯列冲突会自动拒绝并回滚）：

```bash
# 只查看布局与等级分布
python3 scripts/shelter_cli.py apply Vault1.sav --spec-json '{"ops":[{"op":"room_layout","inspect":true}]}' --dry-run
# 升级全部可升级房间（等价于快捷功能「一键房间升满级」）
python3 scripts/shelter_cli.py apply Vault1.sav --spec-json '{"ops":[{"op":"room_layout","upgrade":true}]}'
# 交换两个房间（按 deserializeID）；也支持 "move": {"id":97,"row":1,"col":3}
python3 scripts/shelter_cli.py apply Vault1.sav --spec-json '{"ops":[{"op":"room_layout","swap":[97,133]}]}'
```

房间网格规则：界面按每层 12 个格子显示（第 3 / 7 格是电梯），底层存档用更细的 `col` 坐标：25 层（0–24），第 9 / 19 列是固定电梯井，三个可建区域为 0–8、10–18、20–28，每个格子对应 3 个 `col`，房间占 `mergeLevel` 列宽。网页移动房间时会把格子换算回真实 `col`，校验仍按存档坐标进行。`savedRoom` 记录的是房间 `deserializeID` 而非坐标，所以换位置无需同步居民数据。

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
  app.js                   网页逻辑（解密、渲染、批量操作、房间布局、导出）
  style.css                Vault-Tec 深色主题
  items.js                  163 服装 + 181 武器 ID → 英文显示名
  i18n.js                   中英对照字典：343 装备译名、44 品种、62 专属名、20 加成、类型/稀有度
  gamedata.js               完整配方表 (311)、房间解锁表 (20)、宠物目录 (130)、图鉴 code 表 (621)
  opdata.json / opdata.js   共享 op 字典（22 个 op、中文标签、风险等级、12 个预设）
  sjcl.js                   原项目打包的 sjcl（加解密）
scripts/shelter_cli.py     零依赖核心库 + CLI
scripts/build.sh           生成字典 / 语法检查 / 测试 / 资源完整性 / 版本化打包
tests/test_cli.py          28 个自包含单测（合成存档，无需真实 .sav）
.github/workflows/ci.yml   Python 3.9/3.11/3.13 + Node 语法检查的 CI
skill/fallout-shelter-save-editor/
  SKILL.md                  WorkBuddy Skill 定义
  scripts/shelter_cli.py   Skill 自带的 CLI 副本
  references/save-format.md 存档格式与字段字典
examples/                  可直接使用的 spec 示例
VERSION / CHANGELOG.md / NOTICE   版本、变更历史与第三方署名
```

## 开发与验证

```bash
python3 -m unittest discover -s tests -v   # 28 个测试
bash scripts/build.sh --check              # CI 用的完整校验（不打包）
bash scripts/build.sh                      # 另生成 dist/fallout-shelter-save-editor-v1.1.1.zip
```

测试自造合成存档，覆盖 NIST AES-256-CBC 向量、纯 Python 与 OpenSSL 逐字节一致、22 个 op 的语义、字典/CLI/网页三方一致、以及全部 `examples/*.json` 在 `--strict --dry-run` 下可执行；CI 在 Python 3.9 / 3.11 / 3.13 上跑同一套检查。

`assets/opdata.json` 是唯一数据源：改 op 请同时更新它，再跑 `bash scripts/build.sh` 重新生成 `assets/opdata.js`。

## 致谢与许可

- 基于 [rakion99/shelter-editor](https://github.com/rakion99/shelter-editor)（Copyright (C) 2017，AGPL-3.0），加解密参数、装备字典与 sjcl 均来自该项目。
- 原始解密器出自 [fossd](http://fossd.bitballoon.com/)。
- 宠物目录与生存指南图鉴 code 表整理自 [dneverson/fallout-shelter-save-editor](https://github.com/dneverson/fallout-shelter-save-editor) 的 `public/gamedata/*.json`（MIT），其版权声明见下。
- MIT 数据版权：Copyright (c) dneverson，随本项目以 AGPL-3.0 整体分发，原 MIT 许可条款保留于上述来源仓库。
- 本项目作为衍生作品同样采用 **GNU Affero General Public License v3.0**，见 [LICENSE](LICENSE)。

仅供修改自己的存档使用。请务必保留备份（`apply` 默认自动生成 `.bak`）；作者不对存档损坏或游戏数据丢失负责。
