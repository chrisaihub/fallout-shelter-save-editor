---
name: fallout-shelter-save-editor
description: 修改《辐射避难所》(Fallout Shelter) 的 .sav 存档：解密、批量改居民名字/性别/怀孕/等级/装备/武器/SPECIAL 属性、随机名字、小孩转成年、克隆人口到指定人数，再加密写回并回读校验。当用户上传或引用 .sav 文件并描述要改什么时使用。This skill should be used when a user provides a Fallout Shelter .sav save file and asks to modify dwellers, names, gender, pregnancy, levels, equipment, stats, or population count. Save format derived from rakion99/shelter-editor.
agent_created: true
---

# Fallout Shelter 存档编辑

## Overview

把用户上传的 `.sav` 存档和用户用自然语言描述的要求，直接变成已修改好、可被游戏和原版编辑器正常打开的存档。核心是 `scripts/shelter_cli.py`：零第三方依赖、内置纯 Python AES-256-CBC，加解密结果与 rakion99/shelter-editor 的 sjcl 实现逐字节一致。

## 工作流

### 1. 先看清存档

```bash
python3 scripts/shelter_cli.py inspect <存档路径>
python3 scripts/shelter_cli.py inspect <存档路径> --json
```

需要看具体字段时用 `decrypt <存档> -o /tmp/plain.json`，再按需读取。字段含义与存档结构见 `references/save-format.md`。

### 2. 把需求翻译成 JSON spec

写一份 spec 文件（推荐放 `/tmp/spec.json`），内容形如 `{"ops":[...]}`。每个 op 的字段见下表；`where` / `exclude` 用于按字段值筛选或排除，`reference` / `template` 用字段相等来定位唯一居民（如 `{"name":"111111"}` 或 `{"serializeId":18}`）。

| op | 作用 | 关键参数 |
|---|---|---|
| `set` | 给匹配居民设置一个字段（支持点路径） | `path`, `value`, 可选 `where` / `exclude` |
| `set_many` | 一次设置多个字段 | `values` 字典, 可选 `where` / `exclude` |
| `starred_names` | 把 `name`/`lastName` 中含 `*` 的替换为英文名 | `value`, 可选 `exclude` |
| `random_names` | 全部随机英文名（保证唯一，取自游戏原名池） | 可选 `seed`, `exclude` |
| `equipment_from` | 所有人服装/武器与参照居民一致 | `reference`, 可选 `exclude` |
| `pets_from` | 所有人宠物（含 `extraData` 加成）与参照居民一致，或直接指定宠物 ID/名字 | `reference` 或 `pet_id` / `pet_name`，可选 `where` / `exclude` |
| `copy_fields` | 把参照居民的任意字段（或 `"*"` 全部）复制给所有人 | `reference`, `fields`, 可选 `where` / `exclude` |
| `grow_children` | 清空小孩成长任务与房间儿童列表，全部变成成年人 | 可选 `clean_notifications` |
| `clone_to` | 以模板居民克隆补足到指定人数 | `count`, `template`, 可选 `gender`/`pregnant`/`babyReady`/`seed` |
| `random_gender` | 随机挑选 N 人设为男性、M 人设为女性，其余不变 | `male`, `female`, 可选 `seed` |
| `send_to_wasteland` | 选 N 名居民前往废土：创建探索队伍、设 `WillGoToWasteland`、移出房间 | `count`, 可选 `seed` / `order` |
| `room_layout` | 房间升级 / 查看 / 交换 / 移动位置（带网格校验） | `upgrade`、`merge`、`level`、`inspect`、`swap:[id1,id2]`、`move:{id,row,col}` |
| `resources` | 一键拉满或精确设置 `vault.storage.resources`、午餐盒等计数 | `max`、`max_value`、`set`、`extras` |
| `inventory` | 增删库存、批量发全部 130 种宠物、改宠物加成值 | `add`、`ids`、`type`、`add_pet_catalog`、`remove`、`clear`、`bonus_value` |
| `rooms` | 房间状态：供电、修损坏、清加速、清紧急标记 | `power`、`repair`、`clear_rush`、`idle`、`emergency_done` |
| `wasteland` | 召回探索队伍并给居民重新分派房间、改队伍字段 | `recall` / `recall_all`、`recall_ids`、`set_field` |
| `objectives` | 完成日常目标与成就需求 | `complete`、`nuka_quantum` |
| `stats_window` | 编辑终身统计 / 同步可推导统计 | `set`、`sync` |
| `time` | **高风险**：任务立即到期、推进游戏时钟 | `complete_tasks`、`advance` |
| `dweller_extra` | 稀有度、随机外观、清空家谱、任意字段 | `rarity`、`random_appearance`、`clear_relations`、`fields`、`where` / `exclude`、`seed` |
| `quick` | 执行避难所级快捷功能（12 项，含恢复巧手先生/咔嚓血量、房间升满级） | `all:true` 或 `actions` 列表 / `action` 单项，可选 `value`（`heal_mr_handy` 目标血量，默认 5000） |
| `raw` | 改动存档 JSON 任意路径（非居民字段） | `path`, `value` |

`quick` 的 12 个 action：`remove_rocks`、`unlock_rooms`、`unlock_recipes`、`max_stats`、`max_happiness`、`heal_all`、`heal_mr_handy`、`clear_emergency`、`accept_waiting`、`unlock_themes`、`unlock_collection`、`max_rooms`（对应网页版的 12 项中文快捷功能）。`heal_mr_handy` 把所有巧手先生与咔嚓（`dwellers.actors` 中 `characterType=2`、带 `MrHandyVariantID`）的 `health` 设为 5000 并清除 `death`，可用 `value` 自定义血量。

**房间布局与位置**：网页按每层 12 个格子展示（第 3 / 7 格为电梯），底层 `vault.rooms[]` 的 `row`(0–24) / `col` 是更细的绝对坐标，第 9 / 19 列为固定电梯井，三个可建区为 0–8、10–18、20–28（每格 3 个 `col`），房间占 `mergeLevel` 列宽（电梯 1 格）。CLI 提供 `slot_of_col` / `col_of_slot` 做换算。`level`(1–3) 是房间等级，`mergeLevel`(1–3) 是合并宽度；`Elevator` / `Entrance` / `FakeWasteland` 不可升级。`savedRoom` 引用房间 `deserializeID` 而非坐标，因此 `swap` / `move` 不需同步居民数据。`room_layout` 与网页「房间布局」面板都会在做任何改动后校验：越界、越过电梯井、房间重叠一律拒绝并回滚。`inspect:true` 只报告不改动。

宠物数据来源优先级：`vault.inventory.items` 中 `type:"Pet"` 的库存项（带真实 `uniqueName` / `bonus`）→ 角色已装备的 `equippedPet` → 内置 `PET_CATALOG`（130 种全游戏宠物）。按名字指定宠物时用 `pet_name`（如 `"CX404"`），按 ID 用 `pet_id`（如 `"cx404_l"`）。

所有 op 执行完会自动去重 Angular 的 `$$hashKey`，避免克隆/复制后产生重复运行时 ID。

### 3. 预演，再写入

```bash
python3 scripts/shelter_cli.py apply <存档> --spec /tmp/spec.json --dry-run --strict
python3 scripts/shelter_cli.py apply <存档> --spec /tmp/spec.json
```

`--strict` 按 `assets/opdata.json` 的共享 op 字典校验：未知 op / 未识别参数会直接失败（`x` 前缀），高风险 op 只提示（`!` 前缀）不阻断。`--dry-run` 会打印 `Changed JSON paths: N` 和前 25 条变化路径，可先看清楚影响范围。

`apply` 每次写入前刷新 `<存档>.bak`（可回滚一步）并保留最近 5 份时间戳快照，写入后用独立解密流程回读比对明文（忽略 `$$hashKey`），打印 `read-back verify: OK` 才算完成。若验证失败，用备份恢复并排查。

### 4. 报告

用简短表格说明改了哪些字段、影响多少人、备份路径、回读校验结果；主动指出容易误解的点（见下方注意事项）。

## 常见需求 → spec 映射

**「带 * 的名字改成英文名；全女性、怀孕且 baby ready；全部 1 级」**
```json
{"ops":[
 {"op":"starred_names","value":"Taylor"},
 {"op":"set_many","values":{"gender":1,"pregnant":true,"babyReady":true}},
 {"op":"set","path":"experience.currentLevel","value":1},
 {"op":"set","path":"experience.experienceValue","value":0}
]}
```

**「小孩改成年；带 * 名字改成英文名但 111111 不改；全女性怀孕 baby ready；所有人服装武器与 111111 一致」**
```json
{"ops":[
 {"op":"grow_children"},
 {"op":"starred_names","value":"Morgan","exclude":{"name":"111111"}},
 {"op":"set_many","values":{"gender":1,"pregnant":true,"babyReady":true}},
 {"op":"equipment_from","reference":{"name":"111111"}}
]}
```

**「改成 200 人、全男性、名字全随机、服装武器属性都与 111111 一致」**
```json
{"ops":[
 {"op":"clone_to","count":200,"template":{"name":"111111"},"gender":2,"pregnant":false,"babyReady":false},
 {"op":"copy_fields","reference":{"name":"111111"},"fields":"*"},
 {"op":"random_names","seed":42},
 {"op":"set_many","values":{"gender":2,"pregnant":false,"babyReady":false}}
]}
```
注意 `clone_to` 与 `copy_fields` 的参照对象必须在执行到该 op 时仍能唯一定位；若先执行 `random_names`，就应改用 `{"serializeId":18}` 这类稳定的 ID 作参照。

**「随机改 20 个男性、30 个女性；宠物与 111111 一致；再执行全部快捷功能」**
```json
{"ops":[
 {"op":"random_gender","male":20,"female":30,"seed":7},
 {"op":"pets_from","pet_name":"CX404"},
 {"op":"send_to_wasteland","count":25},
 {"op":"quick","all":true}
]}
```

**只调整资源 / 顶层字段**
```json
{"ops":[{"op":"raw","path":"vault.storage.resources.Nuka","value":9999}]}
```

## 复杂需求

当 spec ops 不足以表达时，写一个临时 Python 脚本直接调用库 API，避免重复实现加解密：

```python
import sys; sys.path.insert(0, "<skill目录>/scripts")
from shelter_cli import ShelterSave, apply_spec, verify_write, dedupe_hashkeys
save = ShelterSave.load("<存档>")
for c in save.characters():
    ...  # 任意修改 save.data
save.write("<存档>")
assert verify_write("<存档>", save)
```

也可用 `apply_spec(save, spec)` 混合使用 spec ops 与手写逻辑。

## 注意事项

- **人物对象有两处**：`dwellers.dwellers`（主居民）和 `questDwellers.dwellers`（任务中的角色副本，serializeId 可能与主居民重复）。`characters()` 已包含两者，批量操作会自动同步，避免任务结束后被覆盖回去。
- **等级与经验成对修改**：只改 `experience.currentLevel` 不改 `experience.experienceValue`，游戏按经验重算时等级会立刻弹回。
- **小孩不是角色字段**：由 `vault.rooms[*].children[]`、`taskMgr.tasks` 里 duration 10800 的成长任务、以及 `localNotificationMgr` 通知共同构成；必须用 `grow_children` 完整清理，不要只清空某个数组。若把成长任务改成已过期，游戏执行成长回调时会重新分配默认服装，可能覆盖本次统一后的装备。
- **全男性时清掉怀孕状态**：`pregnant`/`babyReady` 对男性无意义；用户未明确要求怀孕时，设为 false。
- **宠物字段是 `equippedPet`**（注意与 `equipedOutfit` / `equipedWeapon` 的拼写不同）。它不是必填字段，很多居民没有；统一宠物时用 `pets_from` 或 `copy_fields` 带 `equippedPet`，会整份复制 `id` + `extraData`（`uniqueName`/`bonus`/`bonusValue`）。存档没有独立的全局宠物注册表，`survivalW.pets` 是生存模式数据，与居民装备无关。
- **不要动 `uniqueData`**：它是传说角色外观模板 ID，改性别时也只改 `gender`。批量"全部字段与某人一致"会复制它，属预期行为，但需向用户说明可能有重复传说角色 ID。
- **备份与还原**：默认自动备份 `.bak`（每次写入刷新）；`--no-backup` 可关闭。还原直接复制备份覆盖即可。
- **加解密快路径**：有 `openssl` 时 CLI 自动使用它做 CBC，输出与纯 Python 实现逐字节一致；`SHELTER_PURE_PYTHON=1` 强制纯 Python 参考实现（排查加解密差异时用）。
- **加解密格式**：AES-256-CBC + PKCS7 + base64，key 为 8 个大端 32-bit words，IV 为 ASCII `tu89geji340t89u2`。详见 `references/save-format.md`。

## 资源

- `scripts/shelter_cli.py` — 零依赖核心库 + CLI（inspect / decrypt / encrypt / apply / verify），可 import。
- `assets/opdata.json` — 22 个 op 的名称、中文标签、风险等级、合法参数与 12 个预设；`--strict` 校验与网页 spec 执行器共用它。
- `references/save-format.md` — 存档结构、字段字典、加解密参数、op 实现细节与陷阱。
