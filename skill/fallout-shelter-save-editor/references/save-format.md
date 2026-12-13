# Fallout Shelter .sav 存档格式参考

来源：`rakion99/shelter-editor`（`js/shelter.js` 的 decrypt/encrypt、`js/DeEn.js` 的 sjcl），并经多个真实存档交叉验证。

## 1. 加解密

`.sav` 文件是**单行 base64 文本**（部分文件末尾带 `\n`），解码后为 AES-256-CBC 密文，明文是紧凑 JSON（无缩进，字段名与顺序需保留语义，但重新 dump 即可）。

| 项 | 值 |
|---|---|
| 算法 | AES-256-CBC + PKCS7 padding |
| Key | 8 个大端 32-bit words `[2815074099, 1725469378, 4039046167, 874293617, 3063605751, 3133984764, 4097598161, 3620741625]`，即 hex `a7ca9f3366d892c2f0bef417341ca971b69ae9f7bacccffcf43c62d1d7d021f9` |
| IV | hex `7475383967656A693334307438397532`，ASCII `tu89geji340t89u2` |
| 明文编码 | UTF-8 JSON（可能含中文，如巧手先生） |
| 密文编码 | base64（无换行） |

等价 openssl 命令：

```bash
openssl enc -d -aes-256-cbc -K a7ca9f33... -iv 74753839... -in ct.bin
openssl enc   -aes-256-cbc -K a7ca9f33... -iv 74753839... -in plain.json
```

纯 Python 实现见 `scripts/shelter_cli.py`，其加密结果与项目自带 sjcl 的 `encrypt()`、openssl `enc` 逐字节一致。

## 2. 顶层结构

常见顶层键（不同版本略有差异）：`timeMgr`, `localNotificationMgr`, `taskMgr`, `ratingMgr`, `specialTheme`, `dwellers`, `constructMgr`, `vault`, `dwellerSpawner`, `deviceName`, `tutorialManager`, `objectiveMgr`, `unlockableMgr`, `survivalW`, `...`, `questDwellers`, `task`, `time`, `viewManager`, `versionCount`。

- `dwellers.dwellers[]` — 主居民数组（决定"人口数"）
- `dwellers.actors[]` — 巧手先生等机器人（不是居民）
- `questDwellers.dwellers[]` — 任务中的角色镜像，`serializeId` 常与主居民中某人重复；改主居民时**必须同步改这里**
- `vault.rooms[]` — 房间；`dwellers`/`children` 是房间内的 ID 引用
- `taskMgr.tasks[]` — 定时任务，`{startTime, endTime, id, paused, rescheduleToOldest}`
- `vault.storage.resources` — Nuka / Food / Energy / Water / StimPack / RadAway 等资源

## 3. 居民（dweller）字段字典

| 字段 | 说明 |
|---|---|
| `serializeId` | 居民唯一 ID，主居民范围内唯一 |
| `name` / `lastName` | 名 / 姓；未命名的小孩常为 `"**"` |
| `gender` | `1` = 女性，`2` = 男性 |
| `pregnant` / `babyReady` | 怀孕 / 可分娩；原版编辑器仅在 gender=1 时显示 |
| `experience.currentLevel` | 等级；`experience.experienceValue` 为经验值，两者需成对修改 |
| `experience.storage`, `accum`, `needLvUp`, `wastelandExperience` | 经验相关辅助字段 |
| `stats.stats[]` | 8 项 SPECIAL，第 0 项为 `Unknown`，其后为 S/P/E/C/I/A/L；每项 `{value, mod, exp, $$hashKey}` |
| `equipedOutfit` | `{id, type:"Outfit", hasBeenAssigned, hasRandonWeaponBeenAssigned}`，`id` 如 `PowerArmor_MkVI` |
| `equipedWeapon` | 同上，`type:"Weapon"`，`id` 如 `GatlingLaser_Vengeance` |
| `equippedPet` | 可选字段（注意拼写），`{id, type:"Pet", hasBeenAssigned, hasRandonWeaponBeenAssigned, extraData:{uniqueName, bonus, bonusValue}}`，`id` 如 `blueyellowmacaw_l`。很多居民没有此字段 |
| `rarity` | `Common` / `Normal` / `Rare` / `Legendary` |
| `uniqueData` | 传说/特殊角色外观模板 ID（如 `L_AlistairTenpenny`）；改性别时不要动 |
| `health` | `{healthValue, radiationValue, permaDeath, lastLevelUpdated, maxHealth}` |
| `happiness` | `{happinessValue}` |
| `relations` | `{relations[], partner, lastPartner, ascendants[6]}`；`ascendants` 非 -1 表示有父母（家谱，成年人也保留） |
| `skinColor` / `hairColor` / `outfitColor` | 颜色整数 |
| `hair`, `faceMask` | 发型与面部模板 |
| `savedRoom` | 所在房间 ID，-1 为未分配 |
| `lastChildBorn` | 上次生育的游戏时间戳，-1 为从未生育 |
| `assigned`, `sawIncident`, `WillGoToWasteland`, `WillBeEvicted`, `IsEvictedWaitingForFollowers` | 状态布尔值 |
| `pendingExperienceReward`, `deathSource`, `deathTime` | 奖励/死亡相关 |
| `$$hashKey` | Angular 运行时对象标识（如 `object:43`），游戏反序列化时忽略；批量克隆时必须保证唯一 |

装备 ID → 显示名的完整字典（163 服装 / 181 武器）来自原项目 `js/shelter.js`，网页版放在 `assets/items.js`。

## 4. 「小孩」的判定与成年

存档里**没有** `isChild` 或 `age` 字段。小孩由三处共同描述：

1. `vault.rooms[<LivingQuarters>].children[]`：每项 `{taskID, dwellerID, notificationID}`，`dwellerID` 对应小孩的 `serializeId`。
2. `taskMgr.tasks` 中 `id` 等于上述 `taskID` 的成长任务，`endTime - startTime == 10800`（3 小时）。
3. `localNotificationMgr.AndroidNotifications` 中 `ID` 等于 `notificationID` 的提醒，`UniqueIDS` 里也有该 ID。

小孩 dweller 本身通常表现为 `rarity: "Common"`、`equipedOutfit.id` 为 `costume_01`~`costume_10`（Casual 系列）、`experience.experienceValue = 0`、`lastChildBorn = -1`、`relations.ascendants` 含父母 ID。这些只是伴随特征，不是判定依据。

**改成成年人**：清空所有房间的 `children`、删除对应成长任务、删除对应本地通知。`grow_children` op 已完整实现。不建议只把成长任务的 `endTime` 改成已过期——游戏执行成长回调时会给新成年人重新分配默认服装/武器，覆盖本次统一后的装备。

## 5. spec op 实现要点

- `set` / `set_many` 使用点路径（如 `experience.currentLevel`），`where` / `exclude` 对 `characters()`（主居民 + 任务副本）逐字段匹配。
- `find_reference` 要求参照条件**恰好匹配 1 个**主居民，否则报错；名字被随机化后应改用 `serializeId`。
- `copy_fields` 的 `fields: "*"` 展开为参照对象除 `serializeId`/`name`/`lastName`/`$$hashKey` 外的全部顶层字段；复制后 `dedupe_hashkeys()` 会重新编号重复的 `$$hashKey`。
- `clone_to` 深拷贝模板，分配递增 `serializeId`、随机且唯一的英文名、唯一 `$$hashKey`（含 `stats.stats[].$$hashKey`），可覆盖 `gender`/`pregnant`/`babyReady`。
- `equipment_from` 只改 `equipedOutfit.id` / `equipedWeapon.id`，保留各对象原有的 `hasBeenAssigned` 等标志。
- `pets_from` 深拷贝参照居民的 `equippedPet`（含 `extraData`）给所有人；参照居民没有宠物时会删除所有人的该字段。
- `random_gender` 用 `seed` 可复现地打乱全部角色，前 `male` 个设为 2、接下来 `female` 个设为 1，其余保持原值；总数超出人数会报错。
- `quick` 的 9 个 action 对应原项目 `js/shelter.js` 里的 `removeRocks` / `unlockrooms` / `unlockrecipes` / `maxSpecialAll` / `maxhappinessAll` / `healAll` / `clearemergency` / `acceptdwellersWaiting` / `unlockthemes`。完整配方表 (311) 与房间解锁表 (20) 取自原项目并与新版存档并集；主题解锁除 `survivalW.collectedThemes.themeList` 外也处理 `specialTheme.eventsThemes`（新版存档的实际主题表）。
- `random_names` 使用内置 55 个名 × 32 个姓（取自游戏真实名字池）组合，`seed` 可复现。
- `apply` 写入前生成 `.bak`，写入后调用 `verify_write()` 独立解密回读比较（忽略 `$$hashKey` 差异）。

## 6. 已知陷阱

- 只改 `currentLevel` 不改 `experienceValue` → 游戏按经验重算，等级弹回。
- 只改主居民不改 `questDwellers` → 任务结束后角色副本覆盖回来。
- 把小孩成长任务改成过期而不清理 `children` → 加载时回调会覆盖统一后的装备。
- 克隆/复制字段后 `$$hashKey` 重复 → Angular 侧可能异常；CLI 已自动去重。
- 人口超过宿舍容量不影响存档加载，游戏只会提示人口已满。
- 大量重复的 `uniqueData`（传说角色模板）通常可正常加载，但可能影响"是否拥有某传说角色"的判定。
