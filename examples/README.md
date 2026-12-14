# spec 示例

配合 `scripts/shelter_cli.py apply` 使用：

```bash
python3 scripts/shelter_cli.py apply Vault1.sav --spec examples/female_level1.json --dry-run
python3 scripts/shelter_cli.py apply Vault1.sav --spec examples/female_level1.json
```

| 文件 | 效果 |
|---|---|
| `female_level1.json` | 带 `*` 的名字改成 Taylor；全女性、怀孕 + baby ready；全部 1 级（经验归零） |
| `kids_and_equipment.json` | 小孩转成年；带 `*` 名字改 Morgan（111111 除外）；全女性怀孕；服装武器与 111111 一致 |
| `200_males.json` | 以 111111 为模板补足到 200 人、全男性、名字全随机、全部字段与 111111 一致 |
| `quick_fixes.json` | 随机 20 男 / 30 女；宠物、服装、武器、属性与 111111 一致；执行全部 11 项快捷功能 |
| `wasteland_pets_collection.json` | 选 25 人前往废土；全员宠物改成 CX404（`cx404_l`）；点亮全部图鉴（生存指南 6 类） |

单独把巧手先生 / 咔嚓回满血（默认 5000，可用 `value` 自定义）：

```bash
python3 scripts/shelter_cli.py apply Vault1.sav --spec-json '{"ops":[{"op":"quick","action":"heal_mr_handy"}]}'
```

`reference` / `template` 里的 `{"name":"111111"}` 需替换成你存档里真实存在的唯一居民；若名字被随机化，改用 `{"serializeId":18}` 这类稳定 ID。
