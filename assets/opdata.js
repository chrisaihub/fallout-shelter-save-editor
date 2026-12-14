/* Generated from assets/opdata.json by scripts/build.sh - DO NOT EDIT BY HAND.
   Shared op dictionary for the CLI and the web editor. */
window.OP_DATA = {
  "version": 1,
  "description": "Single source of truth for op names, Chinese labels, risk levels and parameters. Shared by scripts/shelter_cli.py and the web UI (assets/opdata.js is generated from this file by build.sh).",
  "risk_labels": {
    "low": "低风险",
    "medium": "中风险",
    "high": "高风险"
  },
  "ops": {
    "set": {
      "label": "设置居民字段",
      "risk": "low",
      "params": [
        "path",
        "value",
        "where",
        "exclude"
      ]
    },
    "set_many": {
      "label": "批量设置字段",
      "risk": "low",
      "params": [
        "values",
        "where",
        "exclude"
      ]
    },
    "starred_names": {
      "label": "替换带 * 的名字",
      "risk": "low",
      "params": [
        "value",
        "exclude"
      ]
    },
    "random_names": {
      "label": "随机名字",
      "risk": "low",
      "params": [
        "seed",
        "exclude"
      ]
    },
    "equipment_from": {
      "label": "统一服装武器",
      "risk": "low",
      "params": [
        "reference",
        "exclude"
      ]
    },
    "pets_from": {
      "label": "统一宠物",
      "risk": "low",
      "params": [
        "reference",
        "pet_id",
        "pet_name"
      ]
    },
    "copy_fields": {
      "label": "复制字段",
      "risk": "low",
      "params": [
        "reference",
        "fields"
      ]
    },
    "grow_children": {
      "label": "小孩成年",
      "risk": "medium",
      "params": [
        "clean_notifications"
      ]
    },
    "clone_to": {
      "label": "克隆人口",
      "risk": "medium",
      "params": [
        "count",
        "template",
        "gender",
        "pregnant",
        "babyReady",
        "seed"
      ]
    },
    "raw": {
      "label": "原始路径改写",
      "risk": "high",
      "params": [
        "path",
        "value"
      ]
    },
    "random_gender": {
      "label": "随机分配性别",
      "risk": "low",
      "params": [
        "male",
        "female",
        "seed"
      ]
    },
    "send_to_wasteland": {
      "label": "派人前往废土",
      "risk": "medium",
      "params": [
        "count",
        "seed",
        "order",
        "where"
      ]
    },
    "room_layout": {
      "label": "房间布局 / 升级",
      "risk": "medium",
      "params": [
        "inspect",
        "upgrade",
        "merge",
        "level",
        "swap",
        "move"
      ]
    },
    "resources": {
      "label": "资源拉满 / 设置",
      "risk": "low",
      "params": [
        "max",
        "max_value",
        "set",
        "extras"
      ]
    },
    "inventory": {
      "label": "库存编辑",
      "risk": "medium",
      "params": [
        "add",
        "ids",
        "type",
        "add_pet_catalog",
        "remove",
        "clear",
        "bonus_value"
      ]
    },
    "rooms": {
      "label": "房间状态",
      "risk": "low",
      "params": [
        "power",
        "repair",
        "clear_rush",
        "idle",
        "emergency_done"
      ]
    },
    "wasteland": {
      "label": "召回废土队伍",
      "risk": "medium",
      "params": [
        "recall",
        "recall_all",
        "recall_ids",
        "set_field"
      ]
    },
    "objectives": {
      "label": "完成目标 / 成就",
      "risk": "low",
      "params": [
        "complete",
        "nuka_quantum"
      ]
    },
    "stats_window": {
      "label": "终身统计",
      "risk": "low",
      "params": [
        "set",
        "sync"
      ]
    },
    "time": {
      "label": "时间加速（高风险）",
      "risk": "high",
      "params": [
        "complete_tasks",
        "advance"
      ]
    },
    "dweller_extra": {
      "label": "居民扩展字段",
      "risk": "medium",
      "params": [
        "rarity",
        "random_appearance",
        "clear_relations",
        "fields",
        "seed",
        "where"
      ]
    },
    "quick": {
      "label": "快捷功能",
      "risk": "low",
      "params": [
        "all",
        "action",
        "actions",
        "value",
        "level",
        "merge"
      ]
    }
  },
  "presets": [
    {
      "label": "资源一键拉满",
      "ops": [
        {
          "op": "resources",
          "max": true
        }
      ]
    },
    {
      "label": "发 99 个午餐盒",
      "ops": [
        {
          "op": "resources",
          "extras": {
            "LunchBoxesCount": 99
          }
        }
      ]
    },
    {
      "label": "补齐全部宠物目录",
      "ops": [
        {
          "op": "inventory",
          "add_pet_catalog": true
        }
      ]
    },
    {
      "label": "发顶级武器 + 服装",
      "ops": [
        {
          "op": "inventory",
          "add": [
            {
              "id": "GatlingLaser_Vengeance",
              "type": "Weapon"
            },
            {
              "id": "PowerArmor_MkVI",
              "type": "Outfit"
            }
          ]
        }
      ]
    },
    {
      "label": "全部房间供电 / 修复",
      "ops": [
        {
          "op": "rooms",
          "power": true,
          "repair": true,
          "clear_rush": true
        }
      ]
    },
    {
      "label": "房间全部升满级",
      "ops": [
        {
          "op": "room_layout",
          "upgrade": true
        }
      ]
    },
    {
      "label": "完成全部目标与成就",
      "ops": [
        {
          "op": "objectives",
          "complete": true
        }
      ]
    },
    {
      "label": "同步终身统计",
      "ops": [
        {
          "op": "stats_window",
          "sync": true
        }
      ]
    },
    {
      "label": "召回全部废土队伍",
      "ops": [
        {
          "op": "wasteland",
          "recall": true
        }
      ]
    },
    {
      "label": "派 5 人前往废土",
      "ops": [
        {
          "op": "send_to_wasteland",
          "count": 5
        }
      ]
    },
    {
      "label": "全员传说稀有度",
      "ops": [
        {
          "op": "dweller_extra",
          "rarity": "Legendary"
        }
      ]
    },
    {
      "label": "时间加速（高风险）",
      "ops": [
        {
          "op": "time",
          "complete_tasks": true,
          "advance": 3600
        }
      ]
    }
  ]
};
