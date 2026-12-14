/* Vault-Tec Save Editor — all processing happens locally in the browser.
   Cipher params come from rakion99/shelter-editor (js/shelter.js, js/DeEn.js). */
(() => {
  'use strict';

  const KEY = [2815074099, 1725469378, 4039046167, 874293617,
               3063605751, 3133984764, 4097598161, 3620741625];
  const IV_HEX = '7475383967656A693334307438397532';
  sjcl.beware["CBC mode is dangerous because it doesn't protect message integrity."]();
  const PRP = new sjcl.cipher.aes(KEY);
  const IV = sjcl.codec.hex.toBits(IV_HEX);

  const FIRST_NAMES = ["Andrea","Angela","Ann","Axelle","Barbara","Benjamin","Brittany","Bruce",
    "Charles","Daniel","Denise","Dennis","Edward","Elder","Elizabeth","Emma","Eric","Gary",
    "Gregory","Harkness","Helen","Janet","Jean","Jeffrey","Jesse","Joan","Jonathan","Justin",
    "Kenneth","Kimberly","Kyle","Linda","Lisa","Madison","Michael","Morgan","Pamela","Patrick",
    "Piper","Rebecca","Robert","Rose","Russell","Samuel","Sandra","Sara","Sarah","Stephen",
    "Steven","Tyler","Vincent","William","Willie","Wilzig","Zachary"];
  const LAST_NAMES = ["Armstrong","Bishop","Bowman","Brooks","Bush","Campbell","Crawford","Day",
    "Drake","Duncan","Hart","Hicks","King","Lee","Lord","Lyons","Miller","Mills","Mitchell",
    "Moore","Morgan","Murray","Owens","Perry","Peters","Phillips","Robinson","Simmons","Snow",
    "Taylor","Tenpenny","Walker"];
  const SPECIAL = ['?', 'S', 'P', 'E', 'C', 'I', 'A', 'L'];
  const RARITY_LABELS = { Common: '普通', Normal: '正常', Rare: '稀有', Legendary: '传说' };
  const RESOURCE_LABELS = {
    Nuka: '瓶盖', Food: '食物', Energy: '电力', Water: '水',
    StimPack: '治疗针', RadAway: '消辐宁', NukaColaQuantum: '量子可乐',
    Lunchbox: '午餐盒', MrHandy: '巧手先生', PetCarrier: '宠物箱',
    CraftedOutfit: '已打造服装', CraftedWeapon: '已打造武器', CraftedTheme: '已打造主题',
    DummyUltracite: '超晶', PokerChip: '扑克筹码'
  };
  const DEFAULT_RESOURCES = ['Nuka', 'Food', 'Energy', 'Water', 'StimPack', 'RadAway'];
  const PAGE_SIZE = 25;

  const $ = s => document.querySelector(s);
  const $$ = s => Array.from(document.querySelectorAll(s));
  const clone = o => JSON.parse(JSON.stringify(o));
  const state = { data: null, fileName: '', selected: null, page: 1, search: '',
                  sort: 'default', snapshot: null, originalText: null, roomSel: [],
                  history: [], riskOps: new Set() };

  /* ---------------- crypto ---------------- */
  function decryptText(txt) {
    const bits = sjcl.codec.base64.toBits(txt.trim());
    return JSON.parse(sjcl.codec.utf8String.fromBits(sjcl.mode.cbc.decrypt(PRP, bits, IV)));
  }
  function encryptData(d) {
    const plain = JSON.stringify(d);
    return sjcl.codec.base64.fromBits(
      sjcl.mode.cbc.encrypt(PRP, sjcl.codec.utf8String.toBits(plain), IV));
  }

  /* ---------------- helpers ---------------- */
  function dwellers() { return (state.data && state.data.dwellers && state.data.dwellers.dwellers) || []; }
  function questDwellers() { return (state.data && state.data.questDwellers && state.data.questDwellers.dwellers) || []; }
  function chars() { return dwellers().concat(questDwellers()); }
  function getPath(o, p) {
    let c = o;
    for (const k of p.split('.')) { if (c == null) return undefined; c = c[k]; }
    return c;
  }
  function setPath(o, p, v) {
    const parts = p.split('.'); let c = o;
    for (const k of parts.slice(0, -1)) { if (c[k] == null) c[k] = {}; c = c[k]; }
    c[parts[parts.length - 1]] = v;
  }
  function toast(msg, err) {
    const t = $('#toast');
    const warn = err === 'warn';
    t.textContent = msg; t.className = 'toast show' + (warn ? ' warn' : err ? ' err' : '');
    clearTimeout(toast._timer);
    toast._timer = setTimeout(() => t.className = 'toast', warn ? 5200 : 3200);
  }
  /* 中英对照：中文 (English)；没有译名时回退英文，中文原文不重复加括号 */
  function bilingual(cn, en) {
    if (cn && en && cn !== en) return cn + ' (' + en + ')';
    return cn || en || '';
  }
  function itemLabel(en) { return bilingual((window.ITEM_CN || {})[en], en); }
  function label(id, dict) { return itemLabel(dict[id] || id); }
  function bonusLabel(b) { return bilingual((window.PET_BONUS_CN || {})[b], b); }
  function petEn(id) {
    const p = (window.PET_CATALOG || []).find(x => x.id === id);
    return p ? (p.baseName || p.name) : '';
  }
  function petCn(name, id) {
    if (!name) return '';
    if (/[\u4e00-\u9fff]/.test(name)) return name;  // 存档库存里本来就是中文
    const b = window.PET_BREED_CN || {}, n = window.PET_NAME_CN || {};
    return n[name] || b[name] || b[petEn(id)] || '';
  }
  function petDisplay(id, name) {
    const cn = petCn(name, id), en = petEn(id) || (/[\u4e00-\u9fff]/.test(name || '') ? '' : name);
    return bilingual(cn, en || name) || id;
  }
  function nameOf(c) { return (c.name || '') + ' ' + (c.lastName || ''); }
  function petId(c) { return (c.equippedPet && c.equippedPet.id) || ''; }
  /* Pet choice list, widest source wins:
     1. save's unlocked pet stock  (vault.inventory.items where type == "Pet",
        carries real in-game uniqueName / bonus / bonusValue)
     2. pets already equipped by any dweller
     3. the project's full 130-pet catalog (window.PET_CATALOG)
     The save has no dedicated "complete pet list" field, so the stock list and the
     full catalog are merged; the larger catalog fills every missing id.            */
  function petCatalog() {
    const m = new Map();
    const add = (id, obj, name, group) => {
      const ex = obj.extraData || {};
      const bonus = ex.bonus ? ` · ${bonusLabel(ex.bonus)} +${ex.bonusValue ?? 0}` : '';
      m.set(id, { obj, name, group, label: `${petDisplay(id, name)} (${id})${bonus}` });
    };
    const inv = state.data ? (getPath(state.data, 'vault.inventory.items') || []) : [];
    inv.forEach(it => {
      if (!it || it.type !== 'Pet' || !it.id || m.has(it.id)) return;
      add(it.id, it, (it.extraData || {}).uniqueName || it.id, 'stock');
    });
    chars().forEach(c => {
      const id = petId(c);
      if (id && !m.has(id)) add(id, c.equippedPet, (c.equippedPet.extraData || {}).uniqueName || id, 'equipped');
    });
    (window.PET_CATALOG || []).forEach(p => {
      if (m.has(p.id)) return;
      const val = p.bonusMin ?? 1;
      add(p.id, { id: p.id, type: 'Pet', hasBeenAssigned: false,
        hasRandonWeaponBeenAssigned: false,
        extraData: { uniqueName: p.baseName || p.name, bonus: p.bonus || '', bonusValue: val } },
        p.baseName || p.name, 'all');
    });
    return m;
  }
  function petOptions(selected, includeNone) {
    const cat = petCatalog(), groups = { stock: [], equipped: [], all: [] };
    cat.forEach((v, id) => groups[v.group].push(`<option value="${id}"${id === selected ? ' selected' : ''}>${v.label}</option>`));
    const G = { stock: '库存已解锁', equipped: '已装备', all: '游戏完整目录' };
    let html = includeNone ? '<option value="">无宠物</option>' : '';
    ['stock', 'equipped', 'all'].forEach(k => {
      if (groups[k].length) html += `<optgroup label="${G[k]}（${groups[k].length}）">${groups[k].join('')}</optgroup>`;
    });
    return html;
  }
  function renderPetCatalogInfo() {
    const el = $('#petCatalogInfo'); if (!el) return;
    const cat = petCatalog();
    const stock = [...cat.values()].filter(v => v.group === 'stock').length;
    el.textContent = state.data
      ? `存档库存已解锁 ${stock} 种；游戏完整目录 ${(window.PET_CATALOG || []).length} 种；合并后共 ${cat.size} 项可选（已优先采用更全的列表）。所有名称均为「中文 (English)」中英对照，加成也已汉化。`
      : '载入存档后自动合并存档库存与游戏完整宠物目录。';
  }

  function dedupeHashKeys() {
    const seen = new Set(); let n = 0;
    const next = base => { let h = base, i = 0; while (seen.has(h)) h = base + '_' + (++i); seen.add(h); return h; };
    const fix = (o, prefix) => {
      if (Array.isArray(o)) return o.forEach((v, i) => fix(v, prefix + '_' + i));
      if (o && typeof o === 'object') {
        for (const k of Object.keys(o)) {
          if (k === '$$hashKey') {
            if (seen.has(o[k])) { o[k] = next(prefix + '_h'); n++; } else seen.add(o[k]);
          } else fix(o[k], prefix);
        }
      }
    };
    if (state.data) fix(state.data, 'root');   // full save tree, not just dwellers
    return n;
  }
  function randomPairs(n) {
    const pool = [];
    FIRST_NAMES.forEach(f => LAST_NAMES.forEach(l => pool.push([f, l])));
    for (let i = pool.length - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1)); [pool[i], pool[j]] = [pool[j], pool[i]];
    }
    return pool.slice(0, n);
  }
  function shuffledIndices(n) {
    const a = Array.from({ length: n }, (_, i) => i);
    for (let i = n - 1; i > 0; i--) {
      const j = Math.floor(Math.random() * (i + 1)); [a[i], a[j]] = [a[j], a[i]];
    }
    return a;
  }

  /* ---------------- rendering ---------------- */
  function renderStats() {
    const cs = state.data ? chars() : [];
    const uniq = f => [...new Set(cs.map(f))];
    const kids = state.data ? (state.data.vault.rooms || []).reduce((n, r) => n + (r.children || []).length, 0) : 0;
    const dash = v => state.data ? v : '—';
    const items = [
      ['居民', dash(dwellers().length), ''], ['任务副本', dash(questDwellers().length), ''],
      ['女性', dash(cs.filter(c => c.gender === 1).length), 'cyan'],
      ['男性', dash(cs.filter(c => c.gender === 2).length), 'cyan'],
      ['怀孕', dash(cs.filter(c => c.pregnant).length), ''], ['小孩', dash(kids), ''],
      ['等级', dash(uniq(c => getPath(c, 'experience.currentLevel')).join('/') || '-'), 'cyan'],
      ['宠物种类', dash(uniq(petId).filter(Boolean).length), '']
    ];
    $('#stats').innerHTML = items.map(([k, v, cls]) =>
      `<div class="stat ${cls}"><b>${v}</b><span>${k}</span></div>`).join('');
    $('#dwellerCount').textContent = `· ${dwellers().length} 人`;
  }

  function resourceKeys() {
    const r = state.data ? (getPath(state.data, 'vault.storage.resources') || {}) : {};
    return [...new Set([...DEFAULT_RESOURCES, ...Object.keys(r)])];
  }
  function renderResources() {
    const r = state.data ? (getPath(state.data, 'vault.storage.resources') || {}) : {};
    $('#resources').innerHTML = resourceKeys().map(k =>
      `<div class="res"><label title="${k}">${RESOURCE_LABELS[k] || k}</label>` +
      `<input type="number" data-res="${k}" value="${r[k] ?? 0}" ${state.data ? '' : 'disabled'}></div>`).join('');
  }

  function filtered() {
    let list = dwellers().map((c, i) => ({ c, i }));
    const q = state.search.trim().toLowerCase();
    if (q) list = list.filter(({ c }) => {
      const oid = getPath(c, 'equipedOutfit.id'), wid = getPath(c, 'equipedWeapon.id');
      const pid = petId(c), pname = (c.equippedPet && (c.equippedPet.extraData || {}).uniqueName) || '';
      return [c.name, c.lastName, oid, wid, pid, c.rarity,
        itemLabel(window.OUTFITS[oid] || oid), itemLabel(window.WEAPONS[wid] || wid),
        petDisplay(pid, pname), pname,
        bonusLabel((c.equippedPet && (c.equippedPet.extraData || {}).bonus) || '')]
        .join(' ').toLowerCase().includes(q);
    });
    const s = state.sort;
    if (s !== 'default') list.sort((a, b) => {
      const f = x => s === 'level' ? getPath(x.c, 'experience.currentLevel') || 0
        : s === 'serializeId' ? x.c.serializeId || 0
        : s === 'gender' ? x.c.gender || 0 : (x.c.name || '').toLowerCase();
      const va = f(a), vb = f(b);
      return typeof va === 'number' ? vb - va : String(va).localeCompare(String(vb));
    });
    return list;
  }

  function renderTable() {
    const list = filtered();
    const pages = Math.max(1, Math.ceil(list.length / PAGE_SIZE));
    state.page = Math.min(state.page, pages);
    const slice = list.slice((state.page - 1) * PAGE_SIZE, state.page * PAGE_SIZE);
    $('#dwellerTable').innerHTML = slice.map(({ c }) => {
      const g = c.gender === 1 ? '<span class="tag f">女</span>' : '<span class="tag m">男</span>';
      const rarity = c.rarity === 'Legendary' ? 'legendary' : c.rarity === 'Rare' ? 'rare' : '';
      const status = c.pregnant ? '<span class="tag preg">怀孕</span>' : '<span class="tag">-</span>';
      const pid = petId(c), pname = (c.equippedPet && (c.equippedPet.extraData || {}).uniqueName) || '';
      const pet = pid ? `<span class="tag pet" title="${pid} · ${pname}">${petDisplay(pid, pname)}</span>` : '<span class="tag">无</span>';
      return `<tr data-id="${c.serializeId}" class="${state.selected === c ? 'active' : ''}">
        <td class="mono">${c.serializeId}</td>
        <td class="name">${nameOf(c).trim() || '(无名)'}</td>
        <td>${g}</td><td class="mono">${getPath(c, 'experience.currentLevel') ?? '-'}</td>
        <td><span class="tag ${rarity}">${RARITY_LABELS[c.rarity] || c.rarity || '-'}</span></td>
        <td title="${getPath(c, 'equipedOutfit.id') || ''}">${label(getPath(c, 'equipedOutfit.id'), window.OUTFITS)}</td>
        <td title="${getPath(c, 'equipedWeapon.id') || ''}">${label(getPath(c, 'equipedWeapon.id'), window.WEAPONS)}</td>
        <td>${pet}</td><td>${status}</td></tr>`;
    }).join('') || '<tr><td colspan="9" style="text-align:center;color:var(--muted);padding:24px">' +
      (state.data ? '没有匹配的居民' : '载入 .sav 存档后显示居民名册') + '</td></tr>';

    let pg = `<button data-pg="${state.page - 1}" ${state.page <= 1 ? 'disabled' : ''}>‹</button>`;
    const around = [...new Set([1, pages, state.page - 1, state.page, state.page + 1])]
      .filter(p => p >= 1 && p <= pages).sort((a, b) => a - b);
    around.forEach(p => pg += `<button data-pg="${p}" class="${p === state.page ? 'cur' : ''}">${p}</button>`);
    pg += `<button data-pg="${state.page + 1}" ${state.page >= pages ? 'disabled' : ''}>›</button>`;
    pg += `<span style="margin-left:10px">共 ${list.length} 条</span>`;
    $('#pager').innerHTML = pg;
  }

  function renderPetSelect() {
    const sel = $('#petSelect');
    if (!sel) return;
    const cur = state.selected ? petId(state.selected) : '';
    sel.innerHTML = petOptions(cur, true);
    sel.value = cur || '';
    const ex = state.selected && state.selected.equippedPet && state.selected.equippedPet.extraData;
    if ($('#petBonus')) $('#petBonus').value = ex
      ? `${petDisplay(cur, ex.uniqueName || '')} · ${ex.bonus ? bonusLabel(ex.bonus) : '加成未知'} +${ex.bonusValue ?? 0}` : '无';
    const b = $('#bulkPetSelect');
    if (b) { const prev = b.value || cur; b.innerHTML = petOptions(prev, false); b.value = prev; }
    renderPetCatalogInfo();
  }

  function renderEditor() {
    const c = state.selected;
    $('#editorBody').hidden = !c;
    $('#editorEmpty').hidden = !!c;
    $('#editorName').textContent = c ? `· ${nameOf(c).trim()} (ID ${c.serializeId})` : '';
    $$('#editorBody [data-path]').forEach(el => {
      const v = getPath(c, el.dataset.path);
      if (el.type === 'checkbox') el.checked = !!v;
      else el.value = v == null ? '' : v;
    });
    $('#specialGrid').innerHTML = (c && c.stats && c.stats.stats || []).map((st, i) =>
      `<div><span>${SPECIAL[i] || '?'}</span><input type="number" min="0" max="10" data-special="${i}" value="${st.value}"></div>`).join('');
    renderPetSelect();
  }

  /* ---------------- room layout ---------------- */
  // Vault map: 25 rows. Columns 9 / 19 are the two elevator shafts; the three
  // buildable zones are 0-8, 10-18, 20-28. A room occupies `mergeLevel` cells.
  // `savedRoom` on dwellers references deserializeID, not coordinates, so
  // moving rooms never breaks dweller assignment.
  const ROOM_CN = {
    Entrance: '避难所大门', FakeWasteland: '废土入口', Elevator: '电梯', Storage: '仓库',
    Energy2: '核能发电站', NukaCola: '核子可乐装瓶厂', LivingQuarters: '起居室',
    MedBay: '医疗室', ScienceLab: '科学实验室', WeaponFactory: '武器工坊',
    OutfitFactory: '服装工坊', Overseer: '监督者办公室'
  };
  const ROOM_SHORT = {
    Entrance: '大门', FakeWasteland: '废土', Elevator: '电', Storage: '仓库',
    Energy2: '发电', NukaCola: '可乐', LivingQuarters: '宿舍', MedBay: '医疗',
    ScienceLab: '科学', WeaponFactory: '武器', OutfitFactory: '服装', Overseer: '办公室'
  };
  const ROOM_CLASS = {
    Production: { label: '生产', color: '#f4c158' },
    Consumable: { label: '消耗品', color: '#63d6c4' },
    Crafting:   { label: '制造', color: '#9fb4f5' },
    Facility:   { label: '设施', color: '#8fbf8b' },
    Quest:      { label: '任务', color: '#f27c7c' },
    Utility:    { label: '电梯', color: '#5d7479' }
  };
  const ROOM_MAX_ROW = 24;
  const ROOM_ELEVATOR_COLS = [9, 19];
  const ROOM_ZONES = [[0, 8], [10, 18], [20, 28]];
  const ROOM_NO_UPGRADE = ['Elevator', 'Entrance', 'FakeWasteland'];
  const ROOM_MAX_LEVEL = 3;
  // A vault floor is 12 "slots" (格子): 3 room slots + elevator + 3 + elevator
  // + 3, plus one reserved edge slot. The save stores fine-grained `col`
  // coordinates (0-28 with elevators at 9 / 19); each slot spans 3 columns.
  // The grid is drawn in slots while validation still uses the real col values,
  // so moving a room never writes an invented coordinate into the save.
  const GRID_SLOTS = 12;
  const SLOT_COLS = [0, 3, 6, 9, 10, 13, 16, 19, 20, 23, 26, -1];
  const ELEVATOR_SLOTS = [3, 7];
  function slotOfCol(col) {
    if (col <= 8) return Math.floor(col / 3);
    if (col === 9) return 3;
    if (col <= 18) return 4 + Math.floor((col - 10) / 3);
    if (col === 19) return 7;
    if (col <= 28) return 8 + Math.floor((col - 20) / 3);
    return 11;
  }
  function colOfSlot(slot) {
    const c = SLOT_COLS[slot];
    return c >= 0 ? c : null;
  }
  const CW = 44, RH = 20, PADX = 26, PADY = 18;

  function rooms() { return (state.data && state.data.vault && state.data.vault.rooms) || []; }
  function roomWidth(r) { return r.type === 'Elevator' ? 1 : Math.max(1, +(r.mergeLevel || 1)); }
  function roomCells(r) {
    const out = [];
    for (let c = r.col; c < r.col + roomWidth(r); c++) out.push(r.row + ':' + c);
    return out;
  }
  function roomCanUpgrade(r) {
    // Only `type` decides upgradeability. Some saves tag every production room
    // with class "Utility", so making `class` part of the test can wrongly
    // report 0 upgradeable rooms and make the max-level button look dead.
    return ROOM_NO_UPGRADE.indexOf(r.type) === -1;
  }
  function roomGridErrors(rs) {
    const errs = [], seen = {};
    rs.forEach(r => {
      const w = roomWidth(r), isElev = r.type === 'Elevator';
      const tag = '#' + r.deserializeID + ' ' + (ROOM_CN[r.type] || r.type);
      if (!(r.row >= 0 && r.row <= ROOM_MAX_ROW)) errs.push(tag + ' 行超出范围');
      if (isElev) {
        if (ROOM_ELEVATOR_COLS.indexOf(r.col) === -1) errs.push(tag + ' 电梯不在固定电梯列');
      } else {
        const zone = ROOM_ZONES.find(z => r.col >= z[0] && r.col <= z[1]);
        if (!zone || r.col + w - 1 > zone[1]) errs.push(tag + ' 越过可建区域或电梯井');
      }
      roomCells(r).forEach(k => {
        if (seen[k] !== undefined) errs.push(tag + ' 与 #' + seen[k] + ' 重叠');
        seen[k] = r.deserializeID;
      });
    });
    return errs;
  }
  function maxRooms() {
    const rs = rooms(), up = rs.filter(roomCanUpgrade);
    const todo = up.filter(r => r.level !== ROOM_MAX_LEVEL);
    todo.forEach(r => { r.level = ROOM_MAX_LEVEL; });
    if (!todo.length)
      return `无需升级：${up.length} 间可升级房间已经是最高等级 Lv${ROOM_MAX_LEVEL}（电梯 / 大门 / 废土入口不参与升级）`;
    return `一键房间升满级：${todo.length} 间升到 Lv${ROOM_MAX_LEVEL}（共 ${up.length} 间可升级，现已全部满级）`;
  }
  function escHtml(s) {
    return String(s).replace(/[&<>"]/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;' }[c]));
  }
  function renderRoomGrid() {
    const svg = $('#roomGrid'), info = $('#roomGridInfo'), legend = $('#roomLegend');
    if (!svg) return;
    const rs = rooms();
    if (!rs.length) {
      svg.innerHTML = ''; svg.removeAttribute('viewBox');
      if (info) info.textContent = '';
      if (legend) legend.innerHTML = '';
      return;
    }
    const W = PADX + GRID_SLOTS * CW, H = PADY + 25 * RH;
    svg.setAttribute('viewBox', `0 0 ${W} ${H}`);
    const errs = roomGridErrors(rs);
    const o = [`<rect class="room-hit" x="${PADX}" y="${PADY}" width="${GRID_SLOTS * CW}" height="${25 * RH}" fill="transparent"/>`];
    // elevator shafts (slots 3 and 7)
    ELEVATOR_SLOTS.forEach(s => o.push(
      `<rect x="${PADX + s * CW}" y="${PADY}" width="${CW}" height="${25 * RH}" fill="rgba(99,214,196,.07)"/>`));
    // zone dividers
    ELEVATOR_SLOTS.forEach(s => o.push(
      `<line x1="${PADX + s * CW}" y1="${PADY}" x2="${PADX + s * CW}" y2="${PADY + 25 * RH}" stroke="#2c464c" stroke-dasharray="3 3"/>`));
    // row numbers (floor numbers)
    for (let r = 0; r <= ROOM_MAX_ROW; r++)
      o.push(`<text x="3" y="${PADY + r * RH + 13}" class="room-axis">${r}</text>`);
    // slot numbers across the top
    for (let s = 0; s < GRID_SLOTS; s++)
      o.push(`<text x="${PADX + s * CW + 15}" y="${PADY - 5}" class="room-axis">${s}</text>`);
    // rooms: one room occupies exactly one of the 12 slots
    rs.forEach(r => {
      const w = roomWidth(r), slot = slotOfCol(r.col);
      const ci = ROOM_CLASS[r.class] || ROOM_CLASS.Facility;
      const x = PADX + slot * CW, y = PADY + r.row * RH;
      const sel = state.roomSel.indexOf(r.deserializeID) >= 0;
      const isElev = r.type === 'Elevator';
      const bw = CW - 2, bh = RH - 2;
      o.push(`<g data-rid="${r.deserializeID}" class="room-g${sel ? ' room-sel' : ''}">`);
      o.push(`<rect x="${x + 1}" y="${y + 1}" width="${bw}" height="${bh}" rx="2"` +
        ` fill="${ci.color}" fill-opacity="${isElev ? .28 : (sel ? .55 : .22)}"` +
        ` stroke="${sel ? '#ffffff' : ci.color}" stroke-opacity="${sel ? 1 : .7}"` +
        ` stroke-width="${sel ? 2 : 1}"/>`);
      o.push(`<text x="${x + 3}" y="${y + 9}" class="room-text" fill="${ci.color}">${escHtml(ROOM_SHORT[r.type] || r.type)}</text>`);
      if (!isElev)
        o.push(`<text x="${x + 3}" y="${y + 17}" class="room-sub">Lv${r.level} · ${w}联</text>`);
      o.push(`<title>#${r.deserializeID} ${escHtml(ROOM_CN[r.type] || r.type)} · 第${r.row}层 第${slot}格 · 等级${r.level} · ${w}联 · col ${r.col}</title>`);
      o.push('</g>');
    });
    svg.innerHTML = o.join('');
    if (info) {
      const up = rs.filter(roomCanUpgrade).length;
      const maxed = rs.filter(r => roomCanUpgrade(r) && r.level === ROOM_MAX_LEVEL).length;
      info.textContent = `${rs.length} 间 · 每层 ${GRID_SLOTS} 格 · 等级上限 Lv${ROOM_MAX_LEVEL} · 可升级 ${up} 间（已满级 ${maxed}，未满 ${up - maxed}） · ` +
        (errs.length ? `布局异常 ${errs.length} 处` : '布局合法 ✓');
    const maxBtn = $('#btnRoomMax');
    if (maxBtn) maxBtn.textContent = up && maxed === up
      ? `一键升满级（已全部 Lv${ROOM_MAX_LEVEL}）`
      : `一键升满级（还有 ${up - maxed} 间未满）`;
    }
    if (legend) legend.innerHTML = Object.keys(ROOM_CLASS).map(k =>
      `<span><i style="background:${ROOM_CLASS[k].color}"></i>${ROOM_CLASS[k].label}</span>`).join('') +
      `<span class="room-sel-tip">已选 ${state.roomSel.length}/2` +
      (state.roomSel.length === 1 ? ' · 点空白处移动' : state.roomSel.length === 2 ? ' · 可交换' : ' · 点两个房间') +
      `</span>`;
    const btn = $('#btnRoomSwap');
    if (btn) btn.disabled = state.roomSel.length !== 2;
  }
  function swapSelectedRooms() {
    if (!state.data) { toast('请先载入存档', true); return; }
    if (state.roomSel.length !== 2) { toast('请先点击选择两个房间', true); return; }
    const rs = rooms(), by = new Map(rs.map(r => [r.deserializeID, r]));
    const a = by.get(state.roomSel[0]), b = by.get(state.roomSel[1]);
    if (!a || !b) { state.roomSel = []; renderRoomGrid(); return; }
    pushHistory(`交换房间 #${a.deserializeID} ↔ #${b.deserializeID}`);
    const bak = [a.row, a.col, b.row, b.col];
    a.row = bak[2]; a.col = bak[3]; b.row = bak[0]; b.col = bak[1];
    const errs = roomGridErrors(rs);
    if (errs.length) {
      a.row = bak[0]; a.col = bak[1]; b.row = bak[2]; b.col = bak[3];
      state.history.pop(); updateHistoryUI();
      toast('无法交换：' + errs[0], true); return;
    }
    const desc = `#${a.deserializeID} ${ROOM_CN[a.type] || a.type} ↔ #${b.deserializeID} ${ROOM_CN[b.type] || b.type}`;
    state.roomSel = [];
    renderAll();
    toast('✓ 已交换 ' + desc + '（布局校验通过）');
  }
  function moveSelectedRoom(row, col) {
    if (state.roomSel.length !== 1) return;
    const rs = rooms(), r = rs.find(x => x.deserializeID === state.roomSel[0]);
    if (!r) return;
    pushHistory(`移动房间 #${r.deserializeID}`);
    const bak = [r.row, r.col];
    r.row = row; r.col = col;
    const errs = roomGridErrors(rs);
    if (errs.length) {
      r.row = bak[0]; r.col = bak[1];
      state.history.pop(); updateHistoryUI();
      toast('无法移动：' + errs[0], true); return;
    }
    const desc = `#${r.deserializeID} ${ROOM_CN[r.type] || r.type}`;
    state.roomSel = [];
    renderAll();
    toast(`✓ 已把 ${desc} 移到 第${row}层 第${slotOfCol(col)}格（布局校验通过）`);
  }

  function renderAll() {
    renderStats(); renderResources(); renderTable(); renderEditor(); renderRoomGrid();
    const dr = $('#diffReport');
    if (dr && !dr.hidden) renderDiffReport();
  }

  /* ---------------- bulk operations ---------------- */
  function requireSelected() {
    if (!state.selected) { toast('请先在名册中选择一位居民作为模板', true); return false; }
    return true;
  }
  const bulk = {
    female: () => { chars().forEach(c => c.gender = 1); return '全部设为女性'; },
    male: () => { chars().forEach(c => c.gender = 2); return '全部设为男性'; },
    randomGender: () => {
      const nm = parseInt($('#maleCount').value, 10), nf = parseInt($('#femaleCount').value, 10);
      if (!(nm >= 0) || !(nf >= 0)) { toast('请输入有效的男性 / 女性人数', true); return null; }
      const cs = chars();
      if (nm + nf > cs.length) { toast(`人数超出居民总数（${cs.length} 人）`, true); return null; }
      const idx = shuffledIndices(cs.length);
      idx.slice(0, nm).forEach(i => cs[i].gender = 2);
      idx.slice(nm, nm + nf).forEach(i => cs[i].gender = 1);
      return `随机设置 ${nm} 名男性、${nf} 名女性（其余 ${cs.length - nm - nf} 人保持不变）`;
    },
    pregnant: () => { chars().forEach(c => { c.pregnant = true; c.babyReady = true; }); return '全部怀孕且婴儿待产'; },
    notpregnant: () => { chars().forEach(c => { c.pregnant = false; c.babyReady = false; }); return '已清除怀孕状态'; },
    level: () => {
      const n = parseInt($('#levelInput').value, 10);
      if (!(n >= 1)) { toast('请输入有效等级', true); return null; }
      chars().forEach(c => { setPath(c, 'experience.currentLevel', n); setPath(c, 'experience.experienceValue', 0); });
      return `全部设为 ${n} 级（经验归零）`;
    },
    starred: () => {
      const v = $('#starName').value.trim() || 'Morgan';
      const ex = $('#exceptName').value.trim();
      let n = 0;
      chars().forEach(c => {
        if (ex && (c.name === ex || c.lastName === ex)) return;
        ['name', 'lastName'].forEach(k => { if (String(c[k] || '').includes('*')) { c[k] = v; n++; } });
      });
      return `替换 ${n} 处带 * 的名字为 ${v}`;
    },
    randomNames: () => {
      const ex = $('#exceptName').value.trim();
      const targets = chars().filter(c => !(ex && (c.name === ex || c.lastName === ex)));
      const pairs = randomPairs(targets.length);
      targets.forEach((c, i) => { c.name = pairs[i][0]; c.lastName = pairs[i][1]; });
      return `随机重命名 ${targets.length} 人`;
    },
    equipment: () => {
      if (!requireSelected()) return null;
      const o = getPath(state.selected, 'equipedOutfit.id'), w = getPath(state.selected, 'equipedWeapon.id');
      chars().forEach(c => {
        if (!c.equipedOutfit) c.equipedOutfit = { id: o, type: 'Outfit', hasBeenAssigned: false, hasRandonWeaponBeenAssigned: false };
        else c.equipedOutfit.id = o;
        if (!c.equipedWeapon) c.equipedWeapon = { id: w, type: 'Weapon', hasBeenAssigned: false, hasRandonWeaponBeenAssigned: false };
        else c.equipedWeapon.id = w;
      });
      return `服装 / 武器统一为 ${label(o, OUTFITS)} + ${label(w, WEAPONS)}`;
    },
    pet: () => {
      if (!requireSelected()) return null;
      const src = state.selected.equippedPet;
      const v = src ? clone(src) : null;
      let n = 0;
      chars().forEach(c => {
        if (v) { c.equippedPet = clone(v); n++; }
        else if (c.equippedPet) { delete c.equippedPet; n++; }
      });
      return v ? `宠物统一为 ${v.id}（${n} 人）` : `已清除所有人的宠物（${n} 人）`;
    },
    petById: () => {
      const b = $('#bulkPetSelect'), id = b && b.value;
      if (!id) { toast('请先在宠物列表中选择一只宠物', true); return null; }
      const entry = petCatalog().get(id);
      if (!entry) { toast('找不到该宠物数据', true); return null; }
      chars().forEach(c => { c.equippedPet = clone(entry.obj); });
      return `全员宠物设为 ${entry.name}（${id}，${chars().length} 人）`;
    },
    special: () => {
      if (!requireSelected()) return null;
      const s = clone(state.selected.stats);
      chars().forEach(c => c.stats = clone(s));
      dedupeHashKeys();
      return 'S.P.E.C.I.A.L 属性已统一';
    },
    allFields: () => {
      if (!requireSelected()) return null;
      const tpl = clone(state.selected);
      const protect = ['serializeId', 'name', 'lastName', '$$hashKey'];
      chars().forEach(c => {
        Object.keys(tpl).forEach(k => { if (!protect.includes(k)) c[k] = clone(tpl[k]); });
      });
      dedupeHashKeys();
      return '全部字段已与选中居民一致（保留 ID 与名字）';
    },
    kidsToAdults: () => {
      const rooms = (state.data.vault && state.data.vault.rooms) || [];
      const ids = new Set(), notifs = new Set();
      rooms.forEach(r => (r.children || []).forEach(ch => {
        if (ch.taskID != null) ids.add(ch.taskID);
        if (ch.notificationID != null && ch.notificationID !== -1) notifs.add(ch.notificationID);
      }));
      rooms.forEach(r => { if (r.children && r.children.length) r.children = []; });
      const tm = state.data.taskMgr;
      if (tm && tm.tasks) tm.tasks = tm.tasks.filter(t => !ids.has(t.id));
      const lm = state.data.localNotificationMgr;
      if (lm) {
        if (lm.AndroidNotifications) lm.AndroidNotifications = lm.AndroidNotifications.filter(n => !notifs.has(n.ID));
        if (lm.UniqueIDS) lm.UniqueIDS = lm.UniqueIDS.filter(i => !notifs.has(i));
      }
      return `小孩已成年（移除 ${ids.size} 个成长任务）`;
    },
    cloneTo: () => {
      if (!requireSelected()) return null;
      const n = parseInt($('#cloneCount').value, 10);
      if (!(n >= 1 && n <= 500)) { toast('请输入 1–500 的人数', true); return null; }
      const a = dwellers();
      if (n <= a.length) { toast(`当前已有 ${a.length} 人，目标人数需更大`, true); return null; }
      const need = n - a.length;
      const tpl = clone(state.selected);
      const used = new Set(chars().map(c => c.name + '|' + c.lastName));
      const pairs = randomPairs(need + 10).filter(p => !used.has(p[0] + '|' + p[1]));
      const maxId = Math.max(...a.map(c => c.serializeId || 0));
      for (let i = 0; i < need; i++) {
        const c = clone(tpl);
        c.serializeId = maxId + i + 1;
        c.name = pairs[i][0]; c.lastName = pairs[i][1];
        c.$$hashKey = 'object:gen' + i + '_' + Math.random().toString(36).slice(2, 7);
        (c.stats && c.stats.stats || []).forEach((st, j) => st.$$hashKey = c.$$hashKey + '_s' + j);
        a.push(c);
      }
      // P0: keep vault.rooms[].dwellers and savedRoom consistent (2 dwellers/cell).
      const rl = rooms(), byId = new Map(rl.map(r => [r.deserializeID, r]));
      const cap = r => 2 * roomWidth(r);
      let assigned = 0, unassigned = 0;
      a.slice(-need).forEach(c => {
        let r = byId.get(c.savedRoom);
        if (!r || r.type === 'Elevator' || (r.dwellers || []).length >= cap(r))
          r = rl.find(x => x.type !== 'Elevator' && (x.dwellers || []).length < cap(x));
        if (!r) { c.savedRoom = -1; unassigned++; }
        else { c.savedRoom = r.deserializeID; (r.dwellers || (r.dwellers = [])).push(c.serializeId); assigned++; }
      });
      return `新增 ${need} 人，现共 ${a.length} 人（分派进房间 ${assigned} 人` +
             (unassigned ? `，未分配 ${unassigned} 人` : '') + '）';
    }
  };

  function applyBulk(name) {
    if (!state.data) { toast('请先载入存档', true); return; }
    pushHistory('批量：' + name);
    const msg = bulk[name]();
    if (msg === null) { state.history.pop(); updateHistoryUI(); return; }
    dedupeHashKeys();
    renderAll();
    toast('✓ ' + msg);
  }

  function applyEquipmentAndSpecial() {
    if (!state.data) { toast('请先载入存档', true); return; }
    if (!requireSelected()) return;
    pushHistory('装备 / 属性 / 宠物应用到全员');
    bulk.equipment(); bulk.special(); bulk.pet();
    dedupeHashKeys(); renderAll();
    toast('✓ 已把选中居民的服装 / 武器 / 属性 / 宠物应用到所有人');
  }

  /* ---------------- quick fixes (ported from rakion99/shelter-editor) ---------------- */
  const quick = {
    removeRocks: () => {
      const v = state.data.vault || (state.data.vault = {});
      const n = (v.rocks || []).length;
      v.rocks = [];
      return `移除岩石（原有 ${n} 块）`;
    },
    unlockRooms: () => {
      // P0: union instead of overwrite; never discard objective progress.
      const u = state.data.unlockableMgr || (state.data.unlockableMgr = {});
      const cur = u.claimed || [], have = new Set(cur);
      (window.ROOM_UNLOCKS || []).forEach(x => { if (!have.has(x)) { cur.push(x); have.add(x); } });
      u.claimed = cur;
      return `解锁全部房间（${u.claimed.length} 项，保留进行中的目标进度）`;
    },
    unlockRecipes: () => {
      // P0: keep save-specific recipe IDs, only add missing ones.
      const sw = state.data.survivalW || (state.data.survivalW = {});
      const cur = sw.recipes || [], have = new Set(cur);
      (window.ALL_RECIPES || []).forEach(x => { if (!have.has(x)) { cur.push(x); have.add(x); } });
      sw.recipes = cur;
      return `解锁全部配方（${sw.recipes.length} 项，保留存档特有配方）`;
    },
    maxStats: () => {
      // P0: clear training exp at max value, keep `mod` (equipment/pet bonus).
      let n = 0, cleared = 0;
      chars().forEach(c => ((c.stats && c.stats.stats) || []).forEach(s => {
        s.value = 10; if (s.exp) { s.exp = 0; cleared++; } n++;
      }));
      return `全部居民属性拉满（${n} 项，清除训练进度 ${cleared} 项，保留装备加成）`;
    },
    maxHappiness: () => {
      chars().forEach(c => { if (!c.happiness) c.happiness = {}; c.happiness.happinessValue = 100; });
      return `全部居民幸福度拉满（${chars().length} 人）`;
    },
    healAll: () => {
      chars().forEach(c => {
        if (!c.health) return;
        c.health.radiationValue = 0;
        c.health.healthValue = c.health.maxHealth;
      });
      return `治疗全部居民（${chars().length} 人）`;
    },
    healMrHandy: () => {
      // 巧手先生 / 咔嚓(SnipSnip) 存在 dwellers.actors[]，characterType=2 且带 MrHandyVariantID。
      // 5000 是游戏内机器人的满血值；characterType=3 是宠物 actor，不动。
      const MAX = 5000;
      let n = 0, revived = 0;
      ['dwellers', 'questDwellers'].forEach(k => {
        const list = ((state.data[k] || {}).actors) || [];
        list.forEach(a => {
          if (a.characterType !== 2 && !('MrHandyVariantID' in a)) return;
          a.health = MAX;
          if (a.death) { a.death = false; revived++; }
          n++;
        });
      });
      return `恢复 ${n} 个巧手先生 / 咔嚓生命值至 ${MAX}${revived ? `（复活 ${revived} 个）` : ''}`;
    },
    clearEmergency: () => {
      const rooms = (state.data.vault && state.data.vault.rooms) || [];
      rooms.forEach(r => r.currentStateName = 'Idle');
      return `清除所有房间紧急状态（${rooms.length} 间）`;
    },
    acceptWaiting: () => {
      const s = state.data.dwellerSpawner || (state.data.dwellerSpawner = {});
      const n = (s.dwellersWaiting || []).length;
      s.dwellersWaiting = [];
      return `接受所有等待中的居民（清空 ${n} 人等待队列）`;
    },
    unlockThemes: () => {
      let n = 0;
      const tl = ((state.data.survivalW || {}).collectedThemes || {}).themeList || [];
      tl.forEach(t => {
        if (!t.extraData) t.extraData = {};
        t.extraData.partsCollectedCount = 9; t.extraData.IsNew = true; n++;
      });
      const ev = (state.data.specialTheme || {}).eventsThemes || {};
      Object.keys(ev).forEach(k => {
        const t = ev[k]; if (!t.extraData) t.extraData = {};
        t.extraData.partsCollectedCount = 9;
        t.extraData.IsCrafted = true; t.extraData.IsClaimed = true; t.extraData.IsNew = true; n++;
      });
      return `解锁全部主题（${n} 项）`;
    },
    maxRooms: maxRooms,
    unlockCollection: () => {
      // 生存指南（Survival Guide）图鉴：survivalW.<key> 是 "N"/"O" + code 的字符串列表。
      // "N" = 已收集且点亮 NEW 徽章，"O" = 已查看。缺失的 code 一律补 "N"。
      const sw = state.data.survivalW || (state.data.survivalW = {});
      const codes = window.COLLECTION_CODES || {};
      let added = 0;
      Object.keys(codes).forEach(k => {
        const cur = sw[k] || [];
        const have = new Set(cur.map(e => String(e).slice(1)));
        const miss = codes[k].filter(c => !have.has(String(c)));
        sw[k] = cur.concat(miss.map(c => 'N' + c));
        added += miss.length;
      });
      return `点亮全部图鉴（新增 ${added} 项，共 ${Object.keys(codes).reduce((n, k) => n + sw[k].length, 0)} 项）`;
    }
  };
  const QUICK_ORDER = ['removeRocks', 'unlockRooms', 'unlockRecipes', 'maxStats', 'maxHappiness',
                       'healAll', 'healMrHandy', 'clearEmergency', 'acceptWaiting', 'unlockThemes',
                       'unlockCollection', 'maxRooms'];
  function applyQuick(names) {
    if (!state.data) { toast('请先载入存档', true); return; }
    const before = JSON.stringify(state.data);
    pushHistory(names.length === 1 ? '快捷：' + names[0] : `快捷功能（${names.length} 项）`);
    const results = names.map(k => quick[k]()).filter(Boolean);
    const unchanged = JSON.stringify(state.data) === before;
    if (unchanged) { state.history.pop(); updateHistoryUI(); }
    renderAll();
    const msg = results.length === 1 ? results[0] : `已执行 ${results.length} 项快捷功能`;
    // No change at all (e.g. every room already Lv3) deserves an explicit,
    // longer-lasting notice instead of looking like the button did nothing.
    toast(unchanged && names.length === 1 ? 'ⓘ ' + msg : '✓ ' + msg,
          unchanged && names.length === 1 ? 'warn' : false);
  }

  /* ---------------- history / diff / spec engine (P2) ---------------- */
  function pushHistory(label) {
    if (!state.data) return;
    state.history.push({ label, snapshot: JSON.stringify(state.data) });
    if (state.history.length > 20) state.history.shift();
    updateHistoryUI();
  }
  function updateHistoryUI() {
    const b = $('#btnUndo');
    if (b) { b.disabled = state.history.length === 0;
      b.textContent = state.history.length ? `撤销上一步（${state.history.length}）` : '撤销上一步'; }
  }
  function undoStep() {
    if (!state.history.length) { toast('没有可撤销的操作', true); return; }
    const h = state.history.pop();
    state.data = JSON.parse(h.snapshot);
    state.selected = null; state.roomSel = [];
    renderAll(); updateHistoryUI();
    toast('✓ 已撤销：' + h.label);
  }
  function diffPaths(a, b, limit = 3000) {
    const out = [];
    const walk = (x, y, p) => {
      if (out.length >= limit) return;
      if (x === null || y === null || typeof x !== typeof y || Array.isArray(x) !== Array.isArray(y)) {
        if (x !== y) out.push(p); return;
      }
      if (Array.isArray(x)) {
        if (x.length !== y.length) out.push(`${p}[length ${x.length}->${y.length}]`);
        for (let i = 0; i < Math.min(x.length, y.length); i++) walk(x[i], y[i], p + '/' + i);
      } else if (x && typeof x === 'object') {
        new Set([...Object.keys(x), ...Object.keys(y)]).forEach(k => {
          if (!(k in x) || !(k in y)) out.push(p + '/' + k);
          else walk(x[k], y[k], p + '/' + k);
        });
      } else if (x !== y) out.push(p);
    };
    walk(a, b, '');
    return out;
  }
  function currentDiff() { return state.snapshot ? diffPaths(JSON.parse(state.snapshot), state.data) : []; }
  function renderDiffReport() {
    const box = $('#diffReport'); if (!box) return;
    const paths = currentDiff();
    if (!paths.length) { box.hidden = true; box.innerHTML = ''; return; }
    box.hidden = false;
    const risks = [...state.riskOps].map(k => (window.OP_DATA.ops[k] || {}).label || k);
    box.innerHTML = `<strong>改动清单</strong>：共 ${paths.length} 处 JSON 路径变化` +
      (risks.length ? ` · <span class="risk">高风险操作：${risks.join('、')}</span>` : '') +
      `<div class="diff-paths">${paths.slice(0, 30).map(escHtml).join('<br>')}` +
      (paths.length > 30 ? `<br>… 另有 ${paths.length - 30} 处` : '') + '</div>';
  }
  function buildExportReport() {
    const el = $('#exportReport'); if (!el) return;
    const paths = currentDiff(), risks = [...state.riskOps];
    el.hidden = false;
    el.innerHTML = `<strong>导出前校验</strong>：加密回读校验通过 · 改动 ${paths.length} 处` +
      (risks.length ? ` · <span class="risk">含高风险操作 ${risks.join('、')}，建议先备份存档</span>` : '') +
      ` · 历史快照 ${state.history.length} 步可撤销`;
  }
  function assignDwellerToRoom(c) {
    const rs = rooms(), byId = new Map(rs.map(r => [r.deserializeID, r]));
    const cap = r => 2 * roomWidth(r);
    let r = byId.get(c.savedRoom);
    if (!r || r.type === 'Elevator' || (r.dwellers || []).length >= cap(r))
      r = rs.find(x => x.type !== 'Elevator' && (x.dwellers || []).length < cap(x));
    if (!r) { c.savedRoom = -1; return null; }
    c.savedRoom = r.deserializeID;
    (r.dwellers || (r.dwellers = [])).push(c.serializeId);
    return r.deserializeID;
  }
  function newWastelandTeam(c, index, resKeys) {
    const res = {}, bonus = {};
    resKeys.forEach(k => { res[k] = 0; bonus[k] = 0; });
    res.StimPack = 25; res.RadAway = 25;
    const equip = { storage: { resources: res, bonus }, inventory: { items: [] },
      dwellers: [], questClues: [], collectedThemes: { themeList: [] } };
    const perf = {};
    ['numberCombatsWon', 'numberCriticalHitsPerformed', 'numberPerfectCriticalHitsPerformed',
     'numberContainersCollected', 'numberCapsCollected', 'numberLevelsGained',
     'numberLevelsGainedWithBonus'].forEach(k => perf[k] = 0);
    return { dwellers: [c.serializeId], actors: [], returnTripDuration: 0,
      elapsedTimeAliveExploring: 0, elapsedReturningTime: 0, teamIndex: index,
      teamType: 'Explore', status: 'Exploring', logs: [], missedEncounters: 0,
      introMessages: 0, notificationID: -1, notificationQuestArrivalID: -1,
      isForceReturningToVault: false, isSkippingTime: false, isDoingQuest: false,
      questSucceeded: false, questDone: false, teamEquipment: equip,
      questteamQuestSeed: -1, retryCount: 0, questOverallPerformance: perf,
      initialItems: [{ initWeapon: (c.equipedWeapon || {}).id || '',
        initOutfit: (c.equipedOutfit || {}).id || '', initPet: (c.equippedPet || {}).id || '' }],
      postQuestStimpakDifference: 0, postQuestRadawayDifference: 0, initialRadDamage: [] };
  }

  // Web implementation of the shared op semantics (mirrors scripts/shelter_cli.py).
  // Helpers shared by the dweller-level ops below.
  const matchDweller = (c, where, exclude) => {
    if (exclude && Object.entries(exclude).some(([k, v]) => getPath(c, k) === v)) return false;
    if (!where) return true;
    return Object.entries(where).every(([k, v]) => getPath(c, k) === v);
  };
  const findRef = ref => {
    const hits = dwellers().filter(c => matchDweller(c, ref));
    if (hits.length !== 1) throw new Error(`reference 匹配到 ${hits.length} 位居民（需恰好 1 位）`);
    return hits[0];
  };
  const seeded = s => { let x = (s ?? 1) >>> 0; return () => {
    x = (Math.imul(x, 1664525) + 1013904223) >>> 0; return x / 4294967296; }; };
  const namePairs = (n, seed) => {
    const r = seeded(seed ?? 1), out = [], used = new Set();
    while (out.length < n) {
      const p = [FIRST_NAMES[Math.floor(r() * FIRST_NAMES.length)],
                 LAST_NAMES[Math.floor(r() * LAST_NAMES.length)]], k = p.join('|');
      if (!used.has(k)) { used.add(k); out.push(p); }
    }
    return out;
  };

  const OP_IMPL = {
    set(o) {
      if (!('path' in o) || !('value' in o)) throw new Error('set 需要 path 与 value');
      const hits = chars().filter(c => matchDweller(c, o.where, o.exclude));
      hits.forEach(c => setPath(c, o.path, clone(o.value)));
      return { path: o.path, changed: hits.length };
    },
    set_many(o) {
      if (!o.values) throw new Error('set_many 需要 values');
      const hits = chars().filter(c => matchDweller(c, o.where, o.exclude));
      hits.forEach(c => Object.entries(o.values).forEach(([p, v]) => setPath(c, p, clone(v))));
      return { paths: Object.keys(o.values), changed: hits.length };
    },
    starred_names(o) {
      const v = o.value ?? 'Morgan'; let n = 0;
      chars().forEach(c => {
        if (o.exclude && matchDweller(c, null, o.exclude)) return;
        ['name', 'lastName'].forEach(k => {
          if (String(c[k] || '').includes('*')) { c[k] = v; n++; }
        });
      });
      return { name: v, changed_fields: n };
    },
    random_names(o) {
      const targets = chars().filter(c => !(o.exclude && matchDweller(c, null, o.exclude)));
      const pairs = namePairs(targets.length, o.seed);
      targets.forEach((c, i) => { c.name = pairs[i][0]; c.lastName = pairs[i][1]; });
      return { changed: targets.length };
    },
    equipment_from(o) {
      const ref = findRef(o.reference || { name: '111111' });
      const targets = chars().filter(c => !(o.exclude && matchDweller(c, null, o.exclude)));
      targets.forEach(c => {
        ['equipedOutfit', 'equipedWeapon'].forEach(k => {
          if (c[k] && typeof c[k] === 'object' && ref[k]) c[k].id = ref[k].id;
          else if (ref[k]) c[k] = clone(ref[k]);
        });
      });
      return { reference: o.reference, outfit: (ref.equipedOutfit || {}).id,
               weapon: (ref.equipedWeapon || {}).id, changed: targets.length };
    },
    copy_fields(o) {
      const ref = findRef(o.reference || { name: '111111' });
      const protectedK = new Set(['serializeId', 'name', 'lastName', '$$hashKey']);
      let fields = o.fields || '*';
      if (fields === '*') fields = Object.keys(ref).filter(k => !protectedK.has(k));
      if (!Array.isArray(fields)) throw new Error('copy_fields.fields 需为数组或 "*"');
      const targets = chars().filter(c => matchDweller(c, o.where, o.exclude));
      targets.forEach(c => fields.forEach(f => {
        if (protectedK.has(f)) return;
        if (f in ref) setPath(c, f, clone(ref[f]));
        else if (f.includes('.')) { const seg = f.split('.'),
               parent = getPath(c, seg.slice(0, -1).join('.'));
               if (parent && typeof parent === 'object') delete parent[seg[seg.length - 1]]; }
        else delete c[f];
      }));
      return { reference: o.reference, fields, changed: targets.length };
    },
    grow_children(o) {
      const growIds = new Set(), notifIds = new Set();
      rooms().forEach(r => (r.children || []).forEach(ch => {
        if ('taskID' in ch) growIds.add(ch.taskID);
        if (ch.notificationID != null && ch.notificationID !== -1) notifIds.add(ch.notificationID);
      }));
      rooms().forEach(r => { if (r.children && r.children.length) r.children = []; });
      const tm = state.data.taskMgr || (state.data.taskMgr = {});
      tm.tasks = (tm.tasks || []).filter(t => !growIds.has(t.id));
      const lm = state.data.localNotificationMgr;
      if (lm && o.clean_notifications !== false) {
        lm.AndroidNotifications = (lm.AndroidNotifications || []).filter(n => !notifIds.has(n.ID));
        lm.UniqueIDS = (lm.UniqueIDS || []).filter(i => !notifIds.has(i));
      }
      return { removed_tasks: growIds.size, removed_notifications: notifIds.size };
    },
    clone_to(o) {
      const count = +(o.count || 0), a = dwellers();
      if (count < a.length) throw new Error(`count ${count} 小于当前人口 ${a.length}`);
      const need = count - a.length;
      if (!need) return { added: 0, total: a.length };
      const ref = findRef(o.template || { name: '111111' });
      const tpl = clone(ref), used = new Set(a.map(c => `${c.name}|${c.lastName}`));
      const pairs = namePairs(need + a.length + 8, o.seed).filter(p => !used.has(p.join('|')));
      const maxId = Math.max(...a.map(c => c.serializeId));
      let hash = Math.max(0, ...chars().map(c => +(c.$$hashKey || 0)));
      let added = 0, assigned = 0;
      for (let i = 0; i < need; i++) {
        const c = clone(tpl);
        c.serializeId = maxId + i + 1;
        c.$$hashKey = String(++hash);
        [c.name, c.lastName] = pairs[i] || ['Dweller', String(i)];
        if ('gender' in o) c.gender = o.gender;
        if ('pregnant' in o) c.pregnant = o.pregnant;
        if ('babyReady' in o) c.babyReady = o.babyReady;
        a.push(c); added++;
        if (assignDwellerToRoom(c) !== null) assigned++;
      }
      return { added, total: a.length, rooms_assigned: assigned };
    },
    raw(o) {
      if (!('path' in o) || !('value' in o)) throw new Error('raw 需要 path 与 value');
      setPath(state.data, o.path, clone(o.value));
      return { path: o.path };
    },
    random_gender(o) {
      const r = seeded(o.seed ?? 1), idx = chars().map((c, i) => i);
      for (let i = idx.length - 1; i > 0; i--) {
        const j = Math.floor(r() * (i + 1)); [idx[i], idx[j]] = [idx[j], idx[i]];
      }
      const cs = chars(), nm = +(o.male || 0), nf = +(o.female || 0);
      if (nm + nf > cs.length) throw new Error('男女人数之和超过居民总数');
      idx.slice(0, nm).forEach(i => { cs[i].gender = 2; });
      idx.slice(nm, nm + nf).forEach(i => { cs[i].gender = 1; });
      return { male: nm, female: nf };
    },
    pets_from(o) {
      const ref = findRef(o.reference || { name: '111111' });
      let pet = ref.equippedPet ? clone(ref.equippedPet) : null;
      if (o.pet_id || o.pet_name) {
        const cat = petCatalog(), hit = o.pet_id ? cat.get(o.pet_id) :
          [...cat.values()].find(p => (p.obj.extraData || {}).uniqueName === o.pet_name);
        if (!hit) throw new Error('找不到宠物 ' + (o.pet_id || o.pet_name));
        pet = clone(hit.obj);
      }
      if (!pet) throw new Error('参考居民没有宠物，请指定 pet_id / pet_name');
      chars().forEach(c => { c.equippedPet = clone(pet); });
      return { pet: pet.id, changed: chars().length };
    },
    resources(o) {
      const v = state.data.vault || (state.data.vault = {});
      const st = v.storage || (v.storage = {}), r = st.resources || (st.resources = {});
      let n = 0;
      if (o.max) { const x = o.max_value ?? 999999;
        Object.keys(r).forEach(k => { if (r[k] !== x) { r[k] = x; n++; } }); }
      Object.entries(o.set || {}).forEach(([k, x]) => { if (r[k] !== x) { r[k] = x; n++; } });
      Object.entries(o.extras || {}).forEach(([k, x]) => { if (v[k] !== x) { v[k] = x; n++; } });
      return { changed: n };
    },
    inventory(o) {
      const v = state.data.vault || (state.data.vault = {});
      const inv = v.inventory || (v.inventory = {}), items = inv.items || (inv.items = []);
      const have = new Set(items.map(i => i.id + '|' + i.type));
      let added = 0, removed = 0, tweaked = 0;
      if (o.clear) { removed = items.length; items.length = 0; have.clear(); }
      const specs = [];
      (o.add || []).forEach(x => specs.push(typeof x === 'string' ? { id: x, type: o.type || 'Weapon' } : x));
      (o.ids || []).forEach(x => specs.push({ id: x, type: o.type || 'Weapon' }));
      if (o.add_pet_catalog) (window.PET_CATALOG || []).forEach(p => specs.push({
        id: p.id, type: 'Pet', extraData: { uniqueName: p.baseName, bonus: p.bonus, bonusValue: p.bonusMin } }));
      specs.forEach(s => {
        const t = s.type || 'Weapon';
        if (!s.id || have.has(s.id + '|' + t)) return;
        const item = { id: s.id, type: t, hasBeenAssigned: false, hasRandonWeaponBeenAssigned: false };
        if (s.extraData) item.extraData = clone(s.extraData);
        items.push(item); have.add(s.id + '|' + t); added++;
      });
      const rm = o.remove;
      if (rm) {
        const rids = new Set(Array.isArray(rm) ? rm : (rm.ids || []));
        const rtype = Array.isArray(rm) ? null : rm.type, before = items.length;
        inv.items = items.filter(i => !rids.has(i.id) && (!rtype || i.type !== rtype));
        removed += before - inv.items.length;
      }
      if ('bonus_value' in o) inv.items.forEach(i => {
        if (i.type === 'Pet') { (i.extraData || (i.extraData = {})).bonusValue = o.bonus_value; tweaked++; }
      });
      return { added, removed_items: removed, bonus_tweaked: tweaked, total: inv.items.length };
    },
    rooms(o) {
      const rs = rooms(), c = { power: 0, repair: 0, clear_rush: 0, idle: 0, emergency_done: 0 };
      rs.forEach(r => {
        if (o.power && r.power !== true) { r.power = true; c.power++; }
        if (o.repair) {
          if (r.roomHealth && r.roomHealth.damageValue) { r.roomHealth.damageValue = 0; c.repair++; }
          if (r.broken) { r.broken = false; c.repair++; }
        }
        if (o.clear_rush && r.rushTask != null && r.rushTask !== -1) { r.rushTask = -1; c.clear_rush++; }
        if (o.idle && r.currentStateName !== 'Idle') { r.currentStateName = 'Idle'; r.currentState = {}; c.idle++; }
        if (o.emergency_done && r.emergencyDone !== true) { r.emergencyDone = true; c.emergency_done++; }
      });
      return { rooms: rs.length, ...c };
    },
    room_layout(o) {
      if (o.inspect) return { rooms: rooms().length, grid_valid: !roomGridErrors(rooms()).length };
      const r = {};
      if (o.upgrade) { const t = o.level ?? 3; let n = 0;
        rooms().forEach(x => { if (roomCanUpgrade(x) && x.level !== t) { x.level = t; n++; } });
        r.upgraded = n; }
      if (o.merge) { let n = 0, skip = 0; const t = o.merge_level ?? 3;
        rooms().forEach(x => { if (!roomCanUpgrade(x) || x.mergeLevel === t) return;
          const old = x.mergeLevel; x.mergeLevel = t;
          if (roomGridErrors(rooms()).length) { x.mergeLevel = old; skip++; } else n++; });
        r.merged = n; r.merge_skipped = skip; }
      if (o.swap) { const [i1, i2] = o.swap, rs = rooms();
        const a = rs.find(x => x.deserializeID === i1), b = rs.find(x => x.deserializeID === i2);
        if (!a || !b) throw new Error('swap: 找不到房间 ' + o.swap);
        const bak = [a.row, a.col, b.row, b.col];
        [a.row, a.col, b.row, b.col] = [b.row, b.col, a.row, a.col];
        const errs = roomGridErrors(rs);
        if (errs.length) { [a.row, a.col, b.row, b.col] = bak; throw new Error('swap 会破坏布局：' + errs[0]); }
        r.swapped = true; }
      if (o.move) { const rs = rooms(), x = rs.find(y => y.deserializeID === o.move.id);
        if (!x) throw new Error('move: 找不到房间 ' + o.move.id);
        const bak = [x.row, x.col]; x.row = o.move.row; x.col = o.move.col;
        const errs = roomGridErrors(rs);
        if (errs.length) { [x.row, x.col] = bak; throw new Error('move 会破坏布局：' + errs[0]); }
        r.moved = true; }
      const errs = roomGridErrors(rooms());
      r.grid_valid = !errs.length;
      if (errs.length) throw new Error('布局非法：' + errs[0]);
      return r;
    },
    wasteland(o) {
      const v = state.data.vault || (state.data.vault = {});
      const w = v.wasteland || (v.wasteland = {}), teams = w.teams || (w.teams = []);
      const rids = new Set(o.recall_ids || []), all = !!(o.recall || o.recall_all);
      const keep = [], back = [];
      teams.forEach(t => { const ids = t.dwellers || [];
        if (all || ids.some(i => rids.has(i))) back.push(...ids); else keep.push(t); });
      w.teams = keep;
      const byId = new Map(dwellers().map(c => [c.serializeId, c]));
      let assigned = 0;
      back.forEach(sid => { const c = byId.get(sid); if (!c) return;
        c.WillGoToWasteland = false; c.savedRoom = -1;
        if (assignDwellerToRoom(c) !== null) assigned++; });
      let edits = 0;
      Object.entries(o.set_field || {}).forEach(([k, val]) => keep.forEach(t => { t[k] = clone(val); edits++; }));
      return { recalled: back.length, teams_left: keep.length, rooms_assigned: assigned, field_edits: edits };
    },
    send_to_wasteland(o) {
      const count = +(o.count || 1), v = state.data.vault || (state.data.vault = {});
      const w = v.wasteland || (v.wasteland = {}), teams = w.teams || (w.teams = []);
      const busy = new Set(teams.flatMap(t => t.dwellers || []));
      let pool = dwellers().filter(c => !busy.has(c.serializeId));
      if (count > pool.length) throw new Error('可派人数不足：' + pool.length);
      let seed = o.seed ?? 20261214;
      const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
      if (o.order !== 'first') for (let i = pool.length - 1; i > 0; i--) {
        const j = Math.floor(rnd() * (i + 1)); [pool[i], pool[j]] = [pool[j], pool[i]];
      }
      const chosen = pool.slice(0, count), resKeys = Object.keys((v.storage || {}).resources || {});
      chosen.forEach(c => { teams.push(newWastelandTeam(c, teams.length, resKeys));
        c.WillGoToWasteland = true; c.savedRoom = -1; });
      const sent = new Set(chosen.map(c => c.serializeId));
      rooms().forEach(r => { if (r.dwellers) r.dwellers = r.dwellers.filter(x => !sent.has(x)); });
      w.allTimeTeamsCounter = (w.allTimeTeamsCounter || 0) + chosen.length;
      const sw = (state.data.StatsWindow || {}).vaultData;
      if (sw && 'dwellersSentWasteland' in sw) sw.dwellersSentWasteland += chosen.length;
      return { sent: chosen.length, teams: teams.length };
    },
    objectives(o) {
      const n = { slots: 0, requirements: 0, achievements: 0 };
      const om = state.data.objectiveMgr || (state.data.objectiveMgr = {});
      if (o.complete) {
        (om.slotArray || []).forEach(slot => {
          const obj = slot.objective || {};
          if (obj.completed !== true) { obj.completed = true; n.slots++; }
          (obj.requirements || []).forEach(q => { if (q.satisfied !== true) { q.satisfied = true; n.requirements++; } });
        });
        const ach = (state.data.vault || {}).Achievements || {};
        (ach.objectivesInProgress || []).forEach(obj => {
          if (obj.completed !== true) { obj.completed = true; n.achievements++; }
          (obj.requirements || []).forEach(q => { if (q.satisfied !== true) { q.satisfied = true; n.requirements++; } });
        });
      }
      if ('nuka_quantum' in o) { om.nukaQuantumIncrement = o.nuka_quantum; n.nuka_quantum = o.nuka_quantum; }
      return n;
    },
    stats_window(o) {
      const sw = (state.data.StatsWindow || (state.data.StatsWindow = {})).vaultData ||
                 (state.data.StatsWindow.vaultData = {});
      let n = 0;
      if (o.sync) {
        const derived = {
          totalLifetimeDwellers: Math.max(sw.totalLifetimeDwellers || 0, dwellers().length),
          highestDwellerCount: Math.max(sw.highestDwellerCount || 0, dwellers().length),
          dwellersSentWasteland: Math.max(sw.dwellersSentWasteland || 0,
            (((state.data.vault || {}).wasteland || {}).teams || []).length) };
        Object.entries(derived).forEach(([k, v]) => { if (sw[k] !== v) { sw[k] = v; n++; } });
      }
      Object.entries(o.set || {}).forEach(([k, v]) => { if (sw[k] !== v) { sw[k] = v; n++; } });
      return { changed: n };
    },
    time(o) {
      const n = { tasks_completed: 0, advanced: 0, risk: 'high' };
      const tm = state.data.taskMgr || (state.data.taskMgr = {}), tasks = tm.tasks || (tm.tasks = []);
      if (o.complete_tasks) tasks.forEach(t => {
        if (t.endTime !== t.startTime) { t.endTime = t.startTime || 0; n.tasks_completed++; }
      });
      if (o.advance) { const t = state.data.timeMgr || (state.data.timeMgr = {});
        ['gameTime', 'time'].forEach(k => { if (k in t) t[k] += o.advance; }); n.advanced = o.advance; }
      return n;
    },
    dweller_extra(o) {
      let seed = o.seed ?? 1;
      const rnd = () => { seed = (seed * 1664525 + 1013904223) >>> 0; return seed / 4294967296; };
      const n = { dwellers: 0, fields: 0, relations_cleared: 0, appearance: 0 };
      chars().forEach(c => {
        n.dwellers++;
        if ('rarity' in o && c.rarity !== o.rarity) { c.rarity = o.rarity; n.fields++; }
        Object.entries(o.fields || {}).forEach(([path, val]) => {
          const seg = path.split('.'); let t = c;
          for (let i = 0; i < seg.length - 1; i++) t = t[seg[i]] || (t[seg[i]] = {});
          if (t[seg[seg.length - 1]] !== val) { t[seg[seg.length - 1]] = clone(val); n.fields++; }
        });
        if (o.clear_relations) { c.relations = { relations: [], partner: -1, lastPartner: -1,
          ascendants: [-1, -1, -1, -1, -1, -1] }; n.relations_cleared++; }
        if (o.random_appearance) {
          c.skinColor = Math.floor(rnd() * 16777215) + 4278190080;
          c.hairColor = Math.floor(rnd() * 16777215) + 4278190080;
          c.hair = String(Math.floor(rnd() * 29) + 1); n.appearance++;
        }
      });
      return n;
    },
    quick(o) {
      let acts;
      if (o.all) acts = QUICK_ORDER.slice();
      else if (o.actions) acts = Array.isArray(o.actions) ? o.actions : [o.actions];
      else if (o.action) acts = [o.action];
      else throw new Error('quick 需要 all / actions / action');
      const map = { remove_rocks: 'removeRocks', unlock_rooms: 'unlockRooms', unlock_recipes: 'unlockRecipes',
        max_stats: 'maxStats', max_happiness: 'maxHappiness', heal_all: 'healAll', heal_mr_handy: 'healMrHandy',
        clear_emergency: 'clearEmergency', accept_waiting: 'acceptWaiting', unlock_themes: 'unlockThemes',
        unlock_collection: 'unlockCollection', max_rooms: 'maxRooms' };
      let n = 0;
      acts.forEach(a => { const k = map[a]; if (!k || !quick[k]) throw new Error('未知 quick action: ' + a); quick[k](); n++; });
      return { executed: n };
    }
  };

  // Mirrors scripts/shelter_cli.py::check_spec — errors block (--strict),
  // warnings are advisory only.
  function validateSpec(spec) {
    const errors = [], warns = [], ops = (window.OP_DATA || {}).ops || {};
    (spec.ops || []).forEach(o => {
      const info = ops[o.op];
      if (!info) { errors.push('未知 op: ' + o.op); return; }
      const allowed = new Set([...(info.params || []), 'op']);
      const unknown = Object.keys(o).filter(k => !allowed.has(k));
      if (unknown.length) errors.push(`${o.op} 未识别参数 ${unknown.join(', ')}`);
      if (!OP_IMPL[o.op]) errors.push(`网页暂不支持 ${o.op}（请用 CLI）`);
      if (info.risk === 'high') warns.push(`高风险：${info.label}`);
    });
    return { errors, warns };
  }
  function runSpec(spec, dry) {
    if (!state.data) { toast('请先载入存档', true); return null; }
    const check = validateSpec(spec);
    if (check.errors.length) throw new Error('spec 校验失败：' + check.errors.join('；'));
    const ops = spec.ops || [];
    if (!ops.length) throw new Error('spec 中没有 ops');
    const snap = JSON.stringify(state.data);
    const riskBak = new Set(state.riskOps);
    if (!dry) pushHistory(`执行 spec（${ops.length} 项）`);
    const results = [];
    try {
      ops.forEach(o => {
        const fn = OP_IMPL[o.op];
        if (!fn) throw new Error('网页暂不支持 op: ' + o.op + '（请用 CLI）');
        results.push({ op: o.op, ...fn(o) });
        const info = (window.OP_DATA.ops || {})[o.op];
        if (info && info.risk === 'high') state.riskOps.add(o.op);
      });
      dedupeHashKeys();
      const paths = diffPaths(JSON.parse(snap), state.data);
      if (dry) { state.data = JSON.parse(snap); state.riskOps = riskBak; }
      renderAll();
      return { results, paths, dry, warns: check.warns };
    } catch (e) {
      state.data = JSON.parse(snap); state.riskOps = riskBak;
      if (!dry) state.history.pop();
      renderAll();
      throw e;
    }
  }
  function renderPresets() {
    const box = $('#presetGrid'); if (!box) return;
    const d = window.OP_DATA || {};
    box.innerHTML = (d.presets || []).map((p, i) => {
      const risk = (p.ops || []).some(o => (d.ops[o.op] || {}).risk === 'high');
      return `<button class="btn sm preset${risk ? ' risk-btn' : ''}" data-preset="${i}">${escHtml(p.label)}</button>`;
    }).join('');
    const c = $('#specCount'); if (c) c.textContent = `· ${(d.presets || []).length} 个预设 / ${Object.keys(d.ops || {}).length} 个 op`;
  }

  /* ---------------- file io ---------------- */
  function loadFile(file, text) {
    try {
      const d = decryptText(text);
      if (!d.dwellers || !Array.isArray(d.dwellers.dwellers)) throw new Error('不是有效的辐射避难所存档');
      state.data = d; state.fileName = file.name;
      state.snapshot = JSON.stringify(d); state.originalText = text;
      state.selected = null; state.page = 1; state.search = ''; state.roomSel = [];
      state.history = []; state.riskOps = new Set();
      updateHistoryUI();
      const er = $('#exportReport'); if (er) { er.hidden = true; er.innerHTML = ''; }
      const dr = $('#diffReport'); if (dr) { dr.hidden = true; dr.innerHTML = ''; }
      $('#searchInput').value = '';
      $('#fileChip').textContent = file.name + ' · 已解密';
      $('#loadHint').textContent = `已载入 ${d.dwellers.dwellers.length} 位居民。修改后请点「导出修改后存档」。`;
      $('#btnSave').disabled = false; $('#btnReset').disabled = false;
      renderAll();
      toast(`✓ 解密成功：${d.dwellers.dwellers.length} 位居民`);
    } catch (e) {
      toast('解密失败：' + e.message + '（请确认是 .sav 原文件）', true);
    }
  }
  function readFile(file) {
    const r = new FileReader();
    r.onload = () => loadFile(file, r.result);
    r.readAsText(file);
  }
  function download() {
    if (!state.data) return;
    try {
      const out = encryptData(state.data);
      // round-trip check before handing the file to the user
      const back = decryptText(out);
      if (JSON.stringify(back) !== JSON.stringify(state.data)) throw new Error('加密回读校验失败');
      const blob = new Blob([out], { type: 'text/plain;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = state.fileName.replace(/\.sav$/i, '') + '_edited.sav';
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(url), 2000);
      buildExportReport();
      toast('✓ 已导出 ' + a.download + '（加密回读校验通过）');
    } catch (e) { toast('导出失败：' + e.message, true); }
  }

  /* ---------------- events ---------------- */
  $('#dropzone').addEventListener('click', () => $('#fileInput').click());
  $('#fileInput').addEventListener('change', e => { if (e.target.files[0]) readFile(e.target.files[0]); });
  ['dragenter', 'dragover'].forEach(t => $('#dropzone').addEventListener(t, e => {
    e.preventDefault(); $('#dropzone').classList.add('over');
  }));
  ['dragleave', 'drop'].forEach(t => $('#dropzone').addEventListener(t, e => {
    e.preventDefault(); $('#dropzone').classList.remove('over');
  }));
  $('#dropzone').addEventListener('drop', e => { if (e.dataTransfer.files[0]) readFile(e.dataTransfer.files[0]); });
  document.addEventListener('dragover', e => e.preventDefault());
  document.addEventListener('drop', e => e.preventDefault());

  $('#btnSave').addEventListener('click', download);
  $('#btnReset').addEventListener('click', () => {
    if (!state.snapshot) return;
    state.data = JSON.parse(state.snapshot); state.selected = null; state.page = 1;
    renderAll(); toast('已还原到载入时的状态');
  });

  $$('[data-bulk]').forEach(b => b.addEventListener('click', () => applyBulk(b.dataset.bulk)));
  $$('[data-quick]').forEach(b => b.addEventListener('click', () => applyQuick([b.dataset.quick])));
  $('#btnQuickAll').addEventListener('click', () => applyQuick(QUICK_ORDER));
  $('#roomGrid').addEventListener('click', e => {
    const svg = $('#roomGrid'), g = e.target.closest('[data-rid]');
    if (g) {
      const rid = +g.dataset.rid, i = state.roomSel.indexOf(rid);
      if (i >= 0) state.roomSel.splice(i, 1);
      else { state.roomSel.push(rid); if (state.roomSel.length > 2) state.roomSel.shift(); }
      renderRoomGrid();
      return;
    }
    // Clicking an empty cell with exactly one room selected moves it there.
    if (state.roomSel.length !== 1 || !svg.getScreenCTM()) return;
    const pt = svg.createSVGPoint();
    pt.x = e.clientX; pt.y = e.clientY;
    const loc = pt.matrixTransform(svg.getScreenCTM().inverse());
    const row = Math.floor((loc.y - PADY) / RH), slot = Math.floor((loc.x - PADX) / CW);
    if (row < 0 || row > ROOM_MAX_ROW || slot < 0 || slot >= GRID_SLOTS) return;
    const col = colOfSlot(slot);
    if (col === null) { toast(`第 ${slot} 格是边缘保留位，不能放置房间`, true); return; }
    moveSelectedRoom(row, col);
  });
  $('#btnRoomMax').addEventListener('click', () => applyQuick(['maxRooms']));
  $('#btnRoomSwap').addEventListener('click', swapSelectedRooms);
  $('#btnRoomClear').addEventListener('click', () => { state.roomSel = []; renderRoomGrid(); });
  $('#btnApplyToAll').addEventListener('click', applyEquipmentAndSpecial);
  $('#btnApplyToAllBottom').addEventListener('click', applyEquipmentAndSpecial);
  $('#btnRevertOne').addEventListener('click', () => {
    if (!state.selected || !state.snapshot) return;
    const orig = JSON.parse(state.snapshot).dwellers.dwellers.find(c => c.serializeId === state.selected.serializeId);
    if (!orig) { toast('找不到原始记录（新增的居民无法还原）', true); return; }
    const a = dwellers(), i = a.indexOf(state.selected);
    a[i] = clone(orig); state.selected = a[i];
    renderAll(); toast('已还原该居民');
  });

  $('#searchInput').addEventListener('input', e => { state.search = e.target.value; state.page = 1; renderTable(); });
  $('#sortSelect').addEventListener('change', e => { state.sort = e.target.value; state.page = 1; renderTable(); });
  $('#pager').addEventListener('click', e => {
    const b = e.target.closest('button[data-pg]');
    if (!b || b.disabled) return;
    state.page = parseInt(b.dataset.pg, 10); renderTable();
  });
  $('#dwellerTable').addEventListener('click', e => {
    const tr = e.target.closest('tr[data-id]'); if (!tr) return;
    state.selected = dwellers().find(c => c.serializeId == tr.dataset.id);
    renderTable(); renderEditor();
    $('#editorCard').scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  });

  $('#editorBody').addEventListener('change', e => {
    if (!state.selected) return;
    pushHistory('编辑居民详情');
    const el = e.target;
    if (el.id === 'petSelect') {
      const id = el.value;
      if (!id) delete state.selected.equippedPet;
      else {
        const cat = petCatalog();
        state.selected.equippedPet = cat.get(id) ? clone(cat.get(id).obj) :
          { id, type: 'Pet', hasBeenAssigned: false, hasRandonWeaponBeenAssigned: false,
            extraData: { uniqueName: '', bonus: '', bonusValue: 0 } };
      }
      renderPetSelect(); renderTable(); renderStats();
      toast('✓ 宠物已更新');
      return;
    }
    if (el.dataset.special != null) state.selected.stats.stats[+el.dataset.special].value = +el.value;
    else if (el.dataset.path) {
      let v = el.type === 'checkbox' ? el.checked : el.value;
      const p = el.dataset.path;
      if (el.type === 'number') v = +v;
      else if (['gender', 'experience.currentLevel'].includes(p)) v = +v;
      setPath(state.selected, p, v);
    }
    renderStats(); renderTable();
  });
  $('#resources').addEventListener('change', e => {
    const k = e.target.dataset.res; if (!k) return;
    pushHistory('编辑资源：' + k);
    const r = getPath(state.data, 'vault.storage.resources');
    if (r) r[k] = +e.target.value;
    toast('✓ 资源已更新');
  });

  /* P2: spec executor / undo / diff panel bindings */
  function showSpecResult(html, isErr) {
    const el = $('#specResult'); if (!el) return;
    el.className = 'spec-result' + (isErr ? ' err' : '');
    el.innerHTML = html;
  }
  function execSpecFromInput(dry) {
    let spec;
    try {
      const raw = $('#specInput').value.trim();
      if (!raw) throw new Error('请先输入 spec JSON，或点击上方预设');
      spec = JSON.parse(raw);
      if (!spec || !Array.isArray(spec.ops)) throw new Error('spec 格式应为 {"ops":[...]}');
    } catch (e) { showSpecResult('✗ ' + escHtml(e.message), true); return; }
    const check = validateSpec(spec);
    if (check.errors.length) { showSpecResult('✗ spec 校验失败：' + escHtml(check.errors.join('；')), true); return; }
    try {
      const r = runSpec(spec, dry);
      if (!r) return;
      const lines = r.results.map(x => `<div class="spec-line"><b>${escHtml(x.op)}</b> ${escHtml(
        JSON.stringify(Object.fromEntries(Object.entries(x).filter(([k]) => k !== 'op'))))}</div>`).join('');
      const pre = dry ? '预演（未实际修改）' : `已执行 ${r.results.length} 项 op`;
      showSpecResult(`<strong>✓ ${pre}</strong> · 改动 ${r.paths.length} 处 JSON 路径` +
        (check.warns.length ? `<div class="spec-warn">提示：${check.warns.map(escHtml).join('；')}</div>` : '') + lines, false);
      if (!dry) toast(`✓ 已执行 ${r.results.length} 项 op`);
    } catch (e) { showSpecResult('✗ ' + escHtml(e.message), true); toast('执行失败：' + e.message, true); }
  }
  $('#btnSpecRun').addEventListener('click', () => execSpecFromInput(false));
  $('#btnSpecDry').addEventListener('click', () => execSpecFromInput(true));
  $('#btnSpecClear').addEventListener('click', () => {
    $('#specInput').value = ''; showSpecResult('', false);
  });
  $('#presetGrid').addEventListener('click', e => {
    const b = e.target.closest('button[data-preset]'); if (!b) return;
    const p = (window.OP_DATA.presets || [])[+b.dataset.preset]; if (!p) return;
    $('#specInput').value = JSON.stringify(p.ops ? { ops: p.ops } : p, null, 2);
    showSpecResult(`已载入预设「${escHtml(p.label)}」，点「预演」查看改动或「执行 spec」应用。`, false);
  });
  $('#btnUndo').addEventListener('click', undoStep);
  $('#btnDiff').addEventListener('click', () => {
    const box = $('#diffReport');
    if (!box) return;
    if (!box.hidden) { box.hidden = true; box.innerHTML = ''; return; }
    renderDiffReport();
    if (box.hidden) toast('当前与载入时相比没有改动');
  });
  renderPresets();
  updateHistoryUI();

  // Populate outfit / weapon selects with the game's own item list (中文 (English) (id)).
  const opts = dict => Object.keys(dict)
    .sort((a, b) => ((window.ITEM_CN || {})[dict[a]] || dict[a])
      .localeCompare((window.ITEM_CN || {})[dict[b]] || dict[b], 'zh-Hans-CN'))
    .map(k => `<option value="${k}">${itemLabel(dict[k])} (${k})</option>`).join('');
  $('#outfitSelect').innerHTML = opts(window.OUTFITS);
  $('#weaponSelect').innerHTML = opts(window.WEAPONS);

  renderStats(); renderResources(); renderTable(); renderEditor();
})();
