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
                  sort: 'default', snapshot: null, originalText: null };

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
    t.textContent = msg; t.className = 'toast show' + (err ? ' err' : '');
    clearTimeout(toast._timer);
    toast._timer = setTimeout(() => t.className = 'toast', 3200);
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
    chars().forEach(c => fix(c, 'object:' + c.serializeId));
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

  function renderAll() { renderStats(); renderResources(); renderTable(); renderEditor(); }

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
      return `新增 ${need} 人，现共 ${a.length} 人`;
    }
  };

  function applyBulk(name) {
    if (!state.data) { toast('请先载入存档', true); return; }
    const msg = bulk[name]();
    if (msg === null) return;
    dedupeHashKeys();
    renderAll();
    toast('✓ ' + msg);
  }

  function applyEquipmentAndSpecial() {
    if (!state.data) { toast('请先载入存档', true); return; }
    if (!requireSelected()) return;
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
      const u = state.data.unlockableMgr || (state.data.unlockableMgr = {});
      u.objectivesInProgress = []; u.completed = [];
      u.claimed = (window.ROOM_UNLOCKS || []).slice();
      return `解锁全部房间（${u.claimed.length} 项）`;
    },
    unlockRecipes: () => {
      const sw = state.data.survivalW || (state.data.survivalW = {});
      sw.recipes = (window.ALL_RECIPES || []).slice();
      return `解锁全部配方（${sw.recipes.length} 项）`;
    },
    maxStats: () => {
      let n = 0;
      chars().forEach(c => ((c.stats && c.stats.stats) || []).forEach(s => { s.value = 10; n++; }));
      return `全部居民属性拉满（${n} 项）`;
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
                       'healAll', 'healMrHandy', 'clearEmergency', 'acceptWaiting', 'unlockThemes', 'unlockCollection'];
  function applyQuick(names) {
    if (!state.data) { toast('请先载入存档', true); return; }
    const results = names.map(k => quick[k]()).filter(Boolean);
    renderAll();
    toast('✓ ' + (results.length === 1 ? results[0] : `已执行 ${results.length} 项快捷功能`));
  }

  /* ---------------- file io ---------------- */
  function loadFile(file, text) {
    try {
      const d = decryptText(text);
      if (!d.dwellers || !Array.isArray(d.dwellers.dwellers)) throw new Error('不是有效的辐射避难所存档');
      state.data = d; state.fileName = file.name;
      state.snapshot = JSON.stringify(d); state.originalText = text;
      state.selected = null; state.page = 1; state.search = '';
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
    const r = getPath(state.data, 'vault.storage.resources');
    if (r) r[k] = +e.target.value;
    toast('✓ 资源已更新');
  });

  // Populate outfit / weapon selects with the game's own item list (中文 (English) (id)).
  const opts = dict => Object.keys(dict)
    .sort((a, b) => ((window.ITEM_CN || {})[dict[a]] || dict[a])
      .localeCompare((window.ITEM_CN || {})[dict[b]] || dict[b], 'zh-Hans-CN'))
    .map(k => `<option value="${k}">${itemLabel(dict[k])} (${k})</option>`).join('');
  $('#outfitSelect').innerHTML = opts(window.OUTFITS);
  $('#weaponSelect').innerHTML = opts(window.WEAPONS);

  renderStats(); renderResources(); renderTable(); renderEditor();
})();
