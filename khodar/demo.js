// Demo mode: a pretend shop that lives only in this browser (localStorage), so a shop owner can try
// both pages from one link with no database. It mirrors the Supabase functions in schema.sql.
// To run a real shop, set ON = false (the pages then call Supabase).
(function () {
  const ON = true;
  const KEY = 'khodar_demo_db', PASS = '1234';
  const seedProducts = [
    ['طماطم', 'خضار', 'كيلو', 0.5, 15], ['خيار', 'خضار', 'كيلو', 0.5, 12], ['بطاطس', 'خضار', 'كيلو', 0.5, 14],
    ['بصل أحمر', 'خضار', 'كيلو', 0.5, 10], ['ثوم', 'خضار', 'كيلو', 0.25, 60], ['فلفل رومي', 'خضار', 'كيلو', 0.5, 25],
    ['فلفل حامي', 'خضار', 'كيلو', 0.25, 20], ['كوسة', 'خضار', 'كيلو', 0.5, 18], ['باذنجان رومي', 'خضار', 'كيلو', 0.5, 15],
    ['جزر', 'خضار', 'كيلو', 0.5, 12], ['بطاطا', 'خضار', 'كيلو', 0.5, 20], ['قرنبيط', 'خضار', 'واحدة', 1, 25],
    ['ليمون', 'خضار', 'كيلو', 0.25, 30], ['بقدونس', 'ورقيات وخضرة', 'حزمة', 1, 5], ['شبت', 'ورقيات وخضرة', 'حزمة', 1, 5],
    ['كزبرة', 'ورقيات وخضرة', 'حزمة', 1, 5], ['جرجير', 'ورقيات وخضرة', 'حزمة', 1, 5], ['خس', 'ورقيات وخضرة', 'واحدة', 1, 10],
    ['نعناع', 'ورقيات وخضرة', 'حزمة', 1, 5], ['ملوخية', 'ورقيات وخضرة', 'كيلو', 0.5, 30],
    ['برتقال', 'فاكهة', 'كيلو', 0.5, 20], ['يوسفي', 'فاكهة', 'كيلو', 0.5, 25], ['موز', 'فاكهة', 'كيلو', 0.5, 30],
    ['تفاح', 'فاكهة', 'كيلو', 0.5, 60], ['جوافة', 'فاكهة', 'كيلو', 0.5, 25], ['رمان', 'فاكهة', 'كيلو', 0.5, 35],
  ];
  const r2 = (n) => Math.round(n * 100) / 100;
  function seed() {
    const products = seedProducts.map(([name, category, unit, step, price], i) => ({
      id: i + 1, name, category, unit, step, price, available: name !== 'رمان', image_url: '', sort: i + 1 }));
    const items = [[1, 2], [3, 1.5], [14, 2]].map(([id, qty]) => { const p = products[id - 1];
      return { id, name: p.name, unit: p.unit, qty, price: p.price, line: r2(qty * p.price) }; });
    const sub = items.reduce((s, l) => s + l.line, 0);
    return {
      settings: { shop_name: 'خضار الحي', phone: '', delivery_fee: 10, min_order: 50, is_open: true, closed_note: '' },
      products, nextP: products.length + 1, nextO: 2,
      orders: [{ id: 1, token: 'demo-1', created_at: new Date(Date.now() - 12 * 60000).toISOString(), name: 'أم أحمد (مثال)',
        phone: '01000000000', address: 'العمارة اللي جنب المحل، الدور التالت', note: 'طماطم مش مستوية أوي', items,
        subtotal: sub, delivery_fee: 10, total: sub + 10, status: 'new', status_at: new Date().toISOString() }],
    };
  }
  function load() { try { const d = JSON.parse(localStorage.getItem(KEY)); if (d && d.products) return d; } catch (e) {} const d = seed(); save(d); return d; }
  function save(d) { try { localStorage.setItem(KEY, JSON.stringify(d)); } catch (e) { throw new Error('مساحة المتصفح خلصت، شيل كام صورة'); } }
  const fail = (m) => { throw new Error(m); };
  const clone = (x) => JSON.parse(JSON.stringify(x));

  const fns = {
    shop_catalog() { const d = load();
      return { settings: clone(d.settings), products: d.products.filter((p) => p.available && p.price > 0).sort((a, b) => a.sort - b.sort)
        .map(({ id, name, category, unit, step, price, image_url }) => ({ id, name, category, unit, step, price, image_url })) }; },
    shop_place_order(b) { const d = load(), s = d.settings;
      if (!s.is_open) fail('المحل قافل دلوقتي');
      const name = String(b.p_name || '').trim(), phone = String(b.p_phone || '').replace(/\D/g, ''), address = String(b.p_address || '').trim();
      if (name.length < 2) fail('اكتب اسمك'); if (!/^01\d{9}$/.test(phone)) fail('رقم الموبايل لازم يكون ١١ رقم ويبدأ بـ 01');
      if (address.length < 5) fail('اكتب العنوان بالتفصيل'); if (!Array.isArray(b.p_items) || !b.p_items.length) fail('السلة فاضية');
      let sub = 0; const items = b.p_items.map((it) => { const p = d.products.find((x) => x.id === Number(it.id));
        if (!p || !p.available || !(p.price > 0)) fail('صنف في السلة مبقاش متوفر، ارجع للمحل وحدّث السلة');
        const q = Number(it.qty); if (!(q > 0) || q > 50) fail('كمية غلط في ' + p.name);
        const line = r2(q * p.price); sub += line; return { id: p.id, name: p.name, unit: p.unit, qty: q, price: p.price, line }; });
      sub = r2(sub); if (sub < s.min_order) fail('أقل طلب ' + s.min_order + ' جنيه');
      const o = { id: d.nextO++, token: 'demo-' + Date.now(), created_at: new Date().toISOString(), name, phone, address,
        note: String(b.p_note || '').trim().slice(0, 300), items, subtotal: sub, delivery_fee: s.delivery_fee, total: r2(sub + s.delivery_fee),
        status: 'new', status_at: new Date().toISOString() };
      d.orders.unshift(o); save(d);
      return { id: o.id, token: o.token, subtotal: o.subtotal, delivery_fee: o.delivery_fee, total: o.total }; },
    shop_order_status(b) { const o = load().orders.find((x) => x.token === b.p_token); if (!o) return null;
      const { id, status, created_at, items, subtotal, delivery_fee, total } = o; return clone({ id, status, created_at, items, subtotal, delivery_fee, total }); },
    shop_admin_login(b) { return b.p_pass === (load().pass || PASS); },
  };
  const admin = {
    shop_admin_data(d) { return { settings: clone(d.settings), products: clone(d.products).sort((a, b) => a.sort - b.sort), orders: clone(d.orders) }; },
    shop_admin_set_status(d, b) { const o = d.orders.find((x) => x.id === b.p_id); if (o) { o.status = b.p_status; o.status_at = new Date().toISOString(); } save(d); return { ok: true }; },
    shop_admin_save_product(d, b) { const p = b.p;
      if (p.id == null) { const n = { id: d.nextP++, name: String(p.name || '').trim(), category: p.category || 'خضار', unit: p.unit || 'كيلو',
        step: Number(p.step) || 0.5, price: Number(p.price) || 0, available: !!p.available, image_url: p.image_url || '', sort: 100 };
        d.products.push(n); save(d); return { ok: true, id: n.id }; }
      const x = d.products.find((q) => q.id === Number(p.id)); if (x) Object.keys(p).forEach((k) => { if (k !== 'id') x[k] = p[k]; });
      save(d); return { ok: true, id: p.id }; },
    shop_admin_delete_product(d, b) { d.products = d.products.filter((p) => p.id !== b.p_id); save(d); return { ok: true }; },
    shop_admin_save_settings(d, b) { const s = b.s, t = d.settings;
      ['shop_name', 'phone', 'closed_note'].forEach((k) => { if (s[k] != null && (k !== 'shop_name' || s[k])) t[k] = s[k]; });
      ['delivery_fee', 'min_order'].forEach((k) => { if (s[k] != null) t[k] = Number(s[k]); });
      if (s.is_open != null) t.is_open = !!s.is_open; if (s.new_password && s.new_password.length >= 6) d.pass = s.new_password;
      save(d); return { ok: true }; },
  };

  window.shopDemo = {
    on: ON, pass: PASS,
    async rpc(fn, body) {
      await new Promise((r) => setTimeout(r, 150));
      body = body || {};
      if (fns[fn]) return fns[fn](body);
      if (admin[fn]) { const d = load(); if (body.p_pass !== (d.pass || PASS)) return { error: 'auth' }; return admin[fn](d, body); }
      fail('مش موجود');
    },
    reset() { try { localStorage.removeItem(KEY); } catch (e) {} },
  };
})();
