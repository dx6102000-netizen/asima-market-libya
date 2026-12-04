const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,Authorization"
};

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { "Content-Type": "application/json; charset=utf-8", ...cors }
});

const html = (content, status = 200) => new Response(content, {
  status,
  headers: { "Content-Type": "text/html; charset=utf-8", ...cors }
});

const body = async req => {
  try { return await req.json(); } catch { return {}; }
};

const whatsappNumber = p => {
  let n = String(p || "").replace(/\D/g, "");
  if (!n) return "";
  if (n.startsWith("00")) n = n.slice(2);
  if (n.startsWith("0")) n = "218" + n.slice(1);
  if (!n.startsWith("218")) n = "218" + n;
  return n;
};

const cleanPhone = p => {
  const normalized = whatsappNumber(p);
  return normalized || String(p || "").replace(/\s+/g, "").trim();
};

const money = n => Math.round((Number(n) || 0) * 100) / 100;

const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const unb64 = s => Uint8Array.from(
  atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4)),
  c => c.charCodeAt(0)
);

async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password), "PBKDF2", false, ["deriveBits"]
  );
  const actualSalt = salt || crypto.getRandomValues(new Uint8Array(16));
  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: actualSalt,
    iterations: 100000,
    hash: "SHA-256"
  }, key, 256);
  return { salt: b64(actualSalt), hash: b64(bits) };
}

async function createToken(phone, env) {
  const payload = b64(new TextEncoder().encode(JSON.stringify({
    phone,
    exp: Math.floor(Date.now() / 1000) + 30 * 86400
  })));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(env.AUTH_SECRET),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );
  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(payload)
  );
  return payload + "." + b64(signature);
}

async function getUser(req, env) {
  try {
    const token = req.headers.get("Authorization")?.replace(/^Bearer\s+/i, "");
    if (!token || !env.AUTH_SECRET) return null;
    const [payload, signature] = token.split(".");
    if (!payload || !signature) return null;
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(env.AUTH_SECRET),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );
    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      unb64(signature),
      new TextEncoder().encode(payload)
    );
    if (!valid) return null;
    const data = JSON.parse(new TextDecoder().decode(unb64(payload)));
    if (data.exp < Date.now() / 1000) return null;
    return data;
  } catch {
    return null;
  }
}

async function adminOK(req, env) {
  const token =
    req.headers.get("Authorization")?.replace(/^Bearer\s+/i, "") ||
    new URL(req.url).searchParams.get("token");
  return !!env.ADMIN_TOKEN && token === env.ADMIN_TOKEN;
}

async function addColumnIfMissing(DB, table, column, definition) {
  const result = await DB.prepare(`PRAGMA table_info(${table})`).all();
  const names = (result.results || []).map(x => x.name);
  if (!names.includes(column)) {
    await DB.prepare(`ALTER TABLE ${table} ADD COLUMN ${column}${definition}`).run();
  }
}

let schemaReadyPromise = null;

async function ensureSchema(DB) {
  if (schemaReadyPromise) return schemaReadyPromise;

  schemaReadyPromise = (async () => {
    try {
      const tables = [
        `CREATE TABLE IF NOT EXISTS products (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL,
          description TEXT DEFAULT '',
          category TEXT DEFAULT '',
          price REAL NOT NULL DEFAULT 0,
          old_price REAL,
          purchase_price REAL NOT NULL DEFAULT 0,
          image_url TEXT DEFAULT '',
          stock INTEGER NOT NULL DEFAULT 0,
          is_offer INTEGER NOT NULL DEFAULT 0,
          is_best_seller INTEGER NOT NULL DEFAULT 0,
          active INTEGER NOT NULL DEFAULT 1,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )`,
        `CREATE TABLE IF NOT EXISTS customers (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL DEFAULT 'عميل',
          phone TEXT NOT NULL,
          area TEXT DEFAULT '',
          address TEXT DEFAULT '',
          landmark TEXT DEFAULT '',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )`,
        `CREATE TABLE IF NOT EXISTS orders (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          customer_name TEXT,
          phone TEXT,
          area TEXT DEFAULT '',
          address TEXT DEFAULT '',
          landmark TEXT DEFAULT '',
          fulfillment TEXT DEFAULT 'delivery',
          notes TEXT DEFAULT '',
          subtotal REAL NOT NULL DEFAULT 0,
          delivery_fee REAL NOT NULL DEFAULT 0,
          total REAL NOT NULL DEFAULT 0,
          status TEXT NOT NULL DEFAULT 'جديد',
          items_json TEXT DEFAULT '[]',
          payment_method TEXT DEFAULT 'cash',
          deleted_at TEXT,
          profit REAL NOT NULL DEFAULT 0,
          product_cost REAL NOT NULL DEFAULT 0,
          actual_delivery_cost REAL NOT NULL DEFAULT 0,
          coupon_discount REAL NOT NULL DEFAULT 0,
          points_discount REAL NOT NULL DEFAULT 0,
          points_redeemed INTEGER NOT NULL DEFAULT 0,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )`,
        `CREATE TABLE IF NOT EXISTS customer_accounts (
          phone TEXT PRIMARY KEY,
          password_hash TEXT NOT NULL,
          password_salt TEXT NOT NULL,
          name TEXT NOT NULL DEFAULT 'عميل',
          area TEXT DEFAULT '',
          address TEXT DEFAULT '',
          landmark TEXT DEFAULT '',
          points INTEGER NOT NULL DEFAULT 0,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )`,
        `CREATE TABLE IF NOT EXISTS coupons (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          code TEXT NOT NULL UNIQUE,
          discount_type TEXT NOT NULL DEFAULT 'fixed',
          discount_value REAL NOT NULL DEFAULT 0,
          min_subtotal REAL DEFAULT 0,
          max_discount REAL DEFAULT 0,
          usage_limit INTEGER DEFAULT 0,
          used_count INTEGER DEFAULT 0,
          active INTEGER DEFAULT 1,
          expires_at TEXT,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )`,
        `CREATE TABLE IF NOT EXISTS point_transactions (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          phone TEXT NOT NULL,
          order_id INTEGER,
          points INTEGER NOT NULL DEFAULT 0,
          description TEXT DEFAULT '',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )`,
        `CREATE TABLE IF NOT EXISTS order_extras (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          order_id INTEGER NOT NULL,
          coupon_code TEXT DEFAULT '',
          discount REAL DEFAULT 0,
          earned_points INTEGER DEFAULT 0
        )`,
        `CREATE TABLE IF NOT EXISTS customer_coupons (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          phone TEXT NOT NULL,
          coupon_id INTEGER NOT NULL,
          assigned_at TEXT DEFAULT CURRENT_TIMESTAMP,
          used_at TEXT,
          used INTEGER NOT NULL DEFAULT 0,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )`,
        `CREATE TABLE IF NOT EXISTS admin_logs (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          action TEXT NOT NULL,
          details TEXT DEFAULT '',
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )`,
        `CREATE TABLE IF NOT EXISTS store_settings (
          key TEXT PRIMARY KEY,
          value TEXT NOT NULL
        )`,
        `CREATE TABLE IF NOT EXISTS store_banners (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          image_url TEXT NOT NULL,
          image_key TEXT NOT NULL,
          active INTEGER NOT NULL DEFAULT 1,
          sort_order INTEGER NOT NULL DEFAULT 0,
          created_at TEXT DEFAULT CURRENT_TIMESTAMP
        )`
      ];

      for (const sql of tables) {
        await DB.prepare(sql).run();
      }

      const settings = [
        ["free_delivery_enabled", "false"],
        ["free_delivery_until", ""],
        ["free_delivery_minimum", "50"],
        ["delivery_fee", "15"],
        ["actual_delivery_cost", "0"],
        ["loyalty_earn_amount", "100"],
        ["loyalty_redeem_points", "100"],
        ["loyalty_redeem_value", "5"],
        ["tier_bronze_minimum", "500"],
        ["tier_silver_minimum", "1500"],
        ["tier_gold_minimum", "3000"],
        ["store_name", "العاصمة ماركت - ليبيا"],
        ["store_logo", ""],
        ["store_cover", ""],
        ["welcome_message", ""],
        ["announcement_text", ""],
        ["announcement_enabled", "false"]
      ];

      for (const [key, value] of settings) {
        await DB.prepare("INSERT OR IGNORE INTO store_settings (key,value) VALUES (?,?)")
          .bind(key, value).run();
      }

      await addColumnIfMissing(DB, "products", "active", "INTEGER NOT NULL DEFAULT 1");
      await addColumnIfMissing(DB, "products", "image_url", "TEXT DEFAULT ''");
      await addColumnIfMissing(DB, "products", "stock", "INTEGER NOT NULL DEFAULT 0");
      await addColumnIfMissing(DB, "products", "purchase_price", "REAL NOT NULL DEFAULT 0");
      await addColumnIfMissing(DB, "products", "old_price", "REAL");
      await addColumnIfMissing(DB, "products", "is_offer", "INTEGER NOT NULL DEFAULT 0");
      await addColumnIfMissing(DB, "products", "is_best_seller", "INTEGER NOT NULL DEFAULT 0");

      await addColumnIfMissing(DB, "orders", "payment_method", "TEXT DEFAULT 'cash'");
      await addColumnIfMissing(DB, "orders", "deleted_at", "TEXT");
      await addColumnIfMissing(DB, "orders", "profit", "REAL NOT NULL DEFAULT 0");
      await addColumnIfMissing(DB, "orders", "product_cost", "REAL NOT NULL DEFAULT 0");
      await addColumnIfMissing(DB, "orders", "actual_delivery_cost", "REAL NOT NULL DEFAULT 0");
      await addColumnIfMissing(DB, "orders", "coupon_discount", "REAL NOT NULL DEFAULT 0");
      await addColumnIfMissing(DB, "orders", "points_discount", "REAL NOT NULL DEFAULT 0");
      await addColumnIfMissing(DB, "orders", "points_redeemed", "INTEGER NOT NULL DEFAULT 0");

      await addColumnIfMissing(DB, "customer_coupons", "used", "INTEGER NOT NULL DEFAULT 0");
      await addColumnIfMissing(DB, "customer_coupons", "used_at", "TEXT");
      await addColumnIfMissing(DB, "customer_coupons", "assigned_at", "TEXT");

      await DB.prepare("UPDATE customer_coupons SET used=1 WHERE used_at IS NOT NULL AND used=0").run();
    } catch (err) {
      schemaReadyPromise = null;
      throw err;
    }
  })();

  return schemaReadyPromise;
}

async function getSettings(DB) {
  const { results } = await DB.prepare("SELECT key,value FROM store_settings").all();
  return Object.fromEntries((results || []).map(x => [x.key, x.value]));
}

async function setSetting(DB, key, value) {
  await DB.prepare(`
    INSERT INTO store_settings (key,value) VALUES (?,?)
    ON CONFLICT(key) DO UPDATE SET value=excluded.value
  `).bind(key, String(value)).run();
}

async function getCustomerTier(DB, phone) {
  const settings = await getSettings(DB);
  const row = await DB.prepare(`
    SELECT COALESCE(SUM(
      subtotal - COALESCE(coupon_discount,0) - COALESCE(points_discount,0)
    ),0) AS spent
    FROM orders WHERE phone=? AND status='مكتمل' AND deleted_at IS NULL
  `).bind(phone).first();
  const spent = money(row?.spent || 0);
  const bronze = Number(settings.tier_bronze_minimum || 500);
  const silver = Number(settings.tier_silver_minimum || 1500);
  const gold = Number(settings.tier_gold_minimum || 3000);
  let tier = "عادي";
  if (spent >= gold) tier = "ذهبي";
  else if (spent >= silver) tier = "فضي";
  else if (spent >= bronze) tier = "برونزي";
  return { tier, total_spent: spent };
}

async function logAdmin(DB, action, details = "") {
  await DB.prepare("INSERT INTO admin_logs (action,details) VALUES (?,?)")
    .bind(action, String(details)).run();
}

async function couponCheck(env, code, subtotal, phone = "") {
  if (!code) return { discount: 0, coupon: null };
  const normalized = String(code).trim().toUpperCase();
  const coupon = await env.DB.prepare("SELECT * FROM coupons WHERE code=? AND active=1")
    .bind(normalized).first();
  if (!coupon) throw new Error("كوبون الخصم غير صحيح");
  if (coupon.expires_at && new Date(coupon.expires_at).getTime() < Date.now()) {
    throw new Error("انتهت صلاحية الكوبون");
  }
  if (coupon.usage_limit > 0 && coupon.used_count >= coupon.usage_limit) {
    throw new Error("تم استنفاد استخدام الكوبون");
  }
  if (subtotal < Number(coupon.min_subtotal || 0)) {
    throw new Error("قيمة الطلب أقل من الحد المطلوب للكوبون");
  }
  if (phone) {
    const assigned = await env.DB.prepare(`
      SELECT id,used,used_at FROM customer_coupons
      WHERE coupon_id=? AND phone=? ORDER BY id DESC LIMIT 1
    `).bind(coupon.id, phone).first();
    const assignments = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM customer_coupons WHERE coupon_id=?"
    ).bind(coupon.id).first();
    if (Number(assignments?.n || 0) > 0 && !assigned) {
      throw new Error("هذا الكوبون غير مخصص لحسابك");
    }
    if (assigned && (Number(assigned.used || 0) === 1 || !!assigned.used_at)) {
      throw new Error("سبق استخدام هذا الكوبون");
    }
  }
  let discount = coupon.discount_type === "percent"
    ? subtotal * Number(coupon.discount_value) / 100
    : Number(coupon.discount_value);
  if (coupon.max_discount > 0) discount = Math.min(discount, Number(coupon.max_discount));
  discount = money(Math.min(subtotal, Math.max(0, discount)));
  return { discount, coupon };
}

async function saveCustomer(DB, data, phone) {
  const existing = await DB.prepare(
    "SELECT id FROM customers WHERE phone=? ORDER BY id DESC LIMIT 1"
  ).bind(phone).first();
  if (existing) {
    await DB.prepare("UPDATE customers SET name=?,area=?,address=?,landmark=? WHERE id=?")
      .bind(data.name || "عميل", data.area || "", data.address || "", data.landmark || "", existing.id).run();
  } else {
    await DB.prepare("INSERT INTO customers (name,phone,area,address,landmark) VALUES(?,?,?,?,?)")
      .bind(data.name || "عميل", phone, data.area || "", data.address || "", data.landmark || "").run();
  }
}

async function restoreOrderStock(DB, order) {
  let items = [];
  try {
    items = JSON.parse(order.items_json || "[]");
  } catch {
    items = [];
  }
  for (const item of items) {
    const id = Number(item?.id);
    const qty = Number(item?.quantity);
    if (Number.isInteger(id) && id > 0 && Number.isInteger(qty) && qty > 0) {
      await DB.prepare("UPDATE products SET stock = stock + ? WHERE id = ?")
        .bind(qty, id).run();
    }
  }
}

async function awardOrderPoints(DB, order) {
  const previous = await DB.prepare(
    "SELECT id FROM point_transactions WHERE order_id=? AND description='نقاط الطلب'"
  ).bind(order.id).first();
  if (previous) return 0;
  const settings = await getSettings(DB);
  const earnAmount = Number(settings.loyalty_earn_amount || 100);
  if (!Number.isFinite(earnAmount) || earnAmount <= 0) return 0;
  const eligible = Math.max(
    0,
    Number(order.subtotal || 0) - Number(order.coupon_discount || 0) - Number(order.points_discount || 0)
  );
  const points = Math.floor(eligible / earnAmount);
  if (points <= 0) return 0;
  await DB.batch([
    DB.prepare("UPDATE customer_accounts SET points=points+? WHERE phone=?").bind(points, order.phone),
    DB.prepare("INSERT INTO point_transactions (phone,order_id,points,description) VALUES(?,?,?,'نقاط الطلب')")
      .bind(order.phone, order.id, points)
  ]);
  return points;
}

async function reverseOrderPoints(DB, order) {
  const redeemed = Number(order.points_redeemed || 0);
  if (redeemed > 0) {
    const refundExists = await DB.prepare(
      "SELECT id FROM point_transactions WHERE order_id=? AND description='إرجاع نقاط الاستبدال'"
    ).bind(order.id).first();
    if (!refundExists) {
      await DB.batch([
        DB.prepare("UPDATE customer_accounts SET points=points+? WHERE phone=?").bind(redeemed, order.phone),
        DB.prepare("INSERT INTO point_transactions (phone,order_id,points,description) VALUES(?,?,?,'إرجاع نقاط الاستبدال')")
          .bind(order.phone, order.id, redeemed)
      ]);
    }
  }
  const earned = await DB.prepare(
    "SELECT points FROM point_transactions WHERE order_id=? AND description='نقاط الطلب' ORDER BY id DESC LIMIT 1"
  ).bind(order.id).first();
  if (earned && Number(earned.points) > 0) {
    const reversed = await DB.prepare(
      "SELECT id FROM point_transactions WHERE order_id=? AND description='عكس نقاط الطلب'"
    ).bind(order.id).first();
    if (!reversed) {
      const points = Number(earned.points);
      await DB.batch([
        DB.prepare("UPDATE customer_accounts SET points=MAX(0,points-?) WHERE phone=?").bind(points, order.phone),
        DB.prepare("INSERT INTO point_transactions (phone,order_id,points,description) VALUES(?,?,?,'عكس نقاط الطلب')")
          .bind(order.phone, order.id, -points)
      ]);
    }
  }
}

const ADMIN_HTML = `<!doctype html>
<html lang="ar" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>لوحة إدارة العاصمة ماركت</title>
<style>
:root{--green:#173f2a;--gold:#e8b84a;--bg:#f5f6f2}
*{box-sizing:border-box}
body{margin:0;font-family:system-ui,-apple-system,sans-serif;background:var(--bg);color:#202820}
header{background:var(--green);color:#fff;padding:16px}
.wrap{max-width:1050px;margin:auto}
h1,h2,h3{margin:0 0 10px}
.panel{background:#fff;border-radius:14px;padding:16px;margin:14px 0;box-shadow:0 2px 8px #0000000a}
.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}
input,select,textarea,button{font:inherit;border-radius:10px;padding:10px;border:1px solid #ddd}
input,select,textarea{width:100%;background:#fff}
button{background:var(--green);color:#fff;border:0;cursor:pointer}
.gold{background:var(--gold);color:#222;font-weight:700}
.stats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px}
.stat{background:#edf3ed;padding:14px;border-radius:12px;text-align:center}
.item{border-bottom:1px solid #eee;padding:10px 0;display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap}
.msg{font-size:13px;margin-top:8px}
.ok{color:#1f7a3e}.err{color:#b3261e}
.hidden{display:none}
</style>
</head>
<body>
<header><div class="wrap"><h1>لوحة الإدارة – العاصمة ماركت</h1></div></header>
<main class="wrap">
<section class="panel" id="loginBox">
<h2>تسجيل دخول المدير</h2>
<label>رمز الإدارة (ADMIN_TOKEN)</label>
<input id="adminTokenInput" type="password" placeholder="أدخل رمز الإدارة">
<button class="gold" style="margin-top:10px" onclick="loginAdmin()">دخول</button>
<div id="loginMsg" class="msg"></div>
</section>

<div id="dash" class="hidden">
<section class="panel">
<div class="row" style="justify-content:space-between">
<h2>الإحصائيات</h2>
<button onclick="logoutAdmin()">خروج</button>
</div>
<div class="stats">
<div class="stat"><div>الطلبات</div><strong id="stOrders">0</strong></div>
<div class="stat"><div>المبيعات</div><strong id="stSales">0.00 د.ل</strong></div>
<div class="stat"><div>المنتجات</div><strong id="stProducts">0</strong></div>
</div>
</section>

<section class="panel">
<h2>إضافة منتج</h2>
<div class="row">
<input id="pName" placeholder="اسم المنتج" style="flex:2;min-width:180px">
<input id="pCat" placeholder="القسم" style="flex:1;min-width:140px">
<input id="pPrice" type="number" step="0.01" placeholder="السعر" style="flex:1;min-width:120px">
<input id="pCost" type="number" step="0.01" placeholder="سعر الشراء" style="flex:1;min-width:120px">
<input id="pStock" type="number" placeholder="المخزون" style="flex:1;min-width:120px">
</div>
<input id="pImg" placeholder="رابط الصورة (مثال: /images/...)" style="margin-top:8px">
<button class="gold" style="margin-top:10px" onclick="addProduct()">حفظ المنتج</button>
<div id="pMsg" class="msg"></div>
<div id="pList" style="margin-top:12px"></div>
</section>

<section class="panel">
<h2>الطلبات</h2>
<div id="oList">جاري التحميل...</div>
</section>
</div>
</main>
<script>
const $=s=>document.querySelector(s);
let token=localStorage.getItem('asima_admin_token')||'';
const fmt=n=>Number(n||0).toFixed(2)+' د.ل';
function setMsg(el,t,ok=true){$(el).textContent=t;$(el).className='msg '+(ok?'ok':'err')}
async function api(path,opts={}){
const r=await fetch(path,{...opts,headers:{'Authorization':'Bearer '+token,...(opts.headers||{})}});
const d=await r.json().catch(()=>({}));
if(!r.ok)throw new Error(d.error||'حدث خطأ');
return d;
}
async function loginAdmin(){
token=$('#adminTokenInput').value.trim();
if(!token)return setMsg('#loginMsg','أدخل الرمز أولاً',false);
try{
await api('/api/admin/stats');
localStorage.setItem('asima_admin_token',token);
showDash();
}catch(e){setMsg('#loginMsg',e.message,false)}
}
function logoutAdmin(){token='';localStorage.removeItem('asima_admin_token');$('#dash').classList.add('hidden');$('#login
