const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,Authorization"
};

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status,
  headers: { "Content-Type": "application/json; charset=utf-8", ...cors }
});

const body = async req => {
  try { return await req.json(); } catch { return {}; }
};

const cleanPhone = p => String(p || "").replace(/\s+/g, "").trim();
const money = n => Math.round((Number(n) || 0) * 100) / 100;

const whatsappNumber = p => {
  let n = String(p || "").replace(/\D/g, "");
  if (n.startsWith("00")) n = n.slice(2);
  if (n.startsWith("0")) n = "218" + n.slice(1);
  if (!n.startsWith("218")) n = "218" + n;
  return n;
};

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

/* إضافة الأعمدة الناقصة فقط دون حذف البيانات */
async function addColumnIfMissing(DB, table, column, definition) {
  const result = await DB.prepare(`PRAGMA table_info(${table})`).all();
  const names = (result.results || []).map(x => x.name);

  if (!names.includes(column)) {
    await DB.prepare(
      `ALTER TABLE ${table} ADD COLUMN ${column} ${definition}`
    ).run();
  }
}

async function ensureSchema(DB) {
  const tables = [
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

    /* جدول إعلانات المتجر بالصور */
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
    await DB.prepare(
      "INSERT OR IGNORE INTO store_settings (key,value) VALUES (?,?)"
    ).bind(key, value).run();
  }

  await addColumnIfMissing(DB, "products", "active", "INTEGER NOT NULL DEFAULT 1");
  await addColumnIfMissing(DB, "products", "image_url", "TEXT DEFAULT ''");
  await addColumnIfMissing(DB, "products", "stock", "INTEGER NOT NULL DEFAULT 0");
  await addColumnIfMissing(DB, "products", "purchase_price", "REAL NOT NULL DEFAULT 0");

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

  await DB.prepare(`
    UPDATE customer_coupons
    SET used=1
    WHERE used_at IS NOT NULL AND used=0
  `).run();
}

async function getSettings(DB) {
  const { results } = await DB.prepare(
    "SELECT key,value FROM store_settings"
  ).all();

  return Object.fromEntries(
    (results || []).map(x => [x.key, x.value])
  );
}

async function setSetting(DB, key, value) {
  await DB.prepare(`
    INSERT INTO store_settings (key,value) VALUES (?,?)
    ON CONFLICT(key) DO UPDATE SET value=excluded.value
  `).bind(key, String(value)).run();
}

/* حساب فئة العميل من الطلبات المكتملة فقط */
async function getCustomerTier(DB, phone) {
  const settings = await getSettings(DB);

  const row = await DB.prepare(`
    SELECT COALESCE(SUM(
      subtotal -
      COALESCE(coupon_discount,0) -
      COALESCE(points_discount,0)
    ),0) AS spent
    FROM orders
    WHERE phone=?
      AND status='مكتمل'
      AND deleted_at IS NULL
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
  await DB.prepare(
    "INSERT INTO admin_logs (action,details) VALUES (?,?)"
  ).bind(action, String(details)).run();
}

/* التحقق من الكوبون */
async function couponCheck(env, code, subtotal, phone = "") {
  if (!code) return { discount: 0, coupon: null };

  const normalized = String(code).trim().toUpperCase();

  const coupon = await env.DB.prepare(
    "SELECT * FROM coupons WHERE code=? AND active=1"
  ).bind(normalized).first();

  if (!coupon) throw new Error("كوبون الخصم غير صحيح");

  if (
    coupon.expires_at &&
    new Date(coupon.expires_at).getTime() < Date.now()
  ) {
    throw new Error("انتهت صلاحية الكوبون");
  }

  if (
    coupon.usage_limit > 0 &&
    coupon.used_count >= coupon.usage_limit
  ) {
    throw new Error("تم استنفاد استخدام الكوبون");
  }

  if (subtotal < Number(coupon.min_subtotal || 0)) {
    throw new Error("قيمة الطلب أقل من الحد المطلوب للكوبون");
  }

  if (phone) {
    const assigned = await env.DB.prepare(`
      SELECT id,used,used_at FROM customer_coupons
      WHERE coupon_id=? AND phone=?
      ORDER BY id DESC LIMIT 1
    `).bind(coupon.id, phone).first();

    const assignments = await env.DB.prepare(
      "SELECT COUNT(*) AS n FROM customer_coupons WHERE coupon_id=?"
    ).bind(coupon.id).first();

    if (Number(assignments?.n || 0) > 0 && !assigned) {
      throw new Error("هذا الكوبون غير مخصص لحسابك");
    }

    if (assigned && (
      Number(assigned.used || 0) === 1 ||
      !!assigned.used_at
    )) {
      throw new Error("سبق استخدام هذا الكوبون");
    }
  }

  let discount = coupon.discount_type === "percent"
    ? subtotal * Number(coupon.discount_value) / 100
    : Number(coupon.discount_value);

  if (coupon.max_discount > 0) {
    discount = Math.min(discount, Number(coupon.max_discount));
  }

  discount = money(Math.min(subtotal, Math.max(0, discount)));

  return { discount, coupon };
}

async function saveCustomer(DB, data, phone) {
  const existing = await DB.prepare(
    "SELECT id FROM customers WHERE phone=? ORDER BY id DESC LIMIT 1"
  ).bind(phone).first();

  if (existing) {
    await DB.prepare(`
      UPDATE customers SET
        name=?,area=?,address=?,landmark=?
      WHERE id=?
    `).bind(
      data.name || "عميل",
      data.area || "",
      data.address || "",
      data.landmark || "",
      existing.id
    ).run();
  } else {
    await DB.prepare(`
      INSERT INTO customers
        (name,phone,area,address,landmark)
      VALUES(?,?,?,?,?)
    `).bind(
      data.name || "عميل",
      phone,
      data.area || "",
      data.address || "",
      data.landmark || ""
    ).run();
  }
}

/* منح نقاط الطلب عند اكتماله مرة واحدة */
async function awardOrderPoints(DB, order) {
  const previous = await DB.prepare(`
    SELECT id FROM point_transactions
    WHERE order_id=? AND description='نقاط الطلب'
  `).bind(order.id).first();

  if (previous) return 0;

  const settings = await getSettings(DB);
  const earnAmount = Number(settings.loyalty_earn_amount || 100);

  if (!Number.isFinite(earnAmount) || earnAmount <= 0) return 0;

  const eligible = Math.max(
    0,
    Number(order.subtotal || 0) -
    Number(order.coupon_discount || 0) -
    Number(order.points_discount || 0)
  );

  const points = Math.floor(eligible / earnAmount);
  if (points <= 0) return 0;

  await DB.batch([
    DB.prepare(
      "UPDATE customer_accounts SET points=points+? WHERE phone=?"
    ).bind(points, order.phone),

    DB.prepare(`
      INSERT INTO point_transactions
        (phone,order_id,points,description)
      VALUES(?,?,?,'نقاط الطلب')
    `).bind(order.phone, order.id, points)
  ]);

  return points;
}

/* عكس نقاط الطلب عند الإلغاء مع منع تكرار الحركة */
async function reverseOrderPoints(DB, order) {
  const redeemed = Number(order.points_redeemed || 0);

  if (redeemed > 0) {
    const refundExists = await DB.prepare(`
      SELECT id FROM point_transactions
      WHERE order_id=? AND description='إرجاع نقاط الاستبدال'
    `).bind(order.id).first();

    if (!refundExists) {
      await DB.batch([
        DB.prepare(`
          UPDATE customer_accounts
          SET points=points+?
          WHERE phone=?
        `).bind(redeemed, order.phone),

        DB.prepare(`
          INSERT INTO point_transactions
            (phone,order_id,points,description)
          VALUES(?,?,?,'إرجاع نقاط الاستبدال')
        `).bind(order.phone, order.id, redeemed)
      ]);
    }
  }

  const earned = await DB.prepare(`
    SELECT points FROM point_transactions
    WHERE order_id=? AND description='نقاط الطلب'
    ORDER BY id DESC LIMIT 1
  `).bind(order.id).first();

  if (earned && Number(earned.points) > 0) {
    const reversed = await DB.prepare(`
      SELECT id FROM point_transactions
      WHERE order_id=? AND description='عكس نقاط الطلب'
    `).bind(order.id).first();

    if (!reversed) {
      const points = Number(earned.points);

      await DB.batch([
        DB.prepare(`
          UPDATE customer_accounts
          SET points=MAX(0,points-?)
          WHERE phone=?
        `).bind(points, order.phone),

        DB.prepare(`
          INSERT INTO point_transactions
            (phone,order_id,points,description)
          VALUES(?,?,?,'عكس نقاط الطلب')
        `).bind(order.phone, order.id, -points)
      ]);
    }
  }
}
export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS") {
      return new Response(null, { headers: cors });
    }

    try {
      if (path.startsWith("/api/")) {
        await ensureSchema(env.DB);
      }

      if (path === "/api/health") {
        return json({
          ok: true,
          store: env.STORE_NAME || "العاصمة ماركت"
        });
      }

      /* إعدادات المتجر العامة وواجهة المتجر */
      if (path === "/api/config" && request.method === "GET") {
        const s = await getSettings(env.DB);

        const { results: banners } = await env.DB.prepare(`
          SELECT id,image_url,sort_order
          FROM store_banners
          WHERE active=1
          ORDER BY sort_order ASC,id DESC
        `).all();

        const freeEnabled = s.free_delivery_enabled === "true";
        const until = s.free_delivery_until || "";
        const stillValid = !until || new Date(until).getTime() > Date.now();

        return json({
          storeName: s.store_name || env.STORE_NAME || "العاصمة ماركت - ليبيا",
          storeLogo: s.store_logo || "",
          storeCover: s.store_cover || "",
          welcomeMessage: s.welcome_message || "",
          announcementText: s.announcement_text || "",
          announcementEnabled: s.announcement_enabled === "true",
          banners: banners || [],

          whatsapp: whatsappNumber(env.WHATSAPP_NUMBER || "0945000537"),
          currency: env.CURRENCY || "د.ل",
          deliveryFee: Number(s.delivery_fee || env.DELIVERY_FEE || 15),
          freeDeliveryMinimum: Number(
            s.free_delivery_minimum || env.FREE_DELIVERY_MINIMUM || 50
          ),
          freeDeliveryEnabled: freeEnabled && stillValid,
          freeDeliveryUntil: until,
          loyaltyEarnAmount: Number(s.loyalty_earn_amount || 100),
          loyaltyRedeemPoints: Number(s.loyalty_redeem_points || 100),
          loyaltyRedeemValue: Number(s.loyalty_redeem_value || 5),
          tierBronzeMinimum: Number(s.tier_bronze_minimum || 500),
          tierSilverMinimum: Number(s.tier_silver_minimum || 1500),
          tierGoldMinimum: Number(s.tier_gold_minimum || 3000)
        });
      }

      /* التسجيل */
      if (path === "/api/auth/register" && request.method === "POST") {
        const d = await body(request);
        const phone = cleanPhone(d.phone);
        const password = String(d.password || "");

        if (phone.length < 8 || password.length < 6) {
          return json({
            error: "أدخل رقم هاتف صحيح وكلمة سر من 6 أحرف على الأقل"
          }, 400);
        }

        if (!env.AUTH_SECRET) {
          return json({ error: "إعداد AUTH_SECRET غير موجود" }, 500);
        }

        const existing = await env.DB.prepare(
          "SELECT phone FROM customer_accounts WHERE phone=?"
        ).bind(phone).first();

        if (existing) {
          return json({ error: "هذا الرقم مسجل مسبقاً، سجل دخولك" }, 409);
        }

        const hashed = await passwordHash(password);

        await env.DB.prepare(`
          INSERT INTO customer_accounts
            (phone,password_hash,password_salt,name,area,address,landmark,points)
          VALUES(?,?,?,?,?,?,?,0)
        `).bind(
          phone,
          hashed.hash,
          hashed.salt,
          d.name || "عميل",
          d.area || "",
          d.address || "",
          d.landmark || ""
        ).run();

        await saveCustomer(env.DB, d, phone);

        return json({
          ok: true,
          message: "تم تسجيلك بنجاح",
          token: await createToken(phone, env),
          user: {
            phone,
            name: d.name || "عميل",
            area: d.area || "",
            address: d.address || "",
            landmark: d.landmark || "",
            points: 0,
            tier: "عادي",
            total_spent: 0
          }
        }, 201);
      }

      /* تسجيل الدخول */
      if (path === "/api/auth/login" && request.method === "POST") {
        const d = await body(request);
        const phone = cleanPhone(d.phone);
        const password = String(d.password || "");

        if (!phone || !password) {
          return json({ error: "أدخل رقم الهاتف وكلمة السر" }, 400);
        }

        if (!env.AUTH_SECRET) {
          return json({ error: "إعداد AUTH_SECRET غير موجود" }, 500);
        }

        const user = await env.DB.prepare(
          "SELECT * FROM customer_accounts WHERE phone=?"
        ).bind(phone).first();

        if (!user) return json({ error: "رقم الهاتف غير مسجل" }, 404);

        const result = await passwordHash(password, unb64(user.password_salt));

        if (result.hash !== user.password_hash) {
          return json({ error: "كلمة السر غير صحيحة" }, 401);
        }

        const tier = await getCustomerTier(env.DB, phone);

        return json({
          ok: true,
          token: await createToken(phone, env),
          user: {
            phone: user.phone,
            name: user.name,
            area: user.area,
            address: user.address,
            landmark: user.landmark,
            points: user.points,
            ...tier
          }
        });
      }

      /* بيانات الحساب */
      if (path === "/api/auth/me" && request.method === "GET") {
        const auth = await getUser(request, env);
        if (!auth) return json({ error: "سجل الدخول أولاً" }, 401);

        const user = await env.DB.prepare(`
          SELECT phone,name,area,address,landmark,points
          FROM customer_accounts WHERE phone=?
        `).bind(auth.phone).first();

        if (!user) return json({ error: "الحساب غير موجود" }, 404);

        const tier = await getCustomerTier(env.DB, auth.phone);

        return json({ ok: true, user: { ...user, ...tier } });
      }

      /* تعديل بيانات الحساب */
      if (path === "/api/auth/profile" && request.method === "PUT") {
        const auth = await getUser(request, env);
        if (!auth) return json({ error: "سجل الدخول أولاً" }, 401);

        const d = await body(request);

        await env.DB.prepare(`
          UPDATE customer_accounts
          SET name=?,area=?,address=?,landmark=?
          WHERE phone=?
        `).bind(
          d.name || "عميل",
          d.area || "",
          d.address || "",
          d.landmark || "",
          auth.phone
        ).run();

        await saveCustomer(env.DB, d, auth.phone);

        return json({ ok: true, message: "تم تحديث بياناتك" });
      }

      /* تغيير كلمة المرور */
      if (path === "/api/auth/password" && request.method === "PUT") {
        const auth = await getUser(request, env);
        if (!auth) return json({ error: "سجل الدخول أولاً" }, 401);

        const d = await body(request);
        const password = String(d.password || "");

        if (password.length < 6) {
          return json({
            error: "كلمة السر يجب أن تكون 6 أحرف على الأقل"
          }, 400);
        }

        const hashed = await passwordHash(password);

        await env.DB.prepare(`
          UPDATE customer_accounts
          SET password_hash=?,password_salt=?
          WHERE phone=?
        `).bind(hashed.hash, hashed.salt, auth.phone).run();

        return json({ ok: true, message: "تم تغيير كلمة السر" });
      }

      /* المنتجات */
      if (path === "/api/products" && request.method === "GET") {
        const q = (url.searchParams.get("q") || "").trim();
        const category = (url.searchParams.get("category") || "").trim();

        let sql = "SELECT * FROM products WHERE active=1";
        const args = [];

        if (q) {
          sql += " AND (name LIKE ? OR description LIKE ?)";
          args.push(`%${q}%`, `%${q}%`);
        }

        if (category && category !== "الكل") {
          sql += " AND category=?";
          args.push(category);
        }

        sql += " ORDER BY is_offer DESC,is_best_seller DESC,id DESC";

        const { results } = await env.DB.prepare(sql).bind(...args).all();
        return json(results || []);
      }

      if (path === "/api/categories" && request.method === "GET") {
        const { results } = await env.DB.prepare(`
          SELECT DISTINCT category
          FROM products
          WHERE active=1
          ORDER BY category
        `).all();

        return json(["الكل", ...(results || []).map(x => x.category)]);
      }

      /* فحص كوبون */
      if (path === "/api/coupons/check" && request.method === "POST") {
        const auth = await getUser(request, env);
        if (!auth) return json({ error: "سجل الدخول أولاً" }, 401);

        const d = await body(request);
        const subtotal = Number(d.subtotal || 0);

        if (!Number.isFinite(subtotal) || subtotal < 0) {
          return json({ error: "قيمة السلة غير صحيحة" }, 400);
        }

        try {
          const result = await couponCheck(env, d.code, subtotal, auth.phone);

          return json({
            ok: true,
            valid: true,
            discount: result.discount,
            message: "تم تطبيق الكوبون بنجاح"
          });
        } catch (e) {
          return json({ ok: false, valid: false, error: e.message }, 400);
        }
      }

      /* إنشاء طلب */
      if (path === "/api/orders" && request.method === "POST") {
        const auth = await getUser(request, env);
        if (!auth) return json({ error: "سجل الدخول قبل إتمام الطلب" }, 401);

        const data = await body(request);

        if (
          !data.phone ||
          !data.address ||
          !Array.isArray(data.items) ||
          !data.items.length
        ) {
          return json({
            error: "أدخل الهاتف والعنوان وأضف منتجات للسلة"
          }, 400);
        }

        if (cleanPhone(data.phone) !== auth.phone) {
          return json({ error: "رقم الهاتف لا يطابق الحساب المسجل" }, 403);
        }

        if (!["cash", "services"].includes(String(data.payment_method || ""))) {
          return json({ error: "اختر طريقة الدفع: كاش أو خدمات" }, 400);
        }

        const account = await env.DB.prepare(
          "SELECT * FROM customer_accounts WHERE phone=?"
        ).bind(auth.phone).first();

        if (!account) return json({ error: "الحساب غير موجود" }, 404);

        const settings = await getSettings(env.DB);
        const customerName = data.name || account.name || "عميل";
        const fulfillment = data.fulfillment === "pickup" ? "pickup" : "delivery";

        let subtotal = 0;
        let productCost = 0;
        const items = [];

        for (const item of data.items) {
          const id = Number(item.id);
          const qty = Number(item.quantity);

          if (
            !Number.isInteger(id) || id <= 0 ||
            !Number.isInteger(qty) || qty < 1 || qty > 999
          ) {
            return json({
              error: "بيانات أحد المنتجات أو الكمية غير صحيحة"
            }, 400);
          }

          const product = await env.DB.prepare(`
            SELECT id,name,price,purchase_price,stock
            FROM products
            WHERE id=? AND active=1
          `).bind(id).first();

          if (!product) {
            return json({ error: "أحد المنتجات لم يعد متاحاً" }, 400);
          }

          if (Number(product.stock) > 0 && qty > Number(product.stock)) {
            return json({
              error: `الكمية غير متوفرة للمنتج: ${product.name}`
            }, 400);
          }

          const linePrice = money(Number(product.price) * qty);
          const lineCost = money(Number(product.purchase_price || 0) * qty);

          subtotal += linePrice;
          productCost += lineCost;

          items.push({
            id: product.id,
            name: product.name,
            price: Number(product.price),
            purchase_price_snapshot: Number(product.purchase_price || 0),
            quantity: qty
          });
        }

        subtotal = money(subtotal);
        productCost = money(productCost);

        let couponDiscount = 0;
        let coupon = null;

        if (data.coupon) {
          try {
            const checked = await couponCheck(
              env, data.coupon, subtotal, auth.phone
            );
            couponDiscount = checked.discount;
            coupon = checked.coupon;
          } catch (e) {
            return json({ error: e.message }, 400);
          }
        }

        const redeemPoints = Number(data.redeem_points || 0);
        const redeemUnit = Number(settings.loyalty_redeem_points || 100);
        const redeemValue = Number(settings.loyalty_redeem_value || 5);

        if (
          !Number.isInteger(redeemPoints) ||
          redeemPoints < 0 ||
          (redeemPoints > 0 &&
            (!Number.isInteger(redeemUnit) ||
             redeemUnit <= 0 ||
             redeemPoints % redeemUnit !== 0))
        ) {
          return json({
            error: `يمكن استبدال النقاط بمضاعفات ${redeemUnit} نقطة`
          }, 400);
        }

        if (redeemPoints > Number(account.points || 0)) {
          return json({ error: "رصيد النقاط غير كافٍ" }, 400);
        }

        const pointsDiscount = money(
          (redeemPoints / redeemUnit) * redeemValue
        );

        if (couponDiscount + pointsDiscount > subtotal) {
          return json({ error: "الخصومات أكبر من قيمة المنتجات" }, 400);
        }

        const deliveryFeeSetting = Number(
          settings.delivery_fee || env.DELIVERY_FEE || 15
        );

        const freeEnabled = settings.free_delivery_enabled === "true";
        const freeUntil = settings.free_delivery_until || "";
        const freeValid = !freeUntil || new Date(freeUntil).getTime() > Date.now();
        const minimum = Number(settings.free_delivery_minimum || 50);

        const deliveryFee =
          fulfillment === "pickup" ||
          (freeEnabled && freeValid && subtotal >= minimum)
            ? 0
            : deliveryFeeSetting;

        const actualDeliveryCost = fulfillment === "pickup"
          ? 0
          : Number(settings.actual_delivery_cost || 0);

        const total = money(
          Math.max(0, subtotal - couponDiscount - pointsDiscount) + deliveryFee
        );

        const estimatedProfit = money(
          total - productCost - actualDeliveryCost
        );

        if (estimatedProfit < 0) {
          return json({
            error: "لا يمكن إتمام الطلب لأن الخصومات والتكاليف تجعل الربح سالباً. قلل الخصم أو أزل استبدال النقاط."
          }, 400);
        }

        let pointsReserved = false;

        if (redeemPoints > 0) {
          const reserve = await env.DB.prepare(`
            UPDATE customer_accounts
            SET points=points-?
            WHERE phone=? AND points>=?
          `).bind(redeemPoints, auth.phone, redeemPoints).run();

          if (!reserve.meta || reserve.meta.changes !== 1) {
            return json({
              error: "رصيد النقاط تغير أو لم يعد كافياً. حدّث رصيدك وحاول مجدداً."
            }, 400);
          }

          pointsReserved = true;
        }

        let insert;

        try {
          insert = await env.DB.prepare(`
            INSERT INTO orders
              (customer_name,phone,area,address,landmark,fulfillment,notes,
               subtotal,delivery_fee,total,items_json,payment_method,
               product_cost,actual_delivery_cost,profit,coupon_discount,
               points_discount,points_redeemed)
            VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
          `).bind(
            customerName,
            auth.phone,
            data.area || account.area || "",
            data.address,
            data.landmark || "",
            fulfillment,
            data.notes || "",
            subtotal,
            deliveryFee,
            total,
            JSON.stringify(items),
            data.payment_method,
            productCost,
            actualDeliveryCost,
            estimatedProfit,
            couponDiscount,
            pointsDiscount,
            redeemPoints
          ).run();
        } catch (e) {
          if (pointsReserved) {
            await env.DB.prepare(`
              UPDATE customer_accounts SET points=points+?
              WHERE phone=?
            `).bind(redeemPoints, auth.phone).run();
          }
          throw e;
        }

        const orderId = insert.meta.last_row_id;

        await saveCustomer(env.DB, {
          name: customerName,
          area: data.area || "",
          address: data.address,
          landmark: data.landmark || ""
        }, auth.phone);

        if (redeemPoints > 0) {
          await env.DB.prepare(`
            INSERT INTO point_transactions
              (phone,order_id,points,description)
            VALUES(?,?,?,'استبدال نقاط عند الطلب')
          `).bind(auth.phone, orderId, -redeemPoints).run();
        }

        if (coupon) {
          await env.DB.prepare(
            "UPDATE coupons SET used_count=used_count+1 WHERE id=?"
          ).bind(coupon.id).run();

          const assigned = await env.DB.prepare(`
            SELECT id FROM customer_coupons
            WHERE coupon_id=? AND phone=? AND used=0 AND used_at IS NULL
            ORDER BY id DESC LIMIT 1
          `).bind(coupon.id, auth.phone).first();

          if (assigned) {
            await env.DB.prepare(`
              UPDATE customer_coupons
              SET used=1,used_at=CURRENT_TIMESTAMP
              WHERE id=? AND used=0 AND used_at IS NULL
            `).bind(assigned.id).run();
          }
        }

        await env.DB.prepare(`
          INSERT INTO order_extras
            (order_id,coupon_code,discount,earned_points)
          VALUES(?,?,?,0)
        `).bind(orderId, coupon?.code || "", couponDiscount).run();

        return json({
          ok: true,
          orderId,
          subtotal,
          discount: couponDiscount,
          couponDiscount,
          pointsDiscount,
          pointsRedeemed: redeemPoints,
          deliveryFee,
          total,
          earnedPoints: 0,
          paymentMethod: data.payment_method,
          paymentMethodLabel: data.payment_method === "cash" ? "كاش" : "خدمات",
          whatsapp: whatsappNumber(env.WHATSAPP_NUMBER || "0945000537"),
          message: "تم تسجيل طلبك. ستضاف نقاط الولاء بعد اكتمال الطلب."
        }, 201);
      }
            /* رصيد النقاط وسجلها */
      if (path === "/api/account/points" && request.method === "GET") {
        const auth = await getUser(request, env);
        if (!auth) return json({ error: "سجل الدخول أولاً" }, 401);

        const user = await env.DB.prepare(
          "SELECT points FROM customer_accounts WHERE phone=?"
        ).bind(auth.phone).first();

        const { results } = await env.DB.prepare(`
          SELECT points,description,created_at
          FROM point_transactions
          WHERE phone=?
          ORDER BY id DESC LIMIT 100
        `).bind(auth.phone).all();

        return json({
          points: user?.points || 0,
          history: results || []
        });
      }

      /* الصور من R2 */
      if (path.startsWith("/images/") && request.method === "GET") {
        if (!env.IMAGES) {
          return json({ error: "الصورة القديمة غير متاحة في R2" }, 503);
        }

        const key = decodeURIComponent(path.slice("/images/".length));
        const object = await env.IMAGES.get(key);

        if (!object) return json({ error: "الصورة غير موجودة" }, 404);

        const headers = new Headers(cors);
        object.writeHttpMetadata(headers);
        headers.set("Cache-Control", "public, max-age=31536000");
        headers.set("ETag", object.httpEtag);

        return new Response(object.body, { headers });
      }

      /* واجهات الإدارة */
      if (path.startsWith("/api/admin/")) {
        if (!(await adminOK(request, env))) {
          return json({ error: "غير مصرح. تحقق من رمز الإدارة." }, 401);
        }

        /* =========================
           إدارة إعلانات الصور
        ========================= */

        /* عرض جميع الإعلانات */
        if (
          path === "/api/admin/banners" &&
          request.method === "GET"
        ) {
          const { results } = await env.DB.prepare(`
            SELECT id,image_url,image_key,active,sort_order,created_at
            FROM store_banners
            ORDER BY sort_order ASC,id DESC
          `).all();

          return json(results || []);
        }

        /* رفع صورة إعلان جديدة */
        if (
          path === "/api/admin/banners" &&
          request.method === "POST"
        ) {
          if (!env.IMAGES) {
            return json({ error: "تخزين الصور R2 غير مربوط بالموقع" }, 500);
          }

          let form;

          try {
            form = await request.formData();
          } catch {
            return json({ error: "بيانات رفع الصورة غير صحيحة" }, 400);
          }

          const file = form.get("image") || form.get("file");

          if (!file || typeof file.arrayBuffer !== "function") {
            return json({ error: "اختر صورة للإعلان أولاً" }, 400);
          }

          if (file.size <= 0 || file.size > 5 * 1024 * 1024) {
            return json({ error: "حجم الصورة يجب ألا يتجاوز 5 ميجابايت" }, 400);
          }

          const allowedTypes = {
            "image/jpeg": "jpg",
            "image/png": "png",
            "image/webp": "webp",
            "image/gif": "gif"
          };

          const ext = allowedTypes[file.type];

          if (!ext) {
            return json({
              error: "الصيغ المسموحة هي JPG وPNG وWEBP وGIF فقط"
            }, 400);
          }

          const key = `banner-${crypto.randomUUID()}.${ext}`;
          const imageUrl = `/images/${key}`;

          try {
            await env.IMAGES.put(key, await file.arrayBuffer(), {
              httpMetadata: {
                contentType: file.type,
                cacheControl: "public, max-age=31536000"
              }
            });

            const last = await env.DB.prepare(`
              SELECT COALESCE(MAX(sort_order),0) AS max_order
              FROM store_banners
            `).first();

            const sortOrder = Number(last?.max_order || 0) + 1;

            const result = await env.DB.prepare(`
              INSERT INTO store_banners
                (image_url,image_key,active,sort_order)
              VALUES(?,?,1,?)
            `).bind(imageUrl, key, sortOrder).run();

            await logAdmin(
              env.DB,
              "إضافة إعلان صورة",
              `الإعلان رقم ${result.meta.last_row_id}`
            );

            return json({
              ok: true,
              message: "تم رفع الإعلان بنجاح",
              id: result.meta.last_row_id,
              image_url: imageUrl,
              image_key: key,
              active: 1,
              sort_order: sortOrder
            }, 201);

          } catch (e) {
            try { await env.IMAGES.delete(key); } catch {}

            throw e;
          }
        }

        /* تعديل تفعيل الإعلان وترتيبه */
        if (
          /^\/api\/admin\/banners\/\d+$/.test(path) &&
          request.method === "PUT"
        ) {
          const id = Number(path.split("/").pop());
          const d = await body(request);

          const banner = await env.DB.prepare(
            "SELECT * FROM store_banners WHERE id=?"
          ).bind(id).first();

          if (!banner) {
            return json({ error: "الإعلان غير موجود" }, 404);
          }

          const active = (
            d.active === true ||
            d.active === 1 ||
            d.active === "1" ||
            d.active === "true"
          ) ? 1 : 0;

          const sortOrder = Number(d.sort_order ?? banner.sort_order);

          if (!Number.isInteger(sortOrder) || sortOrder < 0) {
            return json({ error: "ترتيب الإعلان غير صحيح" }, 400);
          }

          await env.DB.prepare(`
            UPDATE store_banners
            SET active=?,sort_order=?
            WHERE id=?
          `).bind(active, sortOrder, id).run();

          await logAdmin(
            env.DB,
            "تعديل إعلان",
            `الإعلان ${id}، التفعيل ${active}، الترتيب ${sortOrder}`
          );

          return json({
            ok: true,
            message: "تم تحديث الإعلان"
          });
        }

        /* حذف الإعلان وصورته من R2 */
        if (
          /^\/api\/admin\/banners\/\d+$/.test(path) &&
          request.method === "DELETE"
        ) {
          const id = Number(path.split("/").pop());

          const banner = await env.DB.prepare(
            "SELECT * FROM store_banners WHERE id=?"
          ).bind(id).first();

          if (!banner) {
            return json({ error: "الإعلان غير موجود" }, 404);
          }

          if (env.IMAGES && banner.image_key) {
            await env.IMAGES.delete(banner.image_key);
          }

          await env.DB.prepare(
            "DELETE FROM store_banners WHERE id=?"
          ).bind(id).run();

          await logAdmin(
            env.DB,
            "حذف إعلان",
            `الإعلان رقم ${id}`
          );

          return json({
            ok: true,
            message: "تم حذف الإعلان والصورة"
          });
        }

        /* عرض إعدادات واجهة المتجر */
        if (
          path === "/api/admin/settings/storefront" &&
          request.method === "GET"
        ) {
          const s = await getSettings(env.DB);

          return json({
            store_name: s.store_name || env.STORE_NAME || "العاصمة ماركت - ليبيا",
            store_logo: s.store_logo || "",
            store_cover: s.store_cover || "",
            welcome_message: s.welcome_message || "",
            announcement_text: s.announcement_text || "",
            announcement_enabled: s.announcement_enabled === "true"
          });
        }

        /* حفظ إعدادات واجهة المتجر */
        if (
          path === "/api/admin/settings/storefront" &&
          request.method === "PUT"
        ) {
          const d = await body(request);

          const storeName = String(
            d.store_name ?? d.storeName ?? ""
          ).trim();

          const storeLogo = String(
            d.store_logo ?? d.storeLogo ?? ""
          ).trim();

          const storeCover = String(
            d.store_cover ?? d.storeCover ?? ""
          ).trim();

          const welcomeMessage = String(
            d.welcome_message ?? d.welcomeMessage ?? ""
          ).trim();

          const announcementText = String(
            d.announcement_text ?? d.announcementText ?? ""
          ).trim();

          const announcementValue =
            d.announcement_enabled ??
            d.announcementEnabled ??
            false;

          const announcementEnabled =
            announcementValue === true ||
            announcementValue === 1 ||
            announcementValue === "1" ||
            announcementValue === "true";

          if (!storeName) {
            return json({ error: "اسم المتجر مطلوب" }, 400);
          }

          if (
            storeName.length > 100 ||
            storeLogo.length > 2000 ||
            storeCover.length > 2000 ||
            welcomeMessage.length > 1000 ||
            announcementText.length > 1000
          ) {
            return json({
              error: "تجاوز أحد الحقول الحد المسموح به من الأحرف"
            }, 400);
          }

          await setSetting(env.DB, "store_name", storeName);
          await setSetting(env.DB, "store_logo", storeLogo);
          await setSetting(env.DB, "store_cover", storeCover);
          await setSetting(env.DB, "welcome_message", welcomeMessage);
          await setSetting(env.DB, "announcement_text", announcementText);
          await setSetting(
            env.DB,
            "announcement_enabled",
            announcementEnabled ? "true" : "false"
          );

          await logAdmin(
            env.DB,
            "تعديل واجهة المتجر",
            `الاسم: ${storeName}، الإعلان: ${announcementEnabled ? "مفعل" : "متوقف"}`
          );

          return json({
            ok: true,
            message: "تم حفظ إعدادات واجهة المتجر بنجاح"
          });
        }

        /* عرض الطلبات العادية أو المحذوفة */
        if (path === "/api/admin/orders" && request.method === "GET") {
          const deleted = url.searchParams.get("deleted") === "1";
          const where = deleted ? "deleted_at IS NOT NULL" : "deleted_at IS NULL";

          const { results } = await env.DB.prepare(`
            SELECT * FROM orders
            WHERE ${where}
            ORDER BY id DESC LIMIT 500
          `).all();

          return json((results || []).map(o => {
            let items = [];
            try { items = JSON.parse(o.items_json || "[]"); } catch {}

            return {
              ...o,
              items,
              payment_method_label: o.payment_method === "services" ? "خدمات" : "كاش"
            };
          }));
        }

        /* حذف الطلب حذفاً ناعماً */
        if (
          /^\/api\/admin\/orders\/\d+$/.test(path) &&
          request.method === "DELETE"
        ) {
          const id = Number(path.split("/").pop());

          const result = await env.DB.prepare(`
            UPDATE orders
            SET deleted_at=CURRENT_TIMESTAMP
            WHERE id=? AND deleted_at IS NULL
          `).bind(id).run();

          if (!result.meta || result.meta.changes === 0) {
            return json({ error: "الطلب غير موجود أو محذوف مسبقاً" }, 404);
          }

          await logAdmin(env.DB, "حذف طلب", `رقم الطلب ${id}`);

          return json({
            ok: true,
            message: "تم نقل الطلب إلى المحذوفات"
          });
        }

        /* استرجاع الطلب */
        if (
          /^\/api\/admin\/orders\/\d+\/restore$/.test(path) &&
          request.method === "POST"
        ) {
          const id = Number(path.split("/")[4]);

          const result = await env.DB.prepare(
            "UPDATE orders SET deleted_at=NULL WHERE id=? AND deleted_at IS NOT NULL"
          ).bind(id).run();

          if (!result.meta || result.meta.changes === 0) {
            return json({ error: "الطلب غير موجود أو مسترجع مسبقاً" }, 404);
          }

          await logAdmin(env.DB, "استرجاع طلب", `رقم الطلب ${id}`);

          return json({ ok: true, message: "تم استرجاع الطلب" });
        }

        /* تحديث حالة الطلب */
        if (
          /^\/api\/admin\/orders\/\d+$/.test(path) &&
          request.method === "PUT"
        ) {
          const id = Number(path.split("/").pop());
          const d = await body(request);

          const allowed = ["جديد", "قيد التجهيز", "في الطريق", "مكتمل", "ملغي"];

          if (!allowed.includes(d.status)) {
            return json({ error: "حالة الطلب غير صحيحة" }, 400);
          }

          const order = await env.DB.prepare(
            "SELECT * FROM orders WHERE id=?"
          ).bind(id).first();

          if (!order) return json({ error: "الطلب غير موجود" }, 404);

          if (order.deleted_at) {
            return json({
              error: "لا يمكن تغيير حالة طلب موجود في المحذوفات"
            }, 400);
          }

          if (order.status === "ملغي" && d.status === "مكتمل") {
            return json({
              error: "لا يمكن تحويل طلب ملغي إلى مكتمل مباشرة"
            }, 400);
          }

          if (d.status === "مكتمل" && order.status !== "مكتمل") {
            const reversed = await env.DB.prepare(`
              SELECT id FROM point_transactions
              WHERE order_id=? AND description='عكس نقاط الطلب'
            `).bind(id).first();

            if (reversed) {
              return json({
                error: "هذا الطلب سبق إلغاؤه وعكس نقاطه، لا يمكن إكماله مرة أخرى"
              }, 400);
            }
          }

          await env.DB.prepare(
            "UPDATE orders SET status=? WHERE id=?"
          ).bind(d.status, id).run();

          let earnedPoints = 0;

          if (d.status === "ملغي" && order.status !== "ملغي") {
            await reverseOrderPoints(env.DB, order);
          }

          if (d.status === "مكتمل" && order.status !== "مكتمل") {
            earnedPoints = await awardOrderPoints(env.DB, order);

            if (earnedPoints > 0) {
              await env.DB.prepare(`
                UPDATE order_extras
                SET earned_points=?
                WHERE order_id=?
              `).bind(earnedPoints, id).run();
            }
          }

          await logAdmin(
            env.DB,
            "تغيير حالة طلب",
            `الطلب ${id} إلى ${d.status}`
          );

          return json({ ok: true, earnedPoints });
        }
                /* إنشاء جدول الإعلانات */
        await env.DB.prepare(`
          CREATE TABLE IF NOT EXISTS store_banners (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            image_url TEXT NOT NULL,
            image_key TEXT NOT NULL,
            active INTEGER NOT NULL DEFAULT 1,
            sort_order INTEGER NOT NULL DEFAULT 0,
            created_at TEXT DEFAULT CURRENT_TIMESTAMP
          )
        `).run();

        /* عرض جميع الإعلانات */
        if (path === "/api/admin/banners" && request.method === "GET") {
          const { results } = await env.DB.prepare(`
            SELECT * FROM store_banners
            ORDER BY sort_order ASC,id DESC
          `).all();

          return json(results || []);
        }

        /* رفع إعلان جديد */
        if (path === "/api/admin/banners" && request.method === "POST") {
          if (!env.IMAGES) {
            return json({ error: "تخزين الصور R2 غير مربوط" }, 500);
          }

          const form = await request.formData();
          const file = form.get("image") || form.get("file");

          if (!file || typeof file.arrayBuffer !== "function") {
            return json({ error: "اختر صورة للإعلان" }, 400);
          }

          if (file.size > 5 * 1024 * 1024) {
            return json({ error: "حجم الصورة يجب ألا يتجاوز 5 ميجابايت" }, 400);
          }

          const allowed = {
            "image/jpeg": "jpg",
            "image/png": "png",
            "image/webp": "webp",
            "image/gif": "gif"
          };

          const ext = allowed[file.type];

          if (!ext) {
            return json({
              error: "الصيغ المسموحة: JPG و PNG و WEBP و GIF"
            }, 400);
          }

          const key = `banner-${crypto.randomUUID()}.${ext}`;

          await env.IMAGES.put(key, await file.arrayBuffer(), {
            httpMetadata: { contentType: file.type }
          });

          try {
            const sortOrder = Number(form.get("sort_order") || 0);

            const result = await env.DB.prepare(`
              INSERT INTO store_banners
                (image_url,image_key,active,sort_order)
              VALUES(?,?,1,?)
            `).bind(
              `/images/${key}`,
              key,
              Number.isFinite(sortOrder) ? sortOrder : 0
            ).run();

            await logAdmin(
              env.DB,
              "إضافة إعلان",
              `الإعلان رقم ${result.meta.last_row_id}`
            );

            return json({
              ok: true,
              id: result.meta.last_row_id,
              image_url: `/images/${key}`,
              message: "تم رفع الإعلان بنجاح"
            }, 201);

          } catch (e) {
            await env.IMAGES.delete(key);
            throw e;
          }
        }

        /* تعديل حالة الإعلان وترتيبه */
        if (/^\/api\/admin\/banners\/\d+$/.test(path) && request.method === "PUT") {
          const id = Number(path.split("/").pop());
          const d = await body(request);

          const current = await env.DB.prepare(
            "SELECT * FROM store_banners WHERE id=?"
          ).bind(id).first();

          if (!current) {
            return json({ error: "الإعلان غير موجود" }, 404);
          }

          const active =
            d.active === false || d.active === 0 || d.active === "0"
              ? 0
              : 1;

          const sortOrder = Number(
            d.sort_order ?? d.sortOrder ?? current.sort_order
          );

          if (!Number.isFinite(sortOrder)) {
            return json({ error: "ترتيب الإعلان غير صحيح" }, 400);
          }

          await env.DB.prepare(`
            UPDATE store_banners
            SET active=?,sort_order=?
            WHERE id=?
          `).bind(active, sortOrder, id).run();

          await logAdmin(
            env.DB,
            "تعديل إعلان",
            `الإعلان ${id}، الحالة ${active}، الترتيب ${sortOrder}`
          );

          return json({
            ok: true,
            message: "تم تحديث الإعلان"
          });
        }

        /* حذف الإعلان وصورته */
        if (/^\/api\/admin\/banners\/\d+$/.test(path) && request.method === "DELETE") {
          const id = Number(path.split("/").pop());

          const banner = await env.DB.prepare(
            "SELECT * FROM store_banners WHERE id=?"
          ).bind(id).first();

          if (!banner) {
            return json({ error: "الإعلان غير موجود" }, 404);
          }

          if (env.IMAGES && banner.image_key) {
            await env.IMAGES.delete(banner.image_key);
          }

          await env.DB.prepare(
            "DELETE FROM store_banners WHERE id=?"
          ).bind(id).run();

          await logAdmin(
            env.DB,
            "حذف إعلان",
            `الإعلان رقم ${id}`
          );

          return json({
            ok: true,
            message: "تم حذف الإعلان والصورة"
          });
        }
        
