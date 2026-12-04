const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,PUT,PATCH,DELETE,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,Authorization",
  "Content-Type": "application/json; charset=utf-8",
  "Cache-Control": "no-store"
};

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), { status, headers: CORS });

const error = (message, status = 400) =>
  json({ success: false, message, error: message }, status);

const now = () => new Date().toISOString();
const text = (v, max = 500) => String(v ?? "").trim().slice(0, max);
const number = v => Number.isFinite(Number(v)) ? Number(v) : 0;
const money = v => Math.round(number(v) * 100) / 100;
const integer = v => Math.max(0, Math.floor(number(v)));

async function body(req) {
  try { return await req.json(); } catch { return {}; }
}

function b64(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)));
}

function unb64(value) {
  return Uint8Array.from(atob(value), c => c.charCodeAt(0));
}

async function createPassword(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt,
    iterations: 100000,
    hash: "SHA-256"
  }, key, 256);

  return { salt: b64(salt), hash: b64(bits) };
}

async function verifyPassword(password, saltText, hashText) {
  try {
    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(password),
      "PBKDF2",
      false,
      ["deriveBits"]
    );

    const bits = await crypto.subtle.deriveBits({
      name: "PBKDF2",
      salt: unb64(saltText),
      iterations: 100000,
      hash: "SHA-256"
    }, key, 256);

    const a = new Uint8Array(bits);
    const b = unb64(hashText);

    if (a.length !== b.length) return false;

    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];

    return diff === 0;
  } catch {
    return false;
  }
}

function encode(value) {
  return btoa(unescape(encodeURIComponent(JSON.stringify(value))))
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

function decode(value) {
  const raw = atob(
    value.replace(/-/g, "+").replace(/_/g, "/") +
    "=".repeat((4 - value.length % 4) % 4)
  );

  return JSON.parse(decodeURIComponent(escape(raw)));
}

function encodeBytes(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
}

async function makeToken(payload, secret) {
  const head = encode({ alg: "HS256", typ: "JWT" });
  const data = encode({
    ...payload,
    exp: Date.now() + 7 * 24 * 60 * 60 * 1000
  });

  const content = head + "." + data;

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC",
    key,
    new TextEncoder().encode(content)
  );

  return content + "." + encodeBytes(signature);
}

async function getUser(req, env) {
  try {
    const token = req.headers.get("Authorization")
      ?.replace(/^Bearer\s+/i, "");

    if (!token || !env.JWT_SECRET) return null;

    const parts = token.split(".");
    if (parts.length !== 3) return null;

    const key = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(env.JWT_SECRET),
      { name: "HMAC", hash: "SHA-256" },
      false,
      ["verify"]
    );

    const signature = unb64(
      parts[2].replace(/-/g, "+").replace(/_/g, "/") +
      "=".repeat((4 - parts[2].length % 4) % 4)
    );

    const valid = await crypto.subtle.verify(
      "HMAC",
      key,
      signature,
      new TextEncoder().encode(parts[0] + "." + parts[1])
    );

    if (!valid) return null;

    const payload = decode(parts[1]);
    if (!payload.exp || payload.exp < Date.now()) return null;

    return payload;
  } catch {
    return null;
  }
}

async function adminOnly(req, env) {
  const user = await getUser(req, env);
  return user?.role === "admin" ? user : null;
}

async function customerOnly(req, env) {
  const user = await getUser(req, env);
  return user?.role === "customer" ? user : null;
}

async function getSetting(db, key, fallback = "") {
  const row = await db.prepare(
    "SELECT value FROM settings WHERE key=?"
  ).bind(key).first();

  return row ? row.value : fallback;
}

async function setSetting(db, key, value) {
  return db.prepare(`
    INSERT INTO settings(key,value) VALUES(?,?)
    ON CONFLICT(key) DO UPDATE SET value=excluded.value
  `).bind(key, String(value)).run();
}

async function getSettings(db) {
  const rows = await db.prepare(
    "SELECT key,value FROM settings"
  ).all();

  const result = {};
  for (const row of rows.results || []) {
    result[row.key] = row.value;
  }

  return result;
}

async function getTier(db, spent) {
  const bronze = number(await getSetting(db, "tier_bronze", "500"));
  const silver = number(await getSetting(db, "tier_silver", "1500"));
  const gold = number(await getSetting(db, "tier_gold", "3000"));

  if (spent >= gold) return "ذهبي";
  if (spent >= silver) return "فضي";
  if (spent >= bronze) return "برونزي";
  return "عادي";
}

function parseItems(value) {
  try {
    const result = JSON.parse(value || "[]");
    return Array.isArray(result) ? result : [];
  } catch {
    return [];
  }
}

function orderStatus(value) {
  const map = {
    "جديد": "pending",
    "قيد الانتظار": "pending",
    "قيد التجهيز": "processing",
    "قيد التوصيل": "delivery",
    "مكتمل": "completed",
    "ملغي": "cancelled",
    pending: "pending",
    processing: "processing",
    delivery: "delivery",
    completed: "completed",
    cancelled: "cancelled"
  };

  return map[value] || "pending";
}

function arabicStatus(value) {
  const map = {
    pending: "جديد",
    processing: "قيد التجهيز",
    delivery: "قيد التوصيل",
    completed: "مكتمل",
    cancelled: "ملغي"
  };

  return map[value] || value;
}

async function getFreeDelivery(db, subtotal) {
  const enabled = await getSetting(
    db,
    "free_delivery_enabled",
    "false"
  );

  const until = await getSetting(
    db,
    "free_delivery_until",
    ""
  );

  const minimum = number(await getSetting(
    db,
    "free_delivery_minimum",
    "50"
  ));

  const active = enabled === "true" || enabled === "1";
  const untilTime = until ? new Date(until).getTime() : 0;
  const notExpired =
    !until ||
    (Number.isFinite(untilTime) && untilTime > Date.now());

  return active && notExpired && subtotal > minimum;
}

async function findCustomer(db, phone) {
  return db.prepare(
    "SELECT * FROM customers WHERE phone=?"
  ).bind(phone).first();
}

async function getCustomerPoints(db, phone, fallback = 0) {
  const row = await db.prepare(`
    SELECT points FROM loyalty_points WHERE phone=?
  `).bind(phone).first();

  return Math.max(0, number(row?.points ?? fallback));
}

async function addPoints(db, phone, points, description, orderId = null) {
  points = Math.trunc(number(points));
  if (!phone || !points) return;

  await db.batch([
    db.prepare(`
      UPDATE customers
      SET points=MAX(0,COALESCE(points,0)+?)
      WHERE phone=?
    `).bind(points, phone),

    db.prepare(`
      INSERT INTO loyalty_points(phone,points)
      VALUES(?,MAX(0,?))
      ON CONFLICT(phone) DO UPDATE SET
        points=MAX(0,COALESCE(loyalty_points.points,0)+?)
    `).bind(phone, points, points),

    db.prepare(`
      UPDATE customer_accounts
      SET points=MAX(0,COALESCE(points,0)+?)
      WHERE phone=?
    `).bind(points, phone),

    db.prepare(`
      INSERT INTO point_transactions
      (phone,order_id,points,description)
      VALUES(?,?,?,?)
    `).bind(phone, orderId, points, description)
  ]);
}

async function getCoupon(db, code) {
  return db.prepare(
    "SELECT * FROM coupons WHERE code=? AND active=1"
  ).bind(code).first();
}

function couponDiscount(coupon, subtotal) {
  if (coupon.discount_type === "percent") {
    let discount =
      subtotal * number(coupon.discount_value) / 100;

    if (number(coupon.max_discount) > 0) {
      discount = Math.min(discount, number(coupon.max_discount));
    }

    return money(Math.min(subtotal, discount));
  }

  return money(Math.min(
    subtotal,
    number(coupon.discount_value)
  ));
}

async function getPointsRate(db) {
  return Math.max(
    0,
    number(await getSetting(db, "points_redeem_rate", "5"))
  );
}

async function getCustomerSummary(db, phone) {
  const customer = await findCustomer(db, phone);
  if (!customer) return null;

  const points = await getCustomerPoints(
    db,
    phone,
    customer.points
  );

  const spent = await db.prepare(`
    SELECT COALESCE(SUM(total),0) AS total
    FROM orders
    WHERE phone=?
      AND status='مكتمل'
      AND (deleted_at IS NULL OR deleted_at='')
  `).bind(phone).first();

  const totalSpent = money(spent?.total || 0);

  return {
    ...customer,
    points,
    total_spent: totalSpent,
    tier: await getTier(db, totalSpent)
  };
}

/* بيانات الواجهة العامة */
async function publicConfig(db, env) {
  const settings = await getSettings(db);

  const bannersResult = await db.prepare(`
    SELECT id,image_url,active,sort_order
    FROM store_banners
    WHERE active=1
    ORDER BY sort_order,id DESC
  `).all();

  const banners = bannersResult.results || [];

  return {
    success: true,
    config: {
      storeName: settings.store_name || env.STORE_NAME || "العاصمة ماركت",
      welcomeMessage: settings.welcome_message || "",
      announcementText: settings.announcement_text || "",
      announcementImage: settings.announcement_image || "",
      announcementEnabled:
        settings.announcement_enabled === "true" ||
        settings.announcement_enabled === "1",
      deliveryFee: number(settings.delivery_fee ?? env.DELIVERY_FEE ?? 15),
      freeDeliveryEnabled:
        settings.free_delivery_enabled === "true" ||
        settings.free_delivery_enabled === "1",
      freeDeliveryUntil: settings.free_delivery_until || "",
      freeDeliveryMinimum: number(
        settings.free_delivery_minimum ?? env.FREE_DELIVERY_MINIMUM ?? 50
      ),
      ordersPaused:
        settings.orders_paused === "true" ||
        settings.orders_paused === "1",
      storeLogo: settings.store_logo || "",
      storeCover: settings.store_cover || "",
      whatsappNumber: env.WHATSAPP_NUMBER || "",
      currency: env.CURRENCY || "د.ل",
      banners
    }
  };
}

async function api(req, env, url) {
  const db = env.DB;
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = req.method;

  if (path === "/api/health" && method === "GET") {
    return json({
      success: true,
      service: "العاصمة ماركت",
      database: "connected"
    });
  }

  /* عرض الصور المخزنة في D1 */
  const publicImageMatch = path.match(/^\/api\/images\/(\d+)$/);

  if (publicImageMatch && method === "GET") {
    const imageId = Number(publicImageMatch[1]);

    try {
      await db.prepare(`
        CREATE TABLE IF NOT EXISTS product_images (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          mime_type TEXT NOT NULL,
          image_data BLOB NOT NULL,
          created_at TEXT NOT NULL
        )
      `).run();

      const image = await db.prepare(`
        SELECT mime_type, image_data
        FROM product_images
        WHERE id=?
      `).bind(imageId).first();

      if (!image) return error("الصورة غير موجودة", 404);

      return new Response(image.image_data, {
        status: 200,
        headers: {
          "Content-Type": image.mime_type,
          "Cache-Control": "public, max-age=31536000, immutable",
          "Access-Control-Allow-Origin": "*",
          "X-Content-Type-Options": "nosniff"
        }
      });
    } catch (e) {
      return error("تعذر تحميل الصورة", 500);
    }
  }

  /* تسجيل دخول الإدارة */
  if (path === "/api/admin/login" && method === "POST") {
    const d = await body(req);

    if (!env.ADMIN_PASSWORD || !env.JWT_SECRET) {
      return error("إعدادات الإدارة غير مكتملة", 500);
    }

    if (String(d.password || "") !== env.ADMIN_PASSWORD) {
      return error("كلمة المرور غير صحيحة", 401);
    }

    const token = await makeToken(
      { role: "admin" },
      env.JWT_SECRET
    );

    return json({ success: true, token });
  }

  /* تسجيل حساب زبون */
  if (
    ["/api/customer/register", "/api/auth/register"].includes(path) &&
    method === "POST"
  ) {
    const d = await body(req);
    const name = text(d.name, 100);
    const phone = text(d.phone, 30);
    const password = String(d.password || "");

    if (!name || !phone || password.length < 6) {
      return error("أدخل الاسم ورقم الهاتف وكلمة مرور من 6 أحرف على الأقل");
    }

    if (!env.JWT_SECRET) {
      return error("إعدادات تسجيل الدخول غير مكتملة", 500);
    }

    const existingAccount = await db.prepare(
      "SELECT phone FROM customer_accounts WHERE phone=?"
    ).bind(phone).first();
        if (existingAccount) {
      return error("رقم الهاتف لديه حساب بالفعل");
    }

    const existingCustomer = await findCustomer(db, phone);
    const credentials = await createPassword(password);

    const oldPoints = await getCustomerPoints(
      db,
      phone,
      existingCustomer?.points || 0
    );

    if (existingCustomer) {
      await db.batch([
        db.prepare(`
          UPDATE customers
          SET name=?,address=?,area=?,landmark=?,password_hash=?
          WHERE phone=?
        `).bind(
          name,
          text(d.address, 300),
          text(d.area, 100),
          text(d.landmark, 200),
          "p2:" + credentials.salt + ":" + credentials.hash,
          phone
        ),

        db.prepare(`
          INSERT INTO customer_accounts
          (phone,password_hash,password_salt,name,area,address,landmark,points)
          VALUES(?,?,?,?,?,?,?,?)
        `).bind(
          phone,
          credentials.hash,
          credentials.salt,
          name,
          text(d.area, 100),
          text(d.address, 300),
          text(d.landmark, 200),
          oldPoints
        ),

        db.prepare(`
          INSERT OR IGNORE INTO loyalty_points(phone,points)
          VALUES(?,?)
        `).bind(phone, oldPoints)
      ]);
    } else {
      await db.batch([
        db.prepare(`
          INSERT INTO customers
          (name,phone,address,area,landmark,points,password_hash)
          VALUES(?,?,?,?,?,0,?)
        `).bind(
          name,
          phone,
          text(d.address, 300),
          text(d.area, 100),
          text(d.landmark, 200),
          "p2:" + credentials.salt + ":" + credentials.hash
        ),

        db.prepare(`
          INSERT INTO customer_accounts
          (phone,password_hash,password_salt,name,area,address,landmark,points)
          VALUES(?,?,?,?,?,?,?,0)
        `).bind(
          phone,
          credentials.hash,
          credentials.salt,
          name,
          text(d.area, 100),
          text(d.address, 300),
          text(d.landmark, 200)
        ),

        db.prepare(`
          INSERT OR IGNORE INTO loyalty_points(phone,points)
          VALUES(?,0)
        `).bind(phone)
      ]);
    }

    const token = await makeToken(
      { role: "customer", phone },
      env.JWT_SECRET
    );

    return json({ success: true, token }, 201);
  }

  /* دخول الزبون */
  if (
    ["/api/customer/login", "/api/auth/login"].includes(path) &&
    method === "POST"
  ) {
    const d = await body(req);
    const phone = text(d.phone, 30);
    const password = String(d.password || "");

    const account = await db.prepare(
      "SELECT * FROM customer_accounts WHERE phone=?"
    ).bind(phone).first();

    if (!account || !(await verifyPassword(
      password,
      account.password_salt,
      account.password_hash
    ))) {
      return error("رقم الهاتف أو كلمة المرور غير صحيحة", 401);
    }

    const token = await makeToken(
      { role: "customer", phone },
      env.JWT_SECRET
    );

    const customer = await getCustomerSummary(db, phone);

    if (!customer) {
      return error("تعذر تحميل بيانات الحساب", 404);
    }

    // منع إرسال أي بيانات خاصة بكلمة المرور للمتصفح
    delete customer.password_hash;
    delete customer.password_salt;

    return json({
      success: true,
      token,
      customer
    });
  }


  /* المنتجات العامة */
  if (path === "/api/products" && method === "GET") {
    const rows = await db.prepare(`
      SELECT id,name,description,category,
        category AS category_id,
        price,old_price,image_url,stock,
        is_offer,is_best_seller,
        is_best_seller AS featured,
        active,created_at
      FROM products
      WHERE active=1
        AND (deleted_at IS NULL OR deleted_at='')
      ORDER BY is_best_seller DESC,is_offer DESC,created_at DESC
    `).all();

    return json({
      success: true,
      products: rows.results || []
    });
  }

  /* الأقسام العامة */
  if (path === "/api/categories" && method === "GET") {
    const rows = await db.prepare(`
      SELECT id,name,sort_order,active
      FROM categories
      WHERE active=1
      ORDER BY sort_order,name
    `).all();

    return json({
      success: true,
      categories: rows.results || []
    });
  }

  /* إعلانات المتجر */
  if (path === "/api/banners" && method === "GET") {
    const rows = await db.prepare(`
      SELECT id,image_url,image_key,active,sort_order,created_at
      FROM store_banners
      WHERE active=1
      ORDER BY sort_order,id DESC
    `).all();

    return json({
      success: true,
      banners: rows.results || []
            });
  }

  /* إعدادات المتجر العامة */
  if (
    ["/api/config", "/api/settings/public"].includes(path) &&
    method === "GET"
  ) {
    const result = await publicConfig(db, env);
    const settings = await getSettings(db);

    result.settings = {
      ...settings,
      whatsapp_number: env.WHATSAPP_NUMBER || "",
      currency: env.CURRENCY || "د.ل"
    };

    return json(result);
  }

  /* بيانات حساب الزبون */
  if (
    ["/api/customer/me", "/api/auth/me"].includes(path) &&
    method === "GET"
  ) {
    const user = await customerOnly(req, env);
    if (!user) return error("سجل دخولك أولاً", 401);

    const customer = await getCustomerSummary(db, user.phone);
    if (!customer) return error("الحساب غير موجود", 404);

    delete customer.password_hash;

    return json({ success: true, customer, user: customer });
  }

  /* نقاط الزبون */
  if (path === "/api/account/points" && method === "GET") {
    const user = await customerOnly(req, env);
    if (!user) return error("سجل دخولك أولاً", 401);

    const customer = await getCustomerSummary(db, user.phone);
    if (!customer) return error("الحساب غير موجود", 404);

    const rows = await db.prepare(`
      SELECT id,order_id,points,description,created_at
      FROM point_transactions
      WHERE phone=?
      ORDER BY created_at DESC,id DESC
      LIMIT 50
    `).bind(user.phone).all();

    return json({
      success: true,
      points: number(customer.points),
      tier: customer.tier,
      total_spent: customer.total_spent,
      transactions: rows.results || [],
      logs: rows.results || []
    });
  }

  /* طلبات الزبون */
  if (path === "/api/customer/orders" && method === "GET") {
    const user = await customerOnly(req, env);
    if (!user) return error("سجل دخولك أولاً", 401);

    const rows = await db.prepare(`
      SELECT * FROM orders
      WHERE phone=?
        AND (deleted_at IS NULL OR deleted_at='')
      ORDER BY created_at DESC
      LIMIT 100
    `).bind(user.phone).all();

    const orders = (rows.results || []).map(order => ({
      ...order,
      order_number: order.id,
      items: parseItems(order.items_json)
    }));

    return json({ success: true, orders });
  }

  /* تعديل الملف الشخصي */
  if (path === "/api/customer/profile" && method === "PATCH") {
    const user = await customerOnly(req, env);
    if (!user) return error("سجل دخولك أولاً", 401);

    const d = await body(req);
    const customer = await findCustomer(db, user.phone);

    if (!customer) return error("الحساب غير موجود", 404);

    const name = text(d.name || customer.name, 100);
    const address = text(d.address ?? customer.address, 300);
    const area = text(d.area ?? customer.area, 100);
    const landmark = text(d.landmark ?? customer.landmark, 200);

    await db.batch([
      db.prepare(`
        UPDATE customers
        SET name=?,address=?,area=?,landmark=?
        WHERE phone=?
      `).bind(name, address, area, landmark, user.phone),

      db.prepare(`
        UPDATE customer_accounts
        SET name=?,address=?,area=?,landmark=?
        WHERE phone=?
      `).bind(name, address, area, landmark, user.phone)
    ]);

    return json({ success: true });
  }

  /* فحص الكوبون */
  if (path === "/api/coupons/check" && method === "POST") {
    const d = await body(req);
    const code = text(d.code, 50).toUpperCase();
    const coupon = await getCoupon(db, code);

    if (!coupon) return error("الكوبون غير صالح");

    if (coupon.expires_at && coupon.expires_at < now()) {
      return error("انتهت صلاحية الكوبون");
    }

    if (
      number(coupon.usage_limit) > 0 &&
      number(coupon.used_count) >= number(coupon.usage_limit)
    ) {
      return error("وصل الكوبون للحد الأقصى من الاستخدام");
    }

    const subtotal = money(d.subtotal);

    if (subtotal < number(coupon.min_subtotal)) {
      return error("قيمة الطلب أقل من الحد الأدنى للكوبون");
    }

    return json({
      success: true,
      code,
      discount: couponDiscount(coupon, subtotal),
      message: "الكوبون صالح"
    });
  }
    /* إنشاء الطلبات */
  /* إنشاء الطلبات */
  if (path === "/api/orders" && method === "POST") {
    const paused = await getSetting(db, "orders_paused", "false");

    if (paused === "true" || paused === "1") {
      return error("استقبال الطلبات متوقف مؤقتاً", 403);
    }

    const d = await body(req);
    const inputItems = Array.isArray(d.items) ? d.items : [];

    if (!inputItems.length) return error("السلة فارغة");

    const authorization = req.headers.get("Authorization");
    const user = await customerOnly(req, env);

    if (authorization && !user) {
      return error("انتهت جلسة الدخول. سجل دخولك من جديد", 401);
    }

    const phone = text(
      user?.phone || d.customer_phone || d.phone,
      30
    );

    const customerName = text(
      d.customer_name || d.name,
      100
    );

    const fulfillment =
      text(d.fulfillment || "delivery", 30) === "pickup"
        ? "pickup"
        : "delivery";

    const address = text(
      d.address || (fulfillment === "pickup" ? "استلام من المتجر" : ""),
      300
    );

    if (!phone || !customerName || !address) {
      return error("أدخل الاسم ورقم الهاتف والعنوان");
    }

    const customer = user ? await findCustomer(db, user.phone) : null;

    if (user && (!customer || user.phone !== phone)) {
      return error("رقم الهاتف لا يطابق الحساب المسجل", 403);
    }

    const quantities = new Map();

    for (const item of inputItems) {
      const productId = integer(item.id ?? item.product_id);
      const quantity = integer(item.quantity);

      if (!productId || quantity < 1 || quantity > 100) {
        return error("بيانات أحد المنتجات غير صحيحة");
      }

      quantities.set(
        productId,
        (quantities.get(productId) || 0) + quantity
      );

      if (quantities.get(productId) > 100) {
        return error("الكمية المطلوبة كبيرة جداً");
      }
    }

    const normalized = [];
    let subtotal = 0;

    for (const [productId, quantity] of quantities.entries()) {
      const product = await db.prepare(`
        SELECT * FROM products
        WHERE id=?
          AND active=1
          AND (deleted_at IS NULL OR deleted_at='')
      `).bind(productId).first();

      if (!product) {
        return error("أحد المنتجات غير متوفر");
      }

      if (quantity > number(product.stock)) {
        return error("الكمية غير متوفرة للمنتج: " + product.name);
      }

      const line = money(number(product.price) * quantity);
      subtotal += line;

      normalized.push({
        product_id: product.id,
        name: product.name,
        price: money(product.price),
        purchase_price: money(product.purchase_price),
        quantity,
        line_total: line
      });
    }

    subtotal = money(subtotal);

    let couponCode = "";
    let couponDiscountValue = 0;

    const requestedCoupon = text(
      d.coupon_code || d.coupon,
      50
    ).toUpperCase();

    if (requestedCoupon) {
      const coupon = await getCoupon(db, requestedCoupon);

      if (
        !coupon ||
        (coupon.expires_at && coupon.expires_at < now()) ||
        (
          number(coupon.usage_limit) > 0 &&
          number(coupon.used_count) >= number(coupon.usage_limit)
        ) ||
        subtotal < number(coupon.min_subtotal)
      ) {
        return error("الكوبون غير صالح لهذا الطلب");
      }

      couponCode = requestedCoupon;
      couponDiscountValue = couponDiscount(coupon, subtotal);
    }

    let pointsUsed = 0;
    let pointsDiscount = 0;

    const wantsPoints =
      d.use_points === true ||
      d.redeem_points === true ||
      d.use_points === "true" ||
      d.redeem_points === "true" ||
      d.use_points === 1 ||
      d.redeem_points === 1;

    if (customer && wantsPoints) {
      const available = await getCustomerPoints(
        db,
        phone,
        customer.points
      );

      const requested = Math.min(
        available,
        integer(d.points_to_use || available)
      );

      pointsUsed = Math.floor(requested / 100) * 100;

      const redeemRate = await getPointsRate(db);
      pointsDiscount = money((pointsUsed / 100) * redeemRate);
    }

    if (couponDiscountValue + pointsDiscount > subtotal) {
      const remaining = Math.max(0, subtotal - couponDiscountValue);
      const redeemRate = await getPointsRate(db);

      pointsUsed = redeemRate > 0
        ? Math.min(
            pointsUsed,
            Math.floor((remaining / redeemRate) * 100 / 100) * 100
          )
        : 0;

      pointsDiscount = money((pointsUsed / 100) * redeemRate);
    }

    const finalDiscount = Math.min(
      subtotal,
      money(couponDiscountValue + pointsDiscount)
    );

    const normalDelivery = money(
      await getSetting(
        db,
        "delivery_fee",
        env.DELIVERY_FEE || "15"
      )
    );

    const free = fulfillment === "delivery"
      ? await getFreeDelivery(db, subtotal)
      : false;

    const delivery = fulfillment === "pickup"
      ? 0
      : free ? 0 : normalDelivery;

    const total = Math.max(
      0,
      money(subtotal - finalDiscount + delivery)
    );

    const created = now();

    const productCost = money(normalized.reduce(
      (sum, item) =>
        sum + item.purchase_price * item.quantity,
      0
    ));

    const itemsJson = JSON.stringify(normalized);
    const payment = text(d.payment_method || "cash", 30);

    const actualDeliveryCost = fulfillment === "pickup"
      ? 0
      : money(await getSetting(db, "actual_delivery_cost", "0"));

    const profit = money(
      total - productCost - actualDeliveryCost
    );

    const guards = [];
    const guardValues = [];

    for (const item of normalized) {
      guards.push(`
        EXISTS(
          SELECT 1 FROM products
          WHERE id=?
            AND active=1
            AND stock>=?
            AND (deleted_at IS NULL OR deleted_at='')
        )
      `);
      guardValues.push(item.product_id, item.quantity);
    }

    if (couponCode) {
      guards.push(`
        EXISTS(
          SELECT 1 FROM coupons
          WHERE code=?
            AND active=1
            AND (usage_limit=0 OR used_count<usage_limit)
            AND (expires_at IS NULL OR expires_at='' OR expires_at>=?)
            AND min_subtotal<=?
        )
      `);
      guardValues.push(couponCode, created, subtotal);
    }

    if (customer && pointsUsed > 0) {
      guards.push(`
        COALESCE(
          (SELECT points FROM loyalty_points WHERE phone=?),
          (SELECT points FROM customers WHERE phone=?),
          0
        )>=?
      `);
      guardValues.push(phone, phone, pointsUsed);
    }
        const guardSQL = guards.length ? guards.join(" AND ") : "1=1";

    const statements = [];

    statements.push(
      db.prepare(`
        INSERT INTO orders
        (
          customer_name,phone,area,address,landmark,
          fulfillment,notes,subtotal,delivery_fee,total,
          status,items_json,created_at,payment_method,
          profit,product_cost,actual_delivery_cost,
          coupon_discount,points_discount,points_redeemed
        )
        SELECT
          CASE WHEN (${guardSQL}) THEN ? ELSE NULL END,
          ?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?
      `).bind(
        ...guardValues,
        customerName,
        phone,
        text(d.area, 100),
        address,
        text(d.landmark, 200),
        fulfillment,
        text(d.notes, 1000),
        subtotal,
        delivery,
        total,
        "جديد",
        itemsJson,
        created,
        payment,
        profit,
        productCost,
        actualDeliveryCost,
        couponDiscountValue,
        pointsDiscount,
        pointsUsed
      )
    );

    for (const item of normalized) {
      statements.push(
        db.prepare(`
          UPDATE products
          SET stock=stock-?
          WHERE id=?
            AND active=1
            AND stock>=?
            AND (deleted_at IS NULL OR deleted_at='')
        `).bind(
          item.quantity,
          item.product_id,
          item.quantity
        )
      );
    }

    if (couponCode) {
      statements.push(
        db.prepare(`
          UPDATE coupons
          SET used_count=used_count+1
          WHERE code=?
            AND active=1
            AND (usage_limit=0 OR used_count<usage_limit)
            AND (expires_at IS NULL OR expires_at='' OR expires_at>=?)
            AND min_subtotal<=?
        `).bind(couponCode, created, subtotal)
      );
    }

    if (customer && pointsUsed > 0) {
      statements.push(
        db.prepare(`
          UPDATE customers
          SET points=MAX(0,COALESCE(points,0)-?)
          WHERE phone=?
            AND COALESCE(points,0)>=?
        `).bind(pointsUsed, phone, pointsUsed),

        db.prepare(`
          INSERT INTO loyalty_points(phone,points)
          VALUES(
            ?,
            MAX(
              0,
              COALESCE(
                (SELECT points FROM loyalty_points WHERE phone=?),
                (SELECT points FROM customers WHERE phone=?),
                0
              )-?
            )
          )
          ON CONFLICT(phone) DO UPDATE SET
            points=MAX(0,COALESCE(loyalty_points.points,0)-?)
        `).bind(
          phone,
          phone,
          phone,
          pointsUsed,
          pointsUsed
        ),

        db.prepare(`
          UPDATE customer_accounts
          SET points=MAX(0,COALESCE(points,0)-?)
          WHERE phone=?
        `).bind(pointsUsed, phone)
      );
    }

    statements.push(
      db.prepare(`
        INSERT INTO order_extras
        (order_id,coupon_code,discount,earned_points)
        VALUES((SELECT MAX(id) FROM orders),?,?,0)
      `).bind(couponCode, finalDiscount)
    );

    if (customer && pointsUsed > 0) {
      statements.push(
        db.prepare(`
          INSERT INTO point_transactions
          (phone,order_id,points,description)
          VALUES(
            ?,
            (SELECT MAX(id) FROM orders),
            ?,
            ?
          )
        `).bind(
          phone,
          -pointsUsed,
          "استبدال نقاط في الطلب"
        )
      );
    }

    try {
      const results = await db.batch(statements);
      const orderId = results?.[0]?.meta?.last_row_id;

      if (!orderId) {
        throw new Error("لم يتم استلام رقم الطلب من قاعدة البيانات");
      }

      return json({
        success: true,
        message: "تم استلام طلبك بنجاح",
        order: {
          id: orderId,
          order_number: orderId,
          subtotal,
          discount: finalDiscount,
          delivery_fee: delivery,
          total,
          status: "جديد"
        }
      }, 201);

    } catch (e) {
      const message = String(e?.message || "");

      if (
        message.includes("NOT NULL") ||
        message.includes("UNIQUE") ||
        message.includes("CHECK constraint")
      ) {
        return error(
          "تعذر تأكيد الطلب؛ ربما تغير المخزون أو الكوبون أو رصيد النقاط. حدّث الصفحة وحاول مرة أخرى."
        );
      }

      return error(
        "تعذر إنشاء الطلب: " + text(message, 250),
        400
      );
    }
  }

  /* من هنا بقية المسارات تتطلب دخول الإدارة */
  const admin = await adminOnly(req, env);

  if (!admin) {
    return error("غير مصرح لك بالدخول", 401);
  }

  /* رفع صور المنتجات إلى PixelVault مع الإبقاء على الصور القديمة في D1 */
  if (path === "/api/admin/images" && method === "POST") {
        
        
