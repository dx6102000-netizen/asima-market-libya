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
  const orderCount = await db.prepare("SELECT COUNT(*) n FROM orders WHERE phone=? AND (deleted_at IS NULL OR deleted_at='')").bind(phone).first();

  return {
    ...customer,
    points,
    orders_count: number(orderCount?.n),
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
  const areaFeesResult = await db.prepare("SELECT area,fee FROM area_delivery_fees WHERE active=1 ORDER BY area").all().catch(()=>({results:[]}));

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
      minimumOrder: number(settings.minimum_order ?? 0),
      areaDeliveryFees: areaFeesResult.results || [],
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


  /* المنتجات العامة مع البحث والتصنيف والعروض */
  if (path === "/api/products" && method === "GET") {
    const params = url.searchParams;
    const category = text(params.get("category") || "all", 100);
    // دعم أسماء بارامترات البحث الشائعة حتى تعمل الواجهة مهما كان الاسم المستخدم.
    const query = text(
      params.get("q") || params.get("search") || params.get("query") ||
      params.get("term") || params.get("keyword") || "",
      120
    );
    const searchWords = query.split(/\s+/).map(word => word.trim()).filter(Boolean);
    const offersOnly = ["1", "true", "yes"].includes(String(params.get("offers") || "").toLowerCase());
    const bestOnly = ["1", "true", "yes"].includes(String(params.get("featured") || "").toLowerCase());
    const newestOnly = ["1", "true", "yes"].includes(String(params.get("new") || "").toLowerCase());
    const where = ["active=1", "(deleted_at IS NULL OR deleted_at='')"];
    const values = [];

    if (category && category !== "all") {
      where.push("LOWER(category)=LOWER(?)");
      values.push(category);
    }

    // كل كلمة مطلوبة، ويمكن أن توجد في الاسم أو الوصف أو القسم.
    for (const word of searchWords) {
      where.push("(name LIKE ? OR description LIKE ? OR category LIKE ?)");
      const pattern = `%${word}%`;
      values.push(pattern, pattern, pattern);
    }

    if (offersOnly) where.push("(is_offer=1 OR (old_price IS NOT NULL AND old_price>price))");
    if (bestOnly) where.push("is_best_seller=1");

    const rows = await db.prepare(`
      SELECT id,name,description,category,category AS category_id,
        price,old_price,image_url,
        is_offer,is_best_seller,is_best_seller AS featured,active,created_at
      FROM products WHERE ${where.join(" AND ")}
      ORDER BY ${newestOnly ? "created_at DESC" : "is_best_seller DESC,is_offer DESC,created_at DESC"}
    `).bind(...values).all();

    const products = rows.results || [];
    return json({ success: true, products, total: products.length });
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

  /* عروض الكميات النشطة للمتجر */
  if (path === "/api/quantity-deals" && method === "GET") {
    const rows=await db.prepare("SELECT q.product_id,q.min_quantity,q.deal_price,p.name FROM quantity_deals q JOIN products p ON p.id=q.product_id WHERE q.active=1 AND p.active=1 ORDER BY q.id DESC").all();
    return json({success:true,deals:rows.results||[]});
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

  /* القسائم المخصصة لحساب الزبون */
  if (path === "/api/customer/coupons" && method === "GET") {
    const user = await customerOnly(req, env);
    if (!user) return error("سجل دخولك أولاً", 401);
    const rows = await db.prepare(`
      SELECT c.code,c.discount_type,c.discount_value,c.min_subtotal,c.expires_at,
        cc.assigned_at
      FROM customer_coupons cc
      JOIN coupons c ON c.id=cc.coupon_id
      WHERE cc.phone=? AND cc.used=0 AND c.active=1
        AND (c.expires_at IS NULL OR c.expires_at='' OR c.expires_at>=?)
      ORDER BY cc.assigned_at DESC
    `).bind(user.phone, now()).all();
    return json({ success: true, coupons: rows.results || [] });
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


      const deal = await db.prepare("SELECT min_quantity,deal_price FROM quantity_deals WHERE product_id=? AND active=1 AND min_quantity<=? ORDER BY (deal_price/min_quantity) ASC LIMIT 1").bind(productId, quantity).first();
      const dealLine = deal ? (Math.floor(quantity / number(deal.min_quantity)) * money(deal.deal_price) + (quantity % number(deal.min_quantity)) * money(product.price)) : money(number(product.price) * quantity);
      const line = money(dealLine);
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
    const minimumOrder = Math.max(0, number(await getSetting(db, "minimum_order", "0")));
    if (subtotal < minimumOrder) {
      return error("الحد الأدنى للطلب " + money(minimumOrder) + " د.ل، أضف " + money(minimumOrder - subtotal) + " د.ل لإكمال الطلب");
    }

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

    const baseDelivery = money(await getSetting(db, "delivery_fee", env.DELIVERY_FEE || "15"));
    const areaFee = fulfillment === "delivery" ? await db.prepare("SELECT fee FROM area_delivery_fees WHERE LOWER(area)=LOWER(?) AND active=1").bind(text(d.area,100)).first() : null;
    const normalDelivery = money(areaFee ? areaFee.fee : baseDelivery);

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
    const payment = text(d.payment_method || "cash", 30).toLowerCase();
    if (!["cash", "services"].includes(payment)) {
      return error("طريقة الدفع غير صحيحة. اختر كاش أو خدمات");
    }

    const actualDeliveryCost = fulfillment === "pickup"
      ? 0
      : money(await getSetting(db, "actual_delivery_cost", "0"));

    const profit = money(
      total - productCost - actualDeliveryCost
    );

    const guards = [];
    const guardValues = [];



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
      if (customer) {
        statements.push(
          db.prepare(`
            UPDATE customer_coupons
            SET used=1,used_at=?
            WHERE phone=? AND coupon_id=(SELECT id FROM coupons WHERE code=?)
              AND used=0
          `).bind(created, phone, couponCode)
        );
      }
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
        message: "تم تسجيل طلبك بنجاح، يرجى إكمال التأكيد عبر واتساب",
        order_id: orderId,
        order_number: orderId,
        whatsapp_number: env.WHATSAPP_NUMBER || "218945000537",
        customer: {
          name: customerName,
          phone,
          area: text(d.area, 100),
          address,
          landmark: text(d.landmark, 200),
          fulfillment
        },
        items: normalized.map(item => ({
          id: item.product_id,
          name: item.name,
          price: item.price,
          quantity: item.quantity,
          line_total: item.line_total
        })),
        subtotal,
        discount: finalDiscount,
        delivery_fee: delivery,
        total,
        status: "جديد",
        order: {
          id: orderId,
          order_number: orderId,
          subtotal,
          discount: finalDiscount,
          delivery_fee: delivery,
          total,
          payment_method: payment,
          status: "جديد"
        },
        items: normalized,
        whatsapp_number: env.WHATSAPP_NUMBER || ""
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

  /* متابعة طلب عامة: يلزم رقم الطلب ورقم الهاتف معاً */
  if (path === "/api/orders/track" && method === "POST") {
    const d = await body(req);
    const id = integer(d.order_id);
    const phone = text(d.phone, 30).replace(/[^0-9+]/g, "");
    if (!id || phone.length < 7) return error("أدخل رقم الطلب ورقم الهاتف");
    const order = await db.prepare(`SELECT id,customer_name,phone,status,created_at,total,updated_at
      FROM orders WHERE id=? AND REPLACE(REPLACE(phone,' ',''),'-','')=?
      AND (deleted_at IS NULL OR deleted_at='')`).bind(id, phone).first();
    if (!order) return error("لم نجد طلباً مطابقاً للبيانات", 404);
    return json({ success:true, order: { id:order.id, status:order.status, created_at:order.created_at, updated_at:order.updated_at || order.created_at, total:order.total } });
  }

  if (path === "/api/orders/review" && method === "POST") {
    const d = await body(req); const id = integer(d.order_id);
    const phone = text(d.phone,30).replace(/[^0-9+]/g, ""); const rating = integer(d.rating);
    if (!id || phone.length < 7 || rating < 1 || rating > 5) return error("بيانات التقييم غير مكتملة");
    const order = await db.prepare("SELECT id,status FROM orders WHERE id=? AND phone=? AND (deleted_at IS NULL OR deleted_at='')").bind(id,phone).first();
    if (!order) return error("الطلب غير موجود",404);
    if (!['completed','مكتمل'].includes(String(order.status))) return error("يمكن تقييم الطلب بعد اكتماله فقط");
    await db.prepare("INSERT INTO order_reviews(order_id,phone,rating,comment) VALUES(?,?,?,?) ON CONFLICT(order_id) DO UPDATE SET rating=excluded.rating,comment=excluded.comment,created_at=CURRENT_TIMESTAMP")
      .bind(id,phone,rating,text(d.comment,1000)).run();
    return json({success:true});
  }

  /* من هنا بقية المسارات تتطلب دخول الإدارة */
  const admin = await adminOnly(req, env);

  if (!admin) {
    return error("غير مصرح لك بالدخول", 401);
  }

  /* نسخة احتياطية JSON للبيانات الأساسية */
  if (path === "/api/admin/backup" && method === "GET") {
    const names=["products","categories","customers","customer_accounts","orders","order_extras","loyalty_points","point_transactions","coupons","customer_coupons","settings","store_banners","order_reviews","quantity_deals","area_delivery_fees","admin_logs"];
    const backup={created_at:now(),tables:{}};
    for(const name of names){const query=name==="customer_accounts" ? "SELECT phone,name,area,address,landmark,points,created_at FROM customer_accounts" : name==="customers" ? "SELECT id,name,phone,area,address,landmark,created_at,points FROM customers" : `SELECT * FROM ${name}`; const result=await db.prepare(query).all().catch(()=>({results:[]}));backup.tables[name]=result.results||[];}
    return json({success:true,backup});
  }
  if (path === "/api/admin/logs" && method === "GET") {
    const rows=await db.prepare("SELECT * FROM admin_logs ORDER BY id DESC LIMIT 200").all();
    return json({success:true,logs:rows.results||[]});
  }
  if (path === "/api/admin/reviews" && method === "GET") {
    const rows=await db.prepare("SELECT r.*,o.customer_name FROM order_reviews r LEFT JOIN orders o ON o.id=r.order_id ORDER BY r.created_at DESC LIMIT 200").all();
    return json({success:true,reviews:rows.results||[]});
  }
  if (path === "/api/admin/area-fees" && method === "GET") {
    const rows=await db.prepare("SELECT * FROM area_delivery_fees ORDER BY area").all(); return json({success:true,fees:rows.results||[]});
  }
  if (path === "/api/admin/area-fees" && method === "POST") {
    const d=await body(req), area=text(d.area,100), fee=money(d.fee); if(!area||fee<0)return error("أدخل المنطقة ورسوم التوصيل");
    await db.prepare("INSERT INTO area_delivery_fees(area,fee,active) VALUES(?,?,1) ON CONFLICT(area) DO UPDATE SET fee=excluded.fee,active=1").bind(area,fee).run(); return json({success:true});
  }
  const areaFeeMatch=path.match(/^\/api\/admin\/area-fees\/(\d+)$/);
  if(areaFeeMatch&&method==="DELETE"){await db.prepare("DELETE FROM area_delivery_fees WHERE id=?").bind(Number(areaFeeMatch[1])).run();return json({success:true});}

  /* رفع الصور الجديدة إلى ImageKit داخل مجلد العاصمة ماركت */
  if (path === "/api/admin/images" && method === "POST") {
    const contentType = req.headers.get("Content-Type") || "";

    if (!contentType.toLowerCase().includes("multipart/form-data")) {
      return error("صيغة رفع الصورة غير صحيحة");
    }

    if (!env.IMAGEKIT_PRIVATE_KEY) {
      return error("مفتاح ImageKit غير مضبوط في Cloudflare باسم IMAGEKIT_PRIVATE_KEY", 500);
    }

    let form;
    try {
      form = await req.formData();
    } catch {
      return error("تعذر قراءة ملف الصورة");
    }

    const file = form.get("image") || form.get("file");
    if (!file || typeof file.arrayBuffer !== "function") {
      return error("اختر صورة أولاً");
    }

    if (file.size <= 0 || file.size > 5 * 1024 * 1024) {
      return error("حجم الصورة يجب ألا يتجاوز 5 ميجابايت");
    }

    const allowedTypes = ["image/jpeg", "image/png", "image/webp"];
    if (!allowedTypes.includes(file.type)) {
      return error("الصيغ المسموحة: JPG وPNG وWEBP فقط");
    }

    const imageData = new Uint8Array(await file.arrayBuffer());
    const isJpeg = imageData[0] === 0xFF && imageData[1] === 0xD8 && imageData[2] === 0xFF;
    const isPng = imageData[0] === 0x89 && imageData[1] === 0x50 && imageData[2] === 0x4E && imageData[3] === 0x47;
    const isWebp = imageData[0] === 0x52 && imageData[1] === 0x49 && imageData[2] === 0x46 && imageData[3] === 0x46 && imageData[8] === 0x57 && imageData[9] === 0x45 && imageData[10] === 0x42 && imageData[11] === 0x50;

    if (
      (file.type === "image/jpeg" && !isJpeg) ||
      (file.type === "image/png" && !isPng) ||
      (file.type === "image/webp" && !isWebp)
    ) {
      return error("ملف الصورة غير صالح");
    }

    try {
      const uploadForm = new FormData();
      const safeName = text(file.name || "image", 100)
        .replace(/[^a-zA-Z0-9._-]/g, "_");

      uploadForm.append(
        "file",
        new Blob([imageData], { type: file.type }),
        safeName
      );
      uploadForm.append("fileName", safeName);
      uploadForm.append("folder", "/asima-market");
      uploadForm.append("useUniqueFileName", "true");

      const credentials = btoa(env.IMAGEKIT_PRIVATE_KEY + ":");
      const uploadResponse = await fetch(
        "https://upload.imagekit.io/api/v1/files/upload",
        {
          method: "POST",
          headers: {
            "Authorization": "Basic " + credentials
          },
          body: uploadForm
        }
      );

      let uploadResult;
      try {
        uploadResult = await uploadResponse.json();
      } catch {
        uploadResult = null;
      }

      if (!uploadResponse.ok) {
        const providerMessage = uploadResult?.message || uploadResult?.help || uploadResult?.error || "رفض ImageKit عملية الرفع";
        return error(
          "فشل رفع الصورة إلى ImageKit: " + text(providerMessage, 180),
          uploadResponse.status === 401 || uploadResponse.status === 403 ? 502 : (uploadResponse.status >= 500 ? 502 : 400)
        );
      }

      const imageUrl = text(uploadResult?.url, 2000);
      const imageId = text(uploadResult?.fileId || "", 200);

      if (!imageUrl || !/^https:\/\/[^ ]+$/i.test(imageUrl)) {
        return error("ImageKit لم يرجع رابط صورة صالحاً", 502);
      }

      return json({
        success: true,
        image_url: imageUrl,
        id: imageId || imageUrl,
        image_key: imageId || imageUrl,
        message: "تم رفع الصورة بنجاح إلى ImageKit"
      }, 201);

    } catch (e) {
      return error(
        "تعذر رفع الصورة إلى ImageKit: " + text(e?.message || "خطأ غير معروف", 180),
        502
      );
    }
  }
  /* معاينة صور PixelVault القديمة - قراءة فقط */
  if (path === "/api/admin/images/migrate/preview" && method === "GET") {
    try {
      const base = "https://img.pixelvault.dev/proj_d5xebqhi92l8/";

      const products = await db.prepare(`
        SELECT
          COUNT(*) AS total,
          COUNT(DISTINCT image_url) AS unique_urls
        FROM products
        WHERE image_url LIKE ?
      `).bind(base + "%").first();

      const banners = await db.prepare(`
        SELECT
          COUNT(*) AS total,
          COUNT(DISTINCT image_url) AS unique_urls
        FROM store_banners
        WHERE image_url LIKE ?
      `).bind(base + "%").first();

      const duplicates = await db.prepare(`
        SELECT image_url, COUNT(*) AS uses
        FROM products
        WHERE image_url LIKE ?
        GROUP BY image_url
        HAVING COUNT(*) > 1
        ORDER BY uses DESC
        LIMIT 20
      `).bind(base + "%").all();

      return json({
        success: true,
        mode: "preview_only",
        message: "معاينة فقط، لم يتم نقل أو تعديل أو حذف أي صورة",
        products: {
          total: Number(products?.total || 0),
          unique_urls: Number(products?.unique_urls || 0)
        },
        banners: {
          total: Number(banners?.total || 0),
          unique_urls: Number(banners?.unique_urls || 0)
        },
        duplicates: duplicates.results || []
      });
    } catch (e) {
      return error("فشل فحص الصور: " + text(e?.message || "خطأ غير معروف", 180), 500);
    }
  }
  /* لوحة الإحصائيات */
  if (["/api/admin/dashboard", "/api/admin/stats"].includes(path) && method === "GET") {
    const products = await db.prepare(`
      SELECT COUNT(*) AS n
      FROM products
      WHERE active=1
        AND (deleted_at IS NULL OR deleted_at='')
    `).first();

    const customers = await db.prepare(
      "SELECT COUNT(*) AS n FROM customers"
    ).first();

    const orders = await db.prepare(`
      SELECT COUNT(*) AS n
      FROM orders
      WHERE deleted_at IS NULL OR deleted_at=''
    `).first();

    const pending = await db.prepare(`
      SELECT COUNT(*) AS n
      FROM orders
      WHERE status='جديد'
        AND (deleted_at IS NULL OR deleted_at='')
    `).first();

    const sales = await db.prepare(`
      SELECT COALESCE(SUM(total),0) AS n
      FROM orders
      WHERE status='مكتمل'
        AND (deleted_at IS NULL OR deleted_at='')
    `).first();

    return json({
      success: true,
      stats: {
        products: number(products?.n),
        customers: number(customers?.n),
        orders: number(orders?.n),
        pending_orders: number(pending?.n),
        completed_sales: money(sales?.n)
      }
    });
  }

  /* ملخص يومي للمبيعات والطلبات والأصناف */
  if (path === "/api/admin/reports/daily" && method === "GET") {
    const day = text(url.searchParams.get("date") || new Date().toISOString().slice(0,10),10);
    const totals = await db.prepare(`SELECT COUNT(*) orders_count,
      SUM(CASE WHEN status IN ('completed','مكتمل') THEN total ELSE 0 END) sales,
      SUM(CASE WHEN status IN ('cancelled','ملغي') THEN 1 ELSE 0 END) cancelled,
      AVG(CASE WHEN status IN ('completed','مكتمل') THEN total END) average_order
      FROM orders WHERE substr(created_at,1,10)=? AND (deleted_at IS NULL OR deleted_at='')`).bind(day).first();
    const top = await db.prepare(`SELECT item.value->>'$.name' name, SUM(CAST(item.value->>'$.quantity' AS INTEGER)) quantity
      FROM orders, json_each(orders.items_json) item
      WHERE substr(orders.created_at,1,10)=? AND orders.status IN ('completed','مكتمل')
      AND (orders.deleted_at IS NULL OR orders.deleted_at='') GROUP BY name ORDER BY quantity DESC LIMIT 10`).bind(day).all();
    return json({success:true,date:day,summary:{orders:Number(totals?.orders_count||0),sales:money(totals?.sales),cancelled:Number(totals?.cancelled||0),average_order:money(totals?.average_order)},top_products:top.results||[]});
  }

  /* منتجات الإدارة */
  if (path === "/api/admin/products" && method === "GET") {
    const rows = await db.prepare(`
      SELECT *,
        category AS category_id,
        is_best_seller AS featured
      FROM products
      ORDER BY created_at DESC
    `).all();

    return json({
      success: true,
      products: rows.results || []
    });
  }

  const productUpdateMatch = path.match(/^\/api\/admin\/products\/(\d+)$/);
  if (
    (path === "/api/admin/products" || productUpdateMatch) &&
    ["POST", "PUT"].includes(method)
  ) {
    const d = await body(req);
    const productId = integer(d.id || productUpdateMatch?.[1]);
    const name = text(d.name, 150);
    const price = money(d.price);

    if (!name || price < 0) {
      return error("اسم المنتج والسعر مطلوبان");
    }

    const category = text(d.category ?? d.category_id ?? "", 100);

    const values = [
      name,
      text(d.description, 2000),
      category,
      price,
      d.old_price === "" || d.old_price == null
        ? null
        : money(d.old_price),
      text(d.image_url, 2000),
      d.is_offer || d.offer ? 1 : 0,
      d.is_best_seller || d.featured ? 1 : 0,
      d.active === false ? 0 : 1,
      money(d.purchase_price)
    ];

    if (productId) {
      const result = await db.prepare(`
        UPDATE products SET
          name=?,description=?,category=?,price=?,old_price=?,
          image_url=?,is_offer=?,is_best_seller=?,active=?,
          purchase_price=?
        WHERE id=?
      `).bind(...values, productId).run();

      if (number(result.meta?.changes) !== 1) {
        return error("المنتج غير موجود", 404);
      }

      await db.prepare("INSERT INTO admin_logs(action,details) VALUES(?,?)").bind("product_update", "تعديل المنتج رقم " + productId + " - " + name).run().catch(()=>{});
      return json({ success: true, id: productId });
    }

    const result = await db.prepare(`
      INSERT INTO products
      (
        name,description,category,price,old_price,image_url,
        is_offer,is_best_seller,active,purchase_price
      )
      VALUES(?,?,?,?,?,?,?,?,?,?)
    `).bind(...values).run();

    await db.prepare("INSERT INTO admin_logs(action,details) VALUES(?,?)").bind("product_create", "إضافة المنتج " + name).run().catch(()=>{});
    return json({
      success: true,
      id: result.meta.last_row_id
    }, 201);
  }

  const productDelete = path.match(
    /^\/api\/admin\/products\/(\d+)$/
  );

  if (productDelete && method === "DELETE") {
    await db.prepare(`
      UPDATE products
      SET active=0,deleted_at=?
      WHERE id=?
    `).bind(now(), Number(productDelete[1])).run();

    return json({ success: true });
  }

  /* الأقسام */
  if (path === "/api/admin/categories" && method === "GET") {
    const rows = await db.prepare(
      "SELECT * FROM categories ORDER BY sort_order,name"
    ).all();

    return json({
      success: true,
      categories: rows.results || []
    });
  }

  if (path === "/api/admin/categories" && method === "POST") {
    const d = await body(req);
    const name = text(d.name, 100);

    if (!name) return error("اسم القسم مطلوب");

    try {
      const result = await db.prepare(`
        INSERT INTO categories(name,sort_order,active)
        VALUES(?,?,?)
      `).bind(
        name,
        Math.floor(number(d.sort_order)),
        d.active === false ? 0 : 1
      ).run();

      return json({
        success: true,
        id: result.meta.last_row_id
      }, 201);

    } catch {
            return error("اسم القسم موجود مسبقاً");
    }
  }

  const categoryDelete = path.match(
    /^\/api\/admin\/categories\/(\d+)$/
  );

  if (categoryDelete && method === "PUT") {
    const d = await body(req);
    const name = text(d.name, 100);
    if (!name) return error("اسم القسم مطلوب");
    try {
      const old = await db.prepare("SELECT name FROM categories WHERE id=?").bind(Number(categoryDelete[1])).first();
      await db.batch([
        db.prepare("UPDATE categories SET name=?,active=? WHERE id=?").bind(name, d.active === false ? 0 : 1, Number(categoryDelete[1])),
        db.prepare("UPDATE products SET category=? WHERE category=?").bind(name, old?.name || "")
      ]);
      await db.prepare("INSERT INTO admin_logs(action,details) VALUES(?,?)").bind("category_update", "تعديل القسم " + name).run().catch(()=>{});
      return json({ success: true });
    } catch { return error("اسم القسم مستخدم بالفعل"); }
  }

  if (categoryDelete && method === "DELETE") {
    const id=Number(categoryDelete[1]);
    const current=await db.prepare("SELECT name FROM categories WHERE id=?").bind(id).first();
    if(!current) return error("القسم غير موجود",404);
    await db.batch([
      db.prepare("UPDATE products SET category='' WHERE category=?").bind(current.name),
      db.prepare("DELETE FROM categories WHERE id=?").bind(id)
    ]);
    await db.prepare("INSERT INTO admin_logs(action,details) VALUES(?,?)").bind("category_delete", "حذف القسم " + current.name).run().catch(()=>{});
    return json({ success: true });
  }

  /* الطلبات في لوحة الإدارة */
  if (path === "/api/admin/orders" && method === "GET") {
    const rows = await db.prepare(`
      SELECT * FROM orders
      WHERE (?=1 OR deleted_at IS NULL OR deleted_at='')
      ORDER BY created_at DESC
      LIMIT 500
    `).bind(url.searchParams.get("include_deleted") === "1" ? 1 : 0).all();

    const orders = (rows.results || []).map(order => ({
      ...order,
      order_number: order.id,
      status: orderStatus(order.status),
      items: parseItems(order.items_json)
    }));

    return json({ success: true, orders });
  }

  const orderMatch = path.match(
    /^\/api\/admin\/orders\/(\d+)$/
  );

  if (orderMatch && method === "GET") {
    const orderId = Number(orderMatch[1]);

    const order = await db.prepare(
      "SELECT * FROM orders WHERE id=?"
    ).bind(orderId).first();

    if (!order) return error("الطلب غير موجود", 404);

    return json({
      success: true,
      order: {
        ...order,
        order_number: order.id,
        status: orderStatus(order.status)
      },
      items: parseItems(order.items_json)
    });
  }

  if (orderMatch && method === "PATCH") {
    const orderId = Number(orderMatch[1]);
    const d = await body(req);
    const status = text(d.status, 30);

    if (![
      "pending",
      "processing",
      "delivery",
      "completed",
      "cancelled"
    ].includes(status)) {
      return error("حالة الطلب غير صحيحة");
    }

    const order = await db.prepare(
      "SELECT * FROM orders WHERE id=?"
    ).bind(orderId).first();

    if (!order) {
      return error("الطلب غير موجود", 404);
    }

    const oldStatus = order.status;
    const newStatus = arabicStatus(status);

    if (status !== "completed" || oldStatus === "مكتمل") {
      await db.prepare(
        "UPDATE orders SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?"
      ).bind(newStatus, orderId).run();
      await db.prepare("INSERT INTO admin_logs(action,details) VALUES(?,?)").bind("order_status", "تغيير حالة الطلب رقم " + orderId + " إلى " + newStatus).run().catch(()=>{});

      return json({ success: true });
    }

    const earnRate = Math.max(
      0,
      number(await getSetting(db, "points_per_100", "1"))
    );

    const eligibleAmount = Math.max(
      0,
      number(order.subtotal) -
      number(order.coupon_discount) -
      number(order.points_discount)
    );

    const earned = Math.floor(eligibleAmount / 100) * earnRate;
    const phone = order.phone;

    const statements = [
      db.prepare(
        "UPDATE orders SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?"
      ).bind(newStatus, orderId),

      db.prepare(`
        INSERT OR IGNORE INTO order_extras
        (order_id,coupon_code,discount,earned_points)
        VALUES(?,?,?,0)
      `).bind(
        orderId,
        "",
        number(order.coupon_discount)
      )
    ];

    if (earned > 0) {
      statements.push(
        db.prepare(`
          UPDATE customers
          SET points=MAX(0,COALESCE(points,0)+?)
          WHERE phone=?
            AND EXISTS(
              SELECT 1 FROM order_extras
              WHERE order_id=? AND earned_points=0
            )
        `).bind(earned, phone, orderId),

        db.prepare(`
          INSERT OR IGNORE INTO loyalty_points(phone,points)
          VALUES(?,0)
        `).bind(phone),

        db.prepare(`
          UPDATE loyalty_points
          SET points=MAX(0,COALESCE(points,0)+?)
          WHERE phone=?
            AND EXISTS(
              SELECT 1 FROM order_extras
              WHERE order_id=? AND earned_points=0
            )
        `).bind(earned, phone, orderId),

        db.prepare(`
          UPDATE customer_accounts
          SET points=MAX(0,COALESCE(points,0)+?)
          WHERE phone=?
            AND EXISTS(
              SELECT 1 FROM order_extras
              WHERE order_id=? AND earned_points=0
            )
        `).bind(earned, phone, orderId),

        db.prepare(`
          INSERT INTO point_transactions
          (phone,order_id,points,description)
          SELECT ?,?,?,?
          WHERE EXISTS(
            SELECT 1 FROM order_extras
            WHERE order_id=? AND earned_points=0
          )
        `).bind(
          phone,
          orderId,
          earned,
          "نقاط من طلب مكتمل رقم " + orderId,
          orderId
        )
      );
    }

    statements.push(
      db.prepare(`
        UPDATE order_extras
        SET earned_points=?
        WHERE order_id=? AND earned_points=0
      `).bind(earned > 0 ? earned : -2, orderId)
    );

    await db.batch(statements);
    await db.prepare("INSERT INTO admin_logs(action,details) VALUES(?,?)").bind("order_status", "اكتمل الطلب رقم " + orderId + " وتم احتساب نقاطه").run().catch(()=>{});

    return json({
      success: true,
      earned_points: earned
    });
  }

  if (orderMatch && method === "DELETE") {
    await db.prepare(
      "UPDATE orders SET deleted_at=? WHERE id=?"
    ).bind(now(), Number(orderMatch[1])).run();
    await db.prepare("INSERT INTO admin_logs(action,details) VALUES(?,?)").bind("order_delete", "حذف الطلب رقم " + Number(orderMatch[1])).run().catch(()=>{});

    return json({ success: true });
  }

  const restoreMatch = path.match(
    /^\/api\/admin\/orders\/(\d+)\/restore$/
  );

  if (restoreMatch && method === "POST") {
    await db.prepare(
      "UPDATE orders SET deleted_at=NULL WHERE id=?"
    ).bind(Number(restoreMatch[1])).run();
    await db.prepare("INSERT INTO admin_logs(action,details) VALUES(?,?)").bind("order_restore", "استرجاع الطلب رقم " + Number(restoreMatch[1])).run().catch(()=>{});

    return json({ success: true });
  }

  /* العملاء */
  if (path === "/api/admin/customers" && method === "GET") {
    const rows = await db.prepare(`
      SELECT * FROM customers
      ORDER BY created_at DESC
    `).all();

    const customers = [];

    for (const c of rows.results || []) {
      const summary = await getCustomerSummary(db, c.phone);

      c.points = number(summary?.points ?? c.points);
      c.total_spent = money(summary?.total_spent || 0);
      c.tier = summary?.tier || "عادي";

      delete c.password_hash;
      customers.push(c);
    }

    customers.sort((a,b)=>number(b.total_spent)-number(a.total_spent));
    return json({ success: true, customers });
  }

  const pointsMatch = path.match(
    /^\/api\/admin\/customers\/([^/]+)\/points$/
  );

  if (pointsMatch && method === "POST") {
    const d = await body(req);
    const customerId = Number(pointsMatch[1]);

    const customer = await db.prepare(
      /^\d+$/.test(pointsMatch[1])
        ? "SELECT * FROM customers WHERE id=?"
        : "SELECT * FROM customers WHERE phone=?"
    ).bind(decodeURIComponent(pointsMatch[1])).first();

    if (!customer) {
      return error("الزبون غير موجود", 404);
    }

    const points = Math.trunc(number(d.points));

    if (!points) {
      return error("أدخل عدد النقاط");
    }

    const currentPoints = await getCustomerPoints(
      db,
      customer.phone,
      customer.points
    );

    if (points < 0 && Math.abs(points) > currentPoints) {
      return error("رصيد النقاط غير كافٍ");
    }

    await addPoints(
      db,
      customer.phone,
      points,
      text(d.reason || "تعديل يدوي من الإدارة", 200)
    );

    return json({ success: true });
  }

  const customerCouponMatch = path.match(/^\/api\/admin\/customers\/([^/]+)\/coupons$/);
  if (customerCouponMatch && method === "POST") {
    const phone = decodeURIComponent(customerCouponMatch[1]);
    const d = await body(req);
    const code = text(d.code, 50).toUpperCase();
    const customer = await findCustomer(db, phone);
    const coupon = await getCoupon(db, code);
    if (!customer) return error("الزبون غير موجود", 404);
    if (!coupon || Number(coupon.active) !== 1) return error("القسيمة غير موجودة أو متوقفة", 404);
    const existing = await db.prepare("SELECT id FROM customer_coupons WHERE phone=? AND coupon_id=? AND used=0").bind(phone, coupon.id).first();
    if (existing) return error("القسيمة مخصصة لهذا الزبون مسبقاً");
    await db.prepare("INSERT INTO customer_coupons(phone,coupon_id) VALUES(?,?)").bind(phone, coupon.id).run();
    return json({ success: true });
  }

  const customerPasswordMatch = path.match(/^\/api\/admin\/customers\/([^/]+)\/password$/);
  if (customerPasswordMatch && ["PUT", "POST"].includes(method)) {
    const phone = decodeURIComponent(customerPasswordMatch[1]);
    const d = await body(req);
    const password = String(d.password || "");
    if (password.length < 6) return error("كلمة المرور يجب ألا تقل عن 6 أحرف");
    const customer = await findCustomer(db, phone);
    if (!customer) return error("الزبون غير موجود", 404);
    const credentials = await createPassword(password);
    await db.batch([
      db.prepare("UPDATE customer_accounts SET password_hash=?,password_salt=? WHERE phone=?").bind(credentials.hash, credentials.salt, phone),
      db.prepare("UPDATE customers SET password_hash=? WHERE phone=?").bind("p2:" + credentials.salt + ":" + credentials.hash, phone)
    ]);
    return json({ success: true });
  }

  /* عروض الكميات: اشتر أكثر ووفر أكثر */
  if (path === "/api/admin/quantity-deals" && method === "GET") {
    const rows = await db.prepare("SELECT q.*,p.name product_name FROM quantity_deals q LEFT JOIN products p ON p.id=q.product_id ORDER BY q.id DESC").all();
    return json({ success:true, deals:rows.results||[] });
  }
  if (path === "/api/admin/quantity-deals" && method === "POST") {
    const d=await body(req), productId=integer(d.product_id), qty=integer(d.min_quantity), price=money(d.deal_price);
    if(!productId || qty<2 || price<=0) return error("حدد المنتج والكمية وسعر العرض بشكل صحيح");
    const product=await db.prepare("SELECT id FROM products WHERE id=? AND active=1").bind(productId).first();
    if(!product) return error("المنتج غير موجود أو مخفي",404);
    const result=await db.prepare("INSERT INTO quantity_deals(product_id,min_quantity,deal_price,active) VALUES(?,?,?,?)").bind(productId,qty,price,d.active===false?0:1).run();
    return json({success:true,id:result.meta.last_row_id},201);
  }
  const quantityDealMatch=path.match(/^\/api\/admin\/quantity-deals\/(\d+)$/);
  if(quantityDealMatch && method==="DELETE") { await db.prepare("DELETE FROM quantity_deals WHERE id=?").bind(Number(quantityDealMatch[1])).run(); return json({success:true}); }

  /* الكوبونات */
  if (path === "/api/admin/coupons" && method === "GET") {
    const rows = await db.prepare(
      "SELECT * FROM coupons ORDER BY id DESC"
    ).all();

    const coupons = (rows.results || []).map(c => ({
      ...c,
      type: c.discount_type,
      value: c.discount_value,
      min_order: c.min_subtotal,
      max_uses: c.usage_limit
    }));

    return json({ success: true, coupons });
  }

  if (path === "/api/admin/coupons" && method === "POST") {
    const d = await body(req);

    const code = text(d.code, 50).toUpperCase();
    const type = text(d.type || d.discount_type, 20);
    const value = money(d.value ?? d.discount_value);

    if (
      !code ||
      value <= 0 ||
      !["fixed", "percent"].includes(type)
    ) {
      return error("بيانات الكوبون غير صحيحة");
    }

    try {
      const result = await db.prepare(`
        INSERT INTO coupons
        (
          code,discount_type,discount_value,min_subtotal,
          max_discount,usage_limit,used_count,active,expires_at
        )
        VALUES(?,?,?,?,?,?,0,?,?)
      `).bind(
        code,
        type,
        value,
        money(d.min_order ?? d.min_subtotal),
        money(d.max_discount),
        integer(d.max_uses ?? d.usage_limit),
        d.active === false ? 0 : 1,
        text(d.expires_at, 40) || null
      ).run();

      return json({
        success: true,
        id: result.meta.last_row_id
      }, 201);

    } catch {
      return error("رمز الكوبون موجود مسبقاً");
    }
  }

  const couponDelete = path.match(
    /^\/api\/admin\/coupons\/(\d+)$/
  );

  if (couponDelete && method === "DELETE") {
    await db.prepare(
      "UPDATE coupons SET active=0 WHERE id=?"
    ).bind(Number(couponDelete[1])).run();

    return json({ success: true });
  }

  /* الإعلانات */
  if (path === "/api/admin/banners" && method === "GET") {
    const rows = await db.prepare(
      "SELECT * FROM store_banners ORDER BY sort_order,id DESC"
    ).all();

    return json({
      success: true,
      banners: rows.results || []
    });
  }

  if (path === "/api/admin/banners" && method === "POST") {
    const d = await body(req);
    const image = text(d.image_url, 2000);

    if (!image) {
      return error("رابط صورة الإعلان مطلوب");
    }

    const result = await db.prepare(`
      INSERT INTO store_banners
      (image_url,image_key,active,sort_order)
      VALUES(?,?,?,?)
    `).bind(
      image,
      text(d.image_key || image, 2000),
      d.active === false ? 0 : 1,
      Math.floor(number(d.sort_order))
    ).run();

    return json({
      success: true,
      id: result.meta.last_row_id
    }, 201);
  }

  const bannerDelete = path.match(
    /^\/api\/admin\/banners\/(\d+)$/
  );

  if (bannerDelete && method === "PUT") {
    const d = await body(req);
    const id = Number(bannerDelete[1]);
    const current = await db.prepare("SELECT * FROM store_banners WHERE id=?").bind(id).first();
    if (!current) return error("الإعلان غير موجود", 404);
    await db.prepare("UPDATE store_banners SET active=?,sort_order=? WHERE id=?").bind(
      d.active === undefined ? current.active : (d.active ? 1 : 0),
      d.sort_order === undefined ? current.sort_order : Math.floor(number(d.sort_order)),
      id
    ).run();
    return json({ success: true });
  }

  if (bannerDelete && method === "DELETE") {
    await db.prepare(
      "DELETE FROM store_banners WHERE id=?"
    ).bind(Number(bannerDelete[1])).run();

    return json({ success: true });
  }

  /* إعدادات الإدارة */
  if (path === "/api/admin/settings" && method === "GET") {
    return json({
      success: true,
      settings: await getSettings(db)
    });
  }

  if (path === "/api/admin/settings" && method === "POST") {
    const d = await body(req);

    const allowed = [
      "store_name",
      "delivery_fee",
      "minimum_order",
      "free_delivery_enabled",
      "free_delivery_minimum",
      "free_delivery_until",
      "orders_paused",
      "welcome_message",
      "announcement_text",
      "announcement_image",
      "announcement_enabled",
      "store_logo",
      "store_cover",
      "actual_delivery_cost",
      "points_per_100",
      "points_redeem_rate",
      "tier_bronze",
      "tier_silver",
      "tier_gold"
    ];

    const statements = [];

    for (const key of allowed) {
      if (d[key] !== undefined) {
        statements.push(
          db.prepare(`
            INSERT INTO settings(key,value) VALUES(?,?)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value
          `).bind(key, text(d[key], 2000))
        );
      }
    }

    if (statements.length) {
      await db.batch(statements);
    }

    return json({ success: true });
  }

  /* سجل النقاط */
  if (path === "/api/admin/point-logs" && method === "GET") {
    const rows = await db.prepare(`
      SELECT
        id,phone,order_id,points,
        description AS reason,
        description,created_at
      FROM point_transactions
      ORDER BY created_at DESC,id DESC
      LIMIT 300
    `).all();

    return json({
      success: true,
      logs: rows.results || []
    });
  }

  return error("المسار غير موجود", 404);
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null, {
        status: 204,
        headers: CORS
      });
    }

    try {
      const url = new URL(request.url);

      if (url.pathname.startsWith("/api/")) {
        if (!env.DB) {
          return error("قاعدة D1 غير مربوطة باسم DB", 500);
        }

        if (!env.JWT_SECRET) {
          return error("JWT_SECRET غير مضبوط", 500);
        }

        return await api(request, env, url);
      }

      if (env.ASSETS) {
        return await env.ASSETS.fetch(request);
      }

      return new Response("العاصمة ماركت", {
        headers: {
          "Content-Type": "text/plain; charset=utf-8"
        }
      });
    } catch (e) {
      return json({
        success: false,
        message: "حدث خطأ في الخادم",
        error: String(e?.message || e)
      }, 500);
    }
  }
};
