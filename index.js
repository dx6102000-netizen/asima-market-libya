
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
  json({ success: false, message }, status);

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
    iterations: 120000,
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
      iterations: 120000,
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

function encodeBytes(bytes) {
  return btoa(String.fromCharCode(...new Uint8Array(bytes)))
    .replace(/=/g, "")
    .replace(/\+/g, "-")
    .replace(/\//g, "_");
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

async function getTier(db, spent) {
  const bronze = number(await getSetting(db, "tier_bronze", "500"));
  const silver = number(await getSetting(db, "tier_silver", "1500"));
  const gold = number(await getSetting(db, "tier_gold", "3000"));

  if (spent >= gold) return "ذهبي";
  if (spent >= silver) return "فضي";
  if (spent >= bronze) return "برونزي";

  return "عادي";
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
    "قيد التجهيز": "processing",
    "قيد التوصيل": "delivery",
    "مكتمل": "completed",
    "ملغي": "cancelled",
    "pending": "pending",
    "processing": "processing",
    "delivery": "delivery",
    "completed": "completed",
    "cancelled": "cancelled"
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
  const notExpired = !until || (Number.isFinite(untilTime) && untilTime > Date.now());

  return active && notExpired && subtotal > minimum;
}

async function findCustomer(db, phone) {
  return db.prepare(
    "SELECT * FROM customers WHERE phone=?"
  ).bind(phone).first();
}

/*
 * مزامنة النقاط في الجداول الثلاثة:
 * customers
 * loyalty_points
 * customer_accounts
 */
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
      discount = Math.min(
        discount,
        number(coupon.max_discount)
      );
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

  // تسجيل دخول الإدارة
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

  // تسجيل حساب زبون جديد
  if (path === "/api/customer/register" && method === "POST") {
    const d = await body(req);

    const name = text(d.name, 100);
    const phone = text(d.phone, 30);
    const password = String(d.password || "");

    if (!name || !phone || password.length < 6) {
      return error("أدخل الاسم ورقم الهاتف وكلمة مرور من 6 أحرف على الأقل");
    }

    const existingAccount = await db.prepare(
      "SELECT phone FROM customer_accounts WHERE phone=?"
    ).bind(phone).first();

    if (existingAccount) {
      return error("رقم الهاتف لديه حساب بالفعل");
    }

    const existingCustomer = await findCustomer(db, phone);
    const credentials = await createPassword(password);

    const customerPoints = Math.max(
      0,
      number(existingCustomer?.points)
    );

    if (existingCustomer) {
      await db.batch([
        db.prepare(`
          UPDATE customers
          SET name=?,address=?,area=?,landmark=?,
              password_hash=?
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
          customerPoints
        ),

        db.prepare(`
          INSERT OR IGNORE INTO loyalty_points(phone,points)
          VALUES(?,?)
        `).bind(phone, customerPoints)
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

  // دخول الزبون
  if (path === "/api/customer/login" && method === "POST") {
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

    const customer = await findCustomer(db, phone);

    return json({ success: true, token, customer });
  }

  // المنتجات العامة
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

  // الأقسام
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

  // إعلانات المتجر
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

  // إعدادات العرض العام
  if (path === "/api/settings/public" && method === "GET") {
    const all = await getSettings(db);

    const allowed = [
      "store_name",
      "delivery_fee",
      "free_delivery_enabled",
      "free_delivery_until",
      "free_delivery_minimum",
      "orders_paused",
      "welcome_message",
      "announcement_text",
      "announcement_enabled",
      "store_logo",
      "store_cover"
    ];

    const settings = {};

    for (const key of allowed) {
      settings[key] = all[key] ?? "";
    }

    settings.whatsapp_number = env.WHATSAPP_NUMBER || "";
    settings.currency = env.CURRENCY || "د.ل";

    return json({ success: true, settings });
  }

  // بيانات حساب الزبون
  if (path === "/api/customer/me" && method === "GET") {
    const user = await customerOnly(req, env);

    if (!user) return error("سجل دخولك أولاً", 401);

    const customer = await findCustomer(db, user.phone);

    if (!customer) return error("الحساب غير موجود", 404);

    const pointsRow = await db.prepare(`
      SELECT points FROM loyalty_points WHERE phone=?
    `).bind(user.phone).first();

    if (pointsRow) {
      customer.points = number(pointsRow.points);
    }

    const spent = await db.prepare(`
      SELECT COALESCE(SUM(total),0) AS total
      FROM orders
      WHERE phone=?
        AND status='مكتمل'
        AND (deleted_at IS NULL OR deleted_at='')
    `).bind(user.phone).first();

    customer.total_spent = money(spent?.total || 0);
    customer.tier = await getTier(db, customer.total_spent);

    return json({ success: true, customer });
  }

  // طلبات الزبون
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
      items: parseItems(order.items_json)
    }));

    return json({ success: true, orders });
  }

  // تعديل الملف الشخصي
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

  // فحص الكوبون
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
      discount: couponDiscount(coupon, subtotal)
    });
  }

  // إنشاء طلب
  if (path === "/api/orders" && method === "POST") {
    const paused = await getSetting(db, "orders_paused", "false");

    if (paused === "true" || paused === "1") {
      return error("استقبال الطلبات متوقف مؤقتاً", 403);
    }

    const d = await body(req);
    const items = Array.isArray(d.items) ? d.items : [];

    if (!items.length) return error("السلة فارغة");

    const user = await customerOnly(req, env);
    const phone = text(d.customer_phone || d.phone, 30);
    const customerName = text(d.customer_name || d.name, 100);
    const address = text(d.address, 300);

    if (!phone || !customerName || !address) {
      return error("أدخل الاسم ورقم الهاتف والعنوان");
    }

    const customer = user ? await findCustomer(db, user.phone) : null;

    if (user && (!customer || user.phone !== phone)) {
      return error("رقم الهاتف لا يطابق الحساب المسجل", 403);
    }

    const normalized = [];
    let subtotal = 0;

    for (const item of items) {
      const productId = integer(item.product_id || item.id);
      const quantity = integer(item.quantity);

      if (!productId || quantity < 1 || quantity > 100) {
        return error("بيانات أحد المنتجات غير صحيحة");
      }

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

    let couponDiscountValue = 0;
    let couponCode = "";

    if (d.coupon_code) {
      couponCode = text(d.coupon_code, 50).toUpperCase();

      const coupon = await getCoupon(db, couponCode);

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

      couponDiscountValue = couponDiscount(coupon, subtotal);
    }

    let pointsUsed = 0;
    let pointsDiscount = 0;

    if (customer && d.use_points) {
      const pointsRow = await db.prepare(`
        SELECT points FROM loyalty_points WHERE phone=?
      `).bind(phone).first();

      const available = Math.max(
        0,
        number(pointsRow?.points ?? customer.points)
      );

      const requested = Math.min(
        available,
        integer(d.points_to_use || available)
      );

      pointsUsed = Math.floor(requested / 100) * 100;

      const redeemRate = await getPointsRate(db);
      pointsDiscount = money((pointsUsed / 100) * redeemRate);
    }

    // لا يسمح بأن يتجاوز مجموع الخصومات قيمة المنتجات
    const totalDiscount = Math.min(
      subtotal,
      money(couponDiscountValue + pointsDiscount)
    );

    // إذا تجاوز الخصم قيمة المنتجات، نقلل النقاط المستخدمة
    if (pointsDiscount > 0 && couponDiscountValue + pointsDiscount > subtotal) {
      const remainingForPoints = Math.max(
        0,
        subtotal - couponDiscountValue
      );

      const redeemRate = await getPointsRate(db);

      pointsUsed = redeemRate > 0
        ? Math.min(
            pointsUsed,
            Math.floor((remainingForPoints / redeemRate) * 100 / 100) * 100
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

    const free = await getFreeDelivery(db, subtotal);
    const delivery = free ? 0 : normalDelivery;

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
    const fulfillment = text(d.fulfillment || "delivery", 30);
    const payment = text(d.payment_method || "cash", 30);

    const actualDeliveryCost = money(
      await getSetting(db, "actual_delivery_cost", "0")
    );

    /*
     * حجز المخزون أولاً بتحديث مشروط.
     * إذا فشل حجز أي منتج، تتم إعادة الكميات التي حُجزت.
     */
    const reserved = [];

    try {
      for (const item of normalized) {
        const result = await db.prepare(`
          UPDATE products
          SET stock=stock-?
          WHERE id=?
            AND active=1
            AND stock>=?
        `).bind(
          item.quantity,
          item.product_id,
          item.quantity
        ).run();

        if (number(result.meta?.changes) !== 1) {
          for (const previous of reserved) {
            await db.prepare(`
              UPDATE products
              SET stock=stock+?
              WHERE id=?
            `).bind(
              previous.quantity,
              previous.product_id
            ).run();
          }

          return error(
            "الكمية لم تعد متوفرة للمنتج: " + item.name
          );
        }

        reserved.push(item);
      }

      // حجز استخدام الكوبون بشرط عدم تجاوز الحد
      if (couponCode) {
        const couponResult = await db.prepare(`
          UPDATE coupons
          SET used_count=used_count+1
          WHERE code=?
            AND active=1
            AND (
              usage_limit=0
              OR used_count<usage_limit
            )
            AND (
              expires_at IS NULL
              OR expires_at=''
              OR expires_at>=?
            )
        `).bind(couponCode, created).run();

        if (number(couponResult.meta?.changes) !== 1) {
          throw new Error("تعذر استخدام الكوبون. تحقق من صلاحيته.");
        }
      }

      // خصم النقاط من الرصيد الأساسي بشرط توفرها
      if (customer && pointsUsed > 0) {
        const pointResult = await db.prepare(`
          UPDATE customers
          SET points=points-?
          WHERE phone=?
            AND COALESCE(points,0)>=?
        `).bind(pointsUsed, phone, pointsUsed).run();

        if (number(pointResult.meta?.changes) !== 1) {
          throw new Error("رصيد النقاط غير كافٍ");
        }
      }

      // إنشاء الطلب بعد نجاح الحجز
      const orderResult = await db.prepare(`
        INSERT INTO orders
        (
          customer_name,phone,area,address,landmark,
          fulfillment,notes,subtotal,delivery_fee,total,
          status,items_json,created_at,payment_method,
          profit,product_cost,actual_delivery_cost,
          coupon_discount,points_discount,points_redeemed
        )
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
      `).bind(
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
        money(total - productCost - actualDeliveryCost),
        productCost,
        actualDeliveryCost,
        couponDiscountValue,
        pointsDiscount,
        pointsUsed
      ).run();

      const orderId = orderResult.meta.last_row_id;

      const statements = [];

      if (customer && pointsUsed > 0) {
        statements.push(
          db.prepare(`
            UPDATE loyalty_points
            SET points=MAX(0,COALESCE(points,0)-?)
            WHERE phone=?
          `).bind(pointsUsed, phone),

          db.prepare(`
            UPDATE customer_accounts
            SET points=MAX(0,COALESCE(points,0)-?)
            WHERE phone=?
          `).bind(pointsUsed, phone),

          db.prepare(`
            INSERT INTO point_transactions
            (phone,order_id,points,description)
            VALUES(?,?,?,?)
          `).bind(
            phone,
            orderId,
            -pointsUsed,
            "استبدال نقاط في الطلب"
          )
        );
      }

      statements.push(
        db.prepare(`
          INSERT INTO order_extras
          (order_id,coupon_code,discount,earned_points)
          VALUES(?,?,?,0)
        `).bind(
          orderId,
          couponCode,
          finalDiscount
        )
      );

      await db.batch(statements);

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
      // تعويض المخزون عند فشل إنشاء الطلب
      for (const item of reserved) {
        await db.prepare(`
          UPDATE products
          SET stock=stock+?
          WHERE id=?
        `).bind(
          item.quantity,
          item.product_id
        ).run();
      }

      // إعادة الكوبون إذا تم حجزه ولم يكتمل إنشاء الطلب
      if (couponCode) {
        await db.prepare(`
          UPDATE coupons
          SET used_count=MAX(0,used_count-1)
          WHERE code=?
        `).bind(couponCode).run();
      }

      // إعادة النقاط إذا تم خصمها ولم يكتمل الطلب
      if (customer && pointsUsed > 0) {
        await db.batch([
          db.prepare(`
            UPDATE customers
            SET points=COALESCE(points,0)+?
            WHERE phone=?
          `).bind(pointsUsed, phone),

          db.prepare(`
            UPDATE loyalty_points
            SET points=COALESCE(points,0)+?
            WHERE phone=?
          `).bind(pointsUsed, phone)
        ]);
      }

      return error(
        e?.message || "تعذر إنشاء الطلب. حاول مرة أخرى.",
        400
      );
    }
  }

  // بقية المسارات تتطلب دخول الإدارة
  const admin = await adminOnly(req, env);

  if (!admin) {
    return error("غير مصرح لك بالدخول", 401);
  }

  // لوحة الإحصائيات
  if (path === "/api/admin/dashboard" && method === "GET") {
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
        products: products.n,
        customers: customers.n,
        orders: orders.n,
        pending_orders: pending.n,
        completed_sales: money(sales.n)
      }
    });
  }

  // المنتجات في لوحة الإدارة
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

  if (
    path === "/api/admin/products" &&
    ["POST", "PUT"].includes(method)
  ) {
    const d = await body(req);
    const productId = integer(d.id);
    const name = text(d.name, 150);
    const price = money(d.price);

    if (!name || price < 0) {
      return error("اسم المنتج والسعر مطلوبان");
    }

    const category = text(
      d.category || d.category_id || "عام",
      100
    );

    const values = [
      name,
      text(d.description, 2000),
      category,
      price,
      d.old_price === "" || d.old_price == null
        ? null
        : money(d.old_price),
      text(d.image_url, 2000),
      integer(d.stock),
      d.is_offer || d.offer ? 1 : 0,
      d.is_best_seller || d.featured ? 1 : 0,
      d.active === false ? 0 : 1,
      money(d.purchase_price)
    ];

    if (productId) {
      await db.prepare(`
        UPDATE products SET
          name=?,description=?,category=?,price=?,old_price=?,
          image_url=?,stock=?,is_offer=?,is_best_seller=?,active=?,
          purchase_price=?
        WHERE id=?
      `).bind(...values, productId).run();

      return json({ success: true, id: productId });
    }

    const result = await db.prepare(`
      INSERT INTO products
      (
        name,description,category,price,old_price,image_url,
        stock,is_offer,is_best_seller,active,purchase_price
      )
      VALUES(?,?,?,?,?,?,?,?,?,?,?)
    `).bind(...values).run();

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
    `).bind(
      now(),
      Number(productDelete[1])
    ).run();

    return json({ success: true });
  }

  // الأقسام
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

  if (categoryDelete && method === "DELETE") {
    await db.prepare(
      "UPDATE categories SET active=0 WHERE id=?"
    ).bind(Number(categoryDelete[1])).run();

    return json({ success: true });
  }

  // الطلبات في لوحة الإدارة
  if (path === "/api/admin/orders" && method === "GET") {
    const rows = await db.prepare(`
      SELECT * FROM orders
      WHERE deleted_at IS NULL OR deleted_at=''
      ORDER BY created_at DESC
      LIMIT 500
    `).all();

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

  // تغيير حالة الطلب ومنح نقاطه مرة واحدة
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

    // لا نسمح بإعادة منح نقاط طلب مكتمل عند إعادة فتحه
    await db.prepare(
      "UPDATE orders SET status=? WHERE id=?"
    ).bind(newStatus, orderId).run();

    if (status === "completed" && oldStatus !== "مكتمل") {
      const extras = await db.prepare(`
        SELECT * FROM order_extras WHERE order_id=?
      `).bind(orderId).first();

      if (!extras) {
        await db.prepare(`
          INSERT OR IGNORE INTO order_extras
          (order_id,coupon_code,discount,earned_points)
          VALUES(?,?,?,0)
        `).bind(
          orderId,
          "",
          number(order.coupon_discount)
        ).run();
      }

      /*
       * علامة حجز تمنع تنفيذ منح النقاط مرتين.
       * لا نغيّر علامة طلب تمت معالجته سابقاً.
       */
      const claim = await db.prepare(`
        UPDATE order_extras
        SET earned_points=-1
        WHERE order_id=?
          AND COALESCE(earned_points,0)=0
      `).bind(orderId).run();

      if (number(claim.meta?.changes) === 1) {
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

        const earned = Math.floor(
          eligibleAmount / 100
        ) * earnRate;

        if (earned > 0) {
          await addPoints(
            db,
            order.phone,
            earned,
            "نقاط من طلب مكتمل رقم " + orderId,
            orderId
          );
        }

        await db.prepare(`
          UPDATE order_extras
          SET earned_points=?
          WHERE order_id=? AND earned_points=-1
        `).bind(earned, orderId).run();
      }
    }

    return json({ success: true });
  }

  if (orderMatch && method === "DELETE") {
    await db.prepare(
      "UPDATE orders SET deleted_at=? WHERE id=?"
    ).bind(
      now(),
      Number(orderMatch[1])
    ).run();

    return json({ success: true });
  }

  const restoreMatch = path.match(
    /^\/api\/admin\/orders\/(\d+)\/restore$/
  );

  if (restoreMatch && method === "POST") {
    await db.prepare(
      "UPDATE orders SET deleted_at=NULL WHERE id=?"
    ).bind(Number(restoreMatch[1])).run();

    return json({ success: true });
  }

  // العملاء
  if (path === "/api/admin/customers" && method === "GET") {
    const rows = await db.prepare(`
      SELECT * FROM customers
      ORDER BY created_at DESC
    `).all();

    const customers = [];

    for (const c of rows.results || []) {
      const spent = await db.prepare(`
        SELECT COALESCE(SUM(total),0) AS total
        FROM orders
        WHERE phone=?
          AND status='مكتمل'
          AND (deleted_at IS NULL OR deleted_at='')
      `).bind(c.phone).first();

      const pointsRow = await db.prepare(`
        SELECT points FROM loyalty_points WHERE phone=?
      `).bind(c.phone).first();

      c.points = number(pointsRow?.points ?? c.points);
      c.total_spent = money(spent?.total || 0);
      c.tier = await getTier(db, c.total_spent);

      delete c.password_hash;
      customers.push(c);
    }

    return json({ success: true, customers });
  }

  const pointsMatch = path.match(
    /^\/api\/admin\/customers\/(\d+)\/points$/
  );

  if (pointsMatch && method === "POST") {
    const d = await body(req);
    const customerId = Number(pointsMatch[1]);

    const customer = await db.prepare(
      "SELECT * FROM customers WHERE id=?"
    ).bind(customerId).first();

    if (!customer) {
      return error("الزبون غير موجود", 404);
    }

    const points = Math.trunc(number(d.points));

    if (!points) {
      return error("أدخل عدد النقاط");
    }

    const pointsRow = await db.prepare(`
      SELECT points FROM loyalty_points WHERE phone=?
    `).bind(customer.phone).first();

    const currentPoints = number(
      pointsRow?.points ?? customer.points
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

  // الكوبونات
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

  // الإعلانات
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

  if (bannerDelete && method === "DELETE") {
    await db.prepare(
      "DELETE FROM store_banners WHERE id=?"
    ).bind(Number(bannerDelete[1])).run();

    return json({ success: true });
  }

  // إعدادات الإدارة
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
      "free_delivery_enabled",
      "free_delivery_minimum",
      "free_delivery_until",
      "orders_paused",
      "welcome_message",
      "announcement_text",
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

    for (const key of allowed) {
      if (d[key] !== undefined) {
        await setSetting(
          db,
          key,
          text(d[key], 2000)
        );
      }
    }

    return json({ success: true });
  }

  // سجل النقاط
  if (path === "/api/admin/point-logs" && method === "GET") {
    const rows = await db.prepare(`
      SELECT
        id,phone,order_id,points,
        description AS reason,
        description,created_at
      FROM point_transactions
      ORDER BY created_at DESC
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

      return new Response(
        "العاصمة ماركت",
        {
          headers: {
            "Content-Type": "text/plain; charset=utf-8"
          }
        }
      );

    } catch (e) {
      return json({
        success: false,
        message: "حدث خطأ في الخادم",
        detail: String(e?.message || e)
      }, 500);
    }
  }
};
