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

const whatsappNumber = p => {
  let n = String(p || "").replace(/\D/g, "");
  if (n.startsWith("00")) n = n.slice(2);
  if (n.startsWith("0")) n = "218" + n.slice(1);
  if (!n.startsWith("218")) n = "218" + n;
  return n;
};

/* ترميز كلمات السر والرموز */
const b64 = bytes => btoa(String.fromCharCode(...new Uint8Array(bytes)))
  .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

const unb64 = s => Uint8Array.from(
  atob(s.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat((4 - s.length % 4) % 4)),
  c => c.charCodeAt(0)
);

/* ترميز الصور بصيغة Base64 التي يقبلها GitHub */
function arrayBufferToBase64(buffer) {
  const bytes = new Uint8Array(buffer);
  let binary = "";
  const chunkSize = 0x8000;

  for (let i = 0; i < bytes.length; i += chunkSize) {
    binary += String.fromCharCode(
      ...bytes.subarray(i, i + chunkSize)
    );
  }

  return btoa(binary);
}

async function passwordHash(password, salt) {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(password),
    "PBKDF2",
    false,
    ["deriveBits"]
  );

  const actualSalt = salt || crypto.getRandomValues(new Uint8Array(16));

  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2",
    salt: actualSalt,
    iterations: 100000,
    hash: "SHA-256"
  }, key, 256);

  return {
    salt: b64(actualSalt),
    hash: b64(bits)
  };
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

    const data = JSON.parse(
      new TextDecoder().decode(unb64(payload))
    );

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

/* تجهيز قاعدة البيانات دون حذف البيانات القديمة */
async function ensureSchema(DB) {
  const statements = [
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
    )`
  ];

  for (const sql of statements) {
    await DB.prepare(sql).run();
  }

  const columns = await DB.prepare("PRAGMA table_info(orders)").all();
  const names = (columns.results || []).map(c => c.name);

  if (!names.includes("payment_method")) {
    await DB.prepare(
      "ALTER TABLE orders ADD COLUMN payment_method TEXT DEFAULT 'cash'"
    ).run();
  }

  const productColumns = await DB.prepare("PRAGMA table_info(products)").all();
  const productNames = (productColumns.results || []).map(c => c.name);

  if (!productNames.includes("active")) {
    await DB.prepare(
      "ALTER TABLE products ADD COLUMN active INTEGER NOT NULL DEFAULT 1"
    ).run();
  }

  if (!productNames.includes("image_url")) {
    await DB.prepare(
      "ALTER TABLE products ADD COLUMN image_url TEXT DEFAULT ''"
    ).run();
  }

  if (!productNames.includes("stock")) {
    await DB.prepare(
      "ALTER TABLE products ADD COLUMN stock INTEGER NOT NULL DEFAULT 0"
    ).run();
  }
}

async function couponCheck(env, code, subtotal) {
  if (!code) return { discount: 0, coupon: null };

  const c = await env.DB.prepare(
    "SELECT * FROM coupons WHERE code=? AND active=1"
  ).bind(String(code).trim().toUpperCase()).first();

  if (!c) throw new Error("كوبون الخصم غير صحيح");

  if (c.expires_at && new Date(c.expires_at).getTime() < Date.now()) {
    throw new Error("انتهت صلاحية الكوبون");
  }

  if (c.usage_limit > 0 && c.used_count >= c.usage_limit) {
    throw new Error("تم استنفاد استخدام الكوبون");
  }

  if (subtotal < Number(c.min_subtotal || 0)) {
    throw new Error("قيمة الطلب أقل من الحد المطلوب للكوبون");
  }

  let discount = c.discount_type === "percent"
    ? subtotal * Number(c.discount_value) / 100
    : Number(c.discount_value);

  if (c.max_discount > 0) {
    discount = Math.min(discount, Number(c.max_discount));
  }

  discount = Math.min(subtotal, Math.max(0, discount));

  return { discount, coupon: c };
}

async function saveCustomer(DB, data, phone) {
  const existing = await DB.prepare(
    "SELECT id FROM customers WHERE phone=? ORDER BY id DESC LIMIT 1"
  ).bind(phone).first();

  if (existing) {
    await DB.prepare(`UPDATE customers SET
      name=?,area=?,address=?,landmark=? WHERE id=?`)
      .bind(
        data.name || "عميل",
        data.area || "",
        data.address || "",
        data.landmark || "",
        existing.id
      ).run();
  } else {
    await DB.prepare(`INSERT INTO customers
      (name,phone,area,address,landmark)
      VALUES(?,?,?,?,?)`)
      .bind(
        data.name || "عميل",
        phone,
        data.area || "",
        data.address || "",
        data.landmark || ""
      ).run();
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

      /* إعدادات المتجر */
      if (path === "/api/config" && request.method === "GET") {
        return json({
          storeName: env.STORE_NAME || "العاصمة ماركت - ليبيا",
          whatsapp: whatsappNumber(env.WHATSAPP_NUMBER || "0945000537"),
          currency: env.CURRENCY || "د.ل",
          deliveryFee: Number(env.DELIVERY_FEE || 15),
          freeDeliveryMinimum: Number(env.FREE_DELIVERY_MINIMUM || 50),
          freeDeliveryEnabled: env.FREE_DELIVERY_ENABLED === "true"
        });
      }

      /* إنشاء حساب عميل */
      if (path === "/api/auth/register" && request.method === "POST") {
        const d = await body(request);
        const phone = cleanPhone(d.phone);
        const password = String(d.password || "");

        if (phone.length < 8 || !password) {
          return json({
            error: "أدخل رقم الهاتف وكلمة السر"
          }, 400);
        }

        if (!env.AUTH_SECRET) {
          return json({
            error: "إعداد AUTH_SECRET غير موجود"
          }, 500);
        }

        const existing = await env.DB.prepare(
          "SELECT phone FROM customer_accounts WHERE phone=?"
        ).bind(phone).first();

        if (existing) {
          return json({
            error: "هذا الرقم مسجل مسبقاً، سجل دخولك"
          }, 409);
        }

        const hashed = await passwordHash(password);

        await env.DB.prepare(`INSERT INTO customer_accounts
          (phone,password_hash,password_salt,name,area,address,landmark,points)
          VALUES(?,?,?,?,?,?,?,0)`)
          .bind(
            phone,
            hashed.hash,
            hashed.salt,
            "عميل",
            "",
            "",
            ""
          ).run();

        await saveCustomer(env.DB, {
          name: "عميل"
        }, phone);

        return json({
          ok: true,
          message: "تم تسجيلك بنجاح",
          token: await createToken(phone, env),
          user: {
            phone,
            name: "عميل",
            area: "",
            address: "",
            landmark: "",
            points: 0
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

        if (!user) {
          return json({ error: "رقم الهاتف غير مسجل" }, 404);
        }

        const result = await passwordHash(
          password,
          unb64(user.password_salt)
        );

        if (result.hash !== user.password_hash) {
          return json({ error: "كلمة السر غير صحيحة" }, 401);
        }

        return json({
          ok: true,
          token: await createToken(phone, env),
          user: {
            phone: user.phone,
            name: user.name,
            area: user.area,
            address: user.address,
            landmark: user.landmark,
            points: user.points
          }
        });
      }

      /* بيانات الحساب */
      if (path === "/api/auth/me" && request.method === "GET") {
        const auth = await getUser(request, env);

        if (!auth) {
          return json({ error: "سجل الدخول أولاً" }, 401);
        }

        const user = await env.DB.prepare(`
          SELECT phone,name,area,address,landmark,points
          FROM customer_accounts WHERE phone=?
        `).bind(auth.phone).first();

        return user
          ? json({ ok: true, user })
          : json({ error: "الحساب غير موجود" }, 404);
      }

      /* تعديل بيانات الحساب */
      if (path === "/api/auth/profile" && request.method === "PUT") {
        const auth = await getUser(request, env);

        if (!auth) {
          return json({ error: "سجل الدخول أولاً" }, 401);
        }

        const d = await body(request);

        await env.DB.prepare(`UPDATE customer_accounts
          SET name=?,area=?,address=?,landmark=?
          WHERE phone=?`)
          .bind(
            d.name || "عميل",
            d.area || "",
            d.address || "",
            d.landmark || "",
            auth.phone
          ).run();

        await saveCustomer(env.DB, d, auth.phone);

        return json({
          ok: true,
          message: "تم تحديث بياناتك"
        });
      }

      /* تغيير كلمة مرور العميل */
      if (path === "/api/auth/password" && request.method === "PUT") {
        const auth = await getUser(request, env);

        if (!auth) {
          return json({ error: "سجل الدخول أولاً" }, 401);
        }

        const d = await body(request);
        const password = String(d.password || "");

        if (!password) {
          return json({ error: "أدخل كلمة السر الجديدة" }, 400);
        }

        const hashed = await passwordHash(password);

        await env.DB.prepare(`UPDATE customer_accounts
          SET password_hash=?,password_salt=?
          WHERE phone=?`)
          .bind(hashed.hash, hashed.salt, auth.phone).run();

        return json({
          ok: true,
          message: "تم تغيير كلمة السر"
        });
      }

      /* عرض المنتجات */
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

      /* أقسام المنتجات */
      if (path === "/api/categories" && request.method === "GET") {
        const { results } = await env.DB.prepare(
          "SELECT DISTINCT category FROM products WHERE active=1 ORDER BY category"
        ).all();

        return json([
          "الكل",
          ...(results || []).map(x => x.category)
        ]);
      }

      /* فحص كوبون */
      if (path === "/api/coupons/check" && request.method === "POST") {
        const auth = await getUser(request, env);

        if (!auth) {
          return json({ error: "سجل الدخول أولاً" }, 401);
        }

        const d = await body(request);

        try {
          const result = await couponCheck(
            env,
            d.code,
            Number(d.subtotal || 0)
          );

          return json({
            ok: true,
            discount: result.discount,
            message: "تم تطبيق الكوبون بنجاح"
          });
        } catch (e) {
          return json({ error: e.message }, 400);
        }
      }

      /* إنشاء طلب */
      if (path === "/api/orders" && request.method === "POST") {
        const auth = await getUser(request, env);

        if (!auth) {
          return json({
            error: "سجل الدخول قبل إتمام الطلب"
          }, 401);
        }

        const data = await body(request);

        if (!data.phone || !data.address ||
            !Array.isArray(data.items) || !data.items.length) {
          return json({
            error: "أدخل الهاتف والعنوان وأضف منتجات للسلة"
          }, 400);
        }

        if (cleanPhone(data.phone) !== auth.phone) {
          return json({
            error: "رقم الهاتف لا يطابق الحساب المسجل"
          }, 403);
        }

        const paymentMethod = String(data.payment_method || "");

        if (!["cash", "services"].includes(paymentMethod)) {
          return json({
            error: "اختر طريقة الدفع: كاش أو خدمات"
          }, 400);
        }

        const account = await env.DB.prepare(
          "SELECT * FROM customer_accounts WHERE phone=?"
        ).bind(auth.phone).first();

        if (!account) {
          return json({ error: "الحساب غير موجود" }, 404);
        }

        const customerName = data.name || account.name || "عميل";

        let subtotal = 0;
        const items = [];

        for (const item of data.items) {
          const product = await env.DB.prepare(
            "SELECT id,name,price,stock FROM products WHERE id=? AND active=1"
          ).bind(Number(item.id)).first();

          const qty = Math.max(
            1,
            Math.min(999, Number(item.quantity) || 1)
          );

          if (!product) {
            return json({
              error: "أحد المنتجات لم يعد متاحاً"
            }, 400);
          }

          if (product.stock > 0 && qty > product.stock) {
            return json({
              error: `الكمية غير متوفرة للمنتج: ${product.name}`
            }, 400);
          }

          subtotal += Number(product.price) * qty;

          items.push({
            id: product.id,
            name: product.name,
            price: Number(product.price),
            quantity: qty
          });
        }

        let discount = 0;
        let coupon = null;

        if (data.coupon) {
          try {
            const checked = await couponCheck(
              env,
              data.coupon,
              subtotal
            );

            discount = checked.discount;
            coupon = checked.coupon;
          } catch (e) {
            return json({ error: e.message }, 400);
          }
        }

        const freeOn = env.FREE_DELIVERY_ENABLED === "true";
        const threshold = Number(env.FREE_DELIVERY_MINIMUM || 50);

        const fee = data.fulfillment === "pickup" ||
          (freeOn && subtotal >= threshold)
          ? 0
          : Number(env.DELIVERY_FEE || 15);

        const total = Math.max(0, subtotal - discount) + fee;

        const result = await env.DB.prepare(`INSERT INTO orders
          (customer_name,phone,area,address,landmark,fulfillment,notes,
           subtotal,delivery_fee,total,items_json,payment_method)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`)
          .bind(
            customerName,
            auth.phone,
            data.area || account.area || "",
            data.address,
            data.landmark || "",
            data.fulfillment || "delivery",
            data.notes || "",
            subtotal,
            fee,
            total,
            JSON.stringify(items),
            paymentMethod
          ).run();

        const orderId = result.meta.last_row_id;

        await saveCustomer(env.DB, {
          name: customerName,
          area: data.area || "",
          address: data.address,
          landmark: data.landmark || ""
        }, auth.phone);

        const earnedPoints = Math.floor(total / 10);

        await env.DB.prepare(`UPDATE customer_accounts
          SET name=?,area=?,address=?,landmark=?,points=points+?
          WHERE phone=?`)
          .bind(
            customerName,
            data.area || "",
            data.address,
            data.landmark || "",
            earnedPoints,
            auth.phone
          ).run();

        await env.DB.prepare(`
          INSERT INTO loyalty_points (phone,points)
          VALUES(?,?)
          ON CONFLICT(phone) DO UPDATE SET points=excluded.points
        `).bind(
          auth.phone,
          Number(account.points || 0) + earnedPoints
        ).run();

        await env.DB.prepare(`INSERT INTO point_transactions
          (phone,order_id,points,description)
          VALUES(?,?,?,?)`)
          .bind(
            auth.phone,
            orderId,
            earnedPoints,
            "نقاط الطلب"
          ).run();

        if (coupon) {
          await env.DB.prepare(
            "UPDATE coupons SET used_count=used_count+1 WHERE code=?"
          ).bind(coupon.code).run();
        }

        await env.DB.prepare(`INSERT INTO order_extras
          (order_id,coupon_code,discount,earned_points)
          VALUES(?,?,?,?)`)
          .bind(
            orderId,
            coupon?.code || "",
            discount,
            earnedPoints
          ).run();

        return json({
          ok: true,
          orderId,
          subtotal,
          discount,
          deliveryFee: fee,
          total,
          earnedPoints,
          paymentMethod,
          paymentMethodLabel: paymentMethod === "cash" ? "كاش" : "خدمات",
          whatsapp: whatsappNumber(env.WHATSAPP_NUMBER || "0945000537"),
          message: "تم تسجيل طلبك. يرجى إرساله عبر واتساب لتأكيده."
        }, 201);
      }

      /* نقاط العميل */
      if (path === "/api/account/points" && request.method === "GET") {
        const auth = await getUser(request, env);

        if (!auth) {
          return json({ error: "سجل الدخول أولاً" }, 401);
        }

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

      /* عرض الصور القديمة من R2 إذا كان مربوطاً */
      if (path.startsWith("/images/") && request.method === "GET") {
        if (!env.IMAGES) {
          return json({ error: "الصورة القديمة غير متاحة في R2" }, 503);
        }

        const key = decodeURIComponent(path.slice("/images/".length));
        const object = await env.IMAGES.get(key);

        if (!object) {
          return json({ error: "الصورة غير موجودة" }, 404);
        }

        const headers = new Headers(cors);
        object.writeHttpMetadata(headers);
        headers.set("Cache-Control", "public, max-age=31536000");
        headers.set("ETag", object.httpEtag);

        return new Response(object.body, { headers });
      }

      /* لوحة الإدارة */
      if (path.startsWith("/api/admin/")) {
        if (!(await adminOK(request, env))) {
          return json({
            error: "غير مصرح. تحقق من رمز الإدارة."
          }, 401);
        }

        /* الطلبات */
        if (path === "/api/admin/orders" && request.method === "GET") {
          const { results } = await env.DB.prepare(
            "SELECT * FROM orders ORDER BY id DESC LIMIT 300"
          ).all();

          return json((results || []).map(o => {
            let items = [];

            try {
              items = JSON.parse(o.items_json || "[]");
            } catch {}

            return {
              ...o,
              items,
              payment_method_label:
                o.payment_method === "services" ? "خدمات" : "كاش"
            };
          }));
        }

        /* البحث وعرض المنتجات */
        if (path === "/api/admin/products" && request.method === "GET") {
          const q = (url.searchParams.get("q") || "").trim();

          let sql = "SELECT * FROM products";
          const args = [];

          if (q) {
            sql += " WHERE name LIKE ? OR category LIKE ? OR description LIKE ?";
            args.push(`%${q}%`, `%${q}%`, `%${q}%`);
          }

          sql += " ORDER BY id DESC";

          const { results } = await env.DB.prepare(sql).bind(...args).all();

          return json(results || []);
        }

        /* إضافة منتج */
        if (path === "/api/admin/products" && request.method === "POST") {
          const d = await body(request);

          if (!d.name || !Number.isFinite(Number(d.price)) || Number(d.price) < 0) {
            return json({
              error: "اسم المنتج والسعر مطلوبان"
            }, 400);
          }

          const r = await env.DB.prepare(`INSERT INTO products
            (name,description,category,price,old_price,image_url,stock,
             is_offer,is_best_seller,active)
            VALUES(?,?,?,?,?,?,?,?,?,1)`)
            .bind(
              d.name,
              d.description || "",
              d.category || "عام",
              Number(d.price),
              d.old_price ? Number(d.old_price) : null,
              d.image_url || "",
              Number(d.stock || 0),
              d.is_offer ? 1 : 0,
              d.is_best_seller ? 1 : 0
            ).run();

          return json({
            ok: true,
            id: r.meta.last_row_id
          }, 201);
        }

        /* تعديل منتج */
        if (path.startsWith("/api/admin/products/") && request.method === "PUT") {
          const id = Number(path.split("/").pop());
          const d = await body(request);

          if (!Number.isInteger(id) || id <= 0) {
            return json({ error: "رقم الصنف غير صحيح" }, 400);
          }

          if (!d.name || !Number.isFinite(Number(d.price)) || Number(d.price) < 0) {
            return json({ error: "اسم المنتج والسعر مطلوبان" }, 400);
          }

          const existing = await env.DB.prepare(
            "SELECT id FROM products WHERE id=?"
          ).bind(id).first();

          if (!existing) {
            return json({ error: "الصنف غير موجود" }, 404);
          }

          await env.DB.prepare(`UPDATE products SET
            name=?,description=?,category=?,price=?,
            old_price=?,image_url=?,stock=?,
            is_offer=?,is_best_seller=?,active=?
            WHERE id=?`)
            .bind(
              d.name,
              d.description || "",
              d.category || "عام",
              Number(d.price),
              d.old_price ? Number(d.old_price) : null,
              d.image_url || "",
              Number(d.stock || 0),
              d.is_offer ? 1 : 0,
              d.is_best_seller ? 1 : 0,
              d.active === false ? 0 : 1,
              id
            ).run();

          return json({
            ok: true,
            message: "تم تعديل الصنف بنجاح",
            id
          });
        }

        /* إخفاء منتج دون حذفه */
        if (path.startsWith("/api/admin/products/") && request.method === "DELETE") {
          const id = Number(path.split("/").pop());

          if (!Number.isInteger(id) || id <= 0) {
            return json({ error: "رقم الصنف غير صحيح" }, 400);
          }

          await env.DB.prepare(
            "UPDATE products SET active=0 WHERE id=?"
          ).bind(id).run();

          return json({
            ok: true,
            message: "تم إخفاء الصنف"
          });
        }

        /* رفع صورة منتج إلى GitHub */
        if (path === "/api/admin/images" && request.method === "POST") {
          if (!env.GITHUB_TOKEN || !env.GITHUB_REPO) {
            return json({
              error: "إعدادات GitHub غير مكتملة"
            }, 503);
          }

          const form = await request.formData();
          const file = form.get("image");

          if (!file || typeof file.arrayBuffer !== "function") {
            return json({ error: "اختر صورة أولاً" }, 400);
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
              error: "صيغة الصورة غير مدعومة. استخدم JPG أو PNG أو WEBP أو GIF"
            }, 400);
          }

          if (file.size > 5 * 1024 * 1024) {
            return json({
              error: "حجم الصورة يجب ألا يتجاوز 5 ميجابايت"
            }, 400);
          }

          const repo = String(env.GITHUB_REPO).trim();

          if (!/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(repo)) {
            return json({
              error: "قيمة GITHUB_REPO غير صحيحة"
            }, 500);
          }

          const imagePath =
            `public/uploads/products/${crypto.randomUUID()}.${ext}`;

          const content = arrayBufferToBase64(
            await file.arrayBuffer()
          );

          const apiPath = imagePath
            .split("/")
            .map(encodeURIComponent)
            .join("/");

          const githubResponse = await fetch(
            `https://api.github.com/repos/${repo}/contents/${apiPath}`,
            {
              method: "PUT",
              headers: {
                "Authorization": `Bearer ${env.GITHUB_TOKEN}`,
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "asima-market-libya",
                "Content-Type": "application/json"
              },
              body: JSON.stringify({
                message: "Upload product image",
                content,
                branch: "main"
              })
            }
          );

          if (!githubResponse.ok) {
            const errorText = await githubResponse.text();

            return json({
              error: "فشل رفع الصورة إلى GitHub",
              detail: errorText.slice(0, 500)
            }, 502);
          }

          return json({
            ok: true,
            image_url:
              `https://raw.githubusercontent.com/${repo}/main/${imagePath}`
          }, 201);
        }

        /* عرض العملاء */
        if (path === "/api/admin/customers" && request.method === "GET") {
          const { results } = await env.DB.prepare(`
            SELECT
              a.phone,
              a.name,
              a.area,
              a.address,
              a.landmark,
              a.points,
              a.created_at,
              (SELECT COUNT(*) FROM orders o WHERE o.phone=a.phone) AS orders_count
            FROM customer_accounts a
            ORDER BY a.created_at DESC
          `).all();

          return json(results || []);
        }

        /* إعادة تعيين كلمة سر عميل */
        if (path.startsWith("/api/admin/customers/") &&
            path.endsWith("/password") &&
            request.method === "PUT") {

          const parts = path.split("/");
          const phone = decodeURIComponent(parts[4] || "");
          const d = await body(request);
          const password = String(d.password || "");

          if (!phone || !password) {
            return json({
              error: "أدخل رقم العميل وكلمة السر الجديدة"
            }, 400);
          }

          const user = await env.DB.prepare(
            "SELECT phone FROM customer_accounts WHERE phone=?"
          ).bind(phone).first();

          if (!user) {
            return json({ error: "العميل غير موجود" }, 404);
          }

          const hashed = await passwordHash(password);

          await env.DB.prepare(`UPDATE customer_accounts
            SET password_hash=?,password_salt=?
            WHERE phone=?`)
            .bind(hashed.hash, hashed.salt, phone).run();

          return json({
            ok: true,
            message: "تم تغيير كلمة سر العميل"
          });
        }

        /* تحديث حالة الطلب */
        if (path.startsWith("/api/admin/orders/") && request.method === "PUT") {
          const id = Number(path.split("/").pop());
          const d = await body(request);

          const allowed = [
            "جديد",
            "قيد التجهيز",
            "في الطريق",
            "مكتمل",
            "ملغي"
          ];

          if (!Number.isInteger(id) || id <= 0) {
            return json({ error: "رقم الطلب غير صحيح" }, 400);
          }

          if (!allowed.includes(d.status)) {
            return json({ error: "حالة الطلب غير صحيحة" }, 400);
          }

          await env.DB.prepare(
            "UPDATE orders SET status=? WHERE id=?"
          ).bind(d.status, id).run();

          return json({ ok: true });
        }

        /* إحصائيات */
        if (path === "/api/admin/stats" && request.method === "GET") {
          const [orders, sales, products] = await Promise.all([
            env.DB.prepare(
              "SELECT COUNT(*) AS n FROM orders"
            ).first(),

            env.DB.prepare(
              "SELECT COALESCE(SUM(total),0) AS n FROM orders WHERE status!='ملغي'"
            ).first(),

            env.DB.prepare(
              "SELECT COUNT(*) AS n FROM products WHERE active=1"
            ).first()
          ]);

          return json({
            orders: orders.n,
            sales: sales.n,
            products: products.n
          });
        }

        /* إنشاء كوبون */
        if (path === "/api/admin/coupons" && request.method === "POST") {
          const d = await body(request);

          if (!d.code || !Number(d.discount_value)) {
            return json({
              error: "رمز الكوبون وقيمة الخصم مطلوبان"
            }, 400);
          }

          await env.DB.prepare(`INSERT INTO coupons
            (code,discount_type,discount_value,min_subtotal,max_discount,
             usage_limit,active,expires_at)
            VALUES(?,?,?,?,?,?,1,?)`)
            .bind(
              String(d.code).trim().toUpperCase(),
              d.discount_type === "percent" ? "percent" : "fixed",
              Number(d.discount_value),
              Number(d.min_subtotal || 0),
              Number(d.max_discount || 0),
              Number(d.usage_limit || 0),
              d.expires_at || null
            ).run();

          return json({ ok: true }, 201);
        }

        /* عرض الكوبونات */
        if (path === "/api/admin/coupons" && request.method === "GET") {
          const { results } = await env.DB.prepare(
            "SELECT * FROM coupons ORDER BY id DESC"
          ).all();

          return json(results || []);
        }
      }

      if (env.ASSETS) {
        return env.ASSETS.fetch(request);
      }

      return json({ error: "المسار غير موجود" }, 404);

    } catch (e) {
      return json({
        error: "حدث خطأ في الخادم",
        detail: String(e?.message || e)
      }, 500);
    }
  }
};
