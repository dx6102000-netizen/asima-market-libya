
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

const id = () => crypto.randomUUID();
const time = () => new Date().toISOString();
const str = (v, n = 500) => String(v ?? "").trim().slice(0, n);
const num = v => Number.isFinite(Number(v)) ? Number(v) : 0;
const money = v => Math.round(num(v) * 100) / 100;

async function readBody(req) {
  try { return await req.json(); }
  catch { return {}; }
}

async function passwordHash(password) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(password),
    "PBKDF2", false, ["deriveBits"]
  );
  const bits = await crypto.subtle.deriveBits({
    name: "PBKDF2", salt, iterations: 120000, hash: "SHA-256"
  }, key, 256);
  return "p2:" + btoa(String.fromCharCode(...salt)) + ":" +
    btoa(String.fromCharCode(...new Uint8Array(bits)));
}

async function passwordCheck(password, stored) {
  try {
    const [tag, saltText, hashText] = stored.split(":");
    if (tag !== "p2") return false;
    const salt = Uint8Array.from(atob(saltText), c => c.charCodeAt(0));
    const key = await crypto.subtle.importKey(
      "raw", new TextEncoder().encode(password),
      "PBKDF2", false, ["deriveBits"]
    );
    const bits = await crypto.subtle.deriveBits({
      name: "PBKDF2", salt, iterations: 120000, hash: "SHA-256"
    }, key, 256);
    return btoa(String.fromCharCode(...new Uint8Array(bits))) === hashText;
  } catch {
    return false;
  }
}

const b64 = value => btoa(unescape(encodeURIComponent(JSON.stringify(value))))
  .replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");

const un64 = value => JSON.parse(decodeURIComponent(escape(atob(
  value.replace(/-/g, "+").replace(/_/g, "/") +
  "=".repeat((4 - value.length % 4) % 4)
))));

async function makeToken(payload, secret) {
  const a = b64({ alg: "HS256", typ: "JWT" });
  const b = b64({ ...payload, exp: Date.now() + 7 * 86400000 });
  const content = a + "." + b;
  const key = await crypto.subtle.importKey(
    "raw", new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );
  const signature = await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(content)
  );
  const c = btoa(String.fromCharCode(...new Uint8Array(signature)))
    .replace(/=/g, "").replace(/\+/g, "-").replace(/\//g, "_");
  return content + "." + c;
}

async function getUser(req, env) {
  try {
    const token = req.headers.get("Authorization")?.replace(/^Bearer\s+/i, "");
    if (!token || !env.JWT_SECRET) return null;
    const parts = token.split(".");
    if (parts.length !== 3) return null;

    const key = await crypto.subtle.importKey(
      "raw", new TextEncoder().encode(env.JWT_SECRET),
      { name: "HMAC", hash: "SHA-256" }, false, ["verify"]
    );
    const signature = Uint8Array.from(atob(
      parts[2].replace(/-/g, "+").replace(/_/g, "/") +
      "=".repeat((4 - parts[2].length % 4) % 4)
    ), c => c.charCodeAt(0));

    const valid = await crypto.subtle.verify(
      "HMAC", key, signature,
      new TextEncoder().encode(parts[0] + "." + parts[1])
    );
    if (!valid) return null;

    const payload = un64(parts[1]);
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

async function setting(db, key, fallback = "") {
  const row = await db.prepare(
    "SELECT value FROM settings WHERE key=?"
  ).bind(key).first();
  return row ? row.value : fallback;
}

async function saveSetting(db, key, value) {
  return db.prepare(`
    INSERT INTO settings(key,value) VALUES(?,?)
    ON CONFLICT(key) DO UPDATE SET value=excluded.value
  `).bind(key, String(value)).run();
}

async function tier(db, spent) {
  const bronze = num(await setting(db, "tier_bronze", "500"));
  const silver = num(await setting(db, "tier_silver", "2000"));
  const gold = num(await setting(db, "tier_gold", "5000"));
  if (spent >= gold) return "ذهبي";
  if (spent >= silver) return "فضي";
  if (spent >= bronze) return "برونزي";
  return "عادي";
}

async function publicSettings(db) {
  const rows = await db.prepare(
    "SELECT key,value FROM settings"
  ).all();
  const all = {};
  for (const row of rows.results || []) all[row.key] = row.value;
  return all;
}

async function api(req, env, url) {
  const db = env.DB;
  const path = url.pathname.replace(/\/+$/, "") || "/";
  const method = req.method;

  if (path === "/api/health" && method === "GET") {
    return json({ success: true, service: "Asima Market", database: "connected" });
  }

  // دخول الإدارة
  if (path === "/api/admin/login" && method === "POST") {
    const d = await readBody(req);
    if (!env.ADMIN_PASSWORD || !env.JWT_SECRET)
      return error("إعداد ADMIN_PASSWORD و JWT_SECRET مطلوب", 500);
    if (String(d.password || "") !== env.ADMIN_PASSWORD)
      return error("كلمة المرور غير صحيحة", 401);

    const token = await makeToken({ role: "admin" }, env.JWT_SECRET);
    return json({ success: true, token });
  }

  // إنشاء حساب زبون
  if (path === "/api/customer/register" && method === "POST") {
    const d = await readBody(req);
    const name = str(d.name, 100);
    const phone = str(d.phone, 30);
    const password = String(d.password || "");

    if (!name || !phone || password.length < 6)
      return error("أدخل الاسم والهاتف وكلمة مرور لا تقل عن 6 أحرف");

    const exists = await db.prepare(
      "SELECT id FROM customers WHERE phone=?"
    ).bind(phone).first();
    if (exists) return error("رقم الهاتف مسجل من قبل");

    const customerId = id();
    const hash = await passwordHash(password);
    await db.prepare(`
      INSERT INTO customers
      (id,name,phone,email,address,password_hash,created_at)
      VALUES(?,?,?,?,?,?,?)
    `).bind(
      customerId, name, phone, str(d.email,120),
      str(d.address,300), hash, time()
    ).run();

    const token = await makeToken(
      { role: "customer", id: customerId }, env.JWT_SECRET
    );
    return json({ success: true, token });
  }

  // دخول الزبون
  if (path === "/api/customer/login" && method === "POST") {
    const d = await readBody(req);
    const customer = await db.prepare(
      "SELECT * FROM customers WHERE phone=? AND active=1"
    ).bind(str(d.phone,30)).first();

    if (!customer || !(await passwordCheck(
      String(d.password || ""), customer.password_hash
    ))) return error("رقم الهاتف أو كلمة المرور غير صحيحة", 401);

    const token = await makeToken(
      { role: "customer", id: customer.id }, env.JWT_SECRET
    );
    delete customer.password_hash;
    return json({ success: true, token, customer });
  }

  // المنتجات العامة
  if (path === "/api/products" && method === "GET") {
    const rows = await db.prepare(
      "SELECT * FROM products WHERE active=1 ORDER BY featured DESC,created_at DESC"
    ).all();
    return json({ success: true, products: rows.results || [] });
  }

  if (path === "/api/categories" && method === "GET") {
    const rows = await db.prepare(
      "SELECT * FROM categories WHERE active=1 ORDER BY sort_order,name"
    ).all();
    return json({ success: true, categories: rows.results || [] });
  }

  if (path === "/api/banners" && method === "GET") {
    const rows = await db.prepare(
      "SELECT * FROM banners WHERE active=1 ORDER BY sort_order"
    ).all();
    return json({ success: true, banners: rows.results || [] });
  }

  if (path === "/api/settings/public" && method === "GET") {
    const all = await publicSettings(db);
    const allowed = [
      "store_name","store_phone","store_address","delivery_fee",
      "free_delivery","free_delivery_until","orders_paused",
      "welcome_message"
    ];
    const result = {};
    for (const key of allowed) result[key] = all[key] || "";
    return json({ success: true, settings: result });
  }

  // حساب الزبون
  if (path === "/api/customer/me" && method === "GET") {
    const user = await customerOnly(req, env);
    if (!user) return error("سجل دخولك أولاً", 401);

    const c = await db.prepare(`
      SELECT id,name,phone,email,address,points,total_spent,created_at
      FROM customers WHERE id=?
    `).bind(user.id).first();

    if (!c) return error("الحساب غير موجود", 404);
    c.tier = await tier(db, num(c.total_spent));
    return json({ success: true, customer: c });
  }

  if (path === "/api/customer/orders" && method === "GET") {
    const user = await customerOnly(req, env);
    if (!user) return error("سجل دخولك أولاً", 401);
    const rows = await db.prepare(
      "SELECT * FROM orders WHERE customer_id=? AND deleted=0 ORDER BY created_at DESC"
    ).bind(user.id).all();
    return json({ success: true, orders: rows.results || [] });
  }

  if (path === "/api/customer/profile" && method === "PATCH") {
    const user = await customerOnly(req, env);
    if (!user) return error("سجل دخولك أولاً", 401);
    const d = await readBody(req);
    await db.prepare(`
      UPDATE customers SET name=?,email=?,address=? WHERE id=?
    `).bind(
      str(d.name,100), str(d.email,120),
      str(d.address,300), user.id
    ).run();
    return json({ success: true });
  }

  // فحص الكوبون
  if (path === "/api/coupons/check" && method === "POST") {
    const d = await readBody(req);
    const code = str(d.code,50).toUpperCase();
    const c = await db.prepare(
      "SELECT * FROM coupons WHERE code=? AND active=1"
    ).bind(code).first();

    if (!c) return error("الكوبون غير صالح");
    if (c.expires_at && c.expires_at < time()) return error("انتهت صلاحية الكوبون");
    if (c.max_uses > 0 && c.used_count >= c.max_uses)
      return error("وصل الكوبون للحد الأقصى من الاستخدام");

    const subtotal = money(d.subtotal);
    if (subtotal < num(c.min_order)) return error("الطلب أقل من الحد الأدنى للكوبون");

    const discount = c.type === "percent"
      ? money(subtotal * num(c.value) / 100)
      : Math.min(subtotal, num(c.value));

    return json({ success: true, code, discount });
  }

  // إنشاء طلب جديد
  if (path === "/api/orders" && method === "POST") {
    if (await setting(db, "orders_paused", "0") === "1")
      return error("استقبال الطلبات متوقف مؤقتاً", 403);

    const d = await readBody(req);
    const items = Array.isArray(d.items) ? d.items : [];
    if (!items.length) return error("السلة فارغة");

    const customerName = str(d.customer_name || d.name,100);
    const phone = str(d.phone,30);
    const address = str(d.address,300);
    if (!customerName || !phone || !address)
      return error("أدخل الاسم ورقم الهاتف والعنوان");

    const user = await customerOnly(req, env);
    const customer = user
      ? await db.prepare("SELECT * FROM customers WHERE id=? AND active=1")
          .bind(user.id).first()
      : null;

    const normalized = [];
    let subtotal = 0;

    for (const item of items) {
      const productId = str(item.product_id || item.id,80);
      const quantity = Math.floor(num(item.quantity));
      if (!productId || quantity < 1 || quantity > 100)
        return error("بيانات أحد المنتجات غير صحيحة");

      const p = await db.prepare(
        "SELECT * FROM products WHERE id=? AND active=1"
      ).bind(productId).first();

      if (!p) return error("أحد المنتجات غير متوفر");
      if (quantity > num(p.stock))
        return error("الكمية غير متوفرة للمنتج: " + p.name);

      const line = money(num(p.price) * quantity);
      subtotal += line;
      normalized.push({ ...p, quantity, line });
    }

    subtotal = money(subtotal);
    let discount = 0;
    let couponCode = "";

    if (d.coupon_code) {
      couponCode = str(d.coupon_code,50).toUpperCase();
      const c = await db.prepare(
        "SELECT * FROM coupons WHERE code=? AND active=1"
      ).bind(couponCode).first();

      if (!c || (c.expires_at && c.expires_at < time()) ||
          (c.max_uses > 0 && c.used_count >= c.max_uses) ||
          subtotal < num(c.min_order))
        return error("الكوبون غير صالح لهذا الطلب");

      discount = c.type === "percent"
        ? money(subtotal * num(c.value) / 100)
        : Math.min(subtotal, num(c.value));
    }

    let pointsUsed = 0;
    if (customer && d.use_points) {
      const minimum = Math.max(1, num(
        await setting(db, "points_redeem_min", "100")
      ));
      pointsUsed = Math.floor(Math.min(
        num(customer.points),
        num(d.points_to_use || customer.points)
      ) / minimum) * minimum;

      if (pointsUsed >= minimum) {
        const rate = num(await setting(db, "points_discount_rate", "5"));
        discount += money(pointsUsed / minimum * rate);
      } else {
        pointsUsed = 0;
      }
    }

    discount = Math.min(subtotal, money(discount));
    let delivery = money(await setting(db, "delivery_fee", "0"));
    const free = await setting(db, "free_delivery", "0");
    const until = await setting(db, "free_delivery_until", "");
    if (free === "1" && (!until || until >= time())) delivery = 0;

    const total = Math.max(0, money(subtotal - discount + delivery));
    const orderId = id();
    const orderNumber = "AS-" + Date.now().toString().slice(-9);
    const created = time();

    const statements = [
      db.prepare(`
        INSERT INTO orders
        (id,order_number,customer_id,customer_name,phone,address,notes,
         subtotal,discount,delivery_fee,total,status,payment_method,
         coupon_code,points_used,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,'pending',?,?,?,?,?)
      `).bind(
        orderId, orderNumber, customer?.id || null,
        customerName, phone, address, str(d.notes,1000),
        subtotal, discount, delivery, total,
        str(d.payment_method || "cash",40), couponCode,
        pointsUsed, created, created
      )
    ];

    for (const item of normalized) {
      statements.push(db.prepare(`
        INSERT INTO order_items
        (id,order_id,product_id,product_name,price,quantity,line_total)
        VALUES(?,?,?,?,?,?,?)
      `).bind(
        id(), orderId, item.id, item.name,
        item.price, item.quantity, item.line
      ));

      statements.push(db.prepare(`
        UPDATE products SET stock=stock-?,updated_at=?
        WHERE id=? AND stock>=?
      `).bind(item.quantity, created, item.id, item.quantity));
    }

    if (couponCode) {
      statements.push(db.prepare(`
        UPDATE coupons SET used_count=used_count+1
        WHERE code=? AND active=1
      `).bind(couponCode));
    }

    if (customer && pointsUsed > 0) {
      statements.push(db.prepare(
        "UPDATE customers SET points=points-? WHERE id=? AND points>=?"
      ).bind(pointsUsed, customer.id, pointsUsed));

      statements.push(db.prepare(`
        INSERT INTO point_logs(id,customer_id,order_id,points,reason,created_at)
        VALUES(?,?,?,?,?,?)
      `).bind(id(), customer.id, orderId, -pointsUsed, "استبدال نقاط", created));
    }

    await db.batch(statements);

    return json({
      success: true,
      message: "تم استلام طلبك",
      order: {
        id: orderId, order_number: orderNumber,
        subtotal, discount, delivery_fee: delivery, total
      }
    }, 201);
  }

  // حماية بقية المسارات
  const admin = await adminOnly(req, env);
  if (!admin) return error("غير مصرح لك بالدخول", 401);

  // لوحة الإحصائيات
  if (path === "/api/admin/dashboard" && method === "GET") {
    const products = await db.prepare(
      "SELECT COUNT(*) n FROM products WHERE active=1"
    ).first();
    const customers = await db.prepare(
      "SELECT COUNT(*) n FROM customers WHERE active=1"
    ).first();
    const orders = await db.prepare(
      "SELECT COUNT(*) n FROM orders WHERE deleted=0"
    ).first();
    const pending = await db.prepare(
      "SELECT COUNT(*) n FROM orders WHERE deleted=0 AND status='pending'"
    ).first();
    const sales = await db.prepare(
      "SELECT COALESCE(SUM(total),0) n FROM orders WHERE deleted=0 AND status='completed'"
    ).first();

    return json({ success: true, stats: {
      products: products.n,
      customers: customers.n,
      orders: orders.n,
      pending_orders: pending.n,
      completed_sales: money(sales.n)
    }});
  }

  // إدارة المنتجات
  if (path === "/api/admin/products" && method === "GET") {
    const rows = await db.prepare(
      "SELECT * FROM products ORDER BY created_at DESC"
    ).all();
    return json({ success: true, products: rows.results || [] });
  }

  if (path === "/api/admin/products" &&
      ["POST","PUT"].includes(method)) {
    const d = await readBody(req);
    const productId = str(d.id,80) || id();
    const name = str(d.name,150);
    const price = money(d.price);
    if (!name || price < 0) return error("اسم المنتج والسعر مطلوبان");

    const exists = await db.prepare(
      "SELECT id FROM products WHERE id=?"
    ).bind(productId).first();

    const values = [
      name, str(d.description,2000),
      str(d.category_id,80) || null,
      price, money(d.old_price),
      Math.max(0,Math.floor(num(d.stock))),
      str(d.image_url,2000),
      d.active === false ? 0 : 1,
      d.featured ? 1 : 0, time()
    ];

    if (exists) {
      await db.prepare(`
        UPDATE products SET name=?,description=?,category_id=?,price=?,
        old_price=?,stock=?,image_url=?,active=?,featured=?,updated_at=?
        WHERE id=?
      `).bind(...values,productId).run();
    } else {
      await db.prepare(`
        INSERT INTO products
        (id,name,description,category_id,price,old_price,stock,
         image_url,active,featured,created_at,updated_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
      `).bind(productId,...values,time()).run();
    }

    return json({ success: true, id: productId });
  }

  if (path.startsWith("/api/admin/products/") && method === "DELETE") {
    await db.prepare("DELETE FROM products WHERE id=?")
      .bind(path.split("/").pop()).run();
    return json({ success: true });
  }

  // إدارة الأقسام
  if (path === "/api/admin/categories" && method === "GET") {
    const rows = await db.prepare(
      "SELECT * FROM categories ORDER BY sort_order,name"
    ).all();
    return json({ success: true, categories: rows.results || [] });
  }

  if (path === "/api/admin/categories" && method === "POST") {
    const d = await readBody(req);
    if (!str(d.name,100)) return error("اسم القسم مطلوب");
    const categoryId = id();
    await db.prepare(`
      INSERT INTO categories
      (id,name,description,image_url,sort_order,active,created_at)
      VALUES(?,?,?,?,?,?,?)
    `).bind(
      categoryId, str(d.name,100), str(d.description,500),
      str(d.image_url,2000), Math.floor(num(d.sort_order)),
      d.active === false ? 0 : 1, time()
    ).run();
    return json({ success: true, id: categoryId });
  }

  if (path.startsWith("/api/admin/categories/") && method === "DELETE") {
    await db.prepare("DELETE FROM categories WHERE id=?")
      .bind(path.split("/").pop()).run();
    return json({ success: true });
  }

  // إدارة الطلبات
  if (path === "/api/admin/orders" && method === "GET") {
    const rows = await db.prepare(
      "SELECT * FROM orders WHERE deleted=0 ORDER BY created_at DESC LIMIT 500"
    ).all();
    return json({ success: true, orders: rows.results || [] });
  }

  if (path.startsWith("/api/admin/orders/") && method === "GET") {
    const orderId = path.split("/").pop();
    const order = await db.prepare(
      "SELECT * FROM orders WHERE id=?"
    ).bind(orderId).first();
    if (!order) return error("الطلب غير موجود",404);

    const items = await db.prepare(
      "SELECT * FROM order_items WHERE order_id=?"
    ).bind(orderId).all();
    return json({ success: true, order, items: items.results || [] });
  }

  if (path.startsWith("/api/admin/orders/") && method === "PATCH") {
    const orderId = path.split("/").pop();
    const d = await readBody(req);
    const status = str(d.status,30);
    if (!["pending","processing","completed","cancelled"].includes(status))
      return error("حالة الطلب غير صحيحة");

    const order = await db.prepare(
      "SELECT * FROM orders WHERE id=? AND deleted=0"
    ).bind(orderId).first();
    if (!order) return error("الطلب غير موجود",404);

    await db.prepare(
      "UPDATE orders SET status=?,updated_at=? WHERE id=?"
    ).bind(status,time(),orderId).run();

    if (status === "completed" && !order.points_credited) {
      const earned = order.customer_id
        ? Math.floor(num(order.total) /
            Math.max(1,num(await setting(db,"points_per_amount","100"))))
        : 0;

      if (order.customer_id) {
        await db.prepare(`
          UPDATE customers SET points=points+?,total_spent=total_spent+?
          WHERE id=?
        `).bind(earned,order.total,order.customer_id).run();

        if (earned > 0) {
          await db.prepare(`
            INSERT INTO point_logs
            (id,customer_id,order_id,points,reason,created_at)
            VALUES(?,?,?,?,?,?)
          `).bind(
            id(),order.customer_id,orderId,earned,
            "نقاط من طلب مكتمل",time()
          ).run();
        }
      }

      await db.prepare(
        "UPDATE orders SET points_credited=1 WHERE id=?"
      ).bind(orderId).run();
    }

    return json({ success: true });
  }

  if (path.startsWith("/api/admin/orders/") && method === "DELETE") {
    await db.prepare(
      "UPDATE orders SET deleted=1,updated_at=? WHERE id=?"
    ).bind(time(),path.split("/").pop()).run();
    return json({ success: true });
  }

  // استرجاع طلب محذوف
  if (path.startsWith("/api/admin/orders/") &&
      path.endsWith("/restore") && method === "POST") {
    const orderId = path.split("/")[4];
    await db.prepare(
      "UPDATE orders SET deleted=0,updated_at=? WHERE id=?"
    ).bind(time(),orderId).run();
    return json({ success: true });
  }

  // إدارة العملاء
  if (path === "/api/admin/customers" && method === "GET") {
    const rows = await db.prepare(`
      SELECT id,name,phone,email,address,points,total_spent,active,created_at
      FROM customers ORDER BY created_at DESC
    `).all();

    const customers = [];
    for (const c of rows.results || []) {
      c.tier = await tier(db,num(c.total_spent));
      customers.push(c);
    }
    return json({ success: true, customers });
  }

  if (path.startsWith("/api/admin/customers/") &&
      path.endsWith("/points") && method === "POST") {
    const parts = path.split("/");
    const customerId = parts[4];
    const d = await readBody(req);
    const points = Math.trunc(num(d.points));
    if (!points) return error("أدخل عدد النقاط");

    const c = await db.prepare(
      "SELECT id FROM customers WHERE id=?"
    ).bind(customerId).first();
    if (!c) return error("الزبون غير موجود",404);

    await db.prepare(
      "UPDATE customers SET points=MAX(0,points+?) WHERE id=?"
    ).bind(points,customerId).run();

    await db.prepare(`
      INSERT INTO point_logs
      (id,customer_id,points,reason,created_at)
      VALUES(?,?,?,?,?)
    `).bind(
      id(),customerId,points,
      str(d.reason || "تعديل يدوي من الإدارة",200),time()
    ).run();

    return json({ success: true });
  }

  // الكوبونات
  if (path === "/api/admin/coupons" && method === "GET") {
    const rows = await db.prepare(
      "SELECT * FROM coupons ORDER BY created_at DESC"
    ).all();
    return json({ success: true, coupons: rows.results || [] });
  }

  if (path === "/api/admin/coupons" && method === "POST") {
    const d = await readBody(req);
    const code = str(d.code,50).toUpperCase();
    const type = str(d.type,20);
    const value = money(d.value);

    if (!code || value <= 0 || !["fixed","percent"].includes(type))
      return error("بيانات الكوبون غير صحيحة");

    try {
      const couponId = id();
      await db.prepare(`
        INSERT INTO coupons
        (id,code,type,value,min_order,max_uses,active,expires_at,created_at)
        VALUES(?,?,?,?,?,?,?,?,?)
      `).bind(
        couponId,code,type,value,money(d.min_order),
        Math.max(0,Math.floor(num(d.max_uses))),
        d.active === false ? 0 : 1,
        str(d.expires_at,40),time()
      ).run();
      return json({ success: true, id: couponId });
    } catch {
      return error("رمز الكوبون موجود مسبقاً");
    }
  }

  if (path.startsWith("/api/admin/coupons/") && method === "DELETE") {
    await db.prepare("DELETE FROM coupons WHERE id=?")
      .bind(path.split("/").pop()).run();
    return json({ success: true });
  }

  // الإعلانات
  if (path === "/api/admin/banners" && method === "GET") {
    const rows = await db.prepare(
      "SELECT * FROM banners ORDER BY sort_order"
    ).all();
    return json({ success: true, banners: rows.results || [] });
  }

  if (path === "/api/admin/banners" && method === "POST") {
    const d = await readBody(req);
    const bannerId = id();
    await db.prepare(`
      INSERT INTO banners
      (id,title,text,image_url,link_url,active,sort_order,created_at)
      VALUES(?,?,?,?,?,?,?,?)
    `).bind(
      bannerId,str(d.title,150),str(d.text,500),
      str(d.image_url,2000),str(d.link_url,2000),
      d.active === false ? 0 : 1,
      Math.floor(num(d.sort_order)),time()
    ).run();
    return json({ success: true, id: bannerId });
  }

  if (path.startsWith("/api/admin/banners/") && method === "DELETE") {
    await db.prepare("DELETE FROM banners WHERE id=?")
      .bind(path.split("/").pop()).run();
    return json({ success: true });
  }

  // إعدادات المتجر
  if (path === "/api/admin/settings" && method === "GET") {
    return json({ success: true, settings: await publicSettings(db) });
  }

  if (path === "/api/admin/settings" && method === "POST") {
    const d = await readBody(req);
    const allowed = [
      "store_name","store_phone","store_address","delivery_fee",
      "free_delivery","free_delivery_until","orders_paused",
      "welcome_message","points_per_amount","points_discount_rate",
      "points_redeem_min","tier_bronze","tier_silver","tier_gold"
    ];
    for (const key of allowed) {
      if (d[key] !== undefined) {
        await saveSetting(db,key,str(d[key],1000));
      }
    }
    return json({ success: true });
  }

  if (path === "/api/admin/point-logs" && method === "GET") {
    const rows = await db.prepare(
      "SELECT * FROM point_logs ORDER BY created_at DESC LIMIT 300"
    ).all();
    return json({ success: true, logs: rows.results || [] });
  }

  return error("المسار غير موجود",404);
}

export default {
  async fetch(request, env) {
    if (request.method === "OPTIONS") {
      return new Response(null,{status:204,headers:CORS});
    }

    try {
      const url = new URL(request.url);

      if (url.pathname.startsWith("/api/")) {
        if (!env.DB) return error("قاعدة D1 غير مربوطة باسم DB",500);
        if (!env.JWT_SECRET) return error("JWT_SECRET غير مضبوط",500);
        return await api(request,env,url);
      }

      if (env.ASSETS) return await env.ASSETS.fetch(request);

      return new Response(
        "العاصمة ماركت - جاري تجهيز واجهة الموقع",
        { headers: { "Content-Type":"text/plain; charset=utf-8" } }
      );
    } catch (e) {
      return json({
        success:false,
        message:"حدث خطأ في الخادم",
        detail:String(e?.message || e)
      },500);
    }
  }
};
