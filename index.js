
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
    "raw", new TextEncoder().encode(env.AUTH_SECRET),
    { name: "HMAC", hash: "SHA-256" }, false, ["sign"]
  );

  const signature = await crypto.subtle.sign(
    "HMAC", key, new TextEncoder().encode(payload)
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
      "raw", new TextEncoder().encode(env.AUTH_SECRET),
      { name: "HMAC", hash: "SHA-256" }, false, ["verify"]
    );

    const valid = await crypto.subtle.verify(
      "HMAC", key, unb64(signature), new TextEncoder().encode(payload)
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
  const token = req.headers.get("Authorization")?.replace(/^Bearer\s+/i, "") ||
    new URL(req.url).searchParams.get("token");
  return !!env.ADMIN_TOKEN && token === env.ADMIN_TOKEN;
}

async function couponCheck(env, code, subtotal) {
  if (!code) return { discount: 0, coupon: null };

  const c = await env.DB.prepare(
    "SELECT * FROM coupons WHERE code=? AND active=1"
  ).bind(String(code).trim().toUpperCase()).first();

  if (!c) throw new Error("كوبون الخصم غير صحيح");
  if (c.expires_at && new Date(c.expires_at).getTime() < Date.now())
    throw new Error("انتهت صلاحية الكوبون");
  if (c.usage_limit > 0 && c.used_count >= c.usage_limit)
    throw new Error("تم استنفاد استخدام الكوبون");
  if (subtotal < Number(c.min_subtotal || 0))
    throw new Error("قيمة الطلب أقل من الحد المطلوب للكوبون");

  let discount = c.discount_type === "percent"
    ? subtotal * Number(c.discount_value) / 100
    : Number(c.discount_value);

  if (c.max_discount > 0)
    discount = Math.min(discount, Number(c.max_discount));

  discount = Math.min(subtotal, Math.max(0, discount));
  return { discount, coupon: c };
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;

    if (request.method === "OPTIONS")
      return new Response(null, { headers: cors });

    try {
      if (path === "/api/health")
        return json({ ok: true, store: env.STORE_NAME || "العاصمة ماركت" });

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

      // تسجيل حساب جديد
      if (path === "/api/auth/register" && request.method === "POST") {
        const d = await body(request);
        const phone = cleanPhone(d.phone);

        if (!d.name || phone.length < 8 || !d.password || String(d.password).length < 6)
          return json({ error: "أدخل الاسم ورقم الهاتف وكلمة مرور من 6 أحرف على الأقل" }, 400);

        if (!env.AUTH_SECRET)
          return json({ error: "إعداد AUTH_SECRET غير موجود" }, 500);

        const existing = await env.DB.prepare(
          "SELECT phone FROM customer_accounts WHERE phone=?"
        ).bind(phone).first();

        if (existing)
          return json({ error: "هذا الرقم مسجل مسبقاً، سجل دخولك" }, 409);

        const salt = crypto.getRandomValues(new Uint8Array(16));
        const hashed = await passwordHash(String(d.password), salt);

        await env.DB.prepare(`INSERT INTO customer_accounts
          (phone,password_hash,password_salt,name,area,address,landmark,points)
          VALUES(?,?,?,?,?,?,?,0)`)
          .bind(phone, hashed.hash, hashed.salt, d.name,
            d.area || "", d.address || "", d.landmark || "").run();

        return json({
          ok: true,
          message: "تم إنشاء حسابك بنجاح",
          token: await createToken(phone, env),
          user: {
            phone, name: d.name,
            area: d.area || "",
            address: d.address || "",
            landmark: d.landmark || "",
            points: 0
          }
        }, 201);
      }

      // تسجيل الدخول
      if (path === "/api/auth/login" && request.method === "POST") {
        const d = await body(request);
        const phone = cleanPhone(d.phone);

        const user = await env.DB.prepare(
          "SELECT * FROM customer_accounts WHERE phone=?"
        ).bind(phone).first();

        if (!user) return json({ error: "رقم الهاتف غير مسجل" }, 404);

        const result = await passwordHash(
          String(d.password || ""), unb64(user.password_salt)
        );

        if (result.hash !== user.password_hash)
          return json({ error: "كلمة المرور غير صحيحة" }, 401);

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

      // بيانات الحساب
      if (path === "/api/auth/me" && request.method === "GET") {
        const auth = await getUser(request, env);
        if (!auth) return json({ error: "سجل الدخول أولاً" }, 401);

        const user = await env.DB.prepare(
          `SELECT phone,name,area,address,landmark,points
           FROM customer_accounts WHERE phone=?`
        ).bind(auth.phone).first();

        return user ? json({ ok: true, user }) :
          json({ error: "الحساب غير موجود" }, 404);
      }

      // تعديل بيانات الحساب
      if (path === "/api/auth/profile" && request.method === "PUT") {
        const auth = await getUser(request, env);
        if (!auth) return json({ error: "سجل الدخول أولاً" }, 401);

        const d = await body(request);
        await env.DB.prepare(`UPDATE customer_accounts
          SET name=?,area=?,address=?,landmark=? WHERE phone=?`)
          .bind(d.name || "", d.area || "", d.address || "",
            d.landmark || "", auth.phone).run();

        return json({ ok: true, message: "تم تحديث بياناتك" });
      }

      // تغيير كلمة المرور
      if (path === "/api/auth/password" && request.method === "PUT") {
        const auth = await getUser(request, env);
        if (!auth) return json({ error: "سجل الدخول أولاً" }, 401);

        const d = await body(request);
        if (!d.password || String(d.password).length < 6)
          return json({ error: "كلمة المرور الجديدة قصيرة" }, 400);

        const salt = crypto.getRandomValues(new Uint8Array(16));
        const hashed = await passwordHash(String(d.password), salt);

        await env.DB.prepare(`UPDATE customer_accounts
          SET password_hash=?,password_salt=? WHERE phone=?`)
          .bind(hashed.hash, hashed.salt, auth.phone).run();

        return json({ ok: true, message: "تم تغيير كلمة المرور" });
      }

      // عرض المنتجات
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

      // الأقسام
      if (path === "/api/categories" && request.method === "GET") {
        const { results } = await env.DB.prepare(
          "SELECT DISTINCT category FROM products WHERE active=1 ORDER BY category"
        ).all();
        return json(["الكل", ...(results || []).map(x => x.category)]);
      }

      // فحص الكوبون
      if (path === "/api/coupons/check" && request.method === "POST") {
        const auth = await getUser(request, env);
        if (!auth) return json({ error: "سجل الدخول أولاً" }, 401);

        const d = await body(request);
        try {
          const result = await couponCheck(env, d.code, Number(d.subtotal || 0));
          return json({
            ok: true,
            discount: result.discount,
            message: "تم تطبيق الكوبون بنجاح"
          });
        } catch (e) {
          return json({ error: e.message }, 400);
        }
      }

      // إنشاء طلب - يتطلب تسجيل الدخول
      if (path === "/api/orders" && request.method === "POST") {
        const auth = await getUser(request, env);
        if (!auth) return json({ error: "سجل الدخول قبل إتمام الطلب" }, 401);

        const data = await body(request);

        if (!data.name || !data.phone || !data.address ||
            !Array.isArray(data.items) || !data.items.length)
          return json({ error: "يرجى إدخال الاسم والهاتف والعنوان وإضافة منتجات للسلة" }, 400);

        if (cleanPhone(data.phone) !== auth.phone)
          return json({ error: "رقم الهاتف لا يطابق الحساب المسجل" }, 403);

        const paymentMethod = String(data.payment_method || "");
        if (!["cash", "services"].includes(paymentMethod))
          return json({ error: "اختر طريقة الدفع: كاش أو خدمات" }, 400);

        let subtotal = 0;
        const items = [];

        for (const item of data.items) {
          const product = await env.DB.prepare(
            "SELECT id,name,price,stock FROM products WHERE id=? AND active=1"
          ).bind(Number(item.id)).first();

          const qty = Math.max(1, Math.min(999, Number(item.quantity) || 1));

          if (!product)
            return json({ error: "أحد المنتجات لم يعد متاحاً" }, 400);

          if (product.stock > 0 && qty > product.stock)
            return json({ error: `الكمية غير متوفرة للمنتج: ${product.name}` }, 400);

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
            const checked = await couponCheck(env, data.coupon, subtotal);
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
          ? 0 : Number(env.DELIVERY_FEE || 15);

        const total = Math.max(0, subtotal - discount) + fee;

        const result = await env.DB.prepare(`INSERT INTO orders
          (customer_name,phone,area,address,landmark,fulfillment,notes,
           subtotal,delivery_fee,total,items_json,payment_method)
          VALUES(?,?,?,?,?,?,?,?,?,?,?,?)`)
          .bind(data.name, auth.phone, data.area || "",
            data.address, data.landmark || "", data.fulfillment || "delivery",
            data.notes || "", subtotal, fee, total, JSON.stringify(items),
            paymentMethod).run();

        const orderId = result.meta.last_row_id;

        await env.DB.prepare(`INSERT INTO customers
          (name,phone,area,address,landmark)
          VALUES(?,?,?,?,?)`)
          .bind(data.name, auth.phone, data.area || "",
            data.address, data.landmark || "").run();

        const earnedPoints = Math.floor(total / 10);

        await env.DB.prepare(`UPDATE customer_accounts
          SET name=?,area=?,address=?,landmark=?,points=points+?
          WHERE phone=?`)
          .bind(data.name, data.area || "", data.address,
            data.landmark || "", earnedPoints, auth.phone).run();

        await env.DB.prepare(`INSERT INTO point_transactions
          (phone,order_id,points,description)
          VALUES(?,?,?,?)`)
          .bind(auth.phone, orderId, earnedPoints, "نقاط الطلب").run();

        if (coupon) {
          await env.DB.prepare(
            "UPDATE coupons SET used_count=used_count+1 WHERE code=?"
          ).bind(coupon.code).run();
        }

        await env.DB.prepare(`INSERT INTO order_extras
          (order_id,coupon_code,discount,earned_points)
          VALUES(?,?,?,?)`)
          .bind(orderId, coupon?.code || "", discount, earnedPoints).run();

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

      // نقاط العميل
      if (path === "/api/account/points" && request.method === "GET") {
        const auth = await getUser(request, env);
        if (!auth) return json({ error: "سجل الدخول أولاً" }, 401);

        const user = await env.DB.prepare(
          "SELECT points FROM customer_accounts WHERE phone=?"
        ).bind(auth.phone).first();

        const { results } = await env.DB.prepare(
          `SELECT points,description,created_at
           FROM point_transactions WHERE phone=? ORDER BY id DESC LIMIT 100`
        ).bind(auth.phone).all();

        return json({
          points: user?.points || 0,
          history: results || []
        });
      }

      // الإدارة
      if (path.startsWith("/api/admin/")) {
        if (!(await adminOK(request, env)))
          return json({ error: "غير مصرح. تحقق من رمز الإدارة." }, 401);

        // الطلبات
        if (path === "/api/admin/orders" && request.method === "GET") {
          const { results } = await env.DB.prepare(
            "SELECT * FROM orders ORDER BY id DESC LIMIT 300"
          ).all();

          return json((results || []).map(o => ({
            ...o,
            items: JSON.parse(o.items_json || "[]"),
            payment_method_label:
              o.payment_method === "services" ? "خدمات" : "كاش"
          })));
        }

        // عرض المنتجات مع البحث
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

        // إضافة منتج
        if (path === "/api/admin/products" && request.method === "POST") {
          const d = await body(request);

          if (!d.name || !Number.isFinite(Number(d.price)) || Number(d.price) < 0)
            return json({ error: "اسم المنتج والسعر مطلوبان" }, 400);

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

          return json({ ok: true, id: r.meta.last_row_id }, 201);
        }

        // تعديل منتج
        if (path.startsWith("/api/admin/products/") && request.method === "PUT") {
          const id = Number(path.split("/").pop());
          const d = await body(request);

          if (!Number.isInteger(id) || id <= 0)
            return json({ error: "رقم الصنف غير صحيح" }, 400);

          if (!d.name || !Number.isFinite(Number(d.price)) || Number(d.price) < 0)
            return json({ error: "اسم المنتج والسعر مطلوبان" }, 400);

          const existing = await env.DB.prepare(
            "SELECT id FROM products WHERE id=?"
          ).bind(id).first();

          if (!existing) return json({ error: "الصنف غير موجود" }, 404);

          await env.DB.prepare(`UPDATE products SET
            name=?,description=?,category=?,price=?,
            old_price=?,image_url=?,stock=?,
            is_offer=?,is_best_seller=?,active=? WHERE id=?`)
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

          return json({ ok: true, message: "تم تعديل الصنف بنجاح", id });
        }

        // إخفاء منتج بدلاً من حذفه نهائياً
        if (path.startsWith("/api/admin/products/") && request.method === "DELETE") {
          const id = Number(path.split("/").pop());
          if (!Number.isInteger(id) || id <= 0)
            return json({ error: "رقم الصنف غير صحيح" }, 400);

          await env.DB.prepare(
            "UPDATE products SET active=0 WHERE id=?"
          ).bind(id).run();

          return json({ ok: true, message: "تم إخفاء الصنف" });
        }

        // تحديث حالة الطلب
        if (path.startsWith("/api/admin/orders/") && request.method === "PUT") {
          const id = Number(path.split("/").pop());
          const d = await body(request);

          if (!Number.isInteger(id) || id <= 0)
            return json({ error: "رقم الطلب غير صحيح" }, 400);

          await env.DB.prepare("UPDATE orders SET status=? WHERE id=?")
            .bind(d.status || "جديد", id).run();

          return json({ ok: true });
        }

        // إحصائيات الإدارة
        if (path === "/api/admin/stats" && request.method === "GET") {
          const [orders, sales, products] = await Promise.all([
            env.DB.prepare("SELECT COUNT(*) AS n FROM orders").first(),
            env.DB.prepare("SELECT COALESCE(SUM(total),0) AS n FROM orders WHERE status!='ملغي'").first(),
            env.DB.prepare("SELECT COUNT(*) AS n FROM products WHERE active=1").first()
          ]);

          return json({
            orders: orders.n,
            sales: sales.n,
            products: products.n
          });
        }

        // إنشاء كوبون
        if (path === "/api/admin/coupons" && request.method === "POST") {
          const d = await body(request);

          if (!d.code || !Number(d.discount_value))
            return json({ error: "رمز الكوبون وقيمة الخصم مطلوبان" }, 400);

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

        // عرض الكوبونات
        if (path === "/api/admin/coupons" && request.method === "GET") {
          const { results } = await env.DB.prepare(
            "SELECT * FROM coupons ORDER BY id DESC"
          ).all();
          return json(results || []);
        }
      }

      if (env.ASSETS)
        return env.ASSETS.fetch(request);

      return json({ error: "المسار غير موجود" }, 404);

    } catch (e) {
      return json({
        error: "حدث خطأ في الخادم",
        detail: String(e?.message || e)
      }, 500);
    }
  }
};
