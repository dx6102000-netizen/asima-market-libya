const cors = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,POST,PUT,DELETE,OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type,Authorization"
};

const json = (data, status = 200) => new Response(JSON.stringify(data), {
  status, headers: { "Content-Type": "application/json; charset=utf-8", ...cors }
});
const body = async req => { try { return await req.json(); } catch { return {}; } };

async function adminOK(req, env) {
  const token = req.headers.get("Authorization")?.replace(/^Bearer\s+/i, "") ||
    new URL(req.url).searchParams.get("token");
  return !!env.ADMIN_TOKEN && token === env.ADMIN_TOKEN;
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const path = url.pathname;
    if (request.method === "OPTIONS") return new Response(null, { headers: cors });

    try {
      if (path === "/api/health") return json({ ok: true, store: env.STORE_NAME || "العاصمة ماركت" });

      if (path === "/api/config" && request.method === "GET") {
        return json({
          storeName: env.STORE_NAME || "العاصمة ماركت - ليبيا",
          whatsapp: env.WHATSAPP_NUMBER || "0945000537",
          currency: env.CURRENCY || "د.ل",
          deliveryFee: Number(env.DELIVERY_FEE || 15),
          freeDeliveryMinimum: Number(env.FREE_DELIVERY_MINIMUM || 50),
          freeDeliveryEnabled: env.FREE_DELIVERY_ENABLED === "true"
        });
      }

      if (path === "/api/products" && request.method === "GET") {
        const q = (url.searchParams.get("q") || "").trim();
        const category = (url.searchParams.get("category") || "").trim();
        let sql = "SELECT * FROM products WHERE active=1";
        const args = [];
        if (q) { sql += " AND (name LIKE ? OR description LIKE ?)"; args.push(`%${q}%`, `%${q}%`); }
        if (category && category !== "الكل") { sql += " AND category=?"; args.push(category); }
        sql += " ORDER BY is_offer DESC, is_best_seller DESC, id DESC";
        const { results } = await env.DB.prepare(sql).bind(...args).all();
        return json(results || []);
      }

      if (path === "/api/categories" && request.method === "GET") {
        const { results } = await env.DB.prepare(
          "SELECT DISTINCT category FROM products WHERE active=1 ORDER BY category"
        ).all();
        return json(["الكل", ...(results || []).map(x => x.category)]);
      }

      if (path === "/api/orders" && request.method === "POST") {
        const data = await body(request);
        if (!data.name || !data.phone || !data.address || !Array.isArray(data.items) || !data.items.length)
          return json({ error: "يرجى إدخال الاسم والهاتف والعنوان وإضافة منتجات للسلة" }, 400);

        let subtotal = 0;
        const items = [];
        for (const item of data.items) {
          const product = await env.DB.prepare(
            "SELECT id,name,price,stock FROM products WHERE id=? AND active=1"
          ).bind(Number(item.id)).first();
          const qty = Math.max(1, Math.min(999, Number(item.quantity) || 1));
          if (!product) return json({ error: "أحد المنتجات لم يعد متاحاً" }, 400);
          if (product.stock > 0 && qty > product.stock) return json({ error: `الكمية غير متوفرة للمنتج: ${product.name}` }, 400);
          subtotal += Number(product.price) * qty;
          items.push({ id: product.id, name: product.name, price: Number(product.price), quantity: qty });
        }

        const freeOn = env.FREE_DELIVERY_ENABLED === "true";
        const threshold = Number(env.FREE_DELIVERY_MINIMUM || 50);
        const fee = data.fulfillment === "pickup" || (freeOn && subtotal >= threshold)
          ? 0 : Number(env.DELIVERY_FEE || 15);
        const total = subtotal + fee;
        const result = await env.DB.prepare(`INSERT INTO orders
          (customer_name,phone,area,address,landmark,fulfillment,notes,subtotal,delivery_fee,total,items_json)
          VALUES (?,?,?,?,?,?,?,?,?,?,?)`)
          .bind(data.name, data.phone, data.area || "", data.address, data.landmark || "",
            data.fulfillment || "delivery", data.notes || "", subtotal, fee, total, JSON.stringify(items)).run();

        await env.DB.prepare(`INSERT INTO customers(name,phone,area,address,landmark)
          VALUES(?,?,?,?,?)`).bind(data.name, data.phone, data.area || "", data.address, data.landmark || "").run();

        return json({
          ok: true, orderId: result.meta.last_row_id, subtotal, deliveryFee: fee, total,
          whatsapp: env.WHATSAPP_NUMBER || "0945000537",
          message: "تم تسجيل طلبك. يرجى إرساله عبر واتساب لتأكيده."
        }, 201);
      }

      if (path.startsWith("/api/admin/")) {
        if (!(await adminOK(request, env))) return json({ error: "غير مصرح. تحقق من رمز الإدارة." }, 401);

        if (path === "/api/admin/orders" && request.method === "GET") {
          const { results } = await env.DB.prepare("SELECT * FROM orders ORDER BY id DESC LIMIT 300").all();
          return json((results || []).map(o => ({ ...o, items: JSON.parse(o.items_json || "[]") })));
        }
        if (path === "/api/admin/products" && request.method === "GET") {
          const { results } = await env.DB.prepare("SELECT * FROM products ORDER BY id DESC").all();
          return json(results || []);
        }
        if (path === "/api/admin/products" && request.method === "POST") {
          const d = await body(request);
          if (!d.name || !Number.isFinite(Number(d.price))) return json({ error: "اسم المنتج والسعر مطلوبان" }, 400);
          const r = await env.DB.prepare(`INSERT INTO products
            (name,description,category,price,old_price,image_url,stock,is_offer,is_best_seller,active)
            VALUES(?,?,?,?,?,?,?,?,?,1)`)
            .bind(d.name, d.description || "", d.category || "عام", Number(d.price),
              d.old_price ? Number(d.old_price) : null, d.image_url || "", Number(d.stock || 0),
              d.is_offer ? 1 : 0, d.is_best_seller ? 1 : 0).run();
          return json({ ok: true, id: r.meta.last_row_id }, 201);
        }
        if (path.startsWith("/api/admin/products/") && request.method === "DELETE") {
          const id = Number(path.split("/").pop());
          await env.DB.prepare("UPDATE products SET active=0 WHERE id=?").bind(id).run();
          return json({ ok: true });
        }
        if (path.startsWith("/api/admin/orders/") && request.method === "PUT") {
          const id = Number(path.split("/").pop());
          const d = await body(request);
          await env.DB.prepare("UPDATE orders SET status=? WHERE id=?").bind(d.status || "جديد", id).run();
          return json({ ok: true });
        }
        if (path === "/api/admin/stats" && request.method === "GET") {
          const [orders, sales, products] = await Promise.all([
            env.DB.prepare("SELECT COUNT(*) AS n FROM orders").first(),
            env.DB.prepare("SELECT COALESCE(SUM(total),0) AS n FROM orders WHERE status!='ملغي'").first(),
            env.DB.prepare("SELECT COUNT(*) AS n FROM products WHERE active=1").first()
          ]);
          return json({ orders: orders.n, sales: sales.n, products: products.n });
        }
      }

      if (env.ASSETS) return env.ASSETS.fetch(request);
      return json({ error: "المسار غير موجود" }, 404);
    } catch (e) {
      return json({ error: "حدث خطأ في الخادم", detail: String(e?.message || e) }, 500);
    }
  }
};
