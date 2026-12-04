const CORS={"Access-Control-Allow-Origin":"*","Access-Control-Allow-Methods":"GET,POST,PUT,PATCH,DELETE,OPTIONS","Access-Control-Allow-Headers":"Content-Type,Authorization"};

const json=(d,s=200)=>new Response(JSON.stringify(d),{
  status:s,
  headers:{...CORS,"Content-Type":"application/json; charset=utf-8","Cache-Control":"no-store"}
});

const txt=(v,n=500)=>String(v??"").trim().slice(0,n);
const num=(v,d=0)=>Number.isFinite(Number(v))?Number(v):d;
const bool=v=>v===true||v===1||v==="1"||v==="true";

async function body(r){
  try{return await r.json()}catch{return {}}
}

async function setting(env,k,d=""){
  const x=await env.DB.prepare("SELECT value FROM settings WHERE key=?").bind(k).first();
  return x?.value??d;
}

async function set(env,k,v){
  await env.DB.prepare("INSERT INTO settings(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value")
    .bind(k,String(v)).run();
}

async function cols(db,t){
  return (await db.prepare(`PRAGMA table_info(${t})`).all()).results.map(x=>x.name);
}

async function add(db,t,c,def){
  const a=await cols(db,t);
  if(!a.includes(c))await db.prepare(`ALTER TABLE ${t} ADD COLUMN ${c} ${def}`).run();
}

let ready;

async function schema(env){
  if(ready)return ready;

  ready=(async()=>{
    const db=env.DB;

    await db.prepare(`CREATE TABLE IF NOT EXISTS categories(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL UNIQUE,
      sort_order INTEGER NOT NULL DEFAULT 0,
      active INTEGER NOT NULL DEFAULT 1
    )`).run();

    await db.prepare(`CREATE TABLE IF NOT EXISTS products(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      description TEXT DEFAULT '',
      price REAL NOT NULL DEFAULT 0,
      image_url TEXT DEFAULT '',
      category_id INTEGER,
      stock INTEGER NOT NULL DEFAULT 0,
      active INTEGER NOT NULL DEFAULT 1,
      featured INTEGER NOT NULL DEFAULT 0,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`).run();

    await db.prepare(`CREATE TABLE IF NOT EXISTS customers(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      full_name TEXT NOT NULL,
      phone TEXT NOT NULL UNIQUE,
      area TEXT DEFAULT '',
      address TEXT DEFAULT '',
      landmark TEXT DEFAULT '',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`).run();

    await db.prepare(`CREATE TABLE IF NOT EXISTS orders(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      order_number TEXT UNIQUE,
      customer_id INTEGER,
      items_json TEXT DEFAULT '[]',
      subtotal REAL DEFAULT 0,
      delivery_fee REAL DEFAULT 0,
      total REAL DEFAULT 0,
      delivery_method TEXT DEFAULT 'delivery',
      address_snapshot TEXT DEFAULT '{}',
      status TEXT DEFAULT 'جديد',
      payment_status TEXT DEFAULT 'غير مؤكد',
      customer_note TEXT DEFAULT '',
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      updated_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`).run();

    for(const [t,c,d] of [
      ['products','category',"TEXT DEFAULT ''"],
      ['products','old_price','REAL'],
      ['products','purchase_price','REAL DEFAULT 0'],
      ['products','is_offer','INTEGER DEFAULT 0'],
      ['products','is_best_seller','INTEGER DEFAULT 0'],
      ['products','deleted_at','TEXT'],
      ['customers','points','INTEGER DEFAULT 0'],
      ['customers','password_hash','TEXT'],
      ['orders','deleted_at','TEXT'],
      ['orders','payment_method',"TEXT DEFAULT 'كاش'"]
    ]){
      await add(db,t,c,d);
    }

    await db.prepare(`CREATE TABLE IF NOT EXISTS point_transactions(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      customer_id INTEGER,
      points INTEGER NOT NULL,
      description TEXT DEFAULT '',
      order_id INTEGER,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`).run();

    await db.prepare(`CREATE TABLE IF NOT EXISTS coupons(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      code TEXT NOT NULL UNIQUE,
      discount_type TEXT DEFAULT 'fixed',
      discount_value REAL DEFAULT 0,
      min_subtotal REAL DEFAULT 0,
      max_discount REAL,
      usage_limit INTEGER,
      used_count INTEGER DEFAULT 0,
      expires_at TEXT,
      active INTEGER DEFAULT 1,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`).run();

    await db.prepare(`CREATE TABLE IF NOT EXISTS customer_coupons(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      customer_id INTEGER,
      coupon_id INTEGER,
      used_at TEXT,
      UNIQUE(customer_id,coupon_id)
    )`).run();

    await db.prepare(`CREATE TABLE IF NOT EXISTS store_banners(
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      image_url TEXT NOT NULL,
      sort_order INTEGER DEFAULT 0,
      active INTEGER DEFAULT 1,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    )`).run();

    await db.prepare(`CREATE TABLE IF NOT EXISTS settings(
      key TEXT PRIMARY KEY,
      value TEXT NOT NULL
    )`).run();

    for(const [k,v] of Object.entries({
      delivery_fee:15,
      actual_delivery_cost:0,
      free_delivery_minimum:50,
      free_delivery_enabled:false,
      free_delivery_until:'',
      orders_paused:false,
      store_name:'العاصمة ماركت',
      store_logo:'',
      store_cover:'',
      welcome_message:'أهلاً بك في العاصمة ماركت ❤️',
      announcement_text:'',
      announcement_enabled:false,
      tier_bronze:500,
      tier_silver:1500,
      tier_gold:3000,
      points_per_100:1,
      points_redeem_rate:5
    })){
      await db.prepare('INSERT OR IGNORE INTO settings(key,value) VALUES(?,?)')
        .bind(k,String(v)).run();
    }
  })();

  return ready;
}

function admin(req,env){
  return !!env.ADMIN_TOKEN&&req.headers.get('Authorization')===`Bearer ${env.ADMIN_TOKEN}`;
}

function tier(spend,bronze,silver,gold){
  return spend>=gold?'Gold':spend>=silver?'Silver':spend>=bronze?'Bronze':'Regular';
}

async function upload(env,file,prefix='uploads',origin=''){
  if(!env.IMAGES)throw Error('لم يتم ربط R2 باسم IMAGES');
  if(!file||file.size>8*1024*1024)throw Error('حجم الصورة يجب ألا يتجاوز 8 ميغابايت');
  if(!/^image\/(jpeg|png|webp|gif)$/.test(file.type))throw Error('صيغة الصورة غير مدعومة');

  const ext=file.type.split('/')[1].replace('jpeg','jpg');
  const key=`${prefix}/${crypto.randomUUID()}.${ext}`;

  await env.IMAGES.put(key,file.stream(),{
    httpMetadata:{contentType:file.type}
  });

  return `${origin}/api/images/${key}`;
}

async function api(req,env){
  const u=new URL(req.url);
  const p=u.pathname.replace(/\/$/,'');
  const m=req.method;
  const db=env.DB;

  if(m==='OPTIONS'){
    return new Response(null,{status:204,headers:CORS});
  }

  if(m==='GET'&&p==='/api/health'){
    return json({ok:true,store:'العاصمة ماركت'});
  }

  if(m==='GET'&&p.startsWith('/api/images/')){
    if(!env.IMAGES)return json({error:'تخزين الصور غير مربوط'},503);

    const key=p.slice('/api/images/'.length);
    const obj=await env.IMAGES.get(key);

    if(!obj)return json({error:'الصورة غير موجودة'},404);

    const h=new Headers(CORS);
    obj.writeHttpMetadata(h);
    h.set('Cache-Control','public, max-age=31536000');

    return new Response(obj.body,{headers:h});
  }

  if(m==='GET'&&p==='/api/config'){
    return json({
      store_name:await setting(env,'store_name','العاصمة ماركت'),
      store_logo:await setting(env,'store_logo',''),
      store_cover:await setting(env,'store_cover',''),
      welcome_message:await setting(env,'welcome_message','أهلاً بك'),
      announcement_text:await setting(env,'announcement_text',''),
      announcement_enabled:bool(await setting(env,'announcement_enabled','false')),
      delivery_fee:num(await setting(env,'delivery_fee',15)),
      free_delivery_minimum:num(await setting(env,'free_delivery_minimum',50)),
      free_delivery_enabled:bool(await setting(env,'free_delivery_enabled','false')),
      banners:(await db.prepare('SELECT * FROM store_banners WHERE active=1 ORDER BY sort_order,id').all()).results
    });
  }

  if(m==='GET'&&p==='/api/categories'){
    return json((await db.prepare('SELECT id,name FROM categories WHERE active=1 ORDER BY sort_order,name').all()).results);
  }

  if(m==='GET'&&p==='/api/products'){
    const q=txt(u.searchParams.get('q'),80);
    const cat=u.searchParams.get('category');

    let sql='SELECT * FROM products WHERE active=1 AND deleted_at IS NULL';
    let b=[];

    if(q){
      sql+=' AND (name LIKE ? OR description LIKE ?)';
      b.push(`%${q}%`,`%${q}%`);
    }

    if(cat&&cat!=='all'){
      sql+=' AND (category=? OR category_id=?)';
      b.push(cat,num(cat,-1));
    }

    sql+=' ORDER BY is_best_seller DESC,featured DESC,id DESC';

    return json((await db.prepare(sql).bind(...b).all()).results);
  }

  if(m==='POST'&&p==='/api/orders'){
    const b=await body(req);
    const c=b.customer||{};

    const name=txt(c.full_name||c.name,100);
    const phone=txt(c.phone,30);
    const area=txt(c.area,100);
    const address=txt(c.address,300);
    const method=b.delivery_method==='pickup'?'pickup':'delivery';

    if(!name||!phone||!area||!address||!Array.isArray(b.items)||!b.items.length){
      return json({error:'أكمل بياناتك وأضف منتجات للسلة'},400);
    }

    if(bool(await setting(env,'orders_paused','false'))){
      return json({error:'استقبال الطلبات متوقف مؤقتاً'},409);
    }

    let subtotal=0;
    let items=[];

    for(const it of b.items){
      const id=num(it.id);
      const qty=Math.max(1,Math.min(99,Math.floor(num(it.quantity,1))));

      const pr=await db.prepare(
        'SELECT id,name,price,stock FROM products WHERE id=? AND active=1 AND deleted_at IS NULL'
      ).bind(id).first();

      if(!pr)return json({error:'أحد المنتجات لم يعد متاحاً'},409);

      if(pr.stock>0&&qty>pr.stock){
        return json({error:`المتاح من ${pr.name}: ${pr.stock}`},409);
      }

      items.push({
        id,
        name:pr.name,
        price:pr.price,
        quantity:qty
      });

      subtotal+=pr.price*qty;
    }

    // حساب رسوم التوصيل والتوصيل المجاني
    let fee=0;

    if(method==='delivery'){
      fee=num(await setting(env,'delivery_fee',15));

      const until=Date.parse(await setting(env,'free_delivery_until',''));
      const free=bool(await setting(env,'free_delivery_enabled','false'))&&(!until||until>Date.now());
      const minimum=num(await setting(env,'free_delivery_minimum',50));

      if(free&&subtotal>=minimum){
        fee=0;
      }
    }

    const total=Math.round((subtotal+fee)*100)/100;

    await db.prepare(`
      INSERT INTO customers(full_name,phone,area,address,landmark,updated_at)
      VALUES(?,?,?,?,?,CURRENT_TIMESTAMP)
      ON CONFLICT(phone) DO UPDATE SET
      full_name=excluded.full_name,
      area=excluded.area,
      address=excluded.address,
      landmark=excluded.landmark,
      updated_at=CURRENT_TIMESTAMP
    `).bind(
      name,
      phone,
      area,
      address,
      txt(c.landmark,200)
    ).run();

    const cust=await db.prepare('SELECT id FROM customers WHERE phone=?')
      .bind(phone).first();

    const orderNo='AS'+Date.now().toString().slice(-9);

    const r=await db.prepare(`
      INSERT INTO orders(
        order_number,customer_id,items_json,subtotal,delivery_fee,total,
        delivery_method,address_snapshot,status,customer_note
      )
      VALUES(?,?,?,?,?,?,?,?,?,?)
    `).bind(
      orderNo,
      cust.id,
      JSON.stringify(items),
      subtotal,
      fee,
      total,
      method,
      JSON.stringify({
        area,
        address,
        landmark:txt(c.landmark,200)
      }),
      'جديد',
      txt(b.note,500)
    ).run();

    return json({
      ok:true,
      order_id:r.meta.last_row_id,
      order_number:orderNo,
      subtotal,
      delivery_fee:fee,
      total,
      whatsapp_number:env.WHATSAPP_NUMBER||'0945000537'
    },201);
  }

  if(m==='POST'&&p==='/api/coupons/check'){
    const b=await body(req);
    const code=txt(b.code,50).toUpperCase();

    const c=await db.prepare(
      'SELECT * FROM coupons WHERE code=? AND active=1'
    ).bind(code).first();

    if(!c)return json({valid:false,error:'القسيمة غير صحيحة'});
    if(c.expires_at&&Date.parse(c.expires_at)<Date.now()){
      return json({valid:false,error:'انتهت صلاحية القسيمة'});
    }
    if(c.usage_limit&&c.used_count>=c.usage_limit){
      return json({valid:false,error:'اكتمل استخدام القسيمة'});
    }
    if(num(b.subtotal)<c.min_subtotal){
      return json({valid:false,error:'قيمة السلة أقل من الحد الأدنى'});
    }

    return json({
      valid:true,
      discount_type:c.discount_type,
      discount_value:c.discount_value,
      max_discount:c.max_discount
    });
  }

  if(!p.startsWith('/api/admin/')){
    return json({error:'المسار غير موجود'},404);
  }

  if(!admin(req,env)){
    return json({error:'رمز الإدارة غير صحيح'},401);
  }

  if(m==='GET'&&p==='/api/admin/stats'){
    const a=await db.prepare(
      "SELECT COUNT(*) n FROM orders WHERE deleted_at IS NULL"
    ).first();

    const s=await db.prepare(
      "SELECT COALESCE(SUM(total),0) n FROM orders WHERE deleted_at IS NULL AND status IN ('مكتمل','completed')"
    ).first();

    const pr=await db.prepare(
      'SELECT COUNT(*) n FROM products WHERE deleted_at IS NULL'
    ).first();

    return json({orders:a.n,sales:s.n,products:pr.n});
  }

  if(m==='GET'&&p==='/api/admin/products'){
    const q=txt(u.searchParams.get('q'),80);

    return json((await db.prepare(
      'SELECT * FROM products WHERE deleted_at IS NULL AND (?=\'\' OR name LIKE ?) ORDER BY id DESC'
    ).bind(q,`%${q}%`).all()).results);
  }

  if((m==='POST'&&p==='/api/admin/products')||
     (m==='PUT'&&/^\/api\/admin\/products\/\d+$/.test(p))){

    const b=await body(req);
    const id=num(p.split('/').pop());
    const name=txt(b.name,150);
    const price=num(b.price,-1);

    if(!name||price<0){
      return json({error:'اسم المنتج والسعر مطلوبان'},400);
    }

    const vals=[
      name,
      txt(b.description,1000),
      price,
      txt(b.image_url,1000),
      txt(b.category,100),
      Math.max(0,Math.floor(num(b.stock))),
      bool(b.active)?1:0,
      bool(b.is_best_seller)?1:0,
      b.old_price==null?null:num(b.old_price),
      num(b.purchase_price),
      bool(b.is_offer)?1:0
    ];

    if(m==='POST'){
      const r=await db.prepare(`
        INSERT INTO products(
          name,description,price,image_url,category,stock,active,
          featured,is_best_seller,old_price,purchase_price,is_offer
        )
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?)
      `).bind(
        vals[0],vals[1],vals[2],vals[3],vals[4],vals[5],
        vals[6],vals[7],vals[7],vals[8],vals[9],vals[10]
      ).run();

      return json({ok:true,id:r.meta.last_row_id},201);
    }

    await db.prepare(`
      UPDATE products SET
      name=?,description=?,price=?,image_url=?,category=?,stock=?,
      active=?,featured=?,is_best_seller=?,old_price=?,purchase_price=?,is_offer=?
      WHERE id=?
    `).bind(...vals,id).run();

    return json({ok:true});
  }

  if(m==='DELETE'&&/^\/api\/admin\/products\/\d+$/.test(p)){
    await db.prepare(
      'UPDATE products SET active=0,deleted_at=CURRENT_TIMESTAMP WHERE id=?'
    ).bind(num(p.split('/').pop())).run();

    return json({ok:true});
  }

  if(m==='GET'&&p==='/api/admin/orders'){
    const rows=(await db.prepare(`
      SELECT o.*,c.full_name AS customer_name,c.phone,c.area,c.address,c.landmark
      FROM orders o
      LEFT JOIN customers c ON c.id=o.customer_id
      ORDER BY o.id DESC LIMIT 500
    `).all()).results;

    return json(rows.map(x=>({
      ...x,
      items:JSON.parse(x.items_json||'[]')
    })));
  }

  if(m==='PUT'&&/^\/api\/admin\/orders\/\d+$/.test(p)){
    const b=await body(req);
    const id=num(p.split('/').pop());
    const status=txt(b.status,40);

    await db.prepare(
      'UPDATE orders SET status=?,updated_at=CURRENT_TIMESTAMP WHERE id=?'
    ).bind(status,id).run();

    if(['مكتمل','completed'].includes(status)){
      const order=await db.prepare(
        'SELECT customer_id,total FROM orders WHERE id=?'
      ).bind(id).first();

      if(order){
        const earned=Math.floor(num(order.total)/100)*
          num(await setting(env,'points_per_100',1),1);

        const prior=await db.prepare(
          'SELECT id FROM point_transactions WHERE order_id=?'
        ).bind(id).first();

        if(earned>0&&!prior){
          await db.prepare(
            'UPDATE customers SET points=COALESCE(points,0)+? WHERE id=?'
          ).bind(earned,order.customer_id).run();

          await db.prepare(`
            INSERT INTO point_transactions(customer_id,points,description,order_id)
            VALUES(?,?,?,?)
          `).bind(
            order.customer_id,
            earned,
            'نقاط مشتريات الطلب رقم '+id,
            id
          ).run();
        }
      }
    }

    return json({ok:true});
  }

  if(m==='DELETE'&&/^\/api\/admin\/orders\/\d+$/.test(p)){
    await db.prepare(
      'UPDATE orders SET deleted_at=CURRENT_TIMESTAMP WHERE id=?'
    ).bind(num(p.split('/').pop())).run();

    return json({ok:true});
  }

  if(m==='POST'&&/^\/api\/admin\/orders\/\d+\/restore$/.test(p)){
    await db.prepare(
      'UPDATE orders SET deleted_at=NULL WHERE id=?'
    ).bind(num(p.split('/')[4])).run();

    return json({ok:true});
  }

  if(m==='GET'&&p==='/api/admin/customers'){
    const rows=(await db.prepare(`
      SELECT c.*,
      COUNT(o.id) orders_count,
      COALESCE(SUM(CASE WHEN o.deleted_at IS NULL THEN o.total ELSE 0 END),0) spend
      FROM customers c
      LEFT JOIN orders o ON o.customer_id=c.id
      GROUP BY c.id
      ORDER BY c.id DESC
    `).all()).results;

    const bronze=num(await setting(env,'tier_bronze',500));
    const silver=num(await setting(env,'tier_silver',1500));
    const gold=num(await setting(env,'tier_gold',3000));

    return json(rows.map(x=>({
      ...x,
      name:x.full_name,
      points:num(x.points),
      tier:tier(x.spend,bronze,silver,gold)
    })));
  }

  if(m==='POST'&&/^\/api\/admin\/customers\/[^/]+\/points$/.test(p)){
    const phone=decodeURIComponent(p.split('/')[4]);
    const b=await body(req);

    const c=await db.prepare(
      'SELECT id,points FROM customers WHERE phone=?'
    ).bind(phone).first();

    if(!c)return json({error:'العميل غير موجود'},404);

    const pts=Math.trunc(num(b.points));

    if(!pts||c.points+pts<0){
      return json({error:'عدد النقاط غير صالح'},400);
    }

    await db.prepare(
      'UPDATE customers SET points=points+? WHERE id=?'
    ).bind(pts,c.id).run();

    await db.prepare(
      'INSERT INTO point_transactions(customer_id,points,description) VALUES(?,?,?)'
    ).bind(c.id,pts,txt(b.description,200)).run();

    return json({ok:true});
  }

  if(m==='PUT'&&/^\/api\/admin\/customers\/[^/]+\/password$/.test(p)){
    return json({
      error:'تسجيل دخول العملاء غير مفعّل في هذه النسخة؛ لا يتم تخزين كلمات مرور نصية'
    },501);
  }

  if(m==='GET'&&p==='/api/admin/coupons'){
    return json((await db.prepare(
      'SELECT * FROM coupons ORDER BY id DESC'
    ).all()).results);
  }

  if(m==='POST'&&p==='/api/admin/coupons'){
    const b=await body(req);
    const code=txt(b.code,50).toUpperCase();

    if(!code||num(b.discount_value)<=0){
      return json({error:'أدخل كوداً وقيمة خصم صحيحة'},400);
    }

    try{
      await db.prepare(`
        INSERT INTO coupons(
          code,discount_type,discount_value,min_subtotal,
          max_discount,usage_limit,expires_at,active
        )
        VALUES(?,?,?,?,?,?,?,1)
      `).bind(
        code,
        txt(b.discount_type,20)||'fixed',
        num(b.discount_value),
        num(b.min_subtotal),
        b.max_discount==null?null:num(b.max_discount),
        b.usage_limit==null?null:num(b.usage_limit),
        b.expires_at||null
      ).run();
    }catch{
      return json({error:'كود القسيمة مستخدم مسبقاً'},409);
    }

    return json({ok:true},201);
  }

  if(m==='POST'&&/^\/api\/admin\/customers\/[^/]+\/coupons$/.test(p)){
    const phone=decodeURIComponent(p.split('/')[4]);
    const b=await body(req);

    const c=await db.prepare(
      'SELECT id FROM customers WHERE phone=?'
    ).bind(phone).first();

    const cp=await db.prepare(
      'SELECT id FROM coupons WHERE code=? AND active=1'
    ).bind(txt(b.code,50).toUpperCase()).first();

    if(!c||!cp)return json({error:'العميل أو القسيمة غير موجود'},404);

    await db.prepare(
      'INSERT OR IGNORE INTO customer_coupons(customer_id,coupon_id) VALUES(?,?)'
    ).bind(c.id,cp.id).run();

    return json({ok:true});
  }

  if(m==='GET'&&p==='/api/admin/settings'){
    const out={};

    for(const k of [
      'delivery_fee',
      'actual_delivery_cost',
      'free_delivery_minimum',
      'free_delivery_enabled',
      'free_delivery_until',
      'tier_bronze',
      'tier_silver',
      'tier_gold'
    ]){
      out[k]=await setting(env,k,'');
    }

    out.free_delivery={
      enabled:bool(out.free_delivery_enabled),
      minimum:num(out.free_delivery_minimum),
      until:out.free_delivery_until
    };

    out.tiers={
      bronze:num(out.tier_bronze,500),
      silver:num(out.tier_silver,1500),
      gold:num(out.tier_gold,3000)
    };

    return json(out);
  }

  if(m==='PUT'&&p==='/api/admin/settings/free-delivery'){
    const b=await body(req);

    await set(env,'free_delivery_enabled',bool(b.enabled));
    await set(env,'free_delivery_minimum',Math.max(0,num(b.minimum)));

    const until=b.enabled&&num(b.duration_minutes)>0
      ?new Date(Date.now()+num(b.duration_minutes)*60000).toISOString()
      :'';

    await set(env,'free_delivery_until',until);

    return json({ok:true,until});
  }

  if(m==='PUT'&&p==='/api/admin/settings/delivery'){
    const b=await body(req);

    await set(env,'delivery_fee',Math.max(0,num(b.delivery_fee)));
    await set(env,'actual_delivery_cost',Math.max(0,num(b.actual_delivery_cost)));

    return json({ok:true});
  }

  if(m==='PUT'&&p==='/api/admin/settings/tiers'){
    const b=await body(req);
    const a=num(b.bronze);
    const s=num(b.silver);
    const g=num(b.gold);

    if(a<0||a>s||s>g){
      return json({error:'ترتيب الشرائح غير صحيح'},400);
    }

    await set(env,'tier_bronze',a);
    await set(env,'tier_silver',s);
    await set(env,'tier_gold',g);

    return json({ok:true});
  }

  if(m==='GET'&&p==='/api/admin/settings/storefront'){
    const o={};

    for(const k of [
      'store_name',
      'store_logo',
      'store_cover',
      'welcome_message',
      'announcement_text',
      'announcement_enabled'
    ]){
      o[k]=await setting(env,k,'');
    }

    o.announcement_enabled=bool(o.announcement_enabled);

    return json(o);
  }

  if(m==='PUT'&&p==='/api/admin/settings/storefront'){
    const b=await body(req);

    for(const k of [
      'store_name',
      'store_logo',
      'store_cover',
      'welcome_message',
      'announcement_text',
      'announcement_enabled'
    ]){
      if(b[k]!==undefined){
        await set(
          env,
          k,
          k==='announcement_enabled'?bool(b[k]):txt(b[k],1000)
        );
      }
    }

    return json({ok:true});
  }

  if(m==='GET'&&p==='/api/admin/banners'){
    return json((await db.prepare(
      'SELECT * FROM store_banners ORDER BY sort_order,id'
    ).all()).results);
  }

  if(m==='POST'&&p==='/api/admin/banners'){
    const f=await req.formData();
    const file=f.get('image');

    try{
      const url=await upload(env,file,'banners',u.origin);

      await db.prepare(`
        INSERT INTO store_banners(image_url,sort_order,active)
        VALUES(?,(SELECT COALESCE(MAX(sort_order),0)+1 FROM store_banners),1)
      `).bind(url).run();

      return json({ok:true,image_url:url},201);
    }catch(e){
      return json({error:e.message},400);
    }
  }

  if(m==='PUT'&&/^\/api\/admin\/banners\/\d+$/.test(p)){
    const id=num(p.split('/').pop());
    const b=await body(req);

    if(b.active!==undefined){
      await db.prepare(
        'UPDATE store_banners SET active=? WHERE id=?'
      ).bind(bool(b.active)?1:0,id).run();
    }

    if(b.sort_order!==undefined){
      await db.prepare(
        'UPDATE store_banners SET sort_order=? WHERE id=?'
      ).bind(num(b.sort_order),id).run();
    }

    return json({ok:true});
  }

  if(m==='DELETE'&&/^\/api\/admin\/banners\/\d+$/.test(p)){
    await db.prepare(
      'DELETE FROM store_banners WHERE id=?'
    ).bind(num(p.split('/').pop())).run();

    return json({ok:true});
  }

  if(m==='POST'&&p==='/api/admin/images'){
    const f=await req.formData();

    try{
      return json({
        image_url:await upload(env,f.get('image'),'products',u.origin)
      });
    }catch(e){
      return json({error:e.message},400);
    }
  }

  return json({error:'المسار غير موجود'},404);
}

export default {
  async fetch(request,env){
    const u=new URL(request.url);

    if(request.method==='OPTIONS'){
      return new Response(null,{status:204,headers:CORS});
    }

    if(u.pathname.startsWith('/api/')){
      try{
        await schema(env);
        return await api(request,env);
      }catch(e){
        return json({
          error:'خطأ في الخادم',
          detail:env.ENVIRONMENT==='development'?String(e):undefined
        },500);
      }
    }

    if(u.pathname==='/admin'||u.pathname==='/admin/'){
      return env.ASSETS.fetch(
        new Request(new URL('/admin.html',u.origin),request)
      );
    }

    return env.ASSETS.fetch(request);
  }
};
