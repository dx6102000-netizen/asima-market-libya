
-- العاصمة ماركت - مخطط قاعدة البيانات المتوافق
-- لا يحذف أي بيانات موجودة

PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS store_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS categories (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  sort_order INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1
);

CREATE TABLE IF NOT EXISTS products (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  description TEXT DEFAULT '',
  category TEXT DEFAULT 'عام',
  price REAL NOT NULL DEFAULT 0,
  old_price REAL,
  image_url TEXT DEFAULT '',
  stock INTEGER NOT NULL DEFAULT 0,
  is_offer INTEGER NOT NULL DEFAULT 0,
  is_best_seller INTEGER NOT NULL DEFAULT 0,
  active INTEGER NOT NULL DEFAULT 1,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  purchase_price REAL NOT NULL DEFAULT 0,
  deleted_at TEXT
);

CREATE TABLE IF NOT EXISTS customers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  phone TEXT NOT NULL,
  area TEXT DEFAULT '',
  address TEXT DEFAULT '',
  landmark TEXT DEFAULT '',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  points INTEGER DEFAULT 0,
  password_hash TEXT
);

CREATE TABLE IF NOT EXISTS customer_accounts (
  phone TEXT PRIMARY KEY,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  name TEXT NOT NULL,
  area TEXT DEFAULT '',
  address TEXT DEFAULT '',
  landmark TEXT DEFAULT '',
  points INTEGER DEFAULT 0,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS loyalty_points (
  phone TEXT PRIMARY KEY,
  points INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS orders (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  customer_name TEXT NOT NULL,
  phone TEXT NOT NULL,
  area TEXT DEFAULT '',
  address TEXT NOT NULL,
  landmark TEXT DEFAULT '',
  fulfillment TEXT DEFAULT 'delivery',
  notes TEXT DEFAULT '',
  subtotal REAL NOT NULL,
  delivery_fee REAL NOT NULL DEFAULT 0,
  total REAL NOT NULL,
  status TEXT NOT NULL DEFAULT 'جديد',
  items_json TEXT NOT NULL,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP,
  payment_method TEXT DEFAULT 'cash',
  deleted_at TEXT,
  profit REAL NOT NULL DEFAULT 0,
  product_cost REAL NOT NULL DEFAULT 0,
  actual_delivery_cost REAL NOT NULL DEFAULT 0,
  coupon_discount REAL NOT NULL DEFAULT 0,
  points_discount REAL NOT NULL DEFAULT 0,
  points_redeemed INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS order_extras (
  order_id INTEGER PRIMARY KEY,
  coupon_code TEXT DEFAULT '',
  discount REAL DEFAULT 0,
  earned_points INTEGER DEFAULT 0
);

CREATE TABLE IF NOT EXISTS point_transactions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  phone TEXT NOT NULL,
  order_id INTEGER,
  points INTEGER NOT NULL,
  description TEXT,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS coupons (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  code TEXT UNIQUE NOT NULL,
  discount_type TEXT NOT NULL,
  discount_value REAL NOT NULL,
  min_subtotal REAL DEFAULT 0,
  max_discount REAL DEFAULT 0,
  usage_limit INTEGER DEFAULT 0,
  used_count INTEGER DEFAULT 0,
  active INTEGER DEFAULT 1,
  expires_at TEXT
);

CREATE TABLE IF NOT EXISTS customer_coupons (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  phone TEXT NOT NULL,
  coupon_id INTEGER NOT NULL,
  assigned_at TEXT DEFAULT CURRENT_TIMESTAMP,
  used_at TEXT,
  used INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS store_banners (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  image_url TEXT NOT NULL,
  image_key TEXT NOT NULL,
  active INTEGER NOT NULL DEFAULT 1,
  sort_order INTEGER NOT NULL DEFAULT 0,
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS admin_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  action TEXT NOT NULL,
  details TEXT DEFAULT '',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

INSERT OR IGNORE INTO settings(key,value) VALUES
 ('store_name','العاصمة ماركت - ليبيا'),
 ('delivery_fee','15'),
 ('free_delivery_minimum','50'),
 ('free_delivery_enabled','false'),
 ('free_delivery_until',''),
 ('actual_delivery_cost','0'),
 ('orders_paused','false'),
 ('points_per_100','1'),
 ('points_redeem_rate','5'),
 ('tier_bronze','500'),
 ('tier_silver','1500'),
 ('tier_gold','3000'),
 ('store_logo',''),
 ('store_cover',''),
 ('welcome_message','أهلاً بك في العاصمة ماركت ❤️'),
 ('announcement_text',''),
 ('announcement_enabled','false');

INSERT OR IGNORE INTO store_settings(key,value) VALUES
 ('store_name','العاصمة ماركت - ليبيا'),
 ('delivery_fee','15'),
 ('free_delivery_minimum','50'),
 ('free_delivery_enabled','false'),
 ('free_delivery_until',''),
 ('actual_delivery_cost','0'),
 ('loyalty_earn_amount','100'),
 ('loyalty_redeem_points','100'),
 ('loyalty_redeem_value','5'),
 ('tier_bronze_minimum','500'),
 ('tier_silver_minimum','1500'),
 ('tier_gold_minimum','3000'),
 ('store_logo',''),
 ('store_cover',''),
 ('welcome_message',''),
 ('announcement_text',''),
 ('announcement_enabled','false');

CREATE INDEX IF NOT EXISTS idx_products_active
ON products(active, deleted_at);

CREATE INDEX IF NOT EXISTS idx_products_category
ON products(category);

CREATE INDEX IF NOT EXISTS idx_orders_phone
ON orders(phone);

CREATE INDEX IF NOT EXISTS idx_orders_created_at
ON orders(created_at);

CREATE INDEX IF NOT EXISTS idx_orders_deleted_at
ON orders(deleted_at);

CREATE INDEX IF NOT EXISTS idx_point_transactions_phone
ON point_transactions(phone);

CREATE INDEX IF NOT EXISTS idx_customer_coupons_phone
ON customer_coupons(phone);
