PRAGMA foreign_keys = ON;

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
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS customers (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL,
  phone TEXT NOT NULL,
  area TEXT DEFAULT '',
  address TEXT DEFAULT '',
  landmark TEXT DEFAULT '',
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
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
  created_at TEXT DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS loyalty_points (
  phone TEXT PRIMARY KEY,
  points INTEGER NOT NULL DEFAULT 0
);

INSERT OR IGNORE INTO settings(key, value) VALUES
 ('delivery_fee', '15'),
 ('free_delivery_minimum', '50'),
 ('free_delivery_enabled', 'false'),
 ('store_name', 'العاصمة ماركت - ليبيا');
