const express = require('express');
const path = require('path');
const crypto = require('crypto');
const sqlite3 = require('sqlite3').verbose();

const app = express();
const PORT = process.env.PORT || 3000;
const DB_PATH = process.env.SHOP_DB_PATH ? path.resolve(process.env.SHOP_DB_PATH) : path.join(__dirname, 'shop.db');
const HTML_FILE = path.join(__dirname, 'tag_rajiv_dairy-1.html');
const ADMIN_DASHBOARD_FILE = path.join(__dirname, 'admin-dashboard.html');
const ORDER_TRACKER_FILE = path.join(__dirname, 'order-tracker.html');
const CUSTOMER_LOGIN_FILE = path.join(__dirname, 'customer-login.html');
const CUSTOMER_PROFILE_FILE = path.join(__dirname, 'customer-profile.html');
const AGENT_DASHBOARD_FILE = path.join(__dirname, 'delivery-agent.html');
let ADMIN_CREDENTIAL_VERSION = '';
let adminCredential = null;
let resolveAdminCredentialReady;
const adminCredentialReady = new Promise((resolve) => {
  resolveAdminCredentialReady = resolve;
});
const agentCredentials = new Map();
let resolveAgentCredentialsReady;
const agentCredentialsReady = new Promise((resolve) => {
  resolveAgentCredentialsReady = resolve;
});
const ADMIN_SESSION_SECRET = process.env.ADMIN_SESSION_SECRET || crypto.randomBytes(32).toString('hex');
const ALLOWED_ORDER_STATUSES = ['pending', 'confirmed', 'preparing', 'out_for_delivery', 'delivered', 'cancelled'];
const ALLOWED_AGENT_STATUSES = ['out_for_delivery', 'delivered'];
const DELIVERY_AGENTS = ['Ravi Kumar', 'Amit Singh', 'Suresh Yadav'];
const SHOP_UPI_ID = String(process.env.SHOP_UPI_ID || '7070738143-3@ybl').trim();
const LOGIN_ATTEMPT_LIMIT = 5;
const LOGIN_LOCKOUT_MS = 15 * 60 * 1000;
const loginFailures = new Map();
const DELIVERY_CHARGE_RULES = {
  within_city: 40,
  nearby_village: 60,
  outside_city: 90
};
const FREE_DELIVERY_THRESHOLD = 1200;

const defaults = [
  { id: 'milk', name: 'Milk', emoji: '🥛', category: 'Dairy', desc: 'Fresh, hygienically handled cow milk with natural creaminess; packed and delivered daily for consistent taste and purity.', price: 60, unit: 'per litre', available: true },
  { id: 'dahi', name: 'Dahi', emoji: '🥣', category: 'Dairy', desc: 'Freshly set, thick and creamy curd made for smooth texture and a naturally tangy taste.', price: 80, unit: 'per kg', available: true },
  { id: 'paneer', name: 'Paneer', emoji: '🧀', category: 'Dairy', desc: 'Soft, fresh paneer with clean dairy flavor, rich protein and a smooth texture that holds its shape while cooking.', price: 360, unit: 'per kg', available: true },
  { id: 'butter', name: 'Butter', emoji: '🧈', category: 'Dairy', desc: 'Rich, creamy desi butter with a fresh aroma, smooth consistency and hygienic cold storage.', price: 55, unit: 'per 100 g', available: true },
  { id: 'ghee', name: 'Ghee', emoji: '🫙', category: 'Dairy', desc: 'Pure, aromatic ghee with a rich flavor and traditional grainy texture for everyday cooking.', price: 650, unit: 'per litre', available: true },
  { id: 'chicken', name: 'Chicken', emoji: '🍗', category: 'Chicken', desc: 'Fresh, well-cleaned chicken with hygienic handling, firm texture and natural taste; cut according to your order.', price: 220, unit: 'per kg', available: true },
  { id: 'eggs', name: 'Eggs', emoji: '🥚', category: 'Chicken', desc: 'Farm-fresh eggs selected for clean shells, consistent size and dependable freshness for daily use.', price: 90, unit: 'per dozen', available: true },
  { id: 'milk-plan', name: 'Daily Milk Plan', emoji: '📦', category: 'Subscription', desc: 'Reliable daily milk service with fresh quality, consistent quantity and convenient scheduled doorstep delivery.', price: 1800, unit: 'per month', available: true }
];

function hashInput(value) {
  return crypto.createHash('sha256').update(String(value)).digest('hex');
}

function createAdminCredential(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  return {
    salt,
    pinHash: crypto.scryptSync(String(pin), salt, 64).toString('hex'),
    version: crypto.randomBytes(16).toString('hex')
  };
}

function createAgentCredential(pin) {
  const salt = crypto.randomBytes(16).toString('hex');
  return {
    salt,
    pinHash: crypto.scryptSync(String(pin), salt, 64).toString('hex'),
    version: crypto.randomBytes(16).toString('hex')
  };
}

function createCustomerProfileCredential(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  return {
    salt,
    passwordHash: crypto.scryptSync(String(password), salt, 64).toString('hex')
  };
}

function isValidCustomerProfilePassword(password, profileCredential) {
  const normalizedPassword = String(password || '').trim();
  if (!normalizedPassword || !profileCredential || !profileCredential.salt || !profileCredential.password_hash) return false;
  const actualHash = crypto.scryptSync(normalizedPassword, profileCredential.salt, 64);
  const expectedHash = Buffer.from(profileCredential.password_hash, 'hex');
  return actualHash.length === expectedHash.length && crypto.timingSafeEqual(actualHash, expectedHash);
}

function isValidAdminPin(pin) {
  const normalized = String(pin || '').trim();
  if (!normalized || !adminCredential) return false;
  const actualHash = crypto.scryptSync(normalized, adminCredential.salt, 64);
  const expectedHash = Buffer.from(adminCredential.pin_hash, 'hex');
  return actualHash.length === expectedHash.length && crypto.timingSafeEqual(actualHash, expectedHash);
}

function normalizeStatus(value) {
  const status = String(value || 'pending').trim().toLowerCase();
  return ALLOWED_ORDER_STATUSES.includes(status) ? status : 'pending';
}

function computeDeliveryCharge(totalValue, deliveryZone) {
  const zone = String(deliveryZone || 'within_city').trim().toLowerCase().replace(/\s+/g, '_');
  const charge = DELIVERY_CHARGE_RULES[zone] ?? DELIVERY_CHARGE_RULES.within_city;
  if (Number(totalValue || 0) >= FREE_DELIVERY_THRESHOLD) {
    return 0;
  }
  return charge;
}

function escapeCsv(value) {
  const text = value == null ? '' : String(value);
  if (/[",\n]/.test(text)) {
    return '"' + text.replace(/"/g, '""') + '"';
  }
  return text;
}

function normalizeAgentName(agent) {
  const value = String(agent || '').trim();
  return value || 'Unassigned';
}

function parseCookies(rawCookieHeader) {
  const cookies = {};
  (rawCookieHeader || '').split(';').forEach((pair) => {
    const trimmed = pair.trim();
    if (!trimmed) return;
    const separatorIndex = trimmed.indexOf('=');
    if (separatorIndex === -1) {
      cookies[trimmed] = '';
      return;
    }
    const key = trimmed.slice(0, separatorIndex);
    const value = trimmed.slice(separatorIndex + 1);
    try {
      cookies[key] = decodeURIComponent(value);
    } catch (error) {
      cookies[key] = '';
    }
  });
  return cookies;
}

function toBase64Url(value) {
  return Buffer.from(value)
    .toString('base64')
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/g, '');
}

function fromBase64Url(value) {
  const normalized = value.replace(/-/g, '+').replace(/_/g, '/');
  const padding = normalized.length % 4 === 0 ? '' : '='.repeat(4 - (normalized.length % 4));
  return Buffer.from(normalized + padding, 'base64');
}

function getDeliveryAgentPin(agentName) {
  try {
    const pins = JSON.parse(process.env.DELIVERY_AGENT_PINS || '{}');
    return typeof pins[agentName] === 'string' ? pins[agentName] : '';
  } catch (error) {
    console.error('DELIVERY_AGENT_PINS must be a JSON object keyed by agent name.');
    return '';
  }
}

function isValidAgentPin(agentName, pin) {
  if (!DELIVERY_AGENTS.includes(agentName)) return false;
  const normalizedPin = String(pin || '').trim();
  if (!normalizedPin || normalizedPin.length > 128) return false;

  const credential = agentCredentials.get(agentName);
  if (credential) {
    if (!/^\d{6,12}$/.test(normalizedPin)) return false;
    const actualHash = crypto.scryptSync(normalizedPin, credential.salt, 64);
    const expectedHash = Buffer.from(credential.pin_hash, 'hex');
    return actualHash.length === expectedHash.length && crypto.timingSafeEqual(actualHash, expectedHash);
  }

  const expectedPin = getDeliveryAgentPin(agentName);
  if (!expectedPin) return false;
  const inputHash = hashInput(normalizedPin);
  const expectedHash = hashInput(expectedPin);
  return crypto.timingSafeEqual(Buffer.from(inputHash, 'hex'), Buffer.from(expectedHash, 'hex'));
}

function getAgentCredentialVersion(agentName) {
  const credential = agentCredentials.get(agentName);
  if (credential) return credential.version;
  const currentPin = getDeliveryAgentPin(agentName);
  return currentPin ? hashInput(currentPin) : '';
}

function getLoginFailureKey(req) {
  return req.ip || (req.socket && req.socket.remoteAddress) || 'unknown';
}

function isLoginLockedOut(req, res) {
  const key = getLoginFailureKey(req);
  const entry = loginFailures.get(key);
  if (!entry || Date.now() >= entry.lockedUntil) {
    loginFailures.delete(key);
    return false;
  }
  if (entry.attempts < LOGIN_ATTEMPT_LIMIT) return false;

  res.setHeader('Retry-After', Math.ceil((entry.lockedUntil - Date.now()) / 1000));
  res.status(429).json({ error: 'Too many sign-in attempts. Try again in 15 minutes.' });
  return true;
}

function recordLoginFailure(req) {
  const key = getLoginFailureKey(req);
  const now = Date.now();
  const previous = loginFailures.get(key);
  const entry = previous && now < previous.lockedUntil ? previous : { attempts: 0, lockedUntil: now + LOGIN_LOCKOUT_MS };
  entry.attempts += 1;
  entry.lockedUntil = now + LOGIN_LOCKOUT_MS;
  loginFailures.set(key, entry);
}

function clearLoginFailures(req) {
  loginFailures.delete(getLoginFailureKey(req));
}

function createStaffSessionToken(role, agentName) {
  const payload = {
    role,
    credentialHash: role === 'admin' ? ADMIN_CREDENTIAL_VERSION : getAgentCredentialVersion(agentName),
    agentName: role === 'agent' ? agentName : undefined,
    exp: Date.now() + (1000 * 60 * 60 * 8)
  };
  const encodedPayload = toBase64Url(JSON.stringify(payload));
  const signature = crypto.createHmac('sha256', ADMIN_SESSION_SECRET)
    .update(encodedPayload)
    .digest('hex');
  return `${encodedPayload}.${signature}`;
}

function verifyStaffSessionToken(token) {
  if (!token) return null;
  const parts = String(token).split('.');
  if (parts.length !== 2) return null;
  const [encodedPayload, signature] = parts;
  const expectedSignature = crypto.createHmac('sha256', ADMIN_SESSION_SECRET)
    .update(encodedPayload)
    .digest('hex');

  const signatureBuffer = Buffer.from(signature, 'hex');
  const expectedBuffer = Buffer.from(expectedSignature, 'hex');
  if (signatureBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(signatureBuffer, expectedBuffer)) {
    return null;
  }

  try {
    const payload = JSON.parse(fromBase64Url(encodedPayload).toString('utf8'));
    if (!payload.exp || Date.now() > Number(payload.exp)) {
      return null;
    }
    if (payload.role === 'admin' && payload.credentialHash === ADMIN_CREDENTIAL_VERSION) {
      return payload;
    }
    if (payload.role === 'agent' && DELIVERY_AGENTS.includes(payload.agentName)) {
      if (payload.credentialHash === getAgentCredentialVersion(payload.agentName)) {
        return payload;
      }
    }
    return null;
  } catch (error) {
    return null;
  }
}

function requireRole(role) {
  return async (req, res, next) => {
    if (role === 'admin') {
      await adminCredentialReady;
    }
    const cookies = parseCookies(req.headers.cookie || '');
    const session = verifyStaffSessionToken(cookies.staff_session);
    if (!session || session.role !== role) {
      return res.status(401).json({ error: `${role === 'admin' ? 'Admin' : 'Delivery agent'} session required. Please log in again.` });
    }
    req.staff = session;
    return next();
  };
}

const requireAdminAuth = requireRole('admin');
const requireAgentAuth = requireRole('agent');

function setStaffSessionCookie(req, res, token) {
  const secure = req.secure || req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
  res.setHeader('Set-Cookie', `staff_session=${encodeURIComponent(token)}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${60 * 60 * 8}${secure}`);
}

function formatPhoneForSms(rawPhone) {
  const digits = String(rawPhone || '').replace(/\D/g, '');
  if (!digits) return null;
  if (digits.length === 10) return `+91${digits}`;
  if (digits.length > 10 && !digits.startsWith('91')) return `+${digits}`;
  return `+${digits}`;
}

async function sendSmsMessage(phone, message) {
  const accountSid = process.env.TWILIO_ACCOUNT_SID;
  const authToken = process.env.TWILIO_AUTH_TOKEN;
  const fromNumber = process.env.TWILIO_PHONE_NUMBER;
  const toNumber = formatPhoneForSms(phone);

  if (!accountSid || !authToken || !fromNumber || !toNumber) {
    console.log('[SMS mock]', { to: toNumber || phone, message });
    return { mock: true };
  }

  const url = `https://api.twilio.com/2010-04-01/Accounts/${accountSid}/Messages.json`;
  const body = new URLSearchParams({
    From: fromNumber,
    To: toNumber,
    Body: message
  }).toString();

  const response = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: 'Basic ' + Buffer.from(`${accountSid}:${authToken}`).toString('base64'),
      'Content-Type': 'application/x-www-form-urlencoded;charset=UTF-8'
    },
    body
  });

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(`SMS sending failed: ${response.status} ${errorText}`);
  }

  return response.json();
}

async function sendReminderEmail(emailAddress, subject, message) {
  const webhookUrl = process.env.EMAIL_WEBHOOK_URL || process.env.MAIL_WEBHOOK_URL;

  if (!emailAddress) {
    return { mock: true, skipped: 'No customer email provided' };
  }

  if (!webhookUrl) {
    console.log('[EMAIL mock]', { to: emailAddress, subject, message });
    return { mock: true };
  }

  const response = await fetch(webhookUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ to: emailAddress, subject, message })
  });

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(`Email sending failed: ${response.status} ${errorText}`);
  }

  return response.json();
}

async function sendWhatsAppMessage(phone, message) {
  const accessToken = process.env.WHATSAPP_TOKEN || process.env.WHATSAPP_ACCESS_TOKEN;
  const phoneNumberId = process.env.WHATSAPP_PHONE_NUMBER_ID;
  const to = formatPhoneForSms(phone);

  if (!accessToken || !phoneNumberId || !to) {
    console.log('[WhatsApp mock]', { to, message });
    return { mock: true };
  }

  const url = `https://graph.facebook.com/v19.0/${phoneNumberId}/messages`;
  const response = await fetch(url, {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json'
    },
    body: JSON.stringify({
      messaging_product: 'whatsapp',
      to: to.replace(/^\+/, ''),
      type: 'text',
      text: { body: message }
    })
  });

  if (!response.ok) {
    const text = await response.text();
    throw new Error(`WhatsApp sending failed: ${response.status} ${text}`);
  }

  return response.json();
}

async function sendOrderConfirmationNotifications(order) {
  const customerName = order.customerName || 'Customer';
  const customerPhone = order.customerPhone;
  const customerEmail = order.customerEmail;
  const orderId = order.id;
  const total = Number(order.total || 0);
  const paymentMethod = order.paymentMethod || 'cash_on_delivery';
  const paymentNote = paymentMethod === 'upi'
    ? 'UPI payment is pending manual shop verification.'
    : 'Payment due on delivery (cash on delivery).';

  const smsMessage = `Hello ${customerName}, your order ${orderId} has been placed. Total: ₹${total}. ${paymentNote} We will update you as it progresses.`;
  const whatsappMessage = `Hello ${customerName}! Your order ${orderId} has been placed successfully. Total: ₹${total}. ${paymentNote} We'll keep you updated on every status change.`;
  const emailSubject = `Order placed successfully: ${orderId}`;
  const emailMessage = `Hello ${customerName},\n\nYour order ${orderId} has been successfully placed.\nTotal: ₹${total}.\n${paymentNote}\nWe will keep you updated on its progress.`;

  try {
    if (customerPhone) {
      await sendSmsMessage(customerPhone, smsMessage);
      await sendWhatsAppMessage(customerPhone, whatsappMessage);
    }
    if (customerEmail) {
      await sendReminderEmail(customerEmail, emailSubject, emailMessage);
    }
  } catch (error) {
    console.error('Order confirmation notification failed:', error.message);
  }
}

function getDailySummaryData() {
  return new Promise((resolve, reject) => {
    const today = new Date().toISOString().slice(0, 10);

    db.all(
      `
        SELECT
          COUNT(*) AS total_orders,
          COALESCE(SUM(total), 0) AS revenue,
          COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0) AS pending_orders,
          COALESCE(SUM(CASE WHEN status = 'delivered' THEN 1 ELSE 0 END), 0) AS delivered_orders
        FROM orders
        WHERE substr(created_at, 1, 10) = ?
      `,
      [today],
      (err, rows) => {
        if (err) {
          reject(err);
          return;
        }

        const row = rows[0] || {};
        resolve({
          date: today,
          totalOrders: Number(row.total_orders || 0),
          revenue: Number(row.revenue || 0),
          pendingOrders: Number(row.pending_orders || 0),
          deliveredOrders: Number(row.delivered_orders || 0)
        });
      }
    );
  });
}

function initializeAdminCredential(db) {
  db.run(
    `CREATE TABLE IF NOT EXISTS admin_credentials (
      id INTEGER PRIMARY KEY CHECK (id = 1),
      salt TEXT NOT NULL,
      pin_hash TEXT NOT NULL,
      version TEXT NOT NULL
    )`,
    (createError) => {
      if (createError) {
        console.error('Failed to create admin credential storage:', createError.message);
        process.exit(1);
        return;
      }

      db.get('SELECT salt, pin_hash, version FROM admin_credentials WHERE id = 1', (readError, row) => {
        if (readError) {
          console.error('Failed to read admin credential:', readError.message);
          process.exit(1);
          return;
        }

        if (row) {
          adminCredential = row;
          ADMIN_CREDENTIAL_VERSION = row.version;
          resolveAdminCredentialReady();
          return;
        }

        const credential = createAdminCredential(process.env.ADMIN_PIN || '1234');
        db.run(
          'INSERT INTO admin_credentials (id, salt, pin_hash, version) VALUES (1, ?, ?, ?)',
          [credential.salt, credential.pinHash, credential.version],
          (insertError) => {
            if (insertError) {
              console.error('Failed to initialize admin credential:', insertError.message);
              process.exit(1);
              return;
            }
            adminCredential = { salt: credential.salt, pin_hash: credential.pinHash, version: credential.version };
            ADMIN_CREDENTIAL_VERSION = credential.version;
            resolveAdminCredentialReady();
          }
        );
      });
    }
  );
}

function initializeAgentCredentials(db) {
  db.run(
    `CREATE TABLE IF NOT EXISTS agent_credentials (
      agent_name TEXT PRIMARY KEY,
      salt TEXT NOT NULL,
      pin_hash TEXT NOT NULL,
      version TEXT NOT NULL
    )`,
    (createError) => {
      if (createError) {
        console.error('Failed to create agent credential storage:', createError.message);
        process.exit(1);
        return;
      }

      db.all('SELECT agent_name, salt, pin_hash, version FROM agent_credentials', (readError, rows) => {
        if (readError) {
          console.error('Failed to read agent credentials:', readError.message);
          process.exit(1);
          return;
        }

        (rows || []).forEach((row) => {
          if (DELIVERY_AGENTS.includes(row.agent_name)) {
            agentCredentials.set(row.agent_name, row);
          }
        });
        resolveAgentCredentialsReady();
      });
    }
  );
}

function initializeDatabase() {
  const db = new sqlite3.Database(DB_PATH, (err) => {
    if (err) {
      console.error('Failed to open database:', err.message);
      process.exit(1);
    }

    db.serialize(() => {
      db.run(`
        CREATE TABLE IF NOT EXISTS products (
          id TEXT PRIMARY KEY,
          name TEXT NOT NULL,
          emoji TEXT,
          category TEXT,
          description TEXT,
          price REAL,
          unit TEXT,
          available INTEGER DEFAULT 1,
          image TEXT,
          discount_percent REAL DEFAULT 0
        )
      `);

      db.all('PRAGMA table_info(products)', (pragmaErr, columns) => {
        if (pragmaErr) {
          console.error('Failed to inspect products schema:', pragmaErr.message);
          return;
        }

        const columnsSet = new Set((columns || []).map((column) => column.name));
        if (!columnsSet.has('image')) {
          db.run('ALTER TABLE products ADD COLUMN image TEXT', (error) => {
            if (error) console.error('Failed to add product image support:', error.message);
          });
        }
        if (!columnsSet.has('discount_percent')) {
          db.run('ALTER TABLE products ADD COLUMN discount_percent REAL DEFAULT 0', (error) => {
            if (error) console.error('Failed to add product discount support:', error.message);
          });
        }
      });

      db.run(`
        CREATE TABLE IF NOT EXISTS customer_profiles (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          name TEXT NOT NULL,
          phone TEXT UNIQUE NOT NULL,
          email TEXT,
          address TEXT,
          salt TEXT NOT NULL,
          password_hash TEXT NOT NULL,
          created_at TEXT NOT NULL,
          updated_at TEXT NOT NULL
        )
      `);

      db.run(`
        CREATE TABLE IF NOT EXISTS orders (
          id TEXT PRIMARY KEY,
          customer_name TEXT,
          customer_phone TEXT,
          customer_address TEXT,
          delivery_preference TEXT,
          payment_method TEXT DEFAULT 'cash_on_delivery',
          payment_status TEXT DEFAULT 'due_on_delivery',
          items TEXT,
          total REAL,
          created_at TEXT,
          confirmed INTEGER DEFAULT 0
        )
      `);

      db.run(`
        CREATE TABLE IF NOT EXISTS agent_locations (
          agent_name TEXT PRIMARY KEY,
          latitude REAL NOT NULL,
          longitude REAL NOT NULL,
          accuracy REAL,
          updated_at TEXT NOT NULL
        )
      `);

      db.all('PRAGMA table_info(customer_profiles)', (pragmaErr, columns) => {
        if (pragmaErr) {
          console.error('Failed to inspect customer profile schema:', pragmaErr.message);
          return;
        }

        const profileColumnsSet = new Set((columns || []).map((column) => column.name));
        const requiredProfileColumns = [
          ['name', 'TEXT NOT NULL'],
          ['phone', 'TEXT UNIQUE NOT NULL'],
          ['email', 'TEXT'],
          ['address', 'TEXT'],
          ['salt', 'TEXT NOT NULL'],
          ['password_hash', 'TEXT NOT NULL'],
          ['created_at', 'TEXT NOT NULL'],
          ['updated_at', 'TEXT NOT NULL']
        ];

        requiredProfileColumns.forEach(([columnName, columnDefinition]) => {
          if (!profileColumnsSet.has(columnName)) {
            db.run(`ALTER TABLE customer_profiles ADD COLUMN ${columnName} ${columnDefinition}`);
          }
        });
      });

      initializeAdminCredential(db);
      initializeAgentCredentials(db);

      db.all('PRAGMA table_info(orders)', (pragmaErr, columns) => {
        if (pragmaErr) {
          console.error('Failed to inspect orders schema:', pragmaErr.message);
          return;
        }

        const columnsSet = new Set((columns || []).map((column) => column.name));
        const requiredColumns = [
          ['customer_name', 'TEXT'],
          ['customer_phone', 'TEXT'],
          ['customer_address', 'TEXT'],
          ['customer_email', 'TEXT'],
          ['delivery_preference', 'TEXT'],
          ['payment_method', 'TEXT DEFAULT "cash_on_delivery"'],
          ['payment_status', 'TEXT DEFAULT "due_on_delivery"'],
          ['delivery_zone', 'TEXT DEFAULT "within_city"'],
          ['delivery_charge', 'REAL DEFAULT 0'],
          ['delivery_agent', 'TEXT DEFAULT "Unassigned"'],
          ['items', 'TEXT'],
          ['total', 'REAL'],
          ['created_at', 'TEXT'],
          ['confirmed', 'INTEGER DEFAULT 0'],
          ['status', 'TEXT DEFAULT "pending"']
        ];

        requiredColumns.forEach(([columnName, columnDefinition]) => {
          if (!columnsSet.has(columnName)) {
            db.run(`ALTER TABLE orders ADD COLUMN ${columnName} ${columnDefinition}`);
          }
        });
      });

      db.get('SELECT COUNT(*) AS count FROM products', (error, row) => {
        if (error) {
          console.error('Failed to count products:', error.message);
          return;
        }

        if (row.count === 0) {
          const insert = db.prepare(`
            INSERT OR IGNORE INTO products (id, name, emoji, category, description, price, unit, available)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
          `);

          defaults.forEach((product) => {
            insert.run(
              product.id,
              product.name,
              product.emoji,
              product.category,
              product.desc,
              product.price,
              product.unit,
              product.available ? 1 : 0
            );
          });

          insert.finalize(() => {
            console.log('Seeded default products into', DB_PATH);
          });
        }
        const qualityDescriptions = [
          ['milk', 'Fresh, hygienically handled cow milk with natural creaminess; packed and delivered daily for consistent taste and purity.'],
          ['dahi', 'Freshly set, thick and creamy curd made for smooth texture and a naturally tangy taste.'],
          ['paneer', 'Soft, fresh paneer with clean dairy flavor, rich protein and a smooth texture that holds its shape while cooking.'],
          ['butter', 'Rich, creamy desi butter with a fresh aroma, smooth consistency and hygienic cold storage.'],
          ['ghee', 'Pure, aromatic ghee with a rich flavor and traditional grainy texture for everyday cooking.'],
          ['chicken', 'Fresh, well-cleaned chicken with hygienic handling, firm texture and natural taste; cut according to your order.'],
          ['eggs', 'Farm-fresh eggs selected for clean shells, consistent size and dependable freshness for daily use.'],
          ['milk-plan', 'Reliable daily milk service with fresh quality, consistent quantity and convenient scheduled doorstep delivery.']
        ];
        qualityDescriptions.forEach(([id, description]) => {
          db.run('UPDATE products SET description = ? WHERE id = ? AND (description IS NULL OR description = "" OR description IN (?, ?, ?, ?, ?, ?, ?, ?))',
            [description, id,
              'Fresh cow milk for everyday use',
              'Creamy and fresh curd',
              'Soft paneer for meals and snacks',
              'Rich and creamy desi butter',
              'Aromatic pure ghee for cooking',
              'Fresh chicken for your family meals',
              'Farm fresh eggs daily available',
              'Monthly milk package for home']);
        });
      });
    });

    console.log('Database ready at', DB_PATH);
  });

  return db;
}

const db = initializeDatabase();
const locationCleanupTimer = setInterval(() => {
  const cutoff = new Date(Date.now() - 2 * 60 * 1000).toISOString();
  db.run('DELETE FROM agent_locations WHERE updated_at < ?', [cutoff], (err) => {
    if (err) console.error('Failed to expire stale agent locations:', err.message);
  });
}, 60 * 1000);
locationCleanupTimer.unref();

app.use(express.json({ limit: '8mb' }));
app.use(express.static(__dirname, { index: false }));

app.get('/', (req, res) => {
  res.sendFile(HTML_FILE);
});

app.get('/api/products', (req, res) => {
  db.all('SELECT * FROM products ORDER BY rowid', (err, rows) => {
    if (err) {
      console.error('Error fetching products:', err.message);
      return res.status(500).json({ error: 'Failed to fetch products' });
    }

    const products = rows.map((row) => ({
      id: row.id,
      name: row.name,
      emoji: row.emoji,
      category: row.category,
      desc: row.description,
      price: row.price,
      unit: row.unit,
      available: !!row.available,
      image: row.image || '',
      discountPercent: Number(row.discount_percent) || 0
    }));

    res.json(products);
  });
});

function sanitizeCustomerProfile(row) {
  if (!row) return null;
  return {
    id: row.id,
    name: row.name,
    phone: row.phone,
    email: row.email || '',
    address: row.address || '',
    createdAt: row.created_at,
    updatedAt: row.updated_at
  };
}

app.get('/api/customer/profile', (req, res) => {
  const phone = String(req.query.phone || '').replace(/\D/g, '');

  if (!phone || !/^\d{10}$/.test(phone)) {
    return res.status(400).json({ error: 'A valid 10-digit phone number is required.' });
  }

  db.get('SELECT * FROM customer_profiles WHERE phone = ?', [phone], (err, row) => {
    if (err) {
      console.error('Failed to load customer profile:', err.message);
      return res.status(500).json({ error: 'Failed to load customer profile' });
    }

    if (!row) {
      return res.status(404).json({ error: 'No customer profile found for this phone number.' });
    }

    res.json({ ok: true, profile: sanitizeCustomerProfile(row) });
  });
});

app.post('/api/customer/profile', (req, res) => {
  const rawName = String(req.body && req.body.name || '').trim();
  const rawPhone = String(req.body && req.body.phone || '').replace(/\D/g, '');
  const rawEmail = String(req.body && req.body.email || '').trim();
  const rawAddress = String(req.body && req.body.address || '').trim();
  const password = String(req.body && req.body.password || '');

  if (!rawName || !rawAddress || !password) {
    return res.status(400).json({ error: 'Name, address and password are required.' });
  }

  if (!/^\d{10}$/.test(rawPhone)) {
    return res.status(400).json({ error: 'A valid 10-digit mobile number is required.' });
  }

  if (password.length < 4 || password.length > 128) {
    return res.status(400).json({ error: 'Password must be 4-128 characters long.' });
  }

  if (rawEmail && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(rawEmail)) {
    return res.status(400).json({ error: 'Email format is invalid.' });
  }

  const now = new Date().toISOString();
  const credential = createCustomerProfileCredential(password);

  db.get('SELECT * FROM customer_profiles WHERE phone = ?', [rawPhone], (lookupError, existingRow) => {
    if (lookupError) {
      console.error('Failed to check customer profile:', lookupError.message);
      return res.status(500).json({ error: 'Failed to save customer profile' });
    }

    if (existingRow) {
      db.run(
        `UPDATE customer_profiles
         SET name = ?, email = ?, address = ?, salt = ?, password_hash = ?, updated_at = ?
         WHERE phone = ?`,
        [rawName, rawEmail || null, rawAddress, credential.salt, credential.passwordHash, now, rawPhone],
        (updateError) => {
          if (updateError) {
            console.error('Failed to update customer profile:', updateError.message);
            return res.status(500).json({ error: 'Failed to update customer profile' });
          }

          res.json({
            ok: true,
            profile: {
              id: existingRow.id,
              name: rawName,
              phone: rawPhone,
              email: rawEmail,
              address: rawAddress,
              createdAt: existingRow.created_at,
              updatedAt: now
            }
          });
        }
      );
      return;
    }

    db.run(
      `INSERT INTO customer_profiles (name, phone, email, address, salt, password_hash, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
      [rawName, rawPhone, rawEmail || null, rawAddress, credential.salt, credential.passwordHash, now, now],
      function (insertError) {
        if (insertError) {
          console.error('Failed to create customer profile:', insertError.message);
          return res.status(500).json({ error: 'Failed to create customer profile' });
        }

        db.get('SELECT * FROM customer_profiles WHERE id = ?', [this.lastID], (readError, insertedRow) => {
          if (readError) {
            console.error('Failed to read new customer profile:', readError.message);
            return res.status(500).json({ error: 'Failed to load the new customer profile' });
          }

          res.status(201).json({ ok: true, profile: sanitizeCustomerProfile(insertedRow) });
        });
      }
    );
  });
});

app.post('/api/customer/profile/login', (req, res) => {
  const rawPhone = String(req.body && req.body.phone || '').replace(/\D/g, '');
  const password = String(req.body && req.body.password || '');

  if (!/^\d{10}$/.test(rawPhone) || !password) {
    return res.status(400).json({ error: 'Phone and password are required.' });
  }

  db.get('SELECT * FROM customer_profiles WHERE phone = ?', [rawPhone], (err, row) => {
    if (err) {
      console.error('Failed to validate customer login:', err.message);
      return res.status(500).json({ error: 'Failed to verify customer login' });
    }

    if (!row) {
      return res.status(401).json({ error: 'No profile found for this phone number.' });
    }

    const credential = {
      salt: row.salt,
      password_hash: row.password_hash
    };

    if (!isValidCustomerProfilePassword(password, credential)) {
      return res.status(401).json({ error: 'Invalid password.' });
    }

    res.json({ ok: true, profile: sanitizeCustomerProfile(row) });
  });
});

app.put('/api/products', requireAdminAuth, (req, res) => {
  const incoming = Array.isArray(req.body) ? req.body : [];
  if (!incoming.length) {
    return res.status(400).json({ error: 'Product list required' });
  }

  const normalizedProducts = [];
  for (const product of incoming) {
    const discountPercent = Number(product.discountPercent || 0);
    const image = String(product.image || '');
    if (!Number.isFinite(discountPercent) || discountPercent < 0 || discountPercent > 100) {
      return res.status(400).json({ error: 'Discount must be between 0 and 100 percent.' });
    }
    if (image && (!/^data:image\/jpeg;base64,[A-Za-z0-9+/]+={0,2}$/.test(image) || image.length > 900000)) {
      return res.status(400).json({ error: 'Product photos must be valid JPEG images under 700 KB.' });
    }
    normalizedProducts.push({ ...product, image, discountPercent });
  }

  db.serialize(() => {
    db.run('DELETE FROM products');

    const stmt = db.prepare(`
      INSERT INTO products (id, name, emoji, category, description, price, unit, available, image, discount_percent)
      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    `);

    normalizedProducts.forEach((product) => {
      stmt.run(
        product.id,
        product.name,
        product.emoji || '',
        product.category || 'General',
        product.desc || '',
        product.price === null ? null : Number(product.price),
        product.unit || '',
        product.available ? 1 : 0,
        product.image,
        product.discountPercent
      );
    });

    stmt.finalize(() => {
      res.json({ ok: true, count: normalizedProducts.length });
    });
  });
});

app.get('/api/orders', requireAdminAuth, (req, res) => {
  const statusFilter = String(req.query.status || '').trim();
  const monthFilter = String(req.query.month || '').trim();
  const fromDate = String(req.query.from || '').trim();
  const toDate = String(req.query.to || '').trim();

  let query = 'SELECT * FROM orders WHERE 1 = 1';
  const params = [];

  if (statusFilter && statusFilter !== 'all') {
    query += ' AND status = ?';
    params.push(statusFilter);
  }

  if (monthFilter) {
    query += ' AND substr(created_at, 1, 7) = ?';
    params.push(monthFilter);
  }

  if (fromDate) {
    query += ' AND substr(created_at, 1, 10) >= ?';
    params.push(fromDate);
  }

  if (toDate) {
    query += ' AND substr(created_at, 1, 10) <= ?';
    params.push(toDate);
  }

  query += ' ORDER BY created_at DESC LIMIT 200';

  db.all(query, params, (err, rows) => {
    if (err) {
      return res.status(500).json({ error: 'Failed to fetch orders' });
    }

    const orders = rows.map((row) => ({
      id: row.id,
      customerName: row.customer_name,
      customerPhone: row.customer_phone,
      customerAddress: row.customer_address,
      customerEmail: row.customer_email,
      deliveryPreference: row.delivery_preference,
      paymentMethod: row.payment_method || 'cash_on_delivery',
      paymentStatus: row.payment_status || 'due_on_delivery',
      deliveryZone: row.delivery_zone || 'within_city',
      deliveryCharge: Number(row.delivery_charge || 0),
      deliveryAgent: normalizeAgentName(row.delivery_agent),
      items: (() => {
        try {
          return JSON.parse(row.items || '[]');
        } catch (error) {
          return [];
        }
      })(),
      total: Number(row.total || 0),
      createdAt: row.created_at,
      confirmed: !!row.confirmed,
      status: normalizeStatus(row.status || (row.confirmed ? 'confirmed' : 'pending'))
    }));

    res.json(orders);
  });
});

app.get('/api/orders/track', (req, res) => {
  const { id, phone } = req.query;

  if (!id && !phone) {
    return res.status(400).json({ error: 'Provide order id or customer phone' });
  }

  let query = 'SELECT * FROM orders WHERE 1 = 1';
  const params = [];

  if (id) {
    query += ' AND id = ?';
    params.push(String(id));
  }

  if (phone) {
    query += ' AND customer_phone = ?';
    params.push(String(phone));
  }

  query += ' ORDER BY created_at DESC LIMIT 20';

  db.all(query, params, (err, rows) => {
    if (err) {
      console.error('Error tracking orders:', err.message);
      return res.status(500).json({ error: 'Failed to fetch order status' });
    }

    const orders = rows.map((row) => ({
      id: row.id,
      customerName: row.customer_name,
      customerPhone: row.customer_phone,
      customerAddress: row.customer_address,
      customerEmail: row.customer_email,
      deliveryPreference: row.delivery_preference,
      paymentMethod: row.payment_method || 'cash_on_delivery',
      paymentStatus: row.payment_status || 'due_on_delivery',
      deliveryZone: row.delivery_zone || 'within_city',
      deliveryCharge: Number(row.delivery_charge || 0),
      deliveryAgent: normalizeAgentName(row.delivery_agent),
      items: (() => {
        try {
          return JSON.parse(row.items || '[]');
        } catch (error) {
          return [];
        }
      })(),
      total: Number(row.total || 0),
      createdAt: row.created_at,
      confirmed: !!row.confirmed,
      status: normalizeStatus(row.status || (row.confirmed ? 'confirmed' : 'pending'))
    }));

    res.json(orders);
  });
});

app.post('/api/admin/verify', async (req, res) => {
  await adminCredentialReady;
  if (isLoginLockedOut(req, res)) return;
  const pin = req.body && req.body.pin;

  if (isValidAdminPin(pin)) {
    clearLoginFailures(req);
    const sessionToken = createStaffSessionToken('admin');
    setStaffSessionCookie(req, res, sessionToken);
    return res.json({ ok: true, message: 'PIN verified' });
  }

  recordLoginFailure(req);
  return res.status(401).json({ error: 'Invalid admin PIN' });
});

app.get('/api/admin/session', requireAdminAuth, (req, res) => {
  res.json({ ok: true, role: 'admin' });
});

app.post('/api/admin/change-pin', requireAdminAuth, (req, res) => {
  const currentPin = req.body && req.body.currentPin;
  const newPin = String(req.body && req.body.newPin || '').trim();

  if (!isValidAdminPin(currentPin)) {
    return res.status(401).json({ error: 'Current admin password is incorrect.' });
  }
  if (newPin.length < 8 || newPin.length > 128) {
    return res.status(400).json({ error: 'New password must be between 8 and 128 characters.' });
  }

  const nextCredential = createAdminCredential(newPin);
  db.run(
    'UPDATE admin_credentials SET salt = ?, pin_hash = ?, version = ? WHERE id = 1',
    [nextCredential.salt, nextCredential.pinHash, nextCredential.version],
    function (err) {
      if (err) {
        console.error('Failed to update admin password:', err.message);
        return res.status(500).json({ error: 'Failed to save the new admin password.' });
      }
      if (!this.changes) {
        return res.status(500).json({ error: 'Admin credential storage is not initialized.' });
      }

      adminCredential = {
        salt: nextCredential.salt,
        pin_hash: nextCredential.pinHash,
        version: nextCredential.version
      };
      ADMIN_CREDENTIAL_VERSION = nextCredential.version;
      clearLoginFailures(req);
      setStaffSessionCookie(req, res, createStaffSessionToken('admin'));
      res.json({ ok: true, message: 'Admin password changed. Other admin sessions were signed out.' });
    }
  );
});

app.post('/api/admin/logout', (req, res) => {
  res.setHeader('Set-Cookie', 'staff_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0');
  res.json({ ok: true, loggedOut: true });
});

app.post('/api/agent/login', async (req, res) => {
  await agentCredentialsReady;
  if (isLoginLockedOut(req, res)) return;
  const agentName = String(req.body && req.body.agentName || '').trim();
  const pin = req.body && req.body.pin;
  if (!isValidAgentPin(agentName, pin)) {
    recordLoginFailure(req);
    return res.status(401).json({ error: 'Invalid agent name or PIN. Ask the administrator to configure your access.' });
  }

  clearLoginFailures(req);
  setStaffSessionCookie(req, res, createStaffSessionToken('agent', agentName));
  return res.json({ ok: true, agent: agentName });
});

app.post('/api/agent/logout', requireAgentAuth, (req, res) => {
  db.run('DELETE FROM agent_locations WHERE agent_name = ?', [req.staff.agentName], (err) => {
    if (err) {
      console.error('Failed to clear agent location on logout:', err.message);
      return res.status(500).json({ error: 'Failed to log out delivery agent' });
    }
    res.setHeader('Set-Cookie', 'staff_session=; Path=/; HttpOnly; SameSite=Strict; Max-Age=0');
    res.json({ ok: true, loggedOut: true });
  });
});

app.get('/api/agent/orders', requireAgentAuth, (req, res) => {
  db.all(
    `SELECT * FROM orders WHERE delivery_agent = ? AND status NOT IN ('delivered', 'cancelled')
     ORDER BY created_at DESC LIMIT 100`,
    [req.staff.agentName],
    (err, rows) => {
      if (err) {
        console.error('Failed to fetch agent orders:', err.message);
        return res.status(500).json({ error: 'Failed to fetch assigned orders' });
      }

      const orders = rows.map((row) => ({
        id: row.id,
        customerName: row.customer_name,
        customerPhone: row.customer_phone,
        customerAddress: row.customer_address,
        paymentMethod: row.payment_method || 'cash_on_delivery',
        paymentStatus: row.payment_status || 'due_on_delivery',
        items: (() => {
          try {
            return JSON.parse(row.items || '[]');
          } catch (error) {
            return [];
          }
        })(),
        total: Number(row.total || 0),
        createdAt: row.created_at,
        status: normalizeStatus(row.status || (row.confirmed ? 'confirmed' : 'pending'))
      }));

      res.json({ agent: req.staff.agentName, orders });
    }
  );
});

app.patch('/api/agent/orders/:id/status', requireAgentAuth, (req, res) => {
  const { id } = req.params;
  const status = String(req.body && req.body.status || '').trim().toLowerCase();
  if (!ALLOWED_AGENT_STATUSES.includes(status)) {
    return res.status(400).json({ error: 'Delivery agents may only mark orders out for delivery or delivered.' });
  }

  db.run(
    `UPDATE orders SET status = ?, confirmed = 1
     WHERE id = ? AND delivery_agent = ? AND status NOT IN ('delivered', 'cancelled')`,
    [status, id, req.staff.agentName],
    function (err) {
      if (err) {
        console.error('Failed to update agent order:', err.message);
        return res.status(500).json({ error: 'Failed to update order status' });
      }
      if (!this.changes) {
        return res.status(404).json({ error: 'Assigned active order not found' });
      }
      res.json({ ok: true, id, status });
    }
  );
});

app.put('/api/agent/location', requireAgentAuth, (req, res) => {
  const latitude = Number(req.body && req.body.latitude);
  const longitude = Number(req.body && req.body.longitude);
  const accuracy = Number(req.body && req.body.accuracy);

  if (!Number.isFinite(latitude) || latitude < -90 || latitude > 90 ||
      !Number.isFinite(longitude) || longitude < -180 || longitude > 180) {
    return res.status(400).json({ error: 'Valid latitude and longitude are required.' });
  }

  const updatedAt = new Date().toISOString();
  db.run(
    `INSERT INTO agent_locations (agent_name, latitude, longitude, accuracy, updated_at)
     VALUES (?, ?, ?, ?, ?)
     ON CONFLICT(agent_name) DO UPDATE SET
       latitude = excluded.latitude,
       longitude = excluded.longitude,
       accuracy = excluded.accuracy,
       updated_at = excluded.updated_at`,
    [req.staff.agentName, latitude, longitude, Number.isFinite(accuracy) ? accuracy : null, updatedAt],
    (err) => {
      if (err) {
        console.error('Failed to update agent location:', err.message);
        return res.status(500).json({ error: 'Failed to share agent location' });
      }
      res.json({ ok: true, updatedAt });
    }
  );
});

app.delete('/api/agent/location', requireAgentAuth, (req, res) => {
  db.run('DELETE FROM agent_locations WHERE agent_name = ?', [req.staff.agentName], (err) => {
    if (err) {
      console.error('Failed to stop location sharing:', err.message);
      return res.status(500).json({ error: 'Failed to stop location sharing' });
    }
    res.json({ ok: true });
  });
});

app.get('/api/admin/agent-locations', requireAdminAuth, (req, res) => {
  const cutoff = new Date(Date.now() - 2 * 60 * 1000).toISOString();
  db.all(
    `SELECT agent_name AS agent, latitude, longitude, accuracy, updated_at AS updatedAt
     FROM agent_locations WHERE updated_at >= ? ORDER BY agent_name`,
    [cutoff],
    (err, rows) => {
      if (err) {
        console.error('Failed to read agent locations:', err.message);
        return res.status(500).json({ error: 'Failed to load delivery agent locations' });
      }
      res.json(rows);
    }
  );
});

app.post('/api/customer/login', (req, res) => {
  const { orderId, phone } = req.body || {};

  if (!orderId || !phone) {
    return res.status(400).json({ error: 'Order ID and phone number are required.' });
  }

  db.get('SELECT * FROM orders WHERE id = ? AND customer_phone = ?', [String(orderId), String(phone)], (err, row) => {
    if (err) {
      console.error('Customer login error:', err.message);
      return res.status(500).json({ error: 'Failed to verify customer login' });
    }

    if (!row) {
      return res.status(401).json({ error: 'No matching order found for this phone number.' });
    }

    const order = {
      id: row.id,
      customerName: row.customer_name,
      customerPhone: row.customer_phone,
      customerAddress: row.customer_address,
      customerEmail: row.customer_email,
      deliveryPreference: row.delivery_preference,
      paymentMethod: row.payment_method || 'cash_on_delivery',
      paymentStatus: row.payment_status || 'due_on_delivery',
      deliveryZone: row.delivery_zone || 'within_city',
      deliveryCharge: Number(row.delivery_charge || 0),
      deliveryAgent: normalizeAgentName(row.delivery_agent),
      items: (() => {
        try {
          return JSON.parse(row.items || '[]');
        } catch (error) {
          return [];
        }
      })(),
      total: Number(row.total || 0),
      createdAt: row.created_at,
      confirmed: !!row.confirmed,
      status: normalizeStatus(row.status || (row.confirmed ? 'confirmed' : 'pending'))
    };

    res.json({ ok: true, order });
  });
});

app.patch('/api/orders/:id/confirm', requireAdminAuth, (req, res) => {
  const { id } = req.params;

  db.run('UPDATE orders SET confirmed = 1, status = ? WHERE id = ?', ['confirmed', id], function (err) {
    if (err) {
      console.error('Error confirming order:', err.message);
      return res.status(500).json({ error: 'Failed to confirm order' });
    }

    if (this.changes === 0) {
      return res.status(404).json({ error: 'Order not found' });
    }

    res.json({ ok: true, id });
  });
});

app.patch('/api/orders/:id/status', requireAdminAuth, async (req, res) => {
  const { id } = req.params;
  const status = normalizeStatus(req.body && req.body.status);

  db.get('SELECT * FROM orders WHERE id = ?', [id], async (err, row) => {
    if (err) {
      console.error('Error fetching order before update:', err.message);
      return res.status(500).json({ error: 'Failed to fetch order' });
    }

    if (!row) {
      return res.status(404).json({ error: 'Order not found' });
    }

    db.run('UPDATE orders SET status = ?, confirmed = ? WHERE id = ?', [status, status === 'cancelled' ? 0 : 1, id], async function (dbErr) {
      if (dbErr) {
        console.error('Error updating order status:', dbErr.message);
        return res.status(500).json({ error: 'Failed to update order status' });
      }

      try {
        const orderPayload = {
          id: row.id,
          customerName: row.customer_name,
          customerPhone: row.customer_phone,
          customerEmail: row.customer_email,
          status
        };

        const message = `Hello ${row.customer_name}, your order ${row.id} status is now: ${status.replace(/_/g, ' ')}.`;
        const whatsappMessage = `Hello ${row.customer_name}! Your order ${row.id} status is now ${status.replace(/_/g, ' ')}.`;
        if (row.customer_phone) {
          await sendSmsMessage(row.customer_phone, message);
          await sendWhatsAppMessage(row.customer_phone, whatsappMessage);
        }
        if (row.customer_email) {
          await sendReminderEmail(row.customer_email, `Order status update: ${status}`, message);
        }
      } catch (notificationError) {
        console.error('Notification error:', notificationError.message);
      }

      res.json({ ok: true, id, status });
    });
  });
});

app.patch('/api/orders/:id/payment', requireAdminAuth, (req, res) => {
  const { id } = req.params;
  const paymentStatus = String(req.body && req.body.paymentStatus || '').trim().toLowerCase();
  if (paymentStatus !== 'paid') {
    return res.status(400).json({ error: 'Payment can only be marked as received.' });
  }

  db.run('UPDATE orders SET payment_status = ? WHERE id = ?', [paymentStatus, id], function (err) {
    if (err) {
      console.error('Error updating payment status:', err.message);
      return res.status(500).json({ error: 'Failed to update payment status.' });
    }
    if (!this.changes) {
      return res.status(404).json({ error: 'Order not found.' });
    }
    res.json({ ok: true, id, paymentStatus });
  });
});

app.patch('/api/orders/:id/assign-agent', requireAdminAuth, (req, res) => {
  const { id } = req.params;
  const agentName = normalizeAgentName(req.body && req.body.agent);
  if (agentName !== 'Unassigned' && !DELIVERY_AGENTS.includes(agentName)) {
    return res.status(400).json({ error: 'Select a valid delivery agent.' });
  }

  db.run('UPDATE orders SET delivery_agent = ? WHERE id = ?', [agentName, id], function (err) {
    if (err) {
      console.error('Error assigning agent:', err.message);
      return res.status(500).json({ error: 'Failed to assign delivery agent' });
    }

    if (this.changes === 0) {
      return res.status(404).json({ error: 'Order not found' });
    }

    res.json({ ok: true, id, agent: agentName });
  });
});

app.post('/api/orders/:id/sms', requireAdminAuth, async (req, res) => {
  const { id } = req.params;
  const { message } = req.body || {};

  db.get('SELECT * FROM orders WHERE id = ?', [id], async (err, row) => {
    if (err) {
      console.error('Error fetching order for SMS:', err.message);
      return res.status(500).json({ error: 'Failed to fetch order' });
    }
    if (!row) {
      return res.status(404).json({ error: 'Order not found' });
    }

    try {
      const text = String(message || `Hello ${row.customer_name}, this is a status update for order ${row.id}.`);
      await sendSmsMessage(row.customer_phone, text);
      res.json({ ok: true, id, sent: true });
    } catch (error) {
      console.error('SMS send error:', error.message);
      res.status(500).json({ error: 'Failed to send SMS update' });
    }
  });
});

app.post('/api/orders/:id/whatsapp', requireAdminAuth, async (req, res) => {
  const { id } = req.params;
  const { message } = req.body || {};

  db.get('SELECT * FROM orders WHERE id = ?', [id], async (err, row) => {
    if (err) {
      console.error('Error fetching order for WhatsApp:', err.message);
      return res.status(500).json({ error: 'Failed to fetch order' });
    }
    if (!row) {
      return res.status(404).json({ error: 'Order not found' });
    }

    try {
      const text = String(message || `Hello ${row.customer_name}, this is an update for order ${row.id}.`);
      await sendWhatsAppMessage(row.customer_phone, text);
      res.json({ ok: true, id, sent: true });
    } catch (error) {
      console.error('WhatsApp send error:', error.message);
      res.status(500).json({ error: 'Failed to send WhatsApp update' });
    }
  });
});

app.post('/api/orders/:id/email', requireAdminAuth, async (req, res) => {
  const { id } = req.params;
  const { email, subject, message } = req.body || {};

  db.get('SELECT * FROM orders WHERE id = ?', [id], async (err, row) => {
    if (err) {
      console.error('Error fetching order for email:', err.message);
      return res.status(500).json({ error: 'Failed to fetch order' });
    }
    if (!row) {
      return res.status(404).json({ error: 'Order not found' });
    }

    try {
      const targetEmail = email || row.customer_email;
      const emailSubject = subject || `Reminder for order ${row.id}`;
      const emailBody = message || `Hello ${row.customer_name}, this is a reminder about your order ${row.id}.`;
      await sendReminderEmail(targetEmail, emailSubject, emailBody);
      res.json({ ok: true, id, sent: true });
    } catch (error) {
      console.error('Email send error:', error.message);
      res.status(500).json({ error: 'Failed to send reminder email' });
    }
  });
});

app.get('/api/reports/summary', requireAdminAuth, (req, res) => {
  const month = req.query.month || new Date().toISOString().slice(0, 7);
  const statusFilter = String(req.query.status || '').trim();
  const fromDate = String(req.query.from || '').trim();
  const toDate = String(req.query.to || '').trim();

  let whereClauses = 'WHERE 1 = 1';
  const params = [];

  if (month) {
    whereClauses += ' AND substr(created_at, 1, 7) = ?';
    params.push(month);
  }

  if (statusFilter && statusFilter !== 'all') {
    whereClauses += ' AND status = ?';
    params.push(statusFilter);
  }

  if (fromDate) {
    whereClauses += ' AND substr(created_at, 1, 10) >= ?';
    params.push(fromDate);
  }

  if (toDate) {
    whereClauses += ' AND substr(created_at, 1, 10) <= ?';
    params.push(toDate);
  }

  db.all(
    `
      SELECT
        COUNT(*) AS total_orders,
        COALESCE(SUM(total), 0) AS month_revenue,
        COALESCE(SUM(CASE WHEN status = 'pending' THEN 1 ELSE 0 END), 0) AS pending_orders,
        COALESCE(SUM(CASE WHEN status = 'delivered' THEN 1 ELSE 0 END), 0) AS delivered_orders
      FROM orders
      ${whereClauses}
    `,
    params,
    (err, rows) => {
      if (err) {
        console.error('Error generating summary:', err.message);
        return res.status(500).json({ error: 'Failed to fetch summary' });
      }

      const summary = rows[0] || {};
      res.json({
        month,
        totalOrders: Number(summary.total_orders || 0),
        monthRevenue: Number(summary.month_revenue || 0),
        pendingOrders: Number(summary.pending_orders || 0),
        deliveredOrders: Number(summary.delivered_orders || 0)
      });
    }
  );
});

app.get('/api/reports/daily-summary', requireAdminAuth, async (req, res) => {
  try {
    const summary = await getDailySummaryData();
    res.json(summary);
  } catch (error) {
    console.error('Daily summary generation failed:', error.message);
    res.status(500).json({ error: 'Failed to generate daily summary' });
  }
});

app.post('/api/admin/send-daily-summary', requireAdminAuth, async (req, res) => {
  const { email } = req.body || {};

  try {
    const summary = await getDailySummaryData();
    const adminEmail = email || process.env.ADMIN_EMAIL;
    const message = `Daily summary for ${summary.date}: ${summary.totalOrders} orders, revenue ₹${summary.revenue}, pending ${summary.pendingOrders}, delivered ${summary.deliveredOrders}.`;

    if (!adminEmail) {
      return res.json({ ok: true, summary, sent: false, reason: 'No admin email configured' });
    }

    await sendReminderEmail(adminEmail, `Daily sales summary: ${summary.date}`, message);
    res.json({ ok: true, summary, sent: true });
  } catch (error) {
    console.error('Daily summary email failed:', error.message);
    res.status(500).json({ error: 'Failed to send daily summary' });
  }
});

app.get('/api/reports/daily', requireAdminAuth, (req, res) => {
  const requestedDays = Number(req.query.days || 30);
  const days = Number.isFinite(requestedDays) ? Math.min(365, Math.max(1, Math.floor(requestedDays))) : 30;
  const monthFilter = String(req.query.month || '').trim();
  const statusFilter = String(req.query.status || '').trim();
  const fromDate = String(req.query.from || '').trim();
  const toDate = String(req.query.to || '').trim();

  let whereClauses = 'WHERE created_at IS NOT NULL';
  const params = [];

  if (monthFilter) {
    whereClauses += ' AND substr(created_at, 1, 7) = ?';
    params.push(monthFilter);
  }

  if (statusFilter && statusFilter !== 'all') {
    whereClauses += ' AND status = ?';
    params.push(statusFilter);
  }

  if (fromDate) {
    whereClauses += ' AND substr(created_at, 1, 10) >= ?';
    params.push(fromDate);
  }

  if (toDate) {
    whereClauses += ' AND substr(created_at, 1, 10) <= ?';
    params.push(toDate);
  }

  db.all(
    `
      SELECT substr(created_at, 1, 10) AS day,
             COUNT(*) AS orders,
             COALESCE(SUM(total), 0) AS revenue
      FROM orders
      ${whereClauses}
      GROUP BY substr(created_at, 1, 10)
      ORDER BY day DESC
      LIMIT ?
    `,
    [...params, days],
    (err, rows) => {
      if (err) {
        console.error('Error generating daily KPI:', err.message);
        return res.status(500).json({ error: 'Failed to fetch daily report' });
      }

      const ordered = rows.slice().reverse();
      res.json(ordered.map((row) => ({
        day: row.day,
        orders: Number(row.orders || 0),
        revenue: Number(row.revenue || 0)
      })));
    }
  );
});

app.get('/api/reports/monthly', requireAdminAuth, (req, res) => {
  const statusFilter = String(req.query.status || '').trim();
  const fromDate = String(req.query.from || '').trim();
  const toDate = String(req.query.to || '').trim();

  let whereClauses = 'WHERE created_at IS NOT NULL';
  const params = [];

  if (statusFilter && statusFilter !== 'all') {
    whereClauses += ' AND status = ?';
    params.push(statusFilter);
  }

  if (fromDate) {
    whereClauses += ' AND substr(created_at, 1, 10) >= ?';
    params.push(fromDate);
  }

  if (toDate) {
    whereClauses += ' AND substr(created_at, 1, 10) <= ?';
    params.push(toDate);
  }

  db.all(
    `
      SELECT substr(created_at, 1, 7) AS month,
             COUNT(*) AS orders,
             COALESCE(SUM(total), 0) AS revenue
      FROM orders
      ${whereClauses}
      GROUP BY substr(created_at, 1, 7)
      ORDER BY month DESC
      LIMIT 12
    `,
    params,
    (err, rows) => {
      if (err) {
        console.error('Error generating monthly KPI:', err.message);
        return res.status(500).json({ error: 'Failed to fetch monthly report' });
      }

      res.json(rows.map((row) => ({
        month: row.month,
        orders: Number(row.orders || 0),
        revenue: Number(row.revenue || 0)
      })));
    }
  );
});

app.get('/api/reports/status', requireAdminAuth, (req, res) => {
  const monthFilter = String(req.query.month || '').trim();
  const statusFilter = String(req.query.status || '').trim();
  const fromDate = String(req.query.from || '').trim();
  const toDate = String(req.query.to || '').trim();

  let whereClauses = 'WHERE created_at IS NOT NULL';
  const params = [];
  if (monthFilter) {
    whereClauses += ' AND substr(created_at, 1, 7) = ?';
    params.push(monthFilter);
  }
  if (statusFilter && statusFilter !== 'all') {
    whereClauses += ' AND status = ?';
    params.push(statusFilter);
  }
  if (fromDate) {
    whereClauses += ' AND substr(created_at, 1, 10) >= ?';
    params.push(fromDate);
  }
  if (toDate) {
    whereClauses += ' AND substr(created_at, 1, 10) <= ?';
    params.push(toDate);
  }

  db.all(
    `SELECT status, COUNT(*) AS orders FROM orders ${whereClauses} GROUP BY status ORDER BY orders DESC`,
    params,
    (err, rows) => {
      if (err) {
        console.error('Error generating status report:', err.message);
        return res.status(500).json({ error: 'Failed to fetch status report' });
      }
      res.json(rows.map((row) => ({
        status: normalizeStatus(row.status),
        orders: Number(row.orders || 0)
      })));
    }
  );
});

app.get('/api/orders/export', requireAdminAuth, (req, res) => {
  const statusFilter = String(req.query.status || '').trim();
  const monthFilter = String(req.query.month || '').trim();
  const fromDate = String(req.query.from || '').trim();
  const toDate = String(req.query.to || '').trim();

  let query = 'SELECT * FROM orders WHERE 1 = 1';
  const params = [];

  if (statusFilter && statusFilter !== 'all') {
    query += ' AND status = ?';
    params.push(statusFilter);
  }

  if (monthFilter) {
    query += ' AND substr(created_at, 1, 7) = ?';
    params.push(monthFilter);
  }

  if (fromDate) {
    query += ' AND substr(created_at, 1, 10) >= ?';
    params.push(fromDate);
  }

  if (toDate) {
    query += ' AND substr(created_at, 1, 10) <= ?';
    params.push(toDate);
  }

  query += ' ORDER BY created_at DESC LIMIT 1000';

  db.all(query, params, (err, rows) => {
    if (err) {
      return res.status(500).json({ error: 'Failed to export orders' });
    }

    const header = [
      'Order ID',
      'Customer Name',
      'Phone',
      'Address',
      'Payment Method',
      'Payment Status',
      'Delivery Zone',
      'Delivery Charge',
      'Status',
      'Items',
      'Total',
      'Created At'
    ];

    const csvRows = [header.join(',')];

    rows.forEach((row) => {
      const items = (() => {
        try {
          return JSON.parse(row.items || '[]');
        } catch (error) {
          return [];
        }
      })();

      const displayItems = items.map((item) => `${item.name || item.id} x${item.quantity || 1}`).join(' | ');
      csvRows.push([
        row.id,
        row.customer_name,
        row.customer_phone,
        row.customer_address,
        String(row.payment_method || 'cash_on_delivery').replace(/_/g, ' '),
        String(row.payment_status || 'due_on_delivery').replace(/_/g, ' '),
        row.delivery_zone || 'within_city',
        Number(row.delivery_charge || 0),
        normalizeStatus(row.status || (row.confirmed ? 'confirmed' : 'pending')),
        displayItems,
        Number(row.total || 0),
        row.created_at
      ].map(escapeCsv).join(','));
    });

    res.setHeader('Content-Type', 'text/csv; charset=utf-8');
    res.setHeader('Content-Disposition', 'attachment; filename="tag-rajiv-orders.csv"');
    res.send(csvRows.join('\n'));
  });
});

app.post('/api/orders', (req, res) => {
  const order = req.body || {};
  if (!order.customerName || !order.customerPhone || !order.customerAddress || !Array.isArray(order.items)) {
    return res.status(400).json({ error: 'Invalid order payload' });
  }

  const paymentMethod = String(order.paymentMethod || 'cash_on_delivery').trim().toLowerCase();
  if (!['cash_on_delivery', 'upi'].includes(paymentMethod)) {
    return res.status(400).json({ error: 'Unsupported payment method.' });
  }
  if (paymentMethod === 'upi' && !/^[\w.-]+@[\w.-]+$/.test(SHOP_UPI_ID)) {
    return res.status(503).json({ error: 'Shop UPI payments are not configured correctly.' });
  }

  const id = order.id || `${Date.now()}-${Math.random().toString(16).slice(2)}`;
  const productTotal = Number(order.total || 0);
  const deliveryZone = String(order.deliveryZone || order.delivery_area || 'within_city').trim().toLowerCase().replace(/\s+/g, '_');
  const deliveryCharge = Number(order.deliveryCharge ?? computeDeliveryCharge(productTotal, deliveryZone));
  const deliveryAgent = normalizeAgentName(order.deliveryAgent || 'Unassigned');
  const paymentStatus = paymentMethod === 'upi' ? 'pending' : 'due_on_delivery';
  const payload = {
    id,
    customerName: order.customerName,
    customerPhone: order.customerPhone,
    customerAddress: order.customerAddress,
    customerEmail: order.customerEmail || null,
    deliveryPreference: order.deliveryPreference || 'As soon as possible',
    paymentMethod,
    paymentStatus,
    deliveryZone,
    deliveryCharge,
    deliveryAgent,
    items: JSON.stringify(order.items),
    total: Number(productTotal + deliveryCharge),
    createdAt: order.createdAt || new Date().toISOString(),
    confirmed: 0,
    status: 'pending'
  };
  const upiUri = paymentMethod === 'upi'
    ? `upi://pay?${new URLSearchParams({
      pa: SHOP_UPI_ID,
      pn: 'Tag Rajiv',
      am: payload.total.toFixed(2),
      cu: 'INR',
      tn: `Order ${id}`
    })}`
    : null;

  db.run(
    `INSERT INTO orders (id, customer_name, customer_phone, customer_address, customer_email, delivery_preference, payment_method, payment_status, delivery_zone, delivery_charge, delivery_agent, items, total, created_at, confirmed, status)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    [
      payload.id,
      payload.customerName,
      payload.customerPhone,
      payload.customerAddress,
      payload.customerEmail,
      payload.deliveryPreference,
      payload.paymentMethod,
      payload.paymentStatus,
      payload.deliveryZone,
      payload.deliveryCharge,
      payload.deliveryAgent,
      payload.items,
      payload.total,
      payload.createdAt,
      payload.confirmed,
      payload.status
    ],
  async (err) => {
      if (err) {
        console.error('Error creating order:', err.message);
        return res.status(500).json({ error: 'Failed to place order' });
      }

    try {
      await sendOrderConfirmationNotifications(payload);
    } catch (notificationError) {
      console.error('Order notification failed:', notificationError.message);
    }

      res.status(201).json({
        ok: true,
        id: payload.id,
        paymentMethod: payload.paymentMethod,
        paymentStatus: payload.paymentStatus,
        upiId: paymentMethod === 'upi' ? SHOP_UPI_ID : null,
        upiUri,
        deliveryCharge: payload.deliveryCharge,
        total: payload.total
      });
    }
  );
});

app.get('/admin', (req, res) => {
  res.sendFile(ADMIN_DASHBOARD_FILE);
});

app.get('/track', (req, res) => {
  res.sendFile(ORDER_TRACKER_FILE);
});

app.get('/customer-login', (req, res) => {
  res.sendFile(CUSTOMER_LOGIN_FILE);
});

app.get('/customer-profile', (req, res) => {
  res.sendFile(CUSTOMER_PROFILE_FILE);
});

app.get('/agent', (req, res) => {
  res.sendFile(AGENT_DASHBOARD_FILE);
});

app.get('*', (req, res) => {
  const requestedPath = req.path.toLowerCase();
  if (requestedPath === '/admin-dashboard.html') {
    return res.sendFile(ADMIN_DASHBOARD_FILE);
  }
  if (requestedPath === '/order-tracker.html' || requestedPath === '/track.html') {
    return res.sendFile(ORDER_TRACKER_FILE);
  }
  if (requestedPath === '/customer-login.html') {
    return res.sendFile(CUSTOMER_LOGIN_FILE);
  }
  if (requestedPath === '/customer-profile.html') {
    return res.sendFile(CUSTOMER_PROFILE_FILE);
  }
  if (requestedPath === '/delivery-agent.html' || requestedPath === '/agent.html') {
    return res.sendFile(AGENT_DASHBOARD_FILE);
  }
  res.sendFile(HTML_FILE);
});

app.listen(PORT, () => {
  console.log(`Tag Rajiv shop running at http://localhost:${PORT}`);
});
