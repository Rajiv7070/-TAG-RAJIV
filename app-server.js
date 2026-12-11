const express = require('express');
const cors = require('cors');
const mongoose = require('mongoose');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { MongoMemoryServer } = require('mongodb-memory-server');
require('dotenv').config();

const app = express();
const PORT = Number(process.env.PORT || 3001);
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || 'admin';
const ADMIN_PIN = process.env.ADMIN_PIN || 'admin1234';
const JWT_SECRET = process.env.JWT_SECRET || 'tag-rajiv-secret';

app.use(cors());
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

const DEFAULT_PRODUCTS = [
  { id: 'milk', name: 'Milk', emoji: '🥛', category: 'Dairy', description: 'Fresh, hygienically handled cow milk with natural creaminess; packed and delivered daily for consistent taste and purity.', price: 60, unit: 'per litre', stock: 100, available: true },
  { id: 'dahi', name: 'Dahi', emoji: '🥣', category: 'Dairy', description: 'Freshly set, thick and creamy curd made for smooth texture and a naturally tangy taste.', price: 80, unit: 'per kg', stock: 100, available: true },
  { id: 'paneer', name: 'Paneer', emoji: '🧀', category: 'Dairy', description: 'Soft, fresh paneer with clean dairy flavor, rich protein and a smooth texture that holds its shape while cooking.', price: 360, unit: 'per kg', stock: 100, available: true },
  { id: 'butter', name: 'Butter', emoji: '🧈', category: 'Dairy', description: 'Rich, creamy desi butter with a fresh aroma, smooth consistency and hygienic cold storage.', price: 55, unit: 'per 100 g', stock: 100, available: true },
  { id: 'ghee', name: 'Ghee', emoji: '🫙', category: 'Dairy', description: 'Pure, aromatic ghee with a rich flavor and traditional grainy texture for everyday cooking.', price: 650, unit: 'per litre', stock: 100, available: true },
  { id: 'chicken', name: 'Chicken', emoji: '🍗', category: 'Chicken', description: 'Fresh, well-cleaned chicken with hygienic handling, firm texture and natural taste; cut according to your order.', price: 220, unit: 'per kg', stock: 0, variants: [
    { id: '250g', label: '250 g', price: 55, stock: 40 },
    { id: '500g', label: '500 g', price: 110, stock: 40 },
    { id: '1kg', label: '1 kg', price: 220, stock: 40 }
  ], available: true },
  { id: 'eggs', name: 'Eggs', emoji: '🥚', category: 'Chicken', description: 'Farm-fresh eggs selected for clean shells, consistent size and dependable freshness for daily use.', price: 90, unit: 'per dozen', stock: 100, available: true },
  { id: 'milk-plan', name: 'Daily Milk Plan', emoji: '📦', category: 'Subscription', description: 'Reliable daily milk service with fresh quality, consistent quantity and convenient scheduled doorstep delivery.', price: 1800, unit: 'per month', stock: 100, available: true }
];

function normalizePhone(value) {
  return String(value || '').replace(/\D/g, '');
}

function adminTokenFor(username, expiresAt) {
  const payload = Buffer.from(JSON.stringify({ username, expiresAt })).toString('base64url');
  const signature = crypto.createHmac('sha256', JWT_SECRET).update(payload).digest('hex');
  return `${payload}.${signature}`;
}

function isValidAdminToken(token) {
  if (!token || typeof token !== 'string') return false;
  const [payload, signature] = token.split('.');
  if (!payload || !signature) return false;

  const expected = crypto.createHmac('sha256', JWT_SECRET).update(payload).digest('hex');
  const actualBuffer = Buffer.from(signature, 'hex');
  const expectedBuffer = Buffer.from(expected, 'hex');
  if (actualBuffer.length !== expectedBuffer.length || !crypto.timingSafeEqual(actualBuffer, expectedBuffer)) return false;

  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    return data.username === ADMIN_USERNAME && Number(data.expiresAt) > Date.now();
  } catch (_error) {
    return false;
  }
}

function requireAdmin(req, res, next) {
  const authorization = String(req.get('authorization') || '');
  const token = authorization.startsWith('Bearer ') ? authorization.slice(7) : '';
  if (!isValidAdminToken(token)) {
    return res.status(401).json({ error: 'Admin authentication required.' });
  }
  next();
}

function productInput(body, existingId) {
  const name = String(body.name || '').trim();
  const category = String(body.category || '').trim();
  const price = Number(body.price);
  const stock = Number(body.stock);
  const discountPercent = Number(body.discountPercent || 0);
  const allowedCategories = ['Dairy', 'Chicken', 'Subscription'];
  if (!name || !allowedCategories.includes(category) || !Number.isFinite(price) || price <= 0 ||
      !Number.isInteger(stock) || stock < 0 || !Number.isFinite(discountPercent) ||
      discountPercent < 0 || discountPercent > 100) {
    throw new Error('Provide a product name, valid category, positive price, non-negative whole-number stock, and discount from 0 to 100.');
  }

  let variants = [];
  if (category === 'Chicken') {
    const submittedVariants = Array.isArray(body.variants) ? body.variants : [];
    variants = ['250g', '500g', '1kg'].map((id) => {
      const variant = submittedVariants.find((item) => item.id === id);
      const defaults = id === '250g' ? { label: '250 g', multiplier: 0.25 } :
        id === '500g' ? { label: '500 g', multiplier: 0.5 } : { label: '1 kg', multiplier: 1 };
      const variantPrice = Number(variant?.price ?? price * defaults.multiplier);
      const variantStock = Number(variant?.stock ?? 0);
      if (!Number.isFinite(variantPrice) || variantPrice <= 0 || !Number.isInteger(variantStock) || variantStock < 0) {
        throw new Error(`Chicken ${defaults.label} option needs a positive price and non-negative whole-number stock.`);
      }
      return { id, label: defaults.label, price: variantPrice, stock: variantStock };
    });
  }

  const id = existingId || String(body.id || name).trim().toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
  if (!id) throw new Error('Could not generate a product ID from the product name.');
  return {
    id,
    name,
    category,
    description: String(body.description || '').trim(),
    emoji: String(body.emoji || '🛒').trim(),
    price,
    unit: String(body.unit || (category === 'Chicken' ? 'per kg' : 'unit')).trim(),
    stock,
    variants,
    available: body.available !== false,
    image: String(body.image || '').trim(),
    discountPercent
  };
}

function normalizePinCode(value) {
  return String(value || '').trim();
}

function hashPassword(password, salt) {
  return crypto.scryptSync(String(password), salt, 64).toString('hex');
}

function makeSalt() {
  return crypto.randomBytes(16).toString('hex');
}

function verifyPassword(password, salt, hash) {
  const derived = hashPassword(password, salt);
  return crypto.timingSafeEqual(Buffer.from(derived, 'hex'), Buffer.from(hash, 'hex'));
}

function orderNumber() {
  const suffix = Math.random().toString(36).slice(2, 8).toUpperCase();
  return `TR-${Date.now().toString().slice(-6)}-${suffix}`;
}

const productSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true },
  name: { type: String, required: true },
  emoji: String,
  category: String,
  description: String,
  price: Number,
  unit: String,
  stock: { type: Number, min: 0, default: 0 },
  variants: [{
    _id: false,
    id: { type: String, required: true },
    label: { type: String, required: true },
    price: { type: Number, required: true, min: 0 },
    stock: { type: Number, required: true, min: 0, default: 0 }
  }],
  available: { type: Boolean, default: true },
  image: String,
  discountPercent: { type: Number, default: 0 }
}, { timestamps: true });

const customerSchema = new mongoose.Schema({
  fullName: { type: String, required: true, trim: true },
  mobile: { type: String, required: true, unique: true, trim: true },
  email: { type: String, trim: true, default: '' },
  passwordHash: { type: String, required: true },
  passwordSalt: { type: String, required: true },
  deliveryAddress: { type: String, default: '' },
  pinCode: { type: String, default: '' },
  addresses: [{
    _id: false,
    label: { type: String, default: 'Home' },
    fullAddress: { type: String, required: true },
    pinCode: { type: String, default: '' },
    city: { type: String, default: '' },
    state: { type: String, default: '' },
    isDefault: { type: Boolean, default: false }
  }],
  resetToken: { type: String, default: '' },
  resetTokenExpiry: { type: Date, default: null },
  createdAt: { type: Date, default: Date.now },
  updatedAt: { type: Date, default: Date.now }
}, { timestamps: true });

const orderSchema = new mongoose.Schema({
  id: { type: String, required: true, unique: true },
  customerId: { type: mongoose.Schema.Types.ObjectId, ref: 'Customer' },
  customerName: String,
  customerPhone: String,
  customerAddress: String,
  customerEmail: String,
  paymentMethod: { type: String, default: 'cash_on_delivery' },
  paymentStatus: { type: String, default: 'due_on_delivery' },
  deliveryZone: { type: String, default: 'within_city' },
  deliveryCharge: { type: Number, default: 0 },
  deliveryAgent: { type: String, default: 'Unassigned' },
  status: { type: String, default: 'pending' },
  confirmed: { type: Boolean, default: false },
  total: Number,
  items: [{
    id: String,
    variantId: String,
    name: String,
    emoji: String,
    quantity: Number,
    price: Number,
    unit: String
  }],
  createdAt: { type: Date, default: Date.now }
}, { timestamps: true });

const Product = mongoose.model('Product', productSchema);
const Customer = mongoose.model('Customer', customerSchema);
const Order = mongoose.model('Order', orderSchema);

let mongoServer;

async function connectDatabase() {
  if (process.env.MONGODB_URI) {
    await mongoose.connect(process.env.MONGODB_URI);
    return;
  }

  mongoServer = await MongoMemoryServer.create();
  const uri = mongoServer.getUri();
  await mongoose.connect(uri, { dbName: 'tag-rajiv-dairy' });
}

async function seedProducts() {
  const count = await Product.countDocuments();
  if (count === 0) {
    await Product.insertMany(DEFAULT_PRODUCTS.map((product) => ({ ...product, available: Boolean(product.available) })));
    return;
  }

  for (const product of DEFAULT_PRODUCTS) {
    const update = {};
    if (product.id === 'chicken') {
      update.$set = { variants: product.variants };
      await Product.updateOne({ id: product.id, variants: { $exists: false } }, update);
    }
    await Product.updateOne(
      { id: product.id, stock: { $exists: false } },
      { $set: { stock: product.stock } }
    );
  }
}

async function ensureReady() {
  await connectDatabase();
  await seedProducts();
}

function sanitizeCustomer(customer) {
  if (!customer) return null;

  return {
    id: customer._id.toString(),
    fullName: customer.fullName || '',
    name: customer.fullName || '',
    mobile: customer.mobile || '',
    phone: customer.mobile || '',
    email: customer.email || '',
    deliveryAddress: customer.deliveryAddress || '',
    address: customer.deliveryAddress || '',
    pinCode: customer.pinCode || '',
    addresses: Array.isArray(customer.addresses) ? customer.addresses : [],
    createdAt: customer.createdAt,
    updatedAt: customer.updatedAt
  };
}

function sanitizeOrder(order) {
  if (!order) return null;
  return {
    id: order.id,
    customerId: order.customerId ? order.customerId.toString() : undefined,
    customerName: order.customerName,
    customerPhone: order.customerPhone,
    customerAddress: order.customerAddress,
    customerEmail: order.customerEmail || '',
    paymentMethod: order.paymentMethod || 'cash_on_delivery',
    paymentStatus: order.paymentStatus || 'due_on_delivery',
    deliveryZone: order.deliveryZone || 'within_city',
    deliveryCharge: Number(order.deliveryCharge || 0),
    deliveryAgent: order.deliveryAgent || 'Unassigned',
    items: Array.isArray(order.items) ? order.items : [],
    total: Number(order.total || 0),
    createdAt: order.createdAt,
    confirmed: Boolean(order.confirmed),
    status: order.status || 'pending'
  };
}

function validateCustomerInput({ fullName, mobile, email, password, deliveryAddress, pinCode }) {
  const errors = [];
  if (!String(fullName || '').trim()) errors.push('Full name is required.');
  if (!/^[0-9]{10}$/.test(normalizePhone(mobile))) errors.push('A valid 10-digit mobile number is required.');
  if (!String(password || '').trim()) errors.push('Password is required.');
  if (String(password || '').trim().length < 6 || String(password || '').trim().length > 128) {
    errors.push('Password must be between 6 and 128 characters.');
  }
  if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(String(email).trim())) {
    errors.push('Email format is invalid.');
  }
  if (!String(deliveryAddress || '').trim()) errors.push('Delivery address is required.');
  if (!String(pinCode || '').trim()) errors.push('PIN code is required.');
  return errors;
}

app.get('/api/health', (_req, res) => {
  res.json({ ok: true, app: 'Tag Rajiv Dairy', status: 'running' });
});

app.get('/api/products', async (_req, res) => {
  try {
    const products = await Product.find({}).lean();
    res.json(products.map((product) => ({
      ...product,
      _id: undefined,
      __v: undefined,
      available: Boolean(product.available),
      stock: Number(product.stock || 0),
      variants: Array.isArray(product.variants) ? product.variants : [],
      desc: product.description,
      discountPercent: Number(product.discountPercent || 0),
      price: Number(product.price || 0)
    })));
  } catch (error) {
    res.status(500).json({ error: 'Could not fetch products.', details: error.message });
  }
});

app.post('/api/admin/products', requireAdmin, async (req, res) => {
  try {
    const data = productInput(req.body || {});
    const product = await Product.create(data);
    res.status(201).json({ ok: true, product });
  } catch (error) {
    const duplicate = error.code === 11000;
    res.status(duplicate ? 409 : 400).json({ error: duplicate ? 'A product with this ID already exists.' : error.message });
  }
});

app.put('/api/admin/products/:id', requireAdmin, async (req, res) => {
  try {
    const data = productInput(req.body || {}, String(req.params.id));
    const product = await Product.findOneAndUpdate({ id: data.id }, data, { new: true, runValidators: true });
    if (!product) return res.status(404).json({ error: 'Product not found.' });
    res.json({ ok: true, product });
  } catch (error) {
    res.status(400).json({ error: error.message });
  }
});

app.delete('/api/admin/products/:id', requireAdmin, async (req, res) => {
  try {
    const product = await Product.findOneAndDelete({ id: String(req.params.id) });
    if (!product) return res.status(404).json({ error: 'Product not found.' });
    res.json({ ok: true });
  } catch (error) {
    res.status(500).json({ error: 'Could not delete product.', details: error.message });
  }
});

app.post('/api/customer/register', async (req, res) => {
  const fullName = String(req.body?.fullName || req.body?.name || '').trim();
  const mobile = normalizePhone(req.body?.mobile || req.body?.phone);
  const email = String(req.body?.email || '').trim();
  const password = String(req.body?.password || '');
  const deliveryAddress = String(req.body?.deliveryAddress || req.body?.address || '').trim();
  const pinCode = normalizePinCode(req.body?.pinCode || '');

  const validationErrors = validateCustomerInput({ fullName, mobile, email, password, deliveryAddress, pinCode });
  if (validationErrors.length) {
    return res.status(400).json({ error: validationErrors[0] });
  }

  try {
    const existing = await Customer.findOne({ mobile });
    if (existing) {
      return res.status(409).json({ error: 'An account with this mobile number already exists. Please log in instead.' });
    }

    const salt = makeSalt();
    const customer = await Customer.create({
      fullName,
      mobile,
      email,
      passwordHash: hashPassword(password, salt),
      passwordSalt: salt,
      deliveryAddress,
      pinCode,
      addresses: [{
        label: 'Home',
        fullAddress: deliveryAddress,
        pinCode,
        city: '',
        state: '',
        isDefault: true
      }]
    });

    res.status(201).json({ ok: true, customer: sanitizeCustomer(customer) });
  } catch (error) {
    res.status(500).json({ error: 'Customer registration failed.', details: error.message });
  }
});

app.post('/api/customer/login', async (req, res) => {
  const mobile = normalizePhone(req.body?.mobile || req.body?.phone);
  const password = String(req.body?.password || '');

  if (!/^[0-9]{10}$/.test(mobile) || !password) {
    return res.status(400).json({ error: 'Mobile number and password are required.' });
  }

  try {
    const customer = await Customer.findOne({ mobile });
    if (!customer) {
      return res.status(401).json({ error: 'No account found for this mobile number.' });
    }

    const valid = verifyPassword(password, customer.passwordSalt, customer.passwordHash);
    if (!valid) {
      return res.status(401).json({ error: 'Incorrect password. Please try again.' });
    }

    res.json({ ok: true, customer: sanitizeCustomer(customer) });
  } catch (error) {
    res.status(500).json({ error: 'Customer login failed.', details: error.message });
  }
});

app.post('/api/customer/forgot-password', async (req, res) => {
  const mobile = normalizePhone(req.body?.mobile || req.body?.phone);
  const newPassword = String(req.body?.newPassword || '');

  if (!/^[0-9]{10}$/.test(mobile)) {
    return res.status(400).json({ error: 'A valid mobile number is required.' });
  }

  if (newPassword.length < 6 || newPassword.length > 128) {
    return res.status(400).json({ error: 'New password must be between 6 and 128 characters.' });
  }

  try {
    const customer = await Customer.findOne({ mobile });
    if (!customer) {
      return res.status(404).json({ error: 'No account found for this mobile number.' });
    }

    const salt = makeSalt();
    customer.passwordSalt = salt;
    customer.passwordHash = hashPassword(newPassword, salt);
    customer.updatedAt = new Date();
    await customer.save();

    res.json({ ok: true, message: 'Password reset successful. You can now login with your new password.' });
  } catch (error) {
    res.status(500).json({ error: 'Password reset failed.', details: error.message });
  }
});

app.get('/api/customer/profile', async (req, res) => {
  const mobile = normalizePhone(req.query.mobile || req.query.phone);
  if (!/^[0-9]{10}$/.test(mobile)) {
    return res.status(400).json({ error: 'A valid mobile number is required.' });
  }

  try {
    const customer = await Customer.findOne({ mobile });
    if (!customer) {
      return res.status(404).json({ error: 'No customer profile found.' });
    }

    res.json({ ok: true, profile: sanitizeCustomer(customer) });
  } catch (error) {
    res.status(500).json({ error: 'Failed to load customer profile.', details: error.message });
  }
});

app.post('/api/customer/profile', async (req, res) => {
  const fullName = String(req.body?.fullName || req.body?.name || '').trim();
  const mobile = normalizePhone(req.body?.mobile || req.body?.phone);
  const email = String(req.body?.email || '').trim();
  const deliveryAddress = String(req.body?.deliveryAddress || req.body?.address || '').trim();
  const pinCode = normalizePinCode(req.body?.pinCode || '');

  if (!/^[0-9]{10}$/.test(mobile)) {
    return res.status(400).json({ error: 'A valid mobile number is required.' });
  }

  try {
    const customer = await Customer.findOne({ mobile });
    if (!customer) {
      return res.status(404).json({ error: 'Customer account not found.' });
    }

    customer.fullName = fullName || customer.fullName;
    customer.email = email || customer.email;
    customer.deliveryAddress = deliveryAddress || customer.deliveryAddress;
    customer.pinCode = pinCode || customer.pinCode;
    if (deliveryAddress && !customer.addresses.some((address) => address.fullAddress === deliveryAddress)) {
      customer.addresses.unshift({
        label: 'Saved address',
        fullAddress: deliveryAddress,
        pinCode,
        city: '',
        state: '',
        isDefault: customer.addresses.length === 0
      });
    }
    customer.updatedAt = new Date();
    await customer.save();

    res.json({ ok: true, profile: sanitizeCustomer(customer) });
  } catch (error) {
    res.status(500).json({ error: 'Failed to update profile.', details: error.message });
  }
});

app.get('/api/customer/addresses', async (req, res) => {
  const mobile = normalizePhone(req.query.mobile || req.query.phone);
  if (!/^[0-9]{10}$/.test(mobile)) {
    return res.status(400).json({ error: 'A valid mobile number is required.' });
  }

  try {
    const customer = await Customer.findOne({ mobile });
    if (!customer) {
      return res.status(404).json({ error: 'Customer not found.' });
    }
    res.json({ ok: true, addresses: customer.addresses || [] });
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch saved addresses.', details: error.message });
  }
});

app.post('/api/customer/addresses', async (req, res) => {
  const mobile = normalizePhone(req.body?.mobile || req.body?.phone);
  const label = String(req.body?.label || 'Home').trim();
  const fullAddress = String(req.body?.fullAddress || req.body?.address || '').trim();
  const pinCode = normalizePinCode(req.body?.pinCode || '');

  if (!/^[0-9]{10}$/.test(mobile)) {
    return res.status(400).json({ error: 'A valid mobile number is required.' });
  }

  if (!fullAddress || !pinCode) {
    return res.status(400).json({ error: 'Address and PIN code are required.' });
  }

  try {
    const customer = await Customer.findOne({ mobile });
    if (!customer) {
      return res.status(404).json({ error: 'Customer not found.' });
    }

    const newAddress = {
      label: label || 'Home',
      fullAddress,
      pinCode,
      city: String(req.body?.city || '').trim(),
      state: String(req.body?.state || '').trim(),
      isDefault: customer.addresses.length === 0
    };

    customer.addresses.push(newAddress);
    if (!customer.deliveryAddress) {
      customer.deliveryAddress = fullAddress;
      customer.pinCode = pinCode;
    }
    customer.updatedAt = new Date();
    await customer.save();

    res.status(201).json({ ok: true, addresses: customer.addresses, defaultAddress: customer.deliveryAddress });
  } catch (error) {
    res.status(500).json({ error: 'Failed to save address.', details: error.message });
  }
});

app.get('/api/customer/orders', async (req, res) => {
  const mobile = normalizePhone(req.query.mobile || req.query.phone);
  if (!/^[0-9]{10}$/.test(mobile)) {
    return res.status(400).json({ error: 'A valid mobile number is required.' });
  }

  try {
    const orders = await Order.find({ customerPhone: mobile }).sort({ createdAt: -1 }).lean();
    res.json({ ok: true, orders: orders.map(sanitizeOrder) });
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch order history.', details: error.message });
  }
});

app.post('/api/orders', async (req, res) => {
  const payload = req.body || {};
  const items = Array.isArray(payload.items) ? payload.items : [];
  const customerName = String(payload.customerName || '').trim();
  const customerPhone = normalizePhone(payload.customerPhone || payload.mobile || payload.phone);
  const customerAddress = String(payload.customerAddress || '').trim();
  const customerEmail = String(payload.customerEmail || '').trim();
  const deliveryZone = String(payload.deliveryZone || 'within_city').trim();
  const paymentMethod = String(payload.paymentMethod || 'cash_on_delivery').trim();

  if (!customerName || !customerPhone || !customerAddress || items.length === 0) {
    return res.status(400).json({ error: 'Customer name, phone, address, and cart items are required.' });
  }

  try {
    const productIds = [...new Set(items.map((item) => String(item.id || '')))];
    const products = await Product.find({ id: { $in: productIds } });
    const productById = new Map(products.map((product) => [product.id, product]));
    const normalizedItems = [];

    for (const item of items) {
      const product = productById.get(String(item.id || ''));
      const quantity = Number(item.quantity);
      if (!product || !product.available || !Number.isInteger(quantity) || quantity < 1) {
        return res.status(400).json({ error: `Invalid or unavailable product: ${item.name || item.id || 'unknown'}.` });
      }

      const variantId = String(item.variantId || '');
      const variant = product.category === 'Chicken'
        ? product.variants.find((option) => option.id === variantId)
        : null;
      if (product.category === 'Chicken' && !variant) {
        return res.status(400).json({ error: 'Choose a valid chicken weight option (250 g, 500 g, or 1 kg).' });
      }
      if (product.category !== 'Chicken' && variantId) {
        return res.status(400).json({ error: 'This product does not support weight options.' });
      }

      const unitPrice = variant ? variant.price : product.price;
      const price = Math.round(unitPrice * (1 - Number(product.discountPercent || 0) / 100) * 100) / 100;
      const unit = variant ? variant.label : product.unit;
      normalizedItems.push({
        id: product.id,
        variantId: variant ? variant.id : '',
        name: product.name,
        emoji: product.emoji,
        quantity,
        price,
        unit
      });
    }

    const subtotal = normalizedItems.reduce((sum, item) => sum + item.quantity * item.price, 0);
    const deliveryCharge = subtotal >= 1200 ? 0 : (deliveryZone === 'within_city' ? 40 : deliveryZone === 'nearby_village' ? 60 : 90);
    const total = subtotal + deliveryCharge;
    const customer = await Customer.findOne({ mobile: customerPhone });
    const reserved = [];
    const releaseReservedStock = async () => {
      for (const reservedItem of reserved) {
        const rollback = reservedItem.variantId
          ? { $inc: { 'variants.$.stock': reservedItem.quantity } }
          : { $inc: { stock: reservedItem.quantity } };
        const rollbackFilter = reservedItem.variantId
          ? { id: reservedItem.id, 'variants.id': reservedItem.variantId }
          : { id: reservedItem.id };
        await Product.updateOne(rollbackFilter, rollback);
      }
    };

    let insufficientItem;
    try {
      for (const item of normalizedItems) {
        const filter = item.variantId
          ? { id: item.id, variants: { $elemMatch: { id: item.variantId, stock: { $gte: item.quantity } } } }
          : { id: item.id, stock: { $gte: item.quantity } };
        const update = item.variantId
          ? { $inc: { 'variants.$.stock': -item.quantity } }
          : { $inc: { stock: -item.quantity } };
        const result = await Product.findOneAndUpdate(filter, update, { new: true });
        if (!result) {
          insufficientItem = item;
          break;
        }
        reserved.push(item);
      }
    } catch (error) {
      await releaseReservedStock();
      throw error;
    }
    if (insufficientItem) {
      await releaseReservedStock();
      return res.status(409).json({ error: `Insufficient stock for ${insufficientItem.name}${insufficientItem.variantId ? ` (${insufficientItem.unit})` : ''}. Refresh the catalog and try again.` });
    }

    let order;
    try {
      order = await Order.create({
        id: orderNumber(),
        customerId: customer ? customer._id : undefined,
        customerName,
        customerPhone,
        customerAddress,
        customerEmail,
        paymentMethod,
        paymentStatus: paymentMethod === 'upi' ? 'pending_verification' : 'due_on_delivery',
        deliveryZone,
        deliveryCharge,
        deliveryAgent: 'Unassigned',
        items: normalizedItems,
        total,
        status: 'pending',
        confirmed: false
      });
    } catch (error) {
      await releaseReservedStock();
      throw error;
    }

    return res.status(201).json({ ok: true, order: sanitizeOrder(order) });
  } catch (error) {
    return res.status(500).json({ error: 'Order placement failed.', details: error.message });
  }
});

app.get('/api/orders/track', async (req, res) => {
  const { id, phone } = req.query;
  if (!id && !phone) {
    return res.status(400).json({ error: 'Provide an order ID or customer phone.' });
  }

  const query = {};
  if (id) query.id = String(id);
  if (phone) query.customerPhone = normalizePhone(phone);

  try {
    const orders = await Order.find(query).sort({ createdAt: -1 }).limit(20).lean();
    res.json(orders.map(sanitizeOrder));
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch order tracking data.' });
  }
});

app.post('/api/admin/login', async (req, res) => {
  const username = String(req.body?.username || '').trim();
  const pin = String(req.body?.pin || '').trim();

  if (username !== ADMIN_USERNAME || pin !== ADMIN_PIN) {
    return res.status(401).json({ error: 'Invalid admin username or password.' });
  }

  const token = adminTokenFor(username, Date.now() + 8 * 60 * 60 * 1000);
  res.json({ ok: true, token, user: username });
});

app.get('/api/admin/orders', requireAdmin, async (req, res) => {
  const status = String(req.query.status || '').trim();
  const query = status ? { status } : {};

  try {
    const orders = await Order.find(query).sort({ createdAt: -1 }).limit(200).lean();
    res.json(orders.map(sanitizeOrder));
  } catch (error) {
    res.status(500).json({ error: 'Failed to fetch admin orders.' });
  }
});

app.patch('/api/orders/:id/status', requireAdmin, async (req, res) => {
  const { id } = req.params;
  const status = String(req.body?.status || '').trim().toLowerCase();

  try {
    const order = await Order.findOneAndUpdate({ id }, { status, confirmed: status !== 'cancelled' }, { new: true });
    if (!order) {
      return res.status(404).json({ error: 'Order not found.' });
    }
    res.json({ ok: true, order: sanitizeOrder(order) });
  } catch (error) {
    res.status(500).json({ error: 'Failed to update order status.' });
  }
});

app.get('/api/admin/summary', requireAdmin, async (_req, res) => {
  try {
    const totalOrders = await Order.countDocuments();
    const deliveredOrders = await Order.countDocuments({ status: 'delivered' });
    const pendingOrders = await Order.countDocuments({ status: 'pending' });
    const revenue = await Order.aggregate([{ $group: { _id: null, total: { $sum: '$total' } } }]);

    res.json({
      totalOrders,
      deliveredOrders,
      pendingOrders,
      revenue: Number(revenue[0]?.total || 0)
    });
  } catch (error) {
    res.status(500).json({ error: 'Failed to generate summary.' });
  }
});

const distPath = path.join(__dirname, 'dist');
if (fs.existsSync(distPath)) {
  app.use(express.static(distPath));
  app.get('*', (req, res, next) => {
    if (req.path.startsWith('/api/')) return next();
    res.sendFile(path.join(distPath, 'index.html'));
  });
}

async function start() {
  try {
    await ensureReady();
    app.listen(PORT, () => {
      console.log(`Tag Rajiv full-stack app running at http://localhost:${PORT}`);
    });
  } catch (error) {
    console.error('Failed to start app:', error.message);
    process.exit(1);
  }
}

start();

process.on('SIGINT', async () => {
  try {
    await mongoose.disconnect();
    if (mongoServer) await mongoServer.stop();
  } catch (error) {
    console.error('Error closing Mongo connection:', error.message);
  }
  process.exit(0);
});

module.exports = app;
