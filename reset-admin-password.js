const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { readSecret, openDatabase, get, run, closeDatabase, createScryptCredential } = require('./credential-cli-utils');

const dbPath = process.env.SHOP_DB_PATH
  ? path.resolve(process.env.SHOP_DB_PATH)
  : path.join(__dirname, 'shop.db');

async function main() {
  if (!fs.existsSync(dbPath)) {
    throw new Error(`Database not found: ${dbPath}`);
  }

  const db = await openDatabase();
  try {
    const existing = await get(db, 'SELECT id FROM admin_credentials WHERE id = 1');
    if (!existing) {
      throw new Error('Admin credential is not initialized; no password was changed.');
    }

    const password = await readSecret('New admin password (8-128 characters): ');
    const confirmation = await readSecret('Confirm new admin password: ');
    if (password !== confirmation) {
      throw new Error('Passwords do not match; no password was changed.');
    }
    if (password.trim() !== password || password.length < 8 || password.length > 128) {
      throw new Error('Password must be 8-128 characters and cannot start or end with whitespace.');
    }

    const credential = createScryptCredential(password);
    const version = crypto.randomBytes(16).toString('hex');
    const result = await run(
      db,
      'UPDATE admin_credentials SET salt = ?, pin_hash = ?, version = ? WHERE id = 1',
      [credential.salt, credential.hash, version]
    );
    if (result.changes !== 1) {
      throw new Error('Expected exactly one admin credential to change; reset was not completed.');
    }

    console.log('Admin password reset successfully. Restart the server before signing in again.');
  } finally {
    await closeDatabase(db);
  }
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
