const crypto = require('crypto');
const fs = require('fs');
const path = require('path');
const { readSecret, openDatabase, run, closeDatabase, createScryptCredential } = require('./credential-cli-utils');

const dbPath = process.env.SHOP_DB_PATH
  ? path.resolve(process.env.SHOP_DB_PATH)
  : path.join(__dirname, 'shop.db');
const deliveryAgents = ['Ravi Kumar', 'Amit Singh', 'Suresh Yadav'];

async function main() {
  if (!fs.existsSync(dbPath)) {
    throw new Error(`Database not found: ${dbPath}`);
  }

  const db = await openDatabase(dbPath);
  try {
    await run(
      db,
      `CREATE TABLE IF NOT EXISTS agent_credentials (
        agent_name TEXT PRIMARY KEY,
        salt TEXT NOT NULL,
        pin_hash TEXT NOT NULL,
        version TEXT NOT NULL
      )`
    );

    const credentials = [];
    const usedPins = new Set();
    for (const agentName of deliveryAgents) {
      const pin = await readSecret(`${agentName} PIN (6-12 digits): `);
      const confirmation = await readSecret(`Confirm ${agentName} PIN: `);
      if (pin !== confirmation) {
        throw new Error(`${agentName} PINs do not match; no PINs were changed.`);
      }
      if (!/^\d{6,12}$/.test(pin)) {
        throw new Error(`${agentName} PIN must contain 6-12 digits; no PINs were changed.`);
      }
      if (usedPins.has(pin)) {
        throw new Error('Each agent must have a different PIN; no PINs were changed.');
      }
      usedPins.add(pin);

      const credential = createScryptCredential(pin);
      credentials.push({
        agentName,
        salt: credential.salt,
        pinHash: credential.hash,
        version: crypto.randomBytes(16).toString('hex')
      });
    }

    await run(db, 'BEGIN IMMEDIATE');
    let transactionOpen = true;
    try {
      for (const credential of credentials) {
        await run(
          db,
          'INSERT OR REPLACE INTO agent_credentials (agent_name, salt, pin_hash, version) VALUES (?, ?, ?, ?)',
          [credential.agentName, credential.salt, credential.pinHash, credential.version]
        );
      }
      await run(db, 'COMMIT');
      transactionOpen = false;
    } catch (error) {
      if (transactionOpen) await run(db, 'ROLLBACK');
      throw error;
    }

    console.log('Configured unique PINs for all delivery agents. Restart the server to activate them.');
  } finally {
    await closeDatabase(db);
  }
}

main().catch((error) => {
  console.error(error.message);
  process.exitCode = 1;
});
