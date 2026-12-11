const crypto = require('crypto');
const sqlite3 = require('sqlite3').verbose();

function readSecret(prompt) {
  const input = process.stdin;
  if (!input.isTTY || typeof input.setRawMode !== 'function') {
    return Promise.reject(new Error('Run this command in an interactive terminal so the secret stays hidden.'));
  }

  return new Promise((resolve, reject) => {
    let secret = '';
    const cleanup = () => {
      input.removeListener('data', onData);
      input.setRawMode(false);
      input.pause();
    };
    const onData = (chunk) => {
      for (const character of chunk) {
        if (character === '\u0003') {
          cleanup();
          reject(new Error('Input cancelled.'));
          return;
        }
        if (character === '\r' || character === '\n') {
          cleanup();
          process.stdout.write('\n');
          resolve(secret);
          return;
        }
        if (character === '\u007f' || character === '\b') {
          secret = Array.from(secret).slice(0, -1).join('');
        } else if (character.charCodeAt(0) >= 32) {
          secret += character;
        }
      }
    };

    process.stdout.write(prompt);
    input.setEncoding('utf8');
    input.setRawMode(true);
    input.resume();
    input.on('data', onData);
  });
}

function openDatabase(dbPath) {
  return new Promise((resolve, reject) => {
    let db;
    db = new sqlite3.Database(dbPath, sqlite3.OPEN_READWRITE, (error) => {
      if (error) reject(error);
      else resolve(db);
    });
  });
}

function get(db, sql) {
  return new Promise((resolve, reject) => {
    db.get(sql, (error, row) => {
      if (error) reject(error);
      else resolve(row);
    });
  });
}

function run(db, sql, parameters = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, parameters, function (error) {
      if (error) reject(error);
      else resolve(this);
    });
  });
}

function closeDatabase(db) {
  return new Promise((resolve, reject) => {
    db.close((error) => {
      if (error) reject(error);
      else resolve();
    });
  });
}

function createScryptCredential(secret) {
  const salt = crypto.randomBytes(16).toString('hex');
  return {
    salt,
    hash: crypto.scryptSync(String(secret), salt, 64).toString('hex')
  };
}

module.exports = { readSecret, openDatabase, get, run, closeDatabase, createScryptCredential };
