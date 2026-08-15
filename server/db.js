// db.js — single shared driver instance, talking to CognoDB over Bolt.
// CognoDB speaks openCypher over Bolt 5.x, so the official Neo4j driver
// works unmodified — no custom SDK needed.

const neo4j = require('neo4j-driver');

const { COGNODB_URI, COGNODB_USER, COGNODB_PASSWORD } = process.env;

let driver = null;
let connectionError = null;

function getDriver() {
  if (driver) return driver;

  if (!COGNODB_URI || !COGNODB_USER || !COGNODB_PASSWORD) {
    connectionError = new Error(
      'Missing CognoDB connection details. Set COGNODB_URI, COGNODB_USER and ' +
      'COGNODB_PASSWORD in your .env file (see .env.example).'
    );
    throw connectionError;
  }

  driver = neo4j.driver(
    COGNODB_URI,
    neo4j.auth.basic(COGNODB_USER, COGNODB_PASSWORD),
    { maxConnectionPoolSize: 20 }
  );
  return driver;
}

// Verifies connectivity once at startup so the server can report a clear
// status instead of failing opaquely on the first request.
async function verifyConnection() {
  try {
    const d = getDriver();
    await d.verifyConnectivity();
    connectionError = null;
    return { ok: true };
  } catch (err) {
    connectionError = err;
    return { ok: false, error: err.message };
  }
}

// Runs a single Cypher statement with parameters, in its own session.
// Always used with parameters from the caller — never string-concatenated
// Cypher — so user input can never change query structure.
async function runQuery(cypher, params = {}) {
  const d = getDriver();
  const session = d.session();
  try {
    const result = await session.run(cypher, params);
    return result.records;
  } finally {
    await session.close();
  }
}

function getConnectionError() {
  return connectionError;
}

async function closeDriver() {
  if (driver) {
    await driver.close();
    driver = null;
  }
}

module.exports = { getDriver, verifyConnection, runQuery, getConnectionError, closeDriver };
