require('dotenv').config();
const path = require('path');
const express = require('express');
const { verifyConnection, getConnectionError, closeDriver } = require('./db');
const queries = require('./queries');

const app = express();
const PORT = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(path.join(__dirname, '..', 'public')));

let dbReady = false;

// Every API route funnels through this so a database outage returns a
// clean 503 with a clear message instead of an unhandled exception.
function withDb(handler) {
  return async (req, res) => {
    if (!dbReady) {
      return res.status(503).json({
        error: 'database_unreachable',
        message: 'CognoDB is not reachable right now. Check the instance status in the ' +
          'console and the connection details in your .env file, then retry.',
      });
    }
    try {
      await handler(req, res);
    } catch (err) {
      console.error(err);
      res.status(500).json({ error: 'query_failed', message: err.message });
    }
  };
}

app.get('/api/health', async (req, res) => {
  res.json({ dbReady, error: dbReady ? null : getConnectionError()?.message || null });
});

app.get('/api/packages/search', withDb(async (req, res) => {
  const term = (req.query.q || '').trim();
  if (!term) return res.json([]);
  const results = await queries.searchPackages(term);
  res.json(results);
}));

app.get('/api/packages/:name', withDb(async (req, res) => {
  const detail = await queries.packageDetail(req.params.name);
  if (!detail) return res.status(404).json({ error: 'not_found' });
  res.json(detail);
}));

app.get('/api/cves', withDb(async (req, res) => {
  res.json(await queries.cveExposureSummary());
}));

app.get('/api/cves/:id/blast-radius', withDb(async (req, res) => {
  const result = await queries.blastRadiusForCve(req.params.id);
  if (!result) return res.status(404).json({ error: 'not_found' });
  res.json(result);
}));

app.get('/api/paths', withDb(async (req, res) => {
  const { from, to } = req.query;
  if (!from || !to) return res.status(400).json({ error: 'from and to are required' });
  const result = await queries.shortestPathBetween(from, to);
  if (!result) return res.status(404).json({ error: 'no_path_found' });
  res.json(result);
}));

app.get('/api/graph', withDb(async (req, res) => {
  res.json(await queries.graphSnapshot());
}));

// Attaches a new CVE to an existing package — the one write path in the
// app, kept intentionally small (see README: "do I need a form for this?").
app.post('/api/cves', withDb(async (req, res) => {
  const { cveId, severity, description, packageName } = req.body || {};
  if (!cveId || !severity || !description || !packageName) {
    return res.status(400).json({ error: 'missing_fields', message: 'Package, CVE ID, severity, and description are all required.' });
  }
  const allowedSeverities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'];
  if (!allowedSeverities.includes(severity)) {
    return res.status(400).json({ error: 'invalid_severity', message: 'Severity must be CRITICAL, HIGH, MEDIUM, or LOW.' });
  }
  try {
    const result = await queries.createVulnerability({
      cveId: cveId.trim(),
      severity,
      description: description.trim(),
      packageName: packageName.trim(),
    });
    res.status(201).json(result);
  } catch (err) {
    if (err.code === 'cve_exists' || err.code === 'package_not_found') {
      return res.status(400).json({ error: err.code, message: err.message });
    }
    throw err;
  }
}));

app.get('/api/cves/:id/paths', withDb(async (req, res) => {
  const { exposed, vulnerable } = req.query;
  if (!exposed || !vulnerable) return res.status(400).json({ error: 'exposed and vulnerable are required' });
  const chains = await queries.pathsToVulnerablePackage(exposed, vulnerable);
  res.json({ chains });
}));

async function start() {
  const status = await verifyConnection();
  dbReady = status.ok;
  if (!dbReady) {
    console.warn('⚠️  Could not connect to CognoDB at startup:', status.error);
    console.warn('    The server will still start; API routes will return 503 until the database is reachable.');
  } else {
    console.log('✅ Connected to CognoDB.');
  }

  app.listen(PORT, () => {
    console.log(`Blast Radius running at http://localhost:${PORT}`);
  });

  // Retry connectivity in the background if the initial check failed, so
  // the app recovers on its own once the instance comes up.
  if (!dbReady) {
    const retry = setInterval(async () => {
      const s = await verifyConnection();
      if (s.ok) {
        dbReady = true;
        console.log('✅ CognoDB is now reachable.');
        clearInterval(retry);
      }
    }, 10000);
  }
}

process.on('SIGINT', async () => {
  await closeDriver();
  process.exit(0);
});

start();
