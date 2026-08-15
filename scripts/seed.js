// seed.js — wipes and repopulates the graph with a realistic (synthetic)
// service-and-package dependency tree, four teams, and four planted CVEs
// at varying depth so the blast-radius traversal has something to find.
//
// Run with: npm run seed

require('dotenv').config();
const { getDriver, closeDriver } = require('../server/db');

// --- Teams and the top-level services they own -----------------------------
const teams = [
  { name: 'Checkout', owns: ['checkout-api'] },
  { name: 'Payments', owns: ['payments-service'] },
  { name: 'Storefront', owns: ['web-storefront', 'mobile-bff'] },
  { name: 'Growth', owns: ['recommendations-engine', 'notifications-worker'] },
  { name: 'Platform', owns: ['admin-dashboard', 'search-service'] },
];

// --- Packages, layer by layer ----------------------------------------------
// Layer 0: internal services (the things teams actually ship)
const services = [
  'checkout-api', 'payments-service', 'web-storefront', 'mobile-bff',
  'notifications-worker', 'admin-dashboard', 'search-service', 'recommendations-engine',
];

// Layer 1: shared internal libraries
const internalLibs = [
  'auth-client', 'http-toolkit', 'order-schema', 'ui-components',
  'event-bus-client', 'feature-flags-sdk', 'analytics-sdk',
];

// Layer 2: common open-source frameworks/infra clients
const frameworks = [
  'express-lite', 'react-forms', 'protobuf-codec', 'redis-client',
  'graphql-gateway', 'kafka-connector', 'json-schema-validate',
];

// Layer 3: general-purpose utility packages
const utilities = [
  'lodash-utils', 'date-fns-lite', 'uuid-gen', 'config-loader',
  'retry-backoff', 'stream-pipe', 'xml-parser-lite',
];

// Layer 4: low-level transitive packages (deepest, most widely depended-on)
const transitives = [
  'minimist-lite', 'deep-merge', 'tar-extract', 'yaml-loader',
  'log-formatter', 'crypto-shim', 'path-normalize',
];

const allPackages = [
  ...services.map((n) => ({ name: n, version: '1.0.0', ecosystem: 'internal' })),
  ...internalLibs.map((n) => ({ name: n, version: '2.3.0', ecosystem: 'internal' })),
  ...frameworks.map((n) => ({ name: n, version: '4.1.2', ecosystem: 'npm' })),
  ...utilities.map((n) => ({ name: n, version: '0.9.4', ecosystem: 'npm' })),
  ...transitives.map((n) => ({ name: n, version: '1.4.0', ecosystem: 'npm' })),
];

// --- Dependency edges --------------------------------------------------------
// Deterministic-but-varied fan-out so different services share transitive
// packages (that's what makes the blast radius interesting).
function pick(arr, seed, count) {
  const out = [];
  for (let i = 0; i < count; i++) out.push(arr[(seed + i * 3) % arr.length]);
  return [...new Set(out)];
}

const edges = [];
services.forEach((svc, i) => {
  pick(internalLibs, i, 3).forEach((lib) => edges.push([svc, lib]));
});
internalLibs.forEach((lib, i) => {
  pick(frameworks, i + 1, 2).forEach((fw) => edges.push([lib, fw]));
  pick(utilities, i + 2, 1).forEach((u) => edges.push([lib, u]));
});
frameworks.forEach((fw, i) => {
  pick(utilities, i + 3, 2).forEach((u) => edges.push([fw, u]));
});
utilities.forEach((u, i) => {
  pick(transitives, i + 1, 2).forEach((t) => edges.push([u, t]));
});
// A couple of extra direct edges so some chains reach depth 5 through more
// than one route (keeps shortestPath demo interesting).
edges.push(['checkout-api', 'json-schema-validate']);
edges.push(['payments-service', 'crypto-shim']);
edges.push(['recommendations-engine', 'redis-client']);

// --- Vulnerabilities ---------------------------------------------------------
const cves = [
  {
    id: 'CVE-2025-10021',
    severity: 'CRITICAL',
    description: 'Prototype pollution in minimist-lite allows attacker-controlled object keys to overwrite Object.prototype during argument parsing.',
    package: 'minimist-lite',
  },
  {
    id: 'CVE-2025-10877',
    severity: 'HIGH',
    description: 'Path traversal in tar-extract lets a malicious archive write files outside the target extraction directory.',
    package: 'tar-extract',
  },
  {
    id: 'CVE-2025-11290',
    severity: 'CRITICAL',
    description: 'Arbitrary code execution in yaml-loader via unsafe tag resolution when parsing untrusted YAML input.',
    package: 'yaml-loader',
  },
  {
    id: 'CVE-2024-99154',
    severity: 'MEDIUM',
    description: 'Denial of service in xml-parser-lite: deeply nested entities cause unbounded memory growth (billion laughs variant).',
    package: 'xml-parser-lite',
  },
];

async function seed() {
  const driver = getDriver();
  const session = driver.session();
  try {
    console.log('Clearing existing graph...');
    await session.run('MATCH (n) DETACH DELETE n');

    console.log(`Loading ${allPackages.length} packages...`);
    await session.run(
      `UNWIND $packages AS pkg
       CREATE (p:Package {name: pkg.name, version: pkg.version, ecosystem: pkg.ecosystem})`,
      { packages: allPackages }
    );

    console.log(`Loading ${edges.length} DEPENDS_ON relationships...`);
    await session.run(
      `UNWIND $edges AS e
       MATCH (a:Package {name: e[0]}), (b:Package {name: e[1]})
       CREATE (a)-[:DEPENDS_ON {range: '^1.0.0'}]->(b)`,
      { edges }
    );

    console.log(`Loading ${cves.length} CVEs...`);
    await session.run(
      `UNWIND $cves AS c
       MATCH (p:Package {name: c.package})
       CREATE (c2:CVE {id: c.id, severity: c.severity, description: c.description})
       CREATE (p)-[:HAS_VULNERABILITY]->(c2)`,
      { cves }
    );

    console.log(`Loading ${teams.length} teams and OWNS relationships...`);
    await session.run(
      `UNWIND $teams AS t
       CREATE (team:Team {name: t.name})
       WITH team, t.owns AS owned
       UNWIND owned AS pkgName
       MATCH (p:Package {name: pkgName})
       CREATE (team)-[:OWNS]->(p)`,
      { teams }
    );

    const counts = await session.run(
      `MATCH (p:Package) WITH count(p) AS packages
       MATCH (c:CVE) WITH packages, count(c) AS cves
       MATCH (t:Team) WITH packages, cves, count(t) AS teams
       MATCH ()-[r:DEPENDS_ON]->() RETURN packages, cves, teams, count(r) AS edges`
    );
    const row = counts.records[0];
    console.log('Done:', row.toObject());
  } finally {
    await session.close();
    await closeDriver();
  }
}

seed().catch((err) => {
  console.error('Seed failed:', err.message);
  process.exit(1);
});
