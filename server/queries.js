// queries.js — every Cypher statement the app runs.
// All statements are parameterised ($name style) and executed via the
// driver's parameter map — never string-concatenated with user input.

const { runQuery } = require('./db');

// Type-ahead search over package name. Used to populate the search box.
async function searchPackages(term, limit = 12) {
  const records = await runQuery(
    `MATCH (p:Package)
     WHERE toLower(p.name) CONTAINS toLower($term)
     RETURN p.name AS name, p.version AS version, p.ecosystem AS ecosystem
     ORDER BY p.name
     LIMIT $limit`,
    { term, limit: neo4jInt(limit) }
  );
  return records.map((r) => r.toObject());
}

// Dashboard: every CVE plus how many packages are transitively exposed to it.
// This is the "awkward in a relational DB" query — it walks a variable-depth
// dependency chain (1 to 6 hops) and counts distinct exposed packages per
// CVE. In SQL this needs a recursive CTE per severity level; in Cypher it's
// one variable-length pattern.
async function cveExposureSummary() {
  const records = await runQuery(
    `MATCH (vulnerable:Package)-[:HAS_VULNERABILITY]->(c:CVE)
     OPTIONAL MATCH (exposed:Package)-[:DEPENDS_ON*1..6]->(vulnerable)
     WITH c, vulnerable, collect(DISTINCT exposed.name) AS exposedNames
     RETURN c.id AS cveId, c.severity AS severity, c.description AS description,
            vulnerable.name AS vulnerablePackage,
            size(exposedNames) AS exposedCount
     ORDER BY
       CASE c.severity WHEN 'CRITICAL' THEN 0 WHEN 'HIGH' THEN 1 WHEN 'MEDIUM' THEN 2 ELSE 3 END,
       exposedCount DESC`
  );
  return records.map((r) => ({
    cveId: r.get('cveId'),
    severity: r.get('severity'),
    description: r.get('description'),
    vulnerablePackage: r.get('vulnerablePackage'),
    exposedCount: toNumber(r.get('exposedCount')),
  }));
}

// Blast radius: given a CVE id, return every package transitively exposed
// to it (2+ hops typically), the shortest path length to each, and which
// team owns each exposed package. This is the headline multi-hop traversal.
async function blastRadiusForCve(cveId, maxHops = 6) {
  const records = await runQuery(
    `MATCH (vulnerable:Package)-[:HAS_VULNERABILITY]->(c:CVE {id: $cveId})
     OPTIONAL MATCH path = (exposed:Package)-[:DEPENDS_ON*1..${Number(maxHops)}]->(vulnerable)
     OPTIONAL MATCH (owner:Team)-[:OWNS]->(exposed)
     WITH c, vulnerable, exposed, min(length(path)) AS hops, collect(DISTINCT owner.name) AS owners
     RETURN c.id AS cveId, c.severity AS severity, c.description AS description,
            vulnerable.name AS vulnerablePackage,
            exposed.name AS exposedPackage, hops, owners
     ORDER BY hops ASC`,
    { cveId }
  );

  if (records.length === 0) return null;

  const first = records[0];
  const base = {
    cveId: first.get('cveId'),
    severity: first.get('severity'),
    description: first.get('description'),
    vulnerablePackage: first.get('vulnerablePackage'),
  };

  const exposed = records
    .filter((r) => r.get('exposedPackage') !== null)
    .map((r) => ({
      name: r.get('exposedPackage'),
      hops: toNumber(r.get('hops')),
      owners: r.get('owners').filter(Boolean),
    }));

  return { ...base, exposed };
}

// Full path detail for one exposed package, so the UI can draw the actual
// dependency chain from the exposed package down to the vulnerable one.
async function pathsToVulnerablePackage(exposedName, vulnerableName, maxHops = 6) {
  const records = await runQuery(
    `MATCH path = (exposed:Package {name: $exposedName})-[:DEPENDS_ON*1..${Number(maxHops)}]->(vulnerable:Package {name: $vulnerableName})
     RETURN [n IN nodes(path) | n.name] AS chain
     ORDER BY length(path) ASC
     LIMIT 5`,
    { exposedName, vulnerableName }
  );
  return records.map((r) => r.get('chain'));
}

// Package detail panel: direct dependencies, direct dependents, and any
// CVEs the package itself carries.
async function packageDetail(name) {
  const records = await runQuery(
    `MATCH (p:Package {name: $name})
     OPTIONAL MATCH (p)-[:DEPENDS_ON]->(dep:Package)
     OPTIONAL MATCH (dependent:Package)-[:DEPENDS_ON]->(p)
     OPTIONAL MATCH (p)-[:HAS_VULNERABILITY]->(c:CVE)
     OPTIONAL MATCH (owner:Team)-[:OWNS]->(p)
     RETURN p.name AS name, p.version AS version, p.ecosystem AS ecosystem,
            collect(DISTINCT dep.name) AS dependencies,
            collect(DISTINCT dependent.name) AS dependents,
            collect(DISTINCT {id: c.id, severity: c.severity}) AS cves,
            collect(DISTINCT owner.name) AS owners`,
    { name }
  );
  if (records.length === 0) return null;
  const r = records[0];
  return {
    name: r.get('name'),
    version: r.get('version'),
    ecosystem: r.get('ecosystem'),
    dependencies: r.get('dependencies').filter(Boolean),
    dependents: r.get('dependents').filter(Boolean),
    cves: r.get('cves').filter((c) => c.id),
    owners: r.get('owners').filter(Boolean),
  };
}

// Shortest dependency path between any two named packages — another
// variable-length pattern that's simple in Cypher (shortestPath) and a
// genuine pain point in SQL.
async function shortestPathBetween(fromName, toName, maxHops = 8) {
  const records = await runQuery(
    `MATCH (a:Package {name: $fromName}), (b:Package {name: $toName})
     MATCH path = shortestPath((a)-[:DEPENDS_ON*1..${Number(maxHops)}]->(b))
     RETURN [n IN nodes(path) | n.name] AS chain, length(path) AS hops`,
    { fromName, toName }
  );
  if (records.length === 0) return null;
  return { chain: records[0].get('chain'), hops: toNumber(records[0].get('hops')) };
}

// Whole-graph snapshot for the network visualisation (bounded so the free
// c0 instance and the browser both stay responsive).
async function graphSnapshot(limit = 300) {
  const records = await runQuery(
    `MATCH (a:Package)-[r:DEPENDS_ON]->(b:Package)
     RETURN a.name AS source, b.name AS target
     LIMIT $limit`,
    { limit: neo4jInt(limit) }
  );
  const vulnRecords = await runQuery(
    `MATCH (p:Package)-[:HAS_VULNERABILITY]->(c:CVE)
     RETURN DISTINCT p.name AS name, c.severity AS severity`
  );
  const vulnerable = new Map();
  vulnRecords.forEach((r) => {
    const name = r.get('name');
    const severity = r.get('severity');
    const rank = { CRITICAL: 3, HIGH: 2, MEDIUM: 1, LOW: 0 };
    if (!vulnerable.has(name) || rank[severity] > rank[vulnerable.get(name)]) {
      vulnerable.set(name, severity);
    }
  });
  return {
    edges: records.map((r) => ({ source: r.get('source'), target: r.get('target') })),
    vulnerable: Object.fromEntries(vulnerable),
  };
}

function neo4jInt(n) {
  // Small helper — the driver wants explicit integers for LIMIT params.
  const neo4j = require('neo4j-driver');
  return neo4j.int(n);
}

function toNumber(v) {
  if (v === null || v === undefined) return 0;
  return typeof v === 'object' && 'toNumber' in v ? v.toNumber() : Number(v);
}

// Attaches a new CVE to an existing package. Validates the package exists
// and the CVE id isn't already in use before writing, so the form gets a
// clear error instead of a raw Cypher failure. Still fully parameterised.
async function createVulnerability({ cveId, severity, description, packageName }) {
  const existing = await runQuery('MATCH (c:CVE {id: $cveId}) RETURN c', { cveId });
  if (existing.length > 0) {
    const err = new Error(`CVE ${cveId} already exists.`);
    err.code = 'cve_exists';
    throw err;
  }

  const pkg = await runQuery('MATCH (p:Package {name: $packageName}) RETURN p', { packageName });
  if (pkg.length === 0) {
    const err = new Error(`No package named "${packageName}" exists in the graph.`);
    err.code = 'package_not_found';
    throw err;
  }

  await runQuery(
    `MATCH (p:Package {name: $packageName})
     CREATE (c:CVE {id: $cveId, severity: $severity, description: $description})
     CREATE (p)-[:HAS_VULNERABILITY]->(c)`,
    { packageName, cveId, severity, description }
  );

  return { cveId, packageName };
}

module.exports = {
  searchPackages,
  cveExposureSummary,
  blastRadiusForCve,
  pathsToVulnerablePackage,
  packageDetail,
  shortestPathBetween,
  graphSnapshot,
  createVulnerability,
};
