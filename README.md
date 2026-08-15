# Blast Radius

**A dependency & vulnerability blast-radius explorer, backed by [CognoDB](https://console.cognodb.com).**

Given a CVE, answer the question every security team eventually has to answer under
time pressure: *"every service that ships this vulnerable package, directly or
transitively, and who owns each one."* Blast Radius turns that into a two-click
lookup instead of a spreadsheet exercise.

**Live demo:** _add your hosted URL here_
**Screen recording:** _add your recording link here_

---

## Why a graph database?

The question this app answers — *"which packages/services are transitively exposed
to CVE-X, and who owns them?"* — is a **variable-depth traversal with no fixed
number of hops**. A service might depend on a vulnerable package directly, or three,
four, five layers down through shared internal libraries and open-source utilities.

In a relational schema, that means either:
- a fixed number of self-joins (`deps JOIN deps AS d2 JOIN deps AS d3 ...`), which
  silently misses anything deeper than however many joins you wrote, or
- a recursive CTE, which works but has to be re-derived per query, doesn't scale
  well to "shortest path" or "all paths" variants, and reads nothing like the
  relationship it's modeling.

In Cypher, the same question is one pattern:

```cypher
MATCH (exposed:Package)-[:DEPENDS_ON*1..6]->(vulnerable:Package)-[:HAS_VULNERABILITY]->(c:CVE {id: $cveId})
```

The graph model also makes two other things cheap that are awkward relationally:
**shortest path between two arbitrary packages** (`shortestPath()`, one line, vs.
a full recursive search in SQL) and **ownership fan-out** (which teams are affected,
via a second relationship type layered on the same traversal, no extra join
explosion). The domain — packages pointing at packages, arbitrarily deep — *is*
a graph; forcing it into rows and foreign keys is where the friction comes from,
not the other way around.

---

## Data model

```mermaid
graph LR
    Team["Team<br/>name"] -->|OWNS| Package
    Package["Package<br/>name · version · ecosystem"] -->|"DEPENDS_ON *1..6<br/>range"| Package
    Package -->|HAS_VULNERABILITY| CVE["CVE<br/>id · severity · description"]
```

`Package` points to itself — that self-reference is the whole point of the
model: `DEPENDS_ON` is walked `*1..6` hops deep in the blast-radius query, so
a single node label with a recursive relationship is what makes the traversal
arbitrary-depth instead of a fixed 2- or 3-level join.

**Nodes**
| Label       | Properties                              |
|-------------|------------------------------------------|
| `Package`   | `name`, `version`, `ecosystem` (`internal` \| `npm`) |
| `CVE`       | `id`, `severity`, `description`          |
| `Team`      | `name`                                    |

**Relationships**
| Type                | Direction                          | Properties |
|---------------------|-------------------------------------|------------|
| `DEPENDS_ON`         | `Package → Package`                | `range`    |
| `HAS_VULNERABILITY`  | `Package → CVE`                    | —          |
| `OWNS`               | `Team → Package`                   | —          |

Five layers deep in the seed data: **services** (owned by teams) → **internal
libraries** → **OSS frameworks** → **utilities** → **low-level transitive
packages** (where the CVEs live). That shape — a handful of things everyone
depends on, buried several hops down — is exactly what makes blast-radius
analysis non-trivial and worth a real traversal.

---

## Architecture

```
blast-radius/
├── server/
│   ├── index.js       # Express app: HTTP routes only, no Cypher here
│   ├── db.js           # CognoDB connection: driver setup, health check, retry
│   └── queries.js      # Every Cypher statement, all parameterised, one function each
├── scripts/
│   └── seed.js         # Loads the synthetic dependency graph (idempotent — wipes first)
├── public/
│   ├── index.html
│   ├── style.css
│   ├── graph.js         # hand-rolled force-directed canvas renderer, zero dependencies
│   └── app.js           # data fetching, form handling, UI state — no Cypher, no driver
├── .env.example         # committed — documents required config, holds no real secrets
└── package.json
```

**Layering.** `db.js` owns the connection and never appears outside itself except
through `queries.js`. `queries.js` owns every Cypher statement and knows nothing
about HTTP. `index.js` owns routes and never writes raw Cypher inline. The frontend
only ever talks to `/api/*` — it has no knowledge of Bolt, Cypher, or the driver at
all. Each layer can change without the others noticing.

**Configuration.** All connection details (`COGNODB_URI`, `COGNODB_USER`,
`COGNODB_PASSWORD`) and `PORT` come from environment variables via `dotenv` —
nothing is hardcoded. `.env` is gitignored; `.env.example` is committed as the
template.

**Error handling.** `db.js` verifies connectivity once at startup rather than
failing on the first request, and retries in the background every 10s if the
instance isn't reachable yet. Every API route is wrapped in a single `withDb()`
helper in `index.js`, so a database outage returns one consistent `503` with a
clear message instead of an unhandled exception or a raw stack trace leaking to
the client. The frontend mirrors this: a persistent banner appears when the API
reports the DB is down, and clears itself automatically once it recovers — no
silent failures, no stuck loading spinners.

**Write path.** The app is read-only except for one endpoint,
`POST /api/cves` ("Report CVE" tab) — see below. It's isolated to
`createVulnerability()` in `queries.js` and validates both that the target
package exists and the CVE id is unused before writing, so failures surface as
a clear 400 with a message rather than a raw constraint error.

---

## Setup

### 1. Create your CognoDB instance

1. Go to [console.cognodb.com/signup](https://console.cognodb.com/signup) and
   create a free account (no credit card required).
2. Create a **free (c0) instance** and pick a region — provisioning takes under
   a minute.
3. Copy the connection URI (`bolt+s://<instance-id>.databases.cognodb.cloud`)
   and the generated password for user `cognodb` **immediately** — the password
   is shown once.

### 2. Configure the app

Copy the template and fill in your values (Windows: `copy .env.example .env`;
macOS/Linux: `cp .env.example .env`):

```
COGNODB_URI=bolt+s://<instance-id>.databases.cognodb.cloud
COGNODB_USER=cognodb
COGNODB_PASSWORD=<your generated password>
PORT=3000
```

### 3. Install, seed, run

```bash
npm install
npm run seed     # wipes the instance and loads the synthetic graph
npm start
```

Open **http://localhost:3000**.

If CognoDB is unreachable (wrong credentials, instance paused, etc.), the app
still starts — the UI shows a banner and the API returns a clear `503` instead
of crashing. It retries in the background and recovers automatically once the
instance is reachable.

---

## For reviewers — testing against live data

This deployment stays connected to a **live CognoDB instance** for the review
window — nothing in the hosted demo is precomputed or mocked. The CVE feed,
blast-radius results, and graph all reflect the current state of the database
on every request.

To see that live-ness directly rather than take it on faith:

1. Open the [live demo](#) and go to **Report CVE**.
2. Attach a new CVE to `lodash-utils` (a widely-depended-on package — good for
   a visible effect) with any severity and description.
3. Submit — the app writes to CognoDB via a parameterised `CREATE`, then
   reloads the CVE feed and graph and jumps straight to the new entry's blast
   radius. The updated exposure count and dependency chain are computed by
   the same traversal query as everything else, on that request, not cached.
4. The **Path finder** tab (`shortestPath()` between any two package names) and
   the **search box** (autocomplete over `Package.name`) are also live queries
   worth trying directly — e.g. `checkout-api` → `minimist-lite`.

No credentials are needed to do any of this — it's all exposed through the UI.
Repository access has been shared separately if the source itself needs review
without cloning.

---

## The queries, explained

All queries live in `server/queries.js` and run through the official
`neo4j-driver`, parameterised (`$cveId`, `$name`, …) — never string-concatenated.

- **`cveExposureSummary`** — dashboard feed. For every CVE, counts how many
  packages are transitively exposed (`*1..6` variable-length match), so the
  feed can be sorted by real blast radius, not just by severity label.
- **`blastRadiusForCve`** *(the headline query)* — given a CVE id, returns
  every package that transitively depends on the vulnerable one, the shortest
  hop-count to each, and which team owns it. This is the multi-hop traversal
  the assignment calls for — most results in the seed data sit at 2–4 hops.
- **`shortestPathBetween`** — `shortestPath()` between any two named packages;
  powers the Path Finder tab. Trivial in Cypher, a real exercise in SQL.
- **`pathsToVulnerablePackage`** — the actual chain(s) from one exposed package
  down to the vulnerable one, for drilling into *how* it's exposed.
- **`packageDetail`** — direct dependencies, dependents, CVEs, and owning team
  for a single package (search result / graph-click detail).
- **`graphSnapshot`** — bounded edge list for the visualization, plus which
  nodes carry a CVE (and at what severity) for coloring.
- **`createVulnerability`** — the one write path; see below.

### Report a vulnerability (the one write path)

`POST /api/cves` ("Report CVE" tab) attaches a new `CVE` node to an existing
package:

```cypher
MATCH (p:Package {name: $packageName})
CREATE (c:CVE {id: $cveId, severity: $severity, description: $description})
CREATE (p)-[:HAS_VULNERABILITY]->(c)
```

Before writing, it checks (in separate parameterised queries) that the CVE id
isn't already in use and that the target package exists, so the form gets a
clear 400 with a message instead of a raw Cypher failure. This exists mainly
to demonstrate that the blast radius isn't precomputed: attach a CVE to a
deep, widely-depended-on package and the exposure count changes on the very
next read.

---

## Why no graph-visualization library?

The dependency graph view (`public/graph.js`) is a small hand-rolled
force-directed layout on `<canvas>` — no `vis-network`, no D3, no CDN script
tag. This was a deliberate choice, not an oversight: third-party CDN scripts
get silently blocked by tracking-prevention features in some browsers (Edge's
"Tracking Prevention," for one), which would leave the graph panel blank for
some fraction of reviewers with no clear error in the UI. Owning the ~250 lines
of physics and rendering removes that failure mode entirely and keeps the app
deployable with zero external runtime dependencies.

## Design notes

The UI treats this as a control-room instrument rather than a generic admin
panel: a dark, low-glare palette with a single signal-amber accent (the
"blast radius" through-line — CVEs read like alerts, exposed packages light up
like a radar return propagating outward from the vulnerable node). Package
names, versions, and hop counts are set in monospace throughout, since they're
data to be scanned and copied, not prose.

---

## Deployment

The app is a single Express server serving both the API and the static
frontend, so it deploys anywhere that runs Node with no code changes. Steps
for [Render](https://render.com) (free tier, works the same on Railway):

1. Push this repo to GitHub.
2. On Render: **New → Web Service** → connect the repo.
3. Build command: `npm install`. Start command: `npm start`.
4. Under **Environment**, add `COGNODB_URI`, `COGNODB_USER`, `COGNODB_PASSWORD`
   (Render injects its own `PORT` — the app already reads `process.env.PORT`
   with a local fallback, so no change needed there).
5. Deploy. The seed script only needs to be run once, from anywhere with
   network access to your CognoDB instance (e.g. locally, pointed at the cloud
   URI) — it doesn't need to run on the host itself, since the data lives in
   CognoDB, not on the server.

---

## Trade-offs / what I'd change with more time

Being upfront about the corners cut for a 48-hour scope:

- **No automated tests.** Given more time I'd add integration tests against a
  disposable CognoDB instance for each `queries.js` function, and a couple of
  end-to-end tests for the write path's validation branches.
- **Logging is just `console.log`/`console.error`.** Fine for a demo; a real
  deployment would want structured logging and request tracing.
- **The write endpoint has no auth or rate limiting.** Acceptable for a
  reviewable demo where the "attacker" is a curious grader, not for anything
  actually public.
- **`graph.js`'s physics and rendering are one class.** Splitting simulation
  from rendering would make it easier to unit-test the layout math
  independently of canvas drawing.

## Screenshots

- **CVE feed** — severity-ranked list with live exposure counts per CVE

  ![CVE Feed](./docs/screenshots/CVEfeed.png)

- **Blast radius, mid-pulse** — `lodash-utils` selected, showing the amber propagation and the full hop-by-hop exposed list with owning teams

  ![Blast radius mid-pulse](./docs/screenshots/Blastradiusmid-pulse.png)

- **Package detail panel** — dependencies, dependents, and CVEs for a single package

  ![Package Detail Panel](./docs/screenshots/PackageDetailPanel.png)

- **Path finder** — shortest dependency chain between `checkout-api` and `minimist-lite` (4 hops, correctly the minimum possible given the seed graph's layering)

  ![Path Finder Result](./docs/screenshots/PathfinderResult.png)

<!-- - **Blast radius — zero exposure (expected)** — `checkout-api` is a top-level service that nothing else in the graph depends on, so 0 exposed here is the traversal correctly returning empty, not a broken query

  ![Zero exposure state](docs/screenshots/zero-exposure.png) -->

- **Report CVE — live update** — attaching a new CVE to `lodash-utils` and watching the exposure count and blast radius recompute immediately against the live database

  ![Report CVE 1](./docs/screenshots/ReportCVE1.png)

  ![Report CVE 2](./docs/screenshots/ReportCVE2.png)


- **Report CVE — validation** — duplicate CVE ID, nonexistent-package errors and incomplete form submission, handled server-side before any write touches the graph

  ![CVE 1](./docs/screenshots/CVE1.png)

  ![CVE 2](./docs/screenshots/CVE2.png)

  ![CVE 3](./docs/screenshots/CVE3.png)