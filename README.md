# Blast Radius

**A dependency & vulnerability blast-radius explorer, backed by [CognoDB](https://console.cognodb.com).**

Given a CVE, answer the question every security team eventually has to answer under
time pressure: *"every service that ships this vulnerable package, directly or
transitively, and who owns each one."* Blast Radius turns that into a two-click
lookup instead of a spreadsheet exercise.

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

```
                                   OWNS
                    (:Team) ───────────────────► (:Package)
                                                       │
                                                       │ DEPENDS_ON *1..6
                                                       ▼
                                                  (:Package) ── HAS_VULNERABILITY ──► (:CVE)
```

**Nodes**
| Label       | Properties                              |
|-------------|------------------------------------------|
| `Package`   | `name`, `version`, `ecosystem` (`internal` \| `npm`) |
| `CVE`       | `id`, `severity`, `description`          |
| `Team`      | `name`                                    |

**Relationships**
| Type                | Direction                          | Properties |
|---------------------|-------------------------------------|------------|
| `DEPENDS_ON`        | `Package → Package`                 | `range`    |
| `HAS_VULNERABILITY` | `Package → CVE`                     | —          |
| `OWNS`               | `Team → Package`                    | —          |

Five layers deep in the seed data: **services** (owned by teams) → **internal
libraries** → **OSS frameworks** → **utilities** → **low-level transitive
packages** (where the CVEs live). That shape — a handful of things everyone
depends on, buried several hops down — is exactly what makes blast-radius
analysis non-trivial and worth a real traversal.

---

## Project structure

```
blast-radius/
├── server/
│   ├── index.js       # Express app, API routes, graceful DB-down handling
│   ├── db.js           # CognoDB driver setup (official neo4j-driver over Bolt)
│   └── queries.js      # Every Cypher statement, all parameterised
├── scripts/
│   └── seed.js         # Loads the synthetic dependency graph
├── public/
│   ├── index.html
│   ├── style.css
│   └── app.js           # vis-network graph + two side panels, no build step
├── .env.example
└── package.json
```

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

```bash
cp .env.example .env
```

Fill in `.env`:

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

---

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
frontend, so it deploys anywhere that runs Node — Render, Railway, Fly.io, or
a small VM all work with no changes beyond setting the three `COGNODB_*`
environment variables.

- **Live demo:** _add your hosted URL here_
- **Screen recording:** _add your recording link here_

## Screenshots

_Add screenshots of the CVE feed, the graph view mid-pulse, and the package
detail panel here before submitting._
