# wythe-plugin-hub-topology

Read-only Wythe plugin for the **Hub & Surface Map** (#146). Wythe's symbol graph is the right
level for `TRUTH-*` / `MANIP-*` / `DISP-*` checks. A person reviewing a multi-hub web app also
needs a coarser view, and this plugin provides it:

1. **Hubs**: the workspaces a user navigates to (`/requests`, `/roster`, ...), each rolled up
   from its pages, components, hooks and API clients.
2. **Cross-hub surfaces**: how one hub shows part of another.
   - `embeds_view`: Hub A mounts a component owned by Hub B inline.
   - `opens_peek`: Hub A renders Hub B's component inside an overlay. A `center_peek` is a
     dialog or modal; a `side_peek` is a drawer, sheet or slide-over.
   - `hands_off_to`: Hub A links or navigates to Hub B (`<Link href>`, `router.push`,
     `navigate`, `redirect`, or an imported `*Href()` / `*Path()` URL builder).
3. **Lineage**: the Tier 2 API doors each hub and surface reaches, split into **Read**
   (`GET`, `queries_endpoint`) and **Write** (`POST`/`PUT`/`PATCH`/`DELETE`,
   `mutates_endpoint`), and the Tier 1 tables behind each door.

The plugin computes nothing new about the backend. Doors and tables come from the scan Wythe
already ran; the plugin groups and labels that lineage.

## Install

Like the other plugins under `plugins/`, this one is not published to PyPI. Install it from a
checkout of the Wythe repository:

```sh
uv tool install --with ./plugins/wythe-plugin-hub-topology 'wythe[treesitter]>=0.2.10'
```

Restart `wythe serve`, then open the **Hub & Surface Map** tab (`5`).

The plugin needs Wythe 0.2.10 or later, which adds the core `PluginViewSpec` hook and
`GET /api/v1/scans/{slug}/views/{key}`.

## What it exposes

| Surface | Name |
| :--- | :--- |
| Plugin view (core HTTP) | `GET /api/v1/scans/{slug}/views/hub-topology`, payload schema `wythe.hub-topology/v1` |
| MCP tool (`full` slice) | `wythe_hub_topology(target?, hub?, format?)`, markdown summary or the full JSON. Both name the source scan (`content_digest`, commit, time) |
| Viewport control | `wythe_focus_camera(active_tab="hubs", hub_focus_id="hub:<key>" or "surface:...")` |

The ids returned by `wythe_hub_topology` are the same ids the viewer uses. An agent can read
the map, focus a hub or one of its peeks in the human's browser, and read the result back
through `wythe_what_is_this` (`hub_focus_id`).

A caller that shows the map beside a scan should pass that scan's digest as
`?expected_digest=<content_digest>` (and the same `strict` value). If the server now holds a
different scan, it answers HTTP 409 with both digests instead of a map of the other scan.

## Where hubs come from

**Without configuration**, hubs are inferred in this order:

- Next.js App Router: `app/<segment>/page.tsx` becomes hub `<segment>`. Route groups `(x)`,
  parallel slots `@x` and private folders `_x` are skipped. Dynamic segments stay in the route
  prefix (`/[org]/reports`). The root `page.tsx` becomes hub `home`; the root layout is shared.
- Next.js Pages Router: `pages/<segment>/...` (`_app`, `_document`, `api/` excluded).
- Route directories: `routes/`, `views/` and `screens/`.
- Feature directories: `features/<name>`, `modules/<name>` and `domains/<name>` join the hub
  with the same name, with singular and plural treated as the same (`features/swap` joins
  `/swaps`). A feature directory with no matching route becomes its own hub.
- Navigation maps: modules whose file name mentions nav, navigation, sidebar, menu, sitemap or
  routes can name hubs. A literal such as `{ href: '/claims', label: 'Parcel Claims', group: 'Dispatch' }`
  supplies the hub's display name and topic.

Display files that match none of these (design-system primitives, `lib/`, the app shell) are
**shared**. Shared code is never a hub and never a surface target, but lineage passes through it.

**With `.wythe/hubs.yaml`**, the manifest is authoritative:

```yaml
version: 1
hubs:
  - key: requests            # lowercase slug; ids become `hub:requests`
    name: Requests
    topic: Scheduling        # optional
    routes: ["/requests"]    # route prefixes (page files and link targets)
    paths:                   # repo-relative globs (`**` spans directories)
      - "frontend/src/features/requests/**"
  - key: swaps
    routes: ["/swaps"]
    paths: ["frontend/src/features/swaps/**"]
shared:                      # never a hub, never a surface target
  - "frontend/src/components/ui/**"
peek_containers:             # extra overlay primitives beyond the built-ins
  center: ["Lightbox"]
  side: ["InspectorPanel"]
include_conventions: false   # true: also add convention hubs the manifest does not list
```

When a file matches several globs, the most specific glob wins. Manifests come from the scanned repository, so the plugin treats them as untrusted input. Each glob is limited to 256 characters and 8 wildcards, a manifest to 512 globs, and runs of `**/` are collapsed. Globs are matched segment by segment without regular expressions, so a crafted pattern cannot cause catastrophic backtracking. A whole `**` segment spans directories; `*` and `?` stay within one segment. A manifest that cannot be used
(a symlink out of the repository, more than 256 KiB, invalid YAML, or failed validation) is
reported in the payload and in the viewer. Hubs then fall back to the conventions above.

## How surfaces are classified

With `wythe[treesitter]` installed, each hub file is parsed with the TSX/TS/JS grammar.
Comments and string literals cannot produce a surface. Classification works from the syntax
tree:

- Imports resolve through relative paths, `@/` / `~/` aliases and `index` barrels (up to 3
  re-export hops) to the file that owns the component.
- A JSX element whose component belongs to another hub is an `embeds_view`. It becomes an
  `opens_peek` in three cases:
  - an ancestor element is an overlay primitive (`Dialog`, `Modal`, `AlertDialog`,
    `DialogContent`, `Drawer`, `Sheet`, `SlideOver`, `Offcanvas`, `Flyout`, a native
    `<dialog>`, or any element with `role="dialog"` / `aria-modal="true"`);
  - the component's own name is an overlay (`ClaimHistoryDrawer`);
  - the component is passed to an opener call (`openDialog(CourierPanel)`).
- A center primitive placed at `side`/`placement`/`anchor`/`position` `left|right|start|end` is a
  side peek.
- `href` / `to` attributes and router calls (`router.push`, `history.replace`, `navigate`,
  `redirect`, `location.assign`) whose target resolves to another hub's route are handoffs.
  `array.push('/x')` is not, because the receiver must look like a router.

Without tree-sitter, the plugin falls back to Wythe's import graph. Cross-hub imports of
components and pages appear as `embeds_view` with `evidence_strength: heuristic`, and the
payload notes that peeks and handoffs were not classified.

## Precision and limits

- **Tables are attributed per route handler.** The plugin follows the symbol links Wythe records
  (handler, helper function, table), so handlers that share a file keep their own tables, and a
  helper that two handlers call counts for both. Each door carries an `attribution_scope`:
  - `handler`: every listed table is linked to that endpoint's handler.
  - `module`: some listed tables are known only for the route module, or a helper module, as a
    whole. `module_read_table_ids` and `module_write_table_ids` name them; the rest are still
    handler-linked. Typical causes are SQL in a module-level constant, a dependency or background
    task passed by reference, an import with no recorded call, and backends for which Wythe
    records no symbol links (all adapters except the Python FastAPI and service ones).

  An endpoint with no linked table lists every table its route module reaches, at `module` scope.
  That includes endpoints that use no table, such as a health check beside other handlers: the
  scan cannot tell them from a handler whose data access it could not follow. For the same reason,
  a function that nothing is seen to call (dead code, or passed by reference) adds its tables at
  `module` scope to every endpoint whose code imports its module. Once an endpoint has a linked
  table, tables that are linked only to other callers are left out. Links are matched by function
  name: endpoints served by one function share its tables, and so do same-named methods in one
  module. The module-level walk stops after 25 helper modules, so on a large backend a `module`
  list can be incomplete.
- **Reads win on read doors.** A read door lists the tables its handler reads. Tables it only
  writes are listed only when it reads none.
- **Borrowed doors.** A hub that imports another hub's API client or hook module (even only for
  a URL builder) reaches that module's doors. These are listed separately as `borrowed_doors`,
  with the module they came through.
- Handoffs carry no doors of their own, because the user leaves the hub. Focus the target hub
  to see its lineage.
- Static evidence only. Components chosen at runtime (`const C = map[kind]`), links assembled
  from server data, and overlays opened by an imperative API this plugin does not recognize are
  not observed.
- Vue SFC and Svelte files are not classified yet. Their hubs still roll up and get lineage.
