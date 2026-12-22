"""Issue #152: which backend routes each frontend page calls."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.adapters import ts_call_paths
from app.adapters.sveltekit_display import SvelteKitDisplayAdapter
from app.adapters.treesitter_engine import has_treesitter
from app.adapters.typescript_nextjs import TypeScriptNextJsAdapter
from app.adapters.typescript_react import TypeScriptReactSpaAdapter
from app.cli import main as cli_main
from app.main import create_app
from app.models import TargetProject
from app.schemas.atlas import PageRouteMap, TruthAtlasReport
from app.services.mcp_service import dispatch_mcp_request
from app.services.page_map_service import (
    PageNotFoundError,
    build_page_route_map,
    render_page_route_map,
)
from app.services.scanner_service import run_target_scan

needs_treesitter = pytest.mark.skipif(not has_treesitter(), reason="needs tree-sitter")

# The eight-file reproduction from the issue.
REEXPORT_REPO = {
    "app/alias/page.tsx": 'export { default } from "@/app/items/page";\n',
    "app/items/page.tsx": (
        'import { useItems } from "@/lib/hooks";\n'
        "export default function ItemsPage() {\n  return <ul>{useItems()}</ul>;\n}\n"
    ),
    "app/direct/page.tsx": (
        'import { useItems } from "@/hooks";\n'
        "export default function DirectPage() {\n  return <ul>{useItems()}</ul>;\n}\n"
    ),
    "app/one/page.tsx": (
        'import { listA } from "@/api/client";\n'
        "export default function OnePage() {\n  return <ul>{listA()}</ul>;\n}\n"
    ),
    "lib/hooks.ts": 'export * from "@/hooks";\n',
    "hooks/index.ts": 'export { useItems } from "./useItems";\n',
    "hooks/useItems.ts": 'export function useItems() {\n  return fetch("/api/items");\n}\n',
    "api/client.ts": (
        'export function listA() {\n  return fetch("/api/a");\n}\n'
        'export function listB() {\n  return fetch("/api/b");\n}\n'
    ),
}
API_CLIENT = "export function get(path: string) {\n  return fetch(path);\n}\n"


def write_frontend(root: Path, files: dict[str, str]) -> Path:
    for rel, source in files.items():
        dest = root / "frontend" / "src" / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(source, encoding="utf-8")
    return root


def write_backend(root: Path, routes: list[str]) -> Path:
    """Write a FastAPI app from entries such as `GET /api/items/{item_id}`."""
    lines = ["from fastapi import FastAPI", "", "app = FastAPI()", ""]
    for idx, route in enumerate(routes):
        method, path = route.split(" ", 1)
        lines += [f'@app.{method.lower()}("{path}")', f"def handler_{idx}():", "    return []", ""]
    dest = root / "backend" / "app" / "main.py"
    dest.parent.mkdir(parents=True)
    dest.write_text("\n".join(lines), encoding="utf-8")
    return root


def extract(root: Path, files: dict[str, str]):
    return TypeScriptNextJsAdapter().extract(write_frontend(root, files), "frontend")


def scan(db_session, root: Path) -> TruthAtlasReport:
    target = TargetProject(
        slug="parcel-shop",
        name="Parcel Shop",
        repo_path=str(root),
        stack_profile_slug="fastapi-sqlalchemy-nextjs",
        backend_subdir="backend",
        frontend_subdir="frontend",
    )
    return run_target_scan(db_session, target, strict_gate=True, persist_snapshot=False)


def entry_pages(result, path: str) -> set[str]:
    """Source files of the entry pages that reach a call path."""
    files = {n.id: n.source_file.removeprefix("frontend/src/") for n in result.nodes}
    return {
        files[nid] for c in result.http_calls if c.normalized_path == path for nid in c.entry_node_ids
    }


def edge_pairs(result) -> set[tuple[str, str]]:
    files = {n.id: n.source_file.removeprefix("frontend/src/") for n in result.nodes}
    return {(files[e.source_id], files[e.target_id]) for e in result.edges}


def routes_by_page(page_map) -> dict[str, list[str]]:
    return {p.route_path: [f"{r.http_method} {r.route_path}" for r in p.routes] for p in page_map.pages}


# -- re-exports -----------------------------------------------------------------------------


@needs_treesitter
def test_reexports_carry_reach_and_edges_in_any_file(tmp_path: Path) -> None:
    result = extract(tmp_path, REEXPORT_REPO)

    assert entry_pages(result, "/api/items") == {
        "app/alias/page.tsx",
        "app/direct/page.tsx",
        "app/items/page.tsx",
    }
    assert entry_pages(result, "/api/a") == {"app/one/page.tsx"}
    unused = next(c for c in result.http_calls if c.normalized_path == "/api/b")
    assert unused.reachable is False and unused.entry_node_ids == ()
    edges = edge_pairs(result)
    assert ("app/alias/page.tsx", "app/items/page.tsx") in edges
    assert ("lib/hooks.ts", "hooks/useItems.ts") in edges


@needs_treesitter
@pytest.mark.parametrize(
    ("reexport", "used"),
    [
        ('export { listA } from "@/api/client";', "listA()"),
        ('export { listA as items } from "@/api/client";', "items()"),
        ('export * from "@/api/client";', "listA()"),
        ('export * as api from "@/api/client";', "api.listA()"),
        ('import { listA } from "@/api/client";\nexport { listA };', "listA()"),
    ],
)
def test_reexport_forms_credit_only_the_used_name(tmp_path: Path, reexport: str, used: str) -> None:
    name = used.split("(")[0].split(".")[0]
    result = extract(
        tmp_path,
        {
            "api/client.ts": REEXPORT_REPO["api/client.ts"],
            "lib/data.ts": f"{reexport}\n",
            "app/one/page.tsx": (
                f'import {{ {name} }} from "@/lib/data";\n'
                f"export default function OnePage() {{\n  return <ul>{{{used}}}</ul>;\n}}\n"
            ),
        },
    )
    assert entry_pages(result, "/api/a") == {"app/one/page.tsx"}
    assert entry_pages(result, "/api/b") == set()


@needs_treesitter
def test_page_can_reexport_a_named_component_as_default(tmp_path: Path) -> None:
    result = extract(
        tmp_path,
        {
            "components/Panels.tsx": (
                'export function Items() {\n  fetch("/api/items");\n  return null;\n}\n'
                'export function Couriers() {\n  fetch("/api/couriers");\n  return null;\n}\n'
            ),
            "app/items/page.tsx": 'export { Items as default } from "@/components/Panels";\n',
        },
    )
    assert entry_pages(result, "/api/items") == {"app/items/page.tsx"}
    assert entry_pages(result, "/api/couriers") == set()


@needs_treesitter
def test_cyclic_reexports_end(tmp_path: Path) -> None:
    result = extract(
        tmp_path,
        {
            "lib/a.ts": 'export * from "./b";\nexport { missing } from "./b";\n',
            "lib/b.ts": (
                'export * from "./a";\nexport { missing } from "./a";\n'
                'export function listA() {\n  return fetch("/api/a");\n}\n'
            ),
            "app/one/page.tsx": (
                'import { listA, missing } from "@/lib/a";\n'
                "export default function OnePage() {\n  return <ul>{listA()}{missing}</ul>;\n}\n"
            ),
        },
    )
    assert result.entry_pages_known is True
    assert entry_pages(result, "/api/a") == {"app/one/page.tsx"}


# -- call paths -----------------------------------------------------------------------------


def call_page(body: str, extra: str = "") -> dict[str, str]:
    return {
        "api/client.ts": API_CLIENT,
        "app/items/page.tsx": (
            f'import {{ get }} from "@/api/client";\n{extra}'
            "export default function ItemsPage({ id, x }: { id: string; x: boolean }) {\n"
            f"{body}\n  return null;\n}}\n"
        ),
    }


@needs_treesitter
@pytest.mark.parametrize(
    ("body", "extra", "expected"),
    [
        ("get(`/api/items/${id}/a`);", "", {"/api/items/{param}/a"}),
        ("get('/api/items/' + id + '/c');", "", {"/api/items/{param}/c"}),
        (
            "get(`${base(id)}/b`);",
            "const base = (id: string) => `/api/items/${id}`;\n",
            {"/api/items/{param}/b"},
        ),
        (
            "get(pathFor('parcels', id));",
            "function pathFor(kind: string, id: string) {\n  return `/api/${kind}/${id}`;\n}\n",
            {"/api/parcels/{param}"},
        ),
        ("get(x ? '/api/items/d1' : '/api/items/d2');", "", {"/api/items/d1", "/api/items/d2"}),
    ],
)
def test_readable_paths_are_resolved(
    tmp_path: Path, body: str, extra: str, expected: set[str]
) -> None:
    result = extract(tmp_path, call_page(f"  {body}", extra))
    calls = [c for c in result.http_calls if c.source_file.endswith("page.tsx")]
    assert {c.normalized_path for c in calls} == expected
    assert {c.http_method for c in calls} == {"GET"}
    assert result.unresolved_calls == []


@needs_treesitter
def test_unreadable_path_is_recorded_with_its_page(tmp_path: Path) -> None:
    result = extract(
        tmp_path, call_page("  let u = '/api/items/';\n  u += id;\n  get('/api/ok');\n  get(u);")
    )
    [call] = result.unresolved_calls
    assert (call.http_method, call.path_expression) == ("GET", "u")
    assert (call.source_file, call.line) == ("frontend/src/app/items/page.tsx", 6)
    assert call.caller_symbol == "ItemsPage"
    assert call.entry_node_ids == ("d:page:app.items.page",)
    assert [f for f in result.findings if f.rule_code in ("DISP-004", "DISP-006")] == []


@needs_treesitter
def test_conditional_with_one_unreadable_arm_reports_both_halves(tmp_path: Path) -> None:
    result = extract(
        tmp_path,
        call_page("  get(x ? '/api/items' : pick(id));", 'import { pick } from "@/lib/pick";\n'),
    )
    assert [c.normalized_path for c in result.http_calls] == ["/api/items"]
    assert [c.path_expression for c in result.unresolved_calls] == ["x ? '/api/items' : pick(id)"]


@needs_treesitter
def test_lookups_and_other_hosts_are_not_unresolved_calls(tmp_path: Path) -> None:
    result = extract(
        tmp_path,
        call_page(
            "  const seen = new Map<string, string>();\n  seen.get(id);\n  seen.delete(id);\n"
            "  const params = new URLSearchParams();\n  params.get(id);\n"
            "  fetch(`https://example.com/${id}`);\n  get('/api/ok');"
        ),
    )
    assert result.unresolved_calls == []


@needs_treesitter
def test_wrapper_call_sites_are_reported_instead_of_the_wrapper(tmp_path: Path) -> None:
    """`send(path)` hides the path inside; the page that passes it is the useful location."""
    result = extract(
        tmp_path,
        {
            "lib/send.ts": "export function send(path: string) {\n  return fetch(path);\n}\n",
            "app/items/page.tsx": (
                'import { send } from "@/lib/send";\n'
                "export default function ItemsPage({ next }: { next: string }) {\n"
                "  send(next);\n  return null;\n}\n"
            ),
        },
    )
    assert [(c.path_expression, c.source_file) for c in result.unresolved_calls] == [
        ("next", "frontend/src/app/items/page.tsx")
    ]


@needs_treesitter
@pytest.mark.parametrize(
    ("wrapper", "barrel", "imported", "call"),
    [
        ("export function send", "", '{ send as post } from "@/lib/send"', "post(next)"),
        ("export default function send", "", 'post from "@/lib/send"', "post(next)"),
        ("export function send", "", '* as net from "@/lib/send"', "net.send(next)"),
        (
            "export function send",
            'export { send as post } from "./send";\n',
            '{ post } from "@/lib/net"',
            "post(next)",
        ),
        (
            "export function send",
            'export * as net from "./send";\n',
            '{ net } from "@/lib/net"',
            "net.send(...next)",
        ),
    ],
)
def test_wrapper_callers_are_found_under_any_name(
    tmp_path: Path, wrapper: str, barrel: str, imported: str, call: str
) -> None:
    """One caller found by name must not hide another that renamed the wrapper."""
    page = "export default function Page({{ next }}) {{\n  {};\n  return null;\n}}\n"
    plain = "send" if "default" in wrapper else "{ send }"
    result = extract(
        tmp_path,
        {
            "lib/send.ts": f"{wrapper}(path: string) {{\n  return fetch(path);\n}}\n",
            **({"lib/net.ts": barrel} if barrel else {}),
            "app/items/page.tsx": f'import {plain} from "@/lib/send";\n{page.format("send(next)")}',
            "app/couriers/page.tsx": f"import {imported};\n{page.format(call)}",
        },
    )
    assert [c.entry_node_ids for c in result.unresolved_calls] == [
        ("d:page:app.couriers.page",),
        ("d:page:app.items.page",),
    ]


@needs_treesitter
@pytest.mark.parametrize(
    ("other_file", "expected"),
    [
        # Each of these uses `raw` in a way that names no class, so the request itself is listed too.
        ("export class ItemApi extends Api {\n  one(id) {\n    return this.raw(id);\n  }\n}\n", True),
        ("export const useItem = (id) => useSWR(id, api.raw);\n", True),
        ("const { raw } = api;\nexport const one = (id) => raw(id);\n", True),
        ("export const one = () => 1;\n", False),
    ],
)
def test_wrapper_method_stays_listed_when_a_use_cannot_be_followed(
    tmp_path: Path, other_file: str, expected: bool
) -> None:
    result = extract(
        tmp_path,
        {
            "lib/api.ts": (
                "export class Api {\n  raw(path) {\n    return fetch(path);\n  }\n"
                "  list(next) {\n    return this.raw(next + 1);\n  }\n}\nexport const api = new Api();\n"
            ),
            "lib/item.ts": f'import {{ Api, api }} from "./api";\n{other_file}',
            "app/items/page.tsx": (
                'import { api } from "@/lib/api";\n'
                "export default function ItemsPage({ next }) {\n  api.raw(next);\n  return null;\n}\n"
            ),
        },
    )
    found = [(c.source_file.removeprefix("frontend/src/"), c.line) for c in result.unresolved_calls]
    assert found == [
        ("app/items/page.tsx", 3),
        *([("lib/api.ts", 3)] if expected else []),
        ("lib/api.ts", 6),
    ]


@needs_treesitter
def test_constants_that_repeat_each_other_are_read_in_bounded_steps(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    reads = 0
    read = ts_call_paths._PathReader.read

    def counting(self, *args):
        nonlocal reads
        reads += 1
        assert reads < 100_000
        return read(self, *args)

    monkeypatch.setattr(ts_call_paths._PathReader, "read", counting)
    consts = "".join(f"const p{i} = `{f'${{p{i - 1}}}' * 8}`;\n" for i in range(1, 11))
    result = extract(tmp_path, call_page("  get(p10);\n  get('/api/ok');", f"const p0 = next();\n{consts}"))
    assert [c.path_expression for c in result.unresolved_calls] == ["p10"]


@needs_treesitter
def test_wrapper_prefix_from_a_helper_is_not_read_as_a_route(db_session, tmp_path: Path) -> None:
    """`${apiBase()}${path}` reads as `/api/v1` plus anything, which must not become DISP-004."""
    files = {
        "lib/send.ts": (
            'function apiBase() {\n  return "/api/v1";\n}\n'
            "export function send(method: string, path: string) {\n"
            "  return fetch(`${apiBase()}${path}`, { method });\n}\n"
            "export function load({ url }: { url?: string }) {\n  return fetch(url);\n}\n"
        ),
        "app/items/page.tsx": (
            'import { load, send } from "@/lib/send";\n'
            "export default function ItemsPage({ next, last }: { next: string; last: string }) {\n"
            '  send("DELETE", "/items/1");\n  load({ url: next });\n  load({ url: last });\n  load({});\n'
            "  return null;\n}\n"
        ),
    }
    write_backend(tmp_path, ["DELETE /api/v1/items/{item_id}"])
    report = scan(db_session, write_frontend(tmp_path, files))
    assert [f.rule_code for f in report.findings if f.rule_code.startswith("DISP-00")] == []
    [page] = build_page_route_map(report).pages
    assert [(c.http_method, c.path_expression, c.reason) for c in page.unresolved_calls] == [
        ("DELETE", '"/items/1"', "passed_to_wrapper"),
        ("GET", "next", "passed_to_wrapper"),
        ("GET", "last", "passed_to_wrapper"),
    ]


@needs_treesitter
def test_react_and_svelte_report_unreadable_paths(tmp_path: Path) -> None:
    source = "let u = '/api/items/';\n  u += id;\n  fetch(u);"
    react = tmp_path / "react"
    write_frontend(
        react,
        {
            "main.tsx": 'import App from "./App";\nrender(<App />);\n',
            "App.tsx": f"export default function App({{ id }}) {{\n  {source}\n  return null;\n}}\n",
        },
    )
    svelte = tmp_path / "svelte"
    write_frontend(
        svelte,
        {"routes/+page.svelte": f"<script>\n  let id = '1';\n  {source}\n</script>\n<main>Items</main>\n"},
    )
    for adapter, root in ((TypeScriptReactSpaAdapter(), react), (SvelteKitDisplayAdapter(), svelte)):
        found = adapter.extract(root, "frontend").unresolved_calls
        assert [c.path_expression for c in found] == ["u"], adapter


# -- the map --------------------------------------------------------------------------------


@needs_treesitter
def test_map_of_the_issue_repository(db_session, tmp_path: Path) -> None:
    files = {
        **REEXPORT_REPO,
        "app/about/page.tsx": "export default function About() {\n  return <p>About</p>;\n}\n",
        "app/edit/page.tsx": (
            "export default function Edit({ url }: { url: string }) {\n"
            '  fetch("/api/items", { method: "POST" });\n  fetch(url);\n'
            '  fetch("/api/gone");\n  return null;\n}\n'
        ),
        "app/layout.tsx": (
            "export default function Layout({ children }) {\n"
            '  fetch("/api/a");\n  return <html lang="en"><body>{children}</body></html>;\n}\n'
        ),
    }
    write_backend(tmp_path, ["GET /api/items", "POST /api/items", "GET /api/a", "GET /api/b"])
    report = scan(db_session, write_frontend(tmp_path, files))
    page_map = build_page_route_map(report)

    assert routes_by_page(page_map) == {
        "/about": [],
        "/alias": ["GET /api/items"],
        "/direct": ["GET /api/items"],
        "/edit": ["POST /api/items"],
        "/items": ["GET /api/items"],
        "/one": ["GET /api/a"],
    }
    assert page_map.attribution == "symbol"
    pages = {p.route_path: p for p in page_map.pages}
    assert pages["/alias"].source_file == "frontend/src/app/alias/page.tsx"
    node_ids = {n.id for n in report.nodes}
    assert pages["/alias"].routes[0].route_node_id in node_ids
    assert pages["/alias"].routes[0].operation == "read"
    assert pages["/edit"].routes[0].operation == "write"
    assert [(c.path_expression, c.reason) for c in pages["/edit"].unresolved_calls] == [
        ("url", "unreadable_path"),
        ("/api/gone", "no_matching_route"),
    ]
    assert [e.source_file for e in page_map.other_entries] == ["frontend/src/app/layout.tsx"]
    totals = page_map.totals
    assert (totals.pages, totals.pages_with_routes, totals.pages_without_calls) == (6, 5, 1)
    assert (totals.routes_reached, totals.unresolved_calls) == (3, 2)

    only = build_page_route_map(report, page="/one")
    assert [p.route_path for p in only.pages] == ["/one"] and only.totals == totals
    with pytest.raises(PageNotFoundError):
        build_page_route_map(report, page="/nowhere")


@needs_treesitter
def test_unreadable_paths_never_fail_the_strict_gate(db_session, tmp_path: Path) -> None:
    write_backend(tmp_path, ["GET /api/ok"])
    files = call_page("  let u = '/api/items/';\n  u += id;\n  get('/api/ok');\n  get(u);")
    report = scan(db_session, write_frontend(tmp_path, files))
    assert not [f for f in report.findings if f.rule_code in ("DISP-004", "DISP-006", "DISP-007")]
    assert any("1 frontend HTTP call(s)" in n and "wythe pages" in n for n in report.scan_notes)


def test_map_lists_every_page_past_the_chain_cap(db_session, tmp_path: Path) -> None:
    routes = [f"GET /api/items/r{i}" for i in range(20)]
    calls = "\n".join(f'  fetch("/api/items/r{i}");' for i in range(20))
    files = {
        "lib/load.ts": f"export function loadAll() {{\n{calls}\n}}\n",
        **{
            f"app/p{i:02}/page.tsx": (
                'import { loadAll } from "@/lib/load";\n'
                "export default function Page() {\n  loadAll();\n  return null;\n}\n"
            )
            for i in range(20)
        },
        "app/zz/page.tsx": 'export { default } from "@/app/p00/page";\n',
    }
    report = scan(db_session, write_frontend(write_backend(tmp_path, routes), files))
    assert len(report.chains) == 300

    page_map = build_page_route_map(report)
    assert len(page_map.pages) == 21
    assert all(len(p.routes) == 20 for p in page_map.pages)


@needs_treesitter
def test_redirect_only_pages_name_their_target(tmp_path: Path) -> None:
    redirect = 'import { redirect } from "next/navigation";\n'
    router = 'import { useEffect } from "react";\nimport { useRouter } from "next/navigation";\n'
    result = extract(
        tmp_path,
        {
            "app/old/page.tsx": f'{redirect}export default function Old() {{\n  redirect("/items");\n}}\n',
            "app/older/page.tsx": 'export { default } from "../old/page";\n',
            "app/moved/page.tsx": (
                f"{router}export default function Moved() {{\n  const router = useRouter();\n"
                '  useEffect(() => { router.replace("/items?tab=1"); }, [router]);\n  return null;\n}\n'
            ),
            "app/maybe/page.tsx": (
                f"{redirect}export default function Maybe({{ ok }}) {{\n"
                '  if (ok) { redirect("/items"); }\n  return <p>Stay</p>;\n}\n'
            ),
            "app/click/page.tsx": (
                f"{router}export default function Click() {{\n  const router = useRouter();\n"
                '  return <button onClick={() => router.push("/items")}>Go</button>;\n}\n'
            ),
        },
    )
    assert result.page_redirects == {
        "d:page:app.old.page": "/items",
        "d:page:app.older.page": "/items",
        "d:page:app.moved.page": "/items?tab=1",
    }


@needs_treesitter
def test_cli_api_and_mcp_return_the_same_map(
    isolated_db_url: str, db_session, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    root = tmp_path / "parcel-shop"
    files = {
        **REEXPORT_REPO,
        "app/old/page.tsx": (
            'import { redirect } from "next/navigation";\n'
            'export default function Old() {\n  redirect("/items");\n}\n'
        ),
    }
    write_frontend(write_backend(root, ["GET /api/items", "GET /api/a", "GET /api/b"]), files)
    with TestClient(create_app()) as client:
        registered = client.post(
            "/api/v1/targets",
            json={
                "slug": "parcel-shop",
                "name": "Parcel Shop",
                "repo_path": str(root),
                "stack_profile_slug": "fastapi-sqlalchemy-nextjs",
                "backend_subdir": "backend",
                "frontend_subdir": "frontend",
            },
        )
        assert registered.status_code in (200, 201)
        # A stored snapshot has no page map; MCP reuses it and must still answer.
        assert client.post("/api/v1/scans/parcel-shop").status_code == 200
        from_api = client.get("/api/v1/scans/parcel-shop/pages")
        assert from_api.status_code == 200
        assert client.get("/api/v1/scans/parcel-shop/pages?page=/nowhere").status_code == 404
        assert client.get("/api/v1/scans/missing/pages").status_code == 404
        assert "page_routes" not in client.get("/api/v1/scans/parcel-shop").json()

    reply = dispatch_mcp_request(
        db_session,
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {"name": "wythe_pages", "arguments": {"target": "parcel-shop"}},
        },
    )
    assert not reply["result"].get("isError")
    from_mcp = reply["result"]["content"][0]["text"]
    capsys.readouterr()
    assert cli_main(["pages", "parcel-shop", "--json"]) == 0
    from_cli = capsys.readouterr().out

    maps = [
        PageRouteMap.model_validate(payload).model_dump(exclude={"observed_at"})
        for payload in (from_api.json(), json.loads(from_mcp), json.loads(from_cli))
    ]
    assert maps[0] == maps[1] == maps[2]
    assert [p["redirect_target"] for p in maps[0]["pages"] if p["route_path"] == "/old"] == ["/items"]

    assert cli_main(["pages", "parcel-shop"]) == 0
    text = capsys.readouterr().out.splitlines()
    assert text[1] == "  5 page(s): 4 reach a backend route, 1 make no backend call (1 only redirect)"
    assert text[text.index("/one  (frontend/src/app/one/page.tsx)") + 1] == "  GET    /api/a  [read]"
    assert text[text.index("/old  (frontend/src/app/old/page.tsx)") + 1] == "  redirects to /items"
    assert cli_main(["pages", "parcel-shop", "--page", "/nowhere"]) == 1


def test_stored_report_without_a_map_is_an_error_not_an_empty_map(db_session, tmp_path: Path) -> None:
    write_frontend(write_backend(tmp_path, ["GET /api/items"]), REEXPORT_REPO)
    report = scan(db_session, tmp_path)
    stored = TruthAtlasReport.model_validate_json(report.model_dump_json())
    with pytest.raises(ValueError, match="new scan"):
        build_page_route_map(stored)
    assert "/one" in render_page_route_map(build_page_route_map(report))
