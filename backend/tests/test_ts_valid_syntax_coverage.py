"""Valid TypeScript that tree-sitter-typescript 0.23.2 rejects must not mark display coverage incomplete (#136).

TypeScript 5.9 reports no syntactic diagnostics for `VALID` and at least one for each `BROKEN` source.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from app.adapters import frontend_common, treesitter_engine
from app.adapters.ts_workspace import MAX_FRONTEND_FILE_BYTES
from app.adapters.typescript_nextjs import TypeScriptNextJsAdapter, _check_ts_syntax_complete
from app.adapters.typescript_react import TypeScriptReactSpaAdapter

PANEL = """\
import { track } from './track';
export type * from './parcel-types';
type Filter = Parcel & Route & { note: import('./notes').Note[] };
const later = () => import('./lazy').then((m) => m.default);
export function Panel(p: Filter & { flags: number }) {
  const masked = p.flags & 0xff;
  let bits = 1;
  bits &= 3;
  const label = `/label/${p.flags & 2}?a=1&b=2`; // pick & pack
  fetch("/api/items?type=a&view=b", { method: 'POST' });
  return (
    <section title="bikes & vans">
      <h4>Browse & Filter</h4>
      {masked && bits & 1 ? <a href="/items?type=a&view=b&c=d">Go & see</a> : null}
      <p>
        Pick, pack
        & ship {p.flags & 4} & done &amp; &frac12; &#128230;
      </p>
    </section>
  );
}
"""

VALID = {
    "jsx-text": (".tsx", "const A = () => <h4>Browse & Filter</h4>;"),
    "jsx-text-between-expressions": (".tsx", "const A = () => <p>{x} & {y}&{z & 1}& <b>&</b></p>;"),
    "jsx-entity-outside-grammar": (".tsx", "const A = () => <p>&frac12; &#128230; R&D; ok</p>;"),
    "jsx-attribute": (".tsx", 'const A = () => <a href="/items?type=a&view=b" title=\'x&y\'>go</a>;'),
    "jsx-attribute-ending-in-amp": (
        ".tsx",
        "const n = x &'3';\nconst A = () => <J separator=\"&\" className=\"row\">x</J>;",
    ),
    "jsx-attribute-ending-in-amp-far-from-the-error": (
        ".tsx",
        'const A = () => <select>\n<option value="&">and</option>\n<option value="or" className="q">or</option>\n</select>;',
    ),
    "jsx-beside-operators": (
        ".tsx",
        "const A = (p: P & Q) => <p title={a & b}>R & D {f<A & B>(a & b)}</p>; type T = A & B;",
    ),
    "export-type-star": (".ts", "export type * from './types';\nexport * from './hooks';"),
    "export-type-star-as": (".ts", "export type * as ns from './types';"),
    "export-type-star-wrapped": (".ts", "export type *\n  from './a';\nexport type* from './b';"),
    "import-type-array": (".ts", "interface S { id: string; messages: import('./chat').Message[]; n: number }"),
    "import-type-index": (".ts", "type T = import('./gen').components['schemas']['X'];"),
    "import-type-generic": (
        ".ts",
        "let x: Map<string, import(\n  './a'\n).Box<number>>;\nlet f: (v: unknown) => v is import('./b').B[];",
    ),
    "all-in-one-module": (".tsx", PANEL),
}

BROKEN = {
    "mismatched-tag": (".tsx", "const A = () => <h4>Browse & Filter</h3>;"),
    "unclosed-function": (".tsx", "const A = () => <h4>Browse & Filter</h4>; function f( {"),
    "unterminated-attribute": (".tsx", 'const A = () => <a href="/items?a=1&b=2>x</a>;'),
    "unterminated-attribute-ending-in-amp": (".tsx", 'const A = () => <J separator="& className="row">x</J>;'),
    "mismatched-tag-after-attribute-ending-in-amp": (".tsx", 'const A = () => <J separator="&" className="row">x</K>;'),
    "brace-in-text": (".tsx", "const A = () => <p>a & b } c</p>;"),
    "dangling-operator": (".ts", "const a = 1 & ;"),
    "dangling-operator-beside-jsx": (".tsx", "const A = () => <p>R & D</p>; const a = 1 & ;"),
    "control-byte": (".tsx", "const A = () => <p>R & D</p>; const a = b \x01 c;"),
    "export-type-star-no-source": (".ts", "export type * from ;"),
    "import-call-as-type": (".ts", "const x = import('./a').B[];"),
    "import-type-unclosed": (".ts", "interface S { m: import('./a').B[ }"),
}


@pytest.mark.parametrize("name", VALID)
def test_valid_typescript_is_not_reported_as_unparseable(name: str) -> None:
    suffix, source = VALID[name]
    assert _check_ts_syntax_complete(source, suffix) is True


@pytest.mark.parametrize("name", BROKEN)
def test_broken_typescript_is_still_reported(name: str) -> None:
    suffix, source = BROKEN[name]
    assert _check_ts_syntax_complete(source, suffix) is False


def test_repaired_tree_keeps_original_text_offsets_and_type_only_exports() -> None:
    raw = PANEL.encode("utf-8")
    root = treesitter_engine.parse_ts_source(treesitter_engine._get_parser("tsx"), raw).root_node
    assert (root.has_error, root.end_byte, root.end_point[0]) == (False, len(raw), PANEL.count("\n"))
    operators = 0
    stack = [root]
    while stack:
        node = stack.pop()
        operators += node.type == "&"
        if node.type == "string":
            assert raw[node.start_byte : node.start_byte + 1] in (b"'", b'"')
        stack.extend(node.children)
    # Three intersections, `flags & 0xff`, `flags & 2`, `bits & 1`, and `flags & 4` stay operators.
    assert operators == 7

    line = PANEL[: PANEL.index("fetch(")].count("\n") + 1
    assert treesitter_engine.extract_ts_http_calls_cst(PANEL) == [("POST", "/api/items?type=a&view=b", line)]
    assert treesitter_engine.extract_ts_imports_cst(PANEL, is_tsx=True) == (
        ["./track"],
        ["./track", "./parcel-types"],
    )


@pytest.mark.parametrize("source", ["{a & b", "<a>&", "& ", "x: import('./a').B[; ", "<p>R & D</q>;\n"])
def test_hostile_source_gets_a_fixed_number_of_parses(source: str) -> None:
    class CountingParser:
        calls = 0

        def parse(self, raw: bytes) -> Any:
            self.calls += 1
            return treesitter_engine._get_parser("tsx").parse(raw)

    parser = CountingParser()
    assert treesitter_engine.parse_ts_source(parser, source.encode() * 400).root_node.has_error
    assert parser.calls <= 1 + treesitter_engine._MAX_TS_REPAIR_PARSES


def _w(root: Path, rel: str, content: str) -> None:
    path = root / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content, encoding="utf-8")


@pytest.mark.parametrize(
    ("adapter", "dependency", "entry"),
    [
        (TypeScriptNextJsAdapter, "next", "frontend/src/app/page.tsx"),
        (TypeScriptReactSpaAdapter, "react", "frontend/src/App.tsx"),
    ],
)
def test_display_adapters_keep_coverage_complete_for_valid_syntax(
    tmp_path: Path, adapter: Any, dependency: str, entry: str
) -> None:
    _w(tmp_path, "frontend/package.json", f'{{"dependencies":{{"{dependency}":"1.0.0"}}}}')
    _w(tmp_path, "frontend/src/components/index.ts", "export type * from './parcel-types';\nexport { Panel } from './Panel';\n")
    _w(tmp_path, "frontend/src/components/Panel.tsx", PANEL)
    _w(
        tmp_path,
        entry,
        "import { Panel } from '../components';\nexport default function Page() { return <Panel />; }\n",
    )
    result = adapter().extract(tmp_path, "frontend")
    assert [n for n in result.notes if "parse error" in n] == []
    assert result.coverage_complete is True
    assert ("POST", "/api/items?type=a&view=b") in {(c.http_method, c.raw_path) for c in result.http_calls}

    _w(tmp_path, "frontend/src/components/Panel.tsx", PANEL.replace("</h4>", "</h3>"))
    broken = adapter().extract(tmp_path, "frontend")
    assert broken.coverage_complete is False
    assert sum("parse error in `components/Panel.tsx`" in n for n in broken.notes) == 1


@pytest.mark.parametrize("access", ["", "[]", "['id']"])
@pytest.mark.parametrize(
    ("adapter", "dependency", "entry"),
    [
        (TypeScriptNextJsAdapter, "next", "frontend/src/app/page.tsx"),
        (TypeScriptReactSpaAdapter, "react", "frontend/src/App.tsx"),
    ],
)
def test_import_type_keeps_its_link_with_array_or_index_access(
    tmp_path: Path, adapter: Any, dependency: str, entry: str, access: str
) -> None:
    _w(tmp_path, "frontend/package.json", f'{{"dependencies":{{"{dependency}":"1.0.0"}}}}')
    _w(tmp_path, "frontend/src/components/parcel-types.ts", "export interface Parcel { id: string }\n")
    spec = "../components/parcel-types" if dependency == "next" else "./components/parcel-types"
    _w(
        tmp_path,
        entry,
        f"interface Props {{ item: import('{spec}').Parcel{access} }}\n"
        "export default function Page(props: Props) { return <p />; }\n",
    )
    result = adapter().extract(tmp_path, "frontend")
    assert result.coverage_complete is True
    assert [e.target_id for e in result.edges] == ["d:component:components.parcel-types"]


@pytest.mark.parametrize(
    "reexport", ["*", "* as ns", "type *", "type * as ns", "{ Parcel }", "type { Parcel }"]
)
def test_every_reexport_form_links_through_an_index_file(tmp_path: Path, reexport: str) -> None:
    name = "ns" if " as " in reexport else "Parcel"
    _w(tmp_path, "frontend/package.json", '{"dependencies":{"react":"1.0.0"}}')
    _w(tmp_path, "frontend/src/components/index.ts", f"export {reexport} from './parcel-types';\n")
    _w(tmp_path, "frontend/src/components/parcel-types.ts", "export interface Parcel { id: string }\n")
    _w(
        tmp_path,
        "frontend/src/App.tsx",
        f"import type {{ {name} }} from './components';\nexport default function App() {{ return <p />; }}\n",
    )
    result = TypeScriptReactSpaAdapter().extract(tmp_path, "frontend")
    assert result.coverage_complete is True
    assert [e.target_id for e in result.edges] == ["d:component:components.parcel-types"]


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('/** Don\'t `export const A = "/a"`. */\nexport interface paths { "/export": { export?: \'it"s\' } }\n', True),
        ("export type A = string; // export const B = '/b'\nexport declare interface C {}\n", True),
        ("import type { A } from './a';\nexport type { A };\nexport type * from './b';\n", True),
        ("export type A = string;\n/* note */ export const B = '/b';\n", False),
        ("type A = string; const B = '/b'; export { B };\n", False),
        ("export type A = string;\nexport * from './b';\n", False),
        ("export type A = string;\nexport default '/b';\n", False),
        ("export enum A { B = '/b' }\n", False),
        ("type A = string; module.exports = { B: '/b' };\n", False),
        ("type A = `${string}`; export const B = '/b';\n", False),
        ("const r = /'/; export const B = '/b'; const s = /'/;\n", False),
        ("/* never closed export const B = '/b';\n", False),
    ],
)
def test_only_a_module_without_value_exports_counts_as_type_only(tmp_path: Path, source: str, expected: bool) -> None:
    _w(tmp_path, "contract.ts", source)
    assert frontend_common._exports_only_types(tmp_path / "contract.ts", tmp_path) is expected


def test_oversized_type_contract_does_not_hide_a_url_constant(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A generated contract over the read cap is complete only while it has no constant to give."""
    entry = '  /** Bulk export & import. */\n  "/api/parcels/{id}/export": { get: { export?: boolean } };\n'
    contract = "export interface paths {\n" + entry * (MAX_FRONTEND_FILE_BYTES // len(entry) + 1) + "}\n"
    assert len(contract) > MAX_FRONTEND_FILE_BYTES
    _w(tmp_path, "frontend/package.json", '{"dependencies":{"next":"1.0.0"}}')
    _w(tmp_path, "frontend/src/types/api-generated.ts", contract)
    _w(
        tmp_path,
        "frontend/src/app/page.tsx",
        "import { paths } from '../types/api-generated';\n"
        "export default function Page() { fetch('/api/parcels'); return <main />; }\n",
    )
    result = TypeScriptNextJsAdapter().extract(tmp_path, "frontend")
    assert [n for n in result.notes if "Unreadable" in n] == []
    assert result.coverage_complete is True
    assert [c.raw_path for c in result.http_calls] == ["/api/parcels"]

    with monkeypatch.context() as patch:
        patch.setattr(frontend_common, "_MAX_TYPE_CONTRACT_BYTES", len(contract) - 1)
        assert TypeScriptNextJsAdapter().extract(tmp_path, "frontend").coverage_complete is False

    _w(tmp_path, "frontend/src/types/api-generated.ts", contract + "export const PARCELS_URL = '/api/parcels';\n")
    hidden = TypeScriptNextJsAdapter().extract(tmp_path, "frontend")
    assert hidden.coverage_complete is False
    assert any("Unreadable frontend constant source" in n for n in hidden.notes)
