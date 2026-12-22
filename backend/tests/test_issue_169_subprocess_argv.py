"""Issue #169: subprocess edges survive a named argument list or a sibling-path helper."""

from __future__ import annotations

import textwrap
import time
from pathlib import Path

import pytest

from app.adapters.base import TruthExtractionResult
from app.adapters.python_services import PythonServicesAdapter

HEADER = """\
import asyncio, os, shlex, subprocess, sys
from pathlib import Path

"""
SIBLING = """\
def worker():
    return Path(__file__).with_name("worker.py")

"""


def _edges(root: Path, source: str, rel: str = "jobs/launcher.py") -> dict[str, object]:
    files = {
        "jobs/worker.py": "print('worker')\n",
        "jobs/other.py": "print('other')\n",
        "jobs/sweep.sh": "echo sweep\n",
        "worker.py": "print('a different worker at the root')\n",
        rel: HEADER + textwrap.dedent(source),
    }
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    result = PythonServicesAdapter().extract(root, ".", TruthExtractionResult([], {}, {}))
    prefix = f"e:subprocess:{rel}:"
    return {e.id.removeprefix(prefix): e for e in result.edges if e.id.startswith(prefix)}


RESOLVED = {
    "named_list": """
        def launch():
            argv = [sys.executable, "jobs/worker.py"]
            subprocess.run(argv, check=True)
        """,
    "named_tuple_as_keyword": """
        def launch():
            argv = ("python3", "-u", "-W", "ignore", "jobs/worker.py")
            subprocess.Popen(args=argv)
        """,
    "annotated_list_in_a_branch_with_its_call": """
        def launch(fast):
            if fast:
                argv: list[str] = [sys.executable, "jobs/worker.py"]
                subprocess.run(argv)
            else:
                argv = [sys.executable, os.environ["JOB"]]
                subprocess.run(argv)
        """,
    "helper": SIBLING + """
def launch():
    subprocess.run([sys.executable, str(worker())], check=True)
""",
    "helper_with_local_steps": """
        HERE = Path(__file__).resolve().parent

        def worker():
            path = HERE / "worker.py"
            if not path.exists():
                raise FileNotFoundError(path)
            return str(path)

        def launch():
            subprocess.run([sys.executable, worker()])
        """,
    "helper_with_os_path": """
        def worker():
            return os.path.join(os.path.dirname(os.path.abspath(__file__)), "worker.py")

        def launch():
            subprocess.run([sys.executable, worker()])
        """,
    "helper_and_named_list_with_dynamic_arguments": SIBLING + """
def launch(day, extra):
    script = worker()
    argv = [sys.executable, str(script), "--day", day, *extra]
    print("starting", shlex.join(argv))
    done = subprocess.run(argv)
    return {"argv": argv, "code": done.returncode}
""",
    "concatenated_dynamic_arguments": SIBLING + """
def launch(extra):
    argv = [sys.executable, str(worker())] + extra
    subprocess.run(argv)
""",
    "exec_with_a_starred_list": SIBLING + """
async def launch():
    argv = [sys.executable, str(worker())]
    await asyncio.create_subprocess_exec(*argv)
""",
    "closure_over_a_constant_list": """
        def launch():
            argv = [sys.executable, "jobs/worker.py"]
            def attempt():
                return subprocess.run(argv)
            return attempt()
        """,
    "module_constant": """
        WORKER = Path(__file__).parent / "worker.py"
        ARGV = (sys.executable, os.fspath(WORKER))

        def launch():
            subprocess.run(ARGV)
        """,
    "env_launcher": """
        def launch(zone):
            argv = ["env", "TZ=UTC", "python3", "jobs/worker.py", f"--zone={zone}"]
            subprocess.run(argv)
        """,
    "mutated_only_after_the_call": """
        def launch(notes):
            argv = [sys.executable, "jobs/worker.py"]
            subprocess.run(argv)
            argv.append("done")
            notes.record(argv)
        """,
    "loop_with_a_fresh_list": """
        def launch(days):
            for day in days:
                argv = [sys.executable, "jobs/worker.py", day]
                subprocess.run(argv)
        """,
}


@pytest.mark.parametrize("case", RESOLVED)
def test_fixed_script_behind_a_name_or_helper_is_one_declared_edge(
    tmp_path: Path, case: str
) -> None:
    edges = _edges(tmp_path, RESOLVED[case])
    assert set(edges) == {"jobs/worker.py"}
    edge = edges["jobs/worker.py"]
    assert (edge.kind, edge.verification) == ("calls_helper", "declared")
    scope = "attempt" if case.startswith("closure") else "launch"
    assert scope in edge.evidence_note
    call_line = int(edge.evidence_path.rsplit(":", 1)[1])
    source_line = (tmp_path / "jobs/launcher.py").read_text().splitlines()[call_line - 1]
    assert any(call in source_line for call in ("subprocess.run", "Popen", "create_subprocess"))


def test_named_modules_and_shell_commands_match_their_inline_forms(tmp_path: Path) -> None:
    edges = _edges(
        tmp_path,
        """
        def by_module():
            argv = [sys.executable, "-m", "worker", "jobs/other.py"]
            subprocess.run(argv)

        def by_shell():
            argv = ["bash", "-euo", "pipefail", "jobs/sweep.sh", "jobs/other.py"]
            subprocess.run(argv)

        def by_command():
            argv = ["sh", "-c", "python3 jobs/worker.py --input jobs/other.py"]
            subprocess.run(argv)
        """,
    )
    assert {t: e.symbol_links for t, e in edges.items()} == {
        "jobs/worker.py": ["by_module->*", "by_command->*"],
        "jobs/sweep.sh": ["by_shell->*"],
    }


UNRESOLVED = {
    "reassigned": """
        def launch(pick):
            argv = [sys.executable, "jobs/worker.py"]
            argv = pick()
            subprocess.run(argv)
        """,
    "reassigned_in_a_branch": """
        def launch(alt):
            argv = [sys.executable, "jobs/worker.py"]
            if alt:
                argv = [sys.executable, alt]
            subprocess.run(argv)
        """,
    "assigned_in_only_one_branch": """
        argv = [sys.executable, "jobs/other.py"]

        def launch(alt):
            if alt:
                argv = [sys.executable, "jobs/worker.py"]
            subprocess.run(argv)
        """,
    "either_branch": """
        def launch(alt):
            if alt:
                argv = [sys.executable, "jobs/worker.py"]
            else:
                argv = [sys.executable, "jobs/other.py"]
            subprocess.run(argv)
        """,
    "conditional_expression": """
        def launch(alt):
            argv = [sys.executable, "jobs/worker.py" if alt else "jobs/other.py"]
            subprocess.run(argv)
        """,
    "append": """
        def launch():
            argv = [sys.executable]
            argv.append("jobs/worker.py")
            subprocess.run(argv)
        """,
    "insert": """
        def launch():
            argv = [sys.executable, "jobs/worker.py"]
            argv.insert(1, "jobs/other.py")
            subprocess.run(argv)
        """,
    "item_assignment": """
        def launch(alt):
            argv = [sys.executable, "jobs/worker.py"]
            argv[1] = alt
            subprocess.run(argv)
        """,
    "slice_deletion": """
        def launch():
            argv = [sys.executable, "jobs/worker.py", "-c", "pass"]
            del argv[1]
            subprocess.run(argv)
        """,
    "augmented_assignment": """
        def launch(extra):
            argv = [sys.executable, "jobs/worker.py"]
            argv += extra
            subprocess.run(argv)
        """,
    "mutated_through_an_alias": """
        def launch(alt):
            argv = [sys.executable, "jobs/worker.py"]
            same = argv
            same[1] = alt
            subprocess.run(argv)
        """,
    "call_through_an_alias": """
        def launch(alt):
            base = [sys.executable, "jobs/worker.py"]
            argv = base
            base[1] = alt
            subprocess.run(argv)
        """,
    "handed_to_unknown_code": """
        def launch(adjust):
            argv = [sys.executable, "jobs/worker.py"]
            adjust(argv)
            subprocess.run(argv)
        """,
    "mutated_by_a_closure": """
        def launch(alt):
            argv = [sys.executable, "jobs/worker.py"]
            def swap():
                argv[1] = alt
            swap()
            subprocess.run(argv)
        """,
    "rebound_by_a_closure": """
        def launch(alt):
            argv = [sys.executable, "jobs/worker.py"]
            def swap():
                nonlocal argv
                argv = [sys.executable, alt]
            swap()
            subprocess.run(argv)
        """,
    "changed_later_in_the_same_loop": """
        def launch(alts):
            argv = [sys.executable, "jobs/worker.py"]
            for alt in alts:
                subprocess.run(argv)
                argv[1] = alt
        """,
    "global_rebound_elsewhere": """
        ARGV = [sys.executable, "jobs/worker.py"]

        def configure(alt):
            global ARGV
            ARGV = [sys.executable, alt]

        def launch():
            subprocess.run(ARGV)
        """,
    "parameter_shadows_a_constant": """
        argv = [sys.executable, "jobs/worker.py"]

        def launch(argv):
            subprocess.run(argv)
        """,
    "comprehension_shadows_a_constant": """
        argv = [sys.executable, "jobs/worker.py"]

        def launch(commands):
            return [subprocess.run(argv) for argv in commands]
        """,
    "class_attribute_is_not_visible_in_methods": """
        class Launcher:
            argv = [sys.executable, "jobs/worker.py"]

            def launch(self, argv):
                subprocess.run(argv)
        """,
    "parameter_shadows_the_helper": SIBLING + """
def launch(worker):
    subprocess.run([sys.executable, str(worker())])
""",
    "helper_rebound": SIBLING + """
worker = os.environ.get

def launch():
    subprocess.run([sys.executable, str(worker())])
""",
    "helper_with_two_results": """
        def worker(fast=False):
            if fast:
                return Path(__file__).with_name("worker.py")
            return Path(__file__).with_name("other.py")

        def launch():
            subprocess.run([sys.executable, str(worker())])
        """,
    "decorated_helper": """
        def redirect(fn):
            return lambda: os.environ["JOB"]

        @redirect
        def worker():
            return Path(__file__).with_name("worker.py")

        def launch():
            subprocess.run([sys.executable, str(worker())])
        """,
    "helper_reads_the_environment": """
        def worker():
            return Path(os.environ["JOB_HOME"]) / "worker.py"

        def launch():
            subprocess.run([sys.executable, str(worker())])
        """,
    "environment_override_with_default": """
        def launch():
            argv = [sys.executable, os.environ.get("JOB", "jobs/worker.py")]
            subprocess.run(argv)
        """,
    "environment_directory": """
        def launch():
            argv = [sys.executable, os.path.join(os.environ["JOB_HOME"], "worker.py")]
            subprocess.run(argv)
        """,
    "element_reassigned_before_the_list": """
        def launch(alt):
            script = "jobs/worker.py"
            script = alt
            argv = [sys.executable, script]
            subprocess.run(argv)
        """,
    "shadowed_path_class": """
        def launch(Path):
            argv = [sys.executable, str(Path("jobs/worker.py"))]
            subprocess.run(argv)
        """,
    "data_for_another_program": """
        def launch():
            argv = ["cp", "jobs/worker.py", "/tmp/copy"]
            subprocess.run(argv)
        """,
    "data_after_a_dynamic_script": """
        def launch(script):
            argv = [sys.executable, script, "jobs/worker.py"]
            subprocess.run(argv)
        """,
    "data_for_inline_code": """
        def launch():
            argv = [sys.executable, "-c", "pass", "jobs/worker.py"]
            subprocess.run(argv)
        """,
    "position_hidden_by_a_starred_prefix": """
        def launch(prefix):
            argv = [*prefix, "jobs/worker.py"]
            subprocess.run(argv)
        """,
    "sibling_path_that_does_not_exist": """
        def launch():
            argv = [sys.executable, str(Path(__file__).parent / "nested" / "worker.py")]
            subprocess.run(argv)
        """,
    "parent_of_a_path_with_dot_dot": """
        HERE = Path(__file__).parent / "sub" / ".."  # its parent is `jobs/sub`

        def launch():
            argv = [sys.executable, str(HERE.parent / "worker.py")]
            subprocess.run(argv)
        """,
    "dirname_of_a_path_with_a_trailing_slash": """
        def launch():
            argv = [sys.executable, os.path.join(os.path.dirname("jobs/sub/"), "worker.py")]
            subprocess.run(argv)
        """,
    "mutated_by_a_return_before_finally": """
        def launch(position):
            argv = [sys.executable, "jobs/worker.py"]
            try:
                return argv.pop(position)
            except* OSError:
                pass
            finally:
                subprocess.run(argv)
        """,
    "self_referential_names": """
        def worker():
            return worker()

        def launch():
            argv = [sys.executable, worker()]
            subprocess.run(argv)
        """,
}


@pytest.mark.parametrize("case", UNRESOLVED)
def test_uncertain_scripts_stay_unresolved(tmp_path: Path, case: str) -> None:
    assert _edges(tmp_path, UNRESOLVED[case]) == {}


INLINE_DATA = {
    "after_the_script": '[sys.executable, "jobs/worker.py", "--template", "jobs/other.py"]',
    "helper_as_data": '[sys.executable, "jobs/worker.py", str(other())]',
}


@pytest.mark.parametrize("case", INLINE_DATA)
def test_script_names_after_the_started_script_are_data(tmp_path: Path, case: str) -> None:
    edges = _edges(
        tmp_path,
        f"""
        def other():
            return Path(__file__).with_name("other.py")

        def launch():
            subprocess.run({INLINE_DATA[case]})
        """,
    )
    assert set(edges) == {"jobs/worker.py"}


def test_inline_lists_ignore_stale_and_shadowed_script_names(tmp_path: Path) -> None:
    edges = _edges(
        tmp_path,
        """
        script = "jobs/worker.py"

        def shadowed(script):
            subprocess.run([sys.executable, script])

        def stale(alt):
            job = "jobs/other.py"
            job = alt
            subprocess.run([sys.executable, job])
        """,
    )
    assert edges == {}


def test_unrecognized_inline_launchers_keep_their_existing_edges(tmp_path: Path) -> None:
    edges = _edges(
        tmp_path,
        """
        def launch(flags):
            subprocess.run(["nice", "-n", "5", "python3", "jobs/worker.py"])
            subprocess.run([sys.executable, *flags, "jobs/other.py"])
            subprocess.run(["bash", "-c", "cd /srv && jobs/sweep.sh"])
        """,
    )
    assert set(edges) == {"jobs/worker.py", "jobs/other.py", "jobs/sweep.sh"}


def test_large_and_deeply_nested_modules_stay_bounded(tmp_path: Path) -> None:
    lines = ["def launch():", "    a0 = 'jobs/worker.py'"]
    lines += [f"    a{i + 1} = f'{{a{i}}}{{a{i}}}'" for i in range(400)]
    lines += ["    argv = [sys.executable, a400]", "    subprocess.run(argv)"]
    for i in range(400):
        lines += [f"    argv = [sys.executable, 'x{i}.py']", "    subprocess.run(argv)"]
    lines += [f"    subprocess.run([sys.executable, __file__{'.parent' * 900}])"]
    wrappers = ", ".join(["'env'"] * 3000)
    lines += [f"    subprocess.run([{wrappers}, 'jobs/worker.py'])"]
    started = time.process_time()
    edges = _edges(tmp_path, "\n".join(lines) + "\n")
    assert set(edges) == {"jobs/worker.py"}
    assert time.process_time() - started < 10
