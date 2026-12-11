"""Dependency-free static checks for the HELIX V11/V10 legacy sources.

These tests do not import the application (which would require a camera,
MediaPipe, OpenCV, and the rest of the runtime stack). They parse the source
with ``ast`` and compile it, so they can run in CI on a bare Python image.
"""

from __future__ import annotations

import ast
import py_compile
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
APPS = {
    "V11.12": ROOT / "HELIX_V11.12.py",
    "V10.6": ROOT / "HELIX_V10.6.py",
}
ENGINES = {
    "V5.2": ROOT / "engines" / "HELIX_Detection_Engine_V5_2.py",
    "V4": ROOT / "engines" / "HELIX_Detection_Engine_V4.py",
}
ALL_SOURCES = {**APPS, **ENGINES}

# A Telegram bot token looks like "<digits>:<long secret>". We only match the
# shape, never a real credential, so this test file stays clean too.
BOT_TOKEN_RE = re.compile(r"\b\d{8,10}:[A-Za-z0-9_-]{30,}\b")


def parse_app(path: Path) -> ast.Module:
    return ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


def classes(tree: ast.Module) -> dict[str, ast.ClassDef]:
    return {
        node.name: node
        for node in tree.body
        if isinstance(node, ast.ClassDef)
    }


def methods(cls: ast.ClassDef) -> list[str]:
    return [
        node.name
        for node in cls.body
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
    ]


class TestHelixSources(unittest.TestCase):
    def test_sources_exist(self) -> None:
        for version, path in ALL_SOURCES.items():
            with self.subTest(version=version):
                self.assertTrue(path.is_file(), f"missing {path}")

    def test_v12_files_are_not_in_release(self) -> None:
        for legacy in ("HELIX_V12.py", "HELIX_V12_1.py"):
            with self.subTest(file=legacy):
                self.assertFalse((ROOT / legacy).exists(), f"{legacy} must not be in this release")

    def test_sources_compile(self) -> None:
        for version, path in ALL_SOURCES.items():
            with self.subTest(version=version):
                py_compile.compile(str(path), doraise=True)

    def test_output_process_is_restored(self) -> None:
        """Regression test for the missing class header in the original files."""
        for version, path in APPS.items():
            with self.subTest(version=version):
                tree = parse_app(path)
                top = classes(tree)
                self.assertIn("OutputProcess", top)
                output = top["OutputProcess"]
                output_methods = methods(output)
                self.assertIn("__init__", output_methods)
                self.assertIn("run", output_methods)

    def test_control_process_keeps_its_runtime(self) -> None:
        for version, path in APPS.items():
            with self.subTest(version=version):
                tree = parse_app(path)
                control = classes(tree)["ControlProcess"]
                control_methods = methods(control)
                for required in (
                    "__init__",
                    "run",
                    "_init_state",
                    "_build_score_filter",
                    "_kalman_dt",
                    "_smooth_drowsiness_score",
                    "_risk_level_with_hysteresis",
                    "_emit_control_packet",
                ):
                    self.assertIn(required, control_methods)

    def test_no_duplicate_methods_in_any_class(self) -> None:
        for version, path in ALL_SOURCES.items():
            with self.subTest(version=version):
                tree = parse_app(path)
                for name, cls in classes(tree).items():
                    names = methods(cls)
                    duplicates = {item for item in names if names.count(item) > 1}
                    self.assertFalse(
                        duplicates,
                        f"{path.name}:{name} defines duplicate methods: {duplicates}",
                    )

    def test_no_embedded_telegram_bot_tokens(self) -> None:
        for version, path in ALL_SOURCES.items():
            with self.subTest(version=version):
                source = path.read_text(encoding="utf-8")
                matches = BOT_TOKEN_RE.findall(source)
                self.assertEqual(
                    matches,
                    [],
                    f"{path.name} contains an embedded bot token",
                )

    def test_telegram_is_environment_only(self) -> None:
        for version, path in APPS.items():
            with self.subTest(version=version):
                source = path.read_text(encoding="utf-8")
                self.assertIn("TELEGRAM_BOT_TOKEN", source)
                self.assertIn("TELEGRAM_CHAT_ID", source)
                self.assertNotIn("using fallback Telegram token", source)

    def test_model_directory_is_searched(self) -> None:
        for version, path in APPS.items():
            with self.subTest(version=version):
                source = path.read_text(encoding="utf-8")
                self.assertIn("face_landmarker.task", source)
                self.assertIn('"models"', source)

    def test_engines_define_detection_engine(self) -> None:
        for version, path in ENGINES.items():
            with self.subTest(version=version):
                tree = parse_app(path)
                self.assertIn("DetectionEngine", classes(tree))

    def test_version_metadata(self) -> None:
        expected = {
            "V11.12": '"V11.12"',
            "V10.6": '"V10.6"',
        }
        for version, path in APPS.items():
            with self.subTest(version=version):
                source = path.read_text(encoding="utf-8")
                self.assertIn(
                    f"PROJECT_VERSION = {expected[version]}",
                    source,
                )


if __name__ == "__main__":
    unittest.main()
