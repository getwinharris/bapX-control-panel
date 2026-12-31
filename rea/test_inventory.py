"""Regression tests for the offline inventory's tracked-file boundary."""
from pathlib import Path
import shutil
import os
import subprocess
import sys
import tempfile
import unittest

GENERATOR = Path(__file__).with_name("inventory.py")


class InventoryBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "repo"
        self.root.mkdir()
        subprocess.run(["git", "init", "-q", self.root], check=True)
        files = {
            "rea/inventory.py": GENERATOR.read_text(),
            "bin/v-fixture": "# options: USER DOMAIN\n",
            "func/helper.sh": "# synthetic helper\n",
            "docs/docs/reference/cli.md": "## v-fixture\n",
            "web/api/index.php": "<?php // fixture\n",
        }
        for name, contents in files.items():
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(contents)
        subprocess.run(["git", "-C", self.root, "add", "."], check=True)

    def run_inventory(self, action):
        return subprocess.run(
            [sys.executable, "-B", self.root / "rea/inventory.py", action],
            cwd=self.root, capture_output=True, text=True,
        )

    def test_regular_tracked_sources_generate_and_check(self):
        result = self.run_inventory("generate")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.run_inventory("check").returncode, 0)

    def test_rejects_tracked_source_symlink(self):
        outside = self.base / "outside.txt"
        outside.write_text("# options: EXTERNAL_MARKER\n")
        path = self.root / "bin/v-fixture"
        path.unlink()
        path.symlink_to(outside)
        subprocess.run(["git", "-C", self.root, "add", "bin/v-fixture"], check=True)
        result = self.run_inventory("index")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("EXTERNAL_MARKER", result.stdout)

    def test_rejects_index_symlink_even_if_worktree_contains_regular_file(self):
        path = self.root / "bin/v-fixture"
        path.unlink()
        path.symlink_to(self.base / "missing-target")
        subprocess.run(["git", "-C", self.root, "add", "bin/v-fixture"], check=True)
        path.unlink()
        path.write_text("# options: USER DOMAIN\n")
        self.assertNotEqual(self.run_inventory("index").returncode, 0)

    def test_rejects_hardlinked_tracked_source(self):
        outside = self.base / "outside-source"
        outside.write_text("# options: EXTERNAL_MARKER\n")
        path = self.root / "bin/v-fixture"
        path.unlink()
        os.link(outside, path)
        result = self.run_inventory("index")
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("EXTERNAL_MARKER", result.stdout)

    def test_generate_does_not_overwrite_hardlinked_output(self):
        outside = self.base / "outside-output"
        outside.write_text("DO NOT OVERWRITE")
        os.link(outside, self.root / "map.mmd")
        result = self.run_inventory("generate")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(outside.read_text(), "DO NOT OVERWRITE")

    def test_rejects_symlinked_source_parent(self):
        outside = self.base / "outside-dir"
        shutil.move(self.root / "func", outside)
        (self.root / "func").symlink_to(outside, target_is_directory=True)
        result = self.run_inventory("index")
        self.assertNotEqual(result.returncode, 0)

    def test_generate_validates_both_outputs_before_writing(self):
        first = self.root / "map.mmd"
        first.write_text("UNCHANGED")
        outside = self.base / "outside-index"
        outside.write_text("DO NOT OVERWRITE")
        (self.root / "docs/project-index.json").symlink_to(outside)
        self.assertNotEqual(self.run_inventory("generate").returncode, 0)
        self.assertEqual(first.read_text(), "UNCHANGED")
        self.assertEqual(outside.read_text(), "DO NOT OVERWRITE")

    def test_generate_does_not_follow_output_symlink(self):
        outside = self.base / "outside-output"
        outside.write_text("DO NOT OVERWRITE")
        (self.root / "map.mmd").symlink_to(outside)
        result = self.run_inventory("generate")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(outside.read_text(), "DO NOT OVERWRITE")


if __name__ == "__main__":
    unittest.main()
