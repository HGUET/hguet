import json
from pathlib import Path
import tempfile
import unittest
from license_notices import generate


class NoticeTests(unittest.TestCase):
    def setup_stage(self, root):
        (root / "sbom").mkdir()
        (root / "third-party" / "lib-1.0.0").mkdir(parents=True)
        (root / "third-party" / "lib-1.0.0" / "LICENSE").write_text("test text")
        (root / "sbom" / "hguet.cdx.json").write_text(json.dumps({"components": [
            {"name": "lib", "version": "1.0.0", "scope": "required"},
            {"name": "build", "version": "1.0.0", "scope": "excluded"}]}))
        return [{"name": "lib", "version": "1.0.0", "license": "MIT", "copied_files": ["LICENSE"]},
                {"name": "build", "version": "1.0.0", "license": "MIT", "copied_files": []}]

    def test_inventory(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            generate(root, self.setup_stage(root))
            result = json.loads((root / "third-party/notice-review.json").read_text())
            self.assertEqual(result["status"], "REVIEW_REQUIRED")
            self.assertEqual(len(result["unresolved"]), 1)
            self.assertTrue((root / "THIRD-PARTY-NOTICES.md").is_file())

    def test_missing_required_notice_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inventory = self.setup_stage(root)
            inventory[0]["copied_files"] = []
            with self.assertRaises(ValueError):
                generate(root, inventory)

    def test_missing_required_component_fails(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            inventory = self.setup_stage(root)
            with self.assertRaises(ValueError):
                generate(root, inventory[1:])


if __name__ == "__main__":
    unittest.main()
