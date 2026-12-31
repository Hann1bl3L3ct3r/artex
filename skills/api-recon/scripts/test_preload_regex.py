"""Offline regression for the preload.js API-URL extraction regex.

Run with the other api-recon script tests:
    python3 -m unittest discover -s skills/api-recon/scripts -p 'test_*.py'

Guards against a reintroduced `[^"'`\\s]` character class, where `\\s` is a
literal backslash and the letter 's' rather than whitespace. That truncates any
API path containing an 's' (users, assets, services, ...) before its closing
quote, so the whole match fails and the path is silently dropped.
"""
import json
import shutil
import subprocess
import tempfile
import unittest
from pathlib import Path


PRELOAD = Path(__file__).resolve().parent / "preload.js"

# Node evaluates the regex exactly as the browser would. It lifts the literal
# straight out of preload.js (handling escaped slashes), runs it over a fixture
# of quoted 's'-bearing paths and a query string, and prints the extracted paths
# as JSON.
NODE_DRIVER = r"""
const fs = require('fs');
const src = fs.readFileSync(process.argv[2], 'utf8');
const m = src.match(/const re = (\/(?:\\.|[^\/\\])*\/[a-z]*);/);
if (!m) { console.error('extraction regex not found in preload.js'); process.exit(2); }
const re = eval(m[1]);
const text = 'a="/api/users/list"; b="/api/assets?id=1"; c="/api/config"';
const out = [];
let mm;
while ((mm = re.exec(text))) out.push(mm[1].split('?')[0]);
process.stdout.write(JSON.stringify(out));
"""


class PreloadRegexTests(unittest.TestCase):
    def test_extracts_paths_containing_s_and_stops_at_whitespace(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("node not available")
        with tempfile.NamedTemporaryFile("w", suffix=".js", delete=False) as fh:
            fh.write(NODE_DRIVER)
            driver = fh.name
        try:
            result = subprocess.run(
                [node, driver, str(PRELOAD)],
                capture_output=True, text=True, timeout=15,
            )
        finally:
            Path(driver).unlink(missing_ok=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        got = json.loads(result.stdout)
        # 's'-bearing paths survive intact and the query string is stripped. With
        # the buggy `\\s` class this collapses to just ["/api/config"].
        self.assertEqual(
            got,
            ["/api/users/list", "/api/assets", "/api/config"],
        )


if __name__ == "__main__":
    unittest.main()
