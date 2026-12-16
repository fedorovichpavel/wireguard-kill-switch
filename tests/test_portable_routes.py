import os
from pathlib import Path
import shlex
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[1]
ROUTE_FIXTURE = """
set -eu
case "$2" in
    get)
        ip=$4
        if [ "$ip" = 203.0.113.1 ] || grep -Fqx "$ip" "$TEST_ROUTES.changed"; then
            printf 'destination: %s\ngateway: 192.0.2.9\ninterface: en0\nflags: <UP,GATEWAY,HOST,STATIC>\n' "$ip"
        elif grep -Fqx "$ip" "$TEST_ROUTES"; then
            printf 'destination: %s\ngateway: 192.0.2.1\ninterface: en0\nflags: <UP,GATEWAY,HOST,STATIC,PROTO2>\n' "$ip"
        else
            printf 'destination: default\ngateway: 192.0.2.1\ninterface: en0\nflags: <UP,GATEWAY,STATIC>\n'
        fi
        ;;
    add)
        [ "$5" = -proto2 ] && [ "$7" = 192.0.2.1 ] && [ "$9" = en0 ] || exit 2
        [ "$6" != 203.0.113.3 ] || exit 1
        printf '%s\n' "$6" >> "$TEST_ROUTES"
        ;;
    delete)
        [ "$6" = 192.0.2.1 ] && [ "$8" = en0 ] || exit 2
        awk -v ip="$5" '$1 != ip' "$TEST_ROUTES" > "$TEST_ROUTES.tmp"
        mv "$TEST_ROUTES.tmp" "$TEST_ROUTES"
        ;;
    *) exit 2 ;;
esac
"""


class PortableRoutesTests(unittest.TestCase):
    def setUp(self):
        fixture = tempfile.TemporaryDirectory()
        self.addCleanup(fixture.cleanup)
        folder = Path(fixture.name)
        self.routes = folder / "table"
        self.routes.touch()
        self.changed = folder / "table.changed"
        self.changed.touch()
        self.state = folder / "state"
        source = (ROOT / "PortableRoutes.swift").read_text(encoding="utf-8")
        script = source.split('routeScript = #"""', 1)[1].split('"""#', 1)[0].strip()

        # Replace privileged or host-specific tools before passing the script to sh.
        tools = {
            "/usr/bin/stat": 'printf "%s\\n" "0 700"',
            "/usr/bin/shlock": '(set -C; printf "%s\\n" "$4" > "$2")',
            "/usr/sbin/sysctl": 'printf "%s\\n" mock-boot',
            "/usr/sbin/netstat": 'printf "%s\\n" "default 192.0.2.1 UGScIg en0"',
            "/sbin/route": ROUTE_FIXTURE,
        }
        for index, (original, body) in enumerate(tools.items()):
            self.assertIn(original, script)
            mock = folder / f"tool-{index}"
            mock.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
            mock.chmod(0o700)
            script = script.replace(original, shlex.quote(str(mock)))
            self.assertNotIn(original, script)
        original_state = "/var/db/local.wireguard-kill-switch"
        self.assertIn(original_state, script)
        self.script = script.replace(original_state, shlex.quote(str(self.state)))
        self.assertNotIn("/var/db/", self.script)
        self.assertNotIn("sudo", self.script)
        self.assertNotIn("osascript", self.script)

    def run_routes(self, *args, succeeds=True):
        result = subprocess.run(
            ["/bin/sh", "-c", self.script, "test-portable-routes", *args],
            env={**os.environ, "TEST_ROUTES": str(self.routes)},
            text=True,
            capture_output=True,
            timeout=10,
        )
        self.assertEqual(result.returncode == 0, succeeds, result.stdout + result.stderr)

    def read_routes(self):
        return self.routes.read_text().splitlines()

    def test_apply_is_idempotent_and_reconciles_then_removes_routes(self):
        self.run_routes("apply", "203.0.113.2")
        self.run_routes("apply", "203.0.113.2")
        self.assertEqual(self.read_routes(), ["203.0.113.2"])
        self.run_routes("apply", "203.0.113.4")
        self.assertEqual(self.read_routes(), ["203.0.113.4"])
        self.run_routes("remove")
        self.assertEqual(self.read_routes(), [])
        self.assertEqual((self.state / "routes").read_text(), "")

    def test_collision_and_add_failure_preserve_previous_route(self):
        self.run_routes("apply", "203.0.113.2")
        self.run_routes("apply", "203.0.113.1", "203.0.113.3", succeeds=False)
        self.assertEqual(self.read_routes(), ["203.0.113.2"])
        self.assertEqual((self.state / "routes").read_text().splitlines(), [
            "203.0.113.2 192.0.2.1 en0",
        ])

    def test_remove_preserves_route_modified_by_other_tool(self):
        self.run_routes("apply", "203.0.113.2")
        self.changed.write_text("203.0.113.2\n")
        self.run_routes("remove", succeeds=False)
        self.assertEqual(self.read_routes(), ["203.0.113.2"])


if __name__ == "__main__":
    unittest.main()
