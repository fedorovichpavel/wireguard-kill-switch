import pathlib
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(sys.platform == "darwin", "Requires macOS Swift tools")
class GuardCommandTests(unittest.TestCase):
    def test_command_closes_output_descriptors(self):
        project = pathlib.Path(__file__).resolve().parents[1]
        source = (project / "Guard.swift").read_text(encoding="utf-8")
        command = source.split("private func listWireGuardProfiles", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            main = pathlib.Path(directory, "main.swift")
            executable = pathlib.Path(directory, "test-guard-command")
            main.write_text(
                command + """
func descriptorCount() -> Int {
    (0..<4096).count(where: { fcntl(Int32($0), F_GETFD) != -1 })
}

let before = descriptorCount()
for _ in 0..<120 {
    precondition(boundedCommand("/usr/bin/printf", ["connected"], timeout: 1) == "connected")
}
precondition(boundedCommand("/usr/bin/false", [], timeout: 1) == nil)
precondition(boundedCommand("/usr/bin/sleep", ["10"], timeout: 0.05) == nil)
let after = descriptorCount()
precondition(after <= before + 4, "Open descriptors grew from \\(before) to \\(after)")
""",
                encoding="utf-8",
            )
            subprocess.run(
                ["/usr/bin/swiftc", "-O", str(main), "-o", str(executable)],
                check=True,
                timeout=60,
            )
            subprocess.run([executable], check=True, timeout=15)
