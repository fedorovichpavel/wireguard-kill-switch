import pathlib
import subprocess
import sys
import tempfile
import unittest


@unittest.skipUnless(sys.platform == "darwin", "Requires macOS Swift tools")
class ProfileSelectionTests(unittest.TestCase):
    def test_saved_profile_is_monitored_independently_of_discovery(self):
        project = pathlib.Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory() as directory:
            main = pathlib.Path(directory, "main.swift")
            executable = pathlib.Path(directory, "test-profiles")
            main.write_text(
                """
import Foundation

let savedID = UUID()
let other = WireGuardProfile(id: UUID(), name: "Other WireGuard profile")

for profiles: [WireGuardProfile]? in [nil, [], [other]] {
    precondition(WireGuardProfile.monitoringID(savedID: savedID, profiles: profiles) == savedID)
}

let saved = WireGuardProfile(id: savedID, name: "Saved WireGuard profile")
precondition(WireGuardProfile.monitoringID(savedID: nil, profiles: [other]) == other.id)
precondition(WireGuardProfile.monitoringID(savedID: nil, profiles: [other, saved]) == nil)
precondition(WireGuardProfile.monitoringID(savedID: nil, profiles: []) == nil)
""",
                encoding="utf-8",
            )
            subprocess.run(
                ["/usr/bin/swiftc", str(project / "Shared.swift"), str(main), "-o", str(executable)],
                check=True,
                timeout=60,
            )
            subprocess.run([executable], check=True, timeout=5)
