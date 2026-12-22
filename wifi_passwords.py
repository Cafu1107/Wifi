"""Show the Wi-Fi passwords saved on this Windows PC.

Uses `netsh wlan export profile key=clear`, which writes one XML file per
saved network. Parsing the XML (instead of the text output of
`netsh wlan show profile`) works on every Windows display language.
"""

from __future__ import annotations

import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from pathlib import Path

NS = {"w": "http://www.microsoft.com/networking/WLAN/profile/v1"}


def read_profiles(folder: Path) -> list[tuple[str, str]]:
    """Return (network name, password) pairs from exported profile XML files."""
    networks = []
    for xml_file in sorted(folder.glob("*.xml")):
        root = ET.parse(xml_file).getroot()
        name = root.findtext("w:name", default=xml_file.stem, namespaces=NS)
        key = root.findtext(".//w:sharedKey/w:keyMaterial", default="", namespaces=NS)
        networks.append((name, key))
    return networks


def export_profiles(folder: Path) -> None:
    subprocess.run(
        ["netsh", "wlan", "export", "profile", "key=clear", f"folder={folder}"],
        check=True,
        capture_output=True,
    )


def main() -> int:
    if sys.platform != "win32":
        print("This tool only works on Windows.")
        return 1

    # The exported files contain passwords in clear text, so they live in a
    # temporary folder that is deleted as soon as we have read them.
    with tempfile.TemporaryDirectory() as tmp:
        try:
            export_profiles(Path(tmp))
        except subprocess.CalledProcessError:
            print("Could not read Wi-Fi profiles. Is the WLAN service running?")
            return 1
        networks = read_profiles(Path(tmp))

    if not networks:
        print("No saved Wi-Fi networks found.")
        return 0

    width = max(len(name) for name, _ in networks) + 2
    print(f"{'Network':<{width}}| Password")
    print("-" * (width + 20))
    for name, key in networks:
        print(f"{name:<{width}}| {key or '(open network / no password)'}")
    return 0


if __name__ == "__main__":
    code = main()
    if len(sys.argv) == 1 and sys.stdin.isatty():
        input("\nPress Enter to close...")
    sys.exit(code)
