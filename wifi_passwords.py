"""Show the Wi-Fi passwords saved on this Windows PC.

Uses `netsh wlan export profile key=clear`, which writes one XML file per
saved network. Parsing the XML (instead of the text output of
`netsh wlan show profile`) works on every Windows display language.
"""

from __future__ import annotations

import argparse
import csv
import io
import json
import os
import subprocess
import sys
import tempfile
import xml.etree.ElementTree as ET
from dataclasses import dataclass, replace
from pathlib import Path

NS = {"w": "http://www.microsoft.com/networking/WLAN/profile/v1"}


# Values of <authentication> in a WLAN profile and how people know them.
SECURITY = {
    "open": "Open",
    "OWE": "Enhanced Open",
    "shared": "WEP",
    "WPAPSK": "WPA-Personal",
    "WPA2PSK": "WPA2-Personal",
    "WPA3SAE": "WPA3-Personal",
    "WPA": "WPA-Enterprise",
    "WPA2": "WPA2-Enterprise",
    "WPA3": "WPA3-Enterprise",
    "WPA3ENT": "WPA3-Enterprise",
    "WPA3ENT192": "WPA3-Enterprise 192-bit",
}
ENTERPRISE = {"WPA", "WPA2", "WPA3", "WPA3ENT", "WPA3ENT192"}


@dataclass(frozen=True)
class Network:
    name: str
    authentication: str = "open"
    encryption: str = "none"
    key: str = ""

    @property
    def enterprise(self) -> bool:
        """School and work networks (802.1X) sign in with a user name, not a shared password."""
        return self.authentication in ENTERPRISE

    @property
    def security(self) -> str:
        if self.authentication == "open" and self.encryption == "WEP":
            return "WEP"
        return SECURITY.get(self.authentication, self.authentication)

    @property
    def weak(self) -> bool:
        """Open, WEP and TKIP-only networks are easy to listen in on."""
        return self.authentication == "open" or self.encryption in ("WEP", "TKIP")

    @property
    def password_text(self) -> str:
        if self.key:
            return self.key
        if self.enterprise:
            return "(work/school network: signs in with a user name)"
        if self.authentication in ("open", "OWE"):
            return "(open network, no password)"
        return "(password not saved)"


def read_profile(xml_file: Path) -> Network:
    root = ET.parse(xml_file).getroot()
    return Network(
        name=root.findtext("w:name", default=xml_file.stem, namespaces=NS),
        authentication=root.findtext(".//w:authEncryption/w:authentication", default="open", namespaces=NS),
        encryption=root.findtext(".//w:authEncryption/w:encryption", default="none", namespaces=NS),
        key=root.findtext(".//w:sharedKey/w:keyMaterial", default="", namespaces=NS),
    )


def read_profiles(folder: Path) -> list[Network]:
    """Read every exported profile XML file in folder, sorted by network name."""
    return sorted((read_profile(f) for f in folder.glob("*.xml")), key=lambda n: n.name.casefold())


def format_table(networks: list[Network]) -> str:
    name_w = max(len("Network"), *(len(n.name) for n in networks))
    sec_w = max(len("Security"), *(len(n.security) + (2 if n.weak else 0) for n in networks))
    lines = [f"{'Network':<{name_w}} | {'Security':<{sec_w}} | Password", "-" * (name_w + sec_w + 30)]
    for n in networks:
        security = n.security + (" !" if n.weak else "")
        lines.append(f"{n.name:<{name_w}} | {security:<{sec_w}} | {n.password_text}")
    if any(n.weak for n in networks):
        lines.append("")
        lines.append("! weak security: anyone nearby can read the traffic or guess the key easily.")
    return "\n".join(lines)


FIELDS = ("name", "security", "password", "authentication", "encryption", "enterprise", "weak")


def as_records(networks: list[Network]) -> list[dict]:
    return [
        {
            "name": n.name,
            "security": n.security,
            "password": n.key,
            "authentication": n.authentication,
            "encryption": n.encryption,
            "enterprise": n.enterprise,
            "weak": n.weak,
        }
        for n in networks
    ]


def to_json(networks: list[Network]) -> str:
    return json.dumps(as_records(networks), ensure_ascii=False, indent=2) + "\n"


def to_csv(networks: list[Network]) -> str:
    out = io.StringIO()
    writer = csv.DictWriter(out, fieldnames=FIELDS, lineterminator="\n")
    writer.writeheader()
    writer.writerows(as_records(networks))
    return out.getvalue()


def export_profiles(folder: Path) -> None:
    subprocess.run(
        ["netsh", "wlan", "export", "profile", "key=clear", f"folder={folder}"],
        check=True,
        capture_output=True,
    )


class ExportError(Exception):
    pass


def load_networks() -> list[Network]:
    """Export the saved profiles and read them.

    The exported files contain passwords in clear text, so they live in a
    temporary folder that is deleted as soon as we have read them.
    """
    with tempfile.TemporaryDirectory() as tmp:
        try:
            export_profiles(Path(tmp))
        except (subprocess.CalledProcessError, OSError) as e:
            raise ExportError("Could not read Wi-Fi profiles. Is the WLAN service running?") from e
        return read_profiles(Path(tmp))


def matching(networks: list[Network], text: str | None) -> list[Network]:
    """Networks whose name contains text (any case)."""
    if not text:
        return networks
    needle = text.casefold()
    return [n for n in networks if needle in n.name.casefold()]


def mask(network: Network) -> Network:
    """Hide the password but keep the explanation for networks without one."""
    return replace(network, key="\u2022" * 8) if network.key else network


class Ambiguous(Exception):
    pass


def select_one(networks: list[Network], name: str | None) -> Network:
    """The one network meant by name: an exact (any case) match wins over a partial one."""
    if not name:
        raise Ambiguous("Give the network's name, for example: wifi_passwords.py --copy \"Home WiFi\"")
    exact = [n for n in networks if n.name.casefold() == name.casefold()]
    found = exact or matching(networks, name)
    if len(found) == 1:
        return found[0]
    if not found:
        raise Ambiguous(f"No saved Wi-Fi network matches \"{name}\".")
    names = ", ".join(f'"{n.name}"' for n in found)
    raise Ambiguous(f"Several networks match \"{name}\": {names}. Write the full name.")


def copy_to_clipboard(text: str) -> None:
    """Put text on the Windows clipboard with the built-in clip.exe.

    clip.exe reads UTF-16 with a byte order mark as Unicode, so passwords
    with Turkish letters or emoji arrive intact.
    """
    subprocess.run(["clip.exe"], input=text.encode("utf-16"), check=True)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Show the Wi-Fi passwords saved on this Windows PC. Only networks this PC has joined are listed.")
    parser.add_argument("name", nargs="?", help="only show networks whose name contains this text")
    parser.add_argument("--hide", action="store_true", help="list the networks but hide the passwords (for screen sharing)")
    action = parser.add_mutually_exclusive_group()
    action.add_argument("--copy", action="store_true",
                        help="copy the named network's password to the clipboard without showing it")
    action.add_argument("--json", action="store_true", help="print the list as JSON")
    action.add_argument("--csv", action="store_true", help="print the list as CSV (opens in Excel)")
    parser.add_argument("-o", "--output", type=Path,
                        help="with --json or --csv, save to this file (UTF-8) instead of printing")
    return parser


def main(argv: list[str] | None = None) -> int:
    # A network name with an emoji must not crash the tool when the output goes
    # to a file or pipe in a legacy code page; unknown characters become \uXXXX.
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="backslashreplace")
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.output and not (args.json or args.csv):
        parser.error("-o/--output needs --json or --csv")
    if sys.platform != "win32":
        print("This tool only works on Windows.", file=sys.stderr)
        return 1

    try:
        networks = matching(load_networks(), args.name)
    except ExportError as e:
        print(e, file=sys.stderr)
        return 1

    if args.copy:
        try:
            network = select_one(networks, args.name)
        except Ambiguous as e:
            print(e, file=sys.stderr)
            return 1
        if not network.key:
            print(f"\"{network.name}\" has no password to copy {network.password_text}.", file=sys.stderr)
            return 1
        try:
            copy_to_clipboard(network.key)
        except (subprocess.CalledProcessError, OSError):
            print("Could not reach the clipboard.", file=sys.stderr)
            return 1
        print(f"The password of \"{network.name}\" is on the clipboard. Paste it with Ctrl+V.")
        return 0

    if args.json or args.csv:
        if args.hide:
            networks = [mask(n) for n in networks]
        text = to_json(networks) if args.json else to_csv(networks)
        if args.output:
            # Excel recognises UTF-8 CSV files only with a byte order mark.
            args.output.write_text(text, encoding="utf-8-sig" if args.csv else "utf-8", newline="")
            print(f"Saved {len(networks)} networks to {args.output}")
        else:
            sys.stdout.write(text)
        if not args.hide:
            print("Note: this contains Wi-Fi passwords in plain text. Keep it private.", file=sys.stderr)
        return 0

    if not networks:
        print(f"No saved Wi-Fi network matches \"{args.name}\"." if args.name else "No saved Wi-Fi networks found.")
        return 0
    if args.hide:
        networks = [mask(n) for n in networks]
    print(format_table(networks))
    return 0


PYTHON_EXES = {"py.exe", "pyw.exe", "python.exe", "pythonw.exe", "python3.exe"}


def _process_name(kernel32, pid: int) -> str:
    from ctypes import byref, create_unicode_buffer, wintypes

    handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
    if not handle:
        return ""
    try:
        size = wintypes.DWORD(1024)
        path = create_unicode_buffer(size.value)
        if not kernel32.QueryFullProcessImageNameW(handle, 0, path, byref(size)):
            return ""
        return Path(path.value).name.lower()
    finally:
        kernel32.CloseHandle(handle)


def started_by_double_click() -> bool:
    """True when Windows opened a console just for this script (double-click in Explorer).

    Such a console closes as soon as the script ends, so we wait for Enter.
    Started from cmd, PowerShell or Windows Terminal, the shell shares the
    console and we must not wait. A double-click console holds only Python
    itself, possibly with the py.exe launcher or a virtual-environment
    python.exe in front of it.
    """
    if sys.platform != "win32":
        return False
    try:
        import ctypes
        from ctypes import wintypes

        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        pids = (wintypes.DWORD * 16)()
        count = kernel32.GetConsoleProcessList(pids, len(pids))
        if not 1 <= count <= len(pids):
            return False
        others = [pid for pid in pids[:count] if pid != os.getpid()]
        return all(_process_name(kernel32, pid) in PYTHON_EXES for pid in others)
    except (OSError, AttributeError):
        return False


if __name__ == "__main__":
    code = main()
    if started_by_double_click():
        input("\nPress Enter to close...")
    sys.exit(code)
