# Changelog

## [Unreleased] - planned as 1.0.0

### Added
- Security column (WPA2-Personal, WPA3-Enterprise, Open, WEP...) with a `!` for weak networks.
- Filter by name, `--hide` to mask passwords, `--copy` to put one on the clipboard.
- `--qr` shows a QR code phones can scan to join; `-o code.png` saves it. Built-in encoder, no packages needed.
- `--json` and `--csv` output, optionally saved with `-o`.
- `pyproject.toml`: install with pipx to get a `wifi-passwords` command.
- Tests with made-up profiles, CI on Windows and Linux, ruff lint.

### Fixed
- Work/school (802.1X) networks were listed as "open network / no password".
- Network names with emoji crashed the tool when its output was redirected.
- Run from a terminal, the tool no longer waits for Enter; only a double-click window does.
- The tool started with a TypeError on Python 3.9 although the README listed 3.9 as supported.
- A compiled `__pycache__` file was removed from the repository.
