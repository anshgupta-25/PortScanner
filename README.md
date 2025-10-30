<!--
    Port Scanner - attractive README
    --------------------------------
    Replaces the placeholder README with a user-friendly, attractive project overview,
    usage examples, ethics note, and quick start commands.
-->

# Port Scanner 🛡️🔍

> Fast, simple, threaded TCP port scanner with optional banner grabbing. Designed for
> learning and safe network checks on systems you own or have explicit permission to scan.

---

Why this project?

- Educational: small, clear code that demonstrates threaded TCP connect scanning and
    simple banner grabbing.
- Portable: uses only the Python standard library — easy to run without extra deps.
- Practical: CLI and small GUI, CSV/JSON output, and tests to validate behavior.

Features

- Threaded TCP connect scanning using ThreadPoolExecutor
- Banner grabbing (up to 1024 bytes) with optional HTTP GET to elicit responses
- CLI with interactive prompt or full command-line flags
- Optional GUI (Tkinter) for user-friendly scanning
- Save results to CSV or JSON for reporting

Quick start (macOS / zsh)

1. Open Terminal and go to the project folder:

```bash
cd ~/Desktop/"Port Scanner"
```

2. Run the interactive CLI (it will prompt for the target and ports):

```bash
python3 -m src.port_scanner.cli
# or, if you installed Python from python.org:
/Library/Frameworks/Python.framework/Versions/Current/bin/python3 -m src.port_scanner.cli
```

3. Example non-interactive usages

```bash
# Scan example.com ports 1-1024
python3 -m src.port_scanner.cli -t example.com -p 1-1024

# Scan specific ports and save JSON
python3 -m src.port_scanner.cli -t 192.168.1.1 -p 22,80,443 --http-get -o results.json
```

4. GUI (requires tkinter)

```bash
python3 gui.py
# or with python.org Python if your default python lacks tkinter
/Library/Frameworks/Python.framework/Versions/Current/bin/python3 gui.py
```

Run tests

```bash
python3 -m pytest -q
# or
make test
```

Ethics & legal

Only scan systems you own or have explicit permission to scan. Unauthorized port
scans can be considered hostile or illegal. Use this project responsibly.

Contributing

Improvements and bug reports welcome. Please open an issue or submit a pull request.

License

MIT — see the `LICENSE` file for full terms.

Python Application
======================
This is a simple Python application. This application serves as a basic template for a console application using Python.

What does this application do?
-------------------------------
This application prints "Hello, World!" to the console.

# How to run?
You can run the application in one of the following ways:

1. Press `F5`. This will start the application in debug mode.

2. Open a terminal by going to 'View' -> 'Terminal'. Then run:
    > `python src/main.py`

This will start the application.

Happy coding! 🙂