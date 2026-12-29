# Installation Guide

## Prerequisites
- Linux (developed and tested on Kali GNU/Linux Rolling `2026.3`, `x86_64`)
- Python 3.11 or later (tested on Python 3.14.10)
- Git
- `python3-venv` (standard on Kali)

## Installing in a Project Virtual Environment

Kali enforces PEP 668 (externally managed system Python). Always install PRADI inside its virtual environment:

```bash
cd ~/projects/pradi
python3 -m venv .venv
source .venv/bin/activate
pip install --upgrade pip
pip install -e ".[dev]"
```

## Runtime Data Location
By default, PRADI follows standard Linux XDG paths:
- Config: `${XDG_CONFIG_HOME:-~/.config}/pradi/config.json`
- Database: `${XDG_DATA_HOME:-~/.local/share}/pradi/pradi.db`

To isolate all PRADI config and history inside a specific directory (for example, during development inside `~/projects/pradi`), set:

```bash
export PRADI_HOME="$HOME/projects/pradi/.pradi"
```

## Verifying Installation

```bash
pradi --help
pradi version
```
