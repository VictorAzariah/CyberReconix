# `setup.py` & `pip` Packaging Installation (Mode 3 — `v2.1.0`)

FlawHawk includes `setup.py`, `pyproject.toml`, and `MANIFEST.in` with `FlawHawkBuildPy`, bundling:
- The `flawhawk` CLI package and `app` FastAPI v2.1.0 backend
- Bundled internal scanners (`pathplunderer` v4.3, `endpointgalaxy` v4.3.0)
- **76** discovery wordlists (`app/_pkg_data/wordlists`, including `kiterunner/routes.kite`)
- Compiled React Dark/Light frontend bundle (`app/_pkg_data/frontend/dist`, auto-built when missing and `npm` is available)
- Global `flawhawk` entry point (`flawhawk.__main__:entrypoint`)

## Ensure Frontend Assets Are Built First

```powershell
cd frontend
npm.cmd install
npm.cmd run build
cd ..
```

## Install Methods

### 1. Standard `pip install .` (Recommended)
```powershell
python -m pip install --upgrade pip setuptools wheel
python -m pip install -r requirements.txt
python -m pip install . --no-build-isolation
```

### 2. Editable Development Install (`pip install -e .`)
```powershell
python -m pip install --upgrade pip setuptools wheel
python -m pip install -r requirements.txt
python -m pip install -e . --no-build-isolation
```

### 3. Legacy `python setup.py install`
```powershell
python -m pip install -r requirements.txt
python setup.py install
```

## Launch From Any Directory

```powershell
cd C:\Temp
flawhawk --version
flawhawk --doctor --json
flawhawk --check-tool-status
flawhawk --start --daemon --host 127.0.0.1 --port 8742
# Open http://127.0.0.1:8742
flawhawk --stop
```

## Data Preservation Across Upgrades & Uninstalls

User data defaults to `~/.flawhawk/data` (or `$env:FLAWHAWK_DATA_DIR`), never inside `site-packages`:

```powershell
flawhawk --backup --label pre_pip_upgrade
python -m pip install --upgrade --no-build-isolation .
python -m pip uninstall -y flawhawk
```
