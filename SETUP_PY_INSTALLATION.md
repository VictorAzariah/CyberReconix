# `setup.py` & `pip` Packaging Installation (Mode 3 — `v2.0.0`)

CyberReconix includes `setup.py`, `pyproject.toml`, and `MANIFEST.in` with `CyberReconixBuildPy`, bundling:
- The `cyberreconix` CLI package and `app` FastAPI v2.0 backend
- Bundled internal scanners (`pathplunderer` v4.3, `endpointgalaxy` v4.3.0)
- **74** discovery wordlists (`app/_pkg_data/wordlists`)
- Compiled React Dark/Light frontend bundle (`app/_pkg_data/frontend/dist`)
- Global `cyberreconix` entry point (`cyberreconix.__main__:entrypoint`)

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
cyberreconix --version
cyberreconix --doctor --json
cyberreconix --check-tool-status
cyberreconix --start --daemon --host 127.0.0.1 --port 8742
# Open http://127.0.0.1:8742
cyberreconix --stop
```

## Data Preservation Across Upgrades & Uninstalls

User data defaults to `~/.cyberreconix/data` (or `$env:CYBERRECONIX_DATA_DIR`), never inside `site-packages`:

```powershell
cyberreconix --backup --label pre_pip_upgrade
python -m pip install --upgrade --no-build-isolation .
python -m pip uninstall -y cyberreconix
```
