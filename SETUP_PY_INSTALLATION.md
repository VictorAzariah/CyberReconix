# `setup.py` & `pip` Packaging Installation (Mode 3)

CyberReconix includes `setup.py`, `pyproject.toml`, and `MANIFEST.in` with a custom `CyberReconixBuildPy` build hook that packages:
- The `cyberreconix` CLI package and `app` FastAPI backend
- Bundled internal scanners (`pathplunderer` v4.3, `endpointgalaxy` v4.2.0)
- **69** discovery wordlists (`app/_pkg_data/wordlists`)
- Compiled React Pitch-Black frontend bundle (`app/_pkg_data/frontend/dist`)
- The global `cyberreconix` console entry point (`cyberreconix.__main__:entrypoint`)

## Ensure Frontend Assets Are Built First

```powershell
cd frontend
npm.cmd install
npm.cmd run build
cd ..
```

## Install Methods

Create and activate an isolated virtual environment (recommended), install `setuptools`, `wheel`, and runtime requirements, then choose one of the three packaging flows:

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
*(Note: `setup.py` configures `zip_safe=False` so bundled `app/_pkg_data` assets extract cleanly on disk. Modern `setuptools` emits a deprecation notice when invoking `setup.py install` directly; it still builds and installs cleanly into isolated venvs. Prefer `pip install .` for PEP 517 installs.)*

## Launch From Any Directory

Once installed, `cyberreconix` does not depend on being invoked from the source repository:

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

When running as a `pip_package` install, user data defaults to `~/.cyberreconix/data` (or `$env:CYBERRECONIX_DATA_DIR`) rather than `site-packages`, so upgrading or uninstalling never deletes databases, reports, evidence, or screenshots:

```powershell
# Backup before upgrading
cyberreconix --backup --label pre_pip_upgrade

# Upgrade package
python -m pip install --upgrade --no-build-isolation .

# Uninstall cleanly (leaves ~/.cyberreconix/data intact)
python -m pip uninstall -y cyberreconix
```
