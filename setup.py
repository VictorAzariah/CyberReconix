"""Setuptools packaging for CyberReconix supporting `setup.py install`, `pip install .`, and `pip install -e .`."""

from __future__ import annotations

import shutil
from pathlib import Path
from setuptools import find_packages, setup
from setuptools.command.build_py import build_py

ROOT = Path(__file__).resolve().parent


def _read_requirements() -> list[str]:
    req_file = ROOT / "requirements.txt"
    if not req_file.is_file():
        return []
    reqs = []
    for line in req_file.read_text(encoding="utf-8").splitlines():
        clean = line.strip()
        if not clean or clean.startswith("#") or clean.startswith("pytest"):
            continue
        reqs.append(clean)
    return reqs


class CyberReconixBuildPy(build_py):
    """Bundle wordlists and compiled frontend assets into installed `app/_pkg_data` automatically."""

    def run(self) -> None:
        super().run()
        target_pkg_data = Path(self.build_lib) / "app" / "_pkg_data"
        target_pkg_data.mkdir(parents=True, exist_ok=True)

        wl_src = ROOT / "wordlists"
        if wl_src.is_dir():
            shutil.copytree(wl_src, target_pkg_data / "wordlists", dirs_exist_ok=True)

        dist_src = ROOT / "frontend" / "dist"
        if dist_src.is_dir():
            shutil.copytree(dist_src, target_pkg_data / "frontend" / "dist", dirs_exist_ok=True)


backend_pkgs = find_packages(where="backend", include=["app", "app.*"])
pp_pkgs = find_packages(where="backend/vendor/pathplunderer", include=["pathplunderer", "pathplunderer.*"])
eg_pkgs = find_packages(where="backend/vendor/endpointgalaxy", include=["endpointgalaxy", "endpointgalaxy.*"])

setup(
    name="cyberreconix",
    version="1.2.0",
    description="CyberReconix — Self-Hosted Automated Attack Surface Discovery & Security Assessment Platform",
    long_description=(ROOT / "README.md").read_text(encoding="utf-8") if (ROOT / "README.md").is_file() else "",
    long_description_content_type="text/markdown",
    license="MIT",
    python_requires=">=3.11",
    packages=["cyberreconix"] + backend_pkgs + pp_pkgs + eg_pkgs,
    package_dir={
        "cyberreconix": "cyberreconix",
        "app": "backend/app",
        "pathplunderer": "backend/vendor/pathplunderer/pathplunderer",
        "endpointgalaxy": "backend/vendor/endpointgalaxy/endpointgalaxy",
    },
    include_package_data=True,
    zip_safe=False,
    cmdclass={"build_py": CyberReconixBuildPy},
    install_requires=_read_requirements(),
    extras_require={"dev": ["pytest>=8.3.0", "pytest-asyncio>=0.24.0"]},
    entry_points={
        "console_scripts": [
            "cyberreconix=cyberreconix.__main__:entrypoint",
        ]
    },
)
