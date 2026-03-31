"""
ForensicReporter — setup.py
Author: Edward Marez
License: MIT
"""

from setuptools import setup, find_packages
from pathlib import Path

# Read long description from README
long_description = (Path(__file__).parent / "README.md").read_text(encoding="utf-8")

setup(
    name="forensicreporter",
    version="1.0.0",
    author="Edward Marez",
    author_email="",
    description=(
        "ForensicReporter — Forensic Investigation Report Generator and Case Management System. "
        "Court-admissible documentation following DOJ/FBI CART standards."
    ),
    long_description=long_description,
    long_description_content_type="text/markdown",
    url="https://github.com/edwardmarez/forensicreporter",
    packages=find_packages(exclude=["tests", "tests.*"]),
    package_data={
        "forensicreporter": [
            "templates/*.html",
        ],
    },
    include_package_data=True,
    python_requires=">=3.9",
    install_requires=[
        "jinja2>=3.1.0",
    ],
    extras_require={
        "dev": [
            "pytest>=7.0",
            "pytest-cov>=4.0",
        ],
    },
    entry_points={
        "console_scripts": [
            "forensicreporter=forensicreporter.main:main",
        ],
    },
    classifiers=[
        "Development Status :: 5 - Production/Stable",
        "Intended Audience :: Legal Industry",
        "Intended Audience :: Science/Research",
        "Topic :: Security",
        "Topic :: Scientific/Engineering :: Information Analysis",
        "License :: OSI Approved :: MIT License",
        "Programming Language :: Python :: 3",
        "Programming Language :: Python :: 3.9",
        "Programming Language :: Python :: 3.10",
        "Programming Language :: Python :: 3.11",
        "Programming Language :: Python :: 3.12",
        "Operating System :: OS Independent",
    ],
    keywords=(
        "digital forensics, forensic report, cyber law, court admissible, "
        "evidence management, chain of custody, DOJ, FBI CART, Daubert, "
        "CFAA, ECPA, FRE 702, NIST SP 800-86"
    ),
)
