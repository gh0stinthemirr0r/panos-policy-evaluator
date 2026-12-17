# -*- mode: python ; coding: utf-8 -*-
"""Single-file console build for offline audits and CI."""

a = Analysis(
    ['policy_cli.py'],
    pathex=[],
    binaries=[],
    datas=[],
    hiddenimports=['paramiko'],
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    # openpyxl supports plain Python values. The CLI uses neither data frames
    # nor the optional GUI and numerical backends imported by some libraries.
    excludes=['pytest', '_pytest', 'tkinter', 'PySide6', 'qfluentwidgets', 'pandas', 'numpy'],
    noarchive=False,
    optimize=0,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name='panos-policy-cli',
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
)
