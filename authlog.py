#!/usr/bin/env python3
"""Entry point: python3 authlog.py /var/log/auth.log"""
from authlog.cli import main

if __name__ == "__main__":
    raise SystemExit(main())
