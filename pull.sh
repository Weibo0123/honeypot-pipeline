#!/bin/bash
cd "$HOME/honeypot" || exit 1
echo "=== $(date) ===" >> pull.log
rsync -az -e "ssh -o BatchMode=yes" "pineport:/srv/cowrie/var/log/cowrie/cowrie.json*" logs/ >> pull.log 2>&1 || exit 1
python3 intel.py logs intel.json >> pull.log 2>&1
python3 summary.py logs > latest.txt
python3 analyze.py logs >> pull.log 2>&1
python3 dashboard.py logs dashboard.html >> pull.log 2>&1
