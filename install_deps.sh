#!/bin/bash
# One-time setup inside the Ubuntu VM.  Run:  sudo bash install_deps.sh
set -e
apt update
apt install -y hping3 iperf3 python3-matplotlib iputils-ping
# make sure ONOS is up
docker start onos 2>/dev/null || true
# optional: sFlow-RT for the comparison suite (needs internet once)
docker pull sflow/sflow-rt || echo "sFlow-RT pull failed - the compare suite will skip sFlow runs"
echo
echo "Done. Wait ~1 minute for ONOS to boot, then:"
echo "   sudo python3 run_experiments.py --suite check"
