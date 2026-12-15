#!/usr/bin/env bash
# Copyright (c) 2026 Cisco and/or its affiliates.
#
# This software is licensed to you under the terms of the Cisco Sample
# Code License, Version 1.1 (the "License"). You may obtain a copy of the
# License at
#
#                https://developer.cisco.com/docs/licenses
#
# All use of the material herein must be in accordance with the terms of
# the License. All rights not expressly granted by the License are
# reserved. Unless required by applicable law or agreed to separately in
# writing, software distributed under the License is distributed on an "AS
# IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express
# or implied.

# Exports Hypershield network object groups to CSV (nog,vrf,cidr,namespace) for the hypershield_adm "CSV export" source.
# The namespace column (added in 1.0.1) lets the Policy tab check NOG references; older app versions ignore it.
# Use it where the Hypershield public REST API is not enabled. Needs read-only kubectl access to the follower cluster.
#
#   KUBECONFIG=follower.yaml ./export_nogs.sh > nogs.csv
#   scp nogs.csv splunk:/opt/hypershield_adm/nogs.csv      (path set on the app Setup page)
set -euo pipefail
kubectl get networkobjectgroups.isovalent.com -A -o json | python3 -c '
import csv, json, sys
w = csv.writer(sys.stdout)
w.writerow(["nog", "vrf", "cidr", "namespace"])
for i in json.load(sys.stdin)["items"]:
    s = i.get("spec", {})
    vn = s.get("virtualNetwork") or {}
    vrfs = ["*"] if (vn.get("any") or vn.get("anyVrfs")) else (vn.get("vrfs") or ["*"])
    for c in s.get("cidrs", []):
        for v in vrfs:
            w.writerow([i["metadata"]["name"], v, c, i["metadata"].get("namespace", "")])
'
