# Hypershield ADM

Application dependency map from Cisco Smart Switch DPU IPFIX and DPU policy logs, with a Policy tab that turns one application's dependencies, or every dependency in the map's VRF and prefixes, into Hypershield allow rules.

Install the `hs-goflow2` collector, point a Hypershield IPFIX destination at it, then open this app and complete the Setup page. The full steps, caveats and troubleshooting are in README.md at the root of the Splunk-ADM-Policy-Discovery repository: https://github.com/jgmitter-cisco/Splunk-ADM-Policy-Discovery

The context refresh (`bin/hs_adm_refresh.py`) uses only the Python standard library and the `splunk.rest` module that ships with Splunk. It reads settings from `hs_adm.conf` and secrets from `storage/passwords` (realm `hypershield_adm`).

On ADM Map, the Source prefixes, Destination prefixes and Direction inputs narrow the map inside the chosen VRF. The map checks every entry, and the VRF name, in the browser before they go into the `hs_adm_pairs(4)` macro, which checks them again. That macro reads the IPFIX edge summary and the DPU policy logs in one search pass, so long time ranges are not cut short by subsearch limits. The map searches when Submit is pressed, returns up to the Row limit (5,000 to 50,000 rows), and draws hosts outside any NOG in groups: hosts with the same dependencies in one box, the others by /24 or /64.

The Policy tab (`appserver/static/hs_adm_policy.js`, with the rule logic in `hs_adm_policy_core.js`) runs in the browser. It reads the NOG lookup, saves drafts in the KV store collection `hs_adm_policy_drafts`, and downloads the request body for `POST /api/hs/v1/policies` as YAML or JSON. It never calls Hypershield itself. `hs_adm_pdf.js` writes the PDF report, with the map and the policy, in the browser.

Copyright (c) 2026 Cisco and/or its affiliates. This is Cisco Sample Code, licensed under the Cisco Sample Code License, Version 1.1, which is in LICENSE in this folder and at https://developer.cisco.com/docs/licenses. It is not an open source license: the code may be used solely with Cisco products and services, and Cisco TAC does not support it.
