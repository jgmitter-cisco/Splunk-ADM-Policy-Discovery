# Hypershield ADM for Splunk

An application dependency map (ADM) for Cisco Hypershield, built in Splunk from Smart Switch DPU flow records (IPFIX) and DPU policy logs (syslog). Endpoints are named by Hypershield network object groups (NOGs) and NetBox. The map draws each application tier by tier, with group and host views and the matching DPU policy for every dependency.

The Policy tab turns one application's dependencies into an ordered list of allow rules between NOGs: a zero-trust allow-list you can edit, keep as a draft in Splunk and download as the Hypershield REST API request body, in YAML or JSON. With All applications, it builds the same kind of policy for every dependency in the map's VRF and prefixes, for networks whose applications nobody has named yet.

The Replay tab tests a policy on traffic Splunk has already recorded. For every host pair and port in the map's time range, it shows whether the policy would allow or deny the traffic, next to what the DPU did. Replay the Policy tab's draft or a policy file you import, fix rules from the results, and save them as a new version.

![ADM Map in Splunk 10.6.2.5](docs/screenshots/live-01-map-1.1.0.png)

## Contents

* [What is in this repository](#what-is-in-this-repository)
* [How it works](#how-it-works)
* [Requirements](#requirements)
* [Try it on a laptop with Podman](#try-it-on-a-laptop-with-podman)
* [Install on a Splunk deployment](#install-on-a-splunk-deployment)
* [Send Hypershield data to Splunk](#send-hypershield-data-to-splunk)
* [Use the map](#use-the-map)
  * [Prefixes inside a VRF](#prefixes-inside-a-vrf)
  * [Time ranges of 30 days and more](#time-ranges-of-30-days-and-more)
* [Build a policy](#build-a-policy)
  * [A policy for a VRF and its prefixes](#a-policy-for-a-vrf-and-its-prefixes)
* [Replay a policy against past flows](#replay-a-policy-against-past-flows)
  * [Review the results](#review-the-results)
  * [Import a policy file](#import-a-policy-file)
* [Upload a policy to Hypershield](#upload-a-policy-to-hypershield)
* [Scale out ingestion](#scale-out-ingestion)
* [Caveats](#caveats)
* [Troubleshooting](#troubleshooting)
* [Objects the app creates](#objects-the-app-creates)
* [Build and test](#build-and-test)
* [License](#license)
* [Sources](#sources)

## What is in this repository

| Path | What it is |
|---|---|
| `hypershield_adm/` | The Splunk app: indexes, parsing, the 15-minute edge summary, the map with its Policy and Replay tabs, the Setup page and the context refresh |
| `hs-goflow2/` | The IPFIX collector: goflow2 v2.2.7 with the DPU field mapping, as a systemd service or a container, plus `export_nogs.sh` for the CSV context source |
| `dist/` | Release packages `hypershield_adm-1.3.0.tgz` and `hs-goflow2-1.0.2.tgz`, with `SHA256SUMS`. `build.sh` rebuilds them from the folders above |
| `demo/` | Scripts for a throwaway Splunk on Podman, a demo data loader, test NOGs and an AppInspect runner |
| `test/` | Unit tests, browser tests and the dashboard test harness. `package.json` holds the npm scripts and the Playwright version for them |
| `docs/screenshots/` | Screenshots from Splunk 10.6.2.5 |
| `CHANGELOG.md`, `TESTING.md` | Release notes, and the test report with the AppInspect results |
| `LICENSE` | The Cisco Sample Code License, Version 1.1. Both package folders carry a copy. `hypershield_adm/THIRD-PARTY-NOTICES.txt` covers js-yaml, which the app bundles under the MIT License |

This is Cisco Sample Code under the Cisco Sample Code License, Version 1.1, which is not an open source license. See [License](#license).

## How it works

```mermaid
flowchart LR
  DPU["Smart Switch DPUs"] -- "IPFIX, UDP 4739" --> GF["goflow2 collector"]
  GF -- "JSON lines" --> F["/var/log/goflow2/flows.json"]
  F -- "file monitor" --> RAW[("index hypershield_flow")]
  RAW -- "every 15 minutes" --> SUM[("index hypershield_adm<br/>edge summary")]
  DPU -- "syslog, FWPOLICY records" --> SYS["syslog receiver, for example SC4S"]
  SYS --> LOGS[("index hypershield")]
  API["Hypershield REST API<br/>or CSV export"] -- "context refresh" --> NOG["hs_nog_members lookup"]
  NB["NetBox"] -- "context refresh" --> IPN["hs_ip_names lookup"]
  SUM --> MAP["ADM Map, Policy and Replay tabs"]
  LOGS --> MAP
  NOG --> MAP
  IPN --> MAP
  MAP -- "YAML or JSON" --> TS["Timescape REST API"]
```

1. The DPUs export IPFIX flow records to goflow2, which writes one JSON line per record. Splunk reads the file into `index=hypershield_flow`.
2. The scheduled search `Hypershield ADM - 15m edge summary` rolls the raw records into client-to-server edges in `index=hypershield_adm`.
3. The DPU syslog `FWPOLICY` records give the policy name and verdict for each dependency, and add hops that were seen only in the policy logs. The map reads the edge summary and the policy logs in one search pass.
4. The context refresh, a scripted input that checks every minute, loads the NOGs from the Hypershield REST API or a CSV export, and host names from NetBox, into lookups.
5. ADM Map names every endpoint: a NOG in the same VRF, then a NOG valid in any VRF, then a NetBox name, then the bare IP.
6. The Replay tab writes a compiled copy of a policy to lookup files private to the user, then runs one search over the data the map reads and decides every host pair and port with it.

## Requirements

* Splunk Enterprise 9.x or 10.x. On Splunk 10.2 and later the context refresh runs on Python 3.13 or 3.14 (`python.required` in `inputs.conf`); earlier versions use their default Python 3.
* Splunk Cloud: install it as a private app after vetting. The map is a classic dashboard with its own JavaScript. [TESTING.md](TESTING.md) has the AppInspect results. The app has not been tested on a Splunk Cloud stack.
* The KV store running on the search head, for policy drafts and replay summaries.
* A Linux host for the collector. The simplest layout puts it on the Splunk server. In a distributed deployment, run it on a universal forwarder.
* Hypershield sending IPFIX to the collector and DPU syslog to Splunk. See [Send Hypershield data to Splunk](#send-hypershield-data-to-splunk).
* Optional: NetBox with a read-only API token, and the Hypershield public REST API with an OIDC client for the NOGs.
* To upload policies: a Timescape API identity in the `policy_manager` or `admin` group. A read-only role gets HTTP 403 on any change.
* To replay a policy: the `output_file` capability, which Splunk's default `user` role has. Saving drafts, replay summaries and Keep denied choices needs write access to the app's KV store collections, which admin, power and sc_admin have by default.

## Try it on a laptop with Podman

The `demo/` folder starts a throwaway Splunk Enterprise in a container, installs the app and loads demo data for an "Invoice" application. You need no Hypershield and no switches. The scripts were run on an Apple Silicon Mac with Splunk 10.6.2.5. The loader ran against a container that already had the app and the demo data, so its first-install path has not been run.

1. **Install Podman** from [podman.io](https://podman.io/docs/installation) or with `brew install podman`. Splunk needs about 6 GB of memory:
   ```
   podman machine init --cpus 4 --memory 6144 --disk-size 60
   podman machine start
   ```
2. **Start Splunk.** Read the license notes at the top of `start-splunk.sh` first: running it accepts the Splunk license and the Splunk General Terms.
   ```
   git clone https://github.com/jgmitter-cisco/Splunk-ADM-Policy-Discovery.git
   cd Splunk-ADM-Policy-Discovery/demo
   bash start-splunk.sh
   ```
   The script finds Podman on your PATH or in `/opt/podman/bin` or `/opt/homebrew/bin`, starts the Podman machine if it is stopped, writes a generated admin password to `demo/.splunk-admin-password` and waits until Splunk answers. Expect a slow first start on Apple Silicon: the `splunk/splunk` image is x86-64 only, and Podman 5.6 and later emulate it with QEMU because Rosetta is off by default. It can take 10 to 30 minutes.
3. **Load the app and the demo data:**
   ```
   bash load-demo-data.sh
   ```
   This installs the newest package in `dist/` and sets the NOG source to `demo/nogs.csv`. It loads 14 NetBox names and 30 IPFIX edges stamped two hours ago, then waits until the context refresh has loaded the NOGs. A second run loads the edges again only after the first set has left the map's default Last 24 hours, so the map never counts them twice. Run it only against the demo container: it replaces the `hs_ip_names` lookup and the app's NOG source settings. If Splunk needs a restart before the app's indexes or drafts collection exist, the script says so: run `podman restart hsadm-test`, wait for Splunk, and run the script again. If the install itself fails, `bash install-app.sh` installs the app with the Splunk CLI inside the container and restarts Splunk.
4. **Open Splunk** at http://localhost:8000, user `admin`, with the password from `cat demo/.splunk-admin-password`. Open the Hypershield ADM app, then ADM Map. Pick VRF `prod`, then open the Policy tab.
5. **Remove the container** when you are done: `podman rm -f hsadm-test`.

The demo has no DPU policy logs, so every dependency shows as "No policy log". The map, the Policy tab, drafts and downloads all work.

With Docker instead of Podman, start the same image and run the loader against it. The loader reads the package from the folder mounted at `/tmp/hstest`:
```
cd demo
printf 'Hs1-%s' "$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 14)" > .splunk-admin-password
docker run -d --name hsadm-test --platform linux/amd64 -p 127.0.0.1:8000:8000 -p 127.0.0.1:8089:8089 \
  -e SPLUNK_START_ARGS=--accept-license -e SPLUNK_GENERAL_TERMS=--accept-sgt-current-at-splunk-com \
  -e SPLUNK_PASSWORD="$(cat .splunk-admin-password)" -v "$PWD:/tmp/hstest:ro" splunk/splunk:latest
# wait until http://localhost:8000 shows the login page, then:
bash load-demo-data.sh
```

`bash appinspect.sh` runs Splunk AppInspect in a Python container on the newest package in `dist/`, once for each tag Splunk Cloud uses for private apps: cloud, private_victoria and private_classic. Name other packages as arguments. The reports go to `demo/appinspect/`. The container installs AppInspect from PyPI, so it needs internet access.

## Install on a Splunk deployment

### Single Splunk server

1. **Install the app.** In Splunk Web go to Apps, Manage Apps, Install app from file, and upload `dist/hypershield_adm-1.3.0.tgz`. Restart Splunk if it asks.
2. **Install the collector** on the same server:
   ```
   tar xzf hs-goflow2-1.0.2.tgz && cd hs-goflow2
   sudo ./install.sh
   ```
   The script downloads goflow2 v2.2.7 from GitHub and checks its SHA-256. On an air-gapped host, copy the binary in and run `sudo ./install.sh --binary ./goflow2-2.2.7-linux-amd64`. A container works too: `docker compose up -d` in the same folder. `--port` and `--out` change the UDP port (4739) and the output file (`/var/log/goflow2/flows.json`), and a different output file needs the same path in the monitor stanza of the app's `inputs.conf`.
3. **Point Hypershield at it.** See [Send Hypershield data to Splunk](#send-hypershield-data-to-splunk).
4. **Run Setup.** Open the app; the Setup page opens first. Set the syslog index and the context sources, then press Save and refresh now. The Context refresh log on the same page shows the result.
5. **Open the map.** ADM Map is the app's home page. The edge summary runs at minutes 1, 16, 31 and 46, so the first dependencies appear after the next quarter hour.

### Distributed deployment

| Tier | Install | Inputs to keep |
|---|---|---|
| Search heads | The app | The context refresh (`hs_adm_refresh.py`). Disable the file monitor unless the collector runs there |
| Indexers | The app, for its two indexes, or the indexes alone | Disable both inputs |
| Collector hosts (universal forwarders) | The app, for the file monitor and the `hs:ipfix:json` parsing | The file monitor. Disable the context refresh |

Disable an input in the app's `local/inputs.conf`:
```
[script://$SPLUNK_HOME/etc/apps/hypershield_adm/bin/hs_adm_refresh.py]
disabled = 1

[monitor:///var/log/goflow2/flows.json]
disabled = 1
```

On a search head cluster, `server.conf` replicates `hs_adm.conf` (the Setup settings) to every member. Each member then runs its own context refresh. A search head cluster has not been tested.

### Context sources

| Source | Setup fields | Notes |
|---|---|---|
| Hypershield REST API | API base URL, OIDC token URL, client ID and secret, or a read-only user with the password grant | Reads `/api/hs/v1/network-object-groups`, including each NOG's namespace. The identity needs read access to network object groups |
| CSV export | Path to a CSV with columns `nog,vrf,cidr` and optionally `namespace` | Use where the public API is not enabled. `hs-goflow2/export_nogs.sh` writes the file from the follower cluster with read-only kubectl. Copy it to the Splunk server on a schedule |
| NetBox | URL and read-only API token | Names hosts that are not in any NOG, and the members of each group |

Secrets are stored encrypted in Splunk under `storage/passwords`, realm `hypershield_adm`, and never in the app's files.

### Upgrade from 1.2.0 or 1.2.1

Upload `hypershield_adm-1.3.0.tgz` with Install app from file and tick Upgrade app. Settings, secrets, lookups and drafts stay:
* A draft saved by 1.2 opens as version 1. Its first new version is version 2.
* 1.3.0 adds the KV store collection `hs_adm_replays` and a lookup definition of the same name. If the Replay tab or the Policy tab says the collection does not exist, restart Splunk.
* The collector can stay on 1.0.1 or 1.0.2. 1.0.2 differs only in its license file and headers.

On Splunk 10.6.2.5, the last test upgrade, from one 1.3.0 build to the next through REST, took effect without a restart: after a page reload, the new scripts loaded from the new build's path. Whether the first upgrade from 1.2.1 needs a restart before the new collection exists was not checked.

### Upgrade from 1.1.0

Upload `hypershield_adm-1.3.0.tgz` with Install app from file and tick Upgrade app. Settings, secrets, lookups and drafts stay. Two things to check if you changed the app by hand:
* `hs_adm_policy_logs` must stay plain search terms, such as `index=hypershield "[FWPOLICY]"`, with no pipe. The map search now starts with it. The Setup page writes it in that form.
* If your own searches call `` `hs_adm_pairs("prod")` `` after a pipe, drop the pipe: the macro now starts with its search terms, and Splunk adds `search` in front.

### Upgrade from 1.0.0

1. Upload `hypershield_adm-1.3.0.tgz` with Install app from file and tick Upgrade app.
2. On the Setup page press Save and refresh now. The refresh adds a namespace column to the NOG lookup. Until it runs, the Policy tab skips its namespace check.
3. If you use the CSV export, also copy the new `hs-goflow2/export_nogs.sh`, which writes a fourth column, `namespace`. Old files still load.

The upgrade keeps your settings, secrets and lookups. On Splunk 10.6.2.5 the drafts collection existed straight after the upgrade, without a restart. On other versions, restart Splunk if the Policy tab says the collection does not exist.

## Send Hypershield data to Splunk

Hypershield exports two streams from the enforcement points: syslog, with per-flow permit and deny records, and IPFIX, with connection-oriented flow records. You configure both in Timescape. A telemetry destination is one collector endpoint. A logging group connects destinations to follower clusters.

### Flow records (IPFIX) to the collector

1. In Timescape, go to **Operations ‣ Telemetry Destinations** and create a destination:
   * Type **IPFIX**
   * Protocol **UDP**
   * Hostname or IP: the collector host
   * Port **4739**
2. Go to **Operations ‣ Logging Groups** and create a logging group:
   * Type **IPFIX**
   * Destinations: the one you just created
   * Members: the follower clusters whose switches should export
   
   Save the group.
3. On the collector, check that records arrive: `sudo tcpdump -ni any udp port 4739`, and in Splunk `index=hypershield_flow | head 10`.

goflow2 can decode a record only after it has received the template for it, so expect template errors in its log after a restart, until each DPU has resent its templates. IPFIX over UDP requires exporters to resend their templates periodically (RFC 7011, section 8.4). The interval is set on the exporter.

### Policy logs (syslog) to Splunk

1. Run a syslog receiver that sends to Splunk. [Splunk Connect for Syslog (SC4S)](https://splunk.github.io/splunk-connect-for-syslog/main/gettingstarted/podman-systemd-general/) is Splunk's syslog container: it receives syslog and sends it to Splunk through the HTTP Event Collector (HEC), and runs on Podman or Docker. A syslog server that writes files for a universal forwarder also works. A UDP input on Splunk itself is fine for a lab.
2. In Timescape, create a telemetry destination: Type **Syslog**, Protocol **UDP** or **TCP**, and the receiver's host and port. The SC4S documentation advises UDP unless a message does not fit in one UDP packet.
3. Create a logging group of type **Syslog** with that destination and the same follower clusters.
4. Store the records in the index you set on the app's Setup page (default `hypershield`).
5. Check that the map can read them:
   ```
   index=hypershield "[FWPOLICY]" | table _time src_vrf src_ip dst_ip dst_port protocol decision policy
   ```
   The map reads these field names, and relies on Splunk's automatic key=value field extraction to produce them. The Hypershield guide does not document the syslog message format. If the columns are empty, add search-time field extractions for your syslog source type.

### Before you turn it on

* Where management traffic and data share a steered VRF, the DPU default deny also applies to the export traffic. The guide lists syslog and IPFIX export among the management flows that need allow rules.
* The guide warns that an older, statically named `smartswitch-log-config` or `smartswitch-flow-export-config` ConfigMap on a follower can stop the Timescape configuration from reaching switches. Its fix: remove the obsolete ConfigMap, reapply the telemetry configuration and check delivery.
* IPFIX covers only traffic the DPU inspects. Traffic switched inside one subnet does not reach it.

## Use the map

* **Application, VRF and time range.** The map opens on All applications, and goes back to it when you change the VRF or when the application you picked has no rows in a new search. The Application list ranks applications by their number of groups. A wider time range catches weekly and monthly jobs; see [Time ranges of 30 days and more](#time-ranges-of-30-days-and-more).
* **Source prefixes, Destination prefixes and Direction.** Narrow the map inside the VRF; see [Prefixes inside a VRF](#prefixes-inside-a-vrf).
* **Row limit.** The most rows the map search returns: 5,000 (the default), 10,000, 25,000 or 50,000. Splunk's REST API returns at most 50,000 result rows by default (`maxresultrows` in the `[restapi]` stanza of `limits.conf`), so the list stops there.
* **Submit.** Changing an input does not search. Press Submit, or Enter in a prefix box, and the map searches once with all the inputs. When the page opens it searches once on its own. A yellow line over the map says when the inputs differ from the ones the map shows. While a search runs, a banner over the map names the VRF, the prefixes and the row limit, with Splunk's percent done and the seconds so far, and the map under it is dimmed.
* **Group view and Host view.** Group view draws one box per NOG. Hosts outside any NOG are grouped the way the Policy tab proposes NOGs for them: hosts with exactly the same dependencies share one dashed Proposed NOG box, named as the Policy tab names it. The others share one dashed box per /24 (IPv4) or /64 (IPv6) when two or more are in it. A host alone in its /24 keeps its own box, under its NetBox name or its IP. Click a dashed box to list its hosts. Host view draws every host.
* **Large views.** A view with more than 1,500 boxes or 3,000 lines is not drawn until you press Draw anyway. In Splunk Web 10.6.2.5, in the Chromium-based browser of the Claude desktop app on a Mac, scrolling a map of 1,000 boxes took about 0.5 seconds, 2,000 boxes 2.3 seconds and 3,000 boxes 5.9 seconds, and 50,000 boxes kept the page busy for more than a minute. Group view, one application or narrower prefixes bring a view under the limit. The Policy tab still uses every row.
* **Tiers.** NOG names are read as `<application>-<tier>`, for example `billing-app-lb` or `billing-db-servers`. The tier sets the leftmost column a group can take, and a group is always drawn to the right of the groups that call it:

  | Column | Tier suffixes |
  |---|---|
  | Clients | `users`, `clients`, `admins`, `quarantine`, `partner-<name>` |
  | Load balancers | `lb`, `app-lb`, `web` |
  | Application | `app`, `app-servers`, `app-subnet`, `api` |
  | Database load balancers | `db-lb` |
  | Databases | `db`, `db-servers`, `db-subnet` |
  | A row underneath, shared by all tiers | `common-services`, `shared`, `dns`, `ntp`, `internet`, `world` |

  `vms` and `vrf-any` also mark the application but set no column. For names that don't follow the pattern, add `nog,app,tier` lines on the Setup page under Application and tier overrides. The Policy tab prints these lines for its proposed NOGs, such as `invoice-clients-2,invoice,users`. Paste them there, so that each new group stays with its application on the map once it exists.
* **Lines.** Colour shows the DPU verdict: permit, policy log only, deny or dropped, or no policy log. Line width shows the number of distinct host pairs. A loop on a group is traffic between hosts of that group, such as database replication.
* **Details panel.** Click a node or a line to see members, ports, flows and the matched policy. Hover a node to trace what it talks to. The × in the panel's corner or the Hide details button hides the panel, and the map takes the full width. Show details brings it back. A click on a node or a line also brings it back, for that page only. Your browser remembers the choice you make with the button or the ×.
* **Download.** SVG and PNG save the map as it is drawn, without the fading around a selected node. The PNG is twice the screen size, up to 8,000 pixels a side. The file name and the title inside the file name the application, VRF and time range of the map on screen, and the title names the prefixes when they are set. A view that is not drawn has nothing to save, and the status line says so. Policy YAML opens the Policy tab and downloads the policy: the application's, or with All applications the policy for the map's VRF and prefixes. If the saved draft cannot be read, for example while the KV store is down, the tab opens first and shows why, and Download YAML there saves the file.
* **PDF report.** One PDF with the map and its policy, from the button on the map toolbar or in the Policy tab. With All applications, the policy is the one for the map's VRF and prefixes. The app writes the file in the browser, on US Letter landscape pages:
  * Page 1: the map at twice screen size, the legend, and a list of the sections with their page numbers.
  * Then the policy: its summary and any problems with the draft or the NOG lookup, the checks, the rules table with every port and the catch-all row, and the proposed NOGs with their hosts.
  * An appendix with the YAML request body, as Download YAML saves it.

  A view too large to draw gives a report without the map picture, and a note on page 1 says why. The map is a picture in the file. The text uses the PDF's built-in Helvetica and Courier fonts, so characters outside Western European ones print as "?". NOG names are Kubernetes names, so they are not affected.
* **Print.** **Export ‣ Print** prints the map on the first landscape page, in the screen colours, and the Policy tab after it, with every port, all the checks and the catch-all row once at the end. With All applications selected before the policy for the VRF and prefixes is opened, or while the policy is still loading, only the tab on screen prints. Save as PDF in the browser's print dialog gives a PDF in the screen's look. **Export ‣ Export PDF** produces an empty page for this dashboard; see [Caveats](#caveats).

![The map with the Details panel hidden](docs/screenshots/live-02-map-details-hidden.png)

The first two pages of a PDF report from Splunk 10.6.2.5:

![PDF report, page 1: the map, legend and contents](docs/screenshots/live-06-pdf-report-map.png)
![PDF report, page 2: the policy summary, checks and rules](docs/screenshots/live-07-pdf-report-policy.png)

Page 1 of a report from a map narrowed to prefixes, with the prefixes under the title:

![PDF report from a narrowed map](docs/screenshots/live-11-prefixes-pdf.png)

### Prefixes inside a VRF

Three inputs next to the VRF narrow the map inside it:

| Input | What it takes |
|---|---|
| Source prefixes | Prefixes or single addresses for the side that opens the connection (the client), IPv4 or IPv6, separated by commas or spaces. Up to 100. Empty means any address |
| Destination prefixes | The same, for the side that accepts the connection (the server) |
| Direction | Source to destination keeps traffic from a source prefix to a destination prefix. Both directions also keeps the traffic that runs the other way |

* Put `!` in front of a prefix to leave it out. `10.20.0.0/16, !10.20.9.0/24` is the /16 without its .9 subnet. A field with only `!` entries means any address except those.
* Source `10.20.0.0/16` with Destination empty and Both directions shows everything in and out of that subnet. With both fields filled, Both directions shows the traffic between the two sets either way.
* A single address counts as /32 or /128. An entry with host bits set, such as `10.20.2.21/16`, is read as `10.20.0.0/16`. The line under the toolbar says so, and names entries that add nothing because a wider entry already covers them.
* Every entry is checked in the browser before the search runs. A wrong entry, such as `10.1.0.0/33` or a host name, stops the map with a message that names it, and no map search runs until it is fixed.
* The map shows All applications until you pick one, so hosts in no NOG show too. With All applications, the Policy tab builds a policy for the prefixes themselves; see [A policy for a VRF and its prefixes](#a-policy-for-a-vrf-and-its-prefixes).
* The prefixes are part of the page URL, like the VRF and the time range, so a bookmark or a shared link opens the same map.
* The map header, the print, the SVG and PNG title, the PDF report and the Policy tab all name the prefixes. An application's policy built from a narrowed map gets a warning that dependencies outside the prefixes are missing, and its YAML header comment lists them.

Splunk does the matching with `cidrmatch`, which handles IPv4 and IPv6 ([Comparison and Conditional functions](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.0/evaluation-functions/comparison-and-conditional-functions)). The filter runs after the flows are grouped by host pair and before the NOG and NetBox lookups. A narrow scope therefore also speeds up the search, and the row limit counts only the rows inside it.

![Source prefixes 10.20.0.0/16 with Both directions, Last 30 days, on Splunk 10.6.2.5. The two hosts outside any NOG with the same dependencies share the dashed Proposed NOG box at the bottom left](docs/screenshots/live-08-prefixes-map.png)
![A destination entry that is not a prefix stops the map before any search](docs/screenshots/live-09-prefixes-error.png)
![A policy built from a narrowed map, with the warning and the prefixes in the status line](docs/screenshots/live-10-prefixes-policy.png)

### Time ranges of 30 days and more

The Time input sets the range, and any preset or custom range works, including Last 30 days and longer. The 15 minutes in "15-minute edge summary" is how often the summary search runs and the size of its buckets. The map adds up every bucket in the range you pick.

* **IPFIX history** comes from the edge summary in `index=hypershield_adm`, which keeps one year. Raw IPFIX in `index=hypershield_flow` keeps 14 days.
* **The summary starts when the app starts summarizing.** To fill the days before that from raw IPFIX that is still in `hypershield_flow`, run the summary search once over those days. In the Search app, in the Hypershield ADM app context, find where the summary starts:
  ```
  | tstats min(_time) AS first WHERE index=hypershield_adm source=hs_adm_edges | eval first=strftime(first, "%F %T")
  ```
  Then set the time picker to a custom range that ends exactly at that time, and run:
  ```
  | savedsearch "Hypershield ADM - 15m edge summary"
  ```
  A time range other than All time replaces the saved search's own range ([savedsearch](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.6/search-commands/savedsearch)). Run each range once: running it twice counts those flows twice. Splunk's `fill_summary_index.py` is meant for searches with a summary index action, and this search writes with `collect`, so it has not been used here.
* **DPU policy logs** are read from their index at search time, so their history is that index's retention.
* **No subsearch limits.** 1.1.0 read the policy logs through an `append` subsearch, which Splunk stops at 50,000 rows and 60 seconds by default ([append](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.0/search-commands/append)). 1.2.0 reads both sources in one search pass. On Splunk 10.6.2.5, a test VRF with 65,000 policy-log flows over 30 days came back complete in 9.6 seconds; 1.1.0 returned 50,000 of them in 16.1 seconds.
* **The row limit** is the one a busy VRF over 30 days reaches first. Raise it from 5,000 to 10,000, 25,000 or 50,000 with the Row limit input. On Splunk 10.6.2.5 the test VRF with 65,000 flows returned 50,000 rows in a 10.8-second search, and Group view drew them as two boxes, since the 50,000 hosts outside any NOG all had the same dependency. The line under the map's toolbar says when the search stopped at the limit, and the Policy tab warns. Past 50,000 rows, narrow the prefixes, pick one VRF or shorten the range.

![50,000 rows of the test VRF in Group view on Splunk 10.6.2.5: 50,000 hosts outside any NOG with the same dependency in one Proposed NOG box](docs/screenshots/live-13-grouped-50k.png)
![Host view of the same rows: 50,001 boxes, over the drawing limit, wait for Draw anyway](docs/screenshots/live-14-draw-limit.png)

## Build a policy

Pick an application, a VRF and a time range on ADM Map, then open the Policy tab. With All applications, the tab offers a policy for the map's VRF and prefixes instead; see [A policy for a VRF and its prefixes](#a-policy-for-a-vrf-and-its-prefixes). Choose a time range long enough to catch weekly and monthly jobs such as backups, since a dependency that never ran in the range gets no rule. If the map is narrowed to prefixes, an application's rules cover only the flows inside them, and a check says so; clear the prefixes and rebuild to cover the whole VRF.

![The Policy tab in Splunk 10.6.2.5](docs/screenshots/live-03-policy-tab.png)

How the rules are built:

* One allow rule per consumer NOG and provider NOG, with every port seen between them. Rules reference NOGs by name (`networkRefs`).
* Tiers of the application that call the same provider on the same ports share one rule. The access is the same as separate rules.
* Traffic between hosts of one group, such as database replication, becomes a rule from the group to itself.
* Rules come in tier order: users, lb, app, db-lb, db, shared services, Internet.
* Denied flows are left out. Tick Include denied flows to add them.
* Each port is its own `protoPorts` entry, because the guide's REST examples show single ports only. Its capacity table, though, recommends ranges such as 8000-9000 over many single ports (p.168), so check rules with many ports. If you type a range in the editor, it is expanded, up to 64 ports. ICMPv6 is written as `ICMP`. Protocols with no `protoPorts` form, such as VRRP, are left out and listed in the checks.
* Hosts in no NOG are grouped by what they talk to, and hosts with the same NetBox name stay together, as on the map. Each group becomes a proposed NOG of /32 or /128 prefixes, named after the application: `invoice-clients`, `invoice-shared`, `invoice-internet`. Hosts whose dependencies no other host shares go into one proposed NOG per /24 (IPv4) or /64 (IPv6) when two or more are in it, named after the subnet, such as `invoice-10-71-5-0-24`. Their dependencies differ, so each rule for such a group lets every host in it do what any one of them did. A check lists these groups. To keep hosts apart, put them in NOGs of their own in Hypershield, run the context refresh and rebuild. The capacity table recommends larger prefixes where they fit, such as one /24 instead of 256 /32s. Rename the groups in the Proposed network object groups section, and create them in Hypershield before you upload the policy; a name that an existing NOG, another proposed NOG or a rule already uses is refused.

The table follows the policy table in Hypershield and Secure Workload, with one difference. Hypershield has no rank or priority field, so the order of the rules is what counts. The guide calls a rule shadowed when an earlier, broader rule matches all of its traffic, so that it is never evaluated (p.192). Use the arrows to reorder a rule, the pencil to edit it, and the copy and bin icons to copy or delete it. The On box keeps a rule in the draft but out of the file. Grouped shows one row per rule and Ungrouped one row per port.

The last row, Catch-all, shows the Hypershield default: traffic that matches no rule is denied, and that default rule cannot be removed (p.187). Nothing is written to the file for it.

The checks run while you edit:

| Check | Level |
|---|---|
| Policy name, namespace and labels are valid Kubernetes values | Error |
| Every referenced NOG is in the NOG lookup or is a proposed NOG | Error |
| Two proposed NOGs share a name, or a proposed NOG has the name of a different existing NOG | Error |
| An earlier rule with the opposite action matches all of a rule's traffic, so the rule is never reached (p.192) | Error |
| A rule pairs an IPv4-only group with an IPv6-only group, which Hypershield leaves Pending (p.178) | Error |
| More than 4,096 rules (p.167) or a body over 1.5 MB (p.177) | Error |
| An earlier rule already covers a rule, or an earlier rule with the opposite action covers part of it | Warning |
| A referenced NOG is in another namespace than the policy | Warning |
| A destination port is 32768 or higher, which can be return traffic logged as a new flow | Warning |
| More than 1,000 rules, more than 64 ports in one rule, or the map search hit its row limit | Warning |
| An application's rules were built from a map narrowed to prefixes, so dependencies outside them are missing | Warning |
| A dependency uses only protocols with no `protoPorts` form, such as VRRP | Warning |
| The NOG lookup could not be read, so the reference, namespace and IPv4/IPv6 checks are off | Warning |
| NOGs to create first, proposed NOGs that now exist, proposed NOGs that group a /24 or /64 of hosts with different dependencies, denied flows left out, ICMPv6 written as ICMP, TCP or UDP records with no port | Note |

The checks do not cover the other capacity limits on p.167: source prefixes, destination groups and port combinations per policy.

**Drafts.** Save draft keeps the draft in the KV store, one per application and VRF, or one per VRF and prefix set for a policy built with All applications, with who saved it and when, and the prefixes it was built from. When the map shows other prefixes or the whole VRF, the status line says so. Everyone can open a draft; the admin, power and sc_admin roles can save and delete. Other users see the reason when Save fails.

**Versions.** Every saved draft has numbered versions, all with the same policy name:
* Save draft writes over the latest version.
* Save as new version keeps the latest version as it was, read-only, and saves your rules as the next number.
* The Version list opens an older version, read-only. Save draft is off there. Save as new version makes a copy of it the latest version.
* Delete removes the version you have open. With two or more versions it asks whether to delete that version or all of them. A deleted version's number is never used again, so a number always means the same rules.
* A draft saved by 1.2 counts as version 1.

When you reopen a draft, the tab lists the dependencies in the current map data that the draft does not allow:
* Proposed NOGs are compared by their hosts, not their names. A new host is listed even when a fresh build would give its group a name the draft already uses.
* Add them appends rules for them. A group whose name the draft uses for other hosts gets a new name.
* Ignore them keeps them out of the list for that draft, and Show them again brings them back.
* A proposed NOG created in Hypershield since then, with the same hosts, is recognised from the NOG lookup and left out of the NOG download.

If someone else saved the same draft after you opened it, Save asks before it replaces their version. Unsaved edits survive a switch to another application and back. Leaving the page with unsaved edits asks first.

Page numbers refer to the [Hypershield 10.0 user guide PDF](https://www.cisco.com/c/dam/en/us/td/docs/security/hypershield/v10-0-0/user-documentation/hypershield.pdf).

### A policy for a VRF and its prefixes

When nobody knows the applications yet, leave the Application list on All applications and open the Policy tab. It says "Build a policy from the VRF, prefixes and time range on the map, or choose one application in the Application list", with a button that names what the policy will cover, such as *Build policy for VRF prod, source 10.20.0.0/16, destination any, both directions*. Picking an application instead shows that application's policy, as before.

* The policy covers every dependency on the map: the VRF, the prefixes, the direction and the time range. Hosts inside the prefixes count as the policy's own hosts. Hosts outside them become client, shared-service or Internet groups by the direction of their traffic. With no prefixes, every group is named by its traffic.
* Sources that call the same provider on the same ports share one rule, whatever their application. The access is the same as separate rules, with fewer rules to stay under the per-policy limit.
* The names come from the map: the VRF and the first prefix, with `-and-2-more` when there are more. Source 10.20.0.0/16 in VRF prod gives the policy `prod-10-20-0-0-16-allow`, the label `scope=prod-10-20-0-0-16`, and proposed NOGs such as `prod-10-20-0-0-16-clients`. A whole VRF gives `prod-allow`. You can rename all of them in the tab.
* Each VRF and prefix set has its own draft. When one is saved, the button says *Open the saved policy for ...* with who saved it and when. Other prefixes, or the other direction, are another policy.
* The YAML header says the policy covers every dependency on the map in the VRF, and lists the prefixes. The prefixes are the subject of this policy, so the check that warns about narrowed maps does not apply to it.
* Policy YAML and PDF report on the map toolbar build or open this policy when the map shows All applications.
* A whole VRF can need more rules than one policy should hold. The checks warn above 1,000 rules and stop the export above 4,096 (p.167).

![The policy for VRF prod and source 10.20.0.0/16, built with All applications on Splunk 10.6.2.5](docs/screenshots/live-12-vrf-policy.png)

## Replay a policy against past flows

The Replay tab tests a policy on traffic Splunk has already recorded. It takes every host pair and port on the map, in its VRF, prefixes and time range, and decides each one with the policy's rules. Then it sets that beside what the DPU did. Run it before an upload to see what the policy would block.

![The Replay tab on Splunk 10.6.2.5. Version 3 of invoice-zero-trust would deny two host pairs on TCP 80 that the DPU allows today](docs/screenshots/live-15-replay-tab.png)

1. On ADM Map, set the VRF, the application or the prefixes, and the time range, and press Submit.
2. Open the Replay tab. Policy to replay lists the Policy tab's draft for those inputs, and every policy imported before.
3. Press Replay. The status line shows Splunk's progress, and Cancel stops the search.

Four tiles count the result in host pairs and ports, flows and bytes. A host pair seen on TCP 80 and on TCP 443 counts twice.

| Tile | The DPU today | This policy |
|---|---|---|
| Would be denied | Allowed | Denied |
| Would be allowed | Denied | Allowed |
| No change: allowed | Allowed | Allowed |
| No change: denied | Denied | Denied |

**Which flows are checked**
* The Policy tab's draft keeps its own scope: its application in its VRF or, for a policy built with All applications, its VRF and prefixes.
* An imported policy covers the application, or the VRF and prefixes, set on the map when you replay it.
* The Row limit does not apply. The replay reads every host pair and port in the time range.

**How a flow is decided**
* Rules are checked in order, and the first enabled rule that matches decides. A rule matches when the client is in one of its sources, the server is in one of its destinations, and the protocol and port are in its list. A rule with All traffic matches any protocol. ICMPv6 counts as ICMP, as in the export.
* A flow that no rule matches is denied, as the Hypershield default rule denies it (p.187).
* NOG members come from the NOG lookup as it is now, not as it was when the flow ran. The draft's proposed NOGs, or an import's NOG file, take precedence over the lookup. A NOG name found in neither holds no hosts, and the tab names it.
* The DPU today is Denied when the latest DPU policy log for the host pair and port says deny, or one of its flow records says dropped. Everything else counts as allowed, including traffic with flow records and no policy log.
* "First match decides" is how this app reads the guide's description of shadowed rules (p.192). The guide does not describe the matching algorithm itself.

**How it runs**
* The browser compiles the policy into three lookup files private to you, under `etc/users/<user>/hypershield_adm/lookups/` (`outputlookup create_context=user`). Then it starts one Splunk search over the data the map reads. No flow rows pass through the browser.
* A replay replaces the files of the previous replay on the same page, and deletes your replay files older than six hours.
* `outputlookup` needs the `output_file` capability, which Splunk's default user role has. Splunk lists `outputlookup` among its risky commands. The replay runs it through the REST API, not from a dashboard panel, and on Splunk 10.6.2.5 no risky-command warning appeared.
* Splunk keeps a replay's rows for four hours. After that the Policy tab still shows the counts, and Replay again lists the rows.
* Speed on Splunk 10.6.2.5, in an emulated x86 container on an Apple Silicon Mac: a replay of 1,000,000 host pairs and ports took 336 seconds. The map's own search over the same rows took 156 seconds, so the matching added about three minutes. On 10,000 of those rows, Splunk's decisions matched the tab's own rule engine on every row. Writing 42,413 lookup rows took about 2 seconds. An indexer tier will give different times.

### Review the results

Below the tiles, the tab lists the flows whose outcome would change, most flows first. Would be denied is at the top. Would be allowed follows, folded when it has more than 20 rows. Each row shows the consumer and the provider, the protocol and port, flows and bytes, first and last seen, the rule that decided it or Default deny, and what the DPU did. The filter matches names, addresses and ports, and runs in Splunk. A page holds 100 rows.

Each row offers what fits it:
* **Add to draft**, on a flow that only the default rule denies, opens the rule editor with the flow filled in: an allow rule from the consumer's group to the provider's group. A side with no NOG gets a proposed NOG for its address. The rule goes to the end of the policy.
* **Edit rule**, on a flow a rule decided, opens that rule in the editor.
* **Keep denied**, on a flow that would be denied, records that it should stay denied. The choice holds for every version of the draft: the next replay leaves the flow out of the list, Show kept denied brings it back, and Undo takes the choice back.

Changes go to the policy you replayed, and for the Policy tab's draft the Policy tab shows them too. Save as new version keeps them, and Replay again shows their effect. Download CSV saves the rows the list shows, in files of up to 50,000 rows, since Splunk's REST API returns at most 50,000 rows a request. Times in the CSV are UTC, to the minute. A flow record's time is the start of its 15-minute summary bucket.

The Policy tab shows the last replay of the version you have open:
* A line with when it ran, who ran it, the counts, and the buttons Open Replay tab and Replay again. A rule that matched no flow is named there and in the checks, as one you may not need. When the rules change after a replay, the line says so.
* A Last replay column with the flows each rule allowed or denied.

A replay of unsaved changes stays on the page and is not saved. When you save the changes as they were replayed, with Save draft or Save as new version, the replay is saved with that version.

![The Policy tab with the Last replay line and column, on Splunk 10.6.2.5](docs/screenshots/live-16-replay-policy-tab.png)

### Import a policy file

Import policy file reads a policy that this Splunk did not build, such as the body of an earlier upload or a policy written by hand.
* **Policy file.** YAML or JSON with the request body for `POST /api/hs/v1/policies`, as the Policy tab downloads it. A YAML stream or a list may hold other documents, but only one policy.
* **NOG file, optional.** The network object groups the policy names, as the Policy tab's NOG download writes them: one YAML document or one JSON array item per group. Without it, names resolve from the NOG lookup, and the dialog names the ones it cannot find.
* The import is saved in Splunk as a new draft with a name no saved policy has. A name in use gets `-2`, `-3` and so on, so an import never replaces a saved policy. Pick it again later in Policy to replay, add rules from its results, and keep them with Save as new version.
* It covers the application, or the VRF and prefixes, set on the map, and the dialog says which.
* YAML is read with js-yaml 3.15.1 and its failsafe schema, which keeps every value a string, so `12:30` and `yes` stay as written. The app checks each field itself. js-yaml 3.15.0 and later have the fix for CVE-2026-59869, a slow parse of chained merge keys.
* Importing needs write access to the drafts collection. Without it, the dialog says so and saves nothing.

![Importing a policy file and its NOG file](docs/screenshots/live-17-replay-import.png)

## Upload a policy to Hypershield

Download YAML sits in the Policy tab's top bar. The Export section at the bottom of the tab has every format:

| Download | Use |
|---|---|
| `<name>.json` | Request body for `POST /api/hs/v1/policies` |
| `<name>.yaml` | The same content as YAML, with a comment header |
| `<name>-nogs.json` | The proposed NOGs as a JSON array. Post each item to `/api/hs/v1/network-object-groups` |
| `<name>-nogs.yaml` | The same NOGs, one YAML document each |
| `<name>-rules.csv` | The rules table with evidence and check results |
| `adm-report-<application>-<vrf>-<date>.pdf` | The PDF report: the map and the policy in one file, to review or share |

The guide says to change policies and NOGs only through Timescape or its REST API, not with kubectl. The API takes JSON. A successful POST records the desired state, so check the deployment status afterwards.

```
TIMESCAPE_API=https://<timescape-host>/api/hs/v1
TOKEN=<OIDC token your deployment accepts, for a policy_manager or admin identity>

# 1. Proposed NOGs first. Each call prints the response, then the HTTP status.
#    409 means a NOG with that namespace and name exists.
jq -c '.[]' invoice-allow-nogs.json | while read -r nog; do
  curl -sS -w '\nHTTP %{http_code}\n' -X POST "$TIMESCAPE_API/network-object-groups" -H "Authorization: Bearer $TOKEN" \
    -H "Content-Type: application/json" -d "$nog"
done

# 2. The policy. HTTP 201 returns the policy, its Location and an ETag.
curl -sS -w '\nHTTP %{http_code}\n' -X POST "$TIMESCAPE_API/policies" -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/json" -d @invoice-allow.json

# 3. Deployment status: inSync, pending, outOfSync or unknown.
curl -sS "$TIMESCAPE_API/policies/hypershield/invoice-allow?includeStatus=true" -H "Authorization: Bearer $TOKEN"
```

To replace a policy that already exists, send `PUT /api/hs/v1/policies/<namespace>/<name>` with only the `labels` and `spec` from the file, and the ETag from a GET in an `If-Match` header. Without `If-Match` the API returns HTTP 428. HTTP 412 means someone changed the policy in between.

Before you rely on the allow-list:

* Order matters. A broad rule that matches the same traffic first, such as a VRF-wide `0.0.0.0/0` allow, makes the narrower application rules ineffective (p.18, p.192). The guide does not say how separate policies are ordered against each other.
* In a shared VRF the DPU default deny also covers management traffic. Keep allow rules for the follower-to-switch channel, syslog and IPFIX export, DNS, Timescape and the OIDC provider (p.28). This app's own IPFIX and syslog feeds are on that list.
* The guide shows the REST body and refers to the Timescape public API reference for the complete contract (p.183). That reference was not available for this build. Two details come from outside the guide: proposed NOGs carry their VRF as `spec.virtualNetwork.vrfs`, the field the context refresh reads from the NOG API, and ICMPv6 is written as `ICMP`. Compare one export with a policy and a NOG from your own Timescape before the first upload.

## Scale out ingestion

The pipeline has three places to scale: the collectors that receive IPFIX, the forwarders that send their files to Splunk, and the syslog path. Measure your record rate first. A short `tcpdump` capture on the collector port, or the event count of `index=hypershield_flow` per minute, gives the numbers to plan with.

### More capacity on one collector

* **More sockets.** goflow2 can open several sockets on one port: `-listen 'netflow://0.0.0.0:4739?count=4'`. To use it, add `?count=4` to the `-listen` value in `/etc/systemd/system/hs-goflow2.service`, then run `sudo systemctl daemon-reload && sudo systemctl restart hs-goflow2`. For the container, change the `-listen=` line in `docker-compose.yml` and run `docker compose up -d`. The kernel spreads the packets across the sockets by a hash of source and destination address and port, so one exporter's packets all land on the same socket.
* **Bigger receive buffers.** UDP drops packets when the receive buffer is full. Check with `netstat -su` and look at the receive buffer errors. To raise the limits, for example:
  ```
  sudo sysctl -w net.core.rmem_max=33554432 net.core.rmem_default=33554432
  ```
  Make it permanent in `/etc/sysctl.d/`. In goflow2 issue #152 about UDP drops, a project member suggested a larger `net.core.rmem_max`, checking the sockets with `ss -ulpn`, a higher `count`, and scaling out, for example with ECMP. The issue was closed without a confirmed fix.
* **Watch it.** goflow2 exposes Prometheus metrics.

### More collectors

IPFIX templates belong to one exporter: a Template ID is unique only within the transport session and observation domain that sent it (RFC 7011, section 3.4.1). A collector that receives an exporter's data but not its templates cannot decode it. So keep each DPU on one collector:

* **Split by logging group (no load balancer).** Create one telemetry destination per collector host. Then create one IPFIX logging group per set of follower clusters, each with its own destination. Logging groups are assigned per follower cluster, so this spreads the switches across collectors.
* **Or put a UDP load balancer in front.** It must hash on the source address, so each exporter always reaches the same collector, and it must not rewrite the source address. goflow2 records the packet's source address as `sampler_address`, which the app keeps as the DPU that saw the flow. ECMP routing to several collectors works the same way, as long as the hash keeps each exporter on one collector.

Each collector host runs a universal forwarder with the app's file monitor. A forwarder spreads its data across the indexers in its `outputs.conf` server list, switching every 30 seconds by default (`autoLBFrequency`). `autoLBVolume` switches by volume instead.

### Beyond files

The goflow2 README advises its JSON format only for small volumes, and recommends Kafka and protobuf for a larger production setting. The app parses goflow2 JSON lines as source type `hs:ipfix:json`. To keep that parsing, have goflow2 write JSON to Kafka:
```
goflow2 -listen 'netflow://0.0.0.0:4739?count=4' -mapping /etc/goflow2/mapping.yaml -format=json \
  -transport=kafka -transport.kafka.brokers=<broker:9092> -transport.kafka.topic=hypershield-flows
```
Then send the topic to Splunk with Splunk Connect for Kafka:

| Setting | Value | Why |
|---|---|---|
| `splunk.indexes` | `hypershield_flow` | The index the edge summary reads |
| `splunk.sourcetypes` | `hs:ipfix:json` | The app's parsing for goflow2 JSON |
| `splunk.hec.raw` | `true` | The raw HEC endpoint runs the full parsing pipeline, so the source type's line breaking and timestamp rules apply |
| `splunk.hec.raw.line.breaker` | a newline (`"\n"` in the connector's JSON configuration) | The connector appends it to every Kafka record, and the source type breaks events on newlines |
| `splunk.hec.uri` | the HEC URIs of your indexers | The connector spreads the data across them round robin |

Protobuf would need a consumer that turns the records into the same JSON fields first. None of this has been tested with the app.

### Syslog at scale

The SC4S documentation recommends no load balancer between the syslog sources and SC4S. For HA it recommends multi-node clustering of the container environment. Behind SC4S, it recommends HEC endpoints on the indexers, not on heavy forwarders, behind a load balancer set to HTTPS round robin without sticky sessions. SC4S's own load balancing across HEC endpoints is an option with 10 or fewer indexers whose HEC is used only for syslog.

### Splunk searches and retention

* The edge summary search runs every 15 minutes over the previous 15 minutes of `index=hypershield_flow`. If it starts to run long, check its run time in the Job Inspector and add search capacity.
* The map reads the summary and the raw policy logs in one search pass, and stops at its row limit, 5,000 rows unless you raise it to as many as 50,000. With more, narrow the prefixes, pick a VRF or use a shorter time range.
* Retention is 14 days for `hypershield_flow` and one year for `hypershield_adm`, set in the app's `indexes.conf`. Change it in `local/indexes.conf` on the indexers.

## Caveats

**Hypershield policy export**
* The export follows the REST examples in the Hypershield 10.0 guide. The full API reference was not available, so `spec.virtualNetwork.vrfs` on proposed NOGs and `ICMP` for ICMPv6 are unconfirmed. Compare one export with your Timescape before the first upload.
* Each port is a separate `protoPorts` entry, and proposed NOGs use one /32 or /128 per host. The guide recommends ranges and larger prefixes to save capacity. The checks cover the rule count and body size, not the other capacity limits on p.167.
* "First match decides" is inferred from the guide's description of shadowed rules. The guide does not describe the matching algorithm, or how separate policies are ordered.
* The tab reads the NOG lookup once per page load. Reload the page after a context refresh.

**Data**
* A dependency that did not run in the time range gets no rule.
* IPFIX covers only traffic the DPU inspects. Some DPU builds do not export the VRF name, and then proposed NOGs have no VRF scope.
* The map search stops at its row limit, at most 50,000 rows, and the line under its toolbar says when. Which rows are left out past the limit follows Splunk's result order, not traffic volume.
* A view with more than 1,500 boxes or 3,000 lines is drawn only on request. The limits come from timing in one Chromium-based browser on a Mac; other browsers and machines will differ.
* Enter submits from the two prefix boxes only. The other inputs wait for the Submit button, as Splunk forms do.
* The prefix fields take addresses and prefixes, not NOG or host names.
* The demo data has no DPU policy logs.

**Replay**
* A replay judges past flows with today's NOG members. A host that joined or left a group during the time range is judged by the group it is in now.
* The DPU today counts traffic with no policy log as allowed, unless a flow record says dropped. Without DPU policy logs in Splunk, almost every flow counts as allowed today.
* The replay checks one policy on its own. It does not model other policies on the same VRF, or how Hypershield orders separate policies, which the guide does not describe.
* The replay time on the Replay tab and the Policy tab is in your browser's time zone. The flow range is in Splunk's time zone, as on the map. Both carry their offset from UTC.
* The CSV links of one list stop at 40 files, 2,000,000 rows.

**Splunk**
* **Export ‣ Export PDF** produces an empty page for ADM Map. Splunk generates that PDF on the server without the dashboard's JavaScript. Its PDF generation does not support forms, the dark theme or custom visualizations, and ADM Map is a dark-theme form drawn by its own JavaScript. Splunk also lists PDF export from classic Simple XML dashboards as deprecated since 9.4.0. Use the app's **PDF report** button, or **Export ‣ Print**, instead. Schedule PDF Delivery uses the same server-side PDF generation.
* The dashboard is classic Simple XML with custom JavaScript, which Dashboard Studio does not run.
* In 1.1.0, a crafted link to ADM Map could add SPL to the map search through the VRF value, and the search ran as whoever opened the link. 1.2.0 checks the VRF and the prefix fields before they reach the search, and the macros check them again. Upgrade 1.1.0 installations.
* Run `` `hs_adm_pairs(...)` `` without a leading pipe. Splunk adds `search` in front of it.
* Splunk Cloud installs the app only after vetting. AppInspect 4.4.1 reports no failures for 1.3.0 with the cloud, private_victoria and private_classic tags; [TESTING.md](TESTING.md#appinspect) has the results of each release. The app has not been run on a Splunk Cloud stack.
* Tested on Splunk 10.6.2.5. Other versions in the requirements have not been tested.
* The context refresh was tested on Python 3.13; 3.14 has not been tested.
* Browsers tested: Chromium and the browser built into the Claude desktop app. Firefox and Safari have not been tested.

**Demo**
* On Apple Silicon the Splunk image runs under emulation and starts slowly. The KV store worked in the test run.

## Troubleshooting

| Symptom | Check |
|---|---|
| No IPFIX records | `systemctl status hs-goflow2` and `tcpdump -ni any udp port 4739` on the collector. Check that the destination is in an IPFIX logging group with the right follower clusters |
| goflow2 logs "template error" | Normal after the collector starts, until each DPU has resent its templates |
| Map is empty | The edge summary runs at minute 1, 16, 31 and 46. Check `index=hypershield_adm source=hs_adm_edges` |
| Groups show as bare IPs | Look at the Context refresh log on the Setup page for an error |
| A hop is missing | IPFIX only covers traffic the DPU inspects. Traffic switched inside one subnet does not reach the DPU |
| VRF field is empty | The switch runs a DPU build that does not export the VRF name. Upgrade the DPU firmware. Proposed NOGs then have no VRF scope, and the checks say so |
| No policy names on the map | Run the `[FWPOLICY]` search under [Policy logs](#policy-logs-syslog-to-splunk) and check the syslog index on the Setup page |
| Splunk keeps showing "App configuration" after Setup | Fixed in 1.1.0. In 1.0.0 one REST call of the Setup page failed on Splunk 10.6 |
| Export PDF gives an empty page | Splunk cannot render this dashboard as a PDF. Use the PDF report button on the map toolbar or in the Policy tab, or Export ‣ Print and Save as PDF |
| PDF report says the policy is still loading | The draft or the NOG lookup was still being read. Press PDF report again a moment later |
| Policy tab says the NOG lookup is empty | Set a NOG source on the Setup page and press Save and refresh now. Until then every reference shows as missing |
| A rule says there is no network object group with that name | The name is not in the NOG lookup. Correct it, create the NOG in Hypershield, or run the context refresh |
| Policy tab says the NOG lookup could not be read | The reference, namespace and IPv4/IPv6 checks are off until it can. Run Save and refresh now on the Setup page, and check that the `hs_nog_members` lookup exists |
| Policy tab says the map search failed | The tab builds only from a search that succeeded. The map's status line shows the failure; change the time range or the inputs to run it again |
| The map says it is not searching | An input above the map is not valid, and the message names it. Fix the entry or clear the field |
| The map says the search stopped at its row limit | Raise the Row limit, up to 50,000, or narrow the prefixes, pick one VRF or shorten the time range |
| Nothing happens after typing a prefix | Press Submit, or Enter in the prefix box. The yellow line over the map says when the inputs have not been submitted |
| The map says "This view has ... boxes" instead of a map | The view has more than 1,500 boxes or 3,000 lines. Use Group view, pick one application or narrow the prefixes, or press Draw anyway |
| Two hosts I expected apart share one dashed box | They are outside any NOG, and either have exactly the same dependencies or share a /24 or /64. Put them in NOGs in Hypershield and run the context refresh |
| The Policy tab asks to build a policy for the VRF | The map shows All applications. Press the button, or pick one application |
| A range of weeks shows only the last few days | The summary holds data from when the app started summarizing. Fill the days before that; see [Time ranges of 30 days and more](#time-ranges-of-30-days-and-more) |
| `` \| `hs_adm_pairs(...)` `` fails with "Missing a search command before '('" | Drop the leading pipe. Splunk adds `search` in front of the macro |
| Drafts are unavailable | The KV store is down. Run `$SPLUNK_HOME/bin/splunk show kvstore-status`. The tab reads the draft again when you open the tab again or come back to the application |
| Policy tab says the collection `hs_adm_policy_drafts` does not exist | Splunk has not created it from the app's `collections.conf` yet. Restart Splunk after installing or upgrading the app |
| Save says it needs write access | Give the role write permission on the `hs_adm_policy_drafts` collection, or save as an admin, power or sc_admin user |
| The policy has fewer rules than the map has lines | Lines from several tiers to one service merge into one rule, denied flows are left out, and protocols without a `protoPorts` form are listed in the checks |
| The Replay tab could not write the replay's lookup files | The role needs the `output_file` capability, which Splunk's default user role has |
| The replay summary was not saved, or Keep denied fails | The role cannot write to the `hs_adm_replays` collection. Give it write permission there, or replay as an admin, power or sc_admin user. The replay itself still runs and lists its results |
| An imported policy cannot be saved | The role cannot write to the `hs_adm_policy_drafts` collection. Same fix as for Save |
| The review list says the replay's rows are no longer in Splunk | Splunk keeps them for four hours. Press Replay again |
| The Replay tab says a NOG matches no hosts | The name is in neither the NOG lookup nor the draft's proposed NOGs or the imported NOG file. Add the NOG file to the import, or create the NOG in Hypershield and run the context refresh |
| The Last replay line says the draft changed after the replay | The rules changed since. Press Replay again to update the counts |

## Objects the app creates

| Object | Name |
|---|---|
| Indexes | `hypershield_flow` (raw IPFIX, 14 days), `hypershield_adm` (edge summary and refresh log, 1 year) |
| Source types | `hs:ipfix:json`, `hs:adm:refresh` |
| Scheduled search | `Hypershield ADM - 15m edge summary` |
| Macros | `hs_adm_flow_index`, `hs_adm_summary_index`, `hs_adm_policy_logs`, `hs_adm_enrich`, `hs_adm_pairs(1)` (the whole VRF), `hs_adm_pairs(4)` (VRF, source prefixes, destination prefixes, direction), `hs_adm_scope(3)`, `hs_adm_in(2)` |
| Lookups | `hs_nog_members` (with a namespace column since 1.1.0), `hs_ip_names`, `hs_app_map` (created and rebuilt by the context refresh, kept across upgrades), and `hs_adm_policy_drafts` and `hs_adm_replays` over the KV store |
| KV store collections | `hs_adm_policy_drafts`: one draft per application and VRF, or per VRF and prefix set (`_key` `s.<vrf>.<hash>`, with `kind`, `scope_key` and `scope` fields), and imported policies (`_key` `i.<time>.<random>`, `kind` `import`). The latest version keeps the draft's key, and each older version is a copy under `<key>~<version>`. `hs_adm_replays`: the last replay of each draft version (`_key` `r.<draft key>~<version>`) and the flows kept denied (`k.<hash>`). Both are read for everyone, write for admin, power and sc_admin |
| Replay lookup files | Private to the user who replays, in `etc/users/<user>/hypershield_adm/lookups/`: `hs_adm_replay_<page>_m.csv`, `_p.csv` and `_k.csv`. Replaced at the next replay on the same page, and deleted after six hours |
| Inputs | File monitor on `/var/log/goflow2/flows.json`, scripted input `hs_adm_refresh.py` |
| Settings | `hs_adm.conf`, replicated across a search head cluster by `server.conf` |

## Build and test

```
./build.sh                                        # dist/hypershield_adm-<version>.tgz, dist/hs-goflow2-1.0.2.tgz, SHA256SUMS
node --test test/unit/core.test.js                # policy logic
node --test test/unit/pdf.test.js                 # the PDF writer, read back with qpdf and poppler
python3 -I -B test/unit/test_refresh.py           # context refresh
node --expose-internals test/unit/es5check.js     # the dashboard scripts stay ES5
node test/e2e/policy_e2e.js                       # map and Policy tab in a browser
node test/e2e/edge_e2e.js                         # failure paths
node test/e2e/fallback_e2e.js                     # the map still works if the Policy tab cannot load
node test/e2e/scope_e2e.js                        # prefix inputs, Submit, row limit, grouping, draw limit, VRF policy, exports
node test/e2e/replay_e2e.js                       # Replay tab: replay, review, import, versions, a user without write access
```

`build.sh` needs GNU tar for reproducible archives. On macOS, install it with `brew install gnu-tar`, and the script uses `gtar`.

The tests need Node 18 or later and Python 3 with PyYAML and jsonschema, and the PDF tests need qpdf and poppler's `pdfinfo`, `pdftotext` and `pdfimages`. The browser tests also need Playwright with Chromium (`npm install`, then `npx playwright install chromium`) and poppler's `pdfinfo` and `pdftotext`. `npm test` runs the unit tests and `npm run test:browser` the browser tests. These run the dashboard in a harness that imitates Splunk Web's dashboard JavaScript (see `test/harness/README.md`), and write screenshots, downloads and PDFs to `test/out/`. [TESTING.md](TESTING.md) has the results, including the live run on Splunk 10.6.2.5 and AppInspect.

## License

Copyright (c) 2026 Cisco and/or its affiliates.

This is Cisco Sample Code, licensed under the [Cisco Sample Code License, Version 1.1](https://developer.cisco.com/docs/licenses). The full text is in [LICENSE](LICENSE), and `hypershield_adm/` and `hs-goflow2/` each carry a copy, so a downloaded package has its license with it. Every source file carries Cisco's copyright and license header at the top.

It is not an open source license. A short summary, where the license text decides:
* You may copy, modify and redistribute the code solely for use with Cisco products and services, and not on its own or to replicate or compete with a Cisco product or service.
* Cisco keeps ownership of the code.
* Cisco TAC does not support it, and it is not tested for quality or performance.

The app bundles js-yaml 3.15.1 as `hypershield_adm/appserver/static/js-yaml.js`. It keeps its own MIT License, and has one change to its module wrapper; `hypershield_adm/THIRD-PARTY-NOTICES.txt` has the license and the details.

goflow2, which `hs-goflow2/install.sh` downloads and the container option pulls as an image, is a separate project under the BSD 3-Clause License and is not part of this repository.

## Sources

* Cisco Hypershield 10.0 user guide: [HTML](https://www.cisco.com/c/dam/en/us/td/docs/security/hypershield/v10-0-0/user-documentation/hypershield.html) and [PDF](https://www.cisco.com/c/dam/en/us/td/docs/security/hypershield/v10-0-0/user-documentation/hypershield.pdf). Pages used: Logging and observability, Manage telemetry destinations, Manage logging groups, VRF management traffic, Security policies (Evaluation and rule order), Manage security policies, Manage network objects, and the capacity and glossary pages cited by page number.
* goflow2: [README](https://github.com/netsampler/goflow2) and [issue #152 on UDP drops](https://www.github.com/netsampler/goflow2/issues/152).
* [RFC 7011, IPFIX protocol](https://www.rfc-editor.org/rfc/rfc7011): sections 3.4.1, 8.4 and 9.3.
* Vincent Bernat, [Using eBPF to load-balance traffic across UDP sockets with Go](https://vincent.bernat.ch/en/blog/2026-reuseport-ebpf-go) (January 2026), on how `SO_REUSEPORT` hashing keeps one exporter on one socket.
* Simple XML and the Splunk Web Framework: [Simple XML Reference](https://help.splunk.com/en/splunk-cloud-platform/create-dashboards-and-reports/simple-xml-dashboards/10.0.2503/simple-xml-reference), and the Splunk Community answers on [the dropdown's showClearButton element](https://answers.splunk.com/answers/135307/remove-x-button-from-dropdown-in-simple-xml.html) and on [search managers that respect the Submit button](https://community.splunk.com/t5/All-Apps-and-Add-ons/In-HTML-Dashboards-can-token-forwarding-be-used-with-a-submit/m-p/263605) (`tokenNamespace: "submitted"`).
* Splunk search reference: [Comparison and Conditional functions](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.0/evaluation-functions/comparison-and-conditional-functions) (`cidrmatch` with IPv4 and IPv6), [Multivalue eval functions](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.0/evaluation-functions/multivalue-eval-functions) (`mvmap` with another field), [append](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.0/search-commands/append) (subsearch limits), [savedsearch](https://help.splunk.com/en/splunk-enterprise/spl-search-reference/10.6/search-commands/savedsearch) (time range override), [macros.conf](https://help.splunk.com/en/splunk-enterprise/administer/admin-manual/10.0/configuration-file-reference/10.0.10-configuration-file-reference/macros.conf) (`validation` and `errormsg`) and [Manage summary index gaps](https://help.splunk.com/en/splunk-enterprise/manage-knowledge-objects/knowledge-management-manual/10.6/use-data-summaries-to-accelerate-searches/manage-summary-index-gaps).
* Splunk documentation: [Set up load balancing](https://help.splunk.com/en/data-management/forward-data/forwarding-and-receiving-data/10.6/perform-advanced-configuration/set-up-load-balancing) for forwarders, [Deploy and run Splunk Enterprise inside a Docker container](https://help.splunk.com/en/splunk-enterprise/get-started/install-and-upgrade/10.6/install-splunk-enterprise-in-virtual-and-containerized-environments/deploy-and-run-splunk-enterprise-inside-a-docker-container), [Generate dashboard PDFs](https://help.splunk.com/en/splunk-enterprise/create-dashboards-and-reports/simple-xml-dashboards/10.6/manage-and-share-dashboards/generate-dashboard-pdfs), [Specify Python compatibility](https://dev.splunk.com/enterprise/docs/developapps/python-compatibility/specify-python-compatibility) and [Data ingestion parameters for Splunk Connect for Kafka](https://help.splunk.com/en/data-management/integrate-data-with-add-ons/splunk-connect-for-kafka/2.2/overview/data-ingestion-parameters-for-splunk-connect-for-kafka).
* Splunk Community: [Note about how HEC events are parsed based on the endpoint](https://community.splunk.com/t5/Getting-Data-In/Note-about-how-HEC-events-are-parsed-based-on-the-Endpoint/m-p/762318), on the raw and event endpoints.
* Splunk Connect for Syslog: [Podman and systemd setup](https://splunk-connect-for-syslog.readthedocs.io/en/main/gettingstarted/podman-systemd-general/) and [Getting started](https://splunk.github.io/splunk-connect-for-syslog/2.29.0/gettingstarted) (version 2.29 documentation), for the architecture and load-balancing advice.
* Podman: [Podman 5.6 Released: Rosetta Status Update](https://blog.podman.io/2025/08/podman-5-6-released-rosetta-status-update/) and [Troubleshooting Podman on macOS](https://podman-desktop.io/docs/troubleshooting/troubleshooting-podman-on-macos).
* Cisco: [Cisco Sample Code License](https://developer.cisco.com/docs/licenses), and Cisco's [CiscoSE/cisco-sample-code](https://github.com/CiscoSE/cisco-sample-code) repository, whose version 1.1 files are the source of `LICENSE` and the file headers.
* goflow2's license: [pkg.go.dev](https://pkg.go.dev/github.com/netsampler/goflow2) lists it as BSD-3-Clause.
* Replay: Splunk's [outputlookup](https://help.splunk.com/en/splunk-enterprise/search/spl-search-reference/10.0/search-commands/outputlookup) (`create_context=user` and the per-user lookups directory), [Define roles on the Splunk platform with capabilities](https://docs.splunk.com/Documentation/Splunk/latest/Security/Rolesandcapabilities) (`output_file`), [SPL safeguards for risky commands](https://help.splunk.com/en/splunk-enterprise/administer/manage-users-and-security/9.4/best-practices-for-splunk-platform-security/spl-safeguards-for-risky-commands), and the REST API [search endpoints](https://docs.splunk.com/Documentation/Splunk/9.0.4/RESTREF/RESTsearch) (`search/v2/jobs/{search_id}/results`).
* js-yaml: [the project](https://github.com/nodeca/js-yaml), and CVE-2026-59869 in the [GitHub advisory GHSA-52cp-r559-cp3m](https://github.com/nodeca/js-yaml/security/advisories/GHSA-52cp-r559-cp3m) and [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-59869), fixed in 3.15.0 and 4.3.0.
