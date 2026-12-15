# Test report for hypershield_adm 1.2.1 (build 21)

1.2.1 was tested on 2026-12-15, 1.2.0 on 2026-12-14, and 1.1.0 on 2026-12-04, in three places:

| Where | What ran | Result |
|---|---|---|
| Linux workspace, headless Chromium | Unit tests and browser tests of the map, the prefix inputs and the Policy tab in a harness that imitates Splunk Web | All pass |
| Splunk Enterprise 10.6.2.5 in a container on an Apple Silicon Mac | 1.2.1: the upgrade from 1.2.0, the map, the Policy tab, Setup, and how Splunk reads the files with their license headers. 1.2.0: the prefix inputs, the search macros, a crafted VRF link, time ranges up to 45 days, 65,000 policy-log flows, a backfill of the summary, the Submit button and Enter, the searching banner, the row limit up to 50,000, grouped hosts, the drawing limit, the policy for a VRF and its prefixes, the Policy tab and the PDF report. 1.1.0: install, upgrade from 1.0.0, Setup, context refresh, map, Policy tab, drafts, downloads, a read-only user | All pass, after the fixes listed below |
| Splunk AppInspect 4.4.0 (1.0.0, 1.1.0) and 4.4.1 (1.2.0, 1.2.1), precert mode | Tags cloud, private_victoria and private_classic | No failures for 1.1.0, 1.2.0 and 1.2.1. See [AppInspect](#appinspect) |

No Hypershield deployment was available, so the Hypershield side (telemetry export, the REST API, policy upload) was not tested. See [Not tested](#not-tested).

## Harness tests

Node 22.23, Python 3.13 with PyYAML 6.0.3 and jsonschema 4.26, Playwright 1.63 with Chromium 158, qpdf and poppler 24.02. The harness in `test/harness/` runs the dashboard script without Splunk. It provides the require.js loader, `splunkjs/mvc`, the search manager, token models, the REST service and the KV store.

| Suite | Checks | Result |
|---|---|---|
| Policy logic, prefix parsing, VRF policies and subnet groups (`test/unit/core.test.js`) | 50 | Pass |
| PDF writer, each file read back with qpdf, pdfinfo, pdftotext and pdfimages (`test/unit/pdf.test.js`) | 10 | Pass |
| Context refresh (`test/unit/test_refresh.py`) | 5 | Pass |
| Map and Policy tab in a browser (`test/e2e/policy_e2e.js`) | 41 | Pass |
| Failure paths, one fresh page each (`test/e2e/edge_e2e.js`) | 7 | Pass |
| Map keeps working when the Policy tab cannot load (`test/e2e/fallback_e2e.js`) | 1 | Pass |
| Prefix inputs, Submit and Enter, the searching banner, the row limit, the Application list, grouped hosts, the drawing limit, the VRF policy, wrong entries, a crafted VRF value, the URL, YAML, drafts and the PDF report (`test/e2e/scope_e2e.js`) | 25 | Pass |
| ES5 syntax of the dashboard scripts (`test/unit/es5check.js`) | 5 files | Pass |

The browser test loads modules the way stock require.js does, and ends with zero page errors and zero console errors.

### Test data

`test/fixtures/invoice.js` models an Invoice application: campus users and jump hosts call the app load balancer, then lb to app to db-lb to db, plus database replication, DNS, NTP and the Internet. It also holds cases a real network produces:

* two clients and a backup server in no NOG, and a public address outside the Internet NOG
* a denied flow, and return traffic recorded on port 51544
* VRRP between the two load balancers, which has no `protoPorts` form
* SSH seen only in DPU policy logs
* an NTP NOG in another namespace

### What the tests cover

**Rule building**
* 14 rules in tier order, with merged tier rules, a self rule for replication and three proposed NOGs.
* Denied flows left out and added back. VRRP reported as left out.
* The application and tier rules in `hs_adm_policy_core.js` match the map's own functions, and the map's row conversion matches 1.0.0.

**Checks**
* Policy name, namespace and labels.
* Missing NOGs, rules without ports, All traffic, and IPv4 paired with IPv6.
* Ephemeral ports, more than 64 ports, and the row limit.
* Rules never reached, rules that add nothing, partial overlap, and cover through a wider CIDR in any VRF.

**Output**
* The JSON body passes a JSON Schema that allows only the fields in the guide's REST examples.
* The YAML parses with PyYAML to exactly the JSON. Sixty strings YAML could misread (`yes`, `on`, `1e3`, `12:30`, dates, `#`, quotes, newlines) stay strings.
* CSV quoting is correct, and cells that look like formulas are prefixed.

**Editor and drafts**
* Edit, add, delete, reorder and copy rules. Rename a proposed NOG, with names in use refused.
* Save, reload and reopen a draft. Dependencies the draft does not allow are found, and Ignore, Show them again and Add them work.
* Delete draft, a KV store outage, a missing collection, and a KV record for another application under the same key.
* Typing in a field and clicking a download at once still downloads.

**Map features**
* The Details panel hides, stays hidden after a reload, and reopens on a click without changing the remembered choice.
* SVG and PNG downloads: the SVG parses as XML, and the PNG is twice the map size. The file has no fading from a selected node.
* Names with an emoji where the label is cut, and names with a control character, still give a valid SVG and a PNG.
* After a failed search for another VRF, a download is still named and titled for the map on screen.
* Export ‣ Print: the map alone on landscape page 1, then the policy from page 2. The policy pages have every port, every check, rule numbers as text, and the catch-all row once.
* Policy YAML on the map downloads the policy. With All applications its title offers the policy for the map's VRF and prefixes.

**PDF report**
* From the map toolbar and from the Policy tab: one valid PDF (qpdf), US Letter landscape. The map is a JPEG at twice its size, and the title and contents are on page 1. The policy name, the summary, the checks, the rules with their ports and service names, the proposed NOGs with host names, the catch-all row and the YAML appendix follow.
* All applications: the map and the policy for the whole VRF, `prod-allow`, with its proposed NOG `prod-clients`. A failed map search: no file, and the status line says why.
* The writer on its own:
  * 300 rules make 18 pages in 28 ms, with the header row on every page that has rules.
  * A rule with 900 ports continues on the next page.
  * Names with emoji and Chinese characters print as "?", and parentheses and backslashes survive.
  * Port labels and the commas between them never break across lines.
* The time range and the generation time on page 1 carry their time zones.

**Prefixes and the VRF value (1.2.0)**
* The parser reads prefixes and single addresses, IPv4 and IPv6, with commas, semicolons or spaces, and `!` entries. It clears host bits and says so, drops entries inside wider ones, and names the field and the entry when something is wrong: a length past /32 or /128, a host name, a zone index, a lone `!`, more than 100 entries, or exclusions that leave nothing.
* `scopeMatch` in the browser agrees with the macro's matching on Splunk 10.6.2.5 on all 733 rows of `test/fixtures/scope_parity.json`: 13 scopes, IPv4 and IPv6, exclusions, both directions, a non-canonical IPv6 form and a value that is not an address.
* The VRF check in the map, the one in `hs_adm_policy_core.js` and the `validation` settings in `macros.conf` accept and refuse the same values. Quotes, backticks, pipes, `$`, spaces and line breaks are refused.
* In the browser: the search text for each input, the groups drawn for each scope, no map search while an entry is wrong (also when the time range changes), a crafted VRF value that never reaches a search, prefixes from the URL in the first search, All applications when the page opens and still after the prefixes are cleared, an application you picked kept while only the prefixes change, the row-limit line on a 5,000-row result, and the map without `hs_adm_policy_core.js`.
* A policy built from a narrowed map: the check, the status line, the YAML header comment, the saved draft and the PDF report name the prefixes. A damaged scope in a saved draft is dropped.
* The map search gets exactly one `search` in front of the macro.

**Map inputs, grouped hosts and VRF policies (1.2.0, builds 17 to 20)**
* The harness keeps separate default and submitted token models, as a Simple XML form with a Submit button does. A changed input runs no search and shows "The inputs above have changed. Press Submit to search with them."; Submit runs one search and clears the line. Enter in a prefix box presses Submit.
* While a delayed search runs, the banner reads "Searching VRF prod · prefixes: source 10.20.0.0/16, destination any, both directions · up to 25,000 rows · 50% · 0 s" and the map is dimmed. Both go when it is done.
* The Row limit choices in the view, in the map and in `hs_adm_policy_core.js` are the same, with labels such as "25,000", 5,000 as the default and no clear button. The search ends with `| head <limit>`. A crafted `form.row_limit` such as `5000 | delete` stops the map before any search. The Policy tab's warning names the limit, and drafts keep it.
* The view has the Submit button, and the map's search manager reads the submitted tokens, so the time range also waits for Submit.
* The Application list opens on All applications, and goes back to it after a change of VRF and when the picked application has no rows inside new prefixes.
* 5,000 hosts outside any NOG with one dependency draw as one Proposed NOG box of 5,000 hosts. Its Details list 200 members and "and 4,800 more". Host view of the same rows has 5,001 boxes, so it waits for Draw anyway, and SVG says why it has nothing to save; Draw anyway draws all 5,001.
* With All applications the Policy tab offers the policy for the VRF and prefixes. Built, it is named `prod-10-20-0-0-16-allow`, labelled `scope=prod-10-20-0-0-16`, proposes `prod-10-20-0-0-16-clients`, `-clients-2` and `-internet`, and its YAML header reads "for every dependency on the map in VRF prod". Saved, the KV record has `_key` `s.prod.<16 hex digits>`, `kind` `scope`, `scope_key` `10.20.0.0/16|*|both` and the scope text. After a reload the button reads "Open the saved policy for ..."; an application overrides it; other prefixes offer a new policy.
* Unit tests: the names of VRF policies for several prefix sets, IPv6 and long VRF names; draft keys per VRF and prefix set, with the FNV-1a test vectors for "a" and "foobar"; a whole-VRF policy with no own hosts and one DNS rule for several sources; /24 and /64 groups, their names, their check, and their kind and subnet kept in drafts and dropped when damaged.

**Context refresh**
* A 1.0.0 CSV without the namespace column still loads.
* A CSV with the column, and the REST API path with paging, record namespaces.

## Live test on Splunk 10.6.2.5

Splunk Enterprise 10.6.2.5, from the `splunk/splunk:latest` image, ran in Podman on an Apple Silicon Mac, under emulation because the image is x86-64 only. Pages were opened in the browser built into the Claude desktop app. Data: the Invoice demo from `demo/`.

### 1.2.1

1.2.1 adds `LICENSE` files and a 14-line Cisco copyright and license header at the top of each source file, including the `.conf` files, `default.meta` and the dashboard XML, where it comes before the root element. These checks look for anything the headers could break.

| Check | Result |
|---|---|
| Upgrade from 1.2.0 build 20 through REST (`POST /services/apps/local`, `update=true`) | HTTP 200 in 2.5 seconds, version 1.2.1 build 21, no restart needed |
| Dashboards that start with the header comment | `hs_adm_map` and `hs_adm_setup` report `rootNode` `form` and `isDashboard` true. The nav lists the same three views |
| Static files | Served from `/en-US/static/@b07ce3b48d58-21/app/hypershield_adm/`, with the header |
| ADM Map, VRF `prod`, `-30d@d` to now | 14 nodes and 18 dependencies. 1.2.0 drew the same 14 nodes |
| Application `invoice`, Policy tab | 12 nodes and 17 dependencies. The saved draft opens: 13 rules to export, 0 errors, 3 warnings, 2 notes |
| Setup page | All four sections, 17 inputs and both Save buttons. The settings, the policy-log macro and the stored secrets load with HTTP 200 |
| `.conf` files and `default.meta` with the header | Splunk reads every stanza: 2 in props, 4 in transforms, 2 in indexes, 2 in inputs, 1 each in collections, server and hs_adm, and 8 macros. Permissions are unchanged: read for everyone, write for admin and sc_admin |
| Edge summary search | Scheduled at minutes 1, 16, 31 and 46, enabled |
| Errors | None from the app. The page's only 404 is Splunk Web's own request for `conf-limits/structured_data_service` |

### 1.2.0

Builds 15 and 16 were installed over 1.1.0 build 14 through REST (`POST /services/apps/local`, `update=true`), without a restart. Besides the Invoice demo in VRF `prod`, the test wrote synthetic data on the container:
* VRF `lab30`: 35 days of summary edges (daily, weekly, a monthly backup 28 days back, an SSH flow 33 days back, and an IPv6 pair) and FWPOLICY logs (a daily permit, a deny 20 days back, and a policy-log-only flow 25 days back).
* VRF `lab30big`: 65,000 FWPOLICY flows with distinct sources over 29 days.
* VRF `bf`: 96 raw IPFIX records over two past days, in `hypershield_flow`.
* An index `hypershield` for the policy logs, which the demo does not have.

| Check | Result |
|---|---|
| Static files | Loaded from `/en-US/static/@b07ce3b48d58-16/app/hypershield_adm/`, including `hs_adm_policy_core.js` before the map's first search |
| Inputs | Source prefixes, Destination prefixes and Direction appear after the VRF, with the example text in the empty fields |
| Typing prefixes and Enter | One new search, `hs_adm_pairs("lab30", "10.60.0.0/16 !10.60.2.0/24", "*", "one")`. The page URL carries the field |
| Matching on Splunk | The macro's matching logic and the browser's `scopeMatch` agreed on all 733 rows. Eight scoped searches through the installed macros on `lab30`, with IPv6, exclusions and both directions, returned exactly the rows `scopeMatch` keeps from the unscoped search |
| A wrong entry | "Destination prefixes: "web01" is not an IPv4 or IPv6 address or prefix." No map search ran |
| A crafted VRF link | A `form.vrf` value that closes the macro call and adds `eval hs_probe=1` after a pipe. On 1.1.0 Splunk ran the map search with the added `eval`. On 1.2.0 no search ran, and the map named the VRF |
| Macro checks | A VRF with a space, a prefix list with a pipe and a direction other than one or both each stop the search with the macro's own message |
| Time ranges on `lab30` | Last 7 days: 6 dependencies. Last 30 days: 9, with the monthly backup and the policy-log-only deny. 45 days: 10, adding the 33-day-old SSH flow. Same counts with 1.1.0 |
| 65,000 policy-log flows, Last 30 days | 1.1.0: 50,000 rows in 16.1 s, with only an INFO message: "Subsearch produced 65000 results, truncating to maxout [subsearch_maxout] 50000." 1.2.0: all 65,000 in 9.6 s |
| ADM Map on that VRF | 5,001 nodes in about 9 s, with the row-limit line. Source `10.70.0.0/24` brought it to 251 nodes and removed the line |
| Prefixes on `prod`, Last 30 days | Source `10.20.0.0/16`, Both directions: All applications, 13 groups, 18 dependencies, and the prefixes in the print heading |
| Policy tab on a narrowed map | Rebuilt with Destination `10.0.0.0/8`: 11 rules instead of 13, since the Internet is outside it. The warning and the status line name the prefixes |
| PDF report | 6 pages (qpdf). Page 1 names the prefixes under the title; the policy summary and the YAML appendix list them |
| Backfill | `savedsearch "Hypershield ADM - 15m edge summary"` (after a leading pipe), with the time range set to the two past days, wrote 96 summary rows: 2 host pairs in 48 hourly buckets. The map then showed both pairs with 48 flows each |
| Browser console | No errors from the app |

Builds 17 to 20 were installed the same way. Build 20 loaded its files from `/en-US/static/@b07ce3b48d58-20/app/hypershield_adm/`.

| Check | Result |
|---|---|
| The map on `prod`, Last 30 days, no prefixes (build 17) | All applications, 15 nodes and 19 dependencies: the whole VRF. The partial map seen before came from an Application pick that carried over from another VRF |
| Submit (build 17) | Typing a prefix and leaving the field ran no search and showed the yellow line. Submit ran one search and put the fields in the URL |
| Enter in a text input (build 17) | With a Submit button, Splunk's text input commits the value on Enter but does not submit. Build 18 makes Enter in a prefix box press Submit: one search, and the URL carries the field |
| Searching banner (build 17) | Splunk's `search:progress` events gave 0 then 1 for a 1.2-second search; the banner showed for that time |
| Row limit 50,000 on `lab30big`, Last 45 days | The search ran 10.8 s and returned 50,000 of the 65,000 rows; the results came in 0.9 s (379 KB). The line names the 50,000-row limit without suggesting a higher one |
| Drawing 50,001 boxes (build 17) | The page painted its first frame more than 100 s after the data arrived |
| Drawing times in Host view (build 18) | 1,001 boxes: drawn at once, a scroll took 0.5 s. 2,001: scroll 2.3 s, hover 1.3 s. 3,001: scroll 5.9 s, hover 3.6 s. 5,001: first frame 8 s, scroll 15.5 s. Hence the limit of 1,500 boxes and 3,000 lines in build 19 |
| Grouped hosts on `lab30big`, 50,000 rows (build 19) | 2 boxes, "lab30big-clients, Proposed NOG · 50,000 hosts" and 10.71.0.1, 15 s after the page opened. Host view: "This view has 50,001 boxes and 50,000 lines" with Draw anyway |
| Grouped hosts on `prod` | 10.30.1.77 and 10.30.1.78 in one box, `prod-clients` (whole VRF) or `prod-10-20-0-0-16-clients` (source 10.20.0.0/16, both directions) |
| Policy for a VRF and prefixes on `prod`, source 10.20.0.0/16, both directions | The prompt, then 12 rules, 3 proposed NOGs and the label `scope=prod-10-20-0-0-16`. Saved as `s.prod.e5cb7bbb19836b5d` with `kind`, `scope_key` and `scope`. After a reload: "Open the saved policy for VRF prod, source 10.20.0.0/16, destination any, both directions" with who saved it. Picking invoice showed its own saved draft, and All applications the VRF policy again |
| PDF report with All applications | 6 pages, 277 KB, with the VRF policy and the prefixes. The file was caught in the page rather than saved to disk |
| Policy for the whole of `lab30big`, 50,000 rows | Built in 0.67 s: 1 rule from `lab30big-clients` to `lab30big-shared` on 443, and the row-limit warning |
| A wrong entry (build 20) | "Destination prefixes: "web01" is not an IPv4 or IPv6 address or prefix." The map ran only its empty placeholder search, `\| makeresults count=0` |

Screenshots from these runs: `docs/screenshots/live-08-prefixes-map.png` (build 18), `live-09-prefixes-error.png` (build 20), `live-10-prefixes-policy.png` (build 16), page 1 of the PDF report `live-11-prefixes-pdf.png` (build 16), `live-12-vrf-policy.png` (build 18), and `live-13-grouped-50k.png` and `live-14-draw-limit.png` (build 19).

### 1.1.0

| Check | Result |
|---|---|
| 1.0.0 installed, then upgraded to 1.1.0 | Settings, secrets and lookups kept |
| Drafts collection after the upgrade | Present without a restart |
| Setup page: Save and refresh now | App marked as configured. Failed in 1.0.0 on this version, fixed in 1.1.0 |
| Context refresh | Runs on `/opt/splunk/bin/python3.13` and adds the namespace column |
| ADM Map | Draws the Invoice application, including the loops for traffic inside a group |
| Policy tab | Builds 13 rules from the demo data. Shows the namespace warning once the refresh has run |
| Save draft, reload, reopen | Draft reopened with its edits |
| Save as a user without write access to the collection | HTTP 403, with the message that saving needs write access |
| SVG, PNG and Policy YAML downloads | SVG 1610 x 686 with a viewBox and 39 text elements, PNG 3220 x 1372, YAML with 13 rules that passes the schema |
| Hide details and Show details | Works, and the choice survives a reload |
| Print layout | The print styles applied in Splunk Web show only the map. The browser's print dialog was not used |
| Static files after an upgrade | The Policy tab's files load from the build-numbered path `/en-US/static/@<splunk build>-<app build>/app/hypershield_adm/` |
| Browser console | No errors from the app. Three HTTP 404 messages also appear on Splunk's own Reports page, so they come from Splunk Web |

Build 12, with the fixes from the second review, was then installed over build 11 with `demo/load-demo-data.sh`, through REST and without a restart:

| Check | Result |
|---|---|
| Demo loader on the running container | Upgraded the app, found the NOGs, and left the 30 demo edges from the earlier run alone, so none are counted twice. Its first-install path, on a fresh container, has not been run. The version in the repository also checks for the app's indexes and for search errors. Those checks ran against a stand-in server, and the Splunk responses they read (HTTP 404 for a missing index, HTTP 200 with ERROR messages for a failed search) were confirmed on this instance |
| Static files | Loaded from `/en-US/static/@b07ce3b48d58-12/app/hypershield_adm/` |
| SVG with a node selected | 28 elements faded on screen, none in the file. The file parses as XML |
| PNG | 3220 x 1372 |
| Policy YAML on the map | Downloaded in the click: the saved draft, 13 rules |
| Policy tab with the print styles applied | Every port of the 3 rules with several ports, rule numbers in the checks, every check, and the catch-all row once, in the same 8 columns as the header |
| Map with the print styles applied | 1243 x 530 pixels, inside the 175 mm height limit |
| Details panel | A click on a node reopened the hidden panel without changing the remembered choice |
| HTTP errors | Only Splunk Web's own three 404s for `conf-limits/structured_data_service` |

Builds 13 and 14 add the PDF report and print the map and the policy together. Build 13 was installed with `demo/load-demo-data.sh`; build 14 went in through the same REST call (`POST /services/apps/local`, `update=true`), without a restart:

| Check | Result |
|---|---|
| Static files | Loaded from `/en-US/static/@b07ce3b48d58-14/app/hypershield_adm/`, including `hs_adm_pdf.js` |
| PDF report from the map | A valid PDF (qpdf): 6 US Letter landscape pages, with the map as a 3220 x 1372 JPEG. It holds the saved draft invoice-zero-trust with its 13 rules, the checks, the 3 proposed NOGs and the YAML appendix |
| PDF report from the Policy tab | The same 6-page report |
| Time zones on page 1 (build 14) | "Map data from 2026-12-03 19:00 to 2026-12-04 19:03 UTC+00:00 · generated 2026-12-04 14:03 UTC-05:00 by admin" |
| Export ‣ Print, with the print styles applied | The map, then the policy from a new page with all 13 rules. The combined layout is gone again after printing |
| Downloads in the desktop app's browser | Every PDF report reached the Downloads folder. One took a few seconds to appear |

Screenshots from this run are in `docs/screenshots/`: the 1.0.0 map, the 1.1.0 map, the map with the Details panel hidden, the Policy tab, the print layout, the read-only user's Save message, and the first two pages of a build 14 PDF report.

## AppInspect

Splunk AppInspect 4.4.0, and 4.4.1 for 1.2.0 and 1.2.1, `--mode precert`, run with `demo/appinspect.sh` on the Mac.

| Package | Tag | Failures | Errors | Warnings | Skipped | Passed |
|---|---|---|---|---|---|---|
| 1.0.0 | cloud | 1 | 0 | 7 | 0 | 131 |
| 1.0.0 | private_victoria | 1 | 0 | 7 | 0 | 130 |
| 1.0.0 | private_classic | 1 | 0 | 7 | 0 | 131 |
| 1.1.0, build 12 | cloud | 0 | 0 | 4 | 1 | 137 |
| 1.1.0, build 12 | private_victoria | 0 | 0 | 4 | 1 | 136 |
| 1.1.0, build 12 | private_classic | 0 | 0 | 4 | 1 | 137 |
| 1.1.0, build 13 | cloud | 0 | 0 | 4 | 1 | 137 |
| 1.1.0, build 13 | private_victoria | 0 | 0 | 4 | 1 | 136 |
| 1.1.0, build 13 | private_classic | 0 | 0 | 4 | 1 | 137 |
| 1.1.0, build 14 | cloud | 0 | 0 | 4 | 1 | 137 |
| 1.1.0, build 14 | private_victoria | 0 | 0 | 4 | 1 | 136 |
| 1.1.0, build 14 | private_classic | 0 | 0 | 4 | 1 | 137 |
| 1.2.0, build 20 | cloud | 0 | 0 | 5 | 1 | 136 |
| 1.2.0, build 20 | private_victoria | 0 | 0 | 5 | 1 | 135 |
| 1.2.0, build 20 | private_classic | 0 | 0 | 5 | 1 | 136 |
| 1.2.1, build 21 | cloud | 0 | 0 | 5 | 1 | 136 |
| 1.2.1, build 21 | private_victoria | 0 | 0 | 5 | 1 | 135 |
| 1.2.1, build 21 | private_classic | 0 | 0 | 5 | 1 | 136 |

The 1.0.0 failure is `check_scripted_inputs_python_required`: the scripted input did not set `python.required`. Build 13 added `hs_adm_pdf.js`, and no check flags it. Build 14 gives the same result. Build 20 of 1.2.0 (SHA-256 `96d5751802d93fa650b383012c4e12bf5164c7447eb50106f160bff1c4c2db28`) was checked on 2026-12-14, and build 21 of 1.2.1, the release in `dist/` (SHA-256 `84410b84f81076de82b8264d83166b73fbdd05abe1c3c47274db318f174bb16a`), on 2026-12-15, both with AppInspect 4.4.1. Neither reports failures, errors or future failures. 1.2.1 gives the same five warnings and the same skipped check as 1.2.0, so the license headers added none. AppInspect does not flag the developer.cisco.com link in them.

The warnings that remain need no change:

| Check | What AppInspect says |
|---|---|
| `check_for_splunk_js` | Telemetry on apps that use SplunkJS. "Please ignore this warning as it has no impact to your Splunk app." |
| `check_for_python_script_existence` | A reminder about Python 2 and 3 compatibility. The script runs on Python 3 only |
| `check_for_scripted_inputs` | The app has a scripted input. "No action required." |
| `check_collections_conf` | The app has a collections.conf. "No action required." |
| `check_hostnames_and_ips` (1.2.0 and 1.2.1) | "Check that no sensitive hostnames/IPs are stored in the app." It found `10.20.9.0` in `hs_adm_policy_core.js`, on line 245 in 1.2.1 (line 227 in 1.2.0, which had no license header): the example in the error message for a lone `!`, "such as !10.20.9.0/24". It is an example in a message, not an address the app connects to |

One check is skipped: `check_for_valid_package_id` needs an `app.manifest`, which the app does not have.

## Performance

Timed in Node 22 on synthetic policies, the checks compare every rule with every earlier rule:

| Rules | Checks | Dependencies the draft does not allow |
|---|---|---|
| 1,000 | 152 ms | 113 ms |
| 2,000 | 489 ms | 627 ms |

The browser tests used up to 15 rules, so drawing a table of thousands of rows was not timed. The review's probe exported a host view with 2,400 extra hosts (21,797 SVG elements) as SVG and PNG.

The map in the harness, headless Chromium, script time from page open (build 17):

| Rows | Group view | Host view |
|---|---|---|
| 5,000 hosts outside any NOG | 1.3 s | 0.3 s |
| 20,000 hosts outside any NOG | 3.1 s | 1.3 s |
| 50,000 hosts outside any NOG | 6.6 s | 3.3 s |
| 50,000 rows in 200 NOGs | 0.9 s | 1.8 s |

Painting is the slow part in a real browser: see the drawing times in the live table. Since build 18, hosts outside NOGs are grouped, so the 50,000-host case draws two boxes.

## Problems found and fixed

Found by the harness tests in build 21:
* One check in `scope_e2e.js` failed once in six runs, with an error thrown inside the page. Its wait condition read the text of an element that had not rendered yet. Seven wait conditions in `scope_e2e.js` and `fallback_e2e.js` now treat a missing element as "not yet", and the suite passed in both runs since. The app itself was not involved.

Found on Splunk 10.6.2.5 in builds 17 to 19:
* On `prod` with no prefixes, a pick in the Application list made earlier in another VRF stayed, so "any to any" looked like part of the VRF. The map now opens on All applications and goes back to it after a change of VRF.
* Enter in a text input does not submit a form that has a Submit button. Enter in the prefix boxes now presses Submit.
* 50,000 hosts outside any NOG made a map the browser needed more than 100 s to paint. Group view now groups them, and views over 1,500 boxes or 3,000 lines wait for Draw anyway.
* The search manager read the default token namespace, so with a Submit button the time range would still have searched at once. It now reads the submitted tokens (found while building the Submit button; a unit test guards it).

Found by the harness tests in builds 17 to 20:
* The 1.1.0 layout loop can pass over every line once per box where traffic runs in a circle. Above 25 million steps the map now ranks boxes in linear time; where no traffic runs in a circle, both give the same ranks.
* After a very large draw, Playwright's clicks waited for animation frames that headless Chromium stopped sending. The tests click through the page for those steps.

Found on Splunk 10.6.2.5 while 1.2.0 was built:
* A crafted link could add SPL to the map search through the VRF value (see the live table). Fixed in 1.2.0.
* The policy-log subsearch stopped at 50,000 rows, with only an INFO message. 1.2.0 reads the policy logs in the main search.
* Splunk Web puts `search` in front of a dashboard search that does not start with a pipe. With build 15's first macro, which also started with `search`, the second `search` became a word to find. The summary events hold it (in `info_search_time`) and the policy logs do not, so the map lost every policy-log-only dependency, while the same macro run with a leading pipe was complete. The macro now starts with its search terms, and a unit test guards it. 1.1.0 had the same double `search`, but there only the summary part was affected, and it matched by chance.
* `cidrmatch` treats an address without a length as no match, so the browser always writes /32 or /128.
* Reinstalling with the same build number left the browser on the old `hs_adm_map.js` from its cache, so the final package is build 16.
* The harness filled tokens into a search string set later as a plain string, which Splunk Web does not do. It now sends such strings as they are.

Found by the new browser test:
* Picking an application on a narrowed map, then changing the prefixes, switched back to All applications. The application you pick now stays.

Found by the harness tests:
1. A wrong module path in `hs_adm_policy.js` that would have broken the Policy tab in Splunk.
2. A click lost when a field edit re-rendered the panel under the pointer.
3. Page errors in the NOG chip input.
4. A false IPv4/IPv6 error on a rule with no provider.
5. Console errors from 1.0.0 for edges into the shared services row.

Found by the first independent review:
* NOG names such as `constructor` and `__proto__` broke the checks.
* A proposed NOG could be renamed to a name already in use, and a damaged draft with two NOGs of one name could not be repaired.
* A failed map search left the rules of the previous search on screen.
* An unreadable NOG lookup flagged every reference as missing.
* A KV record for another application under the same key could be opened.
* The rule editor could open twice and leave the page blocked.
* A rule selection carried over to another application.

Found on Splunk 10.6.2.5:
* The Setup page's reload call failed with HTTP 400, so the app never left the Setup page. This is a 1.0.0 bug.
* After an upgrade, browsers kept the old Policy tab files from their one-year cache.
* A missing draft logged an HTTP 404 console error.
* AppInspect failed 1.0.0 on `python.required`, and warned about the app version, replication of `hs_adm.conf` and object access for `sc_admin`. 1.1.0 fixes all four.

Found by the second review, of the map features:
* SVG and PNG kept the fading around a selected node, and could catch a fade half way.
* Printing the Policy tab dropped every port after the first, dropped rule numbers from the checks, and repeated the catch-all row on every page.
* A name with an emoji at the label cut stopped the PNG, and a control character made the SVG invalid.
* A tall map printed across several pages.
* After a failed search for another VRF, downloads were named for that VRF.
* Smaller issues with focus, a stale prompt after leaving the tab, and lookups and drafts that were not read again.

Found by the new tests while the PDF report was built:
* Blank lines in wrapped text were lost.
* A comma between two port labels could start the next line.

Found by reading the report from the live Splunk:
* Page 1 gave the map's time range without a time zone, next to a generation time with one (18:59 beside 13:59 UTC-05:00). Build 14 writes the zone for both. The map's print heading and the SVG title now carry it too.

The second review's probes still flag two behaviours, both deliberate:
* **Policy YAML while the KV store is down** opens the tab and shows why before you download, instead of downloading at once. Without the store, the saved draft cannot be read, and fresh rules could differ from it.
* **After a failed search**, SVG and PNG still save the map on screen. The file is named and titled for the search that drew it.

## Not tested

* **Hypershield.** No telemetry export, no REST API and no policy upload. Three details are not in the guide: `spec.virtualNetwork.vrfs` on proposed NOGs, `ICMP` for ICMPv6, and whether `labels` is required. Compare one export with `GET /api/hs/v1/policies/<namespace>/<name>` and `GET /api/hs/v1/network-object-groups/<namespace>/<name>` before the first upload.
* **Real IPFIX and syslog.** The live tests used demo edges and synthetic summary, policy-log and raw IPFIX events. The goflow2 collector was not run against a DPU.
* **Scale.** The 65,000-flow test ran on one container under emulation. Search times on a real indexer tier were not measured.
* **Drawing limits.** The 1,500-box and 3,000-line limits come from timing in the Chromium-based browser of the Claude desktop app on one Mac. Other browsers and machines will differ.
* **VRF policies at size.** The largest VRF policy built had 12 rules on `prod` and 1 rule over 50,000 rows. A VRF that needs more than 1,000 rules was not tried with real data.
* **`fill_summary_index.py`.** The backfill was tested with `savedsearch` over a chosen time range, not with Splunk's backfill script.
* **Other Splunk versions and topologies.** Only Splunk 10.6.2.5 on one server. Not a search head cluster, an indexer cluster, a universal forwarder or Splunk Cloud.
* **The browser's print dialog.** The print layout was checked with Chromium's PDF output in the harness and with the print styles applied in Splunk Web, not by printing from Splunk.
* **Firefox and Safari.** Only Chromium-based browsers.
* **Other PDF readers.** The PDF report was read back with qpdf and poppler, and its pages were looked at as images. It was not opened in Adobe Acrobat or macOS Preview.
* **Python 3.14** for the context refresh. Python 3.13 only.
* **The harness and the build number.** The harness serves the build-numbered path from the same folder, so the browser tests check the module id, not the URL. The URL was checked on the live Splunk.

## Rerun

```
node --test test/unit/core.test.js
node --test test/unit/pdf.test.js
python3 -I -B test/unit/test_refresh.py
node --expose-internals test/unit/es5check.js
node test/e2e/policy_e2e.js
node test/e2e/edge_e2e.js
node test/e2e/fallback_e2e.js
node test/e2e/scope_e2e.js
```

The browser tests write their screenshots, downloads and PDFs to `test/out/`.
