# Changelog

## hypershield_adm 1.3.0 (build 28), hs-goflow2 1.0.2

### Added

**Replay tab**
* A Replay tab on ADM Map checks a policy against the flows Splunk already holds. Every host pair and port in the map's time range is decided with the policy's rules: the first matching rule decides, and a flow no rule matches is denied. Four tiles compare the result with what the DPU did: would be denied, would be allowed, no change allowed, no change denied.
* Splunk does the matching. The browser compiles the policy into three lookup files private to the user (`outputlookup create_context=user`) and starts one search job over the data the map reads, so no flow rows pass through the browser. Progress shows while it runs, and Cancel stops it. On Splunk 10.6.2.5 in an emulated container, 1,000,000 host pairs and ports took 336 seconds, and Splunk's decisions matched the tab's own rule engine on a 10,000-row sample.
* The tab lists the flows whose outcome would change, most flows first, with the rule that decided each one. The filter and the paging run in Splunk. Download CSV saves the list in files of up to 50,000 rows, with times in UTC.
* Add to draft opens the rule editor with a denied flow filled in. Edit rule opens the rule that decided a flow. Keep denied records that a flow should stay denied, for every version of the draft, and the next replay leaves it out of the list.
* The Policy tab shows the last replay of the open version: a line with the counts and Replay again, a Last replay column with the flows each rule decided, and a check that names rules that matched no flow.
* Import policy file reads a policy in YAML or JSON, the request body for `POST /api/hs/v1/policies`, and an optional NOG file. The import is saved as a new draft under a name no saved policy has, so it never replaces one, and replays at once. It covers the application or prefixes set on the map.
* A replay of unsaved changes is not saved. It is saved with the version when the changes are saved as they were replayed.
* KV store collection `hs_adm_replays`, with a lookup definition of the same name, for replay summaries and kept-denied flows. Read for everyone, write for admin, power and sc_admin.

**Draft versions**
* Every saved draft has numbered versions. Save draft writes over the latest version. Save as new version keeps it, read-only, and saves the rules as the next number. The Version list opens older versions read-only.
* Delete removes the open version. With two or more versions it asks whether to delete that version or all of them. Version numbers are never reused.
* Drafts saved by 1.2 open as version 1.

**Third-party code**
* js-yaml 3.15.1 (MIT License) reads imported YAML, with its failsafe schema so every value stays a string. 3.15.0 and later fix CVE-2026-59869. One change to its module wrapper keeps Splunk Web's module loader from logging errors; `THIRD-PARTY-NOTICES.txt` gives both SHA-256 sums.

### Changed

* `hs_adm_pairs(4)` also returns `first_seen` and `last_seen`, the first and last summary bucket or policy log of each row.
* The map's description names the Replay tab, and the app description mentions the replay.
* Build number 28, so browsers fetch the new static files.

### Tests

* `test/e2e/replay_e2e.js`, 18 checks in the harness, with a stand-in for Splunk's side of a replay (`test/fixtures/replay_engine.js`): replay, review, filter, Keep denied, Add to draft, versions, the Policy tab's line and column, CSV, import, a failed search, Cancel, dropping unsaved changes, and a user who cannot write to the collections.
* 14 new unit tests: versions and keys, imports in YAML and JSON, YAML safety, NOG files, and the compiled replay against the rule engine on more than 5,000 flows.
* `policy_e2e.js` and `edge_e2e.js` check versions and deletion: Save as new version, read-only older versions, deleting one version or all, a deleted number not reused, and a 1.2 draft opened as version 1. They grew from 41 to 45 and from 7 to 8 checks.
* The harness can make the KV store read-only for a collection (`kvReadOnly`), as for a role without write access.
* AppInspect 4.4.1, tags cloud, private_victoria and private_classic: no failures, errors or future failures, and the same five warnings as 1.2.1.

## hypershield_adm 1.2.1 (build 21), hs-goflow2 1.0.2

### Changed

* The code is Cisco Sample Code under the Cisco Sample Code License, Version 1.1. `LICENSE` is at the root of the repository and in `hypershield_adm/` and `hs-goflow2/`, and all 52 source files carry Cisco's copyright and license header at the top. The repository had no license before.
* The app's README names the renamed repository, Splunk-ADM-Policy-Discovery, with its URL.

### Tests

* Seven wait conditions in `scope_e2e.js` and `fallback_e2e.js` no longer fail when an element has not rendered yet. One run in six failed that way before.

### Unchanged

Searches, dashboards, scripts and settings work as in 1.2.0. An upgrade from 1.2.0 keeps settings, secrets, lookups and drafts, and the collector can stay on 1.0.1.

## hypershield_adm 1.2.0 (build 20), hs-goflow2 1.0.1

### Added

**A policy for a VRF and its prefixes**
* With All applications, the Policy tab offers a policy for every dependency on the map: the VRF, the prefixes, the direction and the time range. Its button names what the policy covers, and opens the saved draft when there is one. Picking an application shows that application's policy, as before.
* Names come from the map: the VRF and the first prefix, such as `prod-10-20-0-0-16-allow` with the label `scope=prod-10-20-0-0-16`. One draft per VRF and prefix set, with `kind`, `scope_key` and `scope` fields in the KV record.
* Hosts inside the prefixes are the policy's own hosts. Sources that call the same provider on the same ports share one rule.
* Policy YAML and PDF report on the map use this policy when the map shows All applications. Before, Policy YAML was disabled and the report had no policy.

**Hosts outside NOGs**
* Group view draws hosts outside any NOG as the Policy tab proposes them: one dashed Proposed NOG box for hosts with exactly the same dependencies, and one dashed box per /24 (IPv4) or /64 (IPv6) for the others when two or more are in it. A Details click lists the hosts, up to 200, and names the proposed NOG.
* The Policy tab proposes the same /24 and /64 groups, named after the subnet, such as `invoice-10-71-5-0-24`, and a check notes that each rule for such a group covers all its hosts.

**Map inputs**
* Row limit input: 5,000 (default), 10,000, 25,000 or 50,000 rows. 50,000 is the most Splunk's REST API returns by default (`[restapi] maxresultrows`).
* A Submit button. The map searches when you press it, or Enter in a prefix box, and once when the page opens. A yellow line says when the inputs differ from the ones the map shows.
* A banner over the map while it searches, with the VRF, prefixes, row limit, percent done and seconds so far.
* A view with more than 1,500 boxes or 3,000 lines waits for Draw anyway. 50,000 boxes kept the page busy for more than a minute in a Chromium-based browser.

**Prefixes inside a VRF**
* Source prefixes, Destination prefixes and Direction inputs on ADM Map, after the VRF. Entries are IPv4 or IPv6 prefixes or single addresses. An entry with `!` in front leaves that range out, and Both directions also keeps the traffic that runs from a destination prefix to a source prefix.
* Every entry is checked in the browser before the search runs. A wrong entry stops the map with a message that names it, and no search runs until it is fixed. Host bits are cleared, and the line under the toolbar says how an entry was read.
* The map opens on All applications, and goes back to it after a change of VRF or when the picked application has no rows in a new search. Before, it opened on the application with the most groups, and kept a pick from another VRF.
* The prefixes appear in the map header, the print, the SVG and PNG title, the PDF report, the Policy tab's status line, a new Policy tab check, the YAML header comment and the saved draft. They are part of the page URL.
* Macros `hs_adm_pairs(4)` (VRF, source prefixes, destination prefixes, direction), `hs_adm_scope(3)` and `hs_adm_in(2)`. `hs_adm_pairs(1)` now calls `hs_adm_pairs(4)` for the whole VRF.

**Map**
* The line under the toolbar says when the search stopped at its row limit. Before, only the Policy tab said so.
* Layout of large maps in linear time where traffic runs in a circle, and line spacing counted in one pass. A 50,000-row map lays out in about a second in the test harness.
* The Details panel lists up to 200 members, host pairs or dependencies, with a count of the rest.

### Changed

**Map search**
* The IPFIX edge summary and the DPU policy logs are read in one search pass, not through an `append` subsearch. Splunk stops that subsearch at 50,000 rows and 60 seconds by default, so a long time range with many policy-log flows lost dependencies with no warning on the map. On Splunk 10.6.2.5, 65,000 policy-log flows over 30 days came back as 50,000 rows in 16.1 seconds before, and as all 65,000 in 9.6 seconds now.
* `hs_adm_pairs` starts with its search terms, not with `search`. Run it without a leading pipe; Splunk adds `search` in front.
* The Details panel and the PDF report say that the map covers the whole time range you pick. The 15 minutes is how often the summary is extended.

**Build**
* Build number 20, so browsers fetch the new static files.

### Security
* A crafted link to ADM Map could add SPL to the map search through the VRF value, which went into the search text unescaped, and the search ran as whoever opened the link. The map now checks the VRF name (letters, digits and `_ . : / @ + -`, up to 64 characters, or `*`) and the prefix lists before they reach the search, and sets the search text without tokens. The macros check their arguments again with `validation`.
* The Setup page saves the syslog index only if it is an index name (letters, digits, `_`, `-` and `*`), since it becomes part of `hs_adm_policy_logs`.

### Tests
* `test/e2e/scope_e2e.js`: the prefix inputs, wrong entries, a crafted VRF value, the URL, Submit and Enter, the searching banner, the row limit, the Application list after a change, grouped hosts, the draw limit, the policy for a VRF and its prefixes, the Policy tab, YAML, drafts and the PDF report.
* Unit tests for the Row limit choices in the view, the map and the core, the Submit wiring, VRF policies, their names and draft keys, and the /24 and /64 groups.
* The harness has separate default and submitted token models, with `setInput` and `submit` to imitate an input change and the Submit button.
* `test/fixtures/scope_parity.json`: 733 rows whose matching result was recorded on Splunk 10.6.2.5. The unit tests check the browser's matcher against it.
* The harness sends a plain search string set after the search manager is created as it is, without filling in tokens, as Splunk Web does.

### Unchanged

* Indexes, source types, the edge summary search, the lookups and the collector. The KV store collection gained three optional fields.

## hypershield_adm 1.1.0 (build 14), hs-goflow2 1.0.1

### Added

**Policy tab on ADM Map**
* Builds an ordered list of allow rules between NOGs from the selected application's dependencies.
* Has a rule editor and checks.
* Downloads the Hypershield 10.0 request body for `POST /api/hs/v1/policies` as YAML or JSON.

**Policy drafts and NOGs**
* Proposed NOGs for hosts that are in no NOG, downloadable as NOG request bodies.
* Policy drafts in the KV store collection `hs_adm_policy_drafts`, with a KV lookup definition of the same name.
* A `namespace` column in the `hs_nog_members` lookup, filled from the REST API or from the CSV export.
* `export_nogs.sh` writes a fourth CSV column, `namespace`.

**PDF report**
* A PDF report button on the map toolbar and in the Policy tab. It downloads one PDF with the map and the application's policy, written in the browser by the new `hs_adm_pdf.js`:
  * Page 1: the map, the legend and the page numbers of the sections.
  * Then the policy: summary, checks, the rules table with every port, the catch-all row and the proposed NOGs.
  * An appendix with the YAML request body.
* Splunk's own Export ‣ Export PDF cannot render ADM Map, because Splunk builds that PDF on the server without the dashboard's JavaScript.

**Map**
* Hide details and Show details buttons, plus a × in the Details panel, so the map can use the full width. The browser remembers the choice.
* SVG and PNG downloads of the map as drawn. The file name and title give the application, VRF and time range, with its time zone.
* A Policy YAML button that opens the Policy tab and downloads the application's policy.
* A print layout for Export ‣ Print. The map prints on the first landscape page, in the screen colours, under a heading with the application, VRF and time range. The policy follows on the next pages, with every port, every check, and the catch-all row once. With All applications, only the tab on screen prints.

**Other**
* A Download YAML button in the Policy tab's top bar.
* `default/server.conf`, which replicates `hs_adm.conf` (the Setup page settings) across a search head cluster.

### Changed

**Map**
* Traffic between hosts of one group is drawn as a loop on the group. 1.0.0 dropped it, so dependencies such as database replication did not appear.
* Edges into the shared services row no longer create an empty label element. In 1.0.0 each one logged a browser console error.
* Node labels are cut without splitting an emoji.

**Setup page**
* Save marks the app as configured with one REST call (`POST apps/local/hypershield_adm`, `configured=1`). In 1.0.0, Splunk 10.6 rejected the reload call with HTTP 400, so Splunk kept opening the Setup page.

**Loading and the KV store**
* The Policy tab's files load from the same build-numbered path as the view's stylesheet. Splunk serves app files with a one-year cache, so without this an upgrade would leave browsers on the old files.
* KV store reads look a draft up by `_key` in a query. Before, a missing draft came back as HTTP 404, and Splunk Web logged a console error for it.

**Configuration**
* `inputs.conf`: the context refresh sets `python.required = 3.13, 3.14` for Splunk 10.2 and later, and keeps `python.version = python3` for earlier versions. AppInspect 4.4.0 fails 1.0.0 on this (`check_scripted_inputs_python_required`).
* `app.conf` has an `[id]` stanza with the app name and version, as AppInspect asks. The build number is 14, so browsers fetch the new static files.
* `default.meta`: `sc_admin` can write the app's objects as well as `admin`, for Splunk Cloud.

### Unchanged

* Indexes, source types, the edge summary search, the macros and the collector service.
