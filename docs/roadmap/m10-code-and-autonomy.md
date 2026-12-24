# M10 — Code review, vulnerability intelligence & autonomous pentest

Source code and the running application are examined in one research context:
what the code shows tells dynamic testing where to look, and what testing
proves goes back to the line that causes it. None of this is built yet.

### CODE — AI source code review [P1]

- [ ] Add a source from any Git repository over HTTPS or SSH, not tied to one hosting provider, with a branch, tag or commit to review.
- [ ] Add a source by uploading a zip archive, with limits on size, file count and paths so an archive cannot write outside its folder.
- [ ] Keep repository credentials encrypted, and never run code, hooks or build scripts from a fetched source.
- [ ] Review the code with the user's model: entry points, authentication, authorization, data flow and dangerous calls, each claim citing file, line and commit.
- [ ] Show before the first review which code goes to the model provider, and let the user leave files out.
- [ ] Review only what changed between two commits.

### SAST-DAST — One research context [P1]

- [ ] Static analysis with rules and data flow, whose results are ordinary findings with a code location as evidence.
- [ ] Map routes, parameters and permission checks in the code to the endpoints, parameters and requests captured by the proxy and the scanner.
- [ ] Let static results direct dynamic testing: a suspected sink becomes a targeted check on the endpoint that reaches it.
- [ ] Let dynamic evidence return to the code: a confirmed finding names the handler and line behind it, and a refuted suspicion is recorded with its reason.
- [ ] Keep one finding per weakness, with its code and its request and response side by side, and state whether it is suspected in code, observed at runtime or confirmed by both.
- [ ] List endpoints that exist in the code but were never reached, and endpoints that answer but are not in the reviewed code.
- [ ] Measure the gain on fixtures: true and false positives of static, dynamic and combined analysis.

### INTEL — Unified vulnerability intelligence [P1]

- [ ] One data model for CVE, CWE, CISA KEV, OSV and EPSS, with the source and date of every value. Per-finding lookups of NVD, EPSS and KEV exist today and move onto it.
- [ ] Keep a local copy that updates on the user's terms and works offline, showing how old it is.
- [ ] Vulnerable vendors: vendors, products and affected versions, matched to the technologies and assets found in a vault.
- [ ] Read dependencies from lock files and SBOMs of a reviewed source and match them through OSV.
- [ ] Let the scanner use the model: choose checks by detected product and version, and order work by known exploitation and EPSS.
- [ ] Keep a version match apart from a proven vulnerability in findings and reports.

### CI — CI integrator [P2]

- [ ] Run code review, static and dynamic checks from any CI system through one command, with ready examples for common ones.
- [ ] Fail a build by a policy the team sets: severity, new findings only, known exploited.
- [ ] Export SARIF, and compare with a baseline so accepted findings do not return.
- [ ] Use narrow, expiring tokens for CI, limited to one vault and its scope.

### AUTOPILOT — Autonomous pentest [P2]

- [ ] Run a whole assessment from a goal and a scope: map, plan, test, verify and report, using the code context when there is one.
- [ ] Keep every action inside the engagement gate: scope, test windows, request budget and emergency stop. The run cannot widen its own scope or permissions.
- [ ] Let the user set before the run which actions go ahead on their own and which wait for approval; destructive actions always wait.
- [ ] Show the plan, decisions and evidence live, and let the user redirect, pause or stop the run at any time.
- [ ] Verify each finding independently before reporting it, and report what was not tested.
- [ ] Evaluate on practice targets: coverage, false positives, scope compliance and resistance to prompt injection.

**Exit gate:** On a practice application with its source, a run finds a weakness in code, proves it with a request, and reports both as one finding, without leaving its scope.
