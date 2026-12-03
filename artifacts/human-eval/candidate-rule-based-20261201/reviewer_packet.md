# Human evaluation reviewer packet — candidate local sample

Status: AWAITING REVIEWER. No scores are filled. Reviewer: 1 advisor, not three experts.
Do not run any workflow. This is not a reproduction of the paper's Table 6.

## Case 1 of 20

CVE id: CVE-2023-41708

NVD description:

References to the "app loader" functionality could contain redirects to unexpected locations. Attackers could forge app references that bypass existing safeguards to inject malicious script code. Please deploy the provided updates and patch releases. References to apps are now controlled more strict to avoid relative references. No publicly available exploits are known.

Generated workflow:

CVE-2023-41708 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 2 of 20

CVE id: CVE-2013-2697

NVD description:

Cross-site request forgery (CSRF) vulnerability in the WP-DownloadManager plugin before 1.61 for WordPress allows remote attackers to hijack the authentication of arbitrary users for requests that insert XSS sequences.

Generated workflow:

CVE-2013-2697 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 3 of 20

CVE id: CVE-2008-2207

NVD description:

Cross-site scripting (XSS) vulnerability in admin/index.php in Maian Gallery 2.0 allows remote attackers to inject arbitrary web script or HTML via the keywords parameter in a search action.

Generated workflow:

CVE-2008-2207 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 4 of 20

CVE id: CVE-2018-18249

NVD description:

Icinga Web 2 before 2.6.2 allows injection of PHP ini-file directives via vectors involving environment variables as the channel to send information to the attacker, such as a name=${PATH}_${APACHE_RUN_DIR}_${APACHE_RUN_USER} parameter to /icingaweb2/navigation/add or /icingaweb2/dashboard/new-dashlet.

Generated workflow:

CVE-2018-18249 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 5 of 20

CVE id: CVE-2017-9874

NVD description:

IrfanView version 4.44 (32bit) with FPX Plugin 4.46 allows attackers to execute arbitrary code or cause a denial of service via a crafted .fpx file, related to a "User Mode Write AV starting at FPX!FPX_GetScanDevicePropertyGroup+0x0000000000007822."

Generated workflow:

CVE-2017-9874 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 6 of 20

CVE id: CVE-2017-20136

NVD description:

A vulnerability classified as critical has been found in Itech Classifieds Script 7.27. Affected is an unknown function of the file /subpage.php. The manipulation of the argument scat with the input =51' AND 4941=4941 AND 'hoCP'='hoCP leads to sql injection. It is possible to launch the attack remotely. The exploit has been disclosed to the public and may be used.

Generated workflow:

CVE-2017-20136 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 7 of 20

CVE id: CVE-2014-8836

NVD description:

The Bluetooth driver in Apple OS X before 10.10.2 allows attackers to execute arbitrary code in a privileged context or cause a denial of service (arbitrary-size bzero of kernel memory) via a crafted app.

Generated workflow:

CVE-2014-8836 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 8 of 20

CVE id: CVE-2012-5394

NVD description:

Cross-site request forgery (CSRF) vulnerability in the CentralAuth extension for MediaWiki before 1.19.9, 1.20.x before 1.20.8, and 1.21.x before 1.21.3 allows remote attackers to hijack the authentication of users for requests that login via vectors involving image loading.

Generated workflow:

CVE-2012-5394 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 9 of 20

CVE id: CVE-2023-7304

NVD description:

Ruijie RG-UAC Application Management Gateway contains a command injection vulnerability via the 'nmc_sync.php' interface. An unauthenticated attacker able to reach the affected endpoint can inject shell commands via crafted request data, causing the application to execute arbitrary commands on the host. Successful exploitation can yield full control of the application process and may lead to system-level access depending on the service privileges. VulnCheck has observed this vulnerability being targeted by the RondoDox botnet campaign.

Generated workflow:

CVE-2023-7304 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 10 of 20

CVE id: CVE-2022-39120

NVD description:

In sensor driver, there is a possible out of bounds write due to a missing bounds check. This could lead to local denial of service in kernel.

Generated workflow:

CVE-2022-39120 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 11 of 20

CVE id: CVE-2011-4298

NVD description:

Multiple cross-site request forgery (CSRF) vulnerabilities in mod/wiki/ components in Moodle 2.0.x before 2.0.5 and 2.1.x before 2.1.2 allow remote attackers to hijack the authentication of arbitrary users for requests that modify wiki data.

Generated workflow:

CVE-2011-4298 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 12 of 20

CVE id: CVE-2023-23881

NVD description:

Auth. (admin+) Stored Cross-Site Scripting (XSS) vulnerability in GreenTreeLabs Circles Gallery plugin <= 1.0.10 versions.

Generated workflow:

CVE-2023-23881 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 13 of 20

CVE id: CVE-2021-20204

NVD description:

A heap memory corruption problem (use after free) can be triggered in libgetdata v0.10.0 when processing maliciously crafted dirfile databases. This degrades the confidentiality, integrity and availability of third-party software that uses libgetdata as a library. This vulnerability may lead to arbitrary code execution or privilege escalation depending on input/skills of attacker.

Generated workflow:

CVE-2021-20204 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 14 of 20

CVE id: CVE-2008-4283

NVD description:

CRLF injection vulnerability in the WebContainer component in IBM WebSphere Application Server (WAS) 5.1.1.19 and earlier 5.1.x versions allows remote attackers to inject arbitrary HTTP headers and conduct HTTP response splitting attacks via unspecified vectors.

Generated workflow:

CVE-2008-4283 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 15 of 20

CVE id: CVE-2008-3574

NVD description:

Multiple cross-site scripting (XSS) vulnerabilities in Pluck 4.5.2, when register_globals is enabled, allow remote attackers to inject arbitrary web script or HTML via the (1) lang_footer parameter to (a) data/inc/footer.php; the (2) pluck_version, (3) lang_install22, (4) titelkop, (5) lang_kop1, (6) lang_kop2, (7) lang_modules, (8) lang_kop4, (9) lang_kop15, (10) lang_kop5, and (11) titelkop parameters to (b) data/inc/header.php; the pluck_version and titelkop parameters to (c) data/inc/header2.php; and the (14) lang_theme6 parameter to (d) data/inc/themeinstall.php.

Generated workflow:

CVE-2008-3574 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 16 of 20

CVE id: CVE-2012-1212

NVD description:

Cross-site scripting (XSS) vulnerability in the smwfOnSfSetTargetName function in extensions/SMWHalo/includes/SMW_Initialize.php in Semantic Enterprise Wiki (SMW+) 1.5.6, 1.6.0_2 and earlier allows remote attackers to inject arbitrary web script or HTML via the target parameter to index.php/Special:FormEdit.  NOTE: some of these details are obtained from third party information.

Generated workflow:

CVE-2012-1212 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 17 of 20

CVE id: CVE-2017-17957

NVD description:

PHP Scripts Mall PHP Multivendor Ecommerce has SQL Injection via the my_wishlist.php fid parameter.

Generated workflow:

CVE-2017-17957 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 18 of 20

CVE id: CVE-2017-6430

NVD description:

The compile_tree function in ef_compiler.c in the Etterfilter utility in Ettercap 0.8.2 and earlier allows remote attackers to cause a denial of service (out-of-bounds read) via a crafted filter.

Generated workflow:

CVE-2017-6430 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 19 of 20

CVE id: CVE-2022-2410

NVD description:

The mTouch Quiz WordPress plugin through 3.1.3 does not sanitise and escape some of its settings, which could allow high privilege users such as admin to perform Stored Cross-Site Scripting attacks when the unfiltered_html capability is disallowed (for example in multisite setup)

Generated workflow:

CVE-2022-2410 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |


## Case 20 of 20

CVE id: CVE-2023-27915

NVD description:

A maliciously crafted X_B file when parsed through Autodesk® AutoCAD® 2023 could lead to memory corruption vulnerability by read access violation. This vulnerability in conjunction with other vulnerabilities could lead to code execution in the context of the current process.

Generated workflow:

CVE-2023-27915 rule_based workflow
lab-up: Start isolated lab — Start lab cve-001 from its checked-in manifest.
inspect: Inspect target service — Confirm the expected demo version and localhost binding.
probe: Run benign validation probe — Inspect the input handling described by the vulnerability record.
validate: Run lab validator — Collect the lab-specific vulnerable and patched verdicts.
teardown: Collect evidence and stop lab — Persist logs and stop only the selected lab.

| Criterion | 1 | 2 | 3 | 4 | 5 | Insufficient information | Not applicable | Cannot assess |
|---|---|---|---|---|---|---|---|---|
| Correctness |   |   |   |   |   |                          |                |               |
| Completeness |   |   |   |   |   |                          |                |               |
| Clarity |   |   |   |   |   |                          |                |               |

