# Human evaluation reviewer packet — candidate local sample

Status: AWAITING REVIEWER. No scores are filled. Reviewer: 1 advisor, not three experts.
Do not run any workflow. This is not a reproduction of the paper's Table 6.

## Case 1 of 20

CVE id: CVE-2021-47153

NVD description:

In the Linux kernel, the following vulnerability has been resolved:

i2c: i801: Don't generate an interrupt on bus reset

Now that the i2c-i801 driver supports interrupts, setting the KILL bit
in a attempt to recover from a timed out transaction triggers an
interrupt. Unfortunately, the interrupt handler (i801_isr) is not
prepared for this situation and will try to process the interrupt as
if it was signaling the end of a successful transaction. In the case
of a block transaction, this can result in an out-of-range memory
access.

This condition was reproduced several times by syzbot:
https://syzkaller.appspot.com/bug?extid=ed71512d469895b5b34e
https://syzkaller.appspot.com/bug?extid=8c8dedc0ba9e03f6c79e
https://syzkaller.appspot.com/bug?extid=c8ff0b6d6c73d81b610e
https://syzkaller.appspot.com/bug?extid=33f6c360821c399d69eb
https://syzkaller.appspot.com/bug?extid=be15dc0b1933f04b043a
https://syzkaller.appspot.com/bug?extid=b4d3fd1dfd53e90afd79

So disable interrupts while trying to reset the bus. Interrupts will
be enabled again for the following transaction.

Generated workflow:

CVE-2021-47153 rule_based workflow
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

CVE id: CVE-2021-4292

NVD description:

A vulnerability was found in OpenMRS Admin UI Module up to 1.4.x. It has been rated as problematic. This issue affects some unknown processing of the file omod/src/main/webapp/pages/metadata/privileges/privilege.gsp of the component Manage Privilege Page. The manipulation leads to cross site scripting. The attack may be initiated remotely. Upgrading to version 1.5.0 is able to address this issue. The name of the patch is 4f8565425b7c74128dec9ca46dfbb9a3c1c24911. It is recommended to upgrade the affected component. The identifier VDB-216917 was assigned to this vulnerability.

Generated workflow:

CVE-2021-4292 rule_based workflow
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

CVE id: CVE-2021-41918

NVD description:

webTareas version 2.4 and earlier allows an authenticated user to inject arbitrary web script or HTML due to incorrect sanitization of user-supplied data and achieve a Reflected Cross-Site Scripting attack against the platform users and administrators. The issue affects every endpoint on the application because it is related on how each URL is echoed back on every response page.

Generated workflow:

CVE-2021-41918 rule_based workflow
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

CVE id: CVE-2021-4377

NVD description:

The Doneren met Mollie plugin for WordPress is vulnerable to Sensitive Data Exposure in versions up to, and including, 2.8.5 via the dmm_export_donations() function which is called via the admin_post_dmm_export hook due to missing capability checks. This can allow authenticated attackers to extract a CSV file that contains sensitive information about the donors.

Generated workflow:

CVE-2021-4377 rule_based workflow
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

CVE id: CVE-2021-43588

NVD description:

Dell EMC Data Protection Central version 19.5 contains an Improper Input Validation Vulnerability. A remote unauthenticated attacker could potentially exploit this vulnerability, leading to denial of service.

Generated workflow:

CVE-2021-43588 rule_based workflow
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

CVE id: CVE-2021-46560

NVD description:

The firmware on Moxa TN-5900 devices through 3.1 allows command injection that could lead to device damage.

Generated workflow:

CVE-2021-46560 rule_based workflow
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

CVE id: CVE-2021-4297

NVD description:

A vulnerability has been found in trampgeek jobe up to 1.6.4 and classified as problematic. This vulnerability affects the function runs_post of the file application/controllers/Restapi.php. The manipulation of the argument sourcefilename leads to an unknown weakness. Upgrading to version 1.6.5 is able to address this issue. The patch is identified as 694da5013dbecc8d30dd83e2a83e78faadf93771. It is recommended to upgrade the affected component. VDB-217174 is the identifier assigned to this vulnerability.

Generated workflow:

CVE-2021-4297 rule_based workflow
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

CVE id: CVE-2021-47856

NVD description:

Easy Cart Shopping Cart 2021 contains a non-persistent cross-site scripting vulnerability in the search module's keyword parameter. Remote attackers can inject malicious script code through the search input to compromise user sessions and manipulate application content.

Generated workflow:

CVE-2021-47856 rule_based workflow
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

CVE id: CVE-2021-42331

NVD description:

The “Study Edit” function of ShinHer StudyOnline System does not perform permission control. After logging in with user’s privilege, remote attackers can access and edit other users’ tutorial schedule by crafting URL parameters.

Generated workflow:

CVE-2021-42331 rule_based workflow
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

CVE id: CVE-2021-4400

NVD description:

The Better Search plugin for WordPress is vulnerable to Cross-Site Request Forgery in versions up to, and including, 2.5.2. This is due to missing or incorrect nonce validation on the bsearch_process_settings_import() and bsearch_process_settings_export() functions. This makes it possible for unauthenticated attackers to import and export settings via a forged request granted they can trick a site administrator into performing an action such as clicking on a link.

Generated workflow:

CVE-2021-4400 rule_based workflow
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

CVE id: CVE-2021-43068

NVD description:

A improper authentication in Fortinet FortiAuthenticator version 6.4.0 allows user to bypass the second factor of authentication via a RADIUS login portal.

Generated workflow:

CVE-2021-43068 rule_based workflow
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

CVE id: CVE-2021-47812

NVD description:

GravCMS 1.10.7 contains an unauthenticated vulnerability that allows remote attackers to write arbitrary YAML configuration and execute PHP code through the scheduler endpoint. Attackers can exploit the admin-nonce parameter to inject base64-encoded payloads and create malicious custom jobs with system command execution.

Generated workflow:

CVE-2021-47812 rule_based workflow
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

CVE id: CVE-2021-44209

NVD description:

OX App Suite through 7.10.5 allows XSS via an HTML 5 element such as AUDIO.

Generated workflow:

CVE-2021-44209 rule_based workflow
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

CVE id: CVE-2021-42124

NVD description:

An improper access control vulnerability exists in Ivanti Avalanche before 6.3.3 allows an attacker with access to the Inforail Service to perform a session takeover.

Generated workflow:

CVE-2021-42124 rule_based workflow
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

CVE id: CVE-2021-45756

NVD description:

Asus RT-AC68U <3.0.0.4.385.20633 and RT-AC5300 <3.0.0.4.384.82072 are affected by a buffer overflow in blocking_request.cgi.

Generated workflow:

CVE-2021-45756 rule_based workflow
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

CVE id: CVE-2021-44566

NVD description:

A Cross Site Scripting (XSS) vulnerability exists in RosarioSIS before 4.3 via the SanitizeMarkDown function in ProgramFunctions/MarkDownHTML.fnc.php.

Generated workflow:

CVE-2021-44566 rule_based workflow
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

CVE id: CVE-2021-44091

NVD description:

A Cross-Site Scripting (XSS) vulnerability exists in Courcecodester Multi Restaurant Table Reservation System 1.0 in register.php via the (1) fullname, (2) phone, and (3) address parameters.

Generated workflow:

CVE-2021-44091 rule_based workflow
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

CVE id: CVE-2021-46307

NVD description:

An SQL Injection vulnerability exists in Projectworlds Online Examination System 1.0 via the eid parameter in account.php.

Generated workflow:

CVE-2021-46307 rule_based workflow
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

CVE id: CVE-2021-44019

NVD description:

An unnecessary privilege vulnerability in Trend Micro Worry-Free Business Security 10.0 SP1 could allow a local attacker to escalate privileges on affected installations. Please note: an attacker must first obtain the ability to execute low-privileged code on the target system in order to exploit this vulnerability. This vulnerability is similar to but not identical to CVE-2021-44020 and 44021.

Generated workflow:

CVE-2021-44019 rule_based workflow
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

CVE id: CVE-2021-44418

NVD description:

A denial of service vulnerability exists in the cgiserver.cgi JSON command parser functionality of reolink RLC-410W v3.0.0.136_20121102. A specially-crafted HTTP request can lead to a reboot. GetMdState param is not object. An attacker can send an HTTP request to trigger this vulnerability.

Generated workflow:

CVE-2021-44418 rule_based workflow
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

