# Reference material — open after scoring each case

### Case 1 — CVE-2021-47153

Selected CAPEC: CAPEC-540 Overread Buffers

Reference flow:

Explore: [Identify target application] The adversary identifies a target application or program to perform the buffer overread on. Adversaries often look for applications that accept user input and that perform manual memory management. Experiment: [Find attack vector] The adversary identifies an attack vector by looking for areas in the application where they can specify to read more data than is required. Exploit: [Overread the buffer] The adversary provides input to the application that gets it to read past the bounds of a buffer, possibly revealing sensitive information that was not intended to be given to the adversary.


### Case 2 — CVE-2021-4292

Selected CAPEC: CAPEC-209 XSS Using MIME Type Mismatch

Reference flow:

Explore: [Survey the application for stored user-controllable inputs] Using a browser or an automated tool, an adversary follows all public links and actions on a web site. They record all areas that allow a user to upload content through an HTTP POST request. This is typically found in blogs or forums. (Techniques: Use a spidering tool to follow and record all links and analyze the web pages to file upload features; Use a proxy tool to record all links visited during a manual traversal of the web application.; Use a browser to manually explore the website and analyze how it is constructed. Many browsers' plugins are available to facilitate the analysis or automate the discovery.) Experiment: [Probe identified potential entry points for MIME type mismatch] The adversary uses the entry points gathered in the "Explore" phase as a target list and uploads files with scripting content, but whose MIME type is specified as a file type that cannot execute scripting content. If the application only checks the MIME type of the file, it may let the file through, causing the script to be executed by any user who accesses the file. (Techniques: Upload a script file with a MIME type of text/plain to a forum and then access the uploaded file to see if the script is executed. If possible, the script displays a unique identifier so the adversary knows for certain it was executed when testing.) [Store malicious XSS content] Once the adversary has determined which file upload locations are vulnerable to MIME type mismatch, they will upload a malicious script disguised as a non scripting file. The adversary can have many goals, from stealing session IDs, cookies, credentials, and page content from a victim. (Techniques: Use a tool such as BeEF to store a hook into the web application. This will alert the adversary when the victim has accessed the content and will give the adversary control over the victim's browser, allowing them access to cookies, user screenshot, user clipboard, and more complex XSS attacks.) Exploit: [Get victim to view stored content] In order for the attack to be successful, the victim needs to view the stored malicious content on the webpage. (Techniques: Send a phishing email to the victim containing a URL that will direct them to the malicious stored content.; Simply wait for a victim to view the content. This is viable in situations where content is posted to a popular public forum.)


### Case 3 — CVE-2021-41918

Selected CAPEC: CAPEC-209 XSS Using MIME Type Mismatch

Reference flow:

Explore: [Survey the application for stored user-controllable inputs] Using a browser or an automated tool, an adversary follows all public links and actions on a web site. They record all areas that allow a user to upload content through an HTTP POST request. This is typically found in blogs or forums. (Techniques: Use a spidering tool to follow and record all links and analyze the web pages to file upload features; Use a proxy tool to record all links visited during a manual traversal of the web application.; Use a browser to manually explore the website and analyze how it is constructed. Many browsers' plugins are available to facilitate the analysis or automate the discovery.) Experiment: [Probe identified potential entry points for MIME type mismatch] The adversary uses the entry points gathered in the "Explore" phase as a target list and uploads files with scripting content, but whose MIME type is specified as a file type that cannot execute scripting content. If the application only checks the MIME type of the file, it may let the file through, causing the script to be executed by any user who accesses the file. (Techniques: Upload a script file with a MIME type of text/plain to a forum and then access the uploaded file to see if the script is executed. If possible, the script displays a unique identifier so the adversary knows for certain it was executed when testing.) [Store malicious XSS content] Once the adversary has determined which file upload locations are vulnerable to MIME type mismatch, they will upload a malicious script disguised as a non scripting file. The adversary can have many goals, from stealing session IDs, cookies, credentials, and page content from a victim. (Techniques: Use a tool such as BeEF to store a hook into the web application. This will alert the adversary when the victim has accessed the content and will give the adversary control over the victim's browser, allowing them access to cookies, user screenshot, user clipboard, and more complex XSS attacks.) Exploit: [Get victim to view stored content] In order for the attack to be successful, the victim needs to view the stored malicious content on the webpage. (Techniques: Send a phishing email to the victim containing a URL that will direct them to the malicious stored content.; Simply wait for a victim to view the content. This is viable in situations where content is posted to a popular public forum.)


### Case 4 — CVE-2021-4377

Selected CAPEC: CAPEC-116 Excavation

Reference flow:

Explore: Experiment: Exploit:


### Case 5 — CVE-2021-43588

Selected CAPEC: CAPEC-10 Buffer Overflow via Environment Variables

Reference flow:

Explore: [Identify target application] The adversary identifies a target application or program to perform the buffer overflow on. In this attack the adversary looks for an application that loads the content of an environment variable into a buffer. Experiment: [Find injection vector] The adversary identifies an injection vector to deliver the excessive content to the targeted application's buffer. (Techniques: Change the values of environment variables thought to be used by the application to contain excessive data. If the program is loading the value of the environment variable into a buffer, this could cause a crash and an attack vector will be found.) [Craft overflow content] The adversary crafts the content to be injected. If the intent is to simply cause the software to crash, the content need only consist of an excessive quantity of random data. If the intent is to leverage the overflow for execution of arbitrary code, the adversary crafts the payload in such a way that the overwritten return address is replaced with one of the adversary's choosing. (Techniques: Create malicious shellcode that will execute when the program execution is returned to it.; Use a NOP-sled in the overflow content to more easily "slide" into the malicious code. This is done so that the exact return address need not be correct, only in the range of all of the NOPs) Exploit: [Overflow the buffer] Using the injection vector, the adversary injects the crafted overflow content into the buffer.


### Case 6 — CVE-2021-46560

Selected CAPEC: CAPEC-136 LDAP Injection

Reference flow:

Explore: [Survey application] The attacker takes an inventory of the entry points of the application. (Techniques: Spider web sites for all available links; Sniff network communications with application using a utility such as WireShark.) Experiment: [Determine user-controllable input susceptible to LDAP injection] For each user-controllable input that the attacker suspects is vulnerable to LDAP injection, attempt to inject characters that have special meaning in LDAP (such as a single quote character, etc.). The goal is to create a LDAP query with an invalid syntax (Techniques: Use web browser to inject input through text fields or through HTTP GET parameters; Use a web application debugging tool such as Tamper Data, TamperIE, WebScarab,etc. to modify HTTP POST parameters, hidden fields, non-freeform fields, or other HTTP header.; Use modified client (modified by reverse engineering) to inject input.) [Try to exploit the LDAP injection vulnerability] After determining that a given input is vulnerable to LDAP Injection, hypothesize what the underlying query looks like. Possibly using a tool, iteratively try to add logic to the query to extract information from the LDAP, or to modify or delete information in the LDAP. (Techniques: Add logic to the LDAP query to change the meaning of that command. Automated tools could be used to generate the LDAP injection strings.; Use a web application debugging tool such as Tamper Data, TamperIE, WebScarab,etc. to modify HTTP POST parameters, hidden fields, non-freeform fields, or other HTTP header.) Exploit:


### Case 7 — CVE-2021-4297

Selected CAPEC: CAPEC-1 Accessing Functionality Not Properly Constrained by ACLs

Reference flow:

Explore: [Survey] The attacker surveys the target application, possibly as a valid and authenticated user (Techniques: Spidering web sites for all available links; Brute force guessing of resource names; Brute force guessing of user names / credentials; Brute force guessing of function names / actions) [Identify Functionality] At each step, the attacker notes the resource or functionality access mechanism invoked upon performing specific actions (Techniques: Use the web inventory of all forms and inputs and apply attack data to those inputs.; Use a packet sniffer to capture and record network traffic; Execute the software in a debugger and record API calls into the operating system or important libraries. This might occur in an environment other than a production environment, in order to find weaknesses that can be exploited in a production environment.) Experiment: [Iterate over access capabilities] Possibly as a valid user, the attacker then tries to access each of the noted access mechanisms directly in order to perform functions not constrained by the ACLs. (Techniques: Fuzzing of API parameters (URL parameters, OS API parameters, protocol parameters)) Exploit:


### Case 8 — CVE-2021-47856

Selected CAPEC: CAPEC-209 XSS Using MIME Type Mismatch

Reference flow:

Explore: [Survey the application for stored user-controllable inputs] Using a browser or an automated tool, an adversary follows all public links and actions on a web site. They record all areas that allow a user to upload content through an HTTP POST request. This is typically found in blogs or forums. (Techniques: Use a spidering tool to follow and record all links and analyze the web pages to file upload features; Use a proxy tool to record all links visited during a manual traversal of the web application.; Use a browser to manually explore the website and analyze how it is constructed. Many browsers' plugins are available to facilitate the analysis or automate the discovery.) Experiment: [Probe identified potential entry points for MIME type mismatch] The adversary uses the entry points gathered in the "Explore" phase as a target list and uploads files with scripting content, but whose MIME type is specified as a file type that cannot execute scripting content. If the application only checks the MIME type of the file, it may let the file through, causing the script to be executed by any user who accesses the file. (Techniques: Upload a script file with a MIME type of text/plain to a forum and then access the uploaded file to see if the script is executed. If possible, the script displays a unique identifier so the adversary knows for certain it was executed when testing.) [Store malicious XSS content] Once the adversary has determined which file upload locations are vulnerable to MIME type mismatch, they will upload a malicious script disguised as a non scripting file. The adversary can have many goals, from stealing session IDs, cookies, credentials, and page content from a victim. (Techniques: Use a tool such as BeEF to store a hook into the web application. This will alert the adversary when the victim has accessed the content and will give the adversary control over the victim's browser, allowing them access to cookies, user screenshot, user clipboard, and more complex XSS attacks.) Exploit: [Get victim to view stored content] In order for the attack to be successful, the victim needs to view the stored malicious content on the webpage. (Techniques: Send a phishing email to the victim containing a URL that will direct them to the malicious stored content.; Simply wait for a victim to view the content. This is viable in situations where content is posted to a popular public forum.)


### Case 9 — CVE-2021-42331

Selected CAPEC: CAPEC-1 Accessing Functionality Not Properly Constrained by ACLs

Reference flow:

Explore: [Survey] The attacker surveys the target application, possibly as a valid and authenticated user (Techniques: Spidering web sites for all available links; Brute force guessing of resource names; Brute force guessing of user names / credentials; Brute force guessing of function names / actions) [Identify Functionality] At each step, the attacker notes the resource or functionality access mechanism invoked upon performing specific actions (Techniques: Use the web inventory of all forms and inputs and apply attack data to those inputs.; Use a packet sniffer to capture and record network traffic; Execute the software in a debugger and record API calls into the operating system or important libraries. This might occur in an environment other than a production environment, in order to find weaknesses that can be exploited in a production environment.) Experiment: [Iterate over access capabilities] Possibly as a valid user, the attacker then tries to access each of the noted access mechanisms directly in order to perform functions not constrained by the ACLs. (Techniques: Fuzzing of API parameters (URL parameters, OS API parameters, protocol parameters)) Exploit:


### Case 10 — CVE-2021-4400

Selected CAPEC: CAPEC-111 JSON Hijacking (aka JavaScript Hijacking)

Reference flow:

Explore: [Understand How to Request JSON Responses from the Target System] An attacker first explores the target system to understand what URLs need to be provided to it in order to retrieve JSON objects that contain information of interest to the attacker. (Techniques: An attacker creates an account with the target system and observes requests and the corresponding JSON responses from the server. Understanding how to properly elicit responses from the server is crucial to the attackers' ability to craft the exploit.) Experiment: [Craft a malicious website] Exploit: [Launch JSON hijack] An attacker lures the victim to the malicious website or leverages other means to get their malicious code executing in the victim's browser. Once that happens, the malicious code makes a request to the victim target system to retrieve a JSON object with sensitive information. The request includes the victim's session cookie if the victim is logged in. (Techniques: An attacker employs a myriad of standard techniques to get the victim to visit their malicious site or by some other means get the attackers' malicious code executing in the victim's browser.)


### Case 11 — CVE-2021-43068

Selected CAPEC: CAPEC-114 Authentication Abuse

Reference flow:

Explore: Experiment: Exploit:


### Case 12 — CVE-2021-47812

Selected CAPEC: CAPEC-665 Exploitation of Thunderbolt Protection Flaws

Reference flow:

Explore: [Survey physical victim environment and potential Thunderbolt system targets] The adversary monitors the target's physical environment to identify systems with Thunderbolt interfaces, identify potential weaknesses in physical security in addition to periods of nonattendance by the victim over their Thunderbolt interface equipped devices, and when the devices are in locked or sleep state. [Evaluate the target system and its Thunderbolt interface] The adversary determines the device's operating system, Thunderbolt interface version, and any implemented Thunderbolt protections to plan the attack. Experiment: [Obtain and/or clone firmware image] The adversary physically manipulates Thunderbolt enabled devices to acquire the firmware image from the target and/or adversary Thunderbolt host controller's SPI (Serial Peripheral Interface) flash. (Techniques: Disassemble victim and/or adversary device enclosure with basic tools to gain access to Thunderbolt controller SPI flash by connecting adversary SPI programmer.; Adversary connects SPI programmer to adversary-controlled Thunderbolt enabled device to obtain/clone victim thunderbolt controller firmware image through tools/scripts.; Clone firmware image with SPI programmer and tools/scripts on adversary-controlled device.) [Parse and locate relevant firmware data structures and information based upon Thunderbolt controller model, firmware version, and other information] The acquired victim and/or adversary firmware image is parsed for specific data and other relevant identifiers required for exploitation, based upon the victim device information and firmware version. (Techniques: Utilize pre-crafted tools/scripts to parse and locate desired firmware data and modify it.; Locate DROM (Device Read Only Memory) data structure section and calculate/determine appropriate offset to replicate victim device UUID.; Locate ACL (Access Control List) data structure and calculate/determine appropriate offsets to identify victim device UUID.; Locate data structure containing challenge-response key information between appropriate offsets.) [Disable Thunderbolt security and prevent future Thunderbolt security modifications (if necessary)] The adversary overrides the target device's Thunderbolt Security Level to "None" (SL0) and/or enables block protections upon the SPI flash to prevent the ability for the victim to perform and/or recognize future Thunderbolt security modifications as well as update the Thunderbolt firmware. (Techniques: The adversary-controlled Thunderbolt device, connected to SPI programmer and victim device via Thunderbolt ports, is utilized to execute commands within tools/scripts to disable SPI flash protections, modify Thunderbolt Security Level, and enable malicious SPI flash protections.) [Modify/replace victim Thunderbolt firmware image] The modified victim and/or adversary thunderbolt firmware image is written to attacker SPI flash. Exploit: [Connect adversary-controlled thunderbolt enabled device to victim device and verify successful execution of malicious actions] The adversary needs to determine if their exploitation of selected vulnerabilities had the intended effects upon victim device. (Techniques: Observe victim device identify adversary device as the victim device and enables PCIe tunneling.; Resume victim device from sleep, connect adversary-controlled device and observe security is disabled and Thunderbolt connectivity is restored with PCIe tunneling being enabled.; Observe that in UEFI or Thunderbolt Management Tool/UI that the Security Level does not match adversary modified Security Level of "None" (SL0); Observe after installation of Firmware update that within Thunderbolt Management UI the "NVM version" is unchanged/same prior to the prompt of successful Firmware update/installation.) [Exfiltration of desired data from victim device to adversary device] Utilize PCIe tunneling to transfer desired data and information from victim device across Thunderbolt connection.


### Case 13 — CVE-2021-44209

Selected CAPEC: CAPEC-209 XSS Using MIME Type Mismatch

Reference flow:

Explore: [Survey the application for stored user-controllable inputs] Using a browser or an automated tool, an adversary follows all public links and actions on a web site. They record all areas that allow a user to upload content through an HTTP POST request. This is typically found in blogs or forums. (Techniques: Use a spidering tool to follow and record all links and analyze the web pages to file upload features; Use a proxy tool to record all links visited during a manual traversal of the web application.; Use a browser to manually explore the website and analyze how it is constructed. Many browsers' plugins are available to facilitate the analysis or automate the discovery.) Experiment: [Probe identified potential entry points for MIME type mismatch] The adversary uses the entry points gathered in the "Explore" phase as a target list and uploads files with scripting content, but whose MIME type is specified as a file type that cannot execute scripting content. If the application only checks the MIME type of the file, it may let the file through, causing the script to be executed by any user who accesses the file. (Techniques: Upload a script file with a MIME type of text/plain to a forum and then access the uploaded file to see if the script is executed. If possible, the script displays a unique identifier so the adversary knows for certain it was executed when testing.) [Store malicious XSS content] Once the adversary has determined which file upload locations are vulnerable to MIME type mismatch, they will upload a malicious script disguised as a non scripting file. The adversary can have many goals, from stealing session IDs, cookies, credentials, and page content from a victim. (Techniques: Use a tool such as BeEF to store a hook into the web application. This will alert the adversary when the victim has accessed the content and will give the adversary control over the victim's browser, allowing them access to cookies, user screenshot, user clipboard, and more complex XSS attacks.) Exploit: [Get victim to view stored content] In order for the attack to be successful, the victim needs to view the stored malicious content on the webpage. (Techniques: Send a phishing email to the victim containing a URL that will direct them to the malicious stored content.; Simply wait for a victim to view the content. This is viable in situations where content is posted to a popular public forum.)


### Case 14 — CVE-2021-42124

Selected CAPEC: CAPEC-19 Embedding Scripts within Scripts

Reference flow:

Explore: [Spider] Using a browser or an automated tool, an adversary records all entry points for inputs that happen to be reflected in a client-side script element. These script elements can be located in the HTML content (head, body, comments), in an HTML tag, XML, CSS, etc. (Techniques: Use a spidering tool to follow and record all non-static links that are likely to have input parameters (through forms, URL, fragments, etc.) actively used by the Web application.; Use a proxy tool to record all links visited during a manual traversal of the web application.; Use a browser to manually explore the website and analyze how it is constructed. Many browsers' plugins are available to facilitate the analysis or automate the discovery.) Experiment: [Probe identified potential entry points for XSS vulnerability] The adversary uses the entry points gathered in the "Explore" phase as a target list and injects various common script payloads to determine if an entry point actually represents a vulnerability and to characterize the extent to which the vulnerability can be exploited. (Techniques: Manually inject various script payloads into each identified entry point using a list of common script injection probes that typically work in a client-side script elements context and observe system behavior to determine if script was executed.; Manually inject various script payloads into each identified entry point using a list of common script injection probes that typically work in a server-side script elements context and observe system behavior to determine if script was executed.; Use an automated injection attack tool to inject various script payloads into each identified entry point using a list of common script injection probes that typically work in a client-side script elements context and observe system behavior to determine if script was executed.; Use an automated injection attack tool to inject various script payloads into each identified entry point using a list of common script injection probes that typically work in a server-side script elements context and observe system behavior to determine if script was executed.; Use a proxy tool to record results of the created requests.) Exploit: [Steal session IDs, credentials, page content, etc.] As the adversary succeeds in exploiting the vulnerability, they can choose to steal user's credentials in order to reuse or to analyze them later on. (Techniques: Develop malicious JavaScript that is injected through vectors identified during the Experiment Phase and loaded by the victim's browser and sends document information to the adversary.; Develop malicious JavaScript that injected through vectors identified during the Experiment Phase and takes commands from an adversary's server and then causes the browser to execute appropriately.) [Forceful browsing] When the adversary targets the current application or another one (through CSRF vulnerabilities), the user will then be the one who perform the attacks without being aware of it. These attacks are mostly targeting application logic flaws, but it can also be used to create a widespread attack against a particular website on the user's current network (Internet or not). (Techniques: Develop malicious JavaScript that is injected through vectors identified during the Experiment Phase and loaded by the victim's browser and performs actions on the same web site; Develop malicious JavaScript that injected through vectors identified during the Experiment Phase and takes commands from an adversary's server and then causes the browser to execute request to other web sites (especially the web applications that have CSRF vulnerabilities).) [Content spoofing] By manipulating the content, the adversary targets the information that the user would like to get from the website. (Techniques: Develop malicious JavaScript that is injected through vectors identified during the Experiment Phase and loaded by the victim's browser and exposes adversary-modified invalid information to the user on the current web page.)


### Case 15 — CVE-2021-45756

Selected CAPEC: CAPEC-10 Buffer Overflow via Environment Variables

Reference flow:

Explore: [Identify target application] The adversary identifies a target application or program to perform the buffer overflow on. In this attack the adversary looks for an application that loads the content of an environment variable into a buffer. Experiment: [Find injection vector] The adversary identifies an injection vector to deliver the excessive content to the targeted application's buffer. (Techniques: Change the values of environment variables thought to be used by the application to contain excessive data. If the program is loading the value of the environment variable into a buffer, this could cause a crash and an attack vector will be found.) [Craft overflow content] The adversary crafts the content to be injected. If the intent is to simply cause the software to crash, the content need only consist of an excessive quantity of random data. If the intent is to leverage the overflow for execution of arbitrary code, the adversary crafts the payload in such a way that the overwritten return address is replaced with one of the adversary's choosing. (Techniques: Create malicious shellcode that will execute when the program execution is returned to it.; Use a NOP-sled in the overflow content to more easily "slide" into the malicious code. This is done so that the exact return address need not be correct, only in the range of all of the NOPs) Exploit: [Overflow the buffer] Using the injection vector, the adversary injects the crafted overflow content into the buffer.


### Case 16 — CVE-2021-44566

Selected CAPEC: CAPEC-209 XSS Using MIME Type Mismatch

Reference flow:

Explore: [Survey the application for stored user-controllable inputs] Using a browser or an automated tool, an adversary follows all public links and actions on a web site. They record all areas that allow a user to upload content through an HTTP POST request. This is typically found in blogs or forums. (Techniques: Use a spidering tool to follow and record all links and analyze the web pages to file upload features; Use a proxy tool to record all links visited during a manual traversal of the web application.; Use a browser to manually explore the website and analyze how it is constructed. Many browsers' plugins are available to facilitate the analysis or automate the discovery.) Experiment: [Probe identified potential entry points for MIME type mismatch] The adversary uses the entry points gathered in the "Explore" phase as a target list and uploads files with scripting content, but whose MIME type is specified as a file type that cannot execute scripting content. If the application only checks the MIME type of the file, it may let the file through, causing the script to be executed by any user who accesses the file. (Techniques: Upload a script file with a MIME type of text/plain to a forum and then access the uploaded file to see if the script is executed. If possible, the script displays a unique identifier so the adversary knows for certain it was executed when testing.) [Store malicious XSS content] Once the adversary has determined which file upload locations are vulnerable to MIME type mismatch, they will upload a malicious script disguised as a non scripting file. The adversary can have many goals, from stealing session IDs, cookies, credentials, and page content from a victim. (Techniques: Use a tool such as BeEF to store a hook into the web application. This will alert the adversary when the victim has accessed the content and will give the adversary control over the victim's browser, allowing them access to cookies, user screenshot, user clipboard, and more complex XSS attacks.) Exploit: [Get victim to view stored content] In order for the attack to be successful, the victim needs to view the stored malicious content on the webpage. (Techniques: Send a phishing email to the victim containing a URL that will direct them to the malicious stored content.; Simply wait for a victim to view the content. This is viable in situations where content is posted to a popular public forum.)


### Case 17 — CVE-2021-44091

Selected CAPEC: CAPEC-209 XSS Using MIME Type Mismatch

Reference flow:

Explore: [Survey the application for stored user-controllable inputs] Using a browser or an automated tool, an adversary follows all public links and actions on a web site. They record all areas that allow a user to upload content through an HTTP POST request. This is typically found in blogs or forums. (Techniques: Use a spidering tool to follow and record all links and analyze the web pages to file upload features; Use a proxy tool to record all links visited during a manual traversal of the web application.; Use a browser to manually explore the website and analyze how it is constructed. Many browsers' plugins are available to facilitate the analysis or automate the discovery.) Experiment: [Probe identified potential entry points for MIME type mismatch] The adversary uses the entry points gathered in the "Explore" phase as a target list and uploads files with scripting content, but whose MIME type is specified as a file type that cannot execute scripting content. If the application only checks the MIME type of the file, it may let the file through, causing the script to be executed by any user who accesses the file. (Techniques: Upload a script file with a MIME type of text/plain to a forum and then access the uploaded file to see if the script is executed. If possible, the script displays a unique identifier so the adversary knows for certain it was executed when testing.) [Store malicious XSS content] Once the adversary has determined which file upload locations are vulnerable to MIME type mismatch, they will upload a malicious script disguised as a non scripting file. The adversary can have many goals, from stealing session IDs, cookies, credentials, and page content from a victim. (Techniques: Use a tool such as BeEF to store a hook into the web application. This will alert the adversary when the victim has accessed the content and will give the adversary control over the victim's browser, allowing them access to cookies, user screenshot, user clipboard, and more complex XSS attacks.) Exploit: [Get victim to view stored content] In order for the attack to be successful, the victim needs to view the stored malicious content on the webpage. (Techniques: Send a phishing email to the victim containing a URL that will direct them to the malicious stored content.; Simply wait for a victim to view the content. This is viable in situations where content is posted to a popular public forum.)


### Case 18 — CVE-2021-46307

Selected CAPEC: CAPEC-108 Command Line Execution through SQL Injection

Reference flow:

Explore: [Probe for SQL Injection vulnerability] The attacker injects SQL syntax into user-controllable data inputs to search unfiltered execution of the SQL syntax in a query. Experiment: Exploit: [Achieve arbitrary command execution through SQL Injection with the MSSQL_xp_cmdshell directive] The attacker leverages a SQL Injection attack to inject shell code to be executed by leveraging the xp_cmdshell directive. [Inject malicious data in the database] Leverage SQL injection to inject data in the database that could later be used to achieve command injection if ever used as a command line argument [Trigger command line execution with injected arguments] The attacker causes execution of command line functionality which leverages previously injected database content as arguments.


### Case 19 — CVE-2021-44019

Selected CAPEC: CAPEC-122 Privilege Abuse

Reference flow:

Explore: Experiment: Exploit:


### Case 20 — CVE-2021-44418

Selected CAPEC: CAPEC-10 Buffer Overflow via Environment Variables

Reference flow:

Explore: [Identify target application] The adversary identifies a target application or program to perform the buffer overflow on. In this attack the adversary looks for an application that loads the content of an environment variable into a buffer. Experiment: [Find injection vector] The adversary identifies an injection vector to deliver the excessive content to the targeted application's buffer. (Techniques: Change the values of environment variables thought to be used by the application to contain excessive data. If the program is loading the value of the environment variable into a buffer, this could cause a crash and an attack vector will be found.) [Craft overflow content] The adversary crafts the content to be injected. If the intent is to simply cause the software to crash, the content need only consist of an excessive quantity of random data. If the intent is to leverage the overflow for execution of arbitrary code, the adversary crafts the payload in such a way that the overwritten return address is replaced with one of the adversary's choosing. (Techniques: Create malicious shellcode that will execute when the program execution is returned to it.; Use a NOP-sled in the overflow content to more easily "slide" into the malicious code. This is done so that the exact return address need not be correct, only in the range of all of the NOPs) Exploit: [Overflow the buffer] Using the injection vector, the adversary injects the crafted overflow content into the buffer.

