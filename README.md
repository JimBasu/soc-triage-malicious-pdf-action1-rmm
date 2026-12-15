# SOC Tier 1 Investigation: Malicious PDF Phishing Lure Deploying Action1 RMM

## Investigation Overview

| Field | Details |
| :--- | :--- |
| **Investigation Type** | SOC Tier 1 Malware Triage, Threat Intelligence & Threat Hunting |
| **Primary Artifact** | `Transaction_receipt.pdf` (also observed as `invoice.pdf`) |
| **SHA-256** | `996672367ea46d6a367ba0329f7d62cb761ba860f2f482651c65d9ef84a10863` |
| **Verdict** | **Malicious (High Confidence)** — Multi-stage phishing lure deploying unauthorized Remote Monitoring & Management (RMM) software |
| **Threat Pattern** | Malspam → PDF Social Engineering → Living off Trusted Sites (`vercel[.]app`) → HTA / LOLBin Staging → Action1 RMM Persistence |
| **Tools Used** | MalwareBazaar, ANY.RUN (Public Interactive Sandbox), VirusTotal, MITRE ATT&CK, Microsoft Defender / Sentinel KQL |

---

## Executive Summary

This investigation documents a complete SOC Tier 1 triage of a real-world malicious PDF (`Transaction_receipt.pdf`) distributed via malspam between October and November 2026. Rather than exploiting the PDF reader with embedded JavaScript or shellcode, the file relies on visual social engineering—displaying a blurred receipt obscured by a fake Adobe-branded overlay claiming an update to *"Adobe Flash Reader"* is required.

Because the PDF contains no traditional exploit code, **33 of 62 security engines on VirusTotal failed to flag it**, and **four automated sandboxes returned zero detections**. By pivoting safely on the file hash into an interactive ANY.RUN detonation, the full multi-stage attack chain was uncovered: clicking the lure fetches a `.zip` archive hosted on a legitimate developer cloud platform (`user-iota-lake[.]vercel[.]app`), executes a malicious HTML Application (`adobe_updaters.hta`) that abuses Windows UAC and built-in binaries (`mshta.exe`, `curl.exe`, `msiexec.exe`), and silently installs **Action1 RMM** (`action1_agent.exe`) as a persistent Windows service that beacons to `server.na-2.action1[.]com`.

---

## Methodology & OPSEC Controls

To mirror real-world SOC Tier 1 operational standards and maintain zero host exposure, this investigation followed a strict **browser-only triage workflow**:

* **No Local Download or Detonation:** Live malware samples were never downloaded or executed on the analyst workstation. All cross-platform pivoting was performed strictly via cryptographic hashes (`SHA-256`).
* **Hash Searching Over File Uploading:** Threat intelligence lookups were conducted by hash search rather than re-uploading files—preventing data leakage and avoiding tipping off threat actors in enterprise scenarios.
* **Defanged Indicators:** All malicious URLs, domains, and IP addresses in this report are defanged (`hxxps://`, `[.]`) to prevent accidental clicks.
* **AI Output Verification:** AI-generated static insights were cross-checked directly against live sandbox telemetry and script contents rather than accepted at face value.

---

## Phase 1: Metadata Triage & Initial Hypothesis (MalwareBazaar)

Initial triage began on MalwareBazaar by reviewing surface indicators before examining any behavioral output.

* **File Name & Lure Theme:** `Transaction_receipt.pdf` (later confirmed on VirusTotal as also distributed under `invoice.pdf`) — a classic financial lure engineered to create urgency and trick recipients into interacting with the file.
* **File Size & Structure:** `200,249 bytes` (`195.56 KB`), PDF v1.3, 1 page. Its compact size aligned with a link-based phishing lure rather than a large embedded binary.
* **Delivery & Timeline:** Delivered via email attachment (`malspam`). Created `2026-10-13 20:11:29 UTC`, first observed on MalwareBazaar `2026-10-19 15:37:15 UTC` (origin `CH`), with active VirusTotal submissions continuing through `2026-11-14`.
* **Community Threat Intelligence:** Reporter comments (`TomU`) linked the PDF to a multi-stage chain hosted on Vercel (`adobe_updaters.zip` → `adobe_updaters.hta` → `wafaction1.msi`) alongside a decoy `payment_receipt.pdf`.
* **Mixed Initial Verdicts:** Several automated scanners listed on MalwareBazaar marked the file `Clean` or `Benign` (DocGuard, Inlyse Malware.AI), reinforcing why signature checks alone cannot clear suspicious email attachments.

<img width="940" height="565" alt="image" src="https://github.com/user-attachments/assets/09a2046d-d382-4511-9284-6660949c136c" />

*Figure 1: MalwareBazaar results filtered by `file_type:pdf`, showing the selected `Action1RMM` sample.*

<img width="940" height="393" alt="image" src="https://github.com/user-attachments/assets/7a93a0a4-8a0b-43b5-818e-55b0fa0b593a" />

*Figure 2: Cryptographic hashes, filename (`Transaction_receipt.pdf`), and file size metadata.*

<img width="940" height="434" alt="image" src="https://github.com/user-attachments/assets/c19320ca-2341-4189-ad79-e820f723afdf" />

*Figure 3: Sample tags and reporter comment linking staged Vercel URLs and downstream hashes.*


### Working Hypothesis
> *This sample is a malspam phishing lure masquerading as a transaction receipt. Rather than exploiting the PDF viewer directly, it uses an embedded link and fake software update pretext to coerce the recipient into downloading a staged `.zip`/`.hta` payload from Vercel, ultimately installing Action1 RMM for persistent unauthorized remote access.*

---

## Phase 2: Interactive Dynamic Analysis & Script Dissection (ANY.RUN)

Searching the PDF's SHA-256 on ANY.RUN returned five public detonations—all flagged **Malicious activity**. Three runs only captured partial PDF opening (`phish-ml-pdf`, `arch-scr`), while the **19 October 2026 (17:01 UTC)** run captured the full kill chain (`phish-ml-pdf`, `arch-scr`, `rat`, `rmm-tool`, `action1`, `evasion`) and was selected for deep review.

<img width="940" height="261" alt="image" src="https://github.com/user-attachments/assets/499b9c5f-e5b5-4c07-ab0f-b8a7b0c10766" />

*Figure 4: Public ANY.RUN submissions matching the PDF SHA-256 hash, showing five malicious detonations.*
### Execution Chain Breakdown

1. **Lure Trigger (`PID 6012` → `PID 3212`):** `Acrobat.exe` opens `Transaction_receipt.pdf` from `%TEMP%`. Interacting with the lure spawns `msedge.exe` with `--single-argument hxxps://user-iota-lake[.]vercel[.]app/adobe_updaters.zip`. Standard Chromium child threads (`crashpad-handler`, `gpu-process`, `NetworkService`, `renderer`) were identified and excluded as benign browser noise.
2. **Privilege Escalation (`PID 9904`):** Executing the extracted `adobe_updaters.hta` triggers `consent.exe` (Windows UAC prompt) via `"runas"` to obtain Administrator privileges.
3. **Silent MSI Installation (`PID 9912`):** `msiexec.exe` runs silently in the background to install the downloaded `wafaction1.msi` package.
4. **Persistent RMM Service (`PID 9200`):** `action1_agent.exe` is installed and launched as a persistent Windows service (`SER` / `PE`), followed by `WmiPrvSE.exe` (`PID 4592`, `9360`) performing system inventory queries.
5. **Post-Install PowerShell & User Discovery:** Expanding `action1_agent.exe` reveals three hidden PowerShell processes (`PID 9328`, `9696`, `8320`) launched with `-NoLogo -NonInteractive -NoProfile -ExecutionPolicy Bypass`—triggering ANY.RUN's `[8320] powershell.exe ACTION1 has been detected` alert—alongside `action1_agent.exe loggedonuser` to enumerate the active user session.

<img width="925" height="713" alt="image" src="https://github.com/user-attachments/assets/f072519a-0258-4ea7-a3b0-f3b914e7e401" />

*Figure 5: Collapsed ANY.RUN process tree showing execution from `Acrobat.exe` and `msedge.exe` through `consent.exe`, `msiexec.exe`, and `action1_agent.exe`.*

<img width="931" height="676" alt="image" src="https://github.com/user-attachments/assets/162bf32a-b793-4d1d-8c35-ccfa2780c20e" />

*Figure 6: Expanded `action1_agent.exe` (`PID 9200`) tree showing hidden PowerShell execution (`-ExecutionPolicy Bypass`) and `loggedonuser` discovery.*

### Dissecting `adobe_updaters.hta` (Observed in Sandbox Capture)

Reviewing the plaintext script captured during detonation revealed deliberate defense evasion and Living-off-the-Land Binary (LOLBin) abuse:

* **UAC Elevation Loop:** Checks `hasAdmin()`; if unprivileged, re-launches itself via `mshta.exe` with `"runas"` and `/elevated`.
* **Window Hiding:** Uses `shrinkFrame()` to resize the HTA window to `1x1` (`window.resizeTo(1, 1)`) and move it off-screen (`window.moveTo(-32000, -32000)`) so execution stays invisible to the user.
* **Mark-of-the-Web (MotW) Removal:** Calls `removeZoneMark()` on both the HTA host file and downloaded MSI, deleting their NTFS Alternate Data Stream via `cmd.exe /c del /f /q "<path>:Zone.Identifier"` to strip Windows security zone warnings.
* **Sandbox Delay:** Uses `cmd.exe /c ping -n 3 127.0.0.1 >nul` (and `-n 4`) as a lightweight sleep timer to evade short automated scans.
* **Decoy Distraction:** Opens `hxxps://user-iota-lake[.]vercel[.]app/payment_receipt.pdf` so the victim sees a plausible receipt while installation happens silently behind the scenes.
* **String Obfuscation & LOLBin Download:** Splits staging URLs and binary names with string concatenation (`.../waf` + `action1.msi`, `.../p` + `ayment_receipt.pdf`, `curl` + `.exe`, `msiexec` + `.exe`) to bypass naive keyword checks, then invokes `C:\Windows\System32\curl.exe --silent --location --fail` to drop `wafaction1.msi` into `%TEMP%`.
* **Silent Execution & Cleanup:** Invokes `C:\Windows\System32\msiexec.exe` with `/package <pkgFile> /quiet /norestart` in a hidden window (`0`), then closes the HTA frame via `endFrame()`.

<img width="928" height="476" alt="image" src="https://github.com/user-attachments/assets/a7fafd6a-29af-4a07-a0d7-4486c4fbf48b" />


*Figure 7: Plaintext `adobe_updaters.hta` payload logic captured in ANY.RUN, showing the `hasAdmin()` UAC re-launch via `mshta.exe`, `ping` delays, decoy receipt execution, and silent `curl.exe` download of `wafaction1.msi`.*


<img width="931" height="428" alt="image" src="https://github.com/user-attachments/assets/1079215f-117d-4216-becd-5dc35097a4db" />


*Figure 8: Continuation of `adobe_updaters.hta` showing silent `msiexec.exe` installation (`/quiet /norestart`), off-screen window hiding (`shrinkFrame()`), and Mark-of-the-Web removal via `:Zone.Identifier` deletion.*




### Legitimate Windows Binaries vs. Malicious Payload
A core Tier 1 skill is separating abused OS utilities from dropped third-party tools:
* **Abused Legitimate Binaries (LOLBins):** `msedge.exe`, `mshta.exe`, `consent.exe`, `cmd.exe`, `curl.exe`, `msiexec.exe`, `powershell.exe`, `WmiPrvSE.exe` (all standard Microsoft binaries misused in an anomalous parent-child sequence).
* **Benign System Noise Excluded:** `conhost.exe`, `AcroCEF.exe`, `slui.exe`, `MoUsoCoreWorker.exe`, `svchost.exe` background telemetry.
* **Unauthorized Dropped Payload:** `action1_agent.exe` — a legitimate, digitally signed commercial RMM agent weaponized in a "Bring Your Own RMM" attack to blend in with standard IT administration tools.

---

## Phase 3: Network Behavior & Infrastructure Analysis (ANY.RUN)

Inspecting the **Network Threats** and **DNS Requests** tabs confirmed how the campaign blends into normal enterprise traffic by abusing trusted SaaS providers:

1. **Staging Infrastructure (`5595 ms` – `7128 ms`):** Intrusion detection signatures (`ET INFO`) flagged DNS queries and HTTP traffic from `svchost.exe` and `msedge.exe` to `vercel[.]app` (*"Actor Abused Cloud Hosting Service"*), resolving to `64.29.17[.]3` and `216.198.79[.]3`.
2. **RMM C2 Callback (`30268 ms` – `30321 ms`):** Immediately after installation, `action1_agent.exe` (`PID 9200`) resolved `server.na-2.action1[.]com` to `54.244.151[.]59` and `52.41.75[.]35` and established an encrypted TLS connection (flagged via `ET INFO Observed RMM Domain in TLS SNI (*.action1.com)`).


<img width="940" height="172" alt="image" src="https://github.com/user-attachments/assets/870064a7-2102-4b1d-b8a0-2469ba48ab4f" />


*Figure 9: ANY.RUN `Network Threats` tab showing five low-severity informational alerts (`ET INFO` / `ANY.RUN`) for `vercel[.]app` cloud hosting and `*.action1[.]com` RMM activity.*


<img width="940" height="249" alt="image" src="https://github.com/user-attachments/assets/1d07e824-1e26-4325-9877-681eec1734b1" />


*Figure 10: ANY.RUN `DNS Requests` tab capturing the `vercel[.]app` lookup (`6224 ms`) resolving to shared hosting IPs `64.29.17[.]3` and `216.198.79[.]3`.*


<img width="940" height="281" alt="image" src="https://github.com/user-attachments/assets/14880ec4-2172-4f85-9792-e2aeef1b0029" />


*Figure 11: ANY.RUN `DNS Requests` tab capturing the post-install callback lookup (`30321 ms`) for `server.na-2.action1[.]com` resolving to `54.244.151[.]59` and `52.41.75[.]35`.*


> **Operational Blocking Nuance:** All five network alerts were classified as low-severity `Misc activity` / `Not Suspicious Traffic` because both Vercel and Action1 are legitimate services. In production, defenders should block **only the specific attacker subdomain** (`user-iota-lake[.]vercel[.]app`)—never the entire `vercel[.]app` root domain or its shared CDN IPs—and block `*.action1[.]com` only if Action1 is not an authorized IT tool in the environment.

---

## Phase 4: Global Reputation & Automated Sandbox Comparison (VirusTotal)

Querying the SHA-256 hash on VirusTotal provided global context and highlighted a critical detection gap:

* **Detection Ratio (`29/62`):** Fewer than half of antivirus engines flagged the PDF, while 33 vendors—including `Acronis (Static ML)`—marked it **Undetected**.
* **Vendor Naming Variance:** Labels ranged from accurate (`McAfee Scanner: Trojan:PDF/Phishing.MK`, `Kaspersky: UDS:Trojan.PDF.SBadur.gen`) to generic or misleading heuristics (`Symantec: Scr.Qbot!gen11`). Multiple engines (`BitDefender`, `ALYac`, `eScan`, `GData`, `VIPRE`, `Emsisoft`) returned identical signatures (`Trojan.GenericKD.81874169`) due to shared detection engines.
* **Code Insights & AI Sanity Check:** VirusTotal's `Code Insights` confirmed no embedded JavaScript, shellcode, or exploits exist in the PDF structure, describing the fake *"Adobe Flash Reader"* update overlay covering an obscured invoice. Cross-referencing this against ANY.RUN validated the summary and exposed the downstream Action1 RMM payload that static inspection alone cannot see.
* **Email Delivery Artifact (`Relations` Tab):** The `Execution Parents` section linked the PDF directly to a flagged Outlook email (`27/62`) titled `FW__SUSPECTED SPAM_ Transaction Confi...`, providing a concrete subject-line pattern for email hunting. Routine Adobe telemetry domains (`acroipm2.adobe.com`, `assets.adobedtm.com`), Google DNS (`8.8.8.8`), and PDF viewer `.tmp` files were excluded as benign sandbox noise.
* **Automated vs. Interactive Sandbox Gap (`Behavior` Tab):** All four automated sandboxes on VirusTotal (`CAPE Sandbox`, `VirusTotal Jujubox`, `DOCGuard`, `Zenbox`) reported **Detections: NOT FOUND**, **IDS Rules: NOT FOUND**, and **Sigma Rules: NOT FOUND** (tagged `idle`). Because automated sandboxes do not click visual phishing overlays, they completely missed the Vercel download and Action1 installation.

<img width="940" height="172" alt="image" src="https://github.com/user-attachments/assets/f5ddce4d-a8fe-4d92-bbe8-c3cb79ab1244" />

<br>*Figure 12: VirusTotal summary banner showing `29/62` vendor detections, display name `payload.dll`, file size (`195.56 KB`), and tags (`pdf`, `idle`, `attachment`, `autoaction`).*


<img width="940" height="685" alt="image" src="https://github.com/user-attachments/assets/09a8c0dc-6194-4b1e-8fd9-0ce93637df00" />


<br>*Figure 13: VirusTotal `Relations` tab showing benign sandbox telemetry (`acroipm2.adobe.com`, `assets.adobedtm.com`, `162.159.36.2`, `8.8.8.8`) excluded as noise, alongside the `Execution Parents` entry linking the PDF to the flagged Outlook email `FW__SUSPECTED SPAM_ Transaction Confi...` (`27/62`).*


<img width="940" height="332" alt="image" src="https://github.com/user-attachments/assets/7184e035-d015-44f4-98f8-24a4b5cb6b5a" />


<br>*Figure 14: VirusTotal `Behavior` tab showing all four automated sandboxes (`CAPE Sandbox`, `DOCGuard`, `VirusTotal Jujubox`, `Zenbox`) reporting `NOT FOUND` across `Detections`, `IDS Rules`, and `Sigma Rules`.*

---

## Indicators of Compromise (Defanged)

| Indicator Type | Value (Defanged) | Role / Recommended Action |
| :--- | :--- | :--- |
| **SHA-256 (PDF Lure)** | `996672367ea46d6a367ba0329f7d62cb761ba860f2f482651c65d9ef84a10863` | `Transaction_receipt.pdf` / `invoice.pdf` — Block & purge from mailboxes |
| **MD5 (PDF Lure)** | `f98dd2d3f5229ee83fe284ba58c077b6` | Legacy hash match for initial PDF lure |
| **SHA-1 (PDF Lure)** | `d566eb718700d1d680b6378b4c62d61061b70cff` | Legacy hash match for initial PDF lure |
| **SHA-256 (Archive)** | `e9dcae9e953f79e2e2d4ca76d6c1ab664f77052dfefdb1c1020a2f22c0206271` | `adobe_updaters.zip` — Block in EDR |
| **SHA-256 (HTA Script)** | `ffd22e0f9d49e33005c76a1f0dd8583ee048b5f0a668707684b6431612ea5559` | `adobe_updaters.hta` — Block in EDR |
| **SHA-256 (Decoy PDF)** | `f220a2a1b0b1ac9c86fecc216b2d9b889b88503be98eac922fa0bf0dca7bacf6` | `payment_receipt.pdf` — Hunt on endpoints |
| **SHA-256 (MSI Installer)** | `5c97104e2e1c354d2001fa5ce026fe899e91ee88a73516a7f659f6a7f068180d` | `wafaction1.msi` — Block in EDR |
| **Dropped Service** | `action1_agent.exe` | Unauthorized RMM Windows service — Hunt & alert |
| **Email Subject Pattern** | `Transaction Confi...` (`FW__SUSPECTED SPAM_ Transaction Confi...`) | Observed Outlook parent message — Hunt mail gateway |
| **Staging URLs** | `hxxps://user-iota-lake[.]vercel[.]app/adobe_updaters.zip`<br>`hxxps://user-iota-lake[.]vercel[.]app/payment_receipt.pdf`<br>`hxxps://user-iota-lake[.]vercel[.]app/wafaction1.msi` | Attacker subdomain — Block exact subdomain only |
| **Staging IPs (Shared)** | `64.29.17[.]3`, `216.198.79[.]3` | Shared Vercel IPs — Correlate in hunts; do not blanket-block |
| **RMM C2 Domain & IPs** | `server.na-2.action1[.]com` (`54.244.151[.]59`, `52.41.75[.]35`) | Action1 callback — Block `*.action1[.]com` if unauthorized |

---

## MITRE ATT&CK Mapping

| Tactic | Technique ID & Name | Observed Evidence |
| :--- | :--- | :--- |
| **Initial Access** | **T1566.001** — Phishing: Spearphishing Attachment | Delivered via malspam Outlook email containing `Transaction_receipt.pdf`. |
| **Execution** | **T1204.001 / T1204.002** — User Execution: Malicious Link & Malicious File | Victim clicks the fake *"Adobe Flash Reader"* overlay to download `adobe_updaters.zip`, then launches `adobe_updaters.hta`. |
| **Defense Evasion** | **T1218.005** — System Binary Proxy Execution: Mshta | `mshta.exe` executes `adobe_updaters.hta` and re-invokes itself with `"runas"` to prompt UAC elevation. |
| **Defense Evasion** | **T1218.007** — System Binary Proxy Execution: Msiexec | `msiexec.exe` installs `wafaction1.msi` silently via `/package ... /quiet /norestart`. |
| **Defense Evasion** | **T1553.005** — Subvert Trust Controls: Mark-of-the-Web Bypass | `adobe_updaters.hta` calls `removeZoneMark()` on itself and the downloaded MSI package. |
| **Execution** | **T1059.001 / T1059.003** — Command and Scripting Interpreter: PowerShell & Windows Command Shell | `cmd.exe /c ping -n 3 127.0.0.1 >nul` introduces execution delays; `action1_agent.exe` spawns `powershell.exe` with `-ExecutionPolicy Bypass`. |
| **Persistence** | **T1543.003** — Create or Modify System Process: Windows Service | `wafaction1.msi` installs `action1_agent.exe` as a persistent Windows service. |
| **Discovery** | **T1033** — System Owner/User Discovery | `action1_agent.exe loggedonuser` enumerates the currently logged-in user. |
| **Command & Control** | **T1105** — Ingress Tool Transfer | `C:\Windows\System32\curl.exe --silent --location --fail` downloads `wafaction1.msi` and `payment_receipt.pdf` from `user-iota-lake[.]vercel[.]app`. |
| **Command & Control** | **T1219** — Remote Access Software | Deploys commercial Action1 RMM (`action1_agent.exe`) communicating over TLS to `server.na-2.action1[.]com`. |

---

## Enterprise Threat Hunting & Detection Logic

To move from single-file triage to organization-wide protection, hunting should span four telemetry layers:

1. **Email Gateway:** Query inbound logs for the PDF SHA-256, filenames (`Transaction_receipt.pdf`, `invoice.pdf`), and subject lines containing `"Transaction Confirmation"` to identify all recipients and purge unread copies.
2. **Web Proxy & DNS:** Search historical logs for requests to `user-iota-lake[.]vercel[.]app` (identifying who clicked the lure) and DNS/TLS traffic to `*.action1[.]com` or `server.na-2.action1[.]com` (identifying active RMM installations).
3. **Windows Service Creation Logs:** Hunt Windows Security Event ID `4697` and System Event ID `7045` for newly registered services referencing `action1_agent.exe`.
4. **EDR Behavioral Hunting (Variant-Resilient):** Because attackers frequently re-archive payloads to change file hashes and rotate Vercel subdomains, behavioral queries provide stronger long-term coverage:

```kql
// Microsoft Defender for Endpoint / Microsoft Sentinel KQL Hunt
DeviceProcessEvents
| where Timestamp > ago(30d)
| where (FileName =~ "action1_agent.exe")
   or (InitiatingProcessFileName =~ "action1_agent.exe" and FileName =~ "powershell.exe" and ProcessCommandLine has "ExecutionPolicy Bypass")
   or (FileName =~ "mshta.exe" and ProcessCommandLine has_any ("adobe_updaters", "elevated"))
   or (FileName =~ "curl.exe" and ProcessCommandLine has "wafaction1.msi")
   or (InitiatingProcessFileName =~ "Acrobat.exe" and FileName in~ ("msedge.exe", "chrome.exe") and ProcessCommandLine has ".zip")
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, FileName, ProcessCommandLine
| sort by Timestamp desc
```

---

## Containment & Remediation Recommendations

* **Immediate Containment:** Purge all matching malspam messages from user mailboxes, block `user-iota-lake[.]vercel[.]app` at the web proxy/DNS layer, and block `*.action1[.]com` if Action1 is not an approved IT management platform.
* **Compromised Host Response:** Immediately network-isolate any endpoint exhibiting `action1_agent.exe` installation or callbacks to `server.na-2.action1[.]com`, remove the unauthorized RMM service, audit for secondary persistence or credential access, and reset impacted user credentials.
* **Preventive Hardening:** Block `.hta` execution via AppLocker or Windows Defender Application Control (WDAC), enforce least privilege so standard users cannot approve UAC prompts, and add unauthorized RMM binaries (`action1_agent.exe`, etc.) to SIEM/EDR alerting rules.

---

## Key SOC Takeaways

* **Low AV detection does not equal benign:** Link-based phishing PDFs often contain zero exploit code, allowing them to bypass static ML scanners (`33/62` undetected on VirusTotal).
* **Automated sandboxes miss user-interaction lures:** Four automated sandboxes marked this sample idle with zero alerts—demonstrating why interactive detonation is critical for modern phishing PDFs.
* **Abuse of trusted infrastructure requires nuanced blocking:** Hosting payloads on `vercel[.]app` and maintaining access via legitimate Action1 RMM turns high-severity intrusions into low-severity `ET INFO` events that require human correlation and surgical blocking to avoid breaking legitimate business traffic.


---

## Relevance to a Cybersecurity / SOC Analyst Role

This investigation mirrors a realistic Tier 1 SOC escalation workflow—moving from a suspicious email attachment to verified indicators, detection logic, and business-safe containment without executing live malware locally. Specifically, it demonstrates four core analyst competencies:

* **Identifying Malicious PDF Indicators:** Recognizing common phishing lure patterns—such as fake "Adobe Flash Reader" update overlays hiding blurred financial documents, mismatched display names (`payload.dll` vs. `Transaction_receipt.pdf`), and parent malspam delivery emails—rather than relying solely on file extensions or antivirus verdicts.
* **Static Triage & Script Dissection:** Validating file hashes across threat-intel repositories, interpreting conflicting AV engine labels (`29/62`), sanity-checking static structural telemetry (`Code Insights` confirming zero embedded exploits), and manually reading the plaintext `adobe_updaters.hta` JScript payload to extract evasion mechanics (`shrinkFrame()`, `:Zone.Identifier` Mark-of-the-Web removal, string concatenation, and `curl.exe`/`msiexec.exe` staging).
* **Interactive Sandbox Analysis:** Using live dynamic detonation telemetry in ANY.RUN to reconstruct a full multi-stage kill chain (`Acrobat.exe` → `msedge.exe` → `mshta.exe` → `msiexec.exe` → `action1_agent.exe` → hidden PowerShell), separate abused LOLBins from benign Windows background noise, and correlate DNS/TLS network alerts (`vercel[.]app` and `server.na-2.action1[.]com`).
* **Evaluating Automated Sandbox Gaps:** Recognizing the blind spots of automated tooling—demonstrating why four non-interactive sandboxes on VirusTotal returned `NOT FOUND` / `idle` on a click-triggered lure, and why human correlation is essential before closing an alert as benign.
* **Actionable Detection & Nuanced Containment:** Translating investigation findings into enterprise defense—producing defanged IOCs, MITRE ATT&CK mappings, a behavioral KQL hunting query for Defender/Sentinel, Windows service creation checks (`4697`/`7045`), and surgical blocking rules that contain attacker infrastructure without disrupting legitimate SaaS or IT services.

