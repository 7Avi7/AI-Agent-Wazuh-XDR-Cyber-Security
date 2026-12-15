# Wazuh XDR lab with Claude Desktop

[**Avilash Bhowmik**](https://github.com/7Avi7) · MSc Cyber Security student at Robert Gordon University, Aberdeen  
Personal SOC lab · VMware Workstation · 12–14 December 2026

I set up Wazuh on Ubuntu to monitor a Windows Server 2019 domain controller. I traced a test file from creation to removal, wrote a decoder and a detection rule, then used Claude Desktop to review five Windows alerts through the Model Context Protocol (MCP).

**Go straight to the evidence** · [YARA match](#05-file-monitoring-and-yara) · [EICAR removal](#06-sysmon-and-virustotal) · [Custom rule](#09-detection-rule) · [AI-assisted review](#12-alert-review)

**01 · Windows activity in Wazuh**  
The first 24-hour dashboard for agent `001` shows **1,019 alerts**, including **314 successful authentications**. The later file tests took place outside this snapshot.

![Windows activity in Wazuh](./wazuh-screenshots/01-agent-alerts.png)

## Lab guide

Each section follows a question I tested in the lab. The page references follow my project report. Open a screenshot to inspect the original capture.

| Stage | Topics | Report pages |
| --- | --- | ---: |
| [01 · Lab build](#01-lab-build) | VirtualBox, VMware, Ubuntu, Active Directory and agent enrolment | 3–9 |
| [02 · Endpoint baseline](#02-endpoint-baseline) | Agent status, configuration assessment and inventory counts | 10–13 |
| [03 · Network paths](#03-network-paths) | VMnet2, NAT, reachability and the active TCP connection | 14–20 |
| [04 · Windows events](#04-windows-events) | Group Policy, audit settings, event channels and Threat Hunting | 21–28 |
| [05 · File monitoring and YARA](#05-file-monitoring-and-yara) | A missing event, the corrected folder and a safe pattern match | 29–45 |
| [06 · Sysmon and VirusTotal](#06-sysmon-and-virustotal) | Telemetry checks, EICAR, reputation results and Active Response | 46–61 |
| [07 · Ubuntu recovery](#07-ubuntu-recovery) | A black screen, Wayland and a GNOME extension | 62–64 |
| [08 · Application decoder](#08-application-decoder) | PCRE2, five sample logs and an optional warning | 65–76 |
| [09 · Detection rule](#09-detection-rule) | An indexer failure and a level 5 rule test | 77–85 |
| [10 · MCP connection](#10-mcp-connection) | Rust, Node.js, the Ubuntu server and the Windows client | 86–97 |
| [11 · Read-only queries](#11-read-only-queries) | Two authentication errors, agent status and alert retrieval | 98–104 |
| [12 · Alert review](#12-alert-review) | Five records, two possible session pairs and repeat checks | 105–111 |

## 01 Lab build

I started with an Ubuntu VM called **Test Linux** in VirtualBox. After moving it to VMware Workstation, I added a Windows Server VM and kept the AI client on my laptop.

| Machine | Role in the lab | VMnet2 address after setup |
| --- | --- | --- |
| Windows Server 2019 | Active Directory Domain Services, DNS and Wazuh agent `001` | `10.0.0.1` |
| Ubuntu | Wazuh manager, indexer, dashboard and MCP server | `10.0.0.2` |
| Windows 11 host | VMware Workstation, Claude Desktop and the local MCP bridge | `10.0.0.3` |

**02 · Initial Ubuntu snapshot**  
I saved a recovery point in VirtualBox before moving the VM.

![Initial Ubuntu snapshot](./wazuh-screenshots/02-ubuntu-snapshot.png)

**03 · Virtual appliance export**  
I exported Test Linux as an OVA to move the existing system into VMware.

![Virtual appliance export](./wazuh-screenshots/03-ova-export.png)

**04 · VMware compatibility warning**  
The first import raised an OVF compatibility warning. I used the retry option and checked the VM settings after import.

![VMware compatibility warning](./wazuh-screenshots/04-vmware-import.png)

**05 · Ubuntu hardware and NAT**  
The imported VM had 12 GB of memory, four processors and a 50 GB disk. NAT provided internet access during setup.

![Ubuntu hardware and NAT](./wazuh-screenshots/05-ubuntu-resources.png)

**06 · Windows Server 2019 installation**  
I chose Desktop Experience so I could inspect the server through its graphical interface.

![Windows Server 2019 installation](./wazuh-screenshots/06-windows-server.png)

**07 · VMware Tools on Windows**  
I mounted the VMware Tools disc and prepared the server for its domain controller and DNS roles.

![VMware Tools on Windows](./wazuh-screenshots/07-vmware-tools.png)

**08 · Wazuh manager on Ubuntu**  
I checked the manager service and the Ubuntu NAT address before connecting Windows.

![Wazuh manager on Ubuntu](./wazuh-screenshots/08-manager-status.png)

**09 · First Windows enrolment**  
The dashboard listed the Windows server as active under ID `001`. This first connection used the NAT network.

![First Windows enrolment](./wazuh-screenshots/09-agent-enrolment.png)

[Back to the lab guide](#lab-guide)

## 02 Endpoint baseline

I opened the enrolled endpoint to record its initial state. The inventory and the alert dashboard answer different questions. One lists findings associated with installed software. The other counts events in a selected time range.

**10 · Wazuh overview**  
The agent summary gave me a starting point for opening the monitored Windows server.

![Wazuh overview](./wazuh-screenshots/10-wazuh-overview.png)

**11 · Endpoint details**  
I checked the agent identity, inventory and configuration assessment before comparing the severity filters.

![Endpoint details](./wazuh-screenshots/11-endpoint-inventory.png)

| Inventory filter | Critical | High | Medium | Low | Total entries |
| --- | ---: | ---: | ---: | ---: | ---: |
| Agent `001` | 113 | 2,573 | 997 | 10 | **3,693** |

The total is the sum of four filtered counts. A count of unique CVE identifiers would require a separate check for repeated entries.

**12 · Critical inventory**  
The Critical filter returned 113 entries for this endpoint.

![Critical inventory](./wazuh-screenshots/12-critical-inventory.png)

**13 · High inventory**  
The High filter accounted for 2,573 entries, the largest group.

![High inventory](./wazuh-screenshots/13-high-inventory.png)

**14 · Medium inventory**  
I kept the same agent selected and recorded 997 Medium entries.

![Medium inventory](./wazuh-screenshots/14-medium-inventory.png)

**15 · Low inventory**  
The final filter added 10 Low entries to the baseline.

![Low inventory](./wazuh-screenshots/15-low-inventory.png)

[Back to the lab guide](#lab-guide)

## 03 Network paths

**Which adapter carried the agent connection?** I kept VMnet8 for NAT and added a second, host-only network for the three lab machines. A successful connection test gave me only part of the answer.

**16 · Host-only network in VMware**  
This early view shows VMnet2 with DHCP disabled. The adapter captures below show the addresses I ultimately used.

![Host-only network in VMware](./wazuh-screenshots/16-vmnet2-editor.png)

**17 · Windows 11 host interface**  
I assigned `10.0.0.3/24` to the laptop’s VMware adapter.

![Windows 11 host interface](./wazuh-screenshots/17-host-interface.png)

**18 · Two Ubuntu interfaces**  
The host-only interface `ens35` used `10.0.0.2`. The NAT interface `ens33` kept `192.168.165.132`.

![Two Ubuntu interfaces](./wazuh-screenshots/18-ubuntu-interfaces.png)

**19 · Domain controller network and services**  
Windows Server used `10.0.0.1` on Ethernet1. I also checked that DNS and NTDS were running.

![Domain controller network and services](./wazuh-screenshots/19-windows-interface.png)

**20 · Basic reachability**  
The Windows VM received four replies from Ubuntu with no packet loss.

![Basic reachability](./wazuh-screenshots/20-ping-check.png)

**21 · TCP port 1514 on VMnet2**  
The TCP test succeeded from Ethernet1. The next check identified the connection that stayed open.

![TCP port 1514 on VMnet2](./wazuh-screenshots/21-tcp-check.png)

**22 · Connection states on Windows**  
The VMnet2 test had reached `TIME_WAIT`. The connection from `192.168.165.133` to `192.168.165.132` was still `ESTABLISHED` over NAT.

![Connection states on Windows](./wazuh-screenshots/22-active-route.png)

That observation applies to this point in the lab. I would need another connection snapshot to identify the route used by a later alert.

**23 · VMware startup issue**  
When I reopened the lab, VMware reported a disk space problem. I added a host storage check to my restart routine.

![VMware startup issue](./wazuh-screenshots/23-vm-storage.png)

[Back to the lab guide](#lab-guide)

## 04 Windows events

I traced one successful logon through three layers. Windows decides what to audit, the agent reads selected event channels, and the Wazuh manager applies its rules.

**24 · Group Policy Management**  
I created a policy for the lab’s Windows logging settings.

![Group Policy Management](./wazuh-screenshots/24-group-policy.png)

**25 · Logging policy name**  
I named the policy **Logs Config** so I could identify it when reviewing the domain settings.

![Logging policy name](./wazuh-screenshots/25-logs-config.png)

**26 · Advanced Audit Policy Configuration**  
I followed the computer policy tree to the account logon settings.

![Advanced Audit Policy Configuration](./wazuh-screenshots/26-advanced-audit.png)

**27 · Initial account logon settings**  
The subcategories initially showed **Not Configured** in this policy.

![Initial account logon settings](./wazuh-screenshots/27-account-logon.png)

**28 · Audit Credential Validation**  
I selected success and failure auditing. To confirm the effective policy on the server, I would check the applied settings separately.

![Audit Credential Validation](./wazuh-screenshots/28-audit-selection.png)

**29 · Agent configuration backup**  
I kept a backup of the Windows agent configuration before reviewing its log inputs.

![Agent configuration backup](./wazuh-screenshots/29-agent-config.png)

**30 · Windows event channels**  
The agent configuration included Application, Security and System. I checked the Security event exclusions when tracing missing records.

![Windows event channels](./wazuh-screenshots/30-event-channels.png)

**31 · Windows logons and logoffs**  
The Events view returned **1,021 hits**. At `20:36:29` on 12 December, the Windows Logon Success row matched Wazuh rule `60106` at level 3.

![Windows logons and logoffs](./wazuh-screenshots/31-windows-events.png)

**Why did the total change?** The opening dashboard showed 1,019 alerts, 314 authentication successes, zero authentication failures and zero alerts at level 12 or above. The two captures used rolling 24-hour windows. To account for the two extra hits, I would repeat both searches with the same fixed start time, end time and agent filter.

| Question | Field or record I inspect |
| --- | --- |
| Which Windows event occurred? | `data.win.system.eventID` in the full alert and the corresponding record in Event Viewer |
| Which Wazuh rule matched? | `rule.id`, such as `60106` for a successful logon or `60137` for a logoff in this lab |
| Do two rows describe one session? | The computer, account and Windows Logon ID within the same boot period |
| Where could a missing event have stopped? | Local audit record, channel filter, agent connection, manager rule and dashboard time range, in that order |

[Back to the lab guide](#lab-guide)

## 05 File monitoring and YARA

My first YARA search returned no results. I worked backwards to find out whether Wazuh had seen the file at all. This separated **file integrity monitoring (FIM)** from the later **content scan**.

### Prepare the scanner

**32 · Python environment on Windows**  
I checked Python and pip while preparing the endpoint.

![Python environment on Windows](./wazuh-screenshots/32-python-check.png)

**33 · YARA components**  
I verified the wrapper `yara.bat`, the scanner `yara64.exe` and the rule file `yara_rules.yar`.

![YARA components](./wazuh-screenshots/33-yara-files.png)

**34 · YARA result decoder**  
The decoder extracts the scan result, YARA rule name and file path from the response log.

![YARA result decoder](./wazuh-screenshots/34-yara-decoder.png)

**35 · Manager after the configuration repair**  
I corrected a split XML entry in the Active Response settings, restarted the manager and checked its state.

![Manager after the configuration repair](./wazuh-screenshots/35-response-repair.png)

### Find the missing file event

**36 · First YARA filter**  
I selected the YARA rule group to look for a scan result from the endpoint.

![First YARA filter](./wazuh-screenshots/36-yara-filter.png)

**37 · Empty YARA search**  
With no match in the selected window, I checked the earlier file event.

![Empty YARA search](./wazuh-screenshots/37-empty-yara.png)

**38 · Broader file monitoring search**  
The `syscheck` search was also empty for the test, so I moved from the dashboard to the manager.

![Broader file monitoring search](./wazuh-screenshots/38-empty-syscheck.png)

**39 · Manager alert file**  
The current `alerts.json` contained no match for my test filename.

![Manager alert file](./wazuh-screenshots/39-alert-log.png)

**40 · Incorrect profile path**  
The agent still had the example `<USER_NAME>` placeholder in its Downloads path.

![Incorrect profile path](./wazuh-screenshots/40-folder-placeholder.png)

**41 · Corrected real-time monitoring**  
After correcting the profile and restarting the agent, I found the actual Administrator Downloads folder in its newest monitoring entry.

![Corrected real-time monitoring](./wazuh-screenshots/41-fim-realtime.png)

**42 · Harmless file change**  
I created a text file and appended another line to exercise the monitored folder.

![Harmless file change](./wazuh-screenshots/42-file-change.png)

**43 · File modification alert**  
The level 7 event matched `100303`. This established that the file change reached Wazuh. The separate rule for a new file was `100304`.

![File modification alert](./wazuh-screenshots/43-file-alert.png)

### Confirm the content match

I repeated the test with a harmless marker in `yara-test-01.txt`. In this configuration, rule `108000` groups scan messages and `108001` records a positive match.

**44 · One matching YARA result**  
The filter that had returned nothing now showed one hit for agent `001`.

![One matching YARA result](./wazuh-screenshots/44-yara-hit.png)

**45 · YARA alert in Table view**  
At `16:07:42.811` on 13 December, `Wazuh_Safe_Test` matched the test file. Wazuh recorded rule `108001` at **level 12**.

![YARA alert in Table view](./wazuh-screenshots/45-yara-table.png)

**46 · The same alert in JSON**  
I compared the event ID, file path and rule name across both views. The matching event ID ties the two screenshots to a single detection.

![The same alert in JSON](./wazuh-screenshots/46-yara-json.png)

[Back to the lab guide](#lab-guide)

## 06 Sysmon and VirusTotal

**Why did one copy of the EICAR test file remain on disk?** The Downloads folder and my VirusTotal test folder triggered different rule IDs. I traced the two paths separately.

**47 · Windows preparation and response log**  
The log lists `Sysmon64.exe` and `sysmonconfig-export.xml`. It also records a YARA match on the EICAR copy in Downloads.

![Windows preparation and response log](./wazuh-screenshots/47-sysmon-and-yara.png)

**Sysmon verification remains open.** The capture establishes that the files were present. To verify collection, I would check the service, locate a local process creation event in Sysmon’s Operational channel and match its timestamp and process details to a Wazuh record.

**48 · First EICAR copy in Downloads**  
The file remained visible. The Downloads rules `100303` and `100304` fell outside the VirusTotal integration’s `100200` and `100201` filter.

![First EICAR copy in Downloads](./wazuh-screenshots/48-downloads-copy.png)

I used a separate test location, `C:\VT-Lab\eicar.txt`, to follow a file that matched the integration. This run produced the file-added rule `100201`. I did not observe a separate modification event for `100200`.

**49 · Reputation result and removal**  
The first search showed two rows. The file creation event belonged to a different group.

![Reputation result and removal](./wazuh-screenshots/49-response-pair.png)

**50 · All three events in one window**  
I included the FIM event and read the results from the bottom up. The table below follows that order.

![All three events in one window](./wazuh-screenshots/50-response-timeline.png)

| 13 December 2026 | Rule | Level | Observation |
| --- | --- | ---: | --- |
| 18:03:59 | `100201` | 7 | FIM recorded a new file in `VT-Lab`. |
| 18:04:02 | `87105` | 12 | The VirusTotal lookup returned a positive result. |
| 18:04:04 | `100092` | 12 | `remove-threat.exe` reported removing the test copy. |

The first and last alerts were **about five seconds apart** in this run. The timestamps above use whole seconds from the dashboard.

**51 · Removal event in the results**  
I checked the response row separately from the lookup. An earlier filter had accidentally joined two rule IDs into one value.

![Removal event in the results](./wazuh-screenshots/51-response-rows.png)

**52 · VirusTotal report fields**  
**65 of 67 engines** flagged the EICAR test pattern. I used the source file and source alert ID to connect the lookup to the original file event. The fraction counts engine results.

![VirusTotal report fields](./wazuh-screenshots/52-virustotal-details.png)

**53 · Endpoint check after the response**  
PowerShell showed the agent running and `Test-Path` returned `False` for the test copy in VT-Lab. That gave me an endpoint check alongside the removal alert.

![Endpoint check after the response](./wazuh-screenshots/53-endpoint-check.png)

[Back to the lab guide](#lab-guide)

## 07 Ubuntu recovery

The Ubuntu desktop went black after sign-in, but the text console still responded. I used it to locate the graphical session and check the VM before changing desktop settings.

**54 · Login screen on tty1**  
Before sign-in, the display manager owned the login screen on `tty1`.

![Login screen on tty1](./wazuh-screenshots/54-login-screen.png)

**55 · User session on tty2**  
The desktop session was on `tty2`. The separate console let me inspect it while the screen was black.

![User session on tty2](./wazuh-screenshots/55-desktop-session.png)

**56 · Wayland session state**  
Ubuntu reported an active Wayland session. The session number and the virtual terminal number were different.

![Wayland session state](./wazuh-screenshots/56-wayland.png)

**57 · VMware display settings**  
I reviewed the VM’s graphics settings as part of the display checks.

![VMware display settings](./wazuh-screenshots/57-display.png)

**58 · Filesystem and inode usage**  
The root filesystem was 64% full and inode usage was 10%. Neither resource was exhausted.

![Filesystem and inode usage](./wazuh-screenshots/58-filesystem.png)

**59 · Display manager settings**  
I compared the GDM configuration with its backup before testing the desktop extension.

![Display manager settings](./wazuh-screenshots/59-gdm.png)

**60 · Desktop Icons NG enabled**  
The GNOME Shell log mentioned Desktop Icons NG (DING). The black screen returned after I re-enabled the extension and restarted the host.

![Desktop Icons NG enabled](./wazuh-screenshots/60-ding-active.png)

**61 · Desktop Icons NG disabled**  
Ubuntu opened normally after the next restart with DING disabled. I kept that workaround. The root cause remains unconfirmed.

![Desktop Icons NG disabled](./wazuh-screenshots/61-ding-disabled.png)

[Back to the lab guide](#lab-guide)

## 08 Application decoder

I used five synthetic `My_app` log lines to see whether Wazuh could extract the fields needed for a detection rule. I kept the timestamp together and made the warning field optional.

**62 · First application sample**  
The original test reached Phase 2 without a matching decoder. That gave me a baseline for the custom parser.

![First application sample](./wazuh-screenshots/62-unmatched-sample.png)

**63 · Wazuh decoder management**  
I opened the decoder list under Server management.

![Wazuh decoder management](./wazuh-screenshots/63-decoders.png)

**64 · Local decoder search**  
I filtered the files to find `local_decoder.xml`.

![Local decoder search](./wazuh-screenshots/64-decoder-search.png)

**65 · Existing local configuration**  
I checked the existing entries so I could keep the YARA decoder intact.

![Existing local configuration](./wazuh-screenshots/65-decoder-file.png)

**66 · Custom PCRE2 decoder**  
I added `My_App` below the earlier decoder. Its capture groups map the application name, date and time, user, feature and status to named fields.

![Custom PCRE2 decoder](./wazuh-screenshots/66-decoder-pattern.png)

**67 · Decoders Test**  
I opened the test window to inspect the parsed output before writing a rule.

![Decoders Test](./wazuh-screenshots/67-decoder-test.png)

**68 · First successful field extraction**  
The first match gave me five fields. I extended the pattern to preserve an optional warning on discard events.

![First successful field extraction](./wazuh-screenshots/68-decoder-fields.png)

**69 · Five synthetic messages**  
The inputs cover success, failure, timeout and two discard messages from different users.

![Five synthetic messages](./wazuh-screenshots/69-decoder-batch.png)

**70 · Timestamp in Phase 2**  
The output kept the full date and time in `datetime`. I compared the five results field by field.

![Timestamp in Phase 2](./wazuh-screenshots/70-decoder-datetime.png)

| Input | `dstuser` | `feature` | `status` | `warning` |
| ---: | --- | --- | --- | --- |
| 1 | paul-admin | manager | success | Absent |
| 2 | paul-admin | indexer | fail | Absent |
| 3 | paul-admin | dashboard | timeout | Absent |
| 4 | paul-admin | dashboard | discard | Captured |
| 5 | jean | dashboard | discard | Captured |

**All five inputs decoded.** The value `fail` in the second row describes the application event. I chose that row for the next test because its feature and status gave me two precise conditions to match.

[Back to the lab guide](#lab-guide)

## 09 Detection rule

My rule looked for a message decoded by `My_App` with `feature = indexer` and `status = fail`. I assigned it ID `110501` and level 5.

**71 · Rules management**  
I switched from Decoders to Rules to define what should happen after the fields were extracted.

![Rules management](./wazuh-screenshots/71-rules-menu.png)

**72 · Rules file list**  
The file management view let me locate the local rule definitions.

![Rules file list](./wazuh-screenshots/72-rules-files.png)

**73 · Local rule search**  
I searched for the local file rather than editing a built-in rule.

![Local rule search](./wazuh-screenshots/73-rules-search.png)

**74 · Local rules editor**  
I checked `local_rules.xml` alongside the existing lab rules.

![Local rules editor](./wazuh-screenshots/74-rules-editor.png)

**75 · Saved detection logic**  
I saved the new rule group with the decoder name and the two field conditions.

![Saved detection logic](./wazuh-screenshots/75-rules-save.png)

**76 · An extra line in the first test**  
I accidentally included the heading `Custom:` in the sample input.

![An extra line in the first test](./wazuh-screenshots/76-sample-heading.png)

**77 · Unexpected decoder result**  
Wazuh processed the heading as an extra event. I removed that line and isolated the indexer failure.

![Unexpected decoder result](./wazuh-screenshots/77-heading-result.png)

**78 · Terminal cross-check**  
I checked the saved XML and the field conditions from Ubuntu.

![Terminal cross-check](./wazuh-screenshots/78-rule-terminal.png)

**79 · Isolated application failure**  
I submitted the second sample on its own so I could follow it through all three phases.

![Isolated application failure](./wazuh-screenshots/79-failure-input.png)

**80 · Level 5 match**  
Phase 3 returned rule `110501` for the isolated failure.

![Level 5 match](./wazuh-screenshots/80-rule-match.png)

**81 · Full Ruleset Test output**  
The same test shows the original input, the decoded fields and the matching rule in sequence.

![Full Ruleset Test output](./wazuh-screenshots/81-three-phases.png)

**What this proves**  
The sample matched in Ruleset Test. My next check would be to send the same synthetic event through a monitored application log and locate the resulting alert in the indexer.

[Back to the lab guide](#lab-guide)

## 10 MCP connection

I built the Wazuh MCP server on Ubuntu using Rust and Cargo. On the Windows 11 laptop, Claude Desktop used `npx` to start `mcp-remote`. The bridge reached the Ubuntu server over the host-only network.

| Connection in this lab | Destination | Purpose |
| --- | --- | --- |
| Windows 11 bridge → Ubuntu MCP server | `10.0.0.2:8080/mcp` | Send the tool request over VMnet2 |
| Ubuntu MCP server → Wazuh manager API | `127.0.0.1:55000` | Retrieve agent status |
| Ubuntu MCP server → Wazuh indexer | `127.0.0.1:9200` | Retrieve stored alerts |

Both loopback addresses refer to Ubuntu. I used HTTP for the MCP connection on this private lab network.

**82 · Windows client prerequisites**  
I checked Node.js, npm and npx from the Windows 11 host that runs Claude Desktop.

![Windows client prerequisites](./wazuh-screenshots/82-node-runtime.png)

**83 · Ubuntu server process**  
I traced the running process back to the executable I had built on Test Linux.

![Ubuntu server process](./wazuh-screenshots/83-mcp-binary.png)

**84 · Claude Desktop connection**  
The **Running** label confirmed that the local bridge had started. I still needed a successful request to each Wazuh service.

![Claude Desktop connection](./wazuh-screenshots/84-desktop-bridge.png)

[Back to the lab guide](#lab-guide)

## 11 Read-only queries

**Could I retrieve both agent status and stored alerts?** My first request failed with HTTP 401. I compared the manager’s own view with the answer in Claude before investigating the second service.

**85 · First read-only request**  
I asked for the current agent list and connection states without making any changes.

![First read-only request](./wazuh-screenshots/85-agent-request.png)

**86 · Manager’s local agent list**  
Ubuntu listed `000` as the local manager and `001` as the active Windows endpoint. Only one remote Windows agent was enrolled.

![Manager’s local agent list](./wazuh-screenshots/86-manager-list.png)

**87 · Matching agent list in Claude**  
After I corrected the manager API settings used by the Ubuntu process, Claude returned the same two entries.

![Matching agent list in Claude](./wazuh-screenshots/87-claude-list.png)

The alert query then produced a second **401**, this time from the indexer. I corrected the indexer account setting separately and kept the two sets of service settings distinct in my Ubuntu startup script.

**88 · First successful alert query**  
The newest row in the first five-alert response was timestamped **23:24:37.152 UTC** on 14 December. I saved that time so I could tell this installation check apart from the later investigation.

![First successful alert query](./wazuh-screenshots/88-first-alerts.png)

[Back to the lab guide](#lab-guide)

## 12 Alert review

I asked Claude to assess each of the five latest alerts and separate observations from possible explanations. The second request returned a different set of records. I used their alert IDs to keep the two queries separate.

**89 · Five Windows events from agent 001**  
The response listed **two successful logons and three logoffs**, all at level 3. The screenshot puts the newest row first. The table below starts with the oldest.

![Five Windows events from agent 001](./wazuh-screenshots/89-second-alerts.png)

| 14 December 2026 · GMT | Windows activity | What I would verify |
| --- | --- | --- |
| 23:34:01.549 | Logon success | Identify the account, source and logon type. |
| 23:34:01.564 | User logoff | Compare its Logon ID with the preceding event, 15 ms earlier. |
| 23:34:37.310 | Logon success | Check whether an authorised service or scheduled task ran. |
| 23:34:37.319 | User logoff | Compare the account and Logon ID across the 9 ms gap. |
| 23:35:17.269 | User logoff | Look further back for the corresponding logon. |

**My assessment**  
The five records span **75.720 seconds**. That window is too short to establish a five-minute schedule. The two short gaps identify records worth comparing. Without matching Logon IDs, I cannot attribute either pair to the same session.

**90 · An earlier installation timeline**  
Claude also discussed a Node.js installation on the Windows Server VM and a PowerShell start 11 seconds later. I would check the parent process, installer history and operator before linking the two.

![An earlier installation timeline](./wazuh-screenshots/90-ai-timeline.png)

**91 · Follow-up suggestions from Claude**  
I treated the suggestions as leads for review. The five alerts alone do not establish a compromise. The AI queries were read-only. The earlier file removal came from Wazuh Active Response.

![Follow-up suggestions from Claude](./wazuh-screenshots/91-ai-follow-up.png)

### Repeat checks after a restart

1. Start the Ubuntu and Windows Server VMs. Check host storage and confirm that the Wazuh services are available.
2. Confirm that the last keep-alive for Windows agent `001` advances.
3. Check the MCP listener on the private Ubuntu interface and the bridge in Claude Desktop.
4. Request agent status and stored alerts separately. Save the query time, time zone and alert IDs.
5. Compare any proposed explanation with the original records before deciding on a response.

[Back to the lab guide](#lab-guide) · [Avilash Bhowmik on GitHub](https://github.com/7Avi7)
