# 🛡️ Splunk, Active Directory & Shuffle SOAR Automation

An end-to-end **Security Orchestration, Automation, and Response (SOAR)** engineering lab demonstrating automated detection, human-in-the-loop analyst triage via Slack, and closed-loop Active Directory containment for unauthorized Remote Desktop Protocol (RDP) lateral movement.

---

## 📋 Table of Contents

- [Project Overview & Topology](#-project-overview--topology)
- [Lab Architecture & Network Setup](#-lab-architecture--network-setup)
- [Base Setup & Reference Documentation](#-base-setup--reference-documentation)
- [Implementation Steps](#-implementation-steps)
  - [Phase 1: Splunk SIEM Deployment & Log Ingestion](#phase-1-splunk-siem-deployment--log-ingestion)
  - [Phase 2: Detection Engineering & Cloud Playbook Setup](#phase-2-detection-engineering--cloud-playbook-setup)
  - [Phase 3: Hybrid On-Premises Worker & Active Directory Containment](#phase-3-hybrid-on-premises-worker--active-directory-containment)
- [End-to-End Validation Test](#-end-to-end-validation-test)
  - [Scenario A: Analyst Approves Account Disablement (`Approve`)](#scenario-a-analyst-approves-account-disablement-approve)
  - [Account Recovery (Resetting the Test User)](#account-recovery-resetting-the-test-user)
  - [Scenario B: Analyst Declines Account Disablement (`Decline`)](#scenario-b-analyst-declines-account-disablement-decline)

---

## 🗺️ Project Overview & Topology

1. **Architecture Design:** Created the full SOAR automation workflow architecture diagram using **draw.io**, alongside the live cloud and on-premises playbooks in **Shuffle**.
2. **Threat Scenario:** Simulates an enterprise environment where remote RDP access is strictly restricted to an authorized Admin/Jump Host subnet (`192.168.8.30` – `192.168.8.45`). An attacker initiates an unauthorized RDP logon to a domain-joined Windows 10 host (`AElzein.local`) from an unapproved IP address (`192.168.8.215`).
3. **Telemetry & SIEM Alerting:** Both the Windows 10 endpoint and the Windows Server Domain Controller forward Security event logs to the Splunk Enterprise SIEM server, triggering a real-time detection alert.
4. **Cloud-to-On-Premises Orchestration:** Splunk automatically dispatches the alert payload to **Shuffle Cloud** via webhook. Shuffle posts an interactive triage alert with one-click **Approve** and **Decline** links to the SOC team's `#splunk_alerts` Slack channel.
5. **Closed-Loop Response & State Verification:**
   - **If Approved (`approve`):** Shuffle routes the request through its on-premises Docker worker (**Orborus**) to disable the compromised Active Directory account, queries `userAccountControl` attributes to verify the `ACCOUNTDISABLED` flag is active, and sends a verified containment confirmation to Slack.
   - **If Declined (`decline`):** The user account remains untouched, and Shuffle posts an investigation warning in Slack instructing the analyst to monitor the account for further unusual behavior.

### Workflow Architecture Diagrams

![SOAR Workflow Diagram (Draw.io)](./Screenshots/01%20SOAR-Workflow-Diagram%20(Draw.io).png)
![SOAR Workflow Diagram (Shuffle Cloud)](./Screenshots/01%20SOAR-Workflow-Diagram%20(Shuffle)-1.png)
![SOAR Workflow Diagram (Shuffle Local)](./Screenshots/01%20SOAR-Workflow-Diagram%20(Shuffle)-2.png)

---

## 🏗️ Lab Architecture & Network Setup

This lab uses a **hybrid cloud and on-premises architecture** hosted locally on **Oracle VirtualBox**. **Shuffle Cloud** (`shuffler.io`) acts as the central SOAR orchestrator, while a local **Shuffle Orborus** worker (deployed via Docker on the Splunk Ubuntu VM) bridges the cloud playbook to the self-hosted on-premises Domain Controller without exposing internal LDAP services to the public internet.

### VirtualBox VM & Network Configuration

| Host / Component | OS / Role | Network Interface & IP | Purpose |
| :--- | :--- | :--- | :--- |
| **Windows 10 Endpoint** | Windows 10 Pro (Domain-Joined) | Bridged Adapter: `192.168.8.6/24` | Target victim host joined to `AElzein.local`; receives unauthorized RDP connections and forwards Windows Security logs to Splunk. |
| **Domain Controller (`AD-DC01`)** | Windows Server 2016 (`AElzein.local`) | Bridged Adapter: `192.168.8.10/24` | Manages Active Directory authentication, forwards logon telemetry to Splunk, and executes automated account-disable commands from Shuffle. |
| **Splunk Server & Orborus** | Ubuntu 24.04 LTS | Bridged Adapter: `192.168.8.15/24` | Ingests Windows event logs on port `9997`, triggers Splunk alert webhooks, and hosts the local Shuffle Orborus Docker worker. |
| **Host Machine** | Windows Host (Simulated Attacker) | Network Interface: `192.168.8.215/24` | Initiates unauthorized RDP connections to `192.168.8.6` from outside the authorized RDP range (`192.168.8.30`–`192.168.8.45`). |

---

## ⚙️ Base Setup & Reference Documentation

To keep this guide focused on Splunk Enterprise deployment, detection engineering, hybrid networking, and SOAR orchestration, base OS installations were completed prior to integration:

- **SIEM & Local Worker Host (`Ubuntu 24.04`):** Installed Ubuntu 24.04 to host Splunk Enterprise and the local Shuffle Orborus Docker worker.
- **Active Directory Domain Controller (`Windows Server 2016`):** Installed Windows Server 2016 and promoted it to a Domain Controller managing the `AElzein.local` domain.
- **Domain-Joined Endpoint (`Windows 10`):** Installed Windows 10 and joined it to the `AElzein.local` domain.

---

## 🛠️ Implementation Steps

### Phase 1: Splunk SIEM Deployment & Log Ingestion

#### 1. Install and Harden Splunk Enterprise on Ubuntu 24.04
Checked the Linux kernel's Transparent Huge Pages (THP) status (defaulting to `always [madvise] never`). To ensure optimal Splunk indexing performance, disabled THP by appending `transparent_hugepage=never` to `GRUB_CMDLINE_LINUX_DEFAULT` in `/etc/default/grub`, updating GRUB, rebooting, and confirming the status switched to `always madvise [never]`:

```bash
cat /sys/kernel/mm/transparent_hugepage/enabled
sudo vim /etc/default/grub
sudo update-grub
sudo reboot
cat /sys/kernel/mm/transparent_hugepage/enabled
```

Downloaded the Splunk Enterprise `.deb` installer and its SHA512 checksum, verified the integrity hash, installed the package, enabled `systemd` boot-start under the `splunk` user, and started the web interface on port `8000`:

```bash
sha512sum splunk-*.deb
sudo apt install ./splunk-*.deb
sudo /opt/splunk/bin/splunk enable boot-start -user splunk -systemd-managed 1
sudo su splunk
/opt/splunk/bin/splunk start
```

![Finished Splunk Enterprise Installation](./Screenshots/02%20Finished-Splunk-Enterprise-Installation.png)

#### 2. Configure Splunk Receiving Port
In the Splunk Enterprise web GUI, navigated to **Settings -> Forwarding and receiving -> Configure receiving -> New Receiving Port**, added the default ingestion port `9997`, and saved the configuration to accept incoming logs from Windows Universal Forwarders.

![Configured Splunk Receiving Port](./Screenshots/03%20Configured-Splunk-Receiving-Port.png)

#### 3. Create Dedicated Active Directory Index
Navigated to **Settings -> Indexes -> New Index** and created a custom index named `aelzein-ad` to isolate all security telemetry from the `AElzein.local` Domain Controller and Windows 10 endpoint for faster searches and cleaner alert queries.

![Created New Splunk AD Index](./Screenshots/04%20Created-New-Splunk-AD-Index.png)

#### 4. Install Splunk Add-on for Microsoft Windows
Navigated to **Apps -> Manage Apps -> Browse More Apps**, searched for, and installed the **Splunk Add-on for Microsoft Windows** so Splunk automatically parses and extracts CIM-compliant fields (`EventCode`, `Source_Network_Address`, `user`, `Logon_Type`) from Windows Security event logs.

![Installed Splunk Add-on for Microsoft Windows](./Screenshots/05%20Installed-Splunk-Addon-For-Microsoft-Windows.png)

#### 5. Deploy and Configure Splunk Universal Forwarders
Installed the **Splunk Universal Forwarder** on both the Windows 10 endpoint (`192.168.8.6`) and the Windows Server 2016 Domain Controller (`192.168.8.10`), pointing both to the Splunk indexer at `192.168.8.15:9997`.

Created a custom `inputs.conf` file inside `C:\Program Files\SplunkUniversalForwarder\etc\system\local\` on both machines to route Windows Security event logs into the `aelzein-ad` index:

```ini
[WinEventLog://Security]
disabled = 0
index = aelzein-ad
```

Restarted the forwarder service via an elevated PowerShell prompt on each machine:

```powershell
cd "C:\Program Files\SplunkUniversalForwarder\bin"
.\splunk.exe restart
```

![Installed Splunk UF on Windows 10 Endpoint](./Screenshots/06%20Installed-Splunk-UF-On-Win10Endpoint.png)
![Created inputs.conf on Windows 10 Endpoint](./Screenshots/07%20Created-And-Configured-inputs.conf-File-On-Win10Endpoint.png)
![Installed Splunk UF on Domain Controller](./Screenshots/08%20Installed-Splunk-UF-On-The-DomainController.png)
![Created inputs.conf on Domain Controller](./Screenshots/09%20Created-And-Configured-inputs.conf-File-On-The-DomainController.png)

#### 6. Verify Log Ingestion in Splunk Search
Navigated to **Search & Reporting** and queried `index="aelzein-ad"`, confirming that Windows Security logs from both `Abdelrahman-PC01.AElzein.local` and `AD-DC01.AElzein.local` were actively arriving and parsed properly.

![Verified Log Ingestion in Splunk Search](./Screenshots/10%20Verified-Log-Ingestion-In-Splunk-Search.png)

#### 7. Enable Remote Desktop (RDP) on the Windows 10 Endpoint
On the domain-joined Windows 10 host, navigated to **Windows Settings -> Update & Security -> For Developers -> Remote Desktop -> Show Settings**, enabled **Allow remote connections to this computer** (with Network Level Authentication enabled), and clicked **Apply**.

![Enabled RDP on Windows 10 Endpoint](./Screenshots/11%20Enabled-RDP-On-Win10Endpoint.png)

---

### Phase 2: Detection Engineering & Cloud Playbook Setup

#### 8. Create Shuffle Cloud Workflow and Webhook Trigger
Logged into **Shuffle Cloud** (`shuffler.io`), created a new workflow named `Splunk-Active-Directory-Shuffle-SOAR-Automation`, added a webhook trigger named `Splunk_Alerts`, started the listener, and copied the generated webhook URL.

![Shuffle Created New Cloud Workflow](./Screenshots/12%20Shuffle-Created-New-Cloud-Workflow.png)
![Shuffle Added A New Webhook](./Screenshots/13%20Shuffle-Added-A-New-Webhook.png)

#### 9. Configure Splunk RDP Detection Query and Webhook Alert
In Splunk **Search & Reporting**, authored a detection query targeting successful Windows logons (`EventCode=4624`) involving Remote Desktop (`Logon_Type=10` for new RDP sessions and `Logon_Type=7` for session unlocks/reconnects over RDP). The SPL filters out local loopback addresses and uses `cidrmatch()` to exclude the organization's authorized Admin/Jump Host range (`192.168.8.30` – `192.168.8.45`):

```spl
index="aelzein-ad" EventCode=4624 (Logon_Type=7 OR Logon_Type=10) Source_Network_Address=* (Source_Network_Address!="-" AND Source_Network_Address!="127.0.0.1" AND Source_Network_Address!="::1")
| where NOT (cidrmatch("192.168.8.30/31", Source_Network_Address) OR cidrmatch("192.168.8.32/29", Source_Network_Address) OR cidrmatch("192.168.8.40/30", Source_Network_Address) OR cidrmatch("192.168.8.44/31", Source_Network_Address))
| stats count by _time, ComputerName, Source_Network_Address, user, Logon_Type
| eval Time=strftime(_time, "%Y-%m-%d %H:%M:%S")
| sort - _time
```

Saved the search as an alert (**Save As -> Alert**):
- **Title:** `A-Elzein_Unauthorized_Successful_Login_RDP`
- **Time Range:** Last 60 minutes
- **Schedule:** Run on Cron Schedule (`* * * * *` — every minute for real-time lab detection)
- **Trigger Actions:** `Add to Triggered Alerts` (Medium severity) + `Webhook` pointing to the Shuffle Cloud `Splunk_Alerts` webhook URL.

![Created Splunk Alert 1](./Screenshots/14%20Created-Splunk-Alert-1.png)
![Created Splunk Alert 2](./Screenshots/15%20Created-Splunk-Alert-2.png)
![Created Splunk Alert 3](./Screenshots/16%20Created-Splunk-Alert-3.png)
![Created Splunk Alert 4](./Screenshots/17%20Created-Splunk-Alert-4.png)

#### 10. Create Dedicated Slack Alert Channel
Created a public Slack channel named `#splunk_alerts` in the SOC workspace and copied its Channel ID.

![Created A New Public Slack Channel](./Screenshots/18%20Created-A-New-Public-Slack-Channel.png)

#### 11. Configure Slack App and OAuth2 Authentication
Added a Slack node named `Alert-Notification` to the Shuffle workflow. To ensure reliable authentication, created a custom Slack App via `https://api.slack.com/apps` (**Create New App -> From scratch**):
- **App Name:** `Shuffle SOAR`
- **OAuth Redirect URL:** `https://shuffler.io`
- **Bot Token Scopes:** `channels:read`, `chat:write`, `chat:write.public`, `files:write`, `groups:read`, `users:read`
- **Authentication:** Connected the Shuffle Slack node using the app's **Client ID** and **Client Secret**.

![Added A New Slack Node](./Screenshots/19%20Added-A-New-Slack-Node.png)
![Created And Configured New Slack App 1](./Screenshots/20%20Created-And-Configured-New-Slack-App-1.png)
![Created And Configured New Slack App 2](./Screenshots/21%20Created-And-Configured-New-Slack-App-2.png)
![Created And Configured New Slack App 3](./Screenshots/22%20Created-And-Configured-New-Slack-App-3.png)
![Created And Configured New Slack App 4](./Screenshots/23%20Created-And-Configured-New-Slack-App-4.png)
![Created And Configured New Slack App 5](./Screenshots/24%20Created-And-Configured-New-Slack-App-5.png)

---

### Phase 3: Hybrid On-Premises Worker & Active Directory Containment

#### 12. Install Docker Engine on the Splunk Ubuntu VM
Installed Docker Engine on the Ubuntu 24.04 Splunk server following the official Docker installation guide to prepare for local SOAR worker deployment.

![Installed Docker Engine On Ubuntu Splunk VM](./Screenshots/25%20Installed-Docker-Engine-On-Ubuntu-Splunk-VM.png)

#### 13. Create On-Premises Location and Deploy Shuffle Orborus
In Shuffle, navigated to **Admin -> Locations**, created an on-premises location named `Local-SOC-Lab`, and executed the generated Docker deployment command on the Ubuntu VM. Refreshed the Locations dashboard to verify that `Local-SOC-Lab` transitioned from `Stopped` to `Running`.

![Created New Shuffle On-Premises Location 1](./Screenshots/26%20Created-New-Shuffle-Onprem-Location-1.png)
![Created New Shuffle On-Premises Location 2](./Screenshots/27%20Created-New-Shuffle-Onprem-Location-2.png)
![Created New Shuffle On-Premises Location 3](./Screenshots/28%20Created-New-Shuffle-Onprem-Location-3.png)
![Created New Shuffle On-Premises Location 4](./Screenshots/29%20Created-New-Shuffle-Onprem-Location-4.png)

#### 14. Create Local Active Directory Workflow
Created a second workflow named `Splunk-AD-Local` and set its runtime location to `Local-SOC-Lab` so all containment and verification actions run on the local Orborus worker with direct LAN access to the Domain Controller (`192.168.8.10`).

![Created A New On-Premises Workflow](./Screenshots/30%20Created-A-New-Onprem-Workflow.png)

#### 15. Create Analyst Decision Webhook
Inside `Splunk-AD-Local`, added a webhook trigger named `AD_User_Disable_Approval_Webhook`, started the listener, and copied its webhook URL. This single endpoint handles both analyst decisions via URL query parameters (`?decision=approve` and `?decision=decline`).

![Added New AD User Disable Approval Webhook](./Screenshots/31%20Added-New-AD-User-Disable-Approval-Webhook-To-OnPrem-Workflow.png)

#### 16. Configure Interactive Slack Alert and Approval Links
In the cloud workflow (`Splunk-Active-Directory-Shuffle-SOAR-Automation`), connected `Splunk_Alerts` to `Alert-Notification`, selected `Chat postmessage`, specified the `#splunk_alerts` Channel ID, and configured the alert payload with dynamic Approve and Decline links:

```text
Action required! Disable user $exec.result.user?
Alert: $exec.search_name
Time: $exec.result.Time
User: $exec.result.user
Source IP: $exec.result.Source_Network_Address

Approve (Disable User):
https://shuffler.io/api/v1/hooks/webhook_<DECISION_WEBHOOK_ID>?decision=approve&user=$exec.result.user

Decline (Ignore):
https://shuffler.io/api/v1/hooks/webhook_<DECISION_WEBHOOK_ID>?decision=decline&user=$exec.result.user
```

> **Architectural Design Note — Custom Second-Webhook vs. Shuffle's Built-In User Input Node:**
> Shuffle's native **User Input** node (configured via Email) was initially tested for analyst approval. While the node delivered the approval links and rendered *"This form has been answered. You may close this window."* upon submission, the workflow execution remained permanently stuck in a `WAITING` state due to a known callback state issue. Engineering a dedicated **second-webhook decision pattern** with URL query parameters (`?decision=approve` and `?decision=decline`) eliminated the `WAITING` deadlock while delivering a faster, single-click triage experience directly inside Slack.

![Configured The Previous Slack Node Configuration Tab](./Screenshots/32%20Configured-The-Previous-Slack-Node-Configuration-Tab.png)

#### 17. Configure Decision Routing Node
Inside `Splunk-AD-Local`, added a **Repeat back to me** node named `Decision_Router`, promoted it to the workflow's starting node, connected `AD_User_Disable_Approval_Webhook` to it, and set its `Call` parameter to `$exec.decision`.

![Added And Configured Repeat Back To Me Node](./Screenshots/33%20Added-And-Configured-Repeat-Back-To-Me-Node.png)

#### 18. Configure Active Directory User Disablement Node
Added an Active Directory node named `AD_Disable_User`, set its function to `Disable user`, and connected `Decision_Router` to it:
- **Authentication (`AD-Auth`):** `server: ldap://192.168.8.10`, `port: 389`, `domain: AElzein`, `login_user: Administrator`, `password: <AD_ADMIN_PASSWORD>`, `base_dn: CN=Users,DC=AElzein,DC=local`, `use_ssl: False`.
- **Parameters:** `Samaccountname: $exec.user`, `Search base: CN=Users,DC=AElzein,DC=local`.

![Added And Configured AD Node For Disabling User 1](./Screenshots/34%20Added-And-Configured-AD-Node-For-Disabling-User-1.png)
![Added And Configured AD Node For Disabling User 2](./Screenshots/35%20Added-And-Configured-AD-Node-For-Disabling-User-2.png)

#### 19. Configure Alert Dismissal Notification (Slack Node)
Added a Slack node named `Notify_Alert_Dismissed` in `Splunk-AD-Local` (`Chat postmessage` to `#splunk_alerts`) with the following analyst warning text:

```text
Account: $exec.user has NOT been disabled.

Please investigate the suspicious remote login activity and monitor the account for any further unusual behavior.
```

![Added And Configured Notify Alert Dismissed Slack Node](./Screenshots/36%20Added-And-Configured-Notify-Alert-Dismissed-Slack-Node.png)

#### 20. Configure Conditional Branching Rules
Configured conditional edges leaving `Decision_Router`:
- **Approve Branch (`Decision_Router` $\rightarrow$ `AD_Disable_User`):** `$exec.decision` `equals` `approve`
- **Decline Branch (`Decision_Router` $\rightarrow$ `Notify_Alert_Dismissed`):** `$exec.decision` `equals` `decline`

![Added Condition Between Router And AD Disable User 1](./Screenshots/37%20Added-Condition-Between-Router-And-AD-Disable-User-1.png)
![Added Condition Between Router And AD Disable User 2](./Screenshots/38%20Added-Condition-Between-Router-And-AD-Disable-User-2.png)
![Added Condition Between Router And Slack Notify Alert Dismissed 1](./Screenshots/39%20Added-Condition-Between-Router-And-Slack-Notify-Alert-Dismissed-1.png)
![Added Condition Between Router And Slack Notify Alert Dismissed 2](./Screenshots/40%20Added-Condition-Between-Router-And-Slack-Notify-Alert-Dismissed-2.png)

#### 21. Verify Account Disablement via Active Directory Attributes
Added a second Active Directory node named `Get-User-Attributes` downstream of `AD_Disable_User` (`User attributes` function using `AD-Auth`, `Samaccountname: $exec.user`, `Search base: CN=Users,DC=AElzein,DC=local`) to query the live `userAccountControl` bitmask array from the Domain Controller.

![Added And Configured New AD Get User Attributes Node](./Screenshots/41%20Added-And-Configured-New-AD-Get-User-Attributes-Node.png)

#### 22. Configure Account Disabled Confirmation Notification (Slack Node)
Added a third Slack node named `Notify_Account_Disabled` downstream of `Get-User-Attributes` (`Chat postmessage` to `#splunk_alerts`) with the confirmation text:

```text
Account: $exec.user has been disabled.
```

![Added And Configured Notify Account Disabled Slack Node](./Screenshots/42%20Added-And-Configured-Notify-Account-Disabled-Slack-Node.png)

#### 23. Configure Post-Containment Verification Condition
Added a verification condition on the edge between `Get-User-Attributes` and `Notify_Account_Disabled`:
- **Condition:** `$get-user-attributes.attributes.userAccountControl` `contains` `ACCOUNTDISABLED`

This enforces true **closed-loop verification**—confirming that Active Directory actually applied the `ACCOUNTDISABLED` flag before notifying the SOC channel.

![Added Condition Between Get User Attributes And Notify Account Disabled 1](./Screenshots/43%20Added-Condition-Between-Get-User-Attributes-And-Notify-Account-Disabled-1.png)
![Added Condition Between Get User Attributes And Notify Account Disabled 2](./Screenshots/44%20Added-Condition-Between-Get-User-Attributes-And-Notify-Account-Disabled-2.png)

---

## 🧪 End-to-End Validation Test

Prior to testing, a domain test user account was created in Active Directory Users and Computers for **John Williams** (`sAMAccountName`: `JW123`, UPN: `JW123@AElzein.local`). Both workflow branches were validated by initiating an unauthorized RDP session from the attacker host (`192.168.8.215`) to the Windows 10 endpoint (`192.168.8.6`).

### Scenario A: Analyst Approves Account Disablement (`Approve`)

1. **Unauthorized RDP Connection Initiated:** Connected via Remote Desktop Connection from `192.168.8.215` to `192.168.8.6` using `AElzein.local\JW123`.

   ![Remote Desktop Connection Prompt](./Screenshots/Workflow_Execution_Approved-1.png)

2. **Splunk Scheduled Alert Triggered:** Confirmed in **Triggered Alerts** that `A-Elzein_Unauthorized_Successful_Login_RDP` fired with Medium severity and dispatched the webhook payload to Shuffle.

   ![Splunk Triggered Alerts](./Screenshots/Workflow_Execution_Approved-2.png)

3. **Splunk SPL Detection Results Viewed:** Opened the alert search results, confirming `EventCode=4624` (`Logon_Type=7`) from unauthorized source IP `192.168.8.215` for user `JW123`.

   ![Splunk New Search Results](./Screenshots/Workflow_Execution_Approved-3.png)

4. **Cloud Workflow Execution in Shuffle:** Verified in `Splunk-Active-Directory-Shuffle-SOAR-Automation` that `Splunk_Alerts` received the payload and executed `Alert-Notification`.

   ![Shuffle Cloud Workflow Execution](./Screenshots/Workflow_Execution_Approved-4.png)

5. **Interactive Approval Alert Received in Slack:** Confirmed that `Shuffle SOAR` posted the alert summary and clickable **Approve** / **Decline** links in `#splunk_alerts`.

   ![Slack Interactive Approval Prompt](./Screenshots/Workflow_Execution_Approved-5.png)

6. **Analyst Clicks the Approve Link:** Clicked **Approve (Disable User)** in Slack, invoking the local Shuffle webhook with `?decision=approve&user=JW123` (`"success": true`).

   ![Browser Approve Webhook Trigger](./Screenshots/Workflow_Execution_Approved-6.png)

7. **Local Decision Router Evaluates Approval:** Verified in `Splunk-AD-Local` that `Decision_Router` extracted `"approve"` and routed execution to `AD_Disable_User`.

   ![Local Decision Router Approve Result](./Screenshots/Workflow_Execution_Approved-7.png)

8. **Active Directory Disable Action Executed:** Confirmed `AD_Disable_User` disabled `JW123` with `"result": 0` and `"description": "success"`.

   ![AD Disable User Execution Output](./Screenshots/Workflow_Execution_Approved-8.png)

9. **Active Directory Account Status Verified:** Confirmed via `Get-User-Attributes` that `"ACCOUNTDISABLED"` was added to the `userAccountControl` array for `CN=John Williams`.

   ![Get User Attributes ACCOUNTDISABLED Verified](./Screenshots/Workflow_Execution_Approved-9.png)

10. **Account Disabled Confirmation Sent to Slack:** Verified that `Notify_Account_Disabled` posted `"Account: JW123 has been disabled."` to `#splunk_alerts`.

    ![Slack Account Disabled Confirmation](./Screenshots/Workflow_Execution_Approved-10.png)

11. **Endpoint Lockout Confirmed on Windows 10:** Verified on the Windows 10 VM login screen that John Williams's account was locked out with *"Your account has been disabled. Please see your system administrator."*

    ![Windows 10 Account Disabled Lockout](./Screenshots/Workflow_Execution_Approved-11.png)

---

### Account Recovery (Resetting the Test User)

12. **Re-enable Test User on Domain Controller:** Ran `net user /active:yes JW123 /domain` in an elevated Command Prompt on `AD-DC01` to re-enable the test account before testing the decline branch.

    ![AD-DC01 Re-enable Test User Command](./Screenshots/Workflow_Execution_Declined-00-Enabling-Disabled-User-1.png)

13. **Verify User Access Restored on Windows 10:** Confirmed on the Windows 10 VM that John Williams could sign in normally again.

    ![Windows 10 Welcome Login Restored](./Screenshots/Workflow_Execution_Declined-00-Enabling-Disabled-User-2.png)

---

### Scenario B: Analyst Declines Account Disablement (`Decline`)

14. **Second Alert Triggered in Slack:** Re-triggered the unauthorized RDP logon for `JW123`, generating a fresh interactive approval prompt in `#splunk_alerts`.

    ![Second Slack Approval Prompt](./Screenshots/Workflow_Execution_Declined-1.png)

15. **Analyst Clicks the Decline Link:** Clicked **Decline (Ignore)** in Slack, triggering the local decision webhook with `?decision=decline&user=JW123` (`"success": true`).

    ![Browser Decline Webhook Trigger](./Screenshots/Workflow_Execution_Declined-2.png)

16. **Local Decision Router Evaluates Decline:** Confirmed in `Splunk-AD-Local` that `Decision_Router` evaluated `"decline"`, bypassed `AD_Disable_User`, and executed `Notify_Alert_Dismissed` (`"status": 200`).

    ![Local Decision Router Decline Result](./Screenshots/Workflow_Execution_Declined-3.png)

17. **Investigation Warning Sent to Slack:** Confirmed that `Notify_Alert_Dismissed` posted `"Account: JW123 has NOT been disabled. Please investigate the suspicious remote login activity and monitor the account for any further unusual behavior."` to `#splunk_alerts`.

    ![Slack Account Not Disabled Warning](./Screenshots/Workflow_Execution_Declined-4.png)
	
	## 👨‍💻 Author

**Abdelrahman Elzein**
