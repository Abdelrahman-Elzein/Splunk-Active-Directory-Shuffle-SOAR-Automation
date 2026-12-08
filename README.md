# 🛡️ Splunk, Active Directory & Shuffle SOAR Automated Incident Response Lab

[![SOC Automation](https://img.shields.io/badge/SOC-Automation-blue.svg)](https://github.com/Abdelrahman-Elzein/Splunk-Active-Directory-Shuffle-SOAR-Automation)
[![SIEM](https://img.shields.io/badge/SIEM-Splunk%20Enterprise-000000.svg)](https://www.splunk.com/)
[![SOAR](https://img.shields.io/badge/SOAR-Shuffle%20Cloud%20%26%20Orborus-orange.svg)](https://shuffler.io/)
[![Identity](https://img.shields.io/badge/Directory-Active%20Directory-0078d4.svg)](https://learn.microsoft.com/en-us/windows-server/identity/ad-ds/get-started/virtual-dc/active-directory-domain-services-overview)
[![ChatOps](https://img.shields.io/badge/ChatOps-Slack%20OAuth2-4A154B.svg)](https://api.slack.com/)

An end-to-end hybrid **Security Orchestration, Automation, and Response (SOAR)** engineering lab integrating **Splunk Enterprise SIEM**, **Shuffle Cloud & On-Premises Orborus Worker**, **Slack ChatOps**, and **Active Directory** to automatically detect unauthorized Remote Desktop Protocol (RDP) logons, route human-in-the-loop analyst approval decisions, and execute closed-loop Active Directory account containment.

---

## 📋 Table of Contents

* [🏗️ Topology & Architecture](#️-topology--architecture)
* [🌐 Lab Architecture & Network Setup](#-lab-architecture--network-setup)
* [📚 Base Setup & Reference Documentation](#-base-setup--reference-documentation)
* [⚙️ Implementation Steps](#️-implementation-steps)
  * [1. Install and Harden Splunk Enterprise on Ubuntu 24.04](#1-install-and-harden-splunk-enterprise-on-ubuntu-2404)
  * [2. Configure Splunk Receiving Port](#2-configure-splunk-receiving-port)
  * [3. Create Dedicated Active Directory Index](#3-create-dedicated-active-directory-index)
  * [4. Install Splunk Add-on for Microsoft Windows](#4-install-splunk-add-on-for-microsoft-windows)
  * [5. Deploy and Configure Splunk Universal Forwarders](#5-deploy-and-configure-splunk-universal-forwarders)
  * [6. Verify Log Ingestion in Splunk Search](#6-verify-log-ingestion-in-splunk-search)
  * [7. Enable Remote Desktop (RDP) on the Windows 10 Endpoint](#7-enable-remote-desktop-rdp-on-the-windows-10-endpoint)
  * [8. Create Shuffle Cloud Workflow and Webhook Trigger](#8-create-shuffle-cloud-workflow-and-webhook-trigger)
  * [9. Configure Splunk RDP Detection Query and Webhook Alert](#9-configure-splunk-rdp-detection-query-and-webhook-alert)
  * [10. Create Dedicated Slack Alert Channel](#10-create-dedicated-slack-alert-channel)
  * [11. Configure Slack App and OAuth2 Authentication](#11-configure-slack-app-and-oauth2-authentication)
  * [12. Install Docker Engine on the Splunk Ubuntu VM](#12-install-docker-engine-on-the-splunk-ubuntu-vm)
  * [13. Create On-Premises Location and Deploy Shuffle Orborus](#13-create-on-premises-location-and-deploy-shuffle-orborus)
  * [14. Create Local Active Directory Workflow](#14-create-local-active-directory-workflow)
  * [15. Create Analyst Decision Webhook](#15-create-analyst-decision-webhook)
  * [16. Configure Interactive Slack Alert and Approval Links](#16-configure-interactive-slack-alert-and-approval-links)
  * [17. Configure Decision Routing Node](#17-configure-decision-routing-node)
  * [18. Configure Active Directory User Disablement Node](#18-configure-active-directory-user-disablement-node)
  * [19. Configure Alert Dismissal Notification (Slack Node)](#19-configure-alert-dismissal-notification-slack-node)
  * [20. Configure Conditional Branching Rules](#20-configure-conditional-branching-rules)
  * [21. Verify Account Disablement via Active Directory Attributes](#21-verify-account-disablement-via-active-directory-attributes)
  * [22. Configure Account Disabled Confirmation Notification (Slack Node)](#22-configure-account-disabled-confirmation-notification-slack-node)
  * [23. Configure Post-Containment Verification Condition](#23-configure-post-containment-verification-condition)
* [🧪 End-to-End Validation Test](#-end-to-end-validation-test)
  * [Scenario A: Analyst Approves Account Disablement (`Approve`)](#scenario-a-analyst-approves-account-disablement-approve)
  * [Account Recovery (Resetting the Test User Between Scenarios)](#account-recovery-resetting-the-test-user-between-scenarios)
  * [Scenario B: Analyst Declines Account Disablement (`Decline`)](#scenario-b-analyst-declines-account-disablement-decline)
* [👤 Author](#-author)

---

## 🏗️ Topology & Architecture

1. I started by creating the diagram of the SOAR automation workflow using **draw.io**.
2. This workflow simulates a scenario where an organization restricts remote RDP access exclusively to an authorized private IP range (`192.168.8.30` to `192.168.8.45`), and an attacker gains unauthorized access to a domain user account from an IP address outside that range on a Windows 10 host joined to the `AElzein.local` domain.
3. Both the Windows 10 endpoint and the Windows Server Domain Controller forward security telemetry to the Splunk Ubuntu Server, generating an event and triggering a detection alert in Splunk SIEM.
4. Splunk automatically forwards the alert payload to Shuffle via a configured webhook URL to initiate the incident response playbook.
5. Shuffle sends an interactive Slack alert and approval request containing the detection details to the SOC analyst.
6. If the SOC analyst approves the request (`YES`), Shuffle connects to the Domain Controller to automatically disable the compromised Active Directory user account, verifies the `ACCOUNTDISABLED` status bit, and sends a confirmation notification to Slack. If the analyst declines the request (`NO`), the account remains active and Shuffle sends a warning message to Slack instructing the analyst to investigate and monitor the account for further unusual behavior.

### Architecture Diagram (Draw.io)
![SOAR Workflow Diagram Draw.io](Screenshots/01%20SOAR-Workflow-Diagram%20(Draw.io).png)

### Shuffle SOAR Workflows Overview
| Cloud Main Workflow (`Splunk-Active-Directory-Shuffle-SOAR-Automation`) | On-Premises Subflow (`Splunk-AD-Local`) |
| :---: | :---: |
| ![Shuffle Workflow 1](Screenshots/01%20SOAR-Workflow-Diagram%20(Shuffle)-1.png) | ![Shuffle Workflow 2](Screenshots/01%20SOAR-Workflow-Diagram%20(Shuffle)-2.png) |

---

## 🌐 Lab Architecture & Network Setup

This lab uses a hybrid cloud and on-premises architecture hosted locally on **Oracle VirtualBox**. **Shuffle Cloud** (`shuffler.io`) acts as the central SOAR orchestrator, while a local **Shuffle Orborus** worker (deployed via Docker on the Splunk Server Ubuntu VM) bridges the cloud playbook to the self-hosted on-premises infrastructure without exposing internal services to the public internet.

### VirtualBox VM & Network Configuration

* **Windows 10 Endpoint (Domain-Joined Victim Host)**
  * **Interface 1 (Bridged Adapter):** Assigned static IP `192.168.8.6/24`. Joined to the `AElzein.local` domain as the target host receiving the unauthorized RDP connection and forwarding security logs to Splunk.

* **Domain Controller (Windows Server — `AElzein.local`)**
  * **Interface 1 (Bridged Adapter):** Assigned static IP `192.168.8.10/24`. Manages Active Directory authentication for `AElzein.local`, forwards logon telemetry to Splunk, and receives automated account-disable commands from Shuffle via the local Orborus worker.

* **Splunk Server & Shuffle Orborus (SIEM & Local Worker)**
  * **Interface 1 (Bridged Adapter):** Assigned static IP `192.168.8.15/24`. Ingests Windows event logs from both the Domain Controller and Windows 10 endpoint, triggers the Splunk alert webhook to Shuffle Cloud, and hosts the local Shuffle Orborus Docker worker to execute Active Directory containment actions.

* **Host Machine (Simulated Attacker)**
  * **Network Interface:** Assigned IP `192.168.8.215/24`. Used to initiate the unauthorized RDP connection to the domain-joined Windows 10 endpoint from outside the organization's authorized RDP IP range (`192.168.8.30` to `192.168.8.45`).

---

## 📚 Base Setup & Reference Documentation

To keep this guide focused on the Splunk Enterprise deployment, custom detection logic, hybrid networking, and SOAR automation, base OS installations were performed prior to the main integration steps:
* **SIEM & Local Worker Host (`Ubuntu 24.04`):** Installed Ubuntu 24.04 to host Splunk Enterprise and the local Shuffle Orborus worker.
* **Active Directory Domain Controller (`Windows Server 2016`):** Installed Windows Server 2016 and promoted it to a Domain Controller managing the `AElzein.local` domain.
* **Domain-Joined Endpoint (`Windows 10`):** Installed Windows 10 and joined it to the `AElzein.local` domain.

---

## ⚙️ Implementation Steps

### 1. Install and Harden Splunk Enterprise on Ubuntu 24.04
First, I checked the kernel's Transparent Huge Pages (THP) status (which defaulted to `always [madvise] never`). To ensure optimal Splunk indexing performance, I disabled THP by adding `transparent_hugepage=never` to `GRUB_CMDLINE_LINUX_DEFAULT` in `/etc/default/grub`, updating GRUB, rebooting, and re-running the check to confirm it switched to `always madvise [never]`:

```bash
cat /sys/kernel/mm/transparent_hugepage/enabled
sudo vim /etc/default/grub
sudo update-grub
sudo reboot
cat /sys/kernel/mm/transparent_hugepage/enabled
```

Next, I downloaded the Splunk Enterprise `.deb` package and its SHA512 checksum via `wget`, verified the file hash, installed the package, enabled `systemd` boot-start under the `splunk` user, and started the Splunk web interface on port `8000`:

```bash
sha512sum splunk-*.deb
sudo apt install ./splunk-*.deb
sudo /opt/splunk/bin/splunk enable boot-start -user splunk -systemd-managed 1
sudo su splunk
/opt/splunk/bin/splunk start
```

![Finished Splunk Enterprise Installation](Screenshots/02%20Finished-Splunk-Enterprise-Installation.png)

---

### 2. Configure Splunk Receiving Port
In the Splunk Enterprise web GUI, I navigated to **Settings -> Forwarding and receiving -> Configure receiving -> New Receiving Port**, added the default Splunk ingestion port `9997`, and saved the configuration so the Splunk server can receive incoming event logs from the Windows Universal Forwarders.

![Configured Splunk Receiving Port](Screenshots/03%20Configured-Splunk-Receiving-Port.png)

---

### 3. Create Dedicated Active Directory Index
In the Splunk Enterprise web GUI, I navigated to **Settings -> Indexes -> New Index** and created a custom index named `aelzein-ad` to isolate and organize all ingested security telemetry from the `AElzein.local` Domain Controller and Windows 10 endpoint for faster searching and cleaner alert queries.

![Created New Splunk AD Index](Screenshots/04%20Created-New-Splunk-AD-Index.png)

---

### 4. Install Splunk Add-on for Microsoft Windows
In the Splunk Enterprise web GUI, I navigated to **Apps -> Manage Apps -> Browse More Apps**, searched for and installed the **Splunk Add-on for Microsoft Windows** so Splunk can automatically parse, normalize, and extract CIM-compliant fields (such as `EventCode`, `Source_Network_Address`, and `Account_Name`) from incoming Windows Security event logs.

![Installed Splunk Add-on for Microsoft Windows](Screenshots/05%20Installed-Splunk-Addon-For-Microsoft-Windows.png)

---

### 5. Deploy and Configure Splunk Universal Forwarders
I installed the **Splunk Universal Forwarder** on both the Windows 10 endpoint and the Windows Server 2016 Domain Controller, configuring both to forward logs to the Splunk indexer at `192.168.8.15` on receiving port `9997`. Next, I navigated to `C:\Program Files\SplunkUniversalForwarder\etc\system\local` on both machines and created a custom `inputs.conf` file to forward Windows Security event logs directly into the `aelzein-ad` index:

```ini
[WinEventLog://Security]
disabled = 0
index = aelzein-ad
```

Finally, I opened PowerShell as Administrator and restarted the forwarder service on each machine so the configuration changes would take effect:

```powershell
cd "C:\Program Files\SplunkUniversalForwarder\bin"
.\splunk.exe restart
```

| Windows 10 Endpoint — UF Installation | Windows 10 Endpoint — `inputs.conf` Configuration |
| :---: | :---: |
| ![Installed Splunk UF on Win10 Endpoint](Screenshots/06%20Installed-Splunk-UF-On-Win10Endpoint.png) | ![Configured inputs.conf on Win10 Endpoint](Screenshots/07%20Created-And-Configured-inputs.conf-File-On-Win10Endpoint.png) |

| Domain Controller — UF Installation | Domain Controller — `inputs.conf` Configuration |
| :---: | :---: |
| ![Installed Splunk UF on Domain Controller](Screenshots/08%20Installed-Splunk-UF-On-The-DomainController.png) | ![Configured inputs.conf on Domain Controller](Screenshots/09%20Created-And-Configured-inputs.conf-File-On-The-DomainController.png) |

---

### 6. Verify Log Ingestion in Splunk Search
In the Splunk Enterprise web GUI, I navigated to **Search & Reporting** and queried `index=aelzein-ad`, confirming that Windows Security event logs from both the Windows 10 endpoint and the Windows Server 2016 Domain Controller were actively arriving and properly parsed with normalized fields.

![Verified Log Ingestion in Splunk Search](Screenshots/10%20Verified-Log-Ingestion-In-Splunk-Search.png)

---

### 7. Enable Remote Desktop (RDP) on the Windows 10 Endpoint
To simulate the unauthorized remote access scenario on the domain-joined Windows 10 host, I navigated to **Windows Settings -> Update & Security -> For Developers -> Remote Desktop -> Show Settings**, selected **Allow remote connections to this computer** (with Network Level Authentication enabled), and clicked **Apply** so external RDP connections could be tested.

![Enabled RDP on Win10 Endpoint](Screenshots/11%20Enabled-RDP-On-Win10Endpoint.png)

---

### 8. Create Shuffle Cloud Workflow and Webhook Trigger
I logged into **Shuffle Cloud** (`shuffler.io`), created a new workflow named `Splunk-Active-Directory-Shuffle-SOAR-Automation`, added a webhook trigger node named `Splunk_Alerts`, started the listener, and copied the generated webhook URL for Splunk integration.

| Created New Cloud Workflow | Added Webhook Trigger (`Splunk_Alerts`) |
| :---: | :---: |
| ![Shuffle Created New Cloud Workflow](Screenshots/12%20Shuffle-Created-New-Cloud-Workflow.png) | ![Shuffle Added a New Webhook](Screenshots/13%20Shuffle-Added-A-New-Webhook.png) |

---

### 9. Configure Splunk RDP Detection Query and Webhook Alert
Back in Splunk **Search & Reporting**, I ran a custom SPL query targeting successful Windows logon events (`EventCode=4624`) with `Logon_Type=10` (RemoteInteractive/RDP) or `Logon_Type=7` (session unlock/reconnect over RDP). The query strips out local/loopback noise (`-`, `127.0.0.1`, `::1`) and uses `cidrmatch` to exclude the organization's authorized RDP subnet range (`192.168.8.30` through `192.168.8.45`), surfacing only unauthorized remote connections:

```spl
index="aelzein-ad" EventCode=4624 (Logon_Type=7 OR Logon_Type=10) Source_Network_Address=* (Source_Network_Address!="-" AND Source_Network_Address!="127.0.0.1" AND Source_Network_Address!="::1")
| where NOT (cidrmatch("192.168.8.30/31", Source_Network_Address) OR cidrmatch("192.168.8.32/29", Source_Network_Address) OR cidrmatch("192.168.8.40/30", Source_Network_Address) OR cidrmatch("192.168.8.44/31", Source_Network_Address))
| stats count by _time, ComputerName, Source_Network_Address, user, Logon_Type
| eval Time=strftime(_time, "%Y-%m-%d %H:%M:%S")
| sort - _time
```

Next, I clicked **Save As -> Alert**, named the alert `A-Elzein_Unauthorized_Successful_Login_RDP`, set the **Time Range** to `Last 60 minutes`, configured it to **Run on Cron Schedule** every minute (`* * * * *`) for immediate lab detection, and set expiration to `24 days`. Finally, under **Trigger Actions**, I added **Add to Triggered Alerts** (with `Medium` severity) alongside a **Webhook** action pointing to the Shuffle webhook URL copied in the previous step.

| Splunk Alert Configuration — Part 1 | Splunk Alert Configuration — Part 2 |
| :---: | :---: |
| ![Created Splunk Alert 1](Screenshots/14%20Created-Splunk-Alert-1.png) | ![Created Splunk Alert 2](Screenshots/15%20Created-Splunk-Alert-2.png) |

| Splunk Alert Configuration — Part 3 | Splunk Alert Configuration — Part 4 |
| :---: | :---: |
| ![Created Splunk Alert 3](Screenshots/16%20Created-Splunk-Alert-3.png) | ![Created Splunk Alert 4](Screenshots/17%20Created-Splunk-Alert-4.png) |

---

### 10. Create Dedicated Slack Alert Channel
In my Slack workspace, I created a new public channel named `#splunk_alerts` to receive automated SIEM notifications and copied its Channel ID for the Shuffle integration.

![Created a New Public Slack Channel](Screenshots/18%20Created-A-New-Public-Slack-Channel.png)

---

### 11. Configure Slack App and OAuth2 Authentication
In Shuffle, I added a Slack node to the workflow and named it `Alert-Notification`. Because Shuffle's "One-click Login" encountered authentication issues, I navigated to `https://api.slack.com/apps`, selected **Create New App -> From scratch**, named the app `Shuffle SOAR`, configured its OAuth redirect URL to `https://shuffler.io`, assigned the required Bot Token Scopes (`channels:read`, `chat:write`, `chat:write.public`, `files:write`, `groups:read`, and `users:read`—including `chat:write.public` so the bot can post directly to public channels without needing a manual `/invite`), and authenticated the Slack node manually using the app's **Client ID** and **Client Secret**.

| Added Slack Node in Shuffle | Slack App Creation — Step 1 |
| :---: | :---: |
| ![Added a New Slack Node](Screenshots/19%20Added-A-New-Slack-Node.png) | ![Created and Configured New Slack App 1](Screenshots/20%20Created-And-Configured-New-Slack-App-1.png) |

| Slack App OAuth & Scopes — Step 2 | Slack App OAuth & Scopes — Step 3 |
| :---: | :---: |
| ![Created and Configured New Slack App 2](Screenshots/21%20Created-And-Configured-New-Slack-App-2.png) | ![Created and Configured New Slack App 3](Screenshots/22%20Created-And-Configured-New-Slack-App-3.png) |

| Slack App Credentials — Step 4 | Shuffle Slack Authentication — Step 5 |
| :---: | :---: |
| ![Created and Configured New Slack App 4](Screenshots/23%20Created-And-Configured-New-Slack-App-4.png) | ![Created and Configured New Slack App 5](Screenshots/24%20Created-And-Configured-New-Slack-App-5.png) |

---

### 12. Install Docker Engine on the Splunk Ubuntu VM
To prepare for local SOAR execution, I followed the [official Docker installation guide](https://docs.docker.com/engine/install/ubuntu/) and installed Docker Engine on the Splunk Ubuntu VM.

![Installed Docker Engine on Ubuntu Splunk VM](Screenshots/25%20Installed-Docker-Engine-On-Ubuntu-Splunk-VM.png)

---

### 13. Create On-Premises Location and Deploy Shuffle Orborus
In Shuffle, I navigated to **Admin -> Locations** in the left sidebar, created a new on-premises location named `Local-SOC-Lab`, and copied its generated Docker command. I ran that command in the Splunk Ubuntu VM terminal to deploy the local Shuffle Orborus worker, waited a few moments, and refreshed the Locations page to verify that `Local-SOC-Lab` changed from `Stopped` to `Running`.

| Create Location (`Local-SOC-Lab`) — Step 1 | Copy Docker Command — Step 2 |
| :---: | :---: |
| ![Created New Shuffle On-Prem Location 1](Screenshots/26%20Created-New-Shuffle-Onprem-Location-1.png) | ![Created New Shuffle On-Prem Location 2](Screenshots/27%20Created-New-Shuffle-Onprem-Location-2.png) |

| Run Orborus Container — Step 3 | Verify `Running` Status — Step 4 |
| :---: | :---: |
| ![Created New Shuffle On-Prem Location 3](Screenshots/28%20Created-New-Shuffle-Onprem-Location-3.png) | ![Created New Shuffle On-Prem Location 4](Screenshots/29%20Created-New-Shuffle-Onprem-Location-4.png) |

---

### 14. Create Local Active Directory Workflow
Next, I created a new workflow named `Splunk-AD-Local` and assigned its runtime location to `Local-SOC-Lab` so its actions execute directly on my on-premises Docker worker and can reach the Domain Controller.

![Created a New On-Prem Workflow](Screenshots/30%20Created-A-New-Onprem-Workflow.png)

---

### 15. Create Analyst Decision Webhook
Inside the local `Splunk-AD-Local` workflow, I added a webhook trigger node named `AD_User_Disable_Approval_Webhook`, started the listener, and copied its webhook URL. This single endpoint serves as the base URL for two interactive decision links (`Approve` and `Decline`) embedded in the Slack alert message.

![Added New AD User Disable Approval Webhook](Screenshots/31%20Added-New-AD-User-Disable-Approval-Webhook-To-OnPrem-Workflow.png)

---

### 16. Configure Interactive Slack Alert and Approval Links
Returning to the main cloud workflow (`Splunk-Active-Directory-Shuffle-SOAR-Automation`), I opened the **Configuration** tab of the `Alert-Notification` Slack node, set its function to `Chat postmessage`, entered the `splunk_alerts` channel ID in the **Channel** field, and connected the `Splunk_Alerts` webhook trigger to this node. In the **Text** field, I structured a dynamic alert message using Shuffle's Autocomplete variables alongside the two decision links pointing to `AD_User_Disable_Approval_Webhook` with URL query parameters passing the analyst's choice and target username:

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

![Configured Slack Node Configuration Tab](Screenshots/32%20Configured-The-Previous-Slack-Node-Configuration-Tab.png)

> **Technical Note — Why a Second Webhook Was Used Instead of Shuffle's User Input Node:** I initially tested Shuffle's built-in **User Input** node (configured with the Email input option) to handle analyst approval. While the node successfully emailed the approval and decline links and displayed *"This form has been answered. You may close this window."* after clicking Continue on the `frontend_continue` page, the workflow execution remained permanently stuck in a `WAITING` state (even though copying and opening the `api_continue` or `frontend_continue` URLs directly from the execution debugger worked). To reliably bypass this known platform issue—and also provide a cleaner, single-click experience directly inside Slack—I engineered the custom second-webhook pattern using URL query parameters (`?decision=approve` and `?decision=decline`) shown above.

---

### 17. Configure Decision Routing Node
Inside the local `Splunk-AD-Local` workflow, I added a **Repeat back to me** node named `Decision_Router`, connected the `AD_User_Disable_Approval_Webhook` trigger to it, selected the `Repeat back to me` action, and entered `$exec.decision` in the **Call** field so Shuffle evaluates the analyst's URL query parameter (`approve` or `decline`) for downstream branching.

![Added and Configured Repeat Back To Me Node](Screenshots/33%20Added-And-Configured-Repeat-Back-To-Me-Node.png)

---

### 18. Configure Active Directory User Disablement Node
Next, I added an Active Directory node named `AD_Disable_User` in the `Splunk-AD-Local` workflow, set its action to `Disable user`, and connected `Decision_Router` to it. In the **Setup** tab, I configured a new authentication profile named `AD-Auth` with the Domain Controller details (`server: ldap://192.168.8.10`, `port: 389`, `domain: AElzein`, `login_user: Administrator`, `password: <AD_ADMIN_PASSWORD>`, `base_dn: CN=Users,DC=AElzein,DC=local`, and `use_ssl: False`). In the **Configuration** tab, I mapped `$exec.user` into the **Samaccountname** field and entered `CN=Users,DC=AElzein,DC=local` under **Optional Parameters -> Search base**.

| Active Directory Authentication Setup (`AD-Auth`) | Active Directory `Disable user` Parameters |
| :---: | :---: |
| ![Added and Configured AD Node 1](Screenshots/34%20Added-And-Configured-AD-Node-For-Disabling-User-1.png) | ![Added and Configured AD Node 2](Screenshots/35%20Added-And-Configured-AD-Node-For-Disabling-User-2.png) |

---

### 19. Configure Alert Dismissal Notification (Slack Node)
I added a second Slack node named `Notify_Alert_Dismissed` inside the `Splunk-AD-Local` workflow, reused my existing Slack OAuth2 authentication, selected the `Chat postmessage` action, and entered the `splunk_alerts` channel ID in the **Channel** field. In the **Text** field, I wrote the warning notification sent to the SOC analyst if they choose not to disable the account:

```text
Account: $exec.user has NOT been disabled.

Please investigate the suspicious remote login activity and monitor the account for any further unusual behavior.
```

![Added and Configured Notify Alert Dismissed Slack Node](Screenshots/36%20Added-And-Configured-Notify-Alert-Dismissed-Slack-Node.png)

---

### 20. Configure Conditional Branching Rules
To route the analyst's decision down the appropriate response path, I added conditional logic directly onto the two connecting branches leaving `Decision_Router`—setting the condition between `Decision_Router` and `AD_Disable_User` to `$exec.decision equals approve`, and the condition between `Decision_Router` and `Notify_Alert_Dismissed` to `$exec.decision equals decline`.

| Approve Condition (`$exec.decision equals approve`) — Step 1 | Approve Condition Applied — Step 2 |
| :---: | :---: |
| ![Condition Between Router and AD Disable User 1](Screenshots/37%20Added-Condition-Between-Router-And-AD-Disable-User-1.png) | ![Condition Between Router and AD Disable User 2](Screenshots/38%20Added-Condition-Between-Router-And-AD-Disable-User-2.png) |

| Decline Condition (`$exec.decision equals decline`) — Step 1 | Decline Condition Applied — Step 2 |
| :---: | :---: |
| ![Condition Between Router and Notify Alert Dismissed 1](Screenshots/39%20Added-Condition-Between-Router-And-Slack-Notify-Alert-Dismissed-1.png) | ![Condition Between Router and Notify Alert Dismissed 2](Screenshots/40%20Added-Condition-Between-Router-And-Slack-Notify-Alert-Dismissed-2.png) |

---

### 21. Verify Account Disablement via Active Directory Attributes
Inside the local `Splunk-AD-Local` workflow, I added a second Active Directory node named `Get-User-Attributes`, set its function to `User attributes`, and connected `AD_Disable_User` to it. In the **Setup** tab, I selected the existing `AD-Auth` profile, and in the **Configuration** tab, I entered `$exec.user` in the **Samaccountname** field and `CN=Users,DC=AElzein,DC=local` under **Optional Parameters -> Search base** to query the updated user object directly from Active Directory.

![Added and Configured New AD Get User Attributes Node](Screenshots/41%20Added-And-Configured-New-AD-Get-User-Attributes-Node.png)

---

### 22. Configure Account Disabled Confirmation Notification (Slack Node)
Next, I added a third Slack node named `Notify_Account_Disabled` inside the `Splunk-AD-Local` workflow, set its function to `Chat postmessage`, selected my existing Slack authentication, and entered the `splunk_alerts` channel ID in the **Channel** field. In the **Text** field, I specified the confirmation message sent to the SOC analyst once account containment is verified:

```text
Account: $exec.user has been disabled.
```

![Added and Configured Notify Account Disabled Slack Node](Screenshots/42%20Added-And-Configured-Notify-Account-Disabled-Slack-Node.png)

---

### 23. Configure Post-Containment Verification Condition
Finally, I added a conditional rule on the connecting branch between `Get-User-Attributes` and `Notify_Account_Disabled`, setting it to `$get-user-attributes.attributes.userAccountControl contains ACCOUNTDISABLED`. This ensures that Shuffle verifies the `ACCOUNTDISABLED` flag is actually present in Active Directory before posting the `"Account: $exec.user has been disabled."` confirmation message to Slack.

| Post-Containment Condition (`userAccountControl contains ACCOUNTDISABLED`) — Step 1 | Post-Containment Condition Applied — Step 2 |
| :---: | :---: |
| ![Condition Between Get User Attributes and Notify Account Disabled 1](Screenshots/43%20Added-Condition-Between-Get-User-Attributes-And-Notify-Account-Disabled-1.png) | ![Condition Between Get User Attributes and Notify Account Disabled 2](Screenshots/44%20Added-Condition-Between-Get-User-Attributes-And-Notify-Account-Disabled-2.png) |

---

## 🧪 End-to-End Validation Test

Before running the validation tests, I created a test domain user account in Active Directory Users and Computers named **John Williams** with the username `JW123` (under the `AElzein.local` domain). I then tested both decision branches of the SOAR workflow by initiating an unauthorized Remote Desktop Protocol (RDP) connection from my host machine (`192.168.8.215`) to the domain-joined Windows 10 endpoint (`192.168.8.6`).

### Scenario A: Analyst Approves Account Disablement (`Approve`)

1. **Unauthorized RDP Connection Initiated:** Connected via Remote Desktop Connection from the unauthorized host IP (`192.168.8.215`) to the Windows 10 endpoint (`192.168.8.6`) using the domain account `AElzein.local\JW123`.

![Remote Desktop Connection Prompt](Screenshots/Workflow_Execution_Approved-1.png)

2. **Splunk Scheduled Alert Triggered & SPL Detection Results Viewed:** Confirmed in Splunk **Triggered Alerts** that `A-Elzein_Unauthorized_Successful_Login_RDP` fired with `Medium` severity and dispatched the webhook payload to Shuffle, then clicked **View Results** to inspect the detected logon event (`EventCode=4624`, `Logon_Type=7`) from unauthorized source IP `192.168.8.215` for user `JW123`.

| Splunk Triggered Alerts View | Splunk SPL Detection Search Results |
| :---: | :---: |
| ![Splunk Triggered Alerts](Screenshots/Workflow_Execution_Approved-2.png) | ![Splunk New Search Results](Screenshots/Workflow_Execution_Approved-3.png) |

3. **Cloud Workflow Execution & Interactive Approval Alert in Slack:** Verified in the `Splunk-Active-Directory-Shuffle-SOAR-Automation` execution debugger that `Splunk_Alerts` received the alert payload and executed `Alert-Notification`, posting the alert details (`JW123`, `192.168.8.215`, timestamp) and clickable **Approve** / **Decline** links in `#splunk_alerts`.

| Shuffle Cloud Workflow Execution Debugger | Interactive Approval Alert in Slack |
| :---: | :---: |
| ![Cloud Workflow Execution Debugger](Screenshots/Workflow_Execution_Approved-4.png) | ![Interactive Slack Prompt](Screenshots/Workflow_Execution_Approved-5.png) |

4. **Analyst Clicks Approve & Decision Router Evaluates Approval:** Clicked **Approve (Disable User)** in Slack, triggering the local Shuffle decision webhook with query parameters `?decision=approve&user=JW123` (`"success": true`), and verified in `Splunk-AD-Local` that `Decision_Router` extracted `"approve"` and routed execution down the approval branch.

| Browser Webhook Response (`?decision=approve`) | Local `Decision_Router` Evaluates Approval |
| :---: | :---: |
| ![Browser Approve Webhook](Screenshots/Workflow_Execution_Approved-6.png) | ![Decision Router Result Approve](Screenshots/Workflow_Execution_Approved-7.png) |

5. **Active Directory Disable Action Executed & Account Status Verified:** Confirmed in the debugger output that `AD_Disable_User` executed against `sAMAccountName` `JW123` (`"result": 0`, `"description": "success"`), and verified via `Get-User-Attributes` that `userAccountControl` now contained `"ACCOUNTDISABLED"`.

| `AD_Disable_User` Execution Success | `Get-User-Attributes` Verifies `ACCOUNTDISABLED` |
| :---: | :---: |
| ![AD Disable User Success](Screenshots/Workflow_Execution_Approved-8.png) | ![Get User Attributes ACCOUNTDISABLED](Screenshots/Workflow_Execution_Approved-9.png) |

6. **Account Disabled Confirmation in Slack & Endpoint Lockout on Windows 10:** Confirmed that `Notify_Account_Disabled` posted `"Account: JW123 has been disabled."` to `#splunk_alerts`, and verified directly on the Windows 10 VM login screen that John Williams's account was locked out with *"Your account has been disabled. Please see your system administrator."*

| Slack Confirmation (`Account: JW123 has been disabled.`) | Windows 10 Endpoint Account Lockout |
| :---: | :---: |
| ![Slack Confirmation Disabled](Screenshots/Workflow_Execution_Approved-10.png) | ![Windows 10 Account Disabled Login Screen](Screenshots/Workflow_Execution_Approved-11.png) |

---

### Account Recovery (Resetting the Test User Between Scenarios)

7. **Re-enable Test User on Domain Controller & Verify Access Restored:** Opened an elevated Command Prompt on the Windows Server 2016 Domain Controller (`AD-DC01`) and ran `net user /active:yes JW123 /domain` to re-enable the test account, then confirmed on the Windows 10 VM that John Williams could sign in normally again (`Welcome`).

| Re-enable `JW123` on Domain Controller (`AD-DC01`) | Verify User Access Restored on Windows 10 |
| :---: | :---: |
| ![Re-enable User on AD-DC01](Screenshots/Workflow_Execution_Declined-00-Enabling-Disabled-User-1.png) | ![Windows 10 Welcome Login](Screenshots/Workflow_Execution_Declined-00-Enabling-Disabled-User-2.png) |

---

### Scenario B: Analyst Declines Account Disablement (`Decline`)

8. **Second Alert Triggered in Slack & Analyst Clicks Decline:** Re-triggered the unauthorized RDP connection for `JW123` to generate a new interactive approval prompt in `#splunk_alerts`, then clicked **Decline (Ignore)**, triggering the local webhook with `?decision=decline&user=JW123` (`"success": true`).

| Second Interactive Alert Prompt in Slack | Browser Webhook Response (`?decision=decline`) |
| :---: | :---: |
| ![Second Slack Alert Prompt](Screenshots/Workflow_Execution_Declined-1.png) | ![Browser Decline Webhook](Screenshots/Workflow_Execution_Declined-2.png) |

9. **Decision Router Evaluates Decline & Investigation Warning Sent to Slack:** Verified in `Splunk-AD-Local` that `Decision_Router` extracted `"decline"`, bypassed `AD_Disable_User`, and executed `Notify_Alert_Dismissed` (`"status": 200`), posting the warning message in `#splunk_alerts` instructing the analyst to monitor the account.

| Local `Decision_Router` Evaluates Decline | Slack Warning (`Account: JW123 has NOT been disabled.`) |
| :---: | :---: |
| ![Decision Router Result Decline](Screenshots/Workflow_Execution_Declined-3.png) | ![Slack Warning Not Disabled](Screenshots/Workflow_Execution_Declined-4.png) |

---

## 👤 Author

**Abdelrahman Elzein**  
GitHub: [@Abdelrahman-Elzein](https://github.com/Abdelrahman-Elzein)
