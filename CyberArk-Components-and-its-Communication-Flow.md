# CyberArk Components & Its Communication Flows

> This page documents my understanding of CyberArk Privileged Access Management (PAM) architecture — specifically how the core components are structured, how they talk to each other, and what the network traffic actually looks like. I built this reference while developing the [CPM Password Rotation Simulator](../blob/main/src/CPM-Simulator.ps1) in this repo, since understanding real CPM behaviour required understanding where it sits in the broader architecture.

---

## Table of Contents
 
1. [Architecture Overview](#1-architecture-overview)
2. [Core Components Deep Dive](#2-core-components-deep-dive)
   - [Enterprise Password Vault (EPV)](#21-enterprise-password-vault-epv)
   - [Central Policy Manager (CPM)](#22-central-policy-manager-cpm)
   - [Password Vault Web Access (PVWA)](#23-password-vault-web-access-pvwa)
   - [Privileged Session Manager (PSM)](#24-privileged-session-manager-psm)
   - [Privileged Session Manager for SSH (PSM for SSH)](#25-privileged-session-manager-for-ssh-psm-for-ssh)
   - [Privileged Threat Analytics (PTA)](#26-privileged-threat-analytics-pta)
3. [Communication Flow Diagrams](#3-communication-flow-diagrams)
   - [User Password Check-Out Flow](#31-user-password-check-out-flow)
   - [CPM Password Rotation Flow](#32-cpm-password-rotation-flow)
   - [PSM Session Brokering Flow](#33-psm-session-brokering-flow)
4. [Network Ports Reference](#4-network-ports-reference)
5. [Security Zones & Network Segmentation](#5-security-zones--network-segmentation)
6. [How This Connects to the CPM Simulator](#6-how-this-connects-to-the-cpm-simulator)
7. [Common Troubleshooting Scenarios](#7-common-troubleshooting-scenarios)
8. [Key Things I Learned](#8-key-things-i-learned)
---

## 1. Architecture Overview

CyberArk PAM is not a single application — it is a collection of tightly integrated components, each with a specific job. The design philosophy is **defence in depth**: no single component holds all the power, and every communication path has a defined protocol, port, and direction.

The Vault sits at the centre. Everything else — CPM, PVWA, PSM — connects outward to the Vault. Nothing connects inward to the Vault except through the CyberArk protocol on port 1858. This is deliberate. The Vault is designed to be unreachable from user workstations directly.

```
                        ┌─────────────────────────────────────────────────┐
                        │            CYBERARK PAM ARCHITECTURE            │
                        └─────────────────────────────────────────────────┘

  [End User / Admin]
         │
         │  HTTPS (TCP/443)
         ▼
  ┌─────────────┐      TCP/1858        ┌──────────────────────────────────┐
  │    PVWA     │ ──────────────────►  │                                  │
  │  (IIS Web   │                      │       ENTERPRISE PASSWORD        │
  │   Server)   │ ◄──────────────────  │            VAULT (EPV)           │
  └─────────────┘      TCP/1858        │                                  │
                                       │   - Encrypted credential store   │
  ┌─────────────┐      TCP/1858        │   - CyberArk proprietary DB      │
  │    CPM      │ ──────────────────►  │   - Built-in firewall            │
  │  (Password  │                      │   - Vault service + DR Vault     │
  │  Rotation)  │ ◄──────────────────  │                                  │
  └─────────────┘      TCP/1858        └──────────────────────────────────┘
         │                                           ▲
         │  Platform-specific                        │ TCP/1858
         │  (RDP/22/1521/etc.)                       │
         ▼                                    ┌─────────────┐
  [Target Systems]                            │    PSM      │
  - Windows Servers                           │  (Session   │
  - Linux / Unix                              │  Manager)   │
  - Databases                                 └─────────────┘
  - Network Devices                                 │
                                                    │ TCP/3389 or TCP/22
                                                    ▼
                                             [Target Systems]
```

> The golden rule: The Vault never initiates connections outward. Every other component connects **to** the Vault. The Vault only responds.

---

## 2. Core Components Deep Dive

### 2.1 Enterprise Password Vault (EPV)

The EPV is the heart of the entire solution. If the Vault is down, nothing works — no password retrieval, no rotation, no session launching.

**What it actually is:**
- A hardened Windows Server with CyberArk's proprietary PrivateArk Server service running on it
- Contains a custom encrypted database (not SQL Server, not Oracle — CyberArk's own format)
- Has a built-in application-layer firewall that whitelists only known CyberArk component IPs
- Runs on a network segment that is isolated from general user traffic

**What it stores:**
- Passwords, SSH keys, certificates — all encrypted with AES-256
- Account metadata (username, address, platform type, Safe membership)
- Audit logs of every access event
- Policy configurations and Safe permissions

**Key design decisions worth knowing:**
- The Vault's database is stored in a location called the `Safes` folder, and each Safe maps to an encrypted folder on disk
- The Master key used for encryption is stored separately and is required during Vault startup — this is why rebooting a Vault requires careful coordination
- DR (Disaster Recovery) Vault replication happens over TCP/1858 between primary and DR — same port as everything else

---

### 2.2 Central Policy Manager (CPM)

The CPM is the component this repository simulates. It is a Windows service (`CACPMScanner`) that runs on its own dedicated server and manages the password lifecycle for all accounts assigned to it.

**What it does:**
- Connects to the Vault over TCP/1858 to read account details and policies
- Connects to target systems over platform-specific ports to verify, change, and reconcile passwords
- Writes results (success, failure, new password hash) back to the Vault over TCP/1858
- Runs on a configurable interval — by default every few hours

**Platform plugins:**
CPM uses platform-specific plugins to know how to connect to different target types. Each platform has its own configuration defining:
- Which port to use (e.g., TCP/22 for Linux, TCP/1433 for MSSQL)
- What protocol and authentication method
- What commands to run to change the password
- How to verify the change succeeded

| Platform Type | Default Port CPM Uses | Protocol |
|---|---|---|
| Windows Domain Account | TCP/445 | WinRM / SAMR |
| Linux / Unix | TCP/22 | SSH |
| Oracle Database | TCP/1521 | SQL*Net |
| MSSQL Database | TCP/1433 | TDS |
| Cisco Network Device | TCP/22 or TCP/23 | SSH / Telnet |
| MySQL | TCP/3306 | MySQL protocol |

**The three CPM operations (and what actually happens on the wire):**

**Verify:**
1. CPM reads the account's stored password from the Vault (`TCP/1858`)
2. CPM attempts to authenticate to the target system using that password
3. If authentication succeeds → logs success to Vault → done
4. If authentication fails → sets `NeedsReconcile` flag in the Vault → triggers reconciliation on next cycle

**Change (Rotation):**
1. CPM retrieves the account details from the Vault (`TCP/1858`)
2. CPM generates a new compliant password based on the platform policy
3. CPM connects to the target and changes the password using the platform plugin
4. If the change succeeds → CPM updates the Vault with the new password (`TCP/1858`)
5. If the change fails partway (password changed on target but Vault not updated, or vice versa) → CPM flags for reconciliation

**Reconcile:**
1. CPM retrieves the managed account AND its designated reconcile account from the Vault (`TCP/1858`)
2. CPM connects to the target using the reconcile account's credentials
3. CPM forces a password reset on the managed account using the reconcile account's elevated permissions
4. On success → updates the Vault, clears the reconcile flag

---

### 2.3 Password Vault Web Access (PVWA)

PVWA is the web interface that end users and administrators interact with. It runs as an IIS web application on a Windows Server.

**What it handles:**
- User authentication (LDAP, RADIUS, CyberArk native, SAML)
- Safe browsing and account search
- Password check-out and check-in
- Session launching (clicking "Connect" which triggers PSM)
- Access request workflows (dual control, reason required)
- Audit report generation

**What it is NOT:**
- PVWA is not a password store — it never holds credentials at rest
- PVWA is a relay — it receives user requests over HTTPS (TCP/443) and translates them into Vault API calls over TCP/1858


**Authentication flow simplified:**
```
User enters credentials → PVWA authenticates user against configured directory (AD/RADIUS)
    → PVWA creates a session token
    → PVWA calls Vault API over TCP/1858 with token
    → Vault authorises access based on Safe permissions
    → PVWA presents accounts user is permitted to see

```

**Important nuance:** PVWA has two separate TCP/1858 connections — one to the primary Vault and one to the DR Vault. It fails over automatically if the primary is unreachable.

---

### 2.4 Privileged Session Manager (PSM)

PSM is what makes CyberArk more than just a password manager. It acts as a jump server — when a user needs to use a privileged account, they connect *through* PSM rather than connecting directly to the target. This means:
- The user never sees the actual password
- Every keystroke and screen event is recorded
- Sessions can be monitored in real-time and terminated if suspicious behaviour is detected

**How it works technically:**
1. User clicks "Connect" on an account in PVWA
2. PVWA tells PSM to launch a session — PSM retrieves the credentials from the Vault over `TCP/1858`
3. PSM creates a **shadow user** profile on the PSM server for that CyberArk user
4. The user's RDP session connects to PSM (using the `PSMConnect` service account) — `TCP/3389`
5. Inside PSM, an isolated session launches using the `PSMAdminConnect` account
6. PSM connects to the target system using the real privileged credentials — `TCP/3389` for Windows, `TCP/22` for Linux
7. The user interacts with the target through PSM — they see the screen but PSM is the one actually holding the session
8. Everything is recorded to the Vault as a session recording file

```
**What the user's network traffic looks like:**

User Workstation  ──TCP/3389──►  PSM Server  ──TCP/3389 or TCP/22──►  Target System
                                     │
                                     │ TCP/1858 (get credentials, write recording)
                                     ▼
                                  VAULT

```

The user's machine never communicates directly with the target. The firewall can block all direct user-to-target traffic on privileged ports — PSM becomes the only path.

---

### 2.5 Privileged Session Manager for SSH (PSM for SSH)

PSM for SSH (sometimes called PSMP — Privileged Session Manager Proxy) is a Linux-based component that handles SSH sessions specifically. It works on the same principle as PSM but is designed for:
- Transparent SSH proxying without requiring the user to RDP to a Windows jump server
- SSH-native workflows where engineers use their own SSH clients (PuTTY, OpenSSH, etc.)

**Connection syntax:**
```bash
# User connects like this — PSM for SSH is transparent
ssh targetuser@targetserver@psm-ssh-server

# PSM for SSH intercepts, authenticates against the Vault,
# retrieves credentials, and proxies the session
```

Port requirements: listens on `TCP/22`, connects to targets on `TCP/22`, connects to Vault on `TCP/1858`.

---

### 2.6 Privileged Threat Analytics (PTA)

PTA is the detection engine. It sits alongside the other components and monitors for suspicious behaviour in privileged sessions and account activity.

**What it detects:**
- Unmanaged privileged accounts being used (accounts that exist on systems but are not in CyberArk)
- Suspicious patterns in PSM session recordings (e.g., unusual commands, lateral movement)
- Credential theft indicators (Kerberoasting, Pass-the-Hash patterns)
- Golden Ticket and Silver Ticket attacks in Active Directory environments

**How it connects:**
- Connects to the Vault over `TCP/1858` and `UDP/1858` to read audit events
- Connects to PVWA over `TCP/443` to trigger automated responses (suspend account, force password change)
- Receives syslog feeds from target systems and SIEM tools
- Can integrate with Active Directory and endpoint security tools

---

## 3. Communication Flow Diagrams

### 3.1 User Password Check-Out Flow

This is the most common operation — a user retrieving a password to use manually.

```
Step 1: Authentication
──────────────────────
User Browser  ──HTTPS/443──►  PVWA  ──TCP/1858──►  Vault
              ◄──────────────      ◄──────────────
              (session token)       (auth confirmed)

Step 2: Browse & Select Account
────────────────────────────────
User selects account in PVWA
PVWA  ──TCP/1858──►  Vault  (request account list for user's Safes)
PVWA  ◄──────────  Vault   (returns permitted accounts)
User sees account list in browser

Step 3: Check-Out Password
───────────────────────────
User clicks "Show Password" or "Copy Password"
PVWA  ──TCP/1858──►  Vault  (check-out request with user identity)
Vault validates:  Is user authorised? Is exclusive access already taken?
                  Is dual-control approval required?
Vault  ──TCP/1858──►  PVWA  (returns encrypted password)
PVWA decrypts and displays to user (one-time, in-memory only)
Vault logs: who checked out, what account, timestamp

Step 4: Check-In
─────────────────
User clicks "Check In" (or timeout occurs)
PVWA  ──TCP/1858──►  Vault  (check-in notification)
If "Change after check-in" is enabled:  CPM is triggered to rotate immediately

```
---

### 3.2 CPM Password Rotation Flow

This is the flow my simulator implements. Here is what actually happens at the network level:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                    CPM PASSWORD ROTATION - FULL FLOW                    │
└─────────────────────────────────────────────────────────────────────────┘

[CPM Service wakes on schedule]
         │
         │ TCP/1858
         ▼
      [VAULT]  ◄── CPM requests list of accounts due for rotation
         │
         │ TCP/1858 (account details + current password + policy)
         ▼
      [CPM]

         │ ── PHASE 1: VERIFY ────────────────────────────────
         │
         │  Platform-specific port (e.g. TCP/22 for Linux)
         ▼
   [TARGET SYSTEM]
         │
         │  Auth result (success / CYBR2002 mismatch)
         ▼
      [CPM]
         │
         │ TCP/1858 (log verify result to Vault)
         ▼
      [VAULT]

         │ ── PHASE 2: GENERATE NEW PASSWORD ─────────────────
         │
         │  CPM generates password using platform policy rules
         │  (in-memory, never written to disk)
         ▼
      [CPM]

         │ ── PHASE 3: CHANGE PASSWORD ON TARGET ─────────────
         │
         │  Platform-specific port
         ▼
   [TARGET SYSTEM]  ◄── CPM authenticates with OLD password
                         and issues change command
         │
         │  Change result (success / CYBR2003 unreachable)
         ▼
      [CPM]

         │ ── PHASE 4: UPDATE VAULT ───────────────────────────
         │
         │ TCP/1858 (write new password + rotation timestamp)
         ▼
      [VAULT]

         │ ── PHASE 5 (if needed): RECONCILE ─────────────────
         │
         │ TCP/1858 (retrieve reconcile account credentials)
         ▼
      [VAULT] ──► CPM gets reconcile account password
         │
         │  Platform-specific port (using RECONCILE account)
         ▼
   [TARGET SYSTEM]  ◄── Force password reset on managed account
         │
         │ TCP/1858 (update Vault, clear reconcile flag)
         ▼
      [VAULT]
```

**What can go wrong and where:**

| Failure Point | Error Code | Root Cause | Where the failure occurs in the flow |
|---|---|---|---|
| Phase 1 auth fails | CYBR2002 | Out-of-band password change | CPM → Target System |
| Phase 3 target unreachable | CYBR2003 | Network/firewall issue | CPM → Target System |
| Phase 3 policy rejected | CYBR2010 | Target system rejected new password | CPM → Target System |
| Phase 5 reconcile account locked | CYBR2007 | Reconcile account has its own problem | CPM → Target System |
| Any phase: Vault unreachable | Connection error | TCP/1858 blocked or Vault down | CPM → Vault |

---

### 3.3 PSM Session Brokering Flow

```
┌─────────────────────────────────────────────────────────────────────────┐
│                     PSM SESSION LAUNCH - FULL FLOW                      │
└─────────────────────────────────────────────────────────────────────────┘

[User clicks "Connect" on an account in PVWA]
         │
         │ HTTPS/443
         ▼
      [PVWA]
         │
         │ TCP/1858  (verify user has Connect permission on this account)
         ▼
      [VAULT]  ── authorise request ──►  [PVWA]
         │
         │ TCP/443  (PVWA instructs PSM to launch session)
         ▼
      [PSM]
         │
         │ TCP/1858  (PSM retrieves the privileged account credentials)
         ▼
      [VAULT]  ── return encrypted credentials ──►  [PSM]

[PSM creates isolated shadow user session]

User's machine  ──TCP/3389──►  PSM  (user connects via RDP using PSMConnect account)

[PSM launches connection component - e.g. RDP to Windows target]

      [PSM]  ──TCP/3389──►  [Target Windows Server]  (using real privileged credentials)
      [PSM]  ──TCP/22──►    [Target Linux Server]     (using real privileged credentials)

[Session is live. User controls target through PSM. PSM is recording.]
         │
         │ TCP/1858  (session recording stream written to Vault)
         ▼
      [VAULT]

[User clicks Disconnect or session times out]
         │
         │ TCP/1858  (session close event + final recording uploaded)
         ▼
      [VAULT]
         │
         │ (if "change after check-in" is configured)
         ▼
      [CPM triggers immediate rotation on this account]

```
---

## 4. Network Ports Reference

This is the official port matrix from the CyberArk documentation. I use this constantly when planning firewall rules.

Component-to-Component Ports

| Source → Destination | Port | Protocol | Notes |
|---|---|---|---|
| CPM → Vault | TCP/1858 | CyberArk proprietary | Primary communication channel |
| CPM → DR Vault | TCP/1858 | CyberArk proprietary | Failover path |
| CPM → PVWA | TCP/443 | HTTPS | For CPM health reporting |
| PVWA → Vault | TCP/1858 | CyberArk proprietary | All user operations |
| PVWA → DR Vault | TCP/1858 | CyberArk proprietary | Automatic failover |
| PSM → Vault | TCP/1858 | CyberArk proprietary | Credential retrieval + recording upload |
| PSM → PVWA | TCP/443 | HTTPS | Session launch coordination |
| DR Vault → Primary Vault | TCP/1858 | CyberArk proprietary | Bidirectional replication |
| PTA → Vault | TCP/1858, UDP/1858 | CyberArk proprietary | Event stream consumption |
| PTA → PVWA | TCP/80, TCP/443 | HTTP/HTTPS | Automated response actions |
| Vault → SMTP Server | TCP/25 | SMTP | Event notification emails |
| Vault → LDAP | TCP/389 or TCP/636 | LDAP / LDAPS | Directory integration |
| Vault → RADIUS | UDP/1812, UDP/1813 | RADIUS | MFA integration |
| Vault → NTP | UDP/123 | NTP | Time synchronisation (critical for audit logs) |
| Vault → Syslog | TLS/514, TCP/514, UDP/514 | Syslog | SIEM integration |

CPM-to-Target System Ports (by platform type)

| Platform | Port(s) CPM Needs to Target | Protocol |
|---|---|---|
| Windows Domain / Local | TCP/445 | SMB / RPC |
| Linux / Unix | TCP/22 | SSH |
| Oracle Database | TCP/1521 | SQL*Net |
| Microsoft SQL Server | TCP/1433 | TDS |
| MySQL / MariaDB | TCP/3306 | MySQL |
| Cisco IOS (SSH) | TCP/22 | SSH |
| Cisco IOS (Telnet) | TCP/23 | Telnet |
| VMware ESXi | TCP/443 | HTTPS API |
| AWS IAM | TCP/443 | HTTPS (API) |

PSM-to-Target System Ports

| Session Type | Port | Protocol |
|---|---|---|
| RDP (Windows) | TCP/3389 | RDP |
| SSH (Linux / Unix) | TCP/22 | SSH |
| Web application (via browser component) | TCP/443 | HTTPS |
| Database (via SQL client component) | TCP/1433, TCP/1521, TCP/3306 | DB protocol |

User Access Ports

| Source → Destination | Port | Notes |
|---|---|---|
| User Browser → PVWA | TCP/443 | Standard HTTPS — the only port users need to know |
| User RDP Client → PSM | TCP/3389 | For launching privileged sessions via PSM |
| Admin → Vault (PrivateArk Client) | TCP/1858 | Direct Vault admin — restricted to Vault admins only |
| Admin → CPM Server | TCP/3389 | RDP for CPM administration |

> **Note on port 1858:** This is CyberArk's proprietary protocol port. The traffic is encrypted and CyberArk has patented aspects of the communication. Some firewalls doing deep packet inspection or SSL decryption will break this traffic — the firewall must be configured to pass port 1858 without inspection.

---

## 5. Security Zones & Network Segmentation

A properly deployed CyberArk environment uses multiple network security zones. This is the segmentation model I reference when thinking about how the components fit into a real enterprise network:

```
┌──────────────────────────────────────────────────────────────────────────┐
│                          NETWORK ZONES                                   │
│                                                                          │
│  ┌─────────────┐      ┌─────────────────┐      ┌──────────────────────┐  │
│  │  USER ZONE  │      │  CYBERARK DMZ   │      │   VAULT ZONE         │  │
│  │             │      │                 │      │   (Most Restricted)  │  │
│  │  - End      │      │  - PVWA         │      │                      │  │
│  │    Users    │      │  - PSM          │      │  - Primary Vault     │  │
│  │  - Admin    │ 443  │  - PSM for SSH  │ 1858 │  - DR Vault          │  │
│  │    WS       │─────►│  - CPM          │─────►│                      │  │
│  │             │      │  - PTA          │      │  No direct user      │  │
│  └─────────────┘      │                 │      │  access permitted    │  │
│                       └────────┬────────┘      └──────────────────────┘  │
│                                │                                         │
│                                │ Platform-specific ports                 │
│                                │ (22, 3389, 1433, 1521, etc.)            │
│                                ▼                                         │
│                       ┌─────────────────┐                                │
│                       │   TARGET ZONE   │                                │
│                       │                 │                                │
│                       │  - Windows      │                                │
│                       │    Servers      │                                │
│                       │  - Linux / Unix │                                │
│                       │  - Databases    │                                │
│                       │  - Network      │                                │
│                       │    Devices      │                                │
│                       └─────────────────┘                                │
└──────────────────────────────────────────────────────────────────────────┘
```

**Key firewall rules that matter in practice:**

1. **Block all user workstation traffic directly to target zone** — all privileged access must go through PSM
2. **TCP/1858 should only be permitted from known CyberArk component IPs** — the Vault's built-in firewall enforces this but your network firewall should too
3. **TCP/1858 must NOT be subject to SSL/TLS inspection** — deep packet inspection breaks the CyberArk proprietary protocol
4. **PVWA behind a load balancer is fine** — but the load balancer must do TCP passthrough on 1858, not terminate the connection
5. **CPM needs bidirectional connectivity to targets** — it initiates the connection, but some platforms require callback ports

---

## 6. How This Connects to the CPM Simulator

The [CPM-Simulator.ps1](../blob/main/src/CPM-Simulator.ps1) in this repository simulates the flow described in [Section 3.2](#32-cpm-password-rotation-flow) above — specifically phases 1 through 5. Here is the mapping:

| CPM Simulator Function | Real CyberArk Equivalent | Real Network Activity |
|---|---|---|
| `Get-VaultAccounts` | CPM reads account list from Vault | TCP/1858 outbound from CPM |
| `Test-PasswordVerification` | CPM authenticates to target with stored password | TCP/22 or TCP/3389 from CPM to target |
| `Test-RotationDue` | CPM checks `LastPasswordChangeTime` against platform policy | Internal check — no network call |
| `Invoke-PasswordRotation` | CPM changes password on target, then updates Vault | TCP/22 → target, then TCP/1858 → Vault |
| `Invoke-Reconciliation` | CPM uses reconcile account to force-reset password | TCP/22 → target (using reconcile acct), then TCP/1858 → Vault |
| `Update-VaultAccount` | CPM writes new password + timestamp to Vault | TCP/1858 outbound from CPM |
| `Write-Log` | CPM audit entries written to Vault's italog.log | TCP/1858 (part of normal Vault communication) |

The error codes simulated in `PasswordHelpers.ps1` map directly to real CPM failure scenarios in the communication flow above — CYBR2002 at the target authentication step, CYBR2003 when the TCP connection to the target fails, CYBR2007 when the reconcile account itself is unreachable.

---

## 7. Common Troubleshooting Scenarios

These are the scenarios I studied when building the simulator. Each one maps to a specific point in the communication flow.

Scenario 1: CPM cannot verify account (CYBR2002)

**Symptom:** Account flagged with "Password not verified" in PVWA. Logs show CYBR2002.  
**Where in the flow:** Phase 1 of the CPM cycle — CPM connects to target but auth fails.  
**Likely causes:**
- Someone manually changed the password on the target system outside CyberArk
- The account was locked out on the target
- The target system was rebuilt and the account was recreated (new SID on Windows)

**Investigation path:**
1. Check Windows Event Log (Event ID 4625) or `/var/log/auth.log` on Linux for failed auth events
2. Confirm whether the account exists on the target with the expected permissions
3. If out-of-band change confirmed → initiate manual reconcile from PVWA
4. Review who has access to change the password directly on the target

---

Scenario 2: CPM rotation fails mid-flight (password changed on target but Vault not updated)

**Symptom:** Account shows last rotation date updated but CYBR2002 on next verify cycle.  
**Where in the flow:** Phase 3 succeeds, Phase 4 fails (Vault update never completes).  
**Likely causes:**
- Network interruption between CPM and Vault during write-back
- Vault service restarted during rotation
- Disk full on Vault server

**Why this is dangerous:** The target system now has the new password but the Vault still has the old one — they are out of sync. The next verify cycle will immediately flag CYBR2002 and trigger reconciliation.

**Resolution:** Reconcile from PVWA. This is why the reconcile flow exists — exactly for this scenario.

---

Scenario 3: PSM session launches but immediately disconnects

**Symptom:** User clicks Connect, RDP window opens briefly, then closes.  
**Where in the flow:** PSM retrieved credentials from Vault (TCP/1858 succeeded) but failed to connect to target.  
**Likely causes:**
- Firewall rule blocking TCP/3389 from PSM server to target
- Target not accepting RDP connections (service disabled, NLA mismatch)
- PSMAdminConnect or PSMConnect accounts have issues on the PSM server

**Quick test:** From the PSM server itself, attempt an RDP connection to the target on TCP/3389. If that succeeds, the issue is in the PSM connection component configuration. If that fails, it is a network/firewall issue.

---

Scenario 4: Users cannot access PVWA

**Symptom:** PVWA page does not load or throws a 503 error.  
**Where in the flow:** Before any vault communication begins.  
**Likely causes:**
- IIS application pool on PVWA server stopped
- PVWA cannot reach the Vault on TCP/1858 (check the `PVConfiguration.xml` for the Vault address)
- SSL certificate on PVWA expired
- Load balancer health check failing

**Quick diagnostic:** On the PVWA server, check IIS Manager, and try `Test-NetConnection -ComputerName <VaultIP> -Port 1858` to confirm Vault reachability.

---

Scenario 5: Port 1858 traffic being dropped by firewall

**Symptom:** All CyberArk components report connectivity errors. Event logs show connection timeouts.  
**Where in the flow:** Every flow — 1858 is required by everything.  
**Likely causes:**
- Firewall change that inadvertently removed the 1858 allow rule
- SSL inspection enabled on the firewall for port 1858 (this breaks the CyberArk protocol)
- New network routing change that re-routes CyberArk traffic through a different firewall path

**Critical note:** Do not enable SSL/TLS inspection or deep packet inspection on port 1858. The CyberArk protocol encrypts the payload in its own way — if a firewall decrypts and re-encrypts the traffic, it corrupts it.

---

## 8. Key Things I Learned
 
Building the CPM simulator forced me to engage with the architecture at a deeper level, effectively bridging the gap between theoretical documentation and practical implementation.

**On the CPM specifically:**
- CPM does not just "rotate passwords" — it is a state machine. The NeedsReconcile flag is what drives whether reconcile phase runs at all. A verify failure does not immediately trigger reconcile; it sets a flag that the next CPM cycle evaluates.
- The reconcile account is not optional in a real deployment. If you have accounts that could fail verification (and they will), you need a reconcile account configured or you will be doing manual recoveries.
- CPM uses platform plugins — this is why the same CPM service can manage Windows, Linux, Oracle, and Cisco accounts. The logic for connecting to each target type lives in separate platform `.ini` files and associated DLLs in the CPM installation directory.

**On the Vault:**
- Nothing connects inward to the Vault. The Vault never initiates connections. This is fundamental to its security model.
- The Vault's built-in firewall (`ITA` — Israel Talpiot Architecture, CyberArk's origin story, Technical - Inter-Terminal Architecture) is separate from your network firewall. It whitelists by IP and will drop connections from IPs not explicitly registered as components.
- Port 1858 can be changed to TCP/443 for environments that only allow HTTPS outbound — this is documented and supported.

**On PSM:**
- The shadow user concept is clever — each CyberArk user gets their own isolated Windows session on the PSM server. This means two users can simultaneously use the same privileged account on the same target and their sessions are kept completely separate in the recordings.
- PSM never needs to know the user's personal credentials. It only uses the privileged account credentials retrieved from the Vault.

**On architecture decisions:**
- The reason PVWA does not store passwords is by design, not limitation. Even if someone compromised the PVWA server completely, they would not find any credentials there — only the TCP/1858 channel to the Vault, which requires valid CyberArk authentication to use.
- PTA is often underutilised in deployments. Its unmanaged account detection alone is valuable — it finds privileged accounts on your infrastructure that nobody knew were there.

---

## References

- [CyberArk PAM Self-Hosted Network Ports Overview](https://docs.cyberark.com/pam-self-hosted/latest/en/content/pas%20sysreq/network%20ports%20overview.htm) — source for all port numbers in this wiki
- [CyberArk University — Trustee Course](https://www.cyberark.com/university/) — free foundation course covering all components
- [CyberArk Community Forum](https://community.cyberark.com/) — real-world troubleshooting discussions
- CPM Simulator source code in this repository: [`src/CPM-Simulator.ps1`](../blob/main/src/CPM-Simulator.ps1) and [`src/PasswordHelpers.ps1`](../blob/main/src/PasswordHelpers.ps1)

---

*This documentation is based on CyberArk PAM Self-Hosted v15.0 documentation and the CyberArk Network Ports Overview (official docs). Port numbers verified against the official matrix.*

*This wiki page is part of the CyberArk CPM Password Rotation Simulator project. The simulator implements the CPM workflow described in [Section 3.2](#32-cpm-password-rotation-flow) of this document.*
