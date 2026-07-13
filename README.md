# AI-Powered SOC Investigation Lab

A cloud-hosted Security Operations Centre (SOC) built from scratch on a university OpenStack
cloud, using **Wazuh 4.14.6** as the SIEM and a **Kali Linux** endpoint. This project walks
through the full detection lifecycle: build the monitoring, simulate a real attacker technique,
detect it, investigate it, **write a custom detection rule**, and add an **AI investigation
assistant** with human verification.

**Author:** Rishita

**Highlight:** an analyst-written Wazuh rule (100002) that catches a root-group backdoor
account — the *Butter* campaign persistence technique — mapped to **MITRE ATT&CK T1136.001**,
validated with `wazuh-logtest`, and confirmed firing live.

---

## Environment

| Component | Detail |
|-----------|--------|
| Cloud | University OpenStack private cloud |
| SIEM | Wazuh 4.14.6 all-in-one, `192.168.200.134` (floating IP `10.10.4.113`) |
| Endpoint | Kali Linux 2026.1, agent 001, `192.168.200.206` |
| Endpoint sensor | `auditd` (watches identity files, sudoers, process execution) |
| Attack tool | Atomic Red Team — T1136.001 Test #6 (Butter campaign) |
| Custom detection | Wazuh rule 100002, level 12, MITRE T1136.001 |

---

# Section 1 — Lab Setup

Building the SIEM server and the monitored endpoint on the OpenStack cloud.

**The two instances running** — `wazuh-server` (the SIEM) and the Kali endpoint:

![wazuh-server instance](image1.png)

![Kali instance](image2.png)

**Security group (`wazuh-sg`)** controlling network access — SSH/dashboard on 22/443, and the
Wazuh agent ports 1514/1515 restricted to the internal lab subnet:

![Security group rules](image3.png)

![Security group rules](image4.png)

![Security group rules](image5.png)

**Installing Wazuh 4.14.6** (all-in-one: indexer + manager + dashboard):

```bash
sudo apt update && sudo apt -y upgrade
sudo sysctl -w vm.max_map_count=262144
echo 'vm.max_map_count=262144' | sudo tee -a /etc/sysctl.conf
curl -sO https://packages.wazuh.com/4.14/wazuh-install.sh
sudo bash ./wazuh-install.sh -a
```

![Wazuh installing](image6.png)

![Wazuh install complete](image7.png)

The dashboard is then live at `https://10.10.4.113` (login `admin`).

---

# Section 2 — Endpoint Telemetry (auditd)

Giving the Kali endpoint detailed logging and connecting it to the SIEM.

![auditd setup](image8.png)

**Installing auditd** — the Linux audit daemon that records who ran what and who touched
sensitive files:

```bash
sudo apt install auditd audispd-plugins
sudo tee /etc/audit/rules.d/soc.rules >/dev/null <<'EOF'
-w /etc/passwd  -p wa -k identity
-w /etc/shadow  -p wa -k identity
-w /etc/sudoers -p wa -k priv-esc
-a always,exit -F arch=b64 -S execve -k exec
EOF
sudo augenrules --load && sudo systemctl restart auditd
```

![auditd install](image9.png)

**Four audit rules loaded, engine enabled** (`auditctl -l` shows the rules, `enabled 1`):

![auditctl rules](image10.png)

**Wazuh agent active** — `kali-endpoint`, agent 001, v4.14.6, reporting to the manager:

![Agent active](image11.png)

**Proving the pipeline** with a harmless test account (`useradd testsoc2 && userdel testsoc2`):

![Test event](image12.png)

![Test events in Threat Hunting](image13.png)

The test produced a five-event chain in Wazuh (sudo → new group → new user → sudo → delete),
read bottom-to-top because Wazuh lists newest first.

## Reading the events like an analyst

**The sudo event (rule 5402)** — this shows *attribution*: who did it and what exactly they ran.

![Expanded sudo event](image14.png)

![Expanded sudo event](image15.png)

![Expanded sudo event](image16.png)

Key fields:
- `data.srcuser: kali` — the real user behind the action
- `data.dstuser: root` — who they became
- `data.command: /usr/sbin/useradd testsoc2` — exactly what ran
- Wazuh auto-maps it to **MITRE T1548.003** plus PCI-DSS, HIPAA, GDPR and NIST controls.

**The useradd event (rule 5902)** — this shows the *artefact*: what account was created.

![Expanded useradd event](image17.png)

![Expanded useradd event](image18.png)

![Expanded useradd event](image19.png)

Key fields:
- `data.uid: 1001` / `data.gid: 1001` — a **normal, unprivileged** account (not root)
- `data.home: /home/testsoc2`, `data.shell: /bin/sh` — standard
- Mapped to **MITRE T1136** (Create Account, Persistence).

**Verdict:** benign — an authorised test. The account was unprivileged (`gid=1001`) and removed
immediately. This is the **baseline** we compare the real attack against in Section 3.

---

# Section 3 — Attack Simulation (T1136.001, Butter campaign)

Firing a real adversary technique and detecting it.

**Installing Atomic Red Team** (the industry-standard attack simulation library):

```bash
sudo apt -y install powershell
```

![PowerShell installed](image20.png)

```bash
pwsh -Command "IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing); Install-AtomicRedTeam -getAtomics -Force"
```

![Atomic Red Team installed](image21.png)

**Previewing the technique** (`-ShowDetails` just prints what the test does, doesn't run it):

![Test details](image22.png)

![Test details](image23.png)

**Why Test #6:** it creates a user in the **root group** with root's home and a login shell — a
real backdoor used in the *Butter* campaign. Unlike a harmless account, this one is dangerous,
which makes it worth detecting.

**Firing the attack** (with elevation):

```bash
date
sudo pwsh -Command "Import-Module /home/kali/AtomicRedTeam/invoke-atomicredteam/Invoke-AtomicRedTeam.psd1 -Force; \
  Invoke-AtomicTest T1136.001 -TestNumbers 6 -PathToAtomicsFolder /home/kali/AtomicRedTeam/atomics"
```

![Attack executing](image24.png)

**Confirming the backdoor was created** — note `gid=0(root)`:

```bash
grep butter /etc/passwd
# butter:x:1001:0::/root:/bin/bash
id butter
# uid=1001(butter) gid=0(root) groups=0(root)
```

![butter account created](image25.png)

![butter gid=0](image26.png)

**`gid=0(root)` is the malicious signature.** A normal account (like `testsoc2`) had `gid=1001`.
This one is in the root group with `/root` as home — a hidden privilege backdoor.

**Catching it in Wazuh** — the full chain: sudo → new user → password set.

![Attack chain in Wazuh](image27.png)

**The malicious account event** (`gid=0`, `home=/root`) — compare to the benign one:

![Expanded butter event](image28.png)

![Expanded butter event](image29.png)

| Field | Benign (`testsoc2`) | Attack (`butter`) |
|-------|--------------------|-------------------|
| `data.gid` | `1001` | **`0` (root)** |
| `data.home` | `/home/testsoc2` | **`/root`** |
| `data.shell` | `/bin/sh` | `/bin/bash` |

That one field — `gid=0` — is the entire difference between a routine account and a backdoor.

---

# Section 4 — Custom Detection Rule (the key skill)

Wazuh's built-in rule fires on *every* account creation. I wrote a **higher-fidelity rule
(100002)** that fires **only** when an account is created in the root group — the backdoor
pattern.

**The rule** (`/var/ossec/etc/rules/local_rules.xml`):

```xml
<group name="local,syslog,pam,">
  <rule id="100002" level="12">
    <if_sid>5902</if_sid>
    <field name="gid">^0$</field>
    <field name="home">^/root$</field>
    <description>Local account created in ROOT group (GID 0, home /root) - potential backdoor (T1136.001, Butter)</description>
    <mitre>
      <id>T1136.001</id>
    </mitre>
    <group>persistence,privilege_escalation,</group>
  </rule>
</group>
```

![Custom rule in editor](image30.png)

![Rule saved / manager restarted](image31.png)

## Debugging the rule (real detection-engineering)

The first version used `data.gid` (the field name shown in the dashboard) and **silently
failed**. Using `wazuh-logtest` I discovered the rule engine actually sees the field as plain
`gid` (the `data.` prefix is only added by the dashboard). I corrected it and re-tested.

![wazuh-logtest showing the field](image32.png)

![wazuh-logtest matching rule 100002](image33.png)

After the fix, `wazuh-logtest` confirmed a match: **`id: '100002'`, `level: '12'`.**

![Rule validated](image34.png)

**The custom rule firing LIVE in the dashboard** — level 12, mapped to T1136.001:

![Rule 100002 live](image35.png)

![Rule 100002 live expanded](image36.png)

![Rule 100002 details](image37.png)

This is the headline result: **an original detection rule I wrote, debugged, and confirmed
catching a real attacker technique in my own SIEM.**

---

# Section 5 — AI Investigation Layer (human-in-the-loop)

A small Python tool that drafts an incident write-up from the alert, then **requires the analyst
to verify each finding** against its evidence before saving. The AI drafts; the human decides.

![AI investigation script](image38.png)

![AI investigation running](image39.png)

![AI verification prompts](image40.png)

![AI investigation output](image41.png)

![Saved incident record](image42.png)

![Final result](image43.png)

The tool produces a structured summary, severity, ATT&CK mapping, findings (each tied to an
evidence field), and a response plan — with every finding flagged as analyst-verified.

---

# Summary — what this project demonstrates

1. **Cloud & infrastructure** — built a SIEM and endpoint from bare OpenStack instances.
2. **SIEM engineering** — deployed Wazuh, enrolled an agent, configured `auditd` telemetry.
3. **Threat simulation** — ran a real ATT&CK technique (Butter, T1136.001).
4. **Investigation** — distinguished a malicious account from a benign one by reading log fields.
5. **Detection engineering** — wrote, debugged, and validated a custom high-severity rule.
6. **Responsible AI** — an investigation assistant with mandatory human verification.

---

### Note on credentials
All credentials shown during the build were rotated afterwards, and internal IPs are lab-only
(private ranges). No secrets are committed to this repository.
