# MSSP SOC Lab – Part 3: Case management and automation (DFIR-IRIS + Shuffle)

**Date:** 23–24 December 2026
**Scope of this part:** a new VM running DFIR-IRIS (case management) and Shuffle (automation), connected to Wazuh, so that a detection on a tenant endpoint becomes an IRIS alert for the right customer, which that customer's analyst can escalate into a case.
**Status:**
- ✅ IRIS-SHUFFLE VM built and hardened.
- ✅ Alert pipeline Wazuh → Shuffle → IRIS working for both tenants.
- ✅ Per-tenant isolation in IRIS tested.
- ✅ Alert-to-case escalation tested.
- ⏸ Velociraptor deferred.
- ⏭ Kali and Atomic Red Team not started.

---

## 1. Summary

- **IRIS-SHUFFLE** (10.60.0.12) runs **DFIR-IRIS v2.4.29** and **Shuffle** in Docker on Ubuntu 24.04.5.
- **Wazuh forwards every alert of level 5 or above** to a Shuffle webhook. A Python step in Shuffle then:
  - reads the alert's `tenant` label and picks the IRIS customer: **Tenant A = 2**, **Tenant B = 3**;
  - turns the Wazuh level into an IRIS severity;
  - drops alerts without a tenant, and alerts below an adjustable `MIN_LEVEL`.
- **IRIS** receives the alert through a minimal bot account that can only create alerts.
- **Each tenant has its own IRIS analyst** (`ta-analyst`, `tb-analyst`). Each sees only their own customer's alerts and cases, and can escalate an alert into a case.
- Tested with real events from both tenants: failed sudo on TA-LNX01 and a failed logon on TB-SRV01.

![Network as built](images/fig01-network-as-built.png)
*Figure 1 – Network as built at the end of Part 3.*

![Alert pipeline](images/fig02-alert-pipeline.png)
*Figure 2 – How an alert travels from an endpoint to an analyst.*

---

## 2. Decisions made in this part

| Topic | Decision | Reason / trade-off |
|---|---|---|
| Velociraptor | **Deferred.** Its firewall rule (tenants → 10.60.0.11:8000) is **kept** | Owner's choice. Nothing depends on it; the lab can detect but cannot do live forensics until it is added. The rule is harmless while nothing uses 10.60.0.11 |
| IRIS + Shuffle | **One VM**, 4 vCPU, 8 GB | Less to manage; the two talk constantly. Shuffle's search database is the largest memory user |
| IRIS version | **v2.4.29** (pinned by git tag and image tag) | Latest stable at install time, and it includes the fix for CVE-2026-42547 (users creating alerts for customers not assigned to them, fixed in 2.4.28) |
| Shuffle version | Images tagged `latest` (OpenSearch 3.2.0) | Shuffle publishes no pinned Docker Compose release. Versions are recorded through the image pull date (23 Dec 2026) |
| Wazuh → Shuffle transport | **Plain HTTP on port 3001** | Wazuh's built-in Shuffle sender checks HTTPS certificates and would reject Shuffle's self-signed one. The traffic stays on MSSP-CORE |
| Alert threshold | **Level 5 and above** (owner's choice), adjustable | Set in two places: Wazuh `<level>5</level>` (the floor) and `MIN_LEVEL = 5` in the Shuffle code, which can be raised in the browser. A higher level was recommended to avoid noise; volume is to be measured before attacks start |
| IRIS access for Shuffle | Dedicated user **`shuffle-bot`** | Only `alerts_read` + `alerts_write`, only customers Tenant A and Tenant B, no web login. The administrator API key is not used |
| Tenant mapping | By the Wazuh label `agent.labels.tenant` | The same label that already separates the tenants in Wazuh (Part 2) |
| Alerts with no tenant | **Dropped** | Mainly the Wazuh server's own alerts (agent 000), which are MSSP-internal |
| Docker access | Always with `sudo`; `socadmin` **not** in the `docker` group | Membership of that group is equivalent to root without a password prompt, on a VM that holds API keys |
| Snapshots | None (owner's choice, as in Part 2) | — |

---

## 3. IRIS-SHUFFLE virtual machine

| Setting | Value |
|---|---|
| Hyper-V | Gen 2, Secure Boot (Microsoft UEFI CA), 4 vCPU, 8192 MB fixed, 80 GB dynamic disk, MSSP-CORE, checkpoints disabled, stop action *Shut down*, Time synchronization **on** |
| OS | Ubuntu Server 24.04.5, hostname `iris-shuffle`, user `socadmin`, **no LVM** (whole 78 GB disk usable from the start), OpenSSH, no snaps |
| Network | 10.60.0.12/24, gateway and DNS 10.60.0.1, search domain `lab.local` |
| Time / upgrades | NTP 10.60.0.1 (synced on the first try, offset +18 ms); `Prompt=never`; fully updated, no reboot needed |

![VM settings](images/fig03-iris-shuffle-vm.png)
*Figure 3 – IRIS-SHUFFLE Hyper-V settings.*

![Disk and time](images/fig04-disk-and-time.png)
*Figure 4 – 78 GB root disk; time from the firewall.*

### 3.1 Docker and system preparation

- **Docker Engine** from Docker's own apt repository (`/etc/apt/sources.list.d/docker.sources`). Compose **v5.8.1**.
- **Container log rotation** in `/etc/docker/daemon.json`: `json-file`, at most 3 × 10 MB per container.
- **Swap off permanently**, as Shuffle's database requires: `swapoff -a`, the fstab line commented out, and `/swap.img` deleted (4 GB freed).
- **`vm.max_map_count`** left at Ubuntu 24.04's default of **1,048,576**.

**Issue: a setting lowered by mistake.** A file setting `vm.max_map_count=262144` was added at first. `sysctl --system` then showed both values, and the result was *lower* than Ubuntu's default. The file was removed and the default restored.

![Two max_map_count values](images/fig05-max-map-count-two-values.png)
*Figure 5 – The two values that revealed the mistake.*

![Docker working](images/fig06-docker-working.png)
*Figure 6 – Docker test passed, swap 0 B.*

---

## 4. DFIR-IRIS

### 4.1 Installation

```bash
sudo git clone https://github.com/dfir-iris/iris-web.git /opt/iris-web
cd /opt/iris-web && sudo git checkout v2.4.29
sudo cp .env.model .env && sudo chmod 600 .env
```

- **Secrets:** `POSTGRES_PASSWORD`, `POSTGRES_ADMIN_PASSWORD`, `IRIS_SECRET_KEY` and `IRIS_SECURITY_PASSWORD_SALT` were replaced with random values (`openssl rand`). The template ships placeholders such as `__MUST_BE_CHANGED__`. A count of remaining placeholders returned **0**, and no secret was ever displayed.
- **Server name:** `SERVER_NAME=iris-shuffle.lab.local`.
- **TLS:** the sample certificate in the repository was replaced with a new self-signed certificate (RSA 4096, 825 days, SAN `IP:10.60.0.12`), so the private key exists only on this VM.
- **Start:** `docker compose pull` and `docker compose up -d`. Five containers: app, worker, db, rabbitmq, nginx.

![Secrets replaced](images/fig07-iris-secrets-replaced.png)
*Figure 7 – No placeholder secrets left.*

**Issue: the web front-end kept restarting.** The nginx container was stuck in *Restarting*, and its log showed `Permission denied` on `iris_dev_key.pem`. The new key was owned by root with mode 600, but nginx in the container runs as **uid 33 (www-data)**. **Fix:** `chown 33:33` on the key, which keeps mode 600 and stays closed to everyone else.

![nginx restarting](images/fig08-iris-nginx-restarting.png)
*Figure 8 – nginx restarting in a loop.*

![Key owner](images/fig09-iris-key-owner.png)
*Figure 9 – The cause: nginx runs as uid 33, the key belonged to root.*

**Issue: the administrator password was exposed.** The first-start password printed in the container log appeared in a screenshot. It was **changed immediately** after the first login, and the new one was tested. The screenshot is not included in this report.

![IRIS dashboard](images/fig10-iris-dashboard.png)
*Figure 10 – IRIS v2.4.29 running.*

### 4.2 Configuration

| Item | Setting |
|---|---|
| Customers | **Tenant A (ID 2)**, **Tenant B (ID 3)**. The built-in `IrisInitialClient` (ID 1) and its demo case #1 are left in place, with no tenant user able to access them |
| Group `alert-ingest` | Permissions `alerts_read`, `alerts_write` only |
| User `shuffle-bot` | Group `alert-ingest`; customers Tenant A and Tenant B. No `standard_user` permission, so it **cannot log in to the web interface**. Its API key was read by the administrator on the user's Info tab and **renewed** after part of it showed in a screenshot |
| Group `tenant-analysts` | Permissions `standard_user`, `alerts_read`, `alerts_write` |
| Users `ta-analyst` / `tb-analyst` | Group `tenant-analysts`; customer **Tenant A only** / **Tenant B only** |

![Group alert-ingest](images/fig11-iris-group-alert-ingest.png)
*Figure 11 – The bot's group: alert permissions only.*

![Bot customers](images/fig12-shuffle-bot-customers.png)
*Figure 12 – shuffle-bot assigned to Tenant A (2) and Tenant B (3) only.*

**IRIS severity IDs are not in order.** Read from the IRIS API:

| ID | 1 | 2 | 3 | 4 | 5 | 6 |
|---|---|---|---|---|---|---|
| Severity | Medium | Unspecified | Informational | Low | High | Critical |

![Severity list](images/fig13-iris-severity-ids.png)
*Figure 13 – IRIS's real severity list.*

---

## 5. Shuffle

### 5.1 Installation and hardening

```bash
sudo git clone https://github.com/Shuffle/Shuffle /opt/Shuffle
cd /opt/Shuffle && sudo mkdir -p shuffle-database && sudo chown -R 1000:1000 shuffle-database
```

Changes made **before the first start**:

| Problem in the default setup | Change |
|---|---|
| The database admin password in `.env` is published on GitHub | `SHUFFLE_OPENSEARCH_PASSWORD` and `OPENSEARCH_INITIAL_ADMIN_PASSWORD` set to the same new random value. It had to be done before the first start, because the database only accepts its initial password then |
| `SHUFFLE_ENCRYPTION_MODIFIER` empty | Random value set, so the API keys stored in Shuffle are encrypted with a secret unique to this VM |
| Database port 9200 open on all interfaces | Bound to `127.0.0.1:9200` |
| Backend API port 5001 open on all interfaces | Bound to `127.0.0.1:5001` |
| Database memory 3 GB fixed | Reduced to 2 GB (`-Xms2048m -Xmx2048m`) |
| `TZ=Europe/Amsterdam` | `TZ=Etc/UTC`, like the other servers |
| — | `.env` set to mode 600; `DOCKER_API_VERSION=1.44` already matched the Docker version |

- **Admin account:** created at first login (Shuffle has no default credentials). Web interface at `https://10.60.0.12:3443`.
- **Memory:** 1.4 GB used before Shuffle, 4.2 GB after; **3.6 GB available** on the 8 GB VM.

![Compose hardening](images/fig14-shuffle-compose-hardening.png)
*Figure 14 – Database and backend bound to localhost; heap 2 GB.*

![Shuffle running](images/fig15-shuffle-running.png)
*Figure 15 – Five Shuffle containers up; memory after start.*

### 5.2 Workflow "Wazuh to IRIS"

The workflow has three nodes:
1. **Webhook trigger.** It receives Wazuh's alert.
2. **`build_iris_alert`** (Shuffle Tools → Execute python, the start node). It builds the IRIS alert, or prints `send: no` (code in Appendix A).
3. **`create_iris_alert`** (Http → POST).
   - URL `https://10.60.0.12/alerts/add`.
   - Headers `Content-Type: application/json` and `Authorization: Bearer <shuffle-bot key>`.
   - Body `$build_iris_alert.message.payload`, `verify = false` (IRIS uses its self-signed certificate on the same VM).
   - It runs only if `$build_iris_alert.message.send` **equals** `yes`.

The payload uses the same 12 fields as Wazuh's published IRIS integration, plus the customer chosen from the tenant label.

**Severity mapping**, corrected for IRIS's real IDs. Wazuh's published example maps level 5–6 to ID 3, which IRIS displays as *Informational*.

| Wazuh level | IRIS severity (ID) |
|---|---|
| 5–6 | Low (4) |
| 7–9 | Medium (1) |
| 10–12 | High (5) |
| 13–15 | Critical (6) |

![Workflow canvas](images/fig16-workflow-canvas.png)
*Figure 16 – Webhook → build_iris_alert → create_iris_alert.*

![Condition](images/fig17-workflow-condition.png)
*Figure 17 – The condition on the second arrow.*

**Issues while building:**
- The default placeholder node "Change Me" was the start node. It was deleted, and Shuffle then made `build_iris_alert` the start node.
- The warning "`$build_iris_alert` is not accessible in this action" disappeared once the Http node was connected after the Python node: a node can only use results from nodes before it.
- The first severity fix did not apply, because the code editor was closed without **Submit** and the workflow was not saved.

---

## 6. Wazuh integration

Appended to `/var/ossec/etc/ossec.conf` on WAZUH, as a separate `<ossec_config>` block. A backup was saved first as `ossec.conf.bak-shuffle`.

```xml
<ossec_config>
  <integration>
    <name>shuffle</name>
    <hook_url>http://10.60.0.12:3001/api/v1/hooks/webhook_&lt;id&gt;</hook_url>
    <level>5</level>
    <alert_format>json</alert_format>
  </integration>
</ossec_config>
```

After a restart, the manager logged `wazuh-integratord: INFO: Enabling integration for: 'shuffle'`.

![Wazuh integration](images/fig18-wazuh-integration.png)
*Figure 18 – Integration enabled (webhook ID hidden).*

---

## 7. Tests

| # | Test | Expected | Result |
|---|---|---|---|
| 1 | Fake Tenant A alert sent with `curl` from WAZUH to the webhook | Shuffle accepts it; IRIS alert for Tenant A | ✅ `"success": true`; run 2/2; `[TENANT-A] LAB TEST ALERT` |
| 2 | TA-LNX01: three wrong sudo passwords | IRIS alerts for Tenant A | ✅ `THREE FAILED ATTEMPTS TO RUN SUDO` (5404, **High**) and `PAM: USER LOGIN FAILED` (5503) |
| 3 | TB-SRV01: `runas /user:fakeuser cmd` | IRIS alerts for Tenant B | ✅ `LOGON FAILURE` (60122) and `WINDOWS AUDIT FAILURE EVENT` (60104) |
| 4 | Level 5 alert after the severity fix | **Low** | ✅ alerts #8 and #9 Low (older #6 and #7 stay Informational) |
| 5 | `ta-analyst` → Alerts | Only Tenant A | ✅ |
| 6 | `tb-analyst` → Alerts | Only Tenant B | ✅ 2 alerts |
| 7 | `ta-analyst` opens demo case #1 (IrisInitialClient) | Refused | ✅ ACCESS DENIED |
| 8 | `ta-analyst` escalates alert #9 to a case | Case for Tenant A | ✅ case **#3 "TA-2026-001 Failed sudo test"**, customer Tenant A, severity Low, owner ta-analyst; alert marked *Escalated* |
| 9 | `ta-analyst` → Manage cases | Tenant A cases only | ✅ #2 (opened by administrator) and #3; no demo case |
| 10 | `tb-analyst` → Manage cases | No Tenant A cases | ✅ "No data available" |

![Pipeline test](images/fig19-pipeline-test.png)
*Figure 19 – Test 1 from the Wazuh server (webhook ID hidden).*

![Real alerts](images/fig20-real-alerts-both-tenants.png)
*Figure 20 – Tests 2 and 3: real alerts, each with the right customer.*

![Severity fixed](images/fig21-severity-fixed.png)
*Figure 21 – Test 4: new alerts Low, old ones Informational.*

![ta-analyst alerts](images/fig22-ta-analyst-alerts.png)
*Figure 22 – Test 5: Tenant A's analyst sees only Tenant A.*

![tb-analyst alerts](images/fig23-tb-analyst-alerts.png)
*Figure 23 – Test 6: Tenant B's analyst sees only Tenant B.*

![Demo case denied](images/fig24-demo-case-denied.png)
*Figure 24 – Test 7: another customer's case is refused.*

![Escalated case](images/fig25-escalated-case.png)
*Figure 25 – Test 8: alert escalated into a Tenant A case.*

![tb-analyst no cases](images/fig26-tb-analyst-no-cases.png)
*Figure 26 – Test 10: Tenant B sees none of Tenant A's cases.*

---

## 8. Issues and lessons learned

| # | Issue | Fix / lesson |
|---|---|---|
| 1 | A sysctl file lowered `vm.max_map_count` below Ubuntu's default | Check the current value before "raising" a limit |
| 2 | IRIS nginx could not read its new private key | Match the key's owner to the container user (uid 33) instead of opening the file to everyone |
| 3 | A `chown UID:GID` placeholder was typed literally | Instructions now give the real values |
| 4 | Administrator password and part of the bot API key visible in screenshots | Changed / renewed straight away; screenshots excluded. Read secrets with `read -s`, and blur them in screenshots |
| 5 | Shuffle's default `.env` contains a published database password and opens the database to the network | Change secrets and port bindings before the first start |
| 6 | Wazuh's Shuffle sender rejects self-signed HTTPS | Plain HTTP inside MSSP-CORE (documented limitation) |
| 7 | The bot could not log in to get its API key | Expected without `standard_user`; the administrator reads it on the user's Info tab |
| 8 | "Use as service account" exists only when creating a user | Not needed here; the bot already has no web access |
| 9 | Shuffle placeholder node was the start node | Delete it; Shuffle reassigns the start |
| 10 | Wazuh's published severity mapping is wrong for IRIS's IDs | Read the IDs from the API (`/manage/severities/list`) |
| 11 | A code change in Shuffle did not apply | **Submit** in the editor, then **Save** the workflow |

---

## 9. Known limitations and open items

- **The webhook URL works as a password.** Anyone who knows it and can reach port 3001 can inject alerts. Only MSSP-CORE can reach it (tenants are blocked by the firewall). The URL appeared in this chat's screenshots and should be replaced with a new webhook before any real use.
- **The bot's API key is stored in the workflow's HTTP headers**, visible to any Shuffle user who can open the workflow.
- **Self-signed certificates** everywhere; IRIS is called with `verify = false` (on the same VM).
- **Shuffle images are `latest`**, not pinned; a later `docker compose pull` may change versions.
- **Noise risk at level 5:** Linux configuration-check failures (level 7) and routine events may flood IRIS. Alert volume should be checked after a full day, before attack traffic starts. `MIN_LEVEL` can be raised in the workflow without touching Wazuh.
- **Duplicate alerts:** one Windows failed logon produced two IRIS alerts (rules 60122 and 60104). To be tuned in detection work.
- **IRIS shows alert times in UTC** (for example 3:51 AM, which is 8:51 Tashkent).
- **One unexplained "Permission denied" message** appeared for `ta-analyst` while opening a case. The case itself opened normally; it probably comes from the header trying to load demo case #1. To be checked.
- **Velociraptor deferred:** no live forensics, file collection or hunts until it is added.

---

## 10. Resources in use

| VM | vCPU | RAM |
|---|---|---|
| OPNsense | 2 | 2 GB |
| WAZUH | 6 | 8 GB |
| TA-LNX01 | 2 | 2 GB |
| TB-SRV01 | 2 | 4 GB |
| IRIS-SHUFFLE | 4 | 8 GB |
| **Total running** | **16** | **24 GB** |

Still to add: Kali (4 GB, on demand); Velociraptor (2 GB) if it is built later.

---

## 11. Next steps (Part 4: attack simulation)

1. **Alert volume check:** count IRIS alerts after a full day at `MIN_LEVEL = 5`, and raise it if needed.
2. **Kali VM** on ATTACK (10.99.0.10). The firewall already allows it to reach Tenant A only; test that it cannot reach Tenant B or MSSP-CORE.
3. **Atomic Red Team on TB-SRV01**: downloaded inside the VM over HTTPS, Defender on, `C:\AtomicRedTeam` excluded.
4. **Remaining firewall tests:** Tenant A ↔ Tenant B, and MSSP-CORE → tenants.
5. Map each attack to the chain: Wazuh alert? IRIS alert for the right customer? Case escalated? Record the gaps.
6. Replace the webhook (see section 9).

---

## Appendix A – `build_iris_alert` code (final)

```python
import json

MIN_LEVEL = 5                         # raise this to send fewer alerts to IRIS
CUSTOMERS = {"tenant-a": 2, "tenant-b": 3}

alert = json.loads(r'''$exec''')
a = alert.get("all_fields", alert)
rule = a.get("rule", {})
agent = a.get("agent", {})
level = int(rule.get("level", 0))
tenant = agent.get("labels", {}).get("tenant", "")
cust = CUSTOMERS.get(tenant)

if cust is None or level < MIN_LEVEL:
    print(json.dumps({"send": "no", "reason": f"tenant={tenant} level={level}"}))
else:
    sev = 6 if level >= 13 else 5 if level >= 10 else 1 if level >= 7 else 4
    payload = {
        "alert_title": f"[{tenant}] {rule.get('description', 'Wazuh alert')}",
        "alert_description": a.get("full_log", rule.get("description", "")),
        "alert_source": "Wazuh",
        "alert_source_ref": a.get("id", ""),
        "alert_source_link": "https://10.60.0.10",
        "alert_severity_id": sev,
        "alert_status_id": 2,
        "alert_source_event_time": a.get("timestamp", ""),
        "alert_note": f"Agent {agent.get('name')} ({agent.get('id')}, {agent.get('ip', '')}), rule {rule.get('id')}, level {level}",
        "alert_tags": f"wazuh,{tenant},rule-{rule.get('id')}",
        "alert_customer_id": cust,
        "alert_source_content": a,
    }
    print(json.dumps({"send": "yes", "payload": payload}))
```

**Adding a tenant:** add `"tenant-c": <IRIS customer ID>` to `CUSTOMERS`, assign the new customer to `shuffle-bot`, and create its analyst in `tenant-analysts` with that customer only.

## Appendix B – Changed files on IRIS-SHUFFLE

| File | Change |
|---|---|
| `/etc/docker/daemon.json` | `{"log-driver":"json-file","log-opts":{"max-size":"10m","max-file":"3"}}` |
| `/etc/fstab` | swap line commented out; `/swap.img` deleted |
| `/opt/iris-web/.env` | 4 secrets replaced, `SERVER_NAME`; mode 600 |
| `/opt/iris-web/certificates/web_certificates/` | new self-signed key/certificate; key owned by 33:33, mode 600 |
| `/opt/Shuffle/.env` | OpenSearch password (both variables), encryption modifier, `TZ=Etc/UTC`; mode 600 |
| `/opt/Shuffle/docker-compose.yml` | `127.0.0.1:9200:9200`, `127.0.0.1:${BACKEND_PORT}:5001`, heap 2048 MB |

Secret values are not recorded in this report.
