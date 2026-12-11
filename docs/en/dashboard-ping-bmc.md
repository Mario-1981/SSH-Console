---
title: Dashboard, Auto-Ping & BMC
lang: en
alt_url: /de/dashboard-ping-bmc.html
---

# Dashboard, Auto-Ping & BMC Monitoring

The **Dashboard** gives you real-time visibility into your entire server fleet, BMC interfaces, and batch SSH execution—engineered to scale cleanly from **10 servers to 1,000+ servers**.

---

## Scalable Auto-Ping Engine

### 1. Evenly Staggered Pacing (Zero Network Bursts)

Instead of firing pings to all servers simultaneously at the start of every cycle, SSH Console distributes probes **evenly across the configured interval `T`**:

```text
LaunchTime(i) = CycleStart + floor((i * T) / N)
```

- Servers are sorted deterministically by ID so **every individual IP is still checked at its exact configured interval `T`**, while network traffic stays smooth and constant:
  - **10 IPs @ 60 s interval**: ~1 ping every **6.0 s**
  - **1,000 IPs @ 60 s interval**: ~1 ping every **60 ms** (~16.7 pings/sec steady instead of a 1,000-ping spike)
- **Bounded Concurrency & Overlap Protection**:
  - Automatic pings run with at most **32 concurrent probes**, preventing socket/file-descriptor or process exhaustion even if many targets time out.
  - If a previous probe for a specific IP is still in flight, duplicate overlapping pings for that IP are skipped.
  - Manual **"Check All"** also uses bounded concurrency (**max 24 concurrent**, with a mild launch stagger when > 20 IPs).
  - Changing the interval or disabling global auto-ping immediately aborts any in-progress cycle.
- **Dashboard Indicator**: When more than one IP is scheduled, the **Auto-Ping KPI card** displays the live pacing rate (e.g. `Paced: ~1 IP every 6.0 s` or `~1 IP every 60 ms`).

### 2. Adaptive Offline Backoff

To avoid wasting bandwidth and timeout slots on hosts that are powered down or permanently offline, SSH Console tracks consecutive failed pings per IP:

- **Automatic Slowdown**: Once an IP fails `pingOfflineThreshold` times in a row (default: **`5`**), its check interval is automatically multiplied by `pingOfflineMultiplier` (default: **`× 5`**, e.g. `60 s → 5 min / 300 s`, capped at `24 h`).
- **Instant Recovery Reset**: The moment **any** automatic **or manual** ping succeeds (`Online`), the failure counter resets to `0` and the IP immediately returns to the standard interval.
- **Admin Controls**: In the Dashboard's **Auto-Ping Controls** bar, administrators can configure:
  - **Interval (sec)**: `10–3600` (default `60`)
  - **After `X` × offline**: `0–100` (default `5`; set to `0` to disable backoff)
  - **Multiplier (`→ × Y`)**: `2–60` (default `5`)
- **Visual Feedback**:
  - Offline rows show the consecutive failure count (`Offline (5×)`) and, when throttled, an amber badge (e.g. `every 5 min`).
  - The Auto-Ping KPI card summarizes how many offline IPs are currently in extended backoff (e.g. `12 offline IPs at 5 min backoff`).

### 3. Auto-Ping Switches vs. Manual Checks

Three independent switches control **periodic auto-ping only**:
1. **Global switch (Admin)**: `Disable / Enable auto-ping globally` in the Dashboard control bar.
2. **Account switch (User)**: `Enable periodic auto-ping for my account`.
3. **Per-IP switch (User)**: Toggle auto-ping individually per server in the server list or under **My Servers (IPs)**.

> **Manual checking always works:** Even when global, account, or per-IP auto-ping is disabled, clicking **Check** (single IP) or **Check All** always executes a live ping and updates the status.

### 4. Ping Method & Last-Online Timestamp

- **Method**: Uses native ICMP `/bin/ping -c 1 -W 2` (IPv4 and IPv6) with automatic fallback to a TCP connect check on the server's SSH port if `ping` is unavailable or lacks `CAP_NET_RAW`.
- **Last Online**: Every server persistently stores `lastOnlineAt` (the timestamp of the most recent successful ping), displayed directly under the ping status in each table row.

---

## Categories, Filtering & Pagination

- **Server Categories**: Create custom categories under **My Servers (IPs)** (or inline when adding/editing a server) and assign **one or multiple categories** to each server.
- **Dashboard Category Filter Bar**:
  - Click one or more category chips (or **Uncategorized**) to filter the fleet.
  - When two or more categories are selected, switch between **`ANY` (OR)** and **`ALL` (AND)** matching.
  - Click any category tag directly on a server row to toggle that filter.
- **Combined Search & Status Filter**: Combine category filters with **All / Online / Offline** filters and free-text search (label, IP, BMC IP, SSH user, notes, categories).
- **Pagination**: Choose **`10`**, **`20`**, **`50`**, or **`All`** servers per page (persisted in your browser). Selection checkboxes work cleanly per page or across filtered views.

---

## BMC Monitoring

- Each server supports an optional **out-of-band management IP** (IPMI, iDRAC, iLO, Redfish).
- Click the BMC IP link to open `https://<bmc-ip>` in a new tab.
- Click the shield/check button to run a server-side **HTTPS Port 443** reachability check (accepts self-signed BMC TLS certificates and reports HTTP status + latency).

---

## SSH Jump Hosts (Single & Multi-Hop Chains)

For servers located in isolated management or DMZ networks, you can configure one or **multiple chained jump hosts** (OpenSSH `ProxyJump`) under **My Servers (IPs)**:

- **Ordering & Selection**: Each hop can be picked from your saved servers or entered manually (`IP`, `Port`, `SSH User`) and reordered cleanly (`Hop 1 → Hop 2 → Target Server`).
- **Automatic Routing**: Single commands, command chains, JSON workflows, batch runs, background jobs, and the interactive multi-tab SSH Shell automatically connect through the configured jump host chain.
- **No Pinging for Jump Host Targets**: Because hosts behind jump hosts are typically not directly reachable via ICMP/TCP from SSH Console, they are **never pinged** (neither by auto-ping nor by manual ping). The auto-ping toggle is permanently disabled/locked on servers with a jump host, and the Dashboard displays **Via Jump Host**.

---

## CSV/TXT Bulk Server Import

Under **My Servers (IPs)**, click **Import IPs (.csv / .txt)** to upload a `.csv`/`.txt` file or paste rows directly — **each line represents one server entry**:

```csv
IP,BMC-IP,Bezeichnung,Port,User,Notiz(optional)
10.0.10.11,10.0.20.11,Web-Node-01,22,root,Rack A / U12
10.0.10.12,,App-Node-02,2222,admin,"Production, Cluster 2"
10.0.10.13,,,22,debian,
```

- **Optional Columns**: `BMC-IP` and `Notiz` can be left empty; omitted `Port` defaults to `22`, omitted `User` defaults to your account's default SSH user, and omitted `Bezeichnung` defaults to the IP address.
- **Built-In Helpers**: Automatic header-row detection, `#` comment support, RFC-4180 quoted fields, semicolon fallback for German Excel exports, live preview table with per-line error reporting, optional category/sharing assignment, duplicate skipping (`IP + Port`), and a downloadable sample `.csv`.

---

## Quick Select, Batch Execution & Background Jobs

1. In the **Quick Select & Batch Execution** bar at the top of the Dashboard:
   - Select the **SSH Command** (single command, simple command chain, or **complex JSON workflow**).
   - If the selected JSON workflow defines runtime `inputs` or overridable `vars`, the input fields appear automatically before launch.
   - Select the **SSH Certificate / Keypair**.
   - If the selected private key is passphrase-protected and has no stored passphrase, an unlock input appears automatically for entering the passphrase for this run.
2. Check the desired target servers in the table below (or use **Select All** on the current page).
3. Click **Dispatch Batch** (immediate parallel execution) or **Run as Background Job**:
   - **Background Jobs** continue running server-side even if you switch tabs or close the browser, report live per-host progress in the Dashboard, and can be inspected or cancelled at any time.
4. **Immediate Results View**: Execution results (`stdout`, `stderr`, exit code, duration, and collapsible SSH command details) appear **directly below the Quick Select bar and above the IP list**, so you never have to scroll past hundreds of servers to read command output.

---

Next: **[SSH Shell, Workflows & Host Keys](./ssh-shell-commands.html)**
