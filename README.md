<div align="center">

# `sqlmap`

### sqlmap

_Automated SQL injection detection, DB enumeration, dump, file I/O, and OS command execution_

[![MITRE ATT&CK](https://img.shields.io/static/v1?label=MITRE+ATT%26CK&message=Initial+Access&color=d62828&style=for-the-badge)](https://attack.mitre.org/tactics/TA0001/) ![approval](https://img.shields.io/static/v1?label=approval&message=required&color=critical&style=for-the-badge) ![root](https://img.shields.io/static/v1?label=root&message=never&color=success&style=for-the-badge)

</div>

---

## Overview

Automate SQL injection discovery and database takeover with sqlmap. Supports
URL/POST/request-file/dork/multi-target inputs, full enumeration, table/column
dumps, file read/write, non-interactive OS command execution, WAF tamper, crawl,
forms, and proxy/Tor routing.

## At a Glance

| Property | Value |
| :--- | :--- |
| **MITRE ATT&CK Tactic** | [Initial Access](https://attack.mitre.org/tactics/TA0001/) (`TA0001`) |
| **Requires Approval** | Yes |
| **Requires Root** | Never |
| **Install Timeout** | `120s` |

## Installation

<details open>
<summary><b>&nbsp;Install</b></summary>

```bash
sudo apt-get install -y sqlmap
```

</details>

<details>
<summary><b>&nbsp;Verify installation</b></summary>

```bash
sqlmap --version >/dev/null 2>&1
```

</details>

<details>
<summary><b>&nbsp;Uninstall</b></summary>

```bash
sudo apt-get remove -y sqlmap
```

</details>

> [!NOTE]
> Installs sqlmap, an automated SQL injection and database takeover tool. Offensive security use only — authorized testing only.

## Documentation

| File | Contents |
| :--- | :--- |
| [`SKILL.md`](SKILL.md) | Parameter reference, returns, examples, edge cases |
| [`INSTALL.md`](INSTALL.md) | Install / uninstall pipeline |
| [`handler.py`](handler.py) | Python implementation |

---

<div align="center">

<sub>Part of the <b>OpenWar</b> <code>skills/tools</code> collection</sub>

</div>
