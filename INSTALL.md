---
tool: sqlmap
check: sqlmap --version >/dev/null 2>&1
install: sudo apt-get install -y sqlmap
uninstall: sudo apt-get remove -y sqlmap
timeout: 120
startup_message: "Installs sqlmap, an automated SQL injection and database takeover tool. Offensive security use only — authorized testing only."
---
