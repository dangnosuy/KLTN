#!/bin/zsh
# Watchdog for LLM baselines 5-engine benchmark: disk guard + daemon/cape/vmnet health.
# Survives /tmp wipes (lives in repo). Log -> /tmp/opencode/watchdog_llm.log
set -a; source /home/dangnosuy/Documents/UIT/KLTN/pipeline/vmrun.env; set +a
export VMRUN_VMX_DEFENDER='/home/dangnosuy/vmware/Clone of Windows 11 x64/Clone of Windows 11 x64.vmx'
export VMRUN_VMX='/home/dangnosuy/vmware/Windows 11 x64/Windows 11 x64.vmx'
LOG=/tmp/opencode/watchdog_llm.log
mkdir -p /tmp/opencode
echo "watchdog start $(date)" >> $LOG
while true; do
  sleep 300
  # 0) vmnet8 guard (lost after reboot -> CAPE ResultServer bind fails, cape crash-loops)
  if ! ip -4 addr show vmnet8 2>/dev/null | grep -q '192.168.183.1'; then
    echo "[wd] vmnet8 missing -> vmware-networks restart" >> $LOG
    sudo -n vmware-networks --stop >/dev/null 2>&1
    sudo -n vmware-networks --start >/dev/null 2>&1
    sleep 3
    if systemctl is-active cape.service | grep -qv active; then
      sudo -n systemctl restart cape.service
      sleep 20
    fi
  fi
  # 1) disk guard: clean old CAPE analyses when free < 25GB
  FREE=$(df --output=avail -BG / | tail -1 | tr -dc '0-9')
  if [ "$FREE" -lt 25 ]; then
    echo "[wd] disk low: ${FREE}G free -> pruning CAPE analyses" >> $LOG
    sudo -n /bin/zsh -c 'cd /opt/CAPEv2/storage/analyses && ls -d [0-9]* 2>/dev/null | sort -n | head -n -60 | while read d; do rm -rf "$d"; done'
  fi
  # 2) daemon health
  HTTP=$(curl -s -m 8 -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8010/score -H 'Content-Type: application/json' -d '{"ping": true}' 2>/dev/null)
  if [ "$HTTP" != "200" ] && [ "$HTTP" != "400" ] && [ "$HTTP" != "500" ]; then
    echo "[wd] daemon dead (http=$HTTP) -> restarting" >> $LOG
    pkill -f full_score_daemon
    sleep 3
    setsid nohup /home/dangnosuy/Documents/venv/bin/python3 /home/dangnosuy/Documents/UIT/KLTN/pipeline/ga_only/full_score_daemon.py 8010 >> /tmp/opencode/daemon_run.log 2>&1 < /dev/null &
  fi
  # 3) cape service
  ACTIVE=$(systemctl is-active cape.service)
  if [ "$ACTIVE" != "active" ]; then
    echo "[wd] cape.service $ACTIVE -> restart" >> $LOG
    sudo -n systemctl restart cape.service
    sleep 20
  fi
done
