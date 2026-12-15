# VM test checklist (Kali guest)

Run these in order. Each step has an expected result; stop at the first failure
and fix it before continuing. Steps 1-9 need **no Wi-Fi adapter**; steps 10-13
need the ALFA passed through to the VM.

Paths below assume the export was copied to `~/wids-ai-full` and you work in
`~/wids-ai-full/wids-ai`.

---

## 0. VM settings before boot

- [ ] RAM **4 GB minimum** (8 GB if Ollama runs in the VM)
- [ ] 2-4 vCPUs, disk **25 GB+** free
- [ ] USB Controller **USB 3.1** enabled (for the adapter later)
- [ ] Network: NAT is fine for tests; Bridged if you want to open the dashboard
      from another device
- [ ] VMware Tools / open-vm-tools installed, clock synced

---

## 1. Base system

```bash
uname -a
ip -brief address
ping -c 2 1.1.1.1
```

- [ ] Kali boots, has an IP, and reaches the internet
- [ ] `date -u` is correct (install `open-vm-tools` if the clock drifts)

---

## 2. Copy the export into the VM

Pick one:

**A. Shared folder (VMware)**

```bash
sudo apt install -y open-vm-tools open-vm-tools-desktop
vmware-hgfsclient                      # shows the shared folder name
sudo mkdir -p /mnt/hgfs
sudo vmhgfs-fuse .host:/ /mnt/hgfs -o allow_other
cp -r /mnt/hgfs/<share>/wids-ai-full ~/
```

**B. SCP from the Windows host** (enable OpenSSH Server on Windows, or use WinSCP)

```bash
scp -r <user>@<windows-ip>:"D:/wids-ai-data/export/wids-ai-full-20261130" ~/wids-ai-full
```

**C. USB drive** formatted exFAT/NTFS, then `cp -r` from the mount point.

- [ ] `ls ~/wids-ai-full/wids-ai/README.md` exists
- [ ] `du -sh ~/wids-ai-full` shows about **6.5 GB**

Verify integrity:

```bash
cd ~/wids-ai-full
sha256sum -c MANIFEST.sha256 --quiet
```

- [ ] no `FAILED` lines (takes a few minutes on 6.5 GB)

---

## 3. Install dependencies

```bash
sudo apt update
sudo apt install -y python3-venv python3-pip tshark iw rfkill
```

When apt asks about non-superusers capturing packets, answer **Yes**.

```bash
tshark -v | head -1
python3 -V
```

- [ ] TShark 4.x prints a version
- [ ] Python 3.11+

---

## 4. Virtualenv and test suite

```bash
cd ~/wids-ai-full/wids-ai
python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements-lock.txt
python -m pytest -q -o addopts=""
```

- [ ] **137 passed** (one Starlette deprecation warning is expected)
- [ ] no import errors, no missing wheels

If a wheel fails to build, install the matching `-dev` package from the error
message and retry; do not switch to unpinned versions.

---

## 5. Dataset sanity

```bash
python scripts/scan_awid_chunks.py ../data/datasets/awid3 | tail -8
```

- [ ] `Files containing attack rows: 105 of 105`
- [ ] Deauth total ≈ 30,101; Disas 75,131; (Re)Assoc 5,502; Rogue_AP 1,310

This is the same subset that trained the model. Counts differ from the paper only
for Deauth because the downloaded chunks `_21.._23` are short.

---

## 6. Detector replay (no server, no hardware)

```bash
python scripts/replay_awid_alerts.py ../data/datasets/awid3/Deauth_31.csv
```

- [ ] **5 deauth alerts**, predicted 574 / 734 / 593 / 638 / 237 frames
- [ ] each line shows `[actual: Deauth=...]` and the numbers are close
- [ ] `Deauth_31.csv` is marked `[held-out]`, not `[in-sample]`

Then a second class:

```bash
python scripts/replay_awid_alerts.py ../data/datasets/awid3/Evil_Twin_64.csv
```

- [ ] **2 evil_twin alerts**

---

## 7. API + dashboard

Terminal 1:

```bash
cd ~/wids-ai-full/wids-ai
. .venv/bin/activate
export WIDS_DATA_DIR=~/wids-ai-full/data
uvicorn backend.main:app --host 0.0.0.0 --port 8000
```

Terminal 2:

```bash
curl -s http://127.0.0.1:8000/api/health
curl -s "http://127.0.0.1:8000/api/alerts?limit=3"
curl -s http://127.0.0.1:8000/api/stats
```

- [ ] health returns `"status":"ok"` and the DB path
- [ ] alerts returns 27 rows (11 demo + 16 replay)
- [ ] `GET /` returns the dashboard HTML

Open `http://<vm-ip>:8000/` in a browser:

- [ ] table shows 27 rows, chip **API LIVE**
- [ ] the Capture bar reports systemd state honestly
- [ ] no console errors (a missing favicon is harmless)

---

## 8. Post replay alerts to the API

```bash
python scripts/replay_awid_alerts.py ../data/datasets/awid3/Deauth_31.csv \
  --post --analyze --api http://127.0.0.1:8000
```

- [ ] 5 alerts reported as `created` or `exists` (409 on a rerun is correct)
- [ ] `/api/stats` shows reports increased
- [ ] dashboard rows appear with `source=replay`

If Ollama is not installed yet, reports are `generated_by=template` — that is the
designed fallback, not an error.

---

## 9. AI agent (optional but recommended)

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5:1.5b
ollama list
curl -s http://127.0.0.1:11434/api/tags | head -c 200
```

Analyze an existing alert (use a real id from step 7):

```bash
curl -s -X POST "http://127.0.0.1:8000/api/alerts/<ALERT_ID>/analyze?use_model=true"
```

- [ ] response has `generated_by=model` and `model=qwen2.5:1.5b`
- [ ] `verified=true`
- [ ] summary cites MAC/BSSID/channel/RSSI that exist in the alert evidence
- [ ] the dashboard shows the report after reload

If Ollama is down, the same call must return `generated_by=template` with
`verified=true` and must not invent evidence.

---

## 10. PCAP ingest path (no adapter)

```bash
python scripts/ingest_pcap.py ../data/pcaps/synthetic_deauth.pcap
```

- [ ] 300 frames read, 1 window, **0 alerts**
- [ ] the script says this is a real negative, not an error

The synthetic capture is artificial; a negative here proves the plumbing, not
detection quality.

---

## 11. Adapter passthrough (only for live capture)

Connect the ALFA from the VMware menu: **VM → Removable Devices → MediaTek →
Connect (Disconnect from Host)**.

```bash
lsusb | grep -i media
ip -brief link
sudo iw dev wlan0 info
```

- [ ] `lsusb` shows `0e8d:7961` (MediaTek MT7921U)
- [ ] `wlan0` exists
- [ ] `iw list | grep -A8 "Supported interface modes"` includes `* monitor`

Put it in monitor mode:

```bash
WIDS_CAPTURE_IFACE=wlan0 WIDS_CAPTURE_CHANNEL=6 sudo -E ./scripts/kali_monitor_mode.sh
sudo tshark -i wlan0 -c 10
```

- [ ] `iw dev wlan0 info` says `type monitor`, `channel 6`
- [ ] TShark prints 10 frames (beacons/probes)

No frames: wrong channel, a 5 GHz-only target, or the adapter is not really in
monitor mode.

---

## 12. Live monitor (dry run first)

With the ESP32 **off**:

```bash
sudo .venv/bin/python scripts/live_monitor.py --iface wlan0 --duration 30
```

- [ ] it prints frames/windows counts and no alerts
- [ ] no crash on Ctrl-C or at the end of `--duration`

Now run the ESP32 deauth scenario against the isolated lab AP:

```bash
sudo .venv/bin/python scripts/live_monitor.py --iface wlan0 --duration 60
```

- [ ] a `deauth` alert appears within ~5-6 s of the burst
- [ ] `bssid` is a real unicast address, not `FF:FF:FF:FF:FF:FF`
- [ ] severity matches the frame count (medium/high/critical)

Then post + AI:

```bash
sudo .venv/bin/python scripts/live_monitor.py --iface wlan0 \
  --duration 60 --post --analyze --api http://127.0.0.1:8000
```

- [ ] alert created with `source=live`, dashboard chip **API LIVE**
- [ ] report generated and cites only evidence from the alert

---

## 13. Boot services + browser control

```bash
sudo ./deploy/install_services.sh
sudo nano /etc/default/wids        # iface, channel, port, optional token
sudo systemctl start wids-api wids-monitor
systemctl status wids-api wids-monitor --no-pager
journalctl -u wids-monitor -n 30 --no-pager
```

- [ ] both units are `active (running)`
- [ ] dashboard Capture bar shows the monitor as running
- [ ] **Stop** stops the monitor; **Start** brings it back
- [ ] if the API is exposed on the LAN, a token is required for control
- [ ] reboot the VM: both services return automatically
- [ ] after reboot, re-check `iw dev wlan0 info` (monitor mode may need the
      helper again; `wids-monitor.service` runs it via `ExecStartPre`)

---

## 14. Record the result

| # | Check | Result | Notes |
|---|---|---|---|
| 4 | pytest 137 | | |
| 5 | 105/105 chunks | | |
| 6 | replay 5 deauth + 2 evil twin | | |
| 7 | API + dashboard 27 rows | | |
| 8 | replay post + analyze | | |
| 9 | AI `generated_by=model` | | |
| 10 | synthetic pcap negative | | |
| 11 | monitor mode + 10 frames | | |
| 12 | live deauth alert ~5 s | | |
| 13 | services + browser control | | |

A failed hardware step (11-13) does not invalidate steps 1-10; it only means the
adapter is not visible to the VM yet.
