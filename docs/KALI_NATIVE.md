# Moving the project to a native Kali install

Checklist for installing Kali as the primary operating system on the laptop that
already runs this project on Windows. The code is cross-platform; the only
Windows-specific values are harmless fallbacks (a `D:\` data path and a
`C:\Program Files\Wireshark` lookup) that are never used on Linux.

## 1. Before touching the disks

| Item | Why |
|---|---|
| Back up `D:\wids-ai-data\datasets\awid3` (6.36 GB, 105 files) | a full-disk install destroys it; a dual boot keeps it but NTFS is not ideal for daily use |
| Back up `models\*.joblib` (156 MB total, 59 MB needed) | retraining takes ~2 minutes but the exact artifact is the verified one |
| Back up `D:\wids-ai-data\wids.db` (optional) | contains 27 demo/replay alerts and 2 reports; not required |
| Copy `.env` if you created one | not in Git, contains local settings only |
| BitLocker recovery key | changing the boot order/partition table can trigger recovery |
| Kali ISO + 8 GB USB (Rufus or balenaEtcher) | installation media |
| 30 GB+ free for Kali (40 GB+ comfortable) | OS + venv + model + dataset |

Decide first:

- **Dual boot** — Windows stays; Kali gets its own partition. The AWID3 data can
  be copied from the NTFS partition after install. Secure Boot works with Kali's
  signed shim; BitLocker must be suspended during install.
- **Full disk** — Windows and `D:` are erased. The dataset and model must be on
  an external drive before you start.

Do not store the only copy of the dataset on the machine you are about to wipe.

## 2. Prepare the bundle on Windows (already done)

The code bundle is written to:

```
D:\wids-ai-data\export\wids-ai-code-kali-20261130.zip
```

It contains the source, tests, docs, dashboard and the trained models, but **not**
`.venv`, logs, audit captures, firmware backups, datasets or the database. Its
SHA-256 is printed next to the file so the copy can be verified on Kali:

```bash
sha256sum wids-ai-code-kali-20261130.zip
```

Copy it plus the dataset to the external drive (full-disk case):

```powershell
robocopy "D:\wids-ai-data\datasets\awid3" "E:\backup\awid3" /MIR /R:2 /W:2
```

## 3. After Kali is installed

```bash
sudo apt update && sudo apt full-upgrade -y
sudo apt install -y python3-venv python3-pip tshark iw wireless-tools
```

TShark asks whether non-root users may capture; answering **No** is fine because
the monitor runs as root (or with capabilities).

Unpack the bundle:

```bash
mkdir -p ~/wids-ai
unzip ~/wids-ai-code-kali-20261130.zip -d ~/wids-ai
cd ~/wids-ai
python3 -m venv .venv
. .venv/bin/activate
pip install --upgrade pip
pip install -r requirements-lock.txt     # exact versions verified on Windows
```

If a wheel is missing for your Kali Python version, `pip install -r requirements.txt`
uses compatible ranges instead. Python 3.11–3.13 are all supported by the pinned
set; do not use a pre-release Python.

Create `.env`:

```dotenv
WIDS_DATA_DIR=/home/kali/wids-data
WIDS_API_HOST=0.0.0.0
WIDS_API_PORT=8000
```

Create the data tree and copy the dataset if you have it:

```bash
mkdir -p /home/kali/wids-data/{datasets,pcaps,reports,tmp}
cp -r /media/kali/<USB>/awid3 /home/kali/wids-data/datasets/
```

Verify the corpus before training or replaying:

```bash
.venv/bin/python scripts/scan_awid_chunks.py /home/kali/wids-data/datasets/awid3
```

Expected: 105 files, all with attack rows, Deauth 30,101 (the known shortfall),
Disas 75,131, (Re)Assoc 5,502, Rogue_AP 1,310, Evil_Twin 104,827.

## 4. Verify the install before touching the radio

```bash
.venv/bin/python -m pytest -q -o addopts=""
```

Expected: **131 passed**. This runs without hardware, TShark captures or the API.
If the suite fails, fix the environment before debugging the adapter.

Start the API and open the dashboard:

```bash
.venv/bin/uvicorn backend.main:app --host 0.0.0.0 --port 8000
# browser: http://127.0.0.1:8000/
```

A fresh database is empty. Optional demo data:

```bash
.venv/bin/python scripts/seed_demo.py
```

## 5. Ollama (AI reports)

```bash
curl -fsSL https://ollama.com/install.sh | sh
ollama pull qwen2.5:1.5b
ollama cp qwen2.5:1.5b wids-agent    # optional alias used in earlier notes
```

`WIDS_OLLAMA_MODEL` defaults to `qwen2.5:1.5b`. If Ollama stays on another
machine, set `WIDS_OLLAMA_BASE_URL=http://<host>:11434` and expose it only on the
lab network. Without Ollama the API falls back to the template report and says so.

## 6. Radio and live monitoring

```bash
ip link                                  # find the ALFA interface (often wlan0)
sudo ip link set wlan0 down
sudo iw dev wlan0 set type monitor
sudo ip link set wlan0 up
sudo iw dev wlan0 set channel 6          # match the lab AP (ESP32 is 2.4 GHz)
iw dev wlan0 info

sudo tshark -i wlan0 -c 10               # must show frames before going further
```

Then, in two terminals:

```bash
# 1
.venv/bin/uvicorn backend.main:app --host 0.0.0.0 --port 8000

# 2
sudo .venv/bin/python scripts/live_monitor.py \
  --iface wlan0 --api http://127.0.0.1:8000 --post --analyze
```

Full deployment details, systemd units and troubleshooting:
[`KALI_DEPLOY.md`](KALI_DEPLOY.md).

To make it start at boot and control capture from the dashboard:

```bash
sudo ./deploy/install_services.sh
sudo systemctl start wids-api wids-monitor
```

Then open `http://<kali-ip>:8000/` and use the **Capture** bar (Start / Stop /
Restart). If you open it from another machine, set `WIDS_CONTROL_TOKEN` in
`/etc/default/wids` first; otherwise control is loopback-only.

## 7. Native-install specifics

- **Do not use the ALFA for internet access.** Updates need the internal Wi-Fi or
  Ethernet; the ALFA stays in monitor mode.
- **rfkill**: `rfkill list` must not show the ALFA blocked. Some laptops soft-block
  radios after resume.
- **USB autosuspend** can drop the adapter mid-capture. If it disconnects, add
  `usbcore.autosuspend=-1` to the kernel command line or a udev rule.
- **Clock**: alerts use UTC from frame timestamps. Enable NTP (`timedatectl`) so
  dashboard times and window ids make sense.
- **Dual boot**: mount the Windows partition read-only for copying
  (`sudo mount -o ro /dev/nvme0n1p3 /mnt/windows`); never write the SQLite DB to
  NTFS.
- **Full disk**: the old Windows paths in docs (`D:\wids-ai-data`) become
  `/home/kali/wids-data`; only `.env` and CLI arguments matter to the code.
- **ESP32 Marauder** is independent of the OS; flashing it from Kali needs
  `esptool` (`pip install esptool`) and the USB serial device
  (`/dev/ttyUSB0`, user in the `dialout` group).

## 8. Post-install checklist

- [ ] `pytest` → 131 passed
- [ ] `curl -s http://127.0.0.1:8000/api/health` → `status: ok`
- [ ] dashboard opens, chip shows **API LIVE** after the first non-demo alert
- [ ] `iw dev wlan0 info` → `type: monitor`, correct channel
- [ ] `tshark -i wlan0 -c 10` sees frames
- [ ] one ESP32 deauth burst produces an alert within ~5 s
- [ ] alert detail cites only MACs/BSSIDs present in the evidence
- [ ] `--analyze` returns `generated_by=model` when Ollama is running
