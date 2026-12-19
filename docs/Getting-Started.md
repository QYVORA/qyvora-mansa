# Getting Started with MANSA

Authorized wireless security assessment. MANSA is a **one-shot CLI** — run one command in your terminal and it prints results and exits.

## 5-Step Quick Start

1. **Install `mansa`** using the repository installer (`./install.sh` on Linux/macOS or `./install.ps1` on Windows), or build with Go (`go build ./cmd/mansa` / `go build .`).
2. **Verify the binary** by running `mansa version`.
3. **Check available commands** with `mansa --help`.
4. **Run your first command (safe example):**
   ```sh
   mansa recon assess --sim
   ```
5. **Save machine-readable output** for reports or QYVORA AI using `-o json` (or `--format json`) and `--events stderr`.

## Real `--help` Output (excerpt)

```text
____ ___  ____ _____  _________ _
  / __ `__ \/ __ `/ __ \/ ___/ __ `/
 / / / / / / /_/ / / / (__  ) /_/ /
/_/ /_/ /_/\__,_/_/ /_/____/\__,_/



  Authorized wireless security assessment framework — QYVORA OffSec
  https://qyvora.org
  Built in Tamale, Ghana

mansa is a terminal-first wireless security assessment framework.

Commands follow the shared tier grammar
<tool> <tier> <module> [<action>] [target] [flags], where the tier is one
of recon, exploit, or report. Run it with no arguments to print this
help; assessment is one-shot, e.g. mansa recon scan --sim,
mansa recon analyze --session ... .

It performs authorized wireless discovery, access-point enumeration,
client observation, WLAN security analysis, channel/RF analysis, and
produces evidence-backed findings with transparent risk scoring.

Authorized use only: assess wireless networks you own or are authorized
to evaluate.
```

## Example Output (excerpt)

```text
Session sess-67276fbf11535cf0 (interface:simulation)
  Access points: 23
  Stations:      7
  Findings:      57
  Risk:          31/100 (low)
```
