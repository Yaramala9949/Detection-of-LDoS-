# Detection-of-LDoS-
LDos Detection in Software Defined Network Using LNN Network
# LDoS Attack Detection and Mitigation in Software-Defined Networks

A Mininet and Ryu-based SDN experiment that uses a sequence-based deep-learning classifier to identify **Low-Rate Denial-of-Service (LDoS)** traffic and install temporary OpenFlow drop rules for flows confirmed as suspicious.

> **Repository note:** The supplied ZIP contains the controller, predictor, topology, traffic generators, and CSV logs. It does **not** contain the `resource/` directory required by `predictor.py` (`model.pth`, `scaler.joblib`, `feature_names.json`, and `label_map.json`). The project will not start successfully until these matching model assets are added.

## Overview

The experiment combines:

- **Mininet** to emulate a multi-switch network.
- **Open vSwitch** switches using **OpenFlow 1.3**.
- **Ryu** as the SDN controller.
- A PyTorch sequence classifier (implemented with stacked LSTM layers in the supplied `predictor.py`) to classify traffic as normal or LDoS.
- Per-flow traffic statistics and temporal feature windows.
- Confirmation logic before mitigation, followed by temporary OpenFlow flow rules.
- CSV logging and a post-run re-evaluation routine.

The topology is based on an Abilene-style network with 11 switches and 11 attached hosts. The controller is configured at `127.0.0.1:6633`.

## Architecture

```text
                  Mininet / Open vSwitch network
     Attacker host ------------------------------> Victim host
          |                                             |
          +---------- Normal and LDoS UDP traffic ------+
                              |
                              v
                     OpenFlow 1.3 switches
                              |
                       Ryu SDN controller
                              |
                 Packet parsing and flow windows
                              |
                 Temporal feature construction
                              |
                  PyTorch sequence classifier
                              |
                 Normal / LDoS prediction
                              |
                 Confirmation and thresholds
                              |
              Temporary OpenFlow drop-flow rule
                              |
                  CSV prediction/event logs
```

## Repository contents

| File | Purpose |
|---|---|
| `Abilene.py` | Mininet topology with 11 switches, 11 hosts, and inter-switch links. |
| `ryu_ldos_controller.py` | Ryu application: packet processing, feature extraction, inference, logging, and mitigation. |
| `predictor.py` | Loads the trained model and scaler, performs inference, and runs post-run evaluation. |
| `normal.py` | Generates benign UDP traffic with an embedded normal label marker. |
| `attac1.py` | Generates periodic UDP bursts intended to represent LDoS traffic, with an attack label marker. |
| `udp_server.py` | Minimal UDP listener, default port `80`. |
| `attack_times1.csv` | Included attack-generator timing log. |
| `predictions_log.csv` | Included controller prediction/event log. |
| `final_metrics.csv` | Included post-run metrics output. |

The ZIP also contains a `ryu_venv/` directory and a partial `ryu/` Git metadata directory. These are environment/repository artifacts rather than application source and generally should not be committed to a clean GitHub repository.

## Topology and addressing

The topology defines these hosts:

| Host | IP address | Role in supplied scripts |
|---|---:|---|
| `Attacker` | `10.0.0.1` | LDoS traffic source |
| `h2`–`h10` | `10.0.0.2`–`10.0.0.10` | Additional network hosts |
| `VictimHost` | `10.0.0.11` | Traffic destination |

The traffic-generator scripts use `10.0.0.11` as the destination and UDP destination port `80`.

## Detection and mitigation workflow

1. The Ryu controller receives packets from OpenFlow switches and performs basic Ethernet/IP parsing and MAC learning.
2. ICMP echo packets are ignored for classification. Frames smaller than the configured minimum size are also skipped.
3. Packets are grouped into flows using source/destination IP, source/destination port, and IP protocol.
4. The controller maintains rolling packet/flow statistics, including packet interval, flow duration, average and variance of packet size, TCP retransmission estimate, SYN/FIN ratio, packet count, and bytes per second.
5. It arranges the temporal values in the exact feature order supplied by `resource/feature_names.json`, then calls `predictor.predict_with_metrics()`.
6. The predictor scales the feature vector and runs the PyTorch model. Its decision threshold is adjusted according to the calculated prediction entropy.
7. The controller applies additional confirmation checks before mitigation: at least 6 packets, at least 500 bytes/second, and either 3 consecutive LDoS predictions or an average LDoS probability of at least 0.75 with at least 2 recent LDoS predictions.
8. When a flow is confirmed, the controller installs a high-priority OpenFlow drop rule. The rule uses an idle timeout of 5 seconds.
9. Predictions and mitigation events are appended to `predictions_log.csv`. The predictor can re-run inference over saved feature vectors when the controller is stopped with Ctrl+C.

### Embedded traffic labels

The normal and attack generators include a marker in their UDP payload:

- Synchronization bytes: `99 66`
- Following label byte: `00` for normal traffic and `01` for attack traffic.

The controller reads this marker for labelled-packet logging/evaluation. In the supplied controller, a packet carrying the normal label is explicitly excluded from mitigation. This marker is part of the experiment's traffic-generation/evaluation setup; it is not a general-purpose label available in arbitrary production traffic.

## Requirements

The supplied files indicate the following software dependencies:

- Linux environment with root/sudo access
- Python 3
- Mininet
- Open vSwitch
- Ryu SDN framework
- PyTorch
- NumPy
- pandas
- scikit-learn
- joblib
- Scapy (for `attac1.py`)

Install the system-level Mininet/Open vSwitch/Ryu dependencies using instructions appropriate for your Linux distribution. Then install the Python packages in the Python environment used by Ryu.

Example Python package installation:

```bash
python3 -m pip install torch numpy pandas scikit-learn joblib scapy
```

Ryu has compatibility constraints with Python and its dependencies. Use a Python environment in which your installed Ryu version runs correctly; do not assume that the included `ryu_venv/` is portable to another machine.

## Model files required

Create the following directory beside `predictor.py`:

```text
resource/
├── model.pth
├── scaler.joblib
├── feature_names.json
├── label_map.json
└── model_meta.json        # referenced by the code; inspect your training pipeline for its expected contents
```

The first four files are directly loaded by `predictor.py`. The model checkpoint, scaler, feature-name list, and label map must come from the **same training run/version**. The controller builds its input features from `feature_names.json`; changing the feature order or model without updating the other assets can cause incorrect inference or runtime errors.

The supplied ZIP does not include these files, so obtain them from the training pipeline before running the detector. `model_meta.json` is assigned a path in the predictor but is not read in the shown inference code.

## Running the experiment

Run the following components in separate terminals on a Linux machine where Mininet, Open vSwitch, and Ryu are installed. Commands assume the repository files are in the current directory.

### 1. Start the Ryu controller

```bash
sudo ryu-manager --ofp-tcp-listen-port 6633 ryu_ldos_controller.py
```

Wait for the controller to start.

### 2. Start the Mininet topology

In a second terminal:

```bash
sudo python3 Abilene.py
```

The topology connects its remote controller to `127.0.0.1:6633`. Keep the Mininet CLI open.

### 3. Generate benign traffic

From the Mininet CLI, run the normal generator on a host that can reach the victim. For example, if the project files are accessible from the Mininet host process:

```text
h2 python3 normal.py
```

The script sends UDP packets to `10.0.0.11:80` for 60 seconds by default. Its target and timing are configured near the top of `normal.py`.

### 4. Generate LDoS traffic

In another Mininet CLI session/host terminal, run the attack generator from the configured attacker host:

```text
Attacker python3 attac1.py
```

The supplied attack script uses `Attacker-eth0`, targets `10.0.0.11`, and runs for 60 seconds by default. It creates periodic UDP bursts. Run this only in an isolated, authorized lab network that you own or are permitted to test.

If Mininet cannot locate the scripts from a host command, launch a host terminal with `xterm Attacker h2` (if X11/xterm is available) and run the Python script using its full repository path. Ensure Scapy is installed in the Python environment used by the attacker host.

### 5. Stop and review results

Stop the traffic generators, then stop the Ryu controller with Ctrl+C. The controller's shutdown handler calls `refeed_and_evaluate()`.

Review:

- `predictions_log.csv` — packet/flow predictions and `drop_installed` events.
- `attack_times1.csv` — attack start/end timestamps and packet count.
- `final_metrics.csv` — the metrics written by the post-run evaluation routine.
- `features/` — saved NumPy feature vectors used by offline re-evaluation.

Run the UDP listener only if it is useful for your chosen test arrangement:

```bash
python3 udp_server.py --port 80
```

## Configuration

Useful parameters are defined near the top of the scripts.

| Setting | File | Current value / behavior |
|---|---|---|
| Controller address | `Abilene.py` | `127.0.0.1` |
| OpenFlow version | `ryu_ldos_controller.py` | OpenFlow 1.3 |
| Controller listen port | Ryu command | `6633` |
| Packet sampling | `ryu_ldos_controller.py` | Every packet (`SAMPLE_RATE = 1`) |
| Minimum frame size | `ryu_ldos_controller.py` | `80` bytes |
| Mitigation minimum packets | `ryu_ldos_controller.py` | `6` |
| Mitigation minimum throughput | `ryu_ldos_controller.py` | `500` bytes/second |
| Consecutive prediction confirmation | `ryu_ldos_controller.py` | `3` |
| Average probability threshold | `ryu_ldos_controller.py` | `0.75` |
| Drop-rule idle timeout | `ryu_ldos_controller.py` | `5` seconds |
| Normal traffic duration | `normal.py` | `60` seconds |
| Attack duration | `attac1.py` | `60` seconds |

## Included result snapshot

The supplied `final_metrics.csv` contains this recorded result:

| Metric | Value |
|---|---:|
| Precision | 0.9967 |
| Recall | 1.0000 |
| F1-score | 0.9984 |
| Accuracy | 0.9969 |
| Consistency | 0.9969 |
| Samples | 9,476 |

These values are reproduced from the CSV included in the ZIP; they are **not an independently verified benchmark**. In particular, the supplied `refeed_and_evaluate()` routine compares offline model predictions with labels recorded in the live prediction log (`final_label`, falling back to `model_label`). Those logged labels are not necessarily independent ground-truth labels. Treat the reported values as a run-specific consistency/evaluation snapshot, not as proof of general detection accuracy. For a rigorous evaluation, compare predictions against a separately maintained ground-truth dataset and report the test split, class balance, confusion matrix, and per-class metrics.

## Important implementation notes

- `predictor.py` expects `resource/` files at a fixed relative location. They are absent from the supplied ZIP.
- The model class in the supplied inference code is named `LiquidNetwork`, but its recurrent layers are implemented with `torch.nn.LSTM`. Describe it as the LSTM-based sequence model shown in this repository unless the training code/model architecture confirms a different liquid neural network implementation.
- The normal-label marker is used as a mitigation whitelist. Do not expose or rely on this mechanism as a security control in a real network: an attacker who can forge packet payloads may be able to forge labels.
- The controller forwards packets using PacketOut before classification/mitigation logic. Test behavior carefully in the intended topology.
- The CSV logs contain run-specific timestamps, IP addresses, and local feature-file paths. Consider removing or anonymizing these before publishing the repository.
- The controller uses a SIGINT handler that calls `os._exit(0)` after evaluation. This is an abrupt shutdown path; verify that all desired log output has been flushed before relying on it.

## Suggested `.gitignore`

```gitignore
__pycache__/
*.py[cod]
.venv/
venv/
ryu_venv/
features/
*.npy
*.log
.DS_Store
```

Do not ignore the required `resource/` model assets if you intend to distribute them and have permission to do so. If they are too large or cannot be published, document how to obtain them securely.

## Scope and disclaimer

This repository describes a research/academic lab experiment for detecting and mitigating LDoS-like traffic in a controlled SDN/Mininet environment. Do not run traffic-generation or attack scripts against networks, hosts, or services without explicit authorization.

## Author

Add your name, institution, project supervisor, and publication/reference details here if you want them displayed on the GitHub repository.
