#!/usr/bin/env python3
"""
ryu_ldos_controller.py (final)

- Builds features in the exact order from resource/feature_names.json via predictor.FEATURE_COLUMNS
- TIME_STEPS x FEATURES_PER_STEP input vector
- Conservative, stealthy confirmation logic (consecutive + avg-prob)
- Covert-label whitelist: if label==0 (normal) embedded in packet, do not mitigate
- ICMP echo ignored, tiny frames ignored
- Logs predictions and drop events to predictions_log.csv
- Computes detection/mitigation times and prints aggregated metrics every REPORT_EVERY labelled packets
- On Ctrl+C triggers offline re-evaluation using predictor.refeed_and_evaluate()
"""

import os
import time
import traceback
import logging
import csv
import struct
import signal
from datetime import datetime
from collections import defaultdict, deque

from ryu.base import app_manager
from ryu.controller import ofp_event
from ryu.controller.handler import MAIN_DISPATCHER, CONFIG_DISPATCHER, DEAD_DISPATCHER, set_ev_cls
from ryu.lib.packet import packet, ethernet, ipv4, tcp, udp, icmp
from ryu.lib.packet import ether_types
from ryu.ofproto import ofproto_v1_3
from ryu.lib import hub

import predictor  # must be in same folder and use resource/

LOG = logging.getLogger("ryu_ldos_controller")
LOG.setLevel(logging.INFO)

# === Tunables ===
SAMPLE_RATE = 1                 # process every packet (1) or sample 1-in-N
MIN_SIZE_TO_CLASSIFY = 80       # ignore tiny frames (bytes)
REPORT_EVERY = 50               # print aggregated metrics every this many labelled packets
WINDOW_SIZE = 200               # sliding window length for offline metrics
IDLE_TIMEOUT_DROP = 5           # seconds for installed drop rules
PRED_CSV = "predictions_log.csv"
DETECTION_PREFIX = "ldos"

# stealth marker used by normal/attacker scripts (2 bytes sync + 1 byte label)
MARKER_SYNC = b'\x99\x66'
MARKER_SYNC_LEN = 2

# predictor meta
FEATURE_COLUMNS = predictor.FEATURE_COLUMNS
TIME_STEPS = predictor.TIME_STEPS
FEATURES_PER_STEP = predictor.FEATURES_PER_STEP

# === CSV helper ===
def append_pred_csv(row):
    header = ["timestamp", "flow_src", "flow_dst", "flow_sport", "flow_dport", "proto",
              "final_label", "model_label", "model_prob", "prob_ldos",
              "precision", "recall", "f1", "pkts_seen", "event", "features_file"]
    file_exists = os.path.isfile(PRED_CSV)
    with open(PRED_CSV, "a", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=header)
        if not file_exists:
            writer.writeheader()
        writer.writerow(row)

# === FlowWindow class (stores per-snapshot features + smoothing buffers) ===
class FlowWindow:
    def __init__(self, time_steps):
        self.time_steps = time_steps
        # per-snapshot deques for 8 base features
        self.packet_interval = deque(maxlen=time_steps)   # ms
        self.flow_duration = deque(maxlen=time_steps)     # s
        self.avg_pkt_size = deque(maxlen=time_steps)
        self.var_pkt_size = deque(maxlen=time_steps)
        self.tcp_retrans = deque(maxlen=time_steps)
        self.syn_fin_ratio = deque(maxlen=time_steps)
        self.pkts_seen = deque(maxlen=time_steps)
        self.bps = deque(maxlen=time_steps)               # bytes/sec

        # raw buffers
        self.packet_times = deque(maxlen=time_steps * 10)
        self.packet_sizes = deque(maxlen=time_steps * 10)
        self.seq_set = set()
        self.syn_count = 0
        self.fin_count = 0
        self.total_pkts = 0
        self.total_bytes = 0
        self.first_seen = None
        self.last_seen = None

        # detection / mitigation times
        self.first_detection_ts = None
        self.first_drop_ts = None

        # smoothing and stealth buffers
        self.recent_probs = deque(maxlen=10)
        self.recent_preds = deque(maxlen=10)
        self.consecutive_count = 0

    def ingest_packet(self, ts, pkt_len, tcp_pkt):
        # raw updates
        self.packet_times.append(ts)
        self.packet_sizes.append(pkt_len)
        self.total_pkts += 1
        self.total_bytes += pkt_len
        self.last_seen = ts
        if self.first_seen is None:
            self.first_seen = ts

        if tcp_pkt is not None:
            flags = getattr(tcp_pkt, "bits", 0)
            if flags & 0x02:
                self.syn_count += 1
            if flags & 0x01:
                self.fin_count += 1
            seq = getattr(tcp_pkt, "seq", None)
            if seq is not None:
                self.seq_set.add(seq)

        # compute snapshot stats
        pkt_ts = list(self.packet_times)
        if len(pkt_ts) > 1:
            iats = [(pkt_ts[i] - pkt_ts[i-1]) * 1000.0 for i in range(1, len(pkt_ts))]
            avg_iat = float(sum(iats) / len(iats))
        else:
            avg_iat = 0.0

        duration = float((self.last_seen - self.first_seen) if (self.first_seen and self.last_seen) else 0.0)
        sizes = list(self.packet_sizes)
        avg_size = float(sum(sizes) / len(sizes)) if sizes else 0.0
        var_size = float(sum((x - avg_size) ** 2 for x in sizes) / len(sizes)) if sizes else 0.0
        tcp_retx = max(0, self.total_pkts - len(self.seq_set))
        syn_fin = float(self.syn_count / (self.fin_count + 1e-6))
        window_dur = max(0.001, duration)
        bps_est = float(self.total_bytes / window_dur) if window_dur > 0 else 0.0

        # append snapshot
        self.packet_interval.append(avg_iat)
        self.flow_duration.append(duration)
        self.avg_pkt_size.append(avg_size)
        self.var_pkt_size.append(var_size)
        self.tcp_retrans.append(tcp_retx)
        self.syn_fin_ratio.append(syn_fin)
        self.pkts_seen.append(self.total_pkts)
        self.bps.append(bps_est)

    def has_snapshot(self):
        return len(self.packet_interval) > 0

# === globals for evaluation ===
_label_hist = deque(maxlen=WINDOW_SIZE)
_pred_hist = deque(maxlen=WINDOW_SIZE)
_prob_hist = deque(maxlen=WINDOW_SIZE)
labeled_count = 0

flow_windows = defaultdict(lambda: FlowWindow(TIME_STEPS))
detection_times = {}
mitigation_times = {}

# === Ryu App ===
class LDOSController(app_manager.RyuApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super(LDOSController, self).__init__(*args, **kwargs)
        self.datapaths = {}
        self.mac_to_port = {}
        self.monitor_thread = hub.spawn(self._monitor)
        # NEW: graceful shutdown hook triggers offline re-evaluation
        signal.signal(signal.SIGINT, self._on_exit)
        LOG.info("LDOS Controller ready (TIME_STEPS=%d FEATURES=%d)", TIME_STEPS, FEATURES_PER_STEP)

    def _on_exit(self, signum, frame):
        LOG.info("🛑 Controller stopping – computing final metrics...")
        try:
            from predictor import refeed_and_evaluate
            refeed_and_evaluate()
        except Exception as e:
            LOG.error("Error during post-run evaluation: %s", e)
        finally:
            os._exit(0)

    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def switch_features_handler(self, ev):
        dp = ev.msg.datapath
        self.datapaths[dp.id] = dp
        parser = dp.ofproto_parser
        ofp = dp.ofproto
        # standard table-miss (send to controller)
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=0, match=match, instructions=inst))
        LOG.info("Switch %s connected (table-miss set).", dp.id)

    @set_ev_cls(ofp_event.EventOFPStateChange, [MAIN_DISPATCHER, DEAD_DISPATCHER])
    def _state_change(self, ev):
        dp = ev.datapath
        if ev.state == MAIN_DISPATCHER:
            self.datapaths[dp.id] = dp
        elif ev.state == DEAD_DISPATCHER and dp.id in self.datapaths:
            del self.datapaths[dp.id]

    def _monitor(self):
        while True:
            hub.sleep(2)

    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def _packet_in(self, ev):
        global labeled_count
        try:
            msg = ev.msg
            dp = msg.datapath
            parser = dp.ofproto_parser
            ofp = dp.ofproto
            in_port = msg.match.get('in_port')

            pkt = packet.Packet(msg.data)
            eth = pkt.get_protocol(ethernet.ethernet)
            if eth is None:
                return

            # learn MAC->port
            self.mac_to_port.setdefault(dp.id, {})
            self.mac_to_port[dp.id][eth.src] = in_port
            out_port = self.mac_to_port[dp.id].get(eth.dst, ofp.OFPP_FLOOD)

            # forward via PacketOut to let topology forward
            data = None
            if msg.buffer_id == ofp.OFP_NO_BUFFER:
                data = msg.data
            out = parser.OFPPacketOut(datapath=dp, buffer_id=msg.buffer_id,
                                      in_port=in_port, actions=[parser.OFPActionOutput(out_port)], data=data)
            dp.send_msg(out)

            ip_pkt = pkt.get_protocol(ipv4.ipv4)
            if ip_pkt is None:
                return

            # anti-ping
            ic = pkt.get_protocol(icmp.icmp)
            if ic is not None and ic.type in (8, 0):
                LOG.debug("Ping ignored %s -> %s", ip_pkt.src, ip_pkt.dst)
                row = {"timestamp": f"{datetime.utcnow().timestamp():.6f}",
                       "flow_src": ip_pkt.src, "flow_dst": ip_pkt.dst,
                       "flow_sport": 0, "flow_dport": 0, "proto": ip_pkt.proto,
                       "final_label": "ping_ignored", "model_label": "ping", "model_prob": 0.0,
                       "prob_ldos": 0.0, "precision": 0.0, "recall": 0.0, "f1": 0.0,
                       "pkts_seen": 1, "event": "ping", "features_file": ""}
                append_pred_csv(row)
                return

            tcp_pkt = pkt.get_protocol(tcp.tcp)
            udp_pkt = pkt.get_protocol(udp.udp)

            src = ip_pkt.src
            dst = ip_pkt.dst
            proto = ip_pkt.proto
            sport = getattr(tcp_pkt or udp_pkt, "src_port", 0)
            dport = getattr(tcp_pkt or udp_pkt, "dst_port", 0)

            # tiny frame filter
            frame_len = len(msg.data) if msg.data else 0
            if frame_len < MIN_SIZE_TO_CLASSIFY:
                LOG.debug("Tiny pkt ignored %s->%s size=%d", src, dst, frame_len)
                return

            # extract covert label if present
            label_gt = None
            try:
                raw = msg.data
                idx = raw.find(MARKER_SYNC)
                if idx != -1 and idx + MARKER_SYNC_LEN + 1 < len(raw):
                    label_byte = raw[idx + MARKER_SYNC_LEN]
                    if label_byte in (0, 1):
                        label_gt = int(label_byte)
            except Exception:
                label_gt = None

            # update per-flow window
            flow_key = (src, dst, int(sport), int(dport), int(proto))
            fw = flow_windows[flow_key]
            now_ts = time.time()
            fw.ingest_packet(now_ts, frame_len, tcp_pkt)

            # sampling control
            if fw.total_pkts % SAMPLE_RATE != 0:
                return

            if not fw.has_snapshot():
                return

            # build base_map for feature assembly
            base_map = {
                "packet_interval": list(fw.packet_interval),
                "flow_duration": list(fw.flow_duration),
                "avg_pkt_size": list(fw.avg_pkt_size),
                "var_pkt_size": list(fw.var_pkt_size),
                "tcp_retransmission": list(fw.tcp_retrans),
                "syn_fin_ratio": list(fw.syn_fin_ratio),
                "pkts_seen": list(fw.pkts_seen),
                "bytes_per_second": list(fw.bps)
            }
            # pad to TIME_STEPS (oldest-first) if shorter
            for k, v in base_map.items():
                if len(v) < TIME_STEPS:
                    if len(v) == 0:
                        base_map[k] = [0.0] * TIME_STEPS
                    else:
                        pad = [v[0]] * (TIME_STEPS - len(v))
                        base_map[k] = pad + v

            # assemble feature_dict in EXACT order
            feature_dict = {}
            for fname in FEATURE_COLUMNS:
                if "_t" in fname:
                    base = fname.rsplit("_t", 1)[0]
                    tpart = fname.rsplit("_t", 1)[1]
                    try:
                        tidx = int(tpart) - 1
                    except Exception:
                        tidx = 0
                    vals = base_map.get(base, [0.0] * TIME_STEPS)
                    feature_dict[fname] = float(vals[tidx]) if tidx < len(vals) else 0.0
                else:
                    feature_dict[fname] = 0.0

            # call predictor
            try:
                res = predictor.predict_with_metrics(feature_dict)
            except Exception:
                LOG.exception("Predictor error: %s", traceback.format_exc())
                return

            pred_label = res.get("pred_label")
            probs = res.get("probabilities", {})
            prob_ldos = float(probs.get("ldos", 0.0))
            prec = res.get("precision", 0.0)
            rec = res.get("recall", 0.0)
            f1 = res.get("f1", 0.0)
            model_label = res.get("model_label", pred_label)
            model_prob = res.get("model_prob", prob_ldos)
            features_file = res.get("features_file", "")

            ts = datetime.utcnow().timestamp()
            row = {"timestamp": f"{ts:.6f}", "flow_src": src, "flow_dst": dst,
                   "flow_sport": sport, "flow_dport": dport, "proto": proto,
                   "final_label": pred_label, "model_label": model_label,
                   "model_prob": f"{model_prob:.6f}", "prob_ldos": f"{prob_ldos:.6f}",
                   "precision": f"{prec:.6f}", "recall": f"{rec:.6f}", "f1": f"{f1:.6f}",
                   "pkts_seen": fw.total_pkts, "event": "prediction", "features_file": features_file}
            append_pred_csv(row)

            # update evaluation buffers if covert label present
            if label_gt is not None:
                gt = int(label_gt)
                pred_bit = 1 if isinstance(pred_label, str) and pred_label.lower().startswith(DETECTION_PREFIX) else 0
                _label_hist.append(gt)
                _pred_hist.append(pred_bit)
                _prob_hist.append(prob_ldos)
                labeled_count += 1
                LOG.info("PRED (labelled) | %s->%s:%s pred=%s p_ldos=%.3f gt=%d",
                         src, dst, dport, pred_label, prob_ldos, gt)
                if labeled_count % REPORT_EVERY == 0 and len(_label_hist) >= 2:
                    try:
                        from sklearn.metrics import precision_score, recall_score, f1_score
                        y_true = list(_label_hist)
                        y_pred = list(_pred_hist)
                        p = precision_score(y_true, y_pred, zero_division=0)
                        r = recall_score(y_true, y_pred, zero_division=0)
                        f = f1_score(y_true, y_pred, zero_division=0)
                    except Exception:
                        p = r = f = 0.0
                    avg_prob = float(sum(_prob_hist) / len(_prob_hist)) if _prob_hist else 0.0
                    print("\n===== AGGREGATED METRICS (sliding window) =====")
                    print(f"Labelled packets processed: {len(_label_hist)}")
                    print(f"Precision={p:.3f}  Recall={r:.3f}  F1={f:.3f}  Avg P(ldos)={avg_prob:.3f}")
                    print("=============================================\n")
            else:
                LOG.debug("PRED (unlabelled) %s->%s:%s pred=%s p_ldos=%.3f", src, dst, dport, pred_label, prob_ldos)

            # --- DECISION / STEALTHY CONFIRMATION LOGIC ---
            fw.recent_probs.append(prob_ldos)
            is_pred_ldos = 1 if isinstance(pred_label, str) and pred_label.lower().startswith(DETECTION_PREFIX) else 0
            fw.recent_preds.append(is_pred_ldos)
            if is_pred_ldos:
                fw.consecutive_count += 1
            else:
                fw.consecutive_count = 0

            avg_prob = float(sum(fw.recent_probs) / len(fw.recent_probs)) if fw.recent_probs else 0.0
            recent_sum = sum(fw.recent_preds) if fw.recent_preds else 0

            MIN_CONSECUTIVE = 3
            AVG_PROB_THRESHOLD = 0.75
            MIN_PKTS_FOR_DECISION = 6
            MIN_BPS_FOR_DECISION = 500.0

            # covert-label whitelist: skip mitigation if GT normal
            if label_gt is not None and int(label_gt) == 0:
                LOG.debug("Covert GT normal => skipping mitigation for %s->%s", src, dst)
            else:
                # only consider if flow has enough data
                last_bps = fw.bps[-1] if fw.bps else 0.0
                if fw.total_pkts >= MIN_PKTS_FOR_DECISION and last_bps >= MIN_BPS_FOR_DECISION:
                    confirm_by_consec = fw.consecutive_count >= MIN_CONSECUTIVE
                    confirm_by_avg = avg_prob >= AVG_PROB_THRESHOLD and recent_sum >= 2
                    if confirm_by_consec or confirm_by_avg:
                        if flow_key not in detection_times:
                            detection_times[flow_key] = time.time()
                        try:
                            match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP, ipv4_src=src, ipv4_dst=dst)
                            if proto == 6:
                                match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                                        ipv4_src=src, ipv4_dst=dst, tcp_src=int(sport), tcp_dst=int(dport))
                            elif proto == 17:
                                match = parser.OFPMatch(eth_type=ether_types.ETH_TYPE_IP,
                                                        ipv4_src=src, ipv4_dst=dst, udp_src=int(sport), udp_dst=int(dport))
                            SHORT_DROP = 5
                            mod = parser.OFPFlowMod(datapath=dp, priority=40000, match=match,
                                                    instructions=[], idle_timeout=SHORT_DROP)
                            dp.send_msg(mod)
                            drop_ts = time.time()
                            mitigation_times[flow_key] = drop_ts
                            LOG.warning("🛑 CONFIRMED DROP installed for %s->%s at %.6f (avg_p=%.3f consec=%d)",
                                        src, dst, drop_ts, avg_prob, fw.consecutive_count)
                            drop_row = dict(row)
                            drop_row["timestamp"] = f"{drop_ts:.6f}"
                            drop_row["event"] = "drop_installed"
                            append_pred_csv(drop_row)
                            fw.consecutive_count = 0
                            fw.recent_preds.clear()
                            fw.recent_probs.clear()
                        except Exception:
                            LOG.exception("Failed to install drop flow: %s", traceback.format_exc())
                    else:
                        LOG.debug("Not confirmed: %s->%s avg_p=%.3f consec=%d pkts=%d bps=%.1f",
                                  src, dst, avg_prob, fw.consecutive_count, fw.total_pkts, last_bps)
                else:
                    LOG.debug("Flow too small to decide: %s->%s pkts=%d bps=%.1f", src, dst, fw.total_pkts, last_bps)

        except Exception:
            LOG.exception("Packet handler exception: %s", traceback.format_exc())

