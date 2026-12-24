"""Zero-trust controller (OpenFlow 1.3).
Step 1: learning switch.  Step 2: BLOCK / UNBLOCK + audit log.
Step 3 (this file): RATELIMIT / UNLIMIT (OpenFlow meter, speed limit per source IP).
Commands arrive as lines appended to /tmp/zt_cmds.txt, e.g.
    BLOCK 10.0.0.1 trust=0.31
    UNBLOCK 10.0.0.1
    RATELIMIT 10.0.0.1 1000 trust=0.55      (limit to 1000 kbit/s)
    UNLIMIT 10.0.0.1
Every action is written to audit_log.jsonl (one JSON object per line)."""
import json, os, time
from os_ken.base import app_manager
from os_ken.controller import ofp_event
from os_ken.controller.handler import CONFIG_DISPATCHER, MAIN_DISPATCHER, set_ev_cls
from os_ken.lib import hub
from os_ken.ofproto import ofproto_v1_3
from os_ken.lib.packet import packet, ethernet

CMD_FILE = "/tmp/zt_cmds.txt"
AUDIT_FILE = "audit_log.jsonl"
DROP_PRIORITY = 100
LIMIT_PRIORITY = 50


class ZTController(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.blocked = set()
        self.limited = {}          # ip -> meter id
        self._next_meter = 1
        open(CMD_FILE, "a").close()
        self._pos = os.path.getsize(CMD_FILE)        # ignore old commands
        hub.spawn(self._watch_commands)

    # ---------- audit log ----------
    def audit(self, action, ip, **extra):
        rec = {"t": round(time.time(), 3), "action": action, "ip": ip}
        rec.update(extra)
        for tok in str(extra.get("reason", "")).split():   # key=value evidence from the engine
            if "=" in tok:
                k, v = tok.split("=", 1)
                try:
                    v = float(v)
                except ValueError:
                    pass
                rec.setdefault(k, v)
        with open(AUDIT_FILE, "a") as f:
            f.write(json.dumps(rec) + "\n")
        self.logger.info("AUDIT %s", rec)

    # ---------- switch setup ----------
    @set_ev_cls(ofp_event.EventOFPSwitchFeatures, CONFIG_DISPATCHER)
    def on_switch_ready(self, ev):
        dp = ev.msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        self.datapaths[dp.id] = dp
        match = parser.OFPMatch()
        actions = [parser.OFPActionOutput(ofp.OFPP_CONTROLLER, ofp.OFPCML_NO_BUFFER)]
        self.add_flow(dp, 0, match, actions)
        self.logger.info("switch %s connected", dp.id)

    def add_flow(self, dp, priority, match, actions, idle=0):
        ofp, parser = dp.ofproto, dp.ofproto_parser
        inst = [parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS, actions)]
        dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=priority, match=match,
                                      instructions=inst, idle_timeout=idle))

    # ---------- drop rule ----------
    def block_ip(self, ip, reason=""):
        for dp in self.datapaths.values():
            parser = dp.ofproto_parser
            match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip)
            # no instructions = drop
            dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=DROP_PRIORITY,
                                          match=match, instructions=[]))
        self.blocked.add(ip)
        self.audit("BLOCK", ip, reason=reason)

    def unblock_ip(self, ip, reason=""):
        for dp in self.datapaths.values():
            ofp, parser = dp.ofproto, dp.ofproto_parser
            match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip)
            dp.send_msg(parser.OFPFlowMod(datapath=dp, command=ofp.OFPFC_DELETE_STRICT,
                                          priority=DROP_PRIORITY, match=match,
                                          out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY))
        self.blocked.discard(ip)
        self.audit("UNBLOCK", ip, reason=reason)

    # ---------- rate-limit rule (meter) ----------
    def limit_ip(self, ip, kbps, reason=""):
        mid = self.limited.get(ip)
        cmd_name = "MODIFY"
        if mid is None:
            mid = self._next_meter
            self._next_meter += 1
            self.limited[ip] = mid
            cmd_name = "ADD"
        for dp in self.datapaths.values():
            ofp, parser = dp.ofproto, dp.ofproto_parser
            band = parser.OFPMeterBandDrop(rate=kbps, burst_size=max(16, kbps // 10))
            dp.send_msg(parser.OFPMeterMod(
                datapath=dp, command=ofp.OFPMC_ADD if cmd_name == "ADD" else ofp.OFPMC_MODIFY,
                flags=ofp.OFPMF_KBPS, meter_id=mid, bands=[band]))
            match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip)
            inst = [parser.OFPInstructionMeter(mid),
                    parser.OFPInstructionActions(ofp.OFPIT_APPLY_ACTIONS,
                                                 [parser.OFPActionOutput(ofp.OFPP_NORMAL)])]
            dp.send_msg(parser.OFPFlowMod(datapath=dp, priority=LIMIT_PRIORITY,
                                          match=match, instructions=inst))
        self.audit("RATELIMIT", ip, kbps=kbps, meter=mid, reason=reason)

    def unlimit_ip(self, ip, reason=""):
        mid = self.limited.pop(ip, None)
        for dp in self.datapaths.values():
            ofp, parser = dp.ofproto, dp.ofproto_parser
            match = parser.OFPMatch(eth_type=0x0800, ipv4_src=ip)
            dp.send_msg(parser.OFPFlowMod(datapath=dp, command=ofp.OFPFC_DELETE_STRICT,
                                          priority=LIMIT_PRIORITY, match=match,
                                          out_port=ofp.OFPP_ANY, out_group=ofp.OFPG_ANY))
            if mid is not None:
                dp.send_msg(parser.OFPMeterMod(datapath=dp, command=ofp.OFPMC_DELETE,
                                               flags=0, meter_id=mid, bands=[]))
        self.audit("UNLIMIT", ip, reason=reason)

    def _watch_commands(self):
        while True:
            hub.sleep(0.2)
            try:
                size = os.path.getsize(CMD_FILE)
                if size < self._pos:
                    self._pos = 0
                if size == self._pos:
                    continue
                with open(CMD_FILE) as f:
                    f.seek(self._pos)
                    lines = f.read().splitlines()
                    self._pos = f.tell()
                for line in lines:
                    parts = line.split()
                    if len(parts) < 2:
                        continue
                    cmd = parts[0].upper()
                    if cmd == "RATELIMIT" and len(parts) >= 3:
                        self.limit_ip(parts[1], int(parts[2]), " ".join(parts[3:]))
                        continue
                    reason = " ".join(parts[2:])
                    if cmd == "BLOCK":
                        self.block_ip(parts[1], reason)
                    elif cmd == "UNBLOCK":
                        self.unblock_ip(parts[1], reason)
                    elif cmd == "UNLIMIT":
                        self.unlimit_ip(parts[1], reason)
            except Exception as e:
                self.logger.error("command watcher error: %s", e)

    # ---------- learning switch ----------
    @set_ev_cls(ofp_event.EventOFPPacketIn, MAIN_DISPATCHER)
    def on_packet_in(self, ev):
        msg = ev.msg
        dp = msg.datapath
        ofp, parser = dp.ofproto, dp.ofproto_parser
        in_port = msg.match["in_port"]
        eth = packet.Packet(msg.data).get_protocols(ethernet.ethernet)[0]
        if eth.ethertype == 0x88CC:
            return
        table = self.mac_to_port.setdefault(dp.id, {})
        table[eth.src] = in_port
        out_port = table.get(eth.dst, ofp.OFPP_FLOOD)
        actions = [parser.OFPActionOutput(out_port)]
        if out_port != ofp.OFPP_FLOOD:
            match = parser.OFPMatch(in_port=in_port, eth_dst=eth.dst, eth_src=eth.src)
            self.add_flow(dp, 1, match, actions, idle=30)
        data = msg.data if msg.buffer_id == ofp.OFP_NO_BUFFER else None
        dp.send_msg(parser.OFPPacketOut(datapath=dp, buffer_id=msg.buffer_id,
                                        in_port=in_port, actions=actions, data=data))