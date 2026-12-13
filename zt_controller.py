"""Zero-trust controller (OpenFlow 1.3).
Step 1: learning switch.   Step 2 (this file): BLOCK / UNBLOCK by source IP + audit log.
Commands arrive as lines appended to /tmp/zt_cmds.txt, e.g.
    BLOCK 10.0.0.1 trust=0.31
    UNBLOCK 10.0.0.1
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


class ZTController(app_manager.OSKenApp):
    OFP_VERSIONS = [ofproto_v1_3.OFP_VERSION]

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.mac_to_port = {}
        self.datapaths = {}
        self.blocked = set()
        open(CMD_FILE, "a").close()
        self._pos = os.path.getsize(CMD_FILE)        # ignore old commands
        hub.spawn(self._watch_commands)

    # ---------- audit log ----------
    def audit(self, action, ip, **extra):
        rec = {"t": round(time.time(), 3), "action": action, "ip": ip}
        rec.update(extra)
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
                    reason = " ".join(parts[2:])
                    if parts[0].upper() == "BLOCK":
                        self.block_ip(parts[1], reason)
                    elif parts[0].upper() == "UNBLOCK":
                        self.unblock_ip(parts[1], reason)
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