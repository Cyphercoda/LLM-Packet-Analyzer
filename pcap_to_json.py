#!/usr/bin/env python3
"""LLM Packet Analyzer — turn PCAPs into an LLM-annotated training dataset.

Pipeline:  PCAP ──tshark──▶ JSON ──extract──▶ per-packet details ──LLM──▶ dataset

Usage:
    python pcap_to_json.py capture.pcap                       # LM Studio on localhost:1234
    python pcap_to_json.py capture.pcap --no-llm              # structured dataset only
    python pcap_to_json.py capture.pcap --llm-url http://host:1234/v1 --model my-model
    python pcap_to_json.py capture.pcap --limit 50 --jsonl -o out.jsonl

Environment overrides: LM_STUDIO_URL, LLM_MODEL.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import subprocess
import sys
import time
from typing import Any, Dict, List, Optional

import requests

# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

DEFAULT_LLM_URL = os.getenv("LM_STUDIO_URL", "http://localhost:1234/v1")
DEFAULT_MODEL = os.getenv("LLM_MODEL", "deepseek-coder-v2-lite-instruct")

LLM_CONFIG: Dict[str, Any] = {
    "model": DEFAULT_MODEL,
    "temperature": 0.2,
    "max_tokens": 1024,
    "top_p": 0.95,
    "timeout": 60,
}

SYSTEM_PROMPT = (
    "You are a network security expert analyzing packet captures. Provide detailed, "
    "technical analysis of network packets explaining exactly what is happening, "
    "potential security implications, and context about the protocols involved."
)

logger = logging.getLogger("llm_packet_analyzer")


def setup_logging(log_file: Optional[str] = "llm_packet_analyzer.log", verbose: bool = False) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    fmt = "%(asctime)s - %(levelname)s - %(message)s"
    handlers: List[logging.Handler] = [logging.StreamHandler(sys.stderr)]
    if log_file:
        handlers.append(logging.FileHandler(log_file))
    logging.basicConfig(level=level, format=fmt, handlers=handlers, force=True)


# ---------------------------------------------------------------------------
# PCAP -> JSON (tshark)
# ---------------------------------------------------------------------------

def check_tshark_installed() -> bool:
    if shutil.which("tshark") is None:
        logger.error("tshark not found in PATH. Install Wireshark/tshark and retry.")
        return False
    return True


def extract_pcap_to_json(pcap_path: str, json_path: str, include_hex: bool = False) -> bool:
    """Run tshark to convert a PCAP into verbose JSON."""
    if not os.path.exists(pcap_path):
        logger.error("PCAP file not found: %s", pcap_path)
        return False

    cmd = ["tshark", "-r", pcap_path, "-T", "json", "-V"]
    if include_hex:
        cmd.append("-x")

    logger.info("Running: %s", " ".join(cmd))
    try:
        with open(json_path, "w") as outfile:
            result = subprocess.run(cmd, stdout=outfile, stderr=subprocess.PIPE, text=True)
    except OSError as exc:
        logger.exception("tshark failed to start: %s", exc)
        return False

    if result.returncode != 0:
        logger.error("tshark conversion failed: %s", result.stderr.strip())
        return False

    size = os.path.getsize(json_path)
    logger.info("Wrote %s (%d bytes)", json_path, size)
    return size > 0


# ---------------------------------------------------------------------------
# Packet detail extraction
# ---------------------------------------------------------------------------

def get_protocol_hierarchy(frame_info: Dict) -> List[str]:
    protocols = frame_info.get("frame", {}).get("frame.protocols", "")
    return protocols.split(":") if protocols else []


def get_field_safely(data: Dict, field_path: str, default: Any = "N/A") -> Any:
    """Walk a dotted path through nested dicts; tshark keys themselves contain
    dots (e.g. ``ip.src``) so the first segment selects the layer and the rest
    is the literal key."""
    layer, _, key = field_path.partition(".")
    if layer not in data or not isinstance(data[layer], dict):
        return default
    return data[layer].get(key, default)


_TCP_FLAG_NAMES = ["fin", "syn", "res", "push", "ack", "urg", "ece", "cwr"]


def decode_tcp_flags(tcp_layer: Dict) -> Dict[str, str]:
    """Decode TCP flags from tshark output.

    Modern tshark reports ``tcp.flags`` as a hex string (``0x0012``) and the
    individual bits under ``tcp.flags_tree``; older builds inlined them. Handle
    both and fall back to decoding the hex value."""
    tree = tcp_layer.get("tcp.flags_tree", tcp_layer)
    decoded: Dict[str, str] = {}
    for name in ["syn", "ack", "fin", "rst", "psh", "urg"]:
        key = f"tcp.flags.{'push' if name == 'psh' else name}"
        if key in tree:
            decoded[name] = "1" if str(tree[key]).lower() in ("1", "true", "set") else "0"

    if not decoded:
        raw = str(tcp_layer.get("tcp.flags", "")).strip()
        try:
            value = int(raw, 16) if raw.lower().startswith("0x") else int(raw)
        except ValueError:
            return {}
        bits = {"fin": 0x01, "syn": 0x02, "rst": 0x04, "psh": 0x08, "ack": 0x10, "urg": 0x20}
        decoded = {k: "1" if value & b else "0" for k, b in bits.items()}
    return decoded


def extract_packet_details(frame_info: Dict) -> Dict[str, Any]:
    """Extract the interesting fields of one packet from tshark's layer dict."""
    protocols = get_protocol_hierarchy(frame_info)
    details: Dict[str, Any] = {
        "timestamp": get_field_safely(frame_info, "frame.frame.time"),
        "frame_number": get_field_safely(frame_info, "frame.frame.number"),
        "length": get_field_safely(frame_info, "frame.frame.len"),
        "protocols": protocols,
        "protocol_names": ", ".join(protocols),
    }

    if "eth" in frame_info:
        details["eth"] = {
            "src_mac": get_field_safely(frame_info, "eth.eth.src"),
            "dst_mac": get_field_safely(frame_info, "eth.eth.dst"),
            "type": get_field_safely(frame_info, "eth.eth.type"),
        }

    if "ip" in frame_info:
        details["ip"] = {
            "src": get_field_safely(frame_info, "ip.ip.src"),
            "dst": get_field_safely(frame_info, "ip.ip.dst"),
            "ttl": get_field_safely(frame_info, "ip.ip.ttl"),
            "id": get_field_safely(frame_info, "ip.ip.id"),
            "flags": get_field_safely(frame_info, "ip.ip.flags"),
            "version": get_field_safely(frame_info, "ip.ip.version"),
        }

    if "ipv6" in frame_info:
        details["ipv6"] = {
            "src": get_field_safely(frame_info, "ipv6.ipv6.src"),
            "dst": get_field_safely(frame_info, "ipv6.ipv6.dst"),
            "hlim": get_field_safely(frame_info, "ipv6.ipv6.hlim"),
            "plen": get_field_safely(frame_info, "ipv6.ipv6.plen"),
            "version": get_field_safely(frame_info, "ipv6.ipv6.version"),
        }

    if "tcp" in frame_info:
        tcp = frame_info["tcp"]
        details["tcp"] = {
            "srcport": tcp.get("tcp.srcport", "N/A"),
            "dstport": tcp.get("tcp.dstport", "N/A"),
            "flags": tcp.get("tcp.flags", "N/A"),
            "seq": tcp.get("tcp.seq", "N/A"),
            "ack": tcp.get("tcp.ack", "N/A"),
            "window_size": tcp.get("tcp.window_size", "N/A"),
            "len": tcp.get("tcp.len", "N/A"),
            "flags_decoded": decode_tcp_flags(tcp),
        }

    if "udp" in frame_info:
        details["udp"] = {
            "srcport": get_field_safely(frame_info, "udp.udp.srcport"),
            "dstport": get_field_safely(frame_info, "udp.udp.dstport"),
            "length": get_field_safely(frame_info, "udp.udp.length"),
            "checksum": get_field_safely(frame_info, "udp.udp.checksum"),
        }

    if "icmp" in frame_info:
        details["icmp"] = {
            "type": get_field_safely(frame_info, "icmp.icmp.type"),
            "code": get_field_safely(frame_info, "icmp.icmp.code"),
            "checksum": get_field_safely(frame_info, "icmp.icmp.checksum"),
        }

    if "arp" in frame_info:
        details["arp"] = {
            "opcode": get_field_safely(frame_info, "arp.arp.opcode"),
            "src_proto_ipv4": get_field_safely(frame_info, "arp.arp.src.proto_ipv4"),
            "dst_proto_ipv4": get_field_safely(frame_info, "arp.arp.dst.proto_ipv4"),
            "src_hw_mac": get_field_safely(frame_info, "arp.arp.src.hw_mac"),
            "dst_hw_mac": get_field_safely(frame_info, "arp.arp.dst.hw_mac"),
        }

    if "dns" in frame_info:
        dns = frame_info["dns"]
        flags_tree = dns.get("dns.flags_tree", {})
        dns_data: Dict[str, Any] = {
            "id": dns.get("dns.id", "N/A"),
            "flags": dns.get("dns.flags", "N/A"),
            "response": str(flags_tree.get("dns.flags.response", "0")),
            "queries": [],
            "answers": [],
        }
        for q in dns.get("Queries", {}).values():
            if isinstance(q, dict) and "dns.qry.name" in q:
                dns_data["queries"].append({"name": q["dns.qry.name"], "type": q.get("dns.qry.type", "N/A")})
        for a in dns.get("Answers", {}).values():
            if isinstance(a, dict):
                answer = {
                    "name": a.get("dns.resp.name", ""),
                    "type": a.get("dns.resp.type", ""),
                    "ttl": a.get("dns.resp.ttl", ""),
                }
                if "dns.a" in a:
                    answer["ip"] = a["dns.a"]
                if "dns.aaaa" in a:
                    answer["ipv6"] = a["dns.aaaa"]
                dns_data["answers"].append(answer)
        details["dns"] = dns_data

    if "http" in frame_info:
        # tshark 4.x nests request/status fields under the request-line key
        # (e.g. "GET / HTTP/1.1\r\n": {"http.request.method": ...}); flatten it.
        http: Dict[str, Any] = {}
        for k, v in frame_info["http"].items():
            if isinstance(v, dict) and not k.startswith("http."):
                http.update({kk: vv for kk, vv in v.items() if isinstance(vv, str)})
            else:
                http[k] = v
        http_data: Dict[str, Any] = {}
        method = http.get("http.request.method")
        if method:
            headers = {
                k.replace("http.", "", 1): v
                for k, v in http.items()
                if k.startswith("http.") and not k.startswith(("http.request", "http.response"))
                and isinstance(v, str)
            }
            http_data["request"] = {
                "method": method,
                "uri": http.get("http.request.uri", "N/A"),
                "version": http.get("http.request.version", "N/A"),
                "headers": headers,
            }
        code = http.get("http.response.code")
        if code:
            http_data["response"] = {
                "code": code,
                "phrase": http.get("http.response.phrase", "N/A"),
                "version": http.get("http.response.version", "N/A"),
            }
        details["http"] = http_data

    if "dhcp" in frame_info:
        details["dhcp"] = {
            "msgtype": get_field_safely(frame_info, "dhcp.dhcp.type"),
            "client_mac": get_field_safely(frame_info, "dhcp.dhcp.hw.mac_addr"),
            "client_ip": get_field_safely(frame_info, "dhcp.dhcp.client_ip"),
            "your_ip": get_field_safely(frame_info, "dhcp.dhcp.your_ip"),
        }
    elif "dhcpv6" in frame_info:
        details["dhcpv6"] = {
            "msgtype": get_field_safely(frame_info, "dhcpv6.dhcpv6.msgtype"),
            "xid": get_field_safely(frame_info, "dhcpv6.dhcpv6.xid"),
        }

    for proto in ("data", "tcp", "udp"):
        layer = frame_info.get(proto)
        if isinstance(layer, dict) and f"{proto}.payload" in layer:
            details["payload"] = layer[f"{proto}.payload"]
            break

    return details


# ---------------------------------------------------------------------------
# LLM analysis
# ---------------------------------------------------------------------------

def create_analysis_prompt(packet_details: Dict[str, Any]) -> str:
    lines = [
        "I need you to analyze this network packet and explain what's happening in technical detail.",
        "",
        "PACKET DETAILS:",
        f"Frame #: {packet_details.get('frame_number')}",
        f"Timestamp: {packet_details.get('timestamp')}",
        f"Protocols: {packet_details.get('protocol_names')}",
        f"Frame Length: {packet_details.get('length')} bytes",
    ]
    for proto in ("eth", "ip", "ipv6", "tcp", "udp", "icmp", "arp", "dns", "http", "dhcp", "dhcpv6"):
        if proto not in packet_details:
            continue
        lines.append(f"\n{proto.upper()} LAYER:")
        for key, value in packet_details[proto].items():
            if isinstance(value, dict):
                lines.append(f"- {key}:")
                lines.extend(f"  - {k}: {v}" for k, v in value.items())
            elif isinstance(value, list) and value:
                lines.append(f"- {key}:")
                for item in value:
                    if isinstance(item, dict):
                        lines.extend(f"  - {k}: {v}" for k, v in item.items())
                    else:
                        lines.append(f"  - {item}")
            else:
                lines.append(f"- {key}: {value}")

    if "payload" in packet_details:
        payload = str(packet_details["payload"])
        if len(payload) > 200:
            payload = payload[:200] + "... [truncated]"
        lines += ["", "PAYLOAD:", payload]

    lines += [
        "",
        "Please provide a detailed technical analysis of this packet, including:",
        "1. What exactly is happening in this communication.",
        "2. The purpose and function of this packet in the network conversation.",
        "3. Any notable characteristics, flags, or patterns.",
        "4. Potential security implications (if any).",
        "5. Context about the protocols involved.",
        "",
        "Format your response as a clear, detailed explanation suitable for a network analyst.",
    ]
    return "\n".join(lines)


def llm_available(base_url: str, timeout: float = 5.0) -> bool:
    """Return True if an OpenAI-compatible server answers ``/models``."""
    try:
        resp = requests.get(f"{base_url.rstrip('/')}/models", timeout=timeout)
        if resp.status_code == 200:
            models = [m.get("id") for m in resp.json().get("data", [])]
            logger.info("LLM server available at %s; models: %s", base_url, models)
            return True
        logger.error("LLM server returned HTTP %s", resp.status_code)
    except requests.RequestException as exc:
        logger.error("Could not reach LLM server at %s: %s", base_url, exc)
    return False


def query_llm(packet_details: Dict[str, Any], base_url: str, config: Dict[str, Any] = LLM_CONFIG) -> Optional[str]:
    payload = {
        "model": config["model"],
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": create_analysis_prompt(packet_details)},
        ],
        "temperature": config["temperature"],
        "max_tokens": config["max_tokens"],
        "top_p": config["top_p"],
    }
    try:
        resp = requests.post(f"{base_url.rstrip('/')}/chat/completions", json=payload, timeout=config["timeout"])
        if resp.status_code != 200:
            logger.error("LLM API error %s: %s", resp.status_code, resp.text[:200])
            return None
        choices = resp.json().get("choices") or []
        if not choices:
            logger.warning("LLM returned no choices")
            return None
        return choices[0]["message"]["content"]
    except (requests.RequestException, KeyError, ValueError) as exc:
        logger.error("LLM query failed for frame %s: %s", packet_details.get("frame_number"), exc)
        return None


def fallback_analysis(details: Dict[str, Any]) -> str:
    """Deterministic description used when no LLM analysis is available."""
    parts = [f"Frame {details.get('frame_number')}: {details.get('protocol_names')} packet, {details.get('length')} bytes."]
    if "ip" in details:
        parts.append(f"IPv4 {details['ip']['src']} -> {details['ip']['dst']} (TTL {details['ip']['ttl']}).")
    if "ipv6" in details:
        parts.append(f"IPv6 {details['ipv6']['src']} -> {details['ipv6']['dst']}.")
    if "tcp" in details:
        flags = ",".join(k.upper() for k, v in details["tcp"].get("flags_decoded", {}).items() if v == "1") or "none"
        parts.append(f"TCP {details['tcp']['srcport']} -> {details['tcp']['dstport']} flags [{flags}].")
    if "udp" in details:
        parts.append(f"UDP {details['udp']['srcport']} -> {details['udp']['dstport']}.")
    if "dns" in details:
        names = ", ".join(q["name"] for q in details["dns"]["queries"]) or "n/a"
        kind = "response" if details["dns"]["response"] == "1" else "query"
        parts.append(f"DNS {kind} for {names}.")
    if "http" in details and "request" in details["http"]:
        r = details["http"]["request"]
        parts.append(f"HTTP {r['method']} {r['uri']}.")
    if "http" in details and "response" in details["http"]:
        parts.append(f"HTTP response {details['http']['response']['code']}.")
    if "arp" in details:
        parts.append(f"ARP opcode {details['arp']['opcode']} asking about {details['arp']['dst_proto_ipv4']}.")
    if "icmp" in details:
        parts.append(f"ICMP type {details['icmp']['type']} code {details['icmp']['code']}.")
    return " ".join(parts)


# ---------------------------------------------------------------------------
# Dataset creation
# ---------------------------------------------------------------------------

def build_dataset(
    packet_data: List[Dict],
    llm_url: Optional[str],
    limit: Optional[int] = None,
    max_retries: int = 2,
    retry_delay: float = 2.0,
) -> List[Dict[str, Any]]:
    """Turn tshark JSON into instruction/input/output records."""
    dataset: List[Dict[str, Any]] = []
    packets = packet_data[:limit] if limit else packet_data
    total = len(packets)
    skipped = 0

    for i, packet in enumerate(packets):
        frame_info = packet.get("_source", {}).get("layers", {})
        if not isinstance(frame_info, dict) or not frame_info:
            skipped += 1
            continue
        try:
            details = extract_packet_details(frame_info)
        except Exception as exc:  # noqa: BLE001 - keep going on odd packets
            logger.exception("Failed to extract packet %d: %s", i, exc)
            skipped += 1
            continue

        analysis = None
        if llm_url:
            for attempt in range(max_retries):
                analysis = query_llm(details, llm_url)
                if analysis:
                    break
                logger.warning("Attempt %d failed for frame %s", attempt + 1, details.get("frame_number"))
                time.sleep(retry_delay)
        source = "llm" if analysis else "fallback"
        if not analysis:
            analysis = fallback_analysis(details)

        dataset.append({
            "instruction": "Analyze this network packet data and provide a detailed technical explanation of what's happening.",
            "input": json.dumps(details, indent=2),
            "output": analysis,
            "metadata": {"frame_number": details.get("frame_number"), "analysis_source": source},
        })
        if (i + 1) % 10 == 0 or i + 1 == total:
            logger.info("Processed %d/%d packets", i + 1, total)

    logger.info("Dataset built: %d entries, %d skipped", len(dataset), skipped)
    return dataset


def write_dataset(dataset: List[Dict[str, Any]], out_path: str, jsonl: bool = False) -> None:
    with open(out_path, "w") as f:
        if jsonl:
            for item in dataset:
                f.write(json.dumps(item) + "\n")
        else:
            json.dump(dataset, f, indent=2)
    logger.info("Dataset written to %s (%d entries)", out_path, len(dataset))


def parse_args(argv: Optional[List[str]] = None) -> argparse.Namespace:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("pcap", help="input PCAP/PCAPNG file")
    p.add_argument("-o", "--output", default="llm_enhanced_dataset.json", help="dataset output path")
    p.add_argument("--json-out", default=None, help="where to keep the intermediate tshark JSON (default: <pcap>.json)")
    p.add_argument("--llm-url", default=DEFAULT_LLM_URL, help=f"OpenAI-compatible base URL (default {DEFAULT_LLM_URL})")
    p.add_argument("--model", default=DEFAULT_MODEL, help=f"model id (default {DEFAULT_MODEL})")
    p.add_argument("--no-llm", action="store_true", help="skip LLM analysis; emit deterministic descriptions")
    p.add_argument("--require-llm", action="store_true", help="abort if the LLM server is unreachable")
    p.add_argument("--limit", type=int, default=None, help="only process the first N packets")
    p.add_argument("--jsonl", action="store_true", help="write JSON Lines instead of a JSON array")
    p.add_argument("--hex", action="store_true", help="include raw hex dumps in the tshark JSON (large)")
    p.add_argument("--log-file", default="llm_packet_analyzer.log")
    p.add_argument("-v", "--verbose", action="store_true")
    return p.parse_args(argv)


def main(argv: Optional[List[str]] = None) -> int:
    args = parse_args(argv)
    setup_logging(args.log_file, args.verbose)
    LLM_CONFIG["model"] = args.model

    if not check_tshark_installed():
        return 2
    json_path = args.json_out or f"{os.path.splitext(args.pcap)[0]}.json"
    if not extract_pcap_to_json(args.pcap, json_path, include_hex=args.hex):
        return 1
    with open(json_path) as f:
        packet_data = json.load(f)

    llm_url: Optional[str] = None if args.no_llm else args.llm_url
    if llm_url and not llm_available(llm_url):
        if args.require_llm:
            logger.error("LLM server required but unreachable; aborting.")
            return 3
        logger.warning("LLM unreachable — continuing with deterministic fallback descriptions (use --require-llm to abort).")
        llm_url = None

    dataset = build_dataset(packet_data, llm_url, limit=args.limit)
    write_dataset(dataset, args.output, jsonl=args.jsonl)
    print(f"[✓] {len(dataset)} entries written to {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
