# LLM Packet Analyzer

![Python](https://img.shields.io/badge/Python-3.9%2B-3776AB?logo=python&logoColor=white)
![Wireshark](https://img.shields.io/badge/tshark-4.x-1679A7?logo=wireshark&logoColor=white)
![LLM](https://img.shields.io/badge/LLM-LM%20Studio%20%7C%20any%20OpenAI--compatible-8A2BE2)
![Tests](https://img.shields.io/badge/tests-10%20passing-brightgreen)
![License](https://img.shields.io/badge/License-MIT-yellow)

Convert PCAP captures into a **structured, LLM-annotated training dataset** for
fine-tuning or instructing local models on packet analysis, anomaly detection
and security triage. Works with LM Studio, Ollama, vLLM or any
OpenAI-compatible endpoint — and still produces a useful dataset **without any
LLM** at all.

## How it works

```mermaid
flowchart LR
    P[(capture.pcap)] -->|tshark -T json -V| J[tshark JSON]
    J --> X[extract_packet_details<br/>Ethernet · IPv4/6 · TCP · UDP · ICMP<br/>ARP · DNS · HTTP · DHCP]
    X --> D{LLM<br/>reachable?}
    D -- yes --> L[OpenAI-compatible<br/>/chat/completions]
    D -- "no / --no-llm" --> F[deterministic<br/>fallback summary]
    L --> O[(dataset.json / .jsonl<br/>instruction · input · output)]
    F --> O
```

Each record looks like:

```json
{
  "instruction": "Analyze this network packet data and provide a detailed technical explanation of what's happening.",
  "input": "{ \"frame_number\": \"4\", \"tcp\": { \"flags_decoded\": { \"syn\": \"1\", ... } } ... }",
  "output": "This packet is the first step of a TCP three-way handshake ...",
  "metadata": { "frame_number": "4", "analysis_source": "llm" }
}
```

## Quick start

```bash
pip install -r requirements.txt            # just `requests`
# tshark must be on PATH (part of Wireshark)

python pcap_to_json.py capture.pcap                    # LM Studio at http://localhost:1234/v1
python pcap_to_json.py capture.pcap --no-llm           # structured dataset, no model needed
python pcap_to_json.py capture.pcap --limit 100 --jsonl -o train.jsonl
python pcap_to_json.py capture.pcap --llm-url http://10.0.0.5:11434/v1 --model llama3
```

| Option | Purpose |
|--------|---------|
| `-o, --output` | dataset path (default `llm_enhanced_dataset.json`) |
| `--llm-url` / `LM_STUDIO_URL` | OpenAI-compatible base URL |
| `--model` / `LLM_MODEL` | model id to request |
| `--no-llm` | skip the model; emit deterministic per-packet summaries |
| `--require-llm` | abort instead of falling back when the server is unreachable |
| `--limit N` | process only the first N packets |
| `--jsonl` | write JSON Lines |
| `--hex` | keep raw hex dumps in the intermediate tshark JSON |

## Protocol coverage

```mermaid
mindmap
  root((packet))
    L2
      Ethernet
      ARP
    L3
      IPv4
      IPv6
      ICMP
    L4
      TCP ·flags decoded·
      UDP
    L7
      DNS ·queries & answers·
      HTTP ·request & response·
      DHCP / DHCPv6
```

## Development

```bash
pip install -r requirements-dev.txt
pytest                      # unit tests on a saved tshark fixture + e2e test if tshark is present
```

`samples/sample.pcap` (ARP, DNS, TCP handshake, HTTP, ICMP) is generated with
scapy and used by the end-to-end test.

## Changelog (this release)

- CLI with arguments and environment overrides — no more editing the script.
- Default LLM endpoint is `localhost`, matching the docs; any OpenAI-compatible
  server works.
- **Fixed TCP flag decoding** for tshark 4.x (flags are hex, bits live in
  `tcp.flags_tree`); every flag previously decoded as `0`.
- **Fixed HTTP method/URI/status extraction** for tshark 4.x nested output.
- No longer aborts when the LLM is down; records are tagged with
  `analysis_source` so you can filter.
- JSONL output, `--limit`, tests, CI.
