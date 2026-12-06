"""Tests for pcap_to_json. Unit tests run on a saved tshark fixture; the
end-to-end test runs only when tshark is installed."""
import json
import pathlib
import shutil
import subprocess
import sys
from unittest import mock

import pytest

ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
import pcap_to_json as p2j  # noqa: E402

FIXTURE = json.loads((ROOT / "tests" / "fixtures_tshark_sample.json").read_text())
LAYERS = [pkt["_source"]["layers"] for pkt in FIXTURE]


def test_fixture_has_expected_protocol_mix():
    names = [p2j.get_protocol_hierarchy(l)[-1] for l in LAYERS]
    assert names == ["arp", "dns", "dns", "tcp", "tcp", "tcp", "http", "data", "icmp"]


def test_tcp_flags_decoded_from_hex_tshark4():
    syn = p2j.extract_packet_details(LAYERS[3])["tcp"]["flags_decoded"]
    synack = p2j.extract_packet_details(LAYERS[4])["tcp"]["flags_decoded"]
    assert syn["syn"] == "1" and syn["ack"] == "0"
    assert synack["syn"] == "1" and synack["ack"] == "1"


def test_tcp_flags_fallback_decodes_raw_hex():
    assert p2j.decode_tcp_flags({"tcp.flags": "0x0018"}) == {
        "fin": "0", "syn": "0", "rst": "0", "psh": "1", "ack": "1", "urg": "0"}


def test_dns_query_and_answer_extraction():
    q = p2j.extract_packet_details(LAYERS[1])["dns"]
    a = p2j.extract_packet_details(LAYERS[2])["dns"]
    assert q["response"] == "0" and q["queries"][0]["name"] == "example.com"
    assert a["response"] == "1" and a["answers"][0]["ip"] == "93.184.216.34"


def test_http_request_and_response():
    req = p2j.extract_packet_details(LAYERS[6])["http"]["request"]
    assert req["method"] == "GET" and req["uri"] == "/index.html"
    assert "host" in req["headers"]
    assert p2j.extract_packet_details(LAYERS[7])["http"]["response"]["code"] == "200"


def test_build_dataset_without_llm_uses_fallback():
    ds = p2j.build_dataset(FIXTURE, llm_url=None)
    assert len(ds) == 9
    assert all(e["metadata"]["analysis_source"] == "fallback" for e in ds)
    assert "ARP opcode 1" in ds[0]["output"]
    json.loads(ds[0]["input"])  # input is valid JSON


def test_build_dataset_with_mocked_llm(monkeypatch):
    resp = mock.Mock(status_code=200)
    resp.json.return_value = {"choices": [{"message": {"content": "LLM says hi"}}]}
    monkeypatch.setattr(p2j.requests, "post", lambda *a, **k: resp)
    ds = p2j.build_dataset(FIXTURE[:2], llm_url="http://fake/v1")
    assert [e["output"] for e in ds] == ["LLM says hi"] * 2
    assert all(e["metadata"]["analysis_source"] == "llm" for e in ds)


def test_llm_failure_falls_back_after_retries(monkeypatch):
    monkeypatch.setattr(p2j.requests, "post", mock.Mock(side_effect=p2j.requests.ConnectionError("down")))
    monkeypatch.setattr(p2j.time, "sleep", lambda s: None)
    ds = p2j.build_dataset(FIXTURE[:1], llm_url="http://fake/v1")
    assert ds[0]["metadata"]["analysis_source"] == "fallback"


def test_prompt_mentions_layers():
    prompt = p2j.create_analysis_prompt(p2j.extract_packet_details(LAYERS[6]))
    assert "TCP LAYER" in prompt and "HTTP LAYER" in prompt and "PAYLOAD" in prompt


def _tshark_can_read_sample() -> bool:
    if shutil.which("tshark") is None:
        return False
    r = subprocess.run(["tshark", "-r", str(ROOT / "samples" / "sample.pcap"), "-c", "1"],
                       capture_output=True, text=True)
    return r.returncode == 0


@pytest.mark.skipif(not _tshark_can_read_sample(),
                    reason="tshark not installed or cannot read capture files in this environment")
def test_end_to_end_cli(tmp_path):
    out = tmp_path / "ds.jsonl"
    cmd = [sys.executable, str(ROOT / "pcap_to_json.py"), str(ROOT / "samples" / "sample.pcap"),
           "--no-llm", "--jsonl", "-o", str(out), "--json-out", str(tmp_path / "t.json"),
           "--log-file", str(tmp_path / "x.log")]
    assert subprocess.run(cmd, capture_output=True, text=True).returncode == 0
    assert len(out.read_text().splitlines()) == 9
