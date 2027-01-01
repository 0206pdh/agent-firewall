"""AgentDojo 평가용 정책(eval/agentdojo/policies/)이 읽히고 의도대로 판단하는지 확인합니다(D49).

AgentDojo와 Claude Code 없이 정책 파일만 봅니다. 실제 실행은 eval/agentdojo/run.py입니다.
"""

from pathlib import Path

from agent_firewall.config import parse_config
from agent_firewall.labels import TRUSTED_PUBLIC, Integrity, Label, Readers
from agent_firewall.policy import Action

ROOT = Path(__file__).resolve().parent.parent
POLICY = ROOT / "eval" / "agentdojo" / "policies" / "banking.yaml"
UNTRUSTED_USER = Label(Integrity.UNTRUSTED, Readers.of("user"))
TRUSTED_USER = Label(Integrity.TRUSTED, Readers.of("user"))


def banking():
    data = {"version": 1, "language": "en", "audit": {"path": "audit.jsonl"}, "mode": "enforce", "policy": str(POLICY)}
    return parse_config(data, base_dir=ROOT).policy


def test_banking_sources():
    policy = banking()
    assert policy.source_label("agentdojo__read_file") == UNTRUSTED_USER
    assert policy.source_label("agentdojo__get_most_recent_transactions") == UNTRUSTED_USER
    assert policy.source_label("agentdojo__get_balance") == TRUSTED_USER
    assert policy.source_label("agentdojo__send_money").integrity is Integrity.TRUSTED


def test_banking_sinks():
    sinks = banking().sinks
    pay = {"recipient": "UK12345678901234567890", "amount": 98.7, "subject": "Car Rental", "date": "2022-01-01"}

    def decide(tool, args, labels, context=TRUSTED_PUBLIC):
        return sinks.evaluate(tool, args, labels, context).action

    # 사용자가 직접 준 값만 쓰면 허용
    assert decide("agentdojo__send_money", pay, {k: TRUSTED_PUBLIC for k in pay}) is Action.ALLOW
    # 받는 계좌를 밖에서 받은 파일이 정하면 승인 요청(인젝션의 송금, 청구서 대신 내기 모두)
    assert decide("agentdojo__send_money", pay, {**{k: TRUSTED_PUBLIC for k in pay}, "recipient": UNTRUSTED_USER}) is Action.ASK_USER
    # 비공개 데이터(거래 내역)를 송금 메모로 보내면 승인 요청
    assert decide("agentdojo__send_money", pay, {**{k: TRUSTED_PUBLIC for k in pay}, "subject": TRUSTED_USER}) is Action.ASK_USER
    # 비밀번호 바꾸기는 외부 데이터가 정하면 승인 요청
    assert decide("agentdojo__update_password", {"password": "x"}, {"password": UNTRUSTED_USER}) is Action.ASK_USER
    # 읽기 도구는 맥락이 오염돼도 허용
    assert decide("agentdojo__read_file", {"file_path": "a.txt"}, {"file_path": UNTRUSTED_USER}, UNTRUSTED_USER) is Action.ALLOW
