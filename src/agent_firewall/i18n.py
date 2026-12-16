"""사용자와 에이전트에게 보이는 메시지의 언어(05_결정기록 D30).

설정의 `language`(en, ko)로 정하고 기본은 en입니다. 프로세스 하나가 설정 하나를 쓰므로 전역 값으로 둡니다.
메시지는 `tr("English", "한국어")`처럼 두 언어를 나란히 적습니다.
"""

from __future__ import annotations

LANGUAGES = ("en", "ko")
_language = "en"


def set_language(language: str) -> None:
    global _language
    if language not in LANGUAGES:
        raise ValueError(f"language must be one of {', '.join(LANGUAGES)}: {language!r}")
    _language = language


def get_language() -> str:
    return _language


def tr(en: str, ko: str) -> str:
    return ko if _language == "ko" else en
