"""핸들로 읽는 파일의 범위와 크기를 제한합니다."""

from __future__ import annotations

import re
from itertools import islice
from pathlib import Path

from agent_firewall.handles import HandleTooLarge
from agent_firewall.i18n import tr


def read_text(
    path: Path, *, offset: int | None = None, limit: int | None = None,
    pages: str | None = None, max_chars: int = 1_000_000,
) -> str:
    if (offset is not None and (type(offset) is not int or offset < 0)) or (
        limit is not None and (type(limit) is not int or limit <= 0)
    ):
        raise ValueError(tr("Invalid line range.", "줄 범위가 올바르지 않습니다."))
    if pages is not None and path.suffix.lower() != ".pdf":
        raise ValueError(tr("Only PDFs support pages.", "PDF에만 pages를 지정할 수 있습니다."))
    if path.suffix.lower() == ".pdf":
        try:
            from pypdf import PdfReader

            reader = PdfReader(str(path))
            count = len(reader.pages)
        except Exception:
            reader = None
        if reader is not None:
            start, end = 1, count
            if pages is not None:
                match = re.fullmatch(r"([1-9][0-9]*)(?:-([1-9][0-9]*))?", pages) if isinstance(pages, str) else None
                if not match:
                    raise ValueError(tr("Expected pages like 2 or 1-3.", "pages는 2 또는 1-3 형태여야 합니다."))
                start, end = int(match[1]), int(match[2] or match[1])
                if not 1 <= start <= end <= count:
                    raise ValueError(tr("Invalid PDF page range.", "PDF 페이지 범위가 올바르지 않습니다."))
            chunks: list[str] = []
            length = 0
            for index in range(start - 1, end):
                chunk = (reader.pages[index].extract_text() or "").strip()
                length += len(chunk) + (2 if chunks else 0)
                if length > max_chars:
                    raise HandleTooLarge(max_chars)
                chunks.append(chunk)
            text = "\n\n".join(chunks).strip()
            if text:
                if offset is not None or limit is not None:
                    first = max(0, (offset or 1) - 1)
                    return "".join(text.splitlines(keepends=True)[first:None if limit is None else first + limit])
                return text
        if pages is not None:
            raise ValueError(tr("No readable text in those PDF pages.", "해당 PDF 페이지에서 텍스트를 읽을 수 없습니다."))
    # 일반 파일은 요청한 줄만 보관합니다. 범위가 없는 손상된 PDF는 종전처럼 원본을 디코딩합니다.
    with path.open(encoding="utf-8", errors="replace", newline="") as stream:
        if offset is None and limit is None:
            text = stream.read(max_chars + 1)
        else:
            start = max(0, (offset or 1) - 1)
            selected = islice(stream, start, None if limit is None else start + limit)
            lines: list[str] = []
            length = 0
            for line in selected:
                length += len(line)
                if length > max_chars:
                    raise HandleTooLarge(max_chars)
                lines.append(line)
            text = "".join(lines)
    if len(text) > max_chars:
        raise HandleTooLarge(max_chars)
    return text
