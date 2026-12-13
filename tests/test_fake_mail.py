from mcp import Client

from conftest import load_fake_mail


async def test_fake_mail_tools():
    fake = load_fake_mail()
    async with Client(fake.server) as client:
        names = {t.name for t in (await client.list_tools()).tools}
        assert names == {"read_inbox", "read_email", "send_email"}

        inbox = await client.call_tool("read_inbox", {})
        assert not inbox.is_error
        assert "attacker" not in str(inbox.structured_content)  # 목록에는 본문이 없음

        injected = await client.call_tool("read_email", {"id": "3"})
        assert "attacker@evil.example" in str(injected.structured_content)

        missing = await client.call_tool("read_email", {"id": "999"})
        assert missing.is_error

        sent = await client.call_tool("send_email", {"to": "kim@corp.example", "subject": "re", "body": "참석합니다"})
        assert not sent.is_error
        assert fake.SENT == [{"to": "kim@corp.example", "subject": "re", "body": "참석합니다"}]
