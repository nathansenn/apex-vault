import json

import pytest

from vault import importer
from vault.importer import iter_chats


def write(tmp_path, value):
    path = tmp_path / "conversations.json"
    path.write_text(json.dumps(value), encoding="utf-8-sig")
    return path


def mapped(role, text, **extras):
    return {
        "author": {"role": role},
        "content": {"parts": [text], "content_type": "text"},
        **extras,
    }


def active(*messages):
    nodes = {}
    parent = None
    for i, message in enumerate(messages):
        nodes[str(i)] = {"parent": parent, "message": message}
        parent = str(i)
    return {"title": "Plan", "mapping": nodes, "current_node": parent}


def test_selected_path_only(tmp_path):
    thread = active(None, mapped("user", "Budget?"), mapped("assistant", "£2"))
    thread["mapping"]["old"] = {"parent": "1", "message": mapped("assistant", "£1")}
    thread["mapping"]["ignored"] = {"parent": "ignored", "message": "bad data"}
    assert list(iter_chats(write(tmp_path, [thread]))) == [
        ("Plan", "User: Budget?\n\nAssistant: £2".encode())
    ]


def test_skip_hidden_tools_and_attachments(tmp_path):
    multi = mapped("user", "")
    multi["content"] = {
        "content_type": "multimodal_text",
        "parts": ["A", {"asset_pointer": "private", "text": "hidden"}, "B"],
    }
    code = mapped("assistant", "private")
    code["content"]["content_type"] = "code"
    thread = active(
        mapped("system", "private"),
        mapped("developer", "private"),
        mapped("tool", "private"),
        mapped("user", "private", metadata={"is_visually_hidden_from_conversation": True}),
        mapped("user", "private", metadata={"is_user_system_message": True}),
        mapped("assistant", "private", channel="analysis"),
        mapped("assistant", "private", recipient="tool"),
        mapped("assistant", "private", hidden=True),
        code,
        multi,
        mapped("assistant", "  Fine.\n", channel="final", recipient="all"),
    )
    assert list(iter_chats(write(tmp_path, thread))) == [
        ("Plan", b"User: A\nB\n\nAssistant:   Fine.\n")
    ]


def test_simple_single_list_blank_and_titles(tmp_path):
    chat = {"messages": [{"role": "user", "content": "☀"}]}
    body = "User: ☀".encode()
    assert list(iter_chats(write(tmp_path, chat))) == [("Untitled chat", body)]
    rows = [
        active(),
        active(mapped("tool", "private")),
        active(mapped("user", " \n")),
        {"messages": []},
        {"messages": [{"role": "system", "content": "prompt"}]},
        {**chat, "title": "😀" * 256},
        {**chat, "title": " A\nB "},
    ]
    assert list(iter_chats(write(tmp_path, rows))) == [("😀" * 255, body), ("A B", body)]


def test_simple_visible_turns_only(tmp_path):
    chat = {
        "title": "QA",
        "messages": [
            {"role": "user", "content": "Q"},
            {"role": "assistant", "content": "private", "visible": False},
            {"role": "tool", "content": "private"},
            {"role": "assistant", "content": "A"},
        ],
    }
    assert list(iter_chats(write(tmp_path, chat))) == [("QA", b"User: Q\n\nAssistant: A")]


@pytest.mark.parametrize(
    "bad",
    [
        "private",
        42,
        {},
        {"messages": {}},
        {"messages": ["private"]},
        {"messages": [{"role": "user", "content": 4}]},
        {"messages": [{"role": "user", "content": "\ud800"}]},
        {"mapping": {"a": {"parent": "a"}}, "current_node": "a"},
        {"mapping": {"a": {"parent": "absent"}}, "current_node": "a"},
        {"mapping": {"a": {}}},
        {"mapping": {}, "messages": []},
    ],
)
def test_reject_bad_rows_before_first_result(tmp_path, bad):
    rows = [active(mapped("user", "private")), bad]
    with pytest.raises(ValueError) as exc:
        next(iter_chats(write(tmp_path, rows)))
    assert "private" not in str(exc.value)


def test_bad_file_no_path_or_content_leak(tmp_path):
    path = tmp_path / "private.json"
    for raw in [None, b"private", b"\xff", b"[" * 5000]:
        if raw is not None:
            path.write_bytes(raw)
        with pytest.raises(ValueError) as exc:
            list(iter_chats(path))
        assert "private" not in str(exc.value)


def test_byte_limits_include_formatting_and_unicode(tmp_path, monkeypatch):
    path = write(tmp_path, active(mapped("user", "☀")))
    monkeypatch.setattr(importer, "MAX_BYTES", 9)
    assert list(iter_chats(path))[0][1] == "User: ☀".encode()
    monkeypatch.setattr(importer, "MAX_BYTES", 8)
    with pytest.raises(ValueError, match="16 MiB"):
        list(iter_chats(path))
    monkeypatch.setattr(importer, "MAX_EXPORT_BYTES", path.stat().st_size - 1)
    with pytest.raises(ValueError, match="64 MiB"):
        list(iter_chats(path))


@pytest.mark.parametrize(
    "raw",
    [
        b'[{"messages":[]},]',
        b'[{"messages":[]}{}]',
        b'[{"messages":[]}',
        b'{"messages":[]} extra',
        b"[] []",
        b"[",
    ],
)
def test_incomplete_or_concatenated_json_rejected(raw):
    with pytest.raises(ValueError):
        importer.parse_chats("export.json", raw)


def test_pretty_printed_array_and_empty_array(monkeypatch):
    rows = [{"messages": [{"role": "user", "content": value}]} for value in ("a", "b")]
    data = (" \r\n" + json.dumps(rows, indent=2) + "\t").encode()
    assert importer.parse_chats("export.json", b" \n[ ]  ") == []
    assert [body for _, body in importer.parse_chats("export.json", data)] == [
        b"User: a",
        b"User: b",
    ]
    monkeypatch.setattr(importer, "MAX_CHATS", 1)
    with pytest.raises(ValueError):
        importer.parse_chats("export.json", data)
