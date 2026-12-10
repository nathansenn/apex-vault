import pytest

from vault.indexing import MAX_BYTES, MAX_TERMS, index_words, query_words, tokenize


def test_unicode_whole_words():
    assert list(tokenize("Ｆｉｌｅ＿v2 / Straße, cafe\u0301 😀 ２０２６! 中文")) == [
        "file",
        "v2",
        "strasse",
        "café",
        "2026",
        "中文",
    ]
    assert query_words("Straße STRASSE ＳＴＲＡＳＳＥ ㍍") == ["strasse", "メートル"]


def test_query_limits_count_distinct_words():
    assert query_words("123 234 345 456 567 678 789 890 123")[-1] == "890"
    assert query_words("a" * 512) == ["a" * 512]
    for query in ["", "...🤖 !", "1 2 3 4 5 6 7 8 9", "a" * 513]:
        with pytest.raises(ValueError):
            query_words(query)


@pytest.mark.parametrize("kind", ["chat", "file"])
def test_title_first_deduplication_and_utf8(kind):
    assert index_words("Résumé 2.md", "2\tHELLO\r\nrésumé hello".encode(), kind) == (
        ["résumé", "2", "md", "hello"],
        "text",
    )
    assert index_words("Empty", b"", kind) == (["empty"], "text")


@pytest.mark.parametrize("bad", [b"\x00", b"\xff", b"\x7f", b"\xc2\x80"])
def test_binary_anywhere_is_title_only(bad):
    assert index_words("Map.glb", b"secret " * 9000 + bad, "file") == (
        ["map", "glb"],
        "title",
    )


def test_bad_chat_oversize_and_kind_are_rejected():
    with pytest.raises(ValueError):
        index_words("bad", b"\xff", "chat")
    with pytest.raises(ValueError):
        index_words("wrong", b"", "other")
    with pytest.raises(ValueError):
        index_words("large", b"a" * (MAX_BYTES + 1), "file")


def test_scope_changes_only_on_distinct_overflow():
    body = " ".join(str(i) for i in range(MAX_TERMS - 1)).encode()
    words, scope = index_words("title", body + b" title 3", "file")
    assert len(words) == MAX_TERMS and scope == "text"
    assert index_words("title", body + b" extra", "file") == (words, "partial")


def test_block_boundaries_preserve_word_identity():
    for word, expected in [("e\u0301", "é"), ("\u1100\u1161", "가"), ("abc", "abc")]:
        text = " " * 8191 + word
        assert list(tokenize(text)) == [expected]
    assert list(tokenize("a" * 8192 + " end")) == ["a" * 8192, "end"]


def test_long_run_never_adds_a_false_prefix_or_suffix():
    body = b"first " + b"x" * (MAX_BYTES - 11) + b" last"
    assert index_words("log", body, "file") == (["log", "first", "last"], "partial")
    assert list(tokenize("start " + "x" * 40000 + " end")) == ["start", "end"]


def test_distinct_term_character_budget():
    body = " ".join(f"{i:04d}" + "a" * 4092 for i in range(513)).encode()
    words, scope = index_words("", body, "file")
    assert len(words) == 512 and scope == "partial"


def test_pathological_combining_marks_report_partial():
    assert index_words("title", ("a" + "\u0300" * 10000).encode(), "chat") == (
        ["title"],
        "partial",
    )
