from arsenal_mcp.output import cap, clean, excerpt, read_chunk


def test_clean_strips_ansi_colors_and_osc():
    assert clean("\x1b[1;31mred\x1b[0m \x1b]0;title\x07ok") == "red ok"


def test_clean_keeps_final_state_of_progress_redraws():
    assert clean("10%\r50%\r100%\ndone") == "100%\ndone"


def test_clean_handles_crlf_and_control_chars():
    assert clean("a\r\nb\x07\tc\r\n") == "a\nb\tc\n"


def test_cap_keeps_head_and_tail():
    text, cut = cap("A" * 100 + "Z" * 100, 40)
    assert cut is True
    assert text.startswith("A" * 10) and text.endswith("Z" * 30)


def test_cap_noop_when_short_or_disabled():
    assert cap("short", 100) == ("short", False)
    assert cap("x" * 500, 0) == ("x" * 500, False)


def test_excerpt_of_missing_file_is_empty(tmp_path):
    assert excerpt(tmp_path / "nope.log", 100) == ("", False)


def test_excerpt_large_file_reads_head_and_tail(tmp_path):
    log = tmp_path / "big.log"
    log.write_text("".join(f"line {i}\n" for i in range(100000)))
    text, cut = excerpt(log, 500)
    assert cut is True
    assert text.startswith("line 0") and text.rstrip().endswith("line 99999")


def test_read_chunk_pages_through_file(tmp_path):
    log = tmp_path / "out.log"
    log.write_bytes(b"abcdefghij")
    first = read_chunk(log, 0, 4)
    assert first["text"] == "abcd" and first["next_offset"] == 4 and not first["eof"]
    last = read_chunk(log, 8, 4)
    assert last["text"] == "ij" and last["eof"]
