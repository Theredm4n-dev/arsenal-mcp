import pytest

from arsenal_mcp.catalog import CatalogError, ToolSpec, load_catalog


def test_builtin_catalog_loads_and_every_entry_is_valid():
    catalog = load_catalog()
    assert {"nmap", "ffuf", "nuclei", "sqlmap"} <= set(catalog)
    for spec in catalog.values():
        assert "{args}" in spec.argv and spec.description


def test_build_appends_args_after_defaults():
    spec = load_catalog()["nmap"]
    assert spec.build("10.0.0.1", "-p 80,443") == [
        "nmap", "-sV", "-T3", "-p", "80,443", "10.0.0.1",
    ]


def test_build_replace_defaults():
    spec = load_catalog()["nmap"]
    assert spec.build("10.0.0.1", "-sn", replace_defaults=True) == ["nmap", "-sn", "10.0.0.1"]


def test_build_requires_target_when_template_uses_one():
    with pytest.raises(ValueError):
        load_catalog()["ffuf"].build("  ")


def test_build_keeps_target_as_single_argument():
    spec = ToolSpec(name="t", description="d", argv=("tool", "-u", "{target}", "{args}"))
    assert spec.build("http://x/?a=1 b") == ["tool", "-u", "http://x/?a=1 b"]


def test_user_file_overrides_adds_and_disables(tmp_path):
    user = tmp_path / "tools.toml"
    user.write_text(
        '[nmap]\ndefault_args = "-sV -T2 -Pn"\n\n'
        '[dalfox]\ndescription = "XSS"\nargv = ["dalfox", "url", "{target}", "{args}"]\n\n'
        "[hydra]\nenabled = false\n"
    )
    catalog = load_catalog(user)
    assert catalog["nmap"].default_args == "-sV -T2 -Pn"
    assert catalog["nmap"].argv == ("nmap", "{args}", "{target}")  # inherited
    assert catalog["dalfox"].build("http://x") == ["dalfox", "url", "http://x"]
    assert "hydra" not in catalog


@pytest.mark.parametrize(
    "toml, message",
    [
        ('[Bad-Name]\ndescription = "x"\nargv = ["a", "{args}"]\n', "invalid tool name"),
        ('[run]\ndescription = "x"\nargv = ["a", "{args}"]\n', "reserved"),
        ('[foo]\ndescription = "x"\nargv = ["a"]\n', "{args}"),
        ('[foo]\nargv = ["a", "{args}"]\n', "description"),
        ("[foo\n", "line 1"),
    ],
)
def test_invalid_user_entries_are_rejected(tmp_path, toml, message):
    user = tmp_path / "tools.toml"
    user.write_text(toml)
    with pytest.raises(CatalogError) as err:
        load_catalog(user)
    assert message in str(err.value)
