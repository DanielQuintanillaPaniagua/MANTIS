"""Envelope handling for API responses and ownership field mappings."""

import pytest

from mantis.analysis.payloads import unwrap_list, unwrap_object
from mantis.core.config import MantisConfig
from mantis.core.ownership import parse_ownership_field

# ---------------------------------------------------------------- unwrap_object


def test_object_with_the_field_at_top_level_is_returned_as_is():
    data = {"username": "alice", "email": "a@x"}
    assert unwrap_object(data, ["username"]) is data


def test_object_inside_a_data_envelope():
    data = {"data": {"admin": False, "username": "alice"}, "status": "success"}
    assert unwrap_object(data, ["username"]) == {"admin": False, "username": "alice"}


def test_ambiguous_envelope_returns_original():
    data = {"a": {"username": "x"}, "b": {"username": "y"}}
    assert unwrap_object(data, ["username"]) is data


def test_object_without_fields_returns_original():
    data = {"foo": 1}
    assert unwrap_object(data, ["username"]) is data


@pytest.mark.parametrize("data", [None, [], "text", 3])
def test_non_dict_object_is_none(data):
    assert unwrap_object(data, ["username"]) is None


# ---------------------------------------------------------------- unwrap_list


def test_bare_list():
    assert unwrap_list([{"id": 1}]) == [{"id": 1}]


def test_single_list_value_is_unwrapped():
    data = {"Books": [{"book_title": "a"}]}
    assert unwrap_list(data) == [{"book_title": "a"}]


@pytest.mark.parametrize("key", ["data", "items", "results", "records"])
def test_known_envelope_keys(key):
    assert unwrap_list({key: [1, 2], "other": [3]}) == [1, 2]


def test_nested_data_items():
    assert unwrap_list({"data": {"items": [1, 2]}}) == [1, 2]


def test_two_unrelated_lists_are_ambiguous():
    assert unwrap_list({"a": [1], "b": [2]}) is None


def test_deeply_nested_json_is_not_walked():
    deep: dict = {"data": [1]}
    for _ in range(50):
        deep = {"data": deep}
    assert unwrap_list(deep) is None


@pytest.mark.parametrize("data", [None, "x", 3, {}])
def test_unlistable_values(data):
    assert unwrap_list(data) is None


# ---------------------------------------------------------------- ownership fields


@pytest.mark.parametrize(
    ("entry", "expected"),
    [
        ("branch_id", ("branch_id", "branch_id")),
        ("user=username", ("user", "username")),
        (" user = username ", ("user", "username")),
        ("user=", ("user", "user")),
    ],
)
def test_parse_ownership_field(entry, expected):
    assert parse_ownership_field(entry) == expected


@pytest.mark.parametrize("entry", ["", "=username", "a=b=c", "us er=name"])
def test_invalid_ownership_field(entry):
    with pytest.raises(ValueError):
        parse_ownership_field(entry)


def test_config_validates_ownership_fields():
    assert MantisConfig(ownership_fields=("user=username",)).ownership_fields == ("user=username",)
    with pytest.raises(ValueError):
        MantisConfig(ownership_fields=("a=b=c",))
