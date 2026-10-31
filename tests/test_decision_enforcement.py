"""Decision classification vs enforcement action metadata contracts."""

import pytest

from traceguard.models import (
    Decision,
    control_action,
    decision_code,
    enforcement_action,
)


@pytest.mark.parametrize(
    ("decision", "code", "action", "expected_control_action"),
    [
        (Decision.ALLOW, 0, "forward", "allow"),
        (Decision.BLOCK, 1, "block", "block"),
        (Decision.ASK, 2, "block", "block"),
    ],
)
def test_decision_metadata(decision, code, action, expected_control_action):
    assert decision_code(decision) == code
    assert enforcement_action(decision) == action
    assert control_action(decision) == expected_control_action


def test_decision_enum_remains_three_way():
    assert len(Decision) == 3
    assert Decision.ALLOW.value == "allow"
    assert Decision.BLOCK.value == "block"
    assert Decision.ASK.value == "ask_user"
