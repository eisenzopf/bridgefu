"""A disposable Connect IVR whose only digit evidence is StoredCustomerInput."""

import re


def validate(settings):
    digits = settings["digits"]
    if not isinstance(digits, str) or not re.fullmatch(r"[0-9]{2,18}", digits):
        raise ValueError(
            "Use 2-18 synthetic numeric digits, including leading zeros if desired"
        )
    if settings.get("terminator", "#") not in ("#", "*"):
        raise ValueError("Choose # or * as terminator")
    for key in ("stage_attribute", "digits_attribute", "result_attribute"):
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", settings[key]):
            raise ValueError("Invalid test attribute name")
    if (
        len(
            {
                settings[k]
                for k in ("stage_attribute", "digits_attribute", "result_attribute")
            }
        )
        != 3
    ):
        raise ValueError("Use distinct test attribute names")
    return settings


def build(settings):
    s = validate(settings)
    stage, digits, result = (
        s[k] for k in ("stage_attribute", "digits_attribute", "result_attribute")
    )

    def action(name, kind, params, next_action=None, errors=True):
        transitions = {} if next_action is None else {"NextAction": next_action}
        if errors:
            transitions["Errors"] = [
                {"ErrorType": "NoMatchingError", "NextAction": "error"}
            ]
        return {
            "Identifier": name,
            "Type": kind,
            "Parameters": params,
            "Transitions": transitions,
        }

    def attributes(name, values, next_action):
        return action(
            name,
            "UpdateContactAttributes",
            {"Attributes": values, "TargetContact": "Current"},
            next_action,
        )

    actions = [
        attributes("ready", {stage: "collecting"}, "collect"),
        action(
            "collect",
            "GetParticipantInput",
            {
                "Text": "Please enter the test digits, followed by the terminating key.",
                "InputTimeLimitSeconds": "45",
                "StoreInput": "True",
                "InputValidation": {
                    "CustomValidation": {"MaximumLength": str(len(s["digits"]) + 1)}
                },
                "DTMFConfiguration": {
                    "InputTerminationSequence": s.get("terminator", "#"),
                    "DisableCancelKey": "True",
                    "InterdigitTimeLimitSeconds": "5",
                },
            },
            "record",
        ),
        attributes(
            "record", {digits: "$.StoredCustomerInput", stage: "collected"}, "compare"
        ),
        action(
            "compare",
            "Compare",
            {"ComparisonValue": "$.StoredCustomerInput"},
            "mismatch",
        ),
        attributes("match", {result: "match", stage: "finished"}, "hold"),
        attributes("mismatch", {result: "mismatch", stage: "finished"}, "hold"),
        attributes("error", {result: "error", stage: "finished"}, "hold"),
        action(
            "hold",
            "GetParticipantInput",
            {
                "Text": "Test complete. Please remain on the line.",
                "InputTimeLimitSeconds": "60",
                "StoreInput": "False",
            },
            "disconnect",
            False,
        ),
        action("disconnect", "DisconnectParticipant", {}, None, False),
    ]
    actions[3]["Transitions"]["Conditions"] = [
        {
            "NextAction": "match",
            "Condition": {"Operator": "Equals", "Operands": [s["digits"]]},
        }
    ]
    actions[3]["Transitions"]["Errors"] = [
        {"ErrorType": "NoMatchingCondition", "NextAction": "mismatch"}
    ]
    actions[6]["Transitions"]["Errors"][0]["NextAction"] = "disconnect"
    actions[7]["Transitions"]["Errors"] = [
        {"ErrorType": "NoMatchingError", "NextAction": "disconnect"},
        {"ErrorType": "NoMatchingCondition", "NextAction": "disconnect"},
        {"ErrorType": "InputTimeLimitExceeded", "NextAction": "disconnect"},
    ]
    return {"Version": "2019-10-30", "StartAction": "ready", "Actions": actions}


def mismatching_digits(settings):
    digits = validate(settings)["digits"]
    return digits[:-1] + str((int(digits[-1]) + 1) % 10)


def evaluate(settings, attributes, *, negative=False, no_input=False):
    s = validate(settings)
    actual = attributes.get(s["digits_attribute"])
    result = attributes.get(s["result_attribute"])
    exact = isinstance(actual, str) and actual == s["digits"]
    terminal = attributes.get(s["stage_attribute"]) == "finished"
    expected_input = (
        "Timeout" if no_input else mismatching_digits(s) if negative else s["digits"]
    )
    expected_branch = "mismatch" if negative or no_input else "match"
    return {
        "flow_finished": terminal,
        "stored_input_present": actual is not None,
        "stored_digit_count": (
            len(actual) if isinstance(actual, str) and actual.isdigit() else 0
        ),
        "exact_sequence_match": exact,
        "ivr_branch": result,
        "negative_control": negative,
        "no_input_control": no_input,
        "passed": terminal and actual == expected_input and result == expected_branch,
    }
