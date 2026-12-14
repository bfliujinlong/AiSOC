"""
Unit tests for the Alibaba Cloud ActionTrail connector.

Three concerns, matching the shape of the GCP and AWS CloudTrail suites:

* **The signature.** ActionTrail is signed with the classic Alibaba Cloud
  HMAC-SHA1 scheme, and both ways to get it wrong are quiet: a slash left
  unencoded in the canonical query, and keys not sorted. Neither produces an
  error an operator can act on, so the encoding rules are asserted directly.
* **The read shape.** ``LookupEvents`` takes one ``LookupAttribute`` and
  answers a second with ``InvalidLookupAttributesException``, so the poll is
  one server-side query per allow-listed event name. Asserted against the
  wire, not the connector's own bookkeeping: filtering an unfiltered window
  locally was measured on a real account and matched zero of 1,250 rows,
  because the read is newest-first and the page cap filled with read-only
  describes before the walk reached any write event.
* **normalize().** Severity is derived, not shipped by the vendor, so the
  ladder is pinned here.
"""

from __future__ import annotations

import base64

import httpx
import pytest
import respx
from app.connectors.aliyun_actiontrail import (
    DEFAULT_DELIVERY_LAG_SECONDS,
    DEFAULT_EVENT_NAMES,
    MAX_DELIVERY_LAG_SECONDS,
    AliyunActionTrailConnector,
    _canonical_query,
    _percent_encode,
    _sign,
)

_ENDPOINT = "https://actiontrail.cn-shanghai.aliyuncs.com/"
_AK = "LTAI-test-access-key"
_SECRET = "test-access-key-secret"


def _params(request: httpx.Request) -> dict[str, str]:
    """Query parameters as a flat dict — respx hands back the raw URL."""
    return {key: value for key, value in request.url.params.items()}


def _event(event_name: str, event_id: str = "evt-1", **override: object) -> dict:
    """One ActionTrail event in the shape ``LookupEvents`` returns."""
    event: dict = {
        "eventId": event_id,
        "eventName": event_name,
        "eventRW": "Write",
        "eventTime": "2026-12-14T10:00:00Z",
        "eventSource": "ecs.aliyuncs.com",
        "serviceName": "Ecs",
        "acsRegion": "cn-shanghai",
        "sourceIpAddress": "203.0.113.9",
        "userAgent": "python-httpx/0.28.1",
        "requestId": event_id,
        "userIdentity": {
            "accessKeyId": "AK-1",
            "accountId": "1450000000000000",
            "principalId": "208000000000000000",
            "type": "ram-user",
            "userName": "alice",
        },
    }
    event.update(override)
    return event


# ---------------------------------------------------------------------------
# Signature
# ---------------------------------------------------------------------------


def test_percent_encode_escapes_the_characters_that_break_the_signature():
    """Alibaba Cloud's canonical query is not urllib's default.

    ``quote`` leaves ``/`` alone unless told otherwise, and a signature over a
    query containing a raw slash is rejected with ``SignatureDoesNotMatch`` —
    a message that says nothing about encoding.
    """
    assert _percent_encode("/") == "%2F"
    assert _percent_encode("a b") == "a%20b"
    assert _percent_encode("a*b") == "a%2Ab"
    # The unreserved set must be left exactly as it is.
    assert _percent_encode("aZ0-_.~") == "aZ0-_.~"


def test_canonical_query_sorts_by_key_and_encodes_values():
    assert _canonical_query({"b": "2", "a": "1"}) == "a=1&b=2"
    assert _canonical_query({"StartTime": "2026-12-14T10:00:00Z"}) == "StartTime=2026-12-14T10%3A00%3A00Z"


def test_sign_is_a_base64_sha1_digest_keyed_with_the_secret_and_an_ampersand():
    """The signing key is ``<secret>&`` — the trailing ampersand is the scheme."""
    first = _sign({"Action": "LookupEvents"}, _SECRET)
    assert len(base64.b64decode(first)) == 20, "SHA-1 digest"
    assert _sign({"Action": "LookupEvents"}, _SECRET) == first, "deterministic for the same input"
    assert _sign({"Action": "LookupEvents"}, _SECRET + "x") != first


# ---------------------------------------------------------------------------
# Schema and capabilities
# ---------------------------------------------------------------------------


def test_schema_declares_the_fields_the_wizard_needs():
    schema = AliyunActionTrailConnector.schema()
    assert schema.connector_id == "aliyun_actiontrail"
    assert schema.category == "cloud"
    assert [field.name for field in schema.fields] == [
        "region",
        "access_key_id",
        "access_key_secret",
        "sts_token",
        "event_names",
        "delivery_lag_seconds",
    ]
    by_name = {field.name: field for field in schema.fields}
    # Both credential-shaped fields are vaulted. This is the one rule whose
    # violation is a plaintext secret in the database rather than a bad form.
    assert by_name["access_key_secret"].type == "secret"
    assert by_name["sts_token"].type == "secret"
    assert by_name["sts_token"].required is False
    assert by_name["region"].default == "cn-shanghai"


def test_capabilities_are_the_audit_verbs():
    assert [capability.value for capability in AliyunActionTrailConnector.capabilities()] == [
        "pull_audit",
        "read_audit_trail",
    ]


def test_default_allow_list_is_not_accidentally_empty():
    # An empty default would filter everything out, which reads as an account
    # that never calls a sensitive API.
    assert len(DEFAULT_EVENT_NAMES) >= 40
    assert "CreateAccessKey" in DEFAULT_EVENT_NAMES
    assert "AuthorizeSecurityGroup" in DEFAULT_EVENT_NAMES


# ---------------------------------------------------------------------------
# Config parsing
# ---------------------------------------------------------------------------


def test_event_names_blank_falls_back_to_the_curated_list():
    assert AliyunActionTrailConnector(access_key_id=_AK, access_key_secret=_SECRET)._event_names == DEFAULT_EVENT_NAMES
    blank = AliyunActionTrailConnector(access_key_id=_AK, access_key_secret=_SECRET, event_names="   ")
    assert blank._event_names == DEFAULT_EVENT_NAMES


def test_event_names_star_means_no_filter_and_is_not_confused_with_blank():
    connector = AliyunActionTrailConnector(access_key_id=_AK, access_key_secret=_SECRET, event_names="*")
    assert connector._event_names is None


def test_event_names_are_deduplicated_and_sorted():
    connector = AliyunActionTrailConnector(
        access_key_id=_AK,
        access_key_secret=_SECRET,
        event_names="DeleteTrail, CreateAccessKey ,CreateAccessKey",
    )
    assert connector._event_names == ("CreateAccessKey", "DeleteTrail")


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (None, DEFAULT_DELIVERY_LAG_SECONDS),
        ("", DEFAULT_DELIVERY_LAG_SECONDS),
        ("not-a-number", DEFAULT_DELIVERY_LAG_SECONDS),
        ("0", DEFAULT_DELIVERY_LAG_SECONDS),
        ("-5", DEFAULT_DELIVERY_LAG_SECONDS),
        ("120", 120),
        (str(MAX_DELIVERY_LAG_SECONDS * 10), MAX_DELIVERY_LAG_SECONDS),
    ],
)
def test_delivery_lag_parsing_keeps_a_usable_value(raw, expected):
    """Nonsense keeps the default rather than scheduling a zero-width window."""
    connector = AliyunActionTrailConnector(access_key_id=_AK, access_key_secret=_SECRET, delivery_lag_seconds=raw)
    assert connector.delivery_lag_seconds == expected


# ---------------------------------------------------------------------------
# test_connection
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_connection_reports_success_without_reading_the_trail():
    respx.get(_ENDPOINT).mock(return_value=httpx.Response(200, json={"Events": [_event("DescribeInstances")]}))

    connector = AliyunActionTrailConnector(access_key_id=_AK, access_key_secret=_SECRET)
    result = await connector.test_connection()

    assert result["success"] is True
    assert result["region"] == "cn-shanghai"
    sent = _params(respx.calls.last.request)
    assert sent["MaxResults"] == "1"
    assert sent["Action"] == "LookupEvents"


@pytest.mark.asyncio
@respx.mock
async def test_connection_surfaces_a_refused_key_with_the_service_code():
    respx.get(_ENDPOINT).mock(
        return_value=httpx.Response(403, json={"Code": "InvalidAccessKeyId.NotFound", "Message": "not found"})
    )

    connector = AliyunActionTrailConnector(access_key_id=_AK, access_key_secret=_SECRET)
    result = await connector.test_connection()

    assert result["success"] is False
    assert "403" in result["error"]
    assert "InvalidAccessKeyId" in result["error"]


@pytest.mark.asyncio
async def test_connection_without_a_credential_explains_what_to_do():
    """An empty credential is a configuration problem, not a network failure."""
    result = await AliyunActionTrailConnector().test_connection()

    assert result["success"] is False
    assert "AccessKey" in result["error"]
    assert "actiontrail:LookupEvents" in result["error"]


# ---------------------------------------------------------------------------
# fetch_alerts — the wire shape
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_fetch_alerts_asks_the_service_for_each_event_name():
    """The filter must be server-side, and it is asserted against the request."""
    seen: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        params = _params(request)
        seen.append(params)
        if params.get("LookupAttribute.1.Value") == "CreateAccessKey":
            return httpx.Response(200, json={"Events": [_event("CreateAccessKey")]})
        return httpx.Response(200, json={"Events": []})

    respx.get(_ENDPOINT).mock(side_effect=handler)

    connector = AliyunActionTrailConnector(
        access_key_id=_AK,
        access_key_secret=_SECRET,
        event_names="CreateAccessKey,DeleteTrail",
    )
    rows = await connector.fetch_alerts(since_seconds=300)

    assert [row["event_name"] for row in rows] == ["CreateAccessKey"]
    assert [params["LookupAttribute.1.Key"] for params in seen] == ["EventName", "EventName"]
    assert [params["LookupAttribute.1.Value"] for params in seen] == ["CreateAccessKey", "DeleteTrail"]
    # 50 is the documented maximum; the service answers InvalidParameterValue
    # for 100, which is how the number was measured.
    assert {params["MaxResults"] for params in seen} == {"50"}
    # Each request carries its own nonce and signature: the signature covers
    # every parameter, so a reused one is rejected on the second page.
    assert len({params["SignatureNonce"] for params in seen}) == len(seen)
    assert all("Signature" in params for params in seen)


@pytest.mark.asyncio
@respx.mock
async def test_fetch_alerts_follows_next_token_and_normalizes_every_page():
    calls: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        params = _params(request)
        calls.append(params)
        if "NextToken" not in params:
            return httpx.Response(200, json={"Events": [_event("CreateAccessKey", "evt-1")], "NextToken": "tok-2"})
        assert params["NextToken"] == "tok-2"
        return httpx.Response(200, json={"Events": [_event("CreateAccessKey", "evt-2")]})

    respx.get(_ENDPOINT).mock(side_effect=handler)

    connector = AliyunActionTrailConnector(
        access_key_id=_AK,
        access_key_secret=_SECRET,
        event_names="CreateAccessKey",
    )
    rows = await connector.fetch_alerts(since_seconds=300)

    assert [row["external_id"] for row in rows] == ["evt-1", "evt-2"]
    assert len(calls) == 2
    assert calls[0]["Signature"] != calls[1]["Signature"], "a page is signed on its own"


@pytest.mark.asyncio
@respx.mock
async def test_one_failing_event_name_does_not_discard_the_ones_that_answered():
    def handler(request: httpx.Request) -> httpx.Response:
        if _params(request).get("LookupAttribute.1.Value") == "DeleteTrail":
            return httpx.Response(500, text="internal")
        return httpx.Response(200, json={"Events": [_event("CreateAccessKey")]})

    respx.get(_ENDPOINT).mock(side_effect=handler)

    connector = AliyunActionTrailConnector(
        access_key_id=_AK,
        access_key_secret=_SECRET,
        event_names="CreateAccessKey,DeleteTrail",
    )
    rows = await connector.fetch_alerts(since_seconds=300)

    assert [row["event_name"] for row in rows] == ["CreateAccessKey"]


@pytest.mark.asyncio
@respx.mock
async def test_fetch_alerts_without_a_credential_does_not_reach_the_network():
    connector = AliyunActionTrailConnector(event_names="CreateAccessKey")
    rows = await connector.fetch_alerts(since_seconds=300)

    assert rows == []
    assert not respx.calls


@pytest.mark.asyncio
@respx.mock
async def test_the_delivery_lag_overlap_does_not_ingest_an_event_twice():
    """The lag allowance re-reads history; the eventId cursor drops the repeat."""
    respx.get(_ENDPOINT).mock(
        return_value=httpx.Response(200, json={"Events": [_event("CreateAccessKey", "evt-stable")]})
    )

    connector = AliyunActionTrailConnector(
        access_key_id=_AK,
        access_key_secret=_SECRET,
        event_names="CreateAccessKey",
    )
    first = await connector.fetch_alerts(since_seconds=300)
    # The scheduler persists the staged cursor only after ingest accepts the
    # batch, and seeds it back on the next poll — that is what suppresses the
    # re-read, not anything the connector remembers between calls.
    connector.set_checkpoint(connector.get_checkpoint())
    second = await connector.fetch_alerts(since_seconds=300)

    assert [row["external_id"] for row in first] == ["evt-stable"]
    assert second == [], "the second poll re-read the same event and must drop it"


@pytest.mark.asyncio
@respx.mock
async def test_firehose_mode_sends_no_lookup_attribute():
    captured: list[dict[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured.append(_params(request))
        return httpx.Response(200, json={"Events": [_event("DescribeInstances", "evt-fire")]})

    respx.get(_ENDPOINT).mock(side_effect=handler)

    connector = AliyunActionTrailConnector(
        access_key_id=_AK,
        access_key_secret=_SECRET,
        event_names="*",
    )
    rows = await connector.fetch_alerts(since_seconds=300)

    assert [row["external_id"] for row in rows] == ["evt-fire"]
    assert len(captured) == 1
    assert "LookupAttribute.1.Key" not in captured[0]


# ---------------------------------------------------------------------------
# normalize
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
@respx.mock
async def test_normalize_carries_the_fields_the_pivots_read():
    respx.get(_ENDPOINT).mock(return_value=httpx.Response(200, json={"Events": [_event("CreateAccessKey")]}))

    connector = AliyunActionTrailConnector(
        access_key_id=_AK,
        access_key_secret=_SECRET,
        event_names="CreateAccessKey",
    )
    row = (await connector.fetch_alerts(since_seconds=300))[0]

    assert row["source"] == "aliyun_actiontrail"
    assert row["category"] == "cloud"
    assert row["cloud_platform"] == "aliyun"
    assert row["event_name"] == "CreateAccessKey"
    assert row["event_source"] == "ecs.aliyuncs.com"
    assert row["cloud_region"] == "cn-shanghai"
    assert row["cloud_account_id"] == "1450000000000000"
    assert row["user_name"] == "alice"
    assert row["user_type"] == "ram-user"
    assert row["user_access_key_id"] == "AK-1"
    assert row["src_ip"] == "203.0.113.9"
    assert row["external_id"] == "evt-1"
    assert row["raw_event"]["eventId"] == "evt-1"


def test_normalize_drops_a_service_principal_from_the_src_ip_field():
    """``sourceIpAddress`` is a hostname for an internal caller.

    Passing it through would put a hostname in a field every downstream pivot
    treats as an address, so it is validated and dropped instead.
    """
    connector = AliyunActionTrailConnector(access_key_id=_AK, access_key_secret=_SECRET)
    row = connector.normalize(_event("CreateAccessKey", sourceIpAddress="ecs.aliyuncs.com"))

    assert row["src_ip"] is None


@pytest.mark.parametrize(
    ("event_name", "event_rw", "error_code", "expected"),
    [
        # Tamper and destruction: the P1 ladder.
        ("DeleteTrail", "Write", None, "critical"),
        ("StopLogging", "Write", None, "critical"),
        ("ScheduleKeyDeletion", "Write", None, "critical"),
        # Grants and exposure.
        ("CreateAccessKey", "Write", None, "high"),
        ("AuthorizeSecurityGroup", "Write", None, "high"),
        ("PutBucketPolicy", "Write", None, "high"),
        # Any other mutation.
        ("ModifyInstanceAttribute", "Write", None, "medium"),
        # Reads are the noise floor.
        ("DescribeInstances", "Read", None, "info"),
        # A refused destructive call is the loudest row in the log: bumped a
        # tier in both directions, and a refused critical stays critical.
        ("CreateAccessKey", "Write", "Forbidden.RAM", "critical"),
        ("ModifyInstanceAttribute", "Write", "InvalidInstanceId.NotFound", "high"),
        ("DescribeInstances", "Read", "Forbidden.RAM", "low"),
        ("DeleteTrail", "Write", "Forbidden.RAM", "critical"),
    ],
)
def test_normalize_severity_ladder(event_name, event_rw, error_code, expected):
    connector = AliyunActionTrailConnector(access_key_id=_AK, access_key_secret=_SECRET)
    row = connector.normalize(_event(event_name, eventRW=event_rw, errorCode=error_code))

    assert row["severity"] == expected


def test_normalize_survives_an_event_with_no_identity_block():
    """A missing ``userIdentity`` must read as unknown, not raise."""
    connector = AliyunActionTrailConnector(access_key_id=_AK, access_key_secret=_SECRET)
    event = _event("DescribeInstances")
    del event["userIdentity"]

    row = connector.normalize(event)

    assert row["user_name"] is None
    assert row["cloud_account_id"] is None
    assert row["title"] == "DescribeInstances"
