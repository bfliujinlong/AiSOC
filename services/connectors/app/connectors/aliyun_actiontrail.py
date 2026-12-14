"""
Alibaba Cloud ActionTrail connector.

Polls ``LookupEvents`` on Alibaba Cloud ActionTrail (操作审计) and emits
normalized AiSOC alerts for the control-plane API calls a SOC cares about:
RAM user/key lifecycle, security-group ingress opened to the world, OSS
bucket ACL/Policy changes, KMS key destruction, trail tampering and
console sign-ins.

Why ``LookupEvents`` and not a trail delivered to SLS or OSS?

    A trail written to SLS/OSS is the right long-term shape for a busy
    account, and it is what Alibaba recommends for retention. It is also a
    two-day setup: create the trail, wire the delivery target, grant the
    reader role, and then reconcile a delivery lag measured in minutes to
    tens of minutes. ``LookupEvents`` answers the same question against the
    90-day event history that ActionTrail keeps whether or not any trail is
    configured, with no infrastructure to provision. That is the correct
    default for this connector: an evaluator points it at an AK and has
    events in five minutes. Operators who already run a trail should use
    the SLS connector instead once it exists.

Auth model:

    A RAM access-key pair with ``actiontrail:LookupEvents`` (and
    ``actiontrail:DescribeTrails`` for the Test connection probe). Static
    AKs are the common case for a connector; a ``sts_token`` field covers
temporary credentials issued by STS so a short-lived role session can be
    pasted in without code changes. Long-lived instance-role credentials are
deliberately *not* read from the ECS metadata service here: the connectors
    service runs in a container where that endpoint is not guaranteed to be
    reachable, and a connector that silently falls back to whatever identity
    the host happens to carry is harder to reason about than one that says
    "no credential configured".

Signature:

    ActionTrail is an RPC-style API (``Action=LookupEvents&Version=2020-07-06``)
    signed with the classic Alibaba Cloud HMAC-SHA1 scheme: canonicalise the
    query by percent-encoding every key and value and sorting by key, then
    sign ``GET&%2F&<canonical>`` with ``<secret>&``. Implemented by hand
    rather than pulling in the ``aliyun-python-sdk-core`` package, which
    drags a dependency tree for one HMAC.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import quote

import httpx
import structlog

from app.connectors._paging import DEFAULT_MAX_PAGES, read_token_pages
from app.connectors.base import BaseConnector, Capability, ConnectorSchema, Field

logger = structlog.get_logger()

_API_VERSION = "2020-07-06"
#: ``LookupEvents`` refuses a window wider than 30 days and a ``StartTime``
#: older than 90 days. Neither bound is reachable from a poll window, but the
#: page cap is: the API answers ``InvalidParameterValue`` for ``MaxResults``
#: above 50 (measured against cn-shanghai on 2026-12-14), so 50 is the
#: largest page the service will return. The default poll follows at most 25
#: pages — 1,250 events per poll. A window that produces more than that is
#: logged rather than silently truncated — see _paging.py.
_PAGE_SIZE = 50

#: Pages one *event name* may read in a poll: 100 events, which is the
#: same ceiling the AWS CloudTrail connector puts on an event name. A
#: single action firing more than 100 times in one window is a
#: different incident, and the page cap is logged by _paging.py when
#: it binds rather than truncating silently.
_PER_EVENT_PAGE_CAP = 2

#: How far behind the poll window ActionTrail may still be publishing.
#: The service states that an API call "usually" appears within a few
#: seconds and offers no guarantee, so every poll also re-reads this much
#: earlier history. Re-read events are recognised by eventId and dropped by
#: the checkpoint, so the only cost of a generous allowance is a wider query.
DEFAULT_DELIVERY_LAG_SECONDS = 300
MAX_DELIVERY_LAG_SECONDS = 3600

#: The event names this connector reads by default.
#:
#: Each name is a server-side query: ``LookupEvents`` takes one
#: ``LookupAttribute`` pair and answers a second with
#: ``InvalidLookupAttributesException``, so there is no way to ask for this set
#: in one read. Filtering an unfiltered window locally was measured against a
#: real account on 2026-12-14 and does not work: the read is newest-first and
#: the page cap filled with ``DescribeInstances`` / ``DescribeDisks`` before the
#: walk reached any write event, so the allow-list matched zero rows out of
#: 1,250 returned. Those rows then sit below the next window's lower bound and
#: are never requested again.
#:
#: Set ``event_names`` to ``*`` to disable the filter and ingest every event
#: in the window.
DEFAULT_EVENT_NAMES: tuple[str, ...] = (
    # ── Visibility kill switches: silencing the audit trail itself. ──────────
    "DeleteTrail",
    "StopLogging",
    "UpdateTrail",
    # ── Identity: RAM users, keys, policies, roles. ──────────────────────────
    "CreateUser",
    "DeleteUser",
    "CreateAccessKey",
    "UpdateAccessKey",
    "DeleteAccessKey",
    "CreateLoginProfile",
    "UpdateLoginProfile",
    "AttachPolicyToUser",
    "DetachPolicyToUser",
    "AttachPolicyToRole",
    "DetachPolicyToRole",
    "CreateRole",
    "DeleteRole",
    "UpdateRole",
    "CreatePolicy",
    "CreatePolicyVersion",
    "SetDefaultPolicyVersion",
    "AddUserToGroup",
    # ── Console access: the credential that gets phished. ────────────────────
    "ConsoleSignin",
    # ── Network exposure: the ingress rule that opens a host to the internet. ─
    "AuthorizeSecurityGroup",
    "AuthorizeSecurityGroupEgress",
    "RevokeSecurityGroup",
    "ModifySecurityGroupPolicy",
    "CreateSecurityGroup",
    # ── Object storage: the bucket that becomes public. ──────────────────────
    "PutBucketAcl",
    "PutBucketPolicy",
    "DeleteBucketPolicy",
    "PutBucketPublicAccessBlock",
    "DeleteBucket",
    # ── Key management: irreversible crypto destruction. ─────────────────────
    "ScheduleKeyDeletion",
    "CancelKeyDeletion",
    "DisableKey",
    "DeleteKeyMaterial",
    # ── Compute and data: destructive or exfiltration-shaped. ────────────────
    "DeleteInstance",
    "ModifyInstanceAttribute",
    "CreateSnapshot",
    "ModifySnapshotAttribute",
    "DeleteDBInstance",
    "ModifyDBInstanceSpec",
    "CreateDBInstance",
)

#: Events that are almost always active tamper or account takeover. These map
#: straight to AiSOC's ``critical`` tier and fire the P1 SLA.
_CRITICAL_EVENTS = frozenset(
    {
        "DeleteTrail",
        "StopLogging",
        "DeleteUser",
        "ScheduleKeyDeletion",
        "DeleteKeyMaterial",
        "DeleteBucketPolicy",
    }
)

#: Events that change who can get in, or from where. ``high`` unless the call
#: failed, in which case the denied attempt is bumped to ``critical`` by the
#: classifier below — a refused privilege grant is the loudest row in the log.
_HIGH_EVENTS = frozenset(
    {
        "CreateAccessKey",
        "UpdateAccessKey",
        "CreateLoginProfile",
        "UpdateLoginProfile",
        "AttachPolicyToUser",
        "AttachPolicyToRole",
        "CreatePolicy",
        "CreatePolicyVersion",
        "SetDefaultPolicyVersion",
        "AddUserToGroup",
        "ConsoleSignin",
        "AuthorizeSecurityGroup",
        "AuthorizeSecurityGroupEgress",
        "PutBucketAcl",
        "PutBucketPolicy",
        "PutBucketPublicAccessBlock",
        "DisableKey",
        "ModifySnapshotAttribute",
        "CreateRole",
        "UpdateRole",
    }
)


# ---------------------------------------------------------------------------
# RPC signature (Alibaba Cloud, SignatureVersion 1.0 / HMAC-SHA1)
# ---------------------------------------------------------------------------


def _percent_encode(value: str) -> str:
    """RFC 3986 encoding as Alibaba Cloud defines it.

    ``quote`` already leaves the unreserved set (``A-Za-z0-9-_.~``) alone, so
    the only thing to get right is that ``/`` and ``+`` must be encoded —
    which they are once ``safe`` is narrowed to ``~``. ``urllib``'s default of
    ``safe="/"`` would leave a slash in the canonical query and produce a
    signature the service rejects with ``SignatureDoesNotMatch``.
    """
    return quote(str(value), safe="~")


def _canonical_query(params: dict[str, str]) -> str:
    """Keys and values percent-encoded, sorted by key, joined with ``&``."""
    return "&".join(f"{_percent_encode(k)}={_percent_encode(v)}" for k, v in sorted(params.items()))


def _sign(params: dict[str, str], secret: str, method: str = "GET") -> str:
    """Base64 HMAC-SHA1 over the canonical request, keyed with ``<secret>&``.

    ``params`` must not contain ``Signature``. The trailing ampersand on the
    key is part of the scheme, not a typo: the signing key is
    ``AccessKeySecret + "&"``.
    """
    string_to_sign = f"{method}&{_percent_encode('/')}&{_percent_encode(_canonical_query(params))}"
    digest = hmac.new((secret + "&").encode("utf-8"), string_to_sign.encode("utf-8"), hashlib.sha1).digest()
    return base64.b64encode(digest).decode("ascii")


def _iso8601(moment: datetime) -> str:
    """The ``YYYY-MM-DDTHH:MM:SSZ`` form ``LookupEvents`` accepts."""
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _event_severity(event_name: str, event_rw: str, error_code: str | None) -> str:
    """Bucket one ActionTrail event onto AiSOC's five-tier ladder.

    ActionTrail ships no intrinsic severity, so the label comes from what the
    call *does*: trail and key destruction is critical, a grant is high, any
    other write is medium, a read is info. A call that returned an error is
    bumped one tier because a refused destructive action is the clearest
    signal that something tried and was stopped.
    """
    if event_name in _CRITICAL_EVENTS:
        base = "critical"
    elif event_name in _HIGH_EVENTS:
        base = "high"
    elif (event_rw or "").lower() == "write":
        base = "medium"
    else:
        base = "info"

    if not error_code:
        return base
    bump = {"info": "low", "low": "medium", "medium": "high", "high": "critical", "critical": "critical"}
    return bump.get(base, base)


class AliyunActionTrailConnector(BaseConnector):
    """Alibaba Cloud ActionTrail audit events (操作审计)."""

    connector_id = "aliyun_actiontrail"
    connector_name = "Alibaba Cloud ActionTrail"
    connector_category = "cloud"

    @classmethod
    def schema(cls) -> ConnectorSchema:
        return ConnectorSchema(
            connector_id=cls.connector_id,
            connector_name=cls.connector_name,
            category=cls.connector_category,
            description=(
                "Alibaba Cloud ActionTrail 操作审计 events via LookupEvents. "
                "Reads RAM user/key lifecycle, security-group ingress, OSS "
                "ACL/Policy changes, KMS destruction, trail tampering and "
                "console sign-ins from the 90-day event history — no trail "
                "or SLS delivery target required."
            ),
            docs_url="/docs/connectors/aliyun-actiontrail",
            fields=[
                Field(
                    "region",
                    "string",
                    "Region",
                    default="cn-shanghai",
                    placeholder="cn-shanghai",
                    help_text=(
                        "The region whose ActionTrail history to read. ActionTrail "
                        "records each call in the region it was made against, so a "
                        "multi-region estate needs one connector instance per region."
                    ),
                ),
                Field(
                    "access_key_id",
                    "string",
                    "AccessKey ID",
                    help_text=(
                        "RAM access key with actiontrail:LookupEvents. Use a dedicated "
                        "read-only RAM user rather than an account-level key."
                    ),
                ),
                Field(
                    "access_key_secret",
                    "secret",
                    "AccessKey Secret",
                    help_text="Encrypted at rest by the credential vault.",
                ),
                Field(
                    "sts_token",
                    "secret",
                    "STS token (optional)",
                    required=False,
                    help_text=(
                        "Only for temporary credentials issued by STS. Leave blank "
                        "when using a long-lived access-key pair."
                    ),
                ),
                Field(
                    "event_names",
                    "string",
                    "Event allow-list (comma-separated)",
                    required=False,
                    default="",
                    help_text=(
                        "Override the default curated event list. Leave blank to use "
                        "AiSOC's curated list, or set to '*' to ingest every event in "
                        "the window (higher volume, no local filter)."
                    ),
                ),
                Field(
                    "delivery_lag_seconds",
                    "number",
                    "Delivery lag allowance (seconds)",
                    required=False,
                    default=DEFAULT_DELIVERY_LAG_SECONDS,
                    help_text=(
                        "How far behind the poll window ActionTrail may still be "
                        "publishing. An event 'usually' appears within seconds with no "
                        "guarantee, so each poll re-reads this much earlier history. "
                        "Re-read events are recognised by eventId and not ingested twice."
                    ),
                ),
            ],
        )

    @classmethod
    def capabilities(cls) -> tuple[Capability, ...]:
        # The event stream is the pull; the read verb is what the investigation
        # agent uses to ask "what did this principal do" in a window without
        # waiting for the next poll.
        return (Capability.PULL_AUDIT, Capability.READ_AUDIT_TRAIL)

    #: ActionTrail's own event identifier. Two polls can return the same event
    #: when the delivery-lag overlap re-reads a window, so the cursor is the
    #: set of event ids rather than an event-time high-water mark.
    dedup_identity_field = ("eventId",)

    def __init__(
        self,
        region: str = "cn-shanghai",
        access_key_id: str = "",
        access_key_secret: str = "",
        sts_token: str = "",
        event_names: str = "",
        delivery_lag_seconds: int | str | None = None,
    ):
        self._region = (region or "cn-shanghai").strip()
        self._access_key_id = (access_key_id or "").strip()
        self._access_key_secret = (access_key_secret or "").strip()
        self._sts_token = (sts_token or "").strip()
        self._event_names = self._parse_event_names(event_names)
        self.delivery_lag_seconds = self._parse_delivery_lag(delivery_lag_seconds)

    # --------------------------- config parsing ---------------------------

    @staticmethod
    def _parse_delivery_lag(raw: int | str | None) -> int:
        """Operator override for the late-delivery allowance; nonsense keeps the default."""
        try:
            value = int(str(raw).strip()) if raw not in (None, "") else DEFAULT_DELIVERY_LAG_SECONDS
        except (TypeError, ValueError):
            return DEFAULT_DELIVERY_LAG_SECONDS
        if value <= 0:
            return DEFAULT_DELIVERY_LAG_SECONDS
        return min(value, MAX_DELIVERY_LAG_SECONDS)

    @staticmethod
    def _parse_event_names(raw: str) -> tuple[str, ...] | None:
        """Resolve the ``event_names`` field.

        Returns ``None`` to mean "no filter, keep every event" (only when the
        operator explicitly sets ``*``), otherwise a tuple of names. Blank
        input falls back to the curated default so an untouched config does
        not accidentally mean "everything".
        """
        if not raw:
            return DEFAULT_EVENT_NAMES
        stripped = raw.strip()
        if stripped == "*":
            return None
        parsed = tuple(sorted({name.strip() for name in stripped.split(",") if name.strip()}))
        return parsed or DEFAULT_EVENT_NAMES

    # ------------------------------- auth --------------------------------

    @property
    def _endpoint(self) -> str:
        """Regional ActionTrail RPC endpoint."""
        return f"https://actiontrail.{self._region}.aliyuncs.com/"

    def _signed_params(self, action: str, extra: dict[str, str]) -> dict[str, str]:
        """Common RPC parameters plus ``extra``, signed.

        Raises ``ValueError`` when no credential is configured rather than
        signing with an empty secret, which would produce a request the
        service rejects with an authentication error that reads like a
        permission problem.
        """
        if not self._access_key_id or not self._access_key_secret:
            raise ValueError(
                "aliyun_actiontrail needs an AccessKey ID and Secret. "
                "Create a read-only RAM user with actiontrail:LookupEvents and paste its key pair."
            )

        params: dict[str, str] = {
            "Action": action,
            "Version": _API_VERSION,
            "Format": "JSON",
            "AccessKeyId": self._access_key_id,
            "SignatureMethod": "HMAC-SHA1",
            "SignatureVersion": "1.0",
            "SignatureNonce": uuid.uuid4().hex,
            "Timestamp": _iso8601(datetime.now(UTC)),
            "RegionId": self._region,
        }
        if self._sts_token:
            params["SecurityToken"] = self._sts_token
        params.update(extra)
        params["Signature"] = _sign(params, self._access_key_secret)
        return params

    # ----------------------------- contract ------------------------------

    async def test_connection(self) -> dict[str, Any]:
        """Cheapest auth-only call: one event from the last hour.

        ``LookupEvents`` with ``MaxResults=1`` confirms the signature, the
        key's validity and the region in one round-trip without reading a
        meaningful amount of the audit trail.
        """
        try:
            now = datetime.now(UTC)
            params = self._signed_params(
                "LookupEvents",
                {
                    "StartTime": _iso8601(now - timedelta(hours=1)),
                    "EndTime": _iso8601(now),
                    "MaxResults": "1",
                },
            )
            async with httpx.AsyncClient(timeout=15.0) as client:
                resp = await client.get(self._endpoint, params=params)
            if resp.status_code != 200:
                return {
                    "success": False,
                    "connector": self.connector_id,
                    "error": f"HTTP {resp.status_code}: {resp.text[:300]}",
                }
            body = resp.json()
            return {
                "success": True,
                "connector": self.connector_id,
                "region": self._region,
                "events_seen_in_last_hour": len(body.get("Events") or []),
            }
        except ValueError as exc:
            # Missing credential — a configuration problem, reported as such
            # rather than as a network failure.
            return {"success": False, "connector": self.connector_id, "error": str(exc)}
        except httpx.HTTPError as exc:
            return {"success": False, "connector": self.connector_id, "error": f"network: {exc}"}
        except (KeyError, TypeError) as exc:
            # A 200 whose body is not the documented shape. Surfaced instead
            # of swallowed so the wizard shows "unexpected response" rather
            # than a green tick on a broken key.
            logger.warning("aliyun_actiontrail.test_unexpected_body", error=str(exc))
            return {
                "success": False,
                "connector": self.connector_id,
                "error": f"unexpected response shape: {exc}",
            }

    async def fetch_alerts(self, since_seconds: int = 300) -> list[dict[str, Any]]:
        """Read the poll window as one server-side query per allow-listed event.

        An unfiltered window is the wrong shape here, and not because of
        volume. The read is newest-first, so a noisy estate spends the page
        cap on ``DescribeInstances`` before the walk reaches a
        ``CreateAccessKey`` underneath it, and rows past the cap fall below the
        next window's lower bound and are never requested again. Asking the
        service for each name in turn is the only way to be sure the events
        this connector exists to surface are actually read.

        The cost is one round-trip per name, bounded per name by
        ``_PER_EVENT_PAGE_CAP`` so 43 names is at most 86 requests and a quiet
        window most of them answer empty.
        """
        lookback = self.contiguous_since_seconds(since_seconds) + self.delivery_lag_seconds
        end = datetime.now(UTC)
        start = end - timedelta(seconds=lookback)

        try:
            self._signed_params("LookupEvents", {})
        except ValueError as exc:
            logger.warning("aliyun_actiontrail.credential_missing", error=str(exc))
            return []

        events: list[dict[str, Any]] = []
        async with httpx.AsyncClient(timeout=30.0) as client:
            if self._event_names is None:
                # Firehose mode: the operator asked for the whole window and
                # accepted the volume, so this read gets the full page cap.
                events.extend(
                    await self._lookup(
                        client,
                        start,
                        end,
                        attribute=None,
                        max_pages=DEFAULT_MAX_PAGES,
                    )
                )
            else:
                for event_name in self._event_names:
                    try:
                        events.extend(
                            await self._lookup(
                                client,
                                start,
                                end,
                                attribute=("EventName", event_name),
                                max_pages=_PER_EVENT_PAGE_CAP,
                            )
                        )
                    except httpx.HTTPError as exc:
                        # One unreachable event name must not discard the names
                        # that already answered. The checkpoint is applied once,
                        # over the aggregate, so a per-name cursor cannot order
                        # this name's page against the others'.
                        logger.warning(
                            "aliyun_actiontrail.lookup_failed",
                            event_name=event_name,
                            error=str(exc),
                        )
                        continue

        return [self.normalize(e) for e in self.apply_checkpoint(events)]

    async def _lookup(
        self,
        client: httpx.AsyncClient,
        start: datetime,
        end: datetime,
        *,
        attribute: tuple[str, str] | None,
        max_pages: int,
    ) -> list[dict[str, Any]]:
        """One paginated ``LookupEvents`` read, optionally pinned to one attribute."""

        async def page(token: str | None) -> httpx.Response:
            extra = {
                "StartTime": _iso8601(start),
                "EndTime": _iso8601(end),
                "MaxResults": str(_PAGE_SIZE),
            }
            if attribute is not None:
                key, value = attribute
                # The service spells this singular: ``LookupAttribute.1.Key``.
                # The plural ``LookupAttributes.1.Key`` is answered HTTP 200 and
                # silently ignored, which reads downstream as an account that
                # never makes the call rather than as a misspelled parameter.
                extra["LookupAttribute.1.Key"] = key
                extra["LookupAttribute.1.Value"] = value
            if token:
                extra["NextToken"] = token
            # The signature covers NextToken, so each page is signed on its own:
            # reusing the opening signature answers SignatureDoesNotMatch on
            # page two.
            params = self._signed_params("LookupEvents", extra)
            resp = await client.get(self._endpoint, params=params)
            if resp.status_code != 200:
                logger.warning(
                    "aliyun_actiontrail.fetch_failed",
                    status=resp.status_code,
                    event_name=attribute[1] if attribute else "*",
                    body=resp.text[:300],
                )
            return resp

        return await read_token_pages(
            request=page,
            items_field="Events",
            token_field="NextToken",
            feed="aliyun_actiontrail",
            max_pages=max_pages,
        )

    # ---------------------------- normalize ------------------------------

    def normalize(self, raw: dict[str, Any]) -> dict[str, Any]:
        event_name = raw.get("eventName") or ""
        event_rw = raw.get("eventRW") or ""
        error_code = raw.get("errorCode")
        severity = _event_severity(event_name, event_rw, error_code)

        identity = raw.get("userIdentity") or {}
        src_ip = raw.get("sourceIpAddress")
        # ``sourceIpAddress`` is a real IP for a human caller and a service
        # principal hostname for an internal one. Validate as an address and
        # drop anything else rather than passing a hostname through a field
        # every downstream pivot treats as an IP.
        if isinstance(src_ip, str):
            try:
                ipaddress.ip_address(src_ip.strip())
            except ValueError:
                src_ip = None

        event_time = raw.get("eventTime")
        if isinstance(event_time, datetime):
            event_time = _iso8601(event_time)

        service = raw.get("eventSource") or raw.get("serviceName") or "aliyun"

        return {
            "source": self.connector_id,
            "category": "cloud",
            "external_id": raw.get("eventId") or raw.get("requestId"),
            "title": event_name or "ActionTrail event",
            "description": f"{event_name} on {service}" if event_name else "ActionTrail audit event",
            "severity": severity,
            "event_name": event_name,
            "event_source": service,
            "event_type": raw.get("eventType"),
            "event_rw": event_rw,
            "cloud_platform": "aliyun",
            "cloud_account_id": identity.get("accountId"),
            "cloud_region": raw.get("acsRegion") or self._region,
            "user_name": identity.get("userName") or identity.get("principalId"),
            "user_type": identity.get("type"),
            "user_access_key_id": identity.get("accessKeyId"),
            "src_ip": src_ip,
            "error_code": error_code,
            "user_agent": raw.get("userAgent"),
            "request_id": raw.get("requestId"),
            "raw_event": raw,
            "created_at": event_time,
        }
