"""AWS configuration audit through an owner-provided read-only role (SecurityAudit managed policy).

Uses only List/Get/Describe API calls. Requires the optional ``boto3`` dependency (``uv sync --extra cloud``);
the health check reports ``not_installed`` otherwise."""
from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

from redteam.integrations.base import (
    EvidenceItem,
    HealthStatus,
    NormalizedFinding,
    ToolAdapter,
    ToolContext,
    ToolMetadata,
    ToolRequest,
    ToolResult,
)
from redteam.policy.catalog import Mode

ADMIN_PORTS = {22: "SSH", 3389: "RDP", 5432: "PostgreSQL", 3306: "MySQL", 6379: "Redis", 27017: "MongoDB",
               9200: "Elasticsearch"}
PUBLIC_GRANTEES = ("http://acs.amazonaws.com/groups/global/AllUsers",
                   "http://acs.amazonaws.com/groups/global/AuthenticatedUsers")


class AwsCloudAuditEngine(ToolAdapter):
    metadata = ToolMetadata(
        name="rt-cloud-aws", display_name="AWS configuration auditor", categories=("cloud.config_audit",),
        target_types=("cloud_account",), modes=(Mode.passive,), timeout_seconds=900, builtin=True,
        documentation="Read-only checks: S3 public ACL/policy and Block Public Access, security groups exposing "
                      "administrative ports to the internet, IAM console users without MFA, root access keys.",
        install_hint="uv sync --extra cloud  (installs boto3); provide credentials of a role with the AWS "
                     "SecurityAudit policy via an 'aws' integration.",
    )

    def __init__(self, client_factory: Callable[[str, dict[str, str]], Any] | None = None):
        self._factory = client_factory

    def health_check(self) -> HealthStatus:
        if self._factory:
            return HealthStatus(available=True, version="injected", detail="custom client factory")
        try:
            import boto3

            return HealthStatus(available=True, version=f"boto3 {boto3.__version__}")
        except ImportError:
            return HealthStatus(available=False, status="not_installed",
                                detail="boto3 not installed - run `uv sync --extra cloud`")

    def _client(self, service: str, creds: dict[str, str]) -> Any:
        if self._factory:
            return self._factory(service, creds)
        import boto3

        return boto3.client(service, aws_access_key_id=creds.get("access_key_id"),
                            aws_secret_access_key=creds.get("secret_access_key"),
                            aws_session_token=creds.get("session_token") or None,
                            region_name=creds.get("region", "us-east-1"))

    def run(self, request: ToolRequest, ctx: ToolContext) -> ToolResult:
        result = ToolResult()
        health = self.health_check()
        if not health.available:
            result.status, result.error = "failed", health.detail
            return result
        raw = ctx.secrets.get("aws")
        if not raw:
            result.status, result.error = "failed", "no AWS integration credentials configured for this asset"
            return result
        creds = json.loads(raw)
        account = request.asset.get("identifier", "")
        aid = request.asset.get("id")

        def add(type_key: str, title: str, endpoint: str, desc: str, detail: dict[str, Any]) -> None:
            result.findings.append(NormalizedFinding(
                type_key=type_key, title=title, category="cloud.config_audit", asset_id=aid,
                endpoint=endpoint, description=desc, verification="validated", confidence="high",
                evidence=[EvidenceItem("config_snapshot", detail)], dedupe_key=endpoint,
                reproduction=[f"Inspect {endpoint} configuration with a read-only role"]))

        s3 = self._client("s3", creds)
        for b in s3.list_buckets().get("Buckets", [])[:500]:
            if ctx.cancel_check():
                result.status = "cancelled"
                return result
            name = b["Name"]
            public = False
            try:
                acl = s3.get_bucket_acl(Bucket=name)
                grants = [g for g in acl.get("Grants", []) if g.get("Grantee", {}).get("URI") in PUBLIC_GRANTEES]
                if grants:
                    public = True
                    add("cloud_storage_public", f"S3 bucket '{name}' grants public ACL", f"s3://{name}",
                        "The bucket ACL grants access to AllUsers/AuthenticatedUsers.",
                        {"bucket": name, "grants": [g.get("Permission") for g in grants]})
            except Exception as exc:
                result.notes.append(f"{name}: ACL unreadable ({type(exc).__name__})")
            try:
                status = s3.get_bucket_policy_status(Bucket=name)
                if status.get("PolicyStatus", {}).get("IsPublic") and not public:
                    add("cloud_storage_public", f"S3 bucket '{name}' policy is public", f"s3://{name}",
                        "The bucket policy makes the bucket public.", {"bucket": name, "policy_public": True})
            except Exception as exc:  # NoSuchBucketPolicy is normal; anything else means the check did not run
                if "NoSuchBucketPolicy" not in str(exc):
                    result.notes.append(f"{name}: policy status unreadable ({type(exc).__name__})")
            try:
                pab = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
                if not all(pab.values()):
                    add("cloud_storage_no_public_access_block", f"S3 bucket '{name}' Block Public Access incomplete",
                        f"s3://{name}", "Not all Block Public Access settings are enabled.", {"bucket": name, **pab})
            except Exception:
                add("cloud_storage_no_public_access_block", f"S3 bucket '{name}' has no Block Public Access",
                    f"s3://{name}", "No Block Public Access configuration exists.", {"bucket": name})
        ec2 = self._client("ec2", creds)
        for sg in ec2.describe_security_groups().get("SecurityGroups", [])[:1000]:
            for perm in sg.get("IpPermissions", []):
                lo, hi = perm.get("FromPort", 0), perm.get("ToPort", 65535)
                open_v4 = any(r.get("CidrIp") == "0.0.0.0/0" for r in perm.get("IpRanges", []))
                open_v6 = any(r.get("CidrIpv6") == "::/0" for r in perm.get("Ipv6Ranges", []))
                if not (open_v4 or open_v6):
                    continue
                for port, svc in ADMIN_PORTS.items():
                    if perm.get("IpProtocol") == "-1" or lo <= port <= hi:
                        add("cloud_open_admin_port", f"Security group {sg['GroupId']} exposes {svc} to the internet",
                            f"ec2:{sg['GroupId']}:{port}", f"Ingress allows {svc} ({port}) from anywhere.",
                            {"group_id": sg["GroupId"], "group_name": sg.get("GroupName"), "port": port})
        iam = self._client("iam", creds)
        summary = iam.get_account_summary().get("SummaryMap", {})
        if summary.get("AccountAccessKeysPresent"):
            add("cloud_root_access_keys", "Root account has access keys", f"aws:{account}:root",
                "The root user has programmatic access keys.", {"AccountAccessKeysPresent": True})
        for user in iam.list_users().get("Users", [])[:1000]:
            try:
                iam.get_login_profile(UserName=user["UserName"])
            except Exception as exc:
                if "NoSuchEntity" not in str(exc):  # NoSuchEntity = no console password, which is fine
                    result.notes.append(f"IAM user {user['UserName']}: login profile unreadable "
                                        f"({type(exc).__name__}); MFA check not performed")
                continue
            if not iam.list_mfa_devices(UserName=user["UserName"]).get("MFADevices"):
                add("cloud_iam_user_without_mfa", f"IAM user '{user['UserName']}' has console access without MFA",
                    f"iam:{user['UserName']}", "Console password set and no MFA device registered.",
                    {"user": user["UserName"]})
        result.stats = {"checks": ["s3", "security_groups", "iam"]}
        return result
