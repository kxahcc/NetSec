from __future__ import annotations

import json
import ipaddress
import re
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from agent.kernel.arguments import CapabilityArgumentError
from agent.tools.capability_pack_support import (
    bounded_int,
    bounded_text,
    load_text_input,
)


CLOUD_INVENTORY_TEXT_LIMIT = 2 * 1024 * 1024
CLOUD_INVENTORY_RESOURCE_LIMIT = 2000
CLOUD_IAM_STATEMENT_LIMIT = 2048
CLOUD_EXPOSURE_RULE_LIMIT = 4096
_ACTION_READ_PREFIXES = (
    "get",
    "list",
    "describe",
    "read",
    "head",
    "query",
    "view",
)
_ACTION_WRITE_PREFIXES = (
    "put",
    "create",
    "update",
    "delete",
    "write",
    "modify",
    "attach",
    "detach",
    "set",
    "remove",
    "run",
    "start",
    "stop",
    "invoke",
    "execute",
    "deploy",
)


def _json_mapping(
    arguments: Mapping[str, Any],
    workspace: Path,
    *,
    label: str,
) -> tuple[Mapping[str, Any], str]:
    load_arguments = dict(arguments)
    if "source_path" in arguments and "path" not in arguments:
        load_arguments["path"] = arguments.get("source_path")
    text, source = load_text_input(
        load_arguments,
        workspace,
        max_bytes=CLOUD_INVENTORY_TEXT_LIMIT,
        label=label,
    )
    try:
        payload = json.loads(text)
    except ValueError as exc:
        raise CapabilityArgumentError(f"{label} must be valid JSON") from exc
    if not isinstance(payload, Mapping):
        raise CapabilityArgumentError(f"{label} root must be an object")
    return payload, source


def _bounded_rows(value: Any, *, label: str) -> list[Mapping[str, Any]]:
    if value is None:
        return []
    if not isinstance(value, list):
        raise CapabilityArgumentError(f"{label} must be an array")
    if any(not isinstance(item, Mapping) for item in value):
        raise CapabilityArgumentError(f"{label} must contain only objects")
    return [item for item in value if isinstance(item, Mapping)]


def _string_list(value: Any, *, limit: int = 64) -> list[str]:
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, (list, tuple)):
        values = list(value)
    else:
        values = []
    return list(
        dict.fromkeys(
            bounded_text(item, 512) for item in values if bounded_text(item, 512)
        )
    )[:limit]


def _tag_keys(value: Any, *, label: str = "tags") -> list[str]:
    keys: list[str] = []
    if isinstance(value, Mapping):
        keys.extend(str(key) for key in value)
    elif isinstance(value, list):
        for item in value:
            if isinstance(item, Mapping):
                key = item.get("Key") or item.get("key") or item.get("name")
                if key:
                    keys.append(str(key))
    return list(dict.fromkeys(bounded_text(key, 128) for key in keys if key))[:64]


def _aws_arn_parts(arn: str) -> tuple[str, str, str]:
    parts = arn.split(":", 5)
    if len(parts) != 6 or parts[0] != "arn":
        return "", "", ""
    return parts[3], parts[4], parts[2]


def _inventory_rows(
    payload: Mapping[str, Any],
    *,
    provider: str,
    limit: int,
) -> tuple[str, list[dict[str, Any]], int]:
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    total = 0
    if provider == "aws":
        raw_rows = payload.get("ResourceTagMappingList")
        if raw_rows is None:
            raise CapabilityArgumentError(
                "AWS inventory must be Resource Groups Tagging API JSON with ResourceTagMappingList"
            )
        source_rows = _bounded_rows(raw_rows, label="AWS ResourceTagMappingList")
        format_name = "aws_resource_tag_mapping"
        for item in source_rows:
            total += 1
            identifier = bounded_text(item.get("ResourceARN"), 1024)
            if not identifier:
                continue
            if identifier in seen:
                continue
            seen.add(identifier)
            region, account, service = _aws_arn_parts(identifier)
            resource_tail = identifier.split(":", 5)[-1] if identifier.startswith("arn:") else identifier
            name = resource_tail.rsplit("/", 1)[-1].rsplit(":", 1)[-1]
            rows.append(
                {
                    "provider": "aws",
                    "account": account,
                    "region": region,
                    "resource_type": service,
                    "identifier": identifier,
                    "name": bounded_text(name or service, 512),
                    "parent": "",
                    "tag_keys": _tag_keys(item.get("Tags")),
                }
            )
            if len(rows) >= limit:
                break
    elif provider == "azure":
        raw_rows = payload.get("data")
        if raw_rows is None:
            raise CapabilityArgumentError(
                "Azure inventory must be Resource Graph JSON with data"
            )
        source_rows = _bounded_rows(raw_rows, label="Azure Resource Graph data")
        format_name = "azure_resource_graph"
        for item in source_rows:
            total += 1
            identifier = bounded_text(item.get("id"), 1024)
            if not identifier or identifier in seen:
                continue
            seen.add(identifier)
            rows.append(
                {
                    "provider": "azure",
                    "account": bounded_text(item.get("subscriptionId"), 256),
                    "region": bounded_text(item.get("location"), 128),
                    "resource_type": bounded_text(item.get("type"), 256),
                    "identifier": identifier,
                    "name": bounded_text(item.get("name"), 512),
                    "parent": bounded_text(item.get("resourceGroup"), 512),
                    "tag_keys": _tag_keys(item.get("tags")),
                }
            )
            if len(rows) >= limit:
                break
    elif provider == "gcp":
        raw_rows = payload.get("assets")
        if raw_rows is None:
            raise CapabilityArgumentError(
                "GCP inventory must be Cloud Asset Inventory JSON with assets"
            )
        source_rows = _bounded_rows(raw_rows, label="GCP Cloud Asset Inventory assets")
        format_name = "gcp_cloud_asset_inventory"
        for item in source_rows:
            total += 1
            identifier = bounded_text(item.get("name"), 1024)
            if not identifier or identifier in seen:
                continue
            seen.add(identifier)
            resource = item.get("resource")
            resource_map = resource if isinstance(resource, Mapping) else {}
            ancestors = _string_list(item.get("ancestors"), limit=32)
            project = next(
                (
                    ancestor.split("/", 2)[1]
                    for ancestor in ancestors
                    if ancestor.startswith("projects/") and "/" in ancestor
                ),
                "",
            )
            if not project:
                match = re.search(r"/projects/([^/]+)", identifier)
                project = match.group(1) if match else ""
            location = bounded_text(resource_map.get("location"), 128)
            if not location:
                match = re.search(r"/(?:zones|regions)/([^/]+)", identifier)
                location = match.group(1) if match else ""
            rows.append(
                {
                    "provider": "gcp",
                    "account": project,
                    "region": location,
                    "resource_type": bounded_text(item.get("assetType"), 256),
                    "identifier": identifier,
                    "name": bounded_text(
                        resource_map.get("name") or identifier.rsplit("/", 1)[-1],
                        512,
                    ),
                    "parent": ancestors[0] if ancestors else "",
                    "tag_keys": _tag_keys(resource_map.get("labels")),
                }
            )
            if len(rows) >= limit:
                break
    else:
        raise CapabilityArgumentError("provider must be aws, azure or gcp")
    return format_name, rows, total


def inspect_cloud_inventory(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    provider = bounded_text(arguments.get("provider"), 32).casefold()
    if provider not in {"aws", "azure", "gcp"}:
        raise CapabilityArgumentError("provider must be aws, azure or gcp")
    payload, source = _json_mapping(
        arguments,
        workspace,
        label="cloud inventory export",
    )
    limit = bounded_int(
        arguments,
        "limit",
        default=CLOUD_INVENTORY_RESOURCE_LIMIT,
        minimum=1,
        maximum=CLOUD_INVENTORY_RESOURCE_LIMIT,
    )
    format_name, resources, total = _inventory_rows(
        payload,
        provider=provider,
        limit=limit,
    )
    return {
        "kind": "cloud_inventory",
        "status": "ok",
        "summary": f"normalized {len(resources)} read-only {provider} resource(s) from {format_name}",
        "payload": {
            "provider": provider,
            "format": format_name,
            "source": source,
            "resource_count": total,
            "returned_count": len(resources),
            "resources": resources,
            "truncated": total > len(resources),
            "limits": {"resources": limit, "text_bytes": CLOUD_INVENTORY_TEXT_LIMIT},
        },
    }


def _policy_statements(document: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    nested = document.get("PolicyDocument")
    if isinstance(nested, Mapping):
        document = nested
    statements = document.get("Statement", document.get("statement"))
    if isinstance(statements, Mapping):
        statements = [statements]
    if not isinstance(statements, list):
        raise CapabilityArgumentError(
            "IAM relationship input must contain a Statement object or array"
        )
    return [item for item in statements if isinstance(item, Mapping)]


def _principals(value: Any) -> list[str]:
    if isinstance(value, str):
        return [bounded_text(value, 512)] if bounded_text(value, 512) else []
    if isinstance(value, list):
        return _string_list(value, limit=64)
    if isinstance(value, Mapping):
        flattened: list[str] = []
        for key, item in value.items():
            if str(key) in {"AWS", "Service", "Federated", "CanonicalUser"}:
                flattened.extend(_principals(item))
        return list(dict.fromkeys(flattened))[:64]
    return []


def _classify_actions(actions: list[str]) -> tuple[bool, bool, bool, bool]:
    wildcard = False
    can_read = False
    can_write = False
    can_assume = False
    for action in actions:
        lowered = action.casefold()
        operation = lowered.rsplit(":", 1)[-1]
        if "*" in lowered or "?" in lowered:
            wildcard = True
            continue
        if operation == "assumerole" or lowered.endswith(":passrole"):
            can_assume = True
        if operation.startswith(_ACTION_READ_PREFIXES):
            can_read = True
        if operation.startswith(_ACTION_WRITE_PREFIXES):
            can_write = True
    return wildcard, can_read, can_write, can_assume


def inspect_cloud_iam_relationships(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    document, source = _json_mapping(
        arguments,
        workspace,
        label="IAM policy document",
    )
    statements = _policy_statements(document)[:CLOUD_IAM_STATEMENT_LIMIT]
    policy_name = bounded_text(
        arguments.get("name") or document.get("PolicyName") or source,
        512,
    )
    grants: list[dict[str, Any]] = []
    for statement in statements[:CLOUD_IAM_STATEMENT_LIMIT]:
        effect = bounded_text(statement.get("Effect") or statement.get("effect") or "Allow", 16)
        if effect.casefold() not in {"allow", "deny"}:
            effect = "Allow"
        actions = _string_list(
            statement.get("Action", statement.get("action")),
            limit=64,
        )
        resources = _string_list(
            statement.get("Resource", statement.get("resource")),
            limit=64,
        )
        principals = _principals(statement.get("Principal", statement.get("principal")))
        wildcard_action, can_read, can_write, can_assume = _classify_actions(actions)
        grants.append(
            {
                "sid": bounded_text(statement.get("Sid") or statement.get("sid"), 256),
                "effect": effect.title(),
                "principals": principals,
                "actions": actions,
                "resources": resources,
                "wildcard_action": wildcard_action or bool(statement.get("NotAction")),
                "wildcard_resource": bool(statement.get("NotResource"))
                or any("*" in item for item in resources),
                "can_read": can_read,
                "can_write": can_write,
                "can_assume": can_assume,
                "has_condition": bool(statement.get("Condition") or statement.get("condition")),
            }
        )
    return {
        "kind": "cloud_iam_relationships",
        "status": "ok",
        "summary": f"projected {len(grants)} IAM statement relationship group(s)",
        "payload": {
            "source": source,
            "policy_name": policy_name,
            "version": bounded_text(document.get("Version") or document.get("version"), 32),
            "statement_count": len(statements),
            "grants": grants,
            "truncated": len(statements) >= CLOUD_IAM_STATEMENT_LIMIT,
            "limits": {"statements": CLOUD_IAM_STATEMENT_LIMIT},
        },
    }


def _is_public_network(value: Any) -> bool:
    text = bounded_text(value, 128).casefold()
    if text in {"*", "any", "internet", "0.0.0.0/0", "::/0"}:
        return True
    try:
        return ipaddress.ip_network(text, strict=False).prefixlen == 0
    except ValueError:
        return False


def _port_int(value: Any, default: int = -1) -> int:
    if value is None or isinstance(value, bool):
        return default
    try:
        port = int(str(value).strip())
    except (TypeError, ValueError):
        return default
    return port if 0 <= port <= 65535 else default


def _protocol_ports(protocol: Any, from_port: Any = None, to_port: Any = None) -> list[str]:
    name = bounded_text(protocol, 32).casefold() or "all"
    if name in {"-1", "all", "any"} or from_port is None:
        return ["all"]
    start = _port_int(from_port)
    end = _port_int(to_port if to_port is not None else from_port, default=start)
    if start < 0 or end < 0:
        return ["all"]
    if start == end:
        return [f"{name}/{start}"]
    return [f"{name}/{start}-{end}"]


def _port_list(protocol: Any, values: Any) -> list[str]:
    if isinstance(values, str):
        values = [values]
    if not isinstance(values, (list, tuple)) or not values:
        return _protocol_ports(protocol)
    ports: list[str] = []
    for value in values[:64]:
        text = bounded_text(value, 32)
        if not text:
            continue
        if "-" in text:
            start, _, end = text.partition("-")
            ports.extend(_protocol_ports(protocol, start, end))
        else:
            ports.extend(_protocol_ports(protocol, text, text))
    return list(dict.fromkeys(ports))[:64] or _protocol_ports(protocol)


def _network_items(value: Any) -> list[str]:
    if isinstance(value, str):
        values = [value]
    elif isinstance(value, (list, tuple)):
        values = list(value)
    else:
        values = []
    return list(
        dict.fromkeys(bounded_text(item, 128) for item in values if bounded_text(item, 128))
    )[:128]


def _aws_exposure_export(
    payload: Mapping[str, Any],
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    groups = _bounded_rows(payload.get("SecurityGroups"), label="AWS SecurityGroups")
    interfaces = _bounded_rows(
        payload.get("NetworkInterfaces"),
        label="AWS NetworkInterfaces",
    )
    resources: list[dict[str, Any]] = []
    by_group: dict[str, list[str]] = {}
    for interface in interfaces[:CLOUD_INVENTORY_RESOURCE_LIMIT]:
        resource_id = bounded_text(
            interface.get("NetworkInterfaceId")
            or interface.get("PrivateIpAddress")
            or interface.get("SubnetId"),
            1024,
        )
        if not resource_id:
            continue
        groups_raw = interface.get("Groups")
        group_ids = [
            bounded_text(item.get("GroupId"), 512)
            for item in (groups_raw if isinstance(groups_raw, list) else [])
            if isinstance(item, Mapping) and bounded_text(item.get("GroupId"), 512)
        ]
        association = interface.get("Association")
        public_ip = bounded_text(
            association.get("PublicIp") if isinstance(association, Mapping) else "",
            128,
        )
        resources.append(
            {
                "resource_id": resource_id,
                "network": bounded_text(interface.get("VpcId"), 512),
                "groups": group_ids,
                "public_ip": public_ip,
            }
        )
        for group_id in group_ids:
            by_group.setdefault(group_id, []).append(resource_id)
    rows: list[dict[str, Any]] = []
    for group in groups:
        policy_id = bounded_text(group.get("GroupId") or group.get("GroupName"), 512)
        if not policy_id:
            continue
        for permission in _bounded_rows(group.get("IpPermissions"), label="AWS IpPermissions"):
            sources: list[str] = []
            for field, key in (("IpRanges", "CidrIp"), ("Ipv6Ranges", "CidrIpv6")):
                for item in _bounded_rows(permission.get(field), label=f"AWS {field}"):
                    cidr = bounded_text(item.get(key), 128)
                    if cidr:
                        sources.append(cidr)
            for item in _bounded_rows(permission.get("UserIdGroupPairs"), label="AWS UserIdGroupPairs"):
                group_ref = bounded_text(item.get("GroupId"), 512)
                if group_ref:
                    sources.append("group:" + group_ref)
            sources = list(dict.fromkeys(sources)) or ["unspecified"]
            rows.append(
                {
                    "policy_id": policy_id,
                    "network": bounded_text(group.get("VpcId"), 512),
                    "direction": "ingress",
                    "access": "allow",
                    "protocol": bounded_text(permission.get("IpProtocol"), 32) or "all",
                    "ports": _protocol_ports(
                        permission.get("IpProtocol"),
                        permission.get("FromPort"),
                        permission.get("ToPort"),
                    ),
                    "sources": sources,
                    "public": any(_is_public_network(item) for item in sources),
                    "attached_resources": sorted(set(by_group.get(policy_id, ())))[:256],
                }
            )
            if len(rows) >= CLOUD_EXPOSURE_RULE_LIMIT:
                return "aws_security_groups", rows, resources
    return "aws_security_groups", rows, resources


def _azure_exposure_export(
    payload: Mapping[str, Any],
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    raw = payload.get("value")
    if raw is None:
        raw = payload.get("NetworkSecurityGroups")
    items = _bounded_rows(raw, label="Azure NetworkSecurityGroups") if raw is not None else [payload]
    rows: list[dict[str, Any]] = []
    resources: list[dict[str, Any]] = []
    for item in items:
        properties = item.get("properties") if isinstance(item.get("properties"), Mapping) else {}
        policy_id = bounded_text(
            item.get("id") or item.get("name") or properties.get("name"),
            1024,
        )
        if not policy_id:
            continue
        rules = properties.get("securityRules") or item.get("securityRules") or ()
        for raw_rule in _bounded_rows(rules, label="Azure securityRules"):
            rule = raw_rule.get("properties") if isinstance(raw_rule.get("properties"), Mapping) else raw_rule
            direction = bounded_text(rule.get("direction"), 32).casefold()
            access = bounded_text(rule.get("access"), 32).casefold()
            if direction != "inbound" or access != "allow":
                continue
            sources = _network_items(
                rule.get("sourceAddressPrefixes")
                or rule.get("sourceAddressPrefix")
                or rule.get("sourceAddressPrefixes")
            )
            sources = [source for source in sources if source.casefold() not in {"virtualnetwork", "azureloadbalancer"}]
            sources = sources or ["unspecified"]
            protocol = bounded_text(rule.get("protocol"), 128) or "all"
            if protocol.casefold() == "any":
                protocol = "all"
            ports_raw = rule.get("destinationPortRanges") or rule.get("destinationPortRange")
            ports = _port_list(protocol, ports_raw)
            rows.append(
                {
                    "policy_id": policy_id,
                    "network": "",
                    "direction": "ingress",
                    "access": "allow",
                    "protocol": protocol,
                    "ports": ports,
                    "sources": sources,
                    "public": any(_is_public_network(source) for source in sources),
                    "attached_resources": [],
                }
            )
            if len(rows) >= CLOUD_EXPOSURE_RULE_LIMIT:
                return "azure_nsg_rules", rows, resources
    return "azure_nsg_rules", rows, resources


def _gcp_exposure_export(
    payload: Mapping[str, Any],
) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]]]:
    raw = payload.get("items") if payload.get("items") is not None else [payload]
    items = _bounded_rows(raw, label="GCP firewall items")
    rows: list[dict[str, Any]] = []
    for item in items:
        if item.get("disabled") is True:
            continue
        policy_id = bounded_text(item.get("name"), 1024)
        direction = bounded_text(item.get("direction"), 32).casefold() or "ingress"
        if not policy_id or direction != "ingress":
            continue
        sources = _network_items(item.get("sourceRanges"))
        sources = sources or ["unspecified"]
        targets = _network_items(item.get("targetTags")) + _network_items(
            item.get("targetServiceAccounts")
        )
        allowed = _bounded_rows(item.get("allowed"), label="GCP allowed")
        for rule in allowed:
            protocol = bounded_text(rule.get("IPProtocol"), 128) or "all"
            ports = _port_list(protocol, rule.get("ports"))
            rows.append(
                {
                    "policy_id": policy_id,
                    "network": bounded_text(item.get("network"), 1024),
                    "direction": "ingress",
                    "access": "allow",
                    "protocol": protocol,
                    "ports": ports,
                    "sources": sources,
                    "public": any(_is_public_network(source) for source in sources),
                    "attached_resources": targets[:256],
                }
            )
            if len(rows) >= CLOUD_EXPOSURE_RULE_LIMIT:
                return "gcp_firewall_rules", rows, []
    return "gcp_firewall_rules", rows, []


def inspect_cloud_exposure_graph(
    arguments: Mapping[str, Any],
    workspace: Path,
) -> Mapping[str, Any]:
    document, source = _json_mapping(
        arguments,
        workspace,
        label="cloud network exposure export",
    )
    requested = bounded_text(arguments.get("provider"), 32).casefold()
    if not requested:
        if "SecurityGroups" in document or "NetworkInterfaces" in document:
            requested = "aws"
        elif "value" in document or "NetworkSecurityGroups" in document:
            requested = "azure"
        elif "items" in document:
            requested = "gcp"
    if requested == "aws":
        format_name, rows, resources = _aws_exposure_export(document)
    elif requested == "azure":
        format_name, rows, resources = _azure_exposure_export(document)
    elif requested == "gcp":
        format_name, rows, resources = _gcp_exposure_export(document)
    else:
        raise CapabilityArgumentError(
            "cloud exposure export must be an AWS SecurityGroups, Azure NSG or GCP firewall JSON document"
        )
    limit = bounded_int(
        arguments,
        "limit",
        default=CLOUD_EXPOSURE_RULE_LIMIT,
        minimum=1,
        maximum=CLOUD_EXPOSURE_RULE_LIMIT,
    )
    bounded_rows = rows[:limit]
    public_count = sum(1 for row in bounded_rows if row.get("public") is True)
    return {
        "kind": "cloud_exposure_graph",
        "status": "ok",
        "summary": (
            f"normalized {len(bounded_rows)} {requested} exposure rule(s), "
            f"{public_count} public ingress rule(s)"
        ),
        "payload": {
            "provider": requested,
            "format": format_name,
            "source": source,
            "rules": bounded_rows,
            "resources": resources[:CLOUD_INVENTORY_RESOURCE_LIMIT],
            "rule_count": len(rows),
            "returned_count": len(bounded_rows),
            "public_exposure_count": public_count,
            "truncated": len(rows) > len(bounded_rows),
            "limits": {"rules": limit, "text_bytes": CLOUD_INVENTORY_TEXT_LIMIT},
        },
    }


__all__ = [
    "inspect_cloud_exposure_graph",
    "inspect_cloud_inventory",
    "inspect_cloud_iam_relationships",
]
