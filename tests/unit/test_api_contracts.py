from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "services" / "control_plane"))
sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from agent.core.tool_registry import ToolRegistry  # noqa: E402
from netsec_control_plane.api_contracts import (  # noqa: E402
    ApiContractImportRequest,
    ApiContractStore,
    parse_openapi_spec,
    parse_postman_collection,
)


def test_parse_openapi_spec_builds_endpoint_matrix() -> None:
    spec = {
        "openapi": "3.0.0",
        "security": [{"apiKey": []}],
        "paths": {
            "/items": {
                "get": {
                    "operationId": "listItems",
                    "summary": "list items",
                    "parameters": [{"name": "limit", "in": "query"}],
                },
                "post": {"operationId": "createItem", "requestBody": {"required": True}},
            },
            "/items/{id}": {
                "delete": {"operationId": "deleteItem", "parameters": [{"name": "id", "in": "path"}]}
            },
        },
    }
    endpoints = parse_openapi_spec(spec, base_url="https://app.example.test")
    by_key = {endpoint.key(): endpoint for endpoint in endpoints}
    assert "GET /items" in by_key
    assert by_key["GET /items"].requires_auth is True
    assert "limit" in by_key["GET /items"].parameters
    assert by_key["POST /items"].has_body is True
    assert "DELETE /items/{id}" in by_key
    assert by_key["DELETE /items/{id}"].requires_auth is True


def test_parse_postman_collection_recursive_items() -> None:
    collection = {
        "info": {"name": "demo"},
        "item": [
            {
                "name": "users",
                "item": [
                    {
                        "name": "get user",
                        "request": {"method": "GET", "url": "https://app.example.test/users/1"},
                    },
                    {
                        "name": "create user",
                        "request": {
                            "method": "POST",
                            "url": {"raw": "https://app.example.test/users", "path": ["users"]},
                            "body": {"mode": "raw"},
                        },
                    },
                ],
            }
        ],
    }
    endpoints = parse_postman_collection(collection)
    by_key = {endpoint.key(): endpoint for endpoint in endpoints}
    assert "GET /users/1" in by_key
    assert "POST /users" in by_key
    assert by_key["POST /users"].has_body is True


def test_api_contract_store_roundtrip(tmp_path: Path) -> None:
    store = ApiContractStore(tmp_path / "api-contracts.json")
    contract = store.create(
        "eng-1",
        ApiContractImportRequest(
            source="openapi",
            name="orders-api",
            base_url="https://app.example.test",
            spec={"paths": {"/orders": {"get": {"operationId": "listOrders"}}}},
        ),
    )
    assert contract.endpoints[0].key() == "GET /orders"
    assert store.get("eng-1", contract.contract_id) is not None
    assert len(store.list("eng-1")) == 1
    assert store.list("eng-2") == ()


def test_api_contract_tools_registered_in_registry() -> None:
    registry = ToolRegistry.from_file(
        Path(__file__).resolve().parents[2] / "configs" / "shared" / "tool-registry.yaml"
    )
    for tool_id in ("api_contract_import", "api_contract_list"):
        tool = registry.get(tool_id)
        assert tool is not None, tool_id
        assert tool.input_schema is not None, tool_id
