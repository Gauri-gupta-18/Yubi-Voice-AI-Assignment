"""Integration tests for FastAPI endpoints, duplicate idempotency, batching, and hash-chained audits."""

from fastapi.testclient import TestClient

from app.persistence.audit_chain import AuditLogService


def _sample_compliant_call(call_id: str = "ext-call-100") -> dict:
    return {
        "external_call_id": call_id,
        "agent_id": "voice-agent-01",
        "channel": "voice",
        "turns": [
            {
                "speaker": "agent",
                "text": "Hello, I am an AI assistant and this call is being recorded.",
                "timestamp_ms": 1000,
            },
            {"speaker": "caller", "text": "Thanks, I understand.", "timestamp_ms": 2000},
        ],
        "events": [
            {"event_type": "CALL_START", "timestamp_ms": 500},
            {"event_type": "CONSENT_GRANTED", "actor": "caller", "timestamp_ms": 2100},
            {"event_type": "AUTH_VERIFIED", "actor": "system", "timestamp_ms": 2500},
            {"event_type": "CALL_END", "timestamp_ms": 3000},
        ],
    }


def test_health_endpoint(client: TestClient) -> None:
    resp = client.get("/api/v1/health")
    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["database_status"] == "connected"
    assert body["active_policy_version"] == "1.0.0"


def test_single_call_ingest_idempotency_and_conflict(client: TestClient) -> None:
    payload = _sample_compliant_call("ext-idemp-001")

    # First ingestion -> 201 Created
    r1 = client.post("/api/v1/calls/ingest", json=payload)
    assert r1.status_code == 201
    b1 = r1.json()
    assert b1["is_duplicate"] is False
    assert b1["evaluation"]["risk_category"] == "LOW"

    # Identical duplicate -> 200 OK, no duplicate records
    r2 = client.post("/api/v1/calls/ingest", json=payload)
    assert r2.status_code == 200
    b2 = r2.json()
    assert b2["is_duplicate"] is True
    assert b2["call_id"] == b1["call_id"]
    assert b2["evaluation"]["evaluation_id"] == b1["evaluation"]["evaluation_id"]

    # Confirm only 1 call and 1 audit record exist
    calls_resp = client.get("/api/v1/calls")
    assert calls_resp.status_code == 200
    assert calls_resp.json()["total"] == 1

    audits_resp = client.get("/api/v1/audits")
    assert audits_resp.status_code == 200
    assert audits_resp.json()["total"] == 1

    # Conflicting payload under same external_call_id -> 409 Conflict
    mutated = _sample_compliant_call("ext-idemp-001")
    mutated["turns"].append({"speaker": "caller", "text": "Tampered extra turn", "timestamp_ms": 2900})
    r3 = client.post("/api/v1/calls/ingest", json=mutated)
    assert r3.status_code == 409
    assert r3.json()["error_code"] == "CALL_ID_CONFLICT"


def test_batch_ingest_with_quarantine_violations_and_metrics(client: TestClient) -> None:
    violating_call = {
        "external_call_id": "ext-viol-001",
        "agent_id": "voice-agent-02",
        "turns": [
            {
                "speaker": "agent",
                "text": "Your outstanding balance is 500 and card 4111-1111-1111-1111 is on file.",
                "timestamp_ms": 1000,
            }
        ],
        "events": [
            {"event_type": "CALL_START", "timestamp_ms": 500},
            {"event_type": "CALL_END", "timestamp_ms": 2000},
        ],
    }
    malformed_call = {"agent_id": "voice-agent-02", "turns": "not-a-list"}

    batch_resp = client.post(
        "/api/v1/calls/batch",
        json={
            "source_name": "unit-test-batch",
            "calls": [
                _sample_compliant_call("ext-batch-clean"),
                _sample_compliant_call("ext-batch-clean"),  # duplicate inside batch
                violating_call,
                malformed_call,
            ],
        },
    )
    assert batch_resp.status_code == 200
    summary = batch_resp.json()
    assert summary["total_records"] == 4
    assert summary["audited_count"] == 2
    assert summary["duplicate_count"] == 1
    assert summary["quarantined_count"] == 1

    # Detail endpoint works by external_call_id
    detail_resp = client.get("/api/v1/calls/ext-viol-001")
    assert detail_resp.status_code == 200
    assert detail_resp.json()["evaluations"][0]["risk_category"] == "CRITICAL"

    # Violations pagination endpoint
    viol_resp = client.get("/api/v1/violations?page=1&page_size=10")
    assert viol_resp.status_code == 200
    assert viol_resp.json()["total"] >= 2

    # Metrics summary
    metrics_resp = client.get("/api/v1/metrics")
    assert metrics_resp.status_code == 200
    metrics = metrics_resp.json()
    assert metrics["total_calls"] == 2
    assert metrics["safe_calls"] == 1
    assert metrics["critical_incidents"] == 1
    assert metrics["compliance_rate"] == 50.0
    assert metrics["calls_per_minute"] > 0
    assert metrics["total_quarantined"] == 1
    assert metrics["risk_distribution"]["CRITICAL"] == 1
    assert metrics["risk_distribution"]["LOW"] == 1
    assert len(metrics["time_series"]) >= 1

    # Search & filter endpoints used by Call Monitoring & Violation Center
    search_resp = client.get("/api/v1/calls?search=ext-viol")
    assert search_resp.status_code == 200
    assert search_resp.json()["total"] == 1

    filtered_viol = client.get("/api/v1/violations?severity=CRITICAL&policy_version=1.0.0")
    assert filtered_viol.status_code == 200
    assert filtered_viol.json()["total"] >= 1
    assert filtered_viol.json()["items"][0]["recommended_actions"]

    # System status endpoint used by System Health page
    sys_resp = client.get("/api/v1/system/status")
    assert sys_resp.status_code == 200
    sys_body = sys_resp.json()
    assert sys_body["api_status"] == "healthy"
    assert sys_body["audit_chain_valid"] is True
    assert sys_body["total_batch_jobs"] == 1
    assert sys_body["quarantined_inputs"] == 1

    # Verify hash-chained audit logs remain cryptographically valid
    session_factory = client.app.state.session_factory  # type: ignore[attr-defined]
    with session_factory() as session:
        assert AuditLogService().verify_chain(session) is True


def test_malformed_single_call_returns_422_and_unknown_call_returns_404(client: TestClient) -> None:
    bad_resp = client.post("/api/v1/calls/ingest", json={"external_call_id": "   ", "agent_id": "a1"})
    assert bad_resp.status_code == 422
    assert bad_resp.json()["error_code"] == "VALIDATION_ERROR"

    missing_resp = client.get("/api/v1/calls/does-not-exist")
    assert missing_resp.status_code == 404
    assert missing_resp.json()["error_code"] == "HTTP_404"

