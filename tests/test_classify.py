from datetime import UTC, datetime, timedelta

from factories import make_alert_record, make_investigation

from alert_correlator import models
from alert_correlator.classify import ClassificationInputs, DecisionKind, classify

_T0 = datetime(2026, 6, 19, 10, 0, tzinfo=UTC)


def _candidate(
    service_names: list[str],
    *,
    resource_type: str = "spanner_database",
    resource_identifier: str = "db-shared",
) -> models.CorrelationCandidate:
    return models.CorrelationCandidate(
        resource_type=resource_type,
        resource_identifier=resource_identifier,
        service_names=service_names,
    )


def test_single_pending_open_alert_is_classified_independent() -> None:
    anchor = make_alert_record(severity=models.Severity.HIGH)

    decision = classify(ClassificationInputs(anchor=anchor))

    assert decision.kind is DecisionKind.INDEPENDENT
    assert len(decision.new_investigations) == 1
    planned = decision.new_investigations[0]
    assert planned.origin is models.InvestigationOrigin.INDEPENDENT
    assert planned.severity is models.Severity.HIGH
    assert planned.alert_record_ids == [anchor.alert_record_id]


def test_already_classified_alert_is_a_no_op() -> None:
    anchor = make_alert_record(
        classification=models.AlertClassification.INDEPENDENT,
        investigation_id="inv-existing",
    )

    decision = classify(ClassificationInputs(anchor=anchor))

    assert decision.kind is DecisionKind.NO_OP
    assert decision.new_investigations == []


def test_incident_closed_before_classification_is_self_resolved() -> None:
    anchor = make_alert_record(
        monitoring_state=models.MonitoringState.CLOSED,
        monitoring_closed_at=make_alert_record().monitoring_opened_at,
    )

    decision = classify(ClassificationInputs(anchor=anchor))

    assert decision.kind is DecisionKind.SELF_RESOLVED
    assert decision.new_investigations == []


def test_fingerprint_match_on_active_investigation_is_duplicate() -> None:
    anchor = make_alert_record()
    active = make_investigation(status=models.InvestigationStatus.OPEN)

    decision = classify(
        ClassificationInputs(anchor=anchor, duplicate_investigation=active)
    )

    assert decision.kind is DecisionKind.DUPLICATE
    assert decision.new_investigations == []
    assert decision.attachment is not None
    assert decision.attachment.investigation_id == active.investigation_id
    assert decision.attachment.alert_record_id == anchor.alert_record_id
    assert decision.attachment.classification is models.AlertClassification.DUPLICATE


def test_late_alert_sharing_candidate_attaches_to_correlated_investigation() -> None:
    anchor = make_alert_record(service_name="svc-late", monitoring_opened_at=_T0)
    candidate = _candidate(["svc-a", "svc-b", "svc-c"])
    investigation = make_investigation(
        investigation_id="inv-correlated",
        correlation_candidates=[candidate],
        created_at=_T0 - timedelta(seconds=30),
    )
    confirmed = _candidate(["svc-a", "svc-b", "svc-c", "svc-late"])

    decision = classify(
        ClassificationInputs(
            anchor=anchor,
            recent_correlated_investigations=[investigation],
            late_shared_infrastructure=[confirmed],
            classification_time=_T0,
            late_attachment_seconds=130,
        )
    )

    assert decision.kind is DecisionKind.LATE_CORRELATED
    assert decision.new_investigations == []
    assert decision.attachment is not None
    assert decision.attachment.investigation_id == investigation.investigation_id
    assert decision.attachment.classification is models.AlertClassification.CORRELATED


def test_late_alert_does_not_attach_outside_recency_bound() -> None:
    anchor = make_alert_record(service_name="svc-late", monitoring_opened_at=_T0)
    candidate = _candidate(["svc-a", "svc-b", "svc-c"])
    stale = make_investigation(
        correlation_candidates=[candidate],
        created_at=_T0 - timedelta(seconds=131),
    )
    confirmed = _candidate(["svc-a", "svc-b", "svc-c", "svc-late"])

    decision = classify(
        ClassificationInputs(
            anchor=anchor,
            recent_correlated_investigations=[stale],
            late_shared_infrastructure=[confirmed],
            classification_time=_T0,
            late_attachment_seconds=130,
        )
    )

    assert decision.kind is DecisionKind.INDEPENDENT
    assert decision.attachment is None
    assert decision.new_investigations[0].alert_record_ids == [anchor.alert_record_id]


def test_three_distinct_services_sharing_infrastructure_form_a_correlated_group() -> (
    None
):
    anchor = make_alert_record(
        service_name="svc-a", severity=models.Severity.MEDIUM, monitoring_opened_at=_T0
    )
    b = make_alert_record(
        service_name="svc-b",
        severity=models.Severity.CRITICAL,
        monitoring_opened_at=_T0 + timedelta(seconds=10),
    )
    c = make_alert_record(
        service_name="svc-c",
        severity=models.Severity.LOW,
        monitoring_opened_at=_T0 + timedelta(seconds=20),
    )
    candidate = _candidate(["svc-a", "svc-b", "svc-c"])

    decision = classify(
        ClassificationInputs(
            anchor=anchor,
            cohort=[anchor, b, c],
            shared_infrastructure=[candidate],
        )
    )

    assert decision.kind is DecisionKind.CORRELATED_GROUP
    assert len(decision.new_investigations) == 1
    inv = decision.new_investigations[0]
    assert inv.origin is models.InvestigationOrigin.CORRELATED
    assert inv.severity is models.Severity.CRITICAL
    assert set(inv.alert_record_ids) == {
        anchor.alert_record_id,
        b.alert_record_id,
        c.alert_record_id,
    }
    assert inv.correlation_candidates == [candidate]


def test_two_service_near_miss_stays_independent() -> None:
    anchor = make_alert_record(service_name="svc-a", monitoring_opened_at=_T0)
    b = make_alert_record(
        service_name="svc-b", monitoring_opened_at=_T0 + timedelta(seconds=10)
    )
    # A candidate would cover three services, but only two are present in-window.
    candidate = _candidate(["svc-a", "svc-b", "svc-c"])

    decision = classify(
        ClassificationInputs(
            anchor=anchor, cohort=[anchor, b], shared_infrastructure=[candidate]
        )
    )

    assert decision.kind is DecisionKind.INDEPENDENT
    assert len(decision.new_investigations) == 2
    assert all(
        inv.origin is models.InvestigationOrigin.INDEPENDENT
        for inv in decision.new_investigations
    )


def test_minus_60_and_plus_60_pair_do_not_share_one_window() -> None:
    anchor = make_alert_record(service_name="svc-a", monitoring_opened_at=_T0)
    earlier = make_alert_record(
        service_name="svc-b", monitoring_opened_at=_T0 - timedelta(seconds=60)
    )
    later = make_alert_record(
        service_name="svc-c", monitoring_opened_at=_T0 + timedelta(seconds=60)
    )
    candidate = _candidate(["svc-a", "svc-b", "svc-c"])

    decision = classify(
        ClassificationInputs(
            anchor=anchor,
            cohort=[anchor, earlier, later],
            shared_infrastructure=[candidate],
        )
    )

    # Three distinct services exist, but no 60s window holds all three at once.
    assert decision.kind is DecisionKind.INDEPENDENT
    assert len(decision.new_investigations) == 3


def test_three_services_without_shared_infrastructure_stay_independent() -> None:
    anchor = make_alert_record(service_name="svc-a", monitoring_opened_at=_T0)
    b = make_alert_record(
        service_name="svc-b", monitoring_opened_at=_T0 + timedelta(seconds=10)
    )
    c = make_alert_record(
        service_name="svc-c", monitoring_opened_at=_T0 + timedelta(seconds=20)
    )

    decision = classify(
        ClassificationInputs(
            anchor=anchor, cohort=[anchor, b, c], shared_infrastructure=[]
        )
    )

    assert decision.kind is DecisionKind.INDEPENDENT
    assert len(decision.new_investigations) == 3


def test_graph_degradation_marks_each_independent_investigation() -> None:
    records = _cohort_by_service(["svc-a", "svc-b", "svc-c"])

    decision = classify(
        ClassificationInputs(
            anchor=records["svc-a"],
            cohort=list(records.values()),
            graph_degraded=True,
        )
    )

    assert decision.kind is DecisionKind.INDEPENDENT
    assert all(
        investigation.origin is models.InvestigationOrigin.INDEPENDENT
        and investigation.correlation_mode is models.CorrelationMode.DEGRADED_NO_KG
        for investigation in decision.new_investigations
    )


def _cohort_by_service(services: list[str]) -> dict[str, models.AlertRecord]:
    return {
        service: make_alert_record(
            service_name=service,
            monitoring_opened_at=_T0 + timedelta(seconds=index * 5),
        )
        for index, service in enumerate(services)
    }


def test_overlapping_candidates_resolve_greedily_by_widest_coverage() -> None:
    records = _cohort_by_service(["a", "b", "c", "d", "e"])
    anchor = records["a"]
    wide = _candidate(["a", "b", "c", "d"], resource_identifier="wide")
    narrow = _candidate(["c", "d", "e"], resource_identifier="narrow")

    decision = classify(
        ClassificationInputs(
            anchor=anchor,
            cohort=list(records.values()),
            shared_infrastructure=[narrow, wide],
        )
    )

    assert decision.kind is DecisionKind.CORRELATED_GROUP
    correlated = [
        inv
        for inv in decision.new_investigations
        if inv.origin is models.InvestigationOrigin.CORRELATED
    ]
    independent = [
        inv
        for inv in decision.new_investigations
        if inv.origin is models.InvestigationOrigin.INDEPENDENT
    ]
    assert len(correlated) == 1
    assert set(correlated[0].alert_record_ids) == {
        records[s].alert_record_id for s in ("a", "b", "c", "d")
    }
    # The narrow candidate has only one unassigned service left (e) — no group.
    assert len(independent) == 1
    assert independent[0].alert_record_ids == [records["e"].alert_record_id]


def test_overlapping_candidates_break_ties_by_stable_resource_ordering() -> None:
    records = _cohort_by_service(["a", "b", "c", "d"])
    anchor = records["a"]
    first = _candidate(
        ["a", "b", "c"], resource_type="gcs_bucket", resource_identifier="aaa"
    )
    second = _candidate(
        ["a", "b", "d"], resource_type="gcs_bucket", resource_identifier="bbb"
    )

    # Pass them in reverse order to prove the outcome is input-order independent.
    decision = classify(
        ClassificationInputs(
            anchor=anchor,
            cohort=list(records.values()),
            shared_infrastructure=[second, first],
        )
    )

    correlated = [
        inv
        for inv in decision.new_investigations
        if inv.origin is models.InvestigationOrigin.CORRELATED
    ]
    assert len(correlated) == 1
    # The stably-lower key (aaa) wins the tie, so its service set forms the group.
    assert set(correlated[0].alert_record_ids) == {
        records[s].alert_record_id for s in ("a", "b", "c")
    }
