import json
import os
from pathlib import Path
from collections import Counter

from zabbix_semantics import (NORMALIZATION_VERSION, enrich_event,
                              enrich_trigger, enrich_history, optimize_system_context,
                              prepare_system_analysis)

BASE = Path(__file__).resolve().parent

METRIC_FIELDS = (
    "itemid name key units value quality sample_age_seconds"
)

STAT_FIELDS = (
    "samples min max avg first last change "
    "first_time last_time max_gap_seconds"
)


def pick(data, fields):
    return {
        k: data[k]
        for k in fields.split()
        if k in data
    }


def metric(data, historical=False):
    if historical:
        return pick(data, "itemid name key units")

    return pick(data, METRIC_FIELDS)


def event(data, *, incident=False):
    result = pick(
        data,
        "eventid objectid clock name severity "
        "suppressed r_eventid acknowledged value "
        "recovery_clock duration_seconds"
    )

    if "hosts" in data:
        result["hosts"] = [
            pick(h, "hostid host name")
            for h in data["hosts"]
        ]

    if incident:
        return enrich_event(result, data)

    if "acknowledges" in data:
        result["acknowledges"] = [
            pick(a, "clock action")
            for a in data["acknowledges"]
        ]

    return result


def historical_evidence(row):
    result = pick(row, "itemid name key units host value_map_note")

    if isinstance(row.get("metric"), dict):
        result["metric"] = metric(
            row["metric"], historical=True
        )

    for key, value in row.items():
        if isinstance(value, dict) and "samples" in value:
            result[key] = pick(value, STAT_FIELDS)

    return result


def prepare_context(context, *, optimize_system=True, system_item_config=None):
    mode = context["mode"]

    metadata = pick(
        context,
        "mode collected_at history_start history_end "
        "event_window_hours event_limit_reached "
        "event_time recovery_time duration_seconds"
    )

    evidence = []

    def add(kind, data):
        evidence.append({
            "ref": f"E{len(evidence) + 1:03d}",
            "kind": kind,
            **data
        })

    if mode == "system":
        for host in context["hosts"]:
            summary = pick(
                host,
                "host hostid status total_items data_quality"
            )

            summary["interfaces"] = [
                pick(i, "type available")
                for i in host.get("interfaces", [])
            ]

            add("host", summary)

            for item in host["metrics"]:
                add("metric", {
                    "host": host["host"],
                    **metric(item)
                })

        for category in (
            "active_problems",
            "unmonitored_problems",
            "unverified_problems",
            "recent_events"
        ):
            for item in context.get(category, []):
                add(category, event(item))

    elif mode == "trend":
        for row in context["forecasts"]:
            add("forecast", {
                "host": row["host"],
                "actual": metric(row["actual"]),
                "forecast": metric(row["forecast"]),
                "forecast_horizon": row["forecast_horizon"],
                "model_history_window": row["model_history_window"],
                "last_hour": pick(
                    row["last_hour"], STAT_FIELDS
                )
            })

        for row in context["early_warning"]:
            add("early_warning", {
                "host": row["host"],
                **metric(row)
            })

        metadata["unmapped_forecast_count"] = len(
            context.get("unmapped_forecasts", [])
        )

    elif mode == "incident":
        metadata["incident_normalization_version"] = NORMALIZATION_VERSION
        if "closure_metadata_checked_at" in context:
            metadata["closure_metadata_checked_at"] = context["closure_metadata_checked_at"]
        add("event", event(context["event"], incident=True))

        triggers = context.get("triggers", [])

        if isinstance(triggers, dict):
            triggers = [triggers]

        for trigger in triggers:
            add("trigger", enrich_trigger(pick(
                trigger,
                "triggerid description priority status manual_close"
            )))

        for category in ("evidence", "recovery_evidence"):
            for row in context.get(category, []):
                add(category, enrich_history(
                    historical_evidence(row), category,
                    context.get("event_time"), context.get("recovery_time")
                ))

        if context.get("alerts"):
            add("alert_summary", {
                "eventid": str(context["event"].get("eventid", "")),
                "alert_count": len(context["alerts"]),
                "alerts": context["alerts"],
            })

        if context.get("defense_response"):
            add("defense_response", context["defense_response"])

        metadata["non_numeric_item_count"] = len(
            context.get("non_numeric_items", [])
        )

    else:
        raise ValueError(f"Unsupported analysis mode: {mode}")

    if not evidence:
        raise ValueError("No evidence available")

    prepared = {
        "schema_version": "1.0",
        "metadata": metadata,
        "evidence": evidence
    }
    if mode == "system" and optimize_system:
        return prepare_system_analysis(
            optimize_system_context(prepared, system_item_config)
        )
    if mode == "trend" and context.get("trend_analysis_version") is not None:
        from zabbix_semantics import trend_fact_view
        prepared["metadata"]["trend_analysis_version"] = context["trend_analysis_version"]
        prepared["trend_diagnostics"] = context["trend_diagnostics"]
        prepared["trend_policy"] = context["trend_policy"]
        trend_fact_view(prepared)
    return prepared


def compact_json(data):
    return json.dumps(
        data,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":")
    )


def main():
    os.umask(0o077)

    for mode in ("system", "trend", "incident"):
        source = BASE / f"context-{mode}.json"
        raw = source.read_bytes()

        context = json.loads(raw)
        prepared = prepare_context(context)

        output = compact_json(prepared).encode("utf-8")
        target = BASE / f"ai-input-{mode}.json"

        target.write_bytes(output)
        target.chmod(0o600)

        counts = Counter(
            e["kind"] for e in prepared["evidence"]
        )

        reduction = (1 - len(output) / len(raw)) * 100

        print(f"\n=== {mode.upper()} ===")
        print("Original bytes:", len(raw))
        print("Prepared bytes:", len(output))
        print(f"Size reduction: {reduction:.2f}%")
        print("Evidence records:", len(prepared["evidence"]))
        print("Evidence types:", dict(counts))
        print("Saved:", target)

    print("\n=== CONTEXT PREPARATION COMPLETED ===")


if __name__ == "__main__":
    main()
