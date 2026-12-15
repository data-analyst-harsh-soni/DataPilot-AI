
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from uuid import uuid4

from app.services.data_profiler import profile_dataset
from app.services.data_quality import validate_dataset
from app.services.data_intelligence import generate_data_intelligence
from app.services.file_loader import dataset_read_cache
from app.services.failure_analyzer import sanitize_error_summary
from app.services.quality_history import save_quality_report
from app.services import dataops_history
from app.services.dataops_history import (
    create_dataops_run,
    update_dataops_run,
)
from app.services.notification_service import (
    emit_alert_event_safe,
    evaluate_post_pipeline_observability_alerts,
)


def generate_dataops_report(
    file_path: str,
    original_filename: str | None = None,
) -> dict:

    path = Path(file_path).resolve()

    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    if path.suffix.lower() not in {".csv", ".xlsx", ".json"}:
        raise ValueError("Supported formats: CSV, XLSX, JSON")

    # Preserve original uploaded filename
    display_name = (
        Path(original_filename).name
        if original_filename
        else path.name
    )

    run_id = uuid4().hex
    start_time = perf_counter()

    stages = {}
    results = {}
    current_stage = "initialization"

    # Create execution history
    create_dataops_run(run_id, display_name)

    def execute_stage(name, function):
        stage_start = perf_counter()
        stage_started_at = datetime.now(timezone.utc).isoformat()

        try:
            output = function()
            stage_completed_at = datetime.now(timezone.utc).isoformat()

            stages[name] = {
                "run_id": run_id,
                "stage_name": name,
                "status": "completed",
                "started_at": stage_started_at,
                "completed_at": stage_completed_at,
                "duration_ms": round(
                    (perf_counter() - stage_start) * 1000, 2
                ),
            }

            return output

        except Exception as exc:
            stage_completed_at = datetime.now(timezone.utc).isoformat()
            safe_err = sanitize_error_summary(exc) or "Stage execution failed"
            stages[name] = {
                "run_id": run_id,
                "stage_name": name,
                "status": "failed",
                "started_at": stage_started_at,
                "completed_at": stage_completed_at,
                "error": safe_err,
                "duration_ms": round(
                    (perf_counter() - stage_start) * 1000, 2
                ),
            }
            raise

    try:
        with dataset_read_cache():
            # STAGE 1: DATA PROFILING
            current_stage = "profiling"

            results["profile"] = execute_stage(
                "profiling",
                lambda: profile_dataset(str(path)),
            )

            results["profile"]["dataset"] = display_name

            # STAGE 2: FLEXIBLE SCHEMA-AWARE DATA QUALITY
            current_stage = "quality_validation"

            def run_quality():
                report = validate_dataset(
                    str(path),
                    run_id=run_id,
                )

                report["dataset"] = display_name

                saved = save_quality_report(report)

                return {
                    "report": report,
                    "database_record": saved,
                }

            results["quality"] = execute_stage(
                "quality_validation",
                run_quality,
            )

            # DETECT DATASET SCHEMA AND VALIDATION STATUS
            quality_report = results["quality"]["report"]

            schema = quality_report["schema"]

            validation_status = quality_report["validation_status"]

            # STAGE 3: DATA INTELLIGENCE
            current_stage = "data_intelligence"

            def run_intelligence():
                return generate_data_intelligence(
                    str(path),
                    schema=schema,
                    display_name=display_name,
                )

            results["intelligence"] = execute_stage(
                "data_intelligence",
                run_intelligence,
            )

        # PIPELINE COMPLETED
        duration_ms = round(
            (perf_counter() - start_time) * 1000, 2
        )

        update_dataops_run(
            run_id=run_id,
            status="completed",
            stages=stages,
            result=results,
            duration_ms=duration_ms,
        )

        evaluate_post_pipeline_observability_alerts(
            run_id=run_id,
            dataset=display_name,
            status="completed",
            duration_ms=duration_ms,
            quality_score=quality_report.get("quality_score"),
            preferred_session_factory=dataops_history.SessionLocal,
        )

        return {
            "run_id": run_id,
            "dataset": display_name,
            "schema": schema,
            "validation_status": validation_status,
            "status": "completed",
            "duration_ms": duration_ms,
            "stages": stages,
            "results": results,
        }

    except Exception as exc:

        duration_ms = round(
            (perf_counter() - start_time) * 1000, 2
        )
        safe_exc = sanitize_error_summary(exc) or "Pipeline execution failed"

        if current_stage not in stages:
            now_iso = datetime.now(timezone.utc).isoformat()
            stages[current_stage] = {
                "run_id": run_id,
                "stage_name": current_stage,
                "status": "failed",
                "started_at": now_iso,
                "completed_at": now_iso,
                "error": safe_exc,
            }

        update_dataops_run(
            run_id=run_id,
            status="failed",
            stages=stages,
            result=results,
            error=f"{current_stage}: {safe_exc}",
            duration_ms=duration_ms,
        )

        emit_alert_event_safe(
            event_type="pipeline_failure",
            title=f"DataOps pipeline failed: {display_name}",
            message=f"Run {run_id} failed at stage '{current_stage}': {safe_exc}",
            source_type="dataops_run",
            source_id=run_id,
            metrics={"failure_streak": 1},
            metadata={
                "run_id": run_id,
                "dataset": display_name,
                "failed_stage": current_stage,
                "error_summary": safe_exc,
            },
            preferred_session_factory=dataops_history.SessionLocal,
        )

        return {
            "run_id": run_id,
            "dataset": display_name,
            "schema": (
                results.get("quality", {})
                .get("report", {})
                .get("schema")
            ),
            "validation_status": (
                results.get("quality", {})
                .get("report", {})
                .get("validation_status")
            ),
            "status": "failed",
            "failed_stage": current_stage,
            "error": safe_exc,
            "duration_ms": duration_ms,
            "stages": stages,
            "partial_results": results,
        }
