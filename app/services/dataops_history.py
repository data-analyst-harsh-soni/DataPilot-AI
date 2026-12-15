
from datetime import datetime, timezone, timedelta

from sqlalchemy import func
from sqlalchemy.orm import sessionmaker

from app.database import engine
from app.models import DataOpsRun


SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)


# --------------------------------------------------
# 1. CREATE DATAOPS RUN
# --------------------------------------------------

def create_dataops_run(run_id: str, dataset: str):
    db = SessionLocal()

    try:
        record = DataOpsRun(
            run_id=run_id,
            dataset=dataset,
            status="running",
            stages={},
            result=None,
            started_at=datetime.now(timezone.utc),
        )

        db.add(record)
        db.commit()
        db.refresh(record)

        return {
            "run_id": record.run_id,
            "dataset": record.dataset,
            "status": record.status,
            "started_at": (
                record.started_at.isoformat()
                if record.started_at else None
            ),
        }

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


# --------------------------------------------------
# 2. UPDATE DATAOPS RUN
# --------------------------------------------------

def update_dataops_run(
    run_id: str,
    status: str,
    stages: dict,
    result: dict | None = None,
    error: str | None = None,
    duration_ms: float | None = None,
):
    db = SessionLocal()

    try:
        record = (
            db.query(DataOpsRun)
            .filter(DataOpsRun.run_id == run_id)
            .first()
        )

        if not record:
            raise ValueError(f"Run not found: {run_id}")

        record.status = status
        record.stages = stages
        record.result = result
        record.error = error
        record.duration_ms = duration_ms

        if status in ("completed", "failed"):
            record.completed_at = datetime.now(timezone.utc)

        db.commit()
        db.refresh(record)

        return {
            "run_id": record.run_id,
            "status": record.status,
            "duration_ms": record.duration_ms,
            "completed_at": (
                record.completed_at.isoformat()
                if record.completed_at else None
            ),
        }

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


# --------------------------------------------------
# 3. LIGHTWEIGHT DATAOPS HISTORY
# --------------------------------------------------

def get_dataops_history(
    page: int = 1,
    page_size: int = 10,
    status: str | None = None,
    dataset: str | None = None,
):
    db = SessionLocal()

    try:
        query = db.query(DataOpsRun)

        # Status filter
        if status:
            query = query.filter(
                DataOpsRun.status == status
            )

        # Dataset name search
        if dataset:
            query = query.filter(
                DataOpsRun.dataset.ilike(f"%{dataset}%")
            )

        # Total matching records
        total = query.count()

        # Pagination
        records = (
            query
            .order_by(DataOpsRun.started_at.desc())
            .offset((page - 1) * page_size)
            .limit(page_size)
            .all()
        )

        total_pages = (
            (total + page_size - 1) // page_size
            if total else 0
        )

        # Return lightweight records only
        history = [
            {
                "run_id": record.run_id,
                "dataset": record.dataset,
                "status": record.status,
                "error": record.error,
                "started_at": (
                    record.started_at.isoformat()
                    if record.started_at else None
                ),
                "completed_at": (
                    record.completed_at.isoformat()
                    if record.completed_at else None
                ),
                "duration_ms": record.duration_ms,
            }
            for record in records
        ]

        return {
            "total": total,
            "page": page,
            "page_size": page_size,
            "total_pages": total_pages,
            "history": history,
        }

    finally:
        db.close()


# --------------------------------------------------
# 4. COMPLETE DATAOPS RUN DETAILS
# --------------------------------------------------

def get_dataops_run(run_id: str):
    db = SessionLocal()

    try:
        record = (
            db.query(DataOpsRun)
            .filter(DataOpsRun.run_id == run_id)
            .first()
        )

        if not record:
            return None

        return {
            "run_id": record.run_id,
            "dataset": record.dataset,
            "status": record.status,
            "stages": record.stages,
            "result": record.result,
            "error": record.error,
            "started_at": (
                record.started_at.isoformat()
                if record.started_at else None
            ),
            "completed_at": (
                record.completed_at.isoformat()
                if record.completed_at else None
            ),
            "duration_ms": record.duration_ms,
        }

    finally:
        db.close()


# --------------------------------------------------
# 5. DATAOPS SUMMARY
# --------------------------------------------------

def get_dataops_summary():
    db = SessionLocal()

    try:
        status_counts = (
            db.query(
                DataOpsRun.status,
                func.count(DataOpsRun.id),
            )
            .group_by(DataOpsRun.status)
            .all()
        )

        counts = {
            status: count
            for status, count in status_counts
        }

        total_runs = sum(counts.values())
        completed_runs = counts.get("completed", 0)
        failed_runs = counts.get("failed", 0)
        running_runs = counts.get("running", 0)

        finished_runs = completed_runs + failed_runs

        success_rate = (
            round(completed_runs / finished_runs * 100, 2)
            if finished_runs else 0.0
        )

        return {
            "total_runs": total_runs,
            "completed_runs": completed_runs,
            "failed_runs": failed_runs,
            "running_runs": running_runs,
            "success_rate": success_rate,
        }

    finally:
        db.close()


# --------------------------------------------------
# 6. RECOVER STALE DATAOPS RUNS
# --------------------------------------------------

def recover_stale_runs(timeout_minutes: int = 60):
    db = SessionLocal()

    try:
        cutoff_time = (
            datetime.now(timezone.utc)
            - timedelta(minutes=timeout_minutes)
        )

        stale_runs = (
            db.query(DataOpsRun)
            .filter(
                DataOpsRun.status == "running",
                DataOpsRun.started_at < cutoff_time,
            )
            .all()
        )

        recovered_count = len(stale_runs)

        for record in stale_runs:
            record.status = "failed"

            record.error = (
                f"Execution timed out: exceeded "
                f"{timeout_minutes} minutes"
            )

            completed_utc = datetime.now(timezone.utc)
            record.completed_at = completed_utc

            started_utc = record.started_at
            if started_utc and started_utc.tzinfo is None:
                started_utc = started_utc.replace(tzinfo=timezone.utc)

            record.duration_ms = (
                round((completed_utc - started_utc).total_seconds() * 1000, 2)
                if started_utc
                else None
            )

            record.stages = {
                **(record.stages or {}),
                "recovery": {
                    "status": "failed",
                    "reason": "stale_execution",
                    "completed_at": completed_utc.isoformat(),
                },
            }

        db.commit()

        return {
            "recovered_count": recovered_count,
            "timeout_minutes": timeout_minutes,
            "recovered_run_ids": [
                record.run_id for record in stale_runs
            ],
        }

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()

# --------------------------------------------------
# 7. DATAOPS MONITORING METRICS
# --------------------------------------------------


def get_dataops_metrics():
    db = SessionLocal()

    try:
        records = list(
            reversed(
                db.query(
                    DataOpsRun.run_id,
                    DataOpsRun.dataset,
                    DataOpsRun.status,
                    DataOpsRun.duration_ms,
                    DataOpsRun.started_at,
                    DataOpsRun.stages,
                )
                .order_by(DataOpsRun.started_at.desc())
                .limit(1000)
                .all()
            )
        )

        total_runs = len(records)

        completed = sum(r.status == "completed" for r in records)
        failed = sum(r.status == "failed" for r in records)
        running = sum(r.status == "running" for r in records)

        finished = completed + failed

        success_rate = (
            round(completed / finished * 100, 2)
            if finished else 0.0
        )

        # Separate execution durations by status
        completed_records = [
            r for r in records
            if r.status == "completed" and r.duration_ms is not None
        ]

        failed_records = [
            r for r in records
            if r.status == "failed" and r.duration_ms is not None
        ]

        all_durations = [
            r.duration_ms for r in records
            if r.duration_ms is not None
        ]

        completed_durations = [
            r.duration_ms for r in completed_records
        ]

        failed_durations = [
            r.duration_ms for r in failed_records
        ]

        def average(values):
            return round(sum(values) / len(values), 2) if values else 0.0

        fastest_run = (
            min(completed_records, key=lambda r: r.duration_ms)
            if completed_records else None
        )

        slowest_run = (
            max(completed_records, key=lambda r: r.duration_ms)
            if completed_records else None
        )

        # Dataset-wise metrics
        dataset_stats = {}

        for r in records:
            name = r.dataset

            if name not in dataset_stats:
                dataset_stats[name] = {
                    "total_runs": 0,
                    "completed_runs": 0,
                    "failed_runs": 0,
                    "running_runs": 0,
                    "completed_durations": [],
                    "failed_durations": [],
                }

            stats = dataset_stats[name]
            stats["total_runs"] += 1

            if r.status == "completed":
                stats["completed_runs"] += 1

                if r.duration_ms is not None:
                    stats["completed_durations"].append(r.duration_ms)

            elif r.status == "failed":
                stats["failed_runs"] += 1

                if r.duration_ms is not None:
                    stats["failed_durations"].append(r.duration_ms)

            elif r.status == "running":
                stats["running_runs"] += 1

        dataset_metrics = {}

        for name, stats in dataset_stats.items():
            completed_values = stats.pop("completed_durations")
            failed_values = stats.pop("failed_durations")

            stats["average_duration_ms"] = average(completed_values)
            stats["average_failed_duration_ms"] = average(failed_values)

            dataset_metrics[name] = stats

        # Stage-wise metrics
        stage_stats = {}

        for r in records:
            stages = r.stages or {}

            if not isinstance(stages, dict):
                continue

            for stage_name, stage_data in stages.items():

                # Recovery is a system event, not a pipeline stage.
                if stage_name == "recovery":
                    continue

                if not isinstance(stage_data, dict):
                    continue

                if stage_name not in stage_stats:
                    stage_stats[stage_name] = {
                        "total_executions": 0,
                        "completed": 0,
                        "failed": 0,
                        "durations": [],
                    }

                stats = stage_stats[stage_name]
                stats["total_executions"] += 1

                stage_status = stage_data.get("status")

                if stage_status == "completed":
                    stats["completed"] += 1
                elif stage_status == "failed":
                    stats["failed"] += 1

                duration = stage_data.get("duration_ms")

                if isinstance(duration, (int, float)):
                    stats["durations"].append(duration)

        stage_metrics = {}

        for name, stats in stage_stats.items():
            values = stats.pop("durations")
            stats["average_duration_ms"] = average(values)
            stage_metrics[name] = stats

        # Daily execution trend (UTC)
        daily_stats = {}

        for r in records:
            if not r.started_at:
                continue

            date = r.started_at.date().isoformat()

            if date not in daily_stats:
                daily_stats[date] = {
                    "total_runs": 0,
                    "completed": 0,
                    "failed": 0,
                    "running": 0,
                }

            daily_stats[date]["total_runs"] += 1
            daily_stats[date][r.status] += 1

        daily_trend = [
            {"date": date, **stats}
            for date, stats in sorted(daily_stats.items())
        ]

        return {
            "overview": {
                "total_runs": total_runs,
                "completed_runs": completed,
                "failed_runs": failed,
                "running_runs": running,
                "success_rate": success_rate,
            },
            "execution_performance": {
                "average_duration_ms": average(completed_durations),
                "average_completed_duration_ms": average(completed_durations),
                "average_failed_duration_ms": average(failed_durations),
                "average_all_duration_ms": average(all_durations),
                "fastest_run": (
                    {
                        "run_id": fastest_run.run_id,
                        "dataset": fastest_run.dataset,
                        "duration_ms": fastest_run.duration_ms,
                    }
                    if fastest_run else None
                ),
                "slowest_run": (
                    {
                        "run_id": slowest_run.run_id,
                        "dataset": slowest_run.dataset,
                        "duration_ms": slowest_run.duration_ms,
                    }
                    if slowest_run else None
                ),
            },
            "stage_metrics": stage_metrics,
            "dataset_metrics": dataset_metrics,
            "daily_trend": daily_trend,
        }

    finally:
        db.close()
