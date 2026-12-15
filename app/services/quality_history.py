
from sqlalchemy.orm import sessionmaker

from app.database import engine
from app.models import QualityRun

SessionLocal = sessionmaker(
    bind=engine,
    autoflush=False,
    autocommit=False,
)


def save_quality_report(report: dict):
    db = SessionLocal()

    try:
        record = QualityRun(
            dataset=report["dataset"],
            total_records=report["total_records"],
            valid_records=report["valid_records"],
            invalid_records=report["invalid_records"],
            quality_score=report["quality_score"],
            issues=report["issues"],
        )

        db.add(record)
        db.commit()
        db.refresh(record)

        return {
            "id": record.id,
            "dataset": record.dataset,
            "quality_score": record.quality_score,
            "created_at": record.created_at.isoformat(),
        }

    except Exception:
        db.rollback()
        raise

    finally:
        db.close()


def get_quality_history(limit: int = 20):
    db = SessionLocal()

    try:
        records = (
            db.query(QualityRun)
            .order_by(QualityRun.created_at.desc())
            .limit(limit)
            .all()
        )

        return [
            {
                "id": r.id,
                "dataset": r.dataset,
                "total_records": r.total_records,
                "valid_records": r.valid_records,
                "invalid_records": r.invalid_records,
                "quality_score": r.quality_score,
                "issues": r.issues,
                "created_at": r.created_at.isoformat(),
            }
            for r in records
        ]

    finally:
        db.close()
