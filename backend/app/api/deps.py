from fastapi import HTTPException
from sqlalchemy.orm import Session

from ..models import Case


def get_case(db: Session, case_id: int) -> Case:
    c = db.get(Case, case_id)
    if not c:
        raise HTTPException(404, "Case not found")
    return c
